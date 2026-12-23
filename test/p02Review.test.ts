/**
 * P0-2: tests for the fixes after the full review (05c F1-F6).
 *  F1  every WAL file step uses the WAL's real path (a symlinked WAL is never split from its lock)
 *  F2  safe_x402_request gives back the budget of a payment that was not sent because the lock was lost
 *  F3  the in-memory store has no findSettledSince (no new limit outside the lock's scope)
 *  F4  lockWaitMs is capped at 60 000 ms
 *  F6  unit tests of the /proc and ps parsers
 * (F5 is in p02Store.test.ts, which has the child process it needs.)
 * No outside network: every payee, RPC and oracle is a function in this file.
 */
import fs, { existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { isAbsolute, join, relative, sep } from "node:path";
import { describe, expect, it } from "vitest";
import { canonicalHash as serverCanonicalHash } from "../src/engines/canonical";
import { getFoundryPublicJwks, signFoundryVerdictDigest } from "../src/security";
import {
  FileWriteAheadPaymentStore,
  FoundryLocalMcpBridge,
  InMemoryPaymentAttemptStore,
  OFFICIAL_BASE_USDC,
  WalLockError,
  clearSdkDiagnostics,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  getRecentSdkDiagnostics,
  type PaymentAttemptRecord,
  type PaymentAttemptStore,
} from "../packages/x402-safe-fetch/src/index.js";
import { currentWalLock, parseProcStat, parsePsStatLstart, withWalLock } from "../packages/x402-safe-fetch/src/walLock.js";

const THROWAWAY_KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const ORIGIN = "https://foundry.example.test";
const RPC = "https://rpc.example.test";
const TARGET = "https://api.example.test/paid";
const PAY_TO = `0x${"11".repeat(20)}`;
const ORACLE_PAY_TO = `0x${"22".repeat(20)}`;
const FOREIGN_ID = "f".repeat(32);
const SIGNING_SECRET = "unit-test-ed25519-verdict-seed-v1";

const iso = (ms = Date.now()) => new Date(ms).toISOString();
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

function challenge(amount = "2000", payTo = PAY_TO) {
  const payload = { x402Version: 2, accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo, amount }] };
  return new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": btoa(JSON.stringify(payload)) } });
}

function rec(id: string, over: Partial<PaymentAttemptRecord> = {}): PaymentAttemptRecord {
  return {
    attemptId: id,
    requestDigest: `digest-${id}`,
    targetUrl: TARGET,
    method: "POST",
    authorizer: `0x${"12".repeat(20)}`,
    payTo: PAY_TO,
    asset: OFFICIAL_BASE_USDC,
    amountAtomic: "2000",
    nonce: `0x${"ab".repeat(32)}`,
    validBefore: String(Math.floor(Date.now() / 1000) + 300),
    state: "SIGNED_IN_FLIGHT",
    createdAtUtc: iso(),
    updatedAtUtc: iso(),
    ...over,
  };
}

/** Another holder appears: a newer generation (released), as when the lock is lost for real. */
function loseLock(wal: string) {
  const lockDir = `${realpathSync.native(wal)}.lock.d`;
  const gens = readdirSync(lockDir)
    .map((n) => /^g-(\d+)$/.exec(n))
    .filter((m): m is RegExpExecArray => m !== null)
    .map((m) => Number(m[1]));
  const next = Math.max(0, ...gens) + 1;
  writeFileSync(join(lockDir, `g-${next}`), JSON.stringify({ v: 1, gen: next, instanceId: FOREIGN_ID, pid: 1, platform: process.platform, acquiredAtMs: Date.now() }));
  writeFileSync(join(lockDir, `g-${next}.${FOREIGN_ID}.rel`), "");
}

/** A paying SDK client on `walPath`; the payee answers when `gate` resolves. */
function payClient(walPath: string, counters: { sends: number }, opts: { gate?: Promise<unknown>; lockWaitMs?: number } = {}) {
  const store = new FileWriteAheadPaymentStore(walPath, opts.lockWaitMs === undefined ? undefined : { lockWaitMs: opts.lockWaitMs });
  const fetch = createSafeX402Fetch({
    foundryOrigin: ORIGIN,
    policy: "canary-observe-only",
    paidProbeThresholdUsd: 999, // no oracle
    rpcUrls: [RPC],
    paymentAdapter: createBaseUsdcPaymentAdapter(THROWAWAY_KEY),
    attemptStore: store,
    telemetry: { enabled: false },
    rawFetch: async (url, init) => {
      if (String(url).startsWith(RPC)) throw new Error("no RPC in this test"); // reconciliation fails closed
      if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) return challenge();
      counters.sends += 1;
      if (opts.gate) await opts.gate;
      return Response.json({ ok: true });
    },
  });
  return (url = TARGET) => fetch(url, { method: "POST", body: "{}" });
}

// ---------------------------------------------------------------------------------------------------------
// F1
const canFileSymlink = (() => {
  try {
    const d = mkdtempSync(join(tmpdir(), "p02-symprobe-"));
    writeFileSync(join(d, "t"), "");
    symlinkSync(join(d, "t"), join(d, "l"), "file");
    return true;
  } catch {
    return false; // Windows without Developer Mode or admin
  }
})();
// The P0-2 workflow sets P02_REQUIRE_SYMLINK=1, so there the test must run (and fails if it cannot).
const RUN_SYMLINK = canFileSymlink || process.env.P02_REQUIRE_SYMLINK === "1";

describe("P0-2 F1: a WAL reached through a link stays one WAL with one lock", { timeout: 60_000 }, () => {
  it.skipIf(!RUN_SYMLINK)("(F1) compaction through a file symlink keeps the link; the same call through link and real path is signed once", async () => {
    const dir = mkdtempSync(join(tmpdir(), "p02-f1-"));
    mkdirSync(join(dir, "real"));
    const real = join(dir, "real", "wal.jsonl");
    const link = join(dir, "link.jsonl");
    writeFileSync(real, "");
    symlinkSync(real, link, "file");

    const viaLink = new FileWriteAheadPaymentStore(link);
    for (let i = 0; i < 10; i++) {
      await viaLink.recordSignedInFlight(rec(`f${i}`));
      await viaLink.updateAttemptState(`f${i}`, { state: "RECONCILED_NOT_SETTLED", updatedAtUtc: iso() });
    }
    await viaLink.compact();
    expect(lstatSync(link).isSymbolicLink()).toBe(true); // the link is not replaced by a plain file
    expect(realpathSync(link)).toBe(realpathSync(real));
    expect(existsSync(`${link}.lock.d`)).toBe(false); // one lock, on the real path

    // The same paid call through the real path (in flight at the payee) and through the link.
    const counters = { sends: 0 };
    let release!: () => void;
    const gate = new Promise<void>((r) => (release = r));
    const first = payClient(real, counters, { gate })();
    for (let i = 0; i < 200 && counters.sends === 0; i++) await sleep(25);
    expect(counters.sends).toBe(1);
    const second = await payClient(link, counters, { lockWaitMs: 1000 })().then(
      (r) => `status ${r.status}`,
      (e: Error) => `refused: ${e.message}`,
    );
    expect(second).toMatch(/^refused/);
    expect(counters.sends).toBe(1);
    release();
    expect((await first).status).toBe(200);
  });

  it("(F1) every WAL file step goes to the real path, never the linked spelling (directory link; junction on Windows)", async () => {
    const dir = mkdtempSync(join(tmpdir(), "p02-f1j-"));
    const realDir = join(dir, "real");
    mkdirSync(realDir);
    const viaDir = join(dir, "via");
    symlinkSync(realDir, viaDir, process.platform === "win32" ? "junction" : "dir");
    writeFileSync(join(realDir, "wal.jsonl"), "");
    const walViaLink = join(viaDir, "wal.jsonl");

    const seen: string[] = [];
    const p = fs.promises as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    const orig = { open: p.open!, readFile: p.readFile!, rename: p.rename!, stat: p.stat! };
    for (const name of Object.keys(orig) as (keyof typeof orig)[]) {
      p[name] = function (this: unknown, ...args: unknown[]) {
        seen.push(`${name} ${String(args[0])}${name === "rename" ? ` -> ${String(args[1])}` : ""}`);
        return orig[name].apply(this, args);
      };
    }
    syncBuiltinESMExports();
    try {
      const store = new FileWriteAheadPaymentStore(walViaLink);
      for (let i = 0; i < 5; i++) {
        await store.recordSignedInFlight(rec(`j${i}`));
        await store.updateAttemptState(`j${i}`, { state: "RECONCILED_NOT_SETTLED", updatedAtUtc: iso() });
      }
      await store.compact();
      expect(await store.listUnresolved()).toEqual([]);
      await store.listAttemptsOfRequest("x");
    } finally {
      Object.assign(p, orig);
      syncBuiltinESMExports();
    }
    const walSteps = seen.filter((s) => s.includes("wal.jsonl") && !s.includes(".lock.d"));
    expect(walSteps.some((s) => s.startsWith("rename "))).toBe(true);
    expect(walSteps.length).toBeGreaterThan(10);
    expect(walSteps.filter((s) => s.includes(`${sep}via${sep}`))).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------
// F2
async function signedVerdict(targetUrl: string, amountAtomic: string) {
  const probedAtUtc = iso();
  const snapshotSha256 = "c".repeat(64);
  const trustScore = 90;
  const { sha256: probeSha256 } = await serverCanonicalHash({
    targetUrl,
    verdict: "SAFE_TO_PAY",
    trustScore,
    payTo: PAY_TO,
    asset: OFFICIAL_BASE_USDC,
    amountAtomic,
    ledgerSnapshotSha256: snapshotSha256,
    probedAtUtc,
  });
  const cryptographicAttestation = await signFoundryVerdictDigest(probeSha256, ORIGIN, SIGNING_SECRET);
  return {
    verdict: "SAFE_TO_PAY",
    trustScore,
    targetUrl,
    httpStatus: 402,
    latencyMs: 42,
    x402Version: 2,
    paymentTerms: { network: "eip155:8453", asset: OFFICIAL_BASE_USDC, isOfficialBaseUsdc: true, payTo: PAY_TO, amountAtomic, estimatedUsd: Number(amountAtomic) / 1e6, hasBazaarSchema: true },
    hasWellKnownX402: true,
    historicalReputation: {
      knownEndpoint: true,
      knownMerchantWallet: true,
      verifiedPaidSuccessCount: 5,
      postPaymentFailureCount: 0,
      baitAndSwitchDetected: false,
      washTradeSuspected: false,
      ledgerProof: { updatedAtUtc: probedAtUtc, trackedEndpoints: 109, trackedWallets: 77, snapshotSha256, icpAnchorReceiptId: "icp-rec-1", verifyUrl: `${ORIGIN}/v1/verify/icp-rec-1` },
    },
    findings: [],
    probeSha256,
    cryptographicAttestation,
    probedAtUtc,
  };
}

type RecordHook = (r: PaymentAttemptRecord, wal: string, inner: FileWriteAheadPaymentStore) => Promise<void>;

/**
 * A bridge whose WAL loses the lock right after the SIGNED_IN_FLIGHT record of `loseFor` is durable, or,
 * with `onRecord`, that runs `onRecord` in place of recording the attempt of `loseFor`.
 */
async function bridgeLosingLockFor(loseFor: string, sends: Record<string, number>, onRecord?: RecordHook) {
  const dir = mkdtempSync(join(tmpdir(), "p02-f2-"));
  const wal = join(dir, "wal.jsonl");
  const inner = new FileWriteAheadPaymentStore(wal);
  const store: PaymentAttemptStore = {
    withPaymentLock: (fn) => inner.withPaymentLock(fn),
    walView: () => inner.walView(), // 05ze decision 1: a wrapper passes the view through
    recordSignedInFlight: async (r: PaymentAttemptRecord) => {
      if (onRecord && r.targetUrl === loseFor) return onRecord(r, wal, inner);
      await inner.recordSignedInFlight(r);
      if (r.targetUrl === loseFor) loseLock(wal);
    },
    updateAttemptState: (id, patch) => inner.updateAttemptState(id, patch),
    listUnresolved: () => inner.listUnresolved(),
    findRecentReconciledSettled: (d, w, n) => inner.findRecentReconciledSettled(d, w, n),
    listAttemptsOfRequest: (d) => inner.listAttemptsOfRequest(d),
    isPaymentLockHeld: () => inner.isPaymentLockHeld(),
  };
  const jwks = await getFoundryPublicJwks(SIGNING_SECRET);
  const ext = "https://external-api.example/v1/weather";
  const oracle = `${ORIGIN}/v1/oracle/x402-counterparty`;
  const bridge = new FoundryLocalMcpBridge({
    privateKeyHex: THROWAWAY_KEY,
    foundryOrigin: ORIGIN,
    attemptStore: store,
    allowCustomAttemptStore: true, // build-25: this test's own store
    rpcUrls: [RPC],
    dnsLookup: async () => ["93.184.216.34"],
    rawFetch: async (url, init) => {
      const u = String(url);
      const paid = new Headers(init?.headers).has("PAYMENT-SIGNATURE");
      if (u.startsWith(RPC)) throw new Error("no RPC in this test");
      if (u === `${ORIGIN}/.well-known/jwks.json`) return Response.json(jwks);
      if (u === oracle) {
        if (!paid) return challenge("1000", ORACLE_PAY_TO);
        sends.oracle = (sends.oracle ?? 0) + 1;
        return Response.json(await signedVerdict(ext, "2000"));
      }
      if (u === ext) {
        if (!paid) return challenge("2000");
        sends.target = (sends.target ?? 0) + 1;
        return Response.json({ tempC: 22 });
      }
      return Response.json({}, { status: 404 });
    },
  });
  return { bridge, ext, oracle, inner };
}

type ToolResp = { result: { isError: boolean; structuredContent: { error?: string; signedUsdThisCall?: number; sessionSpentUsd?: number } } };

describe("P0-2 F2: safe_x402_request gives back the budget of a payment the lost lock kept from being sent", { timeout: 60_000 }, () => {
  it("(F2) target payment, lock lost after its record: nothing sent, the session budget is back to 0", async () => {
    const sends: Record<string, number> = {};
    const { bridge, ext, inner } = await bridgeLosingLockFor("https://external-api.example/v1/weather", sends);
    const resp = (await bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "safe_x402_request", arguments: { url: ext, skipOracleForMicroUsdBelow: 0.01 } },
    })) as ToolResp;
    expect(resp.result.isError).toBe(true);
    expect(String(resp.result.structuredContent.error)).toMatch(/payment lock was lost/);
    expect(sends.target ?? 0).toBe(0);
    expect(bridge.sessionSpentMicroUsdc).toBe(0n);
    expect(resp.result.structuredContent.signedUsdThisCall).toBe(0);
    expect((await inner.listUnresolved()).map((r) => r.state)).toEqual(["SIGNED_IN_FLIGHT"]); // still blocks the call
  });

  it("(F2) oracle paid and sent, then the target's lock is lost: only the oracle fee stays spent", async () => {
    const sends: Record<string, number> = {};
    const { bridge, ext } = await bridgeLosingLockFor("https://external-api.example/v1/weather", sends);
    const resp = (await bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "safe_x402_request", arguments: { url: ext } },
    })) as ToolResp;
    expect(String(resp.result.structuredContent.error)).toMatch(/payment lock was lost/);
    expect(sends.oracle).toBe(1);
    expect(sends.target ?? 0).toBe(0);
    expect(bridge.sessionSpentMicroUsdc).toBe(1000n); // the oracle fee only
    expect(resp.result.structuredContent.signedUsdThisCall).toBe(0.001);
  });

  it("(F2) oracle payment, lock lost after its record: nothing sent, nothing stays spent", async () => {
    const sends: Record<string, number> = {};
    const { bridge, ext, oracle } = await bridgeLosingLockFor(`${ORIGIN}/v1/oracle/x402-counterparty`, sends);
    expect(oracle).toBe(`${ORIGIN}/v1/oracle/x402-counterparty`);
    const resp = (await bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "safe_x402_request", arguments: { url: ext } },
    })) as ToolResp;
    expect(String(resp.result.structuredContent.error)).toMatch(/payment lock was lost/);
    expect(sends.oracle ?? 0).toBe(0);
    expect(sends.target ?? 0).toBe(0);
    expect(bridge.sessionSpentMicroUsdc).toBe(0n);
  });
});

// ---------------------------------------------------------------------------------------------------------
// F3 / F4
describe("P0-2 F3 F4: the in-memory store and the lock wait", () => {
  it("(F3) the in-memory store has no listAttemptsOfRequest; a retry right after a settled call is paid as in 0.4.6", async () => {
    const mem = new InMemoryPaymentAttemptStore();
    expect("listAttemptsOfRequest" in mem).toBe(false);
    let sends = 0;
    const fetch = createSafeX402Fetch({
      foundryOrigin: ORIGIN,
      policy: "canary-observe-only",
      paidProbeThresholdUsd: 999,
      paymentAdapter: createBaseUsdcPaymentAdapter(THROWAWAY_KEY),
      attemptStore: mem,
      telemetry: { enabled: false },
      rawFetch: async (_url, init) => {
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) return challenge();
        sends += 1;
        return Response.json({ ok: true });
      },
    });
    // No pause between the two (0.4.6 behaviour).
    expect((await fetch(TARGET, { method: "POST", body: "{}" })).status).toBe(200);
    expect((await fetch(TARGET, { method: "POST", body: "{}" })).status).toBe(200);
    expect(sends).toBe(2);
  });

  it("(F4) lockWaitMs above 60 000 ms is capped at 60 000 ms, with a diagnostic; 60 000 and below are kept", () => {
    clearSdkDiagnostics();
    const dir = mkdtempSync(join(tmpdir(), "p02-f4-"));
    const over = new FileWriteAheadPaymentStore(join(dir, "a.jsonl"), { lockWaitMs: 15 * 60_000 });
    const at = new FileWriteAheadPaymentStore(join(dir, "b.jsonl"), { lockWaitMs: 60_000 });
    const wait = (s: FileWriteAheadPaymentStore) => (s as unknown as { lockWaitMs?: number }).lockWaitMs;
    expect(wait(over)).toBe(60_000);
    expect(wait(at)).toBe(60_000);
    expect(getRecentSdkDiagnostics().filter((d) => d.event === "wal_lock_wait_capped")).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------------------------------------
// F6: the lock checks that no test caught before (05b 6)
describe("P0-2 F6: lock checks before signing and before the tail barrier", { timeout: 30_000 }, () => {
  it("(F6) the lock is lost before signing (in the first pass): nothing is signed, nothing recorded", async () => {
    const dir = mkdtempSync(join(tmpdir(), "p02-f6s-"));
    const wal = join(dir, "wal.jsonl");
    const inner = new FileWriteAheadPaymentStore(wal);
    const store: PaymentAttemptStore = {
      withPaymentLock: (fn) => inner.withPaymentLock(fn),
      walView: () => inner.walView(), // 05ze decision 1: a wrapper passes the view through
      recordSignedInFlight: (r) => inner.recordSignedInFlight(r),
      updateAttemptState: (id, patch) => inner.updateAttemptState(id, patch),
      listUnresolved: async () => {
        const all = await inner.listUnresolved(); // read under the lock ...
        loseLock(wal); // ... then another holder appears before signing
        return all;
      },
      findRecentReconciledSettled: (...a) => inner.findRecentReconciledSettled(...a), // build-25: asked of a store of one's own
    };
    const base = createBaseUsdcPaymentAdapter(THROWAWAY_KEY);
    let signs = 0;
    let sends = 0;
    const fetch = createSafeX402Fetch({
      foundryOrigin: ORIGIN,
      policy: "canary-observe-only",
      paidProbeThresholdUsd: 999,
      paymentAdapter: { ...base, createPaymentHeaders: (...a: Parameters<typeof base.createPaymentHeaders>) => ((signs += 1), base.createPaymentHeaders(...a)) },
      attemptStore: store,
      allowCustomAttemptStore: true, // build-25: this test's own store
      telemetry: { enabled: false },
      rawFetch: async (_url, init) => {
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) return challenge();
        sends += 1;
        return Response.json({ ok: true });
      },
    });
    await expect(fetch(TARGET, { method: "POST", body: "{}" })).rejects.toMatchObject({ code: "WAL_LOCK_LOST" });
    expect(signs).toBe(0);
    expect(sends).toBe(0);
    expect(await inner.listUnresolved()).toEqual([]);
  });

  it("(F6) the lock is lost before a write on a WAL with a torn last line: not even the tail barrier is written", async () => {
    const dir = mkdtempSync(join(tmpdir(), "p02-f6t-"));
    const wal = join(dir, "wal.jsonl");
    writeFileSync(wal, `${JSON.stringify({ op: "insert", record: rec("t0") })}\n{"op":"ins`); // a writer died mid-line
    const before = fs.readFileSync(wal, "utf8");
    const store = new FileWriteAheadPaymentStore(wal);
    await expect(
      store.withPaymentLock(async () => {
        loseLock(wal);
        await store.recordSignedInFlight(rec("t1"));
      }),
    ).rejects.toMatchObject({ code: "WAL_LOCK_LOST" });
    expect(fs.readFileSync(wal, "utf8")).toBe(before);
  });
});

// ---------------------------------------------------------------------------------------------------------
// 05g G1-G3
const walLines = (file: string) =>
  existsSync(file)
    ? readFileSync(file, "utf8").split("\n").filter((l) => l.trim()).map((l) => JSON.parse(l) as { op: string; record?: PaymentAttemptRecord })
    : [];

function removeLink(p: string) {
  try {
    fs.unlinkSync(p); // a file symlink, a dir symlink, or (on Windows) a junction
  } catch {
    fs.rmdirSync(p); // a Windows directory link that unlink refuses; never removes a non-empty real folder
  }
}

type LinkKind = "dir" | "file";
/** A WAL reached through a link to folder A (dir) or to A's WAL file (file), and a second target B. */
function linkedWal(kind: LinkKind) {
  const dir = mkdtempSync(join(tmpdir(), `p02-g1-${kind}-`));
  const realA = join(dir, "A");
  const realB = join(dir, "B");
  mkdirSync(realA);
  mkdirSync(realB);
  const dirType = process.platform === "win32" ? "junction" : "dir";
  if (kind === "dir") {
    const via = join(dir, "via");
    symlinkSync(realA, via, dirType);
    return {
      walPath: join(via, "wal.jsonl"),
      walA: join(realA, "wal.jsonl"),
      walB: join(realB, "wal.jsonl"),
      cut: () => removeLink(via),
      repoint: () => (removeLink(via), symlinkSync(realB, via, dirType)),
    };
  }
  const link = join(dir, "link.jsonl");
  writeFileSync(join(realA, "wal.jsonl"), "");
  symlinkSync(join(realA, "wal.jsonl"), link, "file");
  return {
    walPath: link,
    walA: join(realA, "wal.jsonl"),
    walB: join(realB, "wal.jsonl"),
    cut: () => removeLink(link),
    repoint: () => (removeLink(link), writeFileSync(join(realB, "wal.jsonl"), ""), symlinkSync(join(realB, "wal.jsonl"), link, "file")),
  };
}

/**
 * The first call reaches the payee, which drops the connection (OUTCOME_UNKNOWN is recorded in A). Then the
 * link is cut or pointed at B right after the duplicate takes the payment lock. The duplicate must still read
 * A, see the unresolved attempt and stop (no RPC here, so it cannot prove it unsettled): one signature only.
 */
async function duplicateAfterLinkChange(kind: LinkKind, change: "cut" | "repoint") {
  const w = linkedWal(kind);
  const inner = new FileWriteAheadPaymentStore(w.walPath);
  let changeOnNextLock = false;
  const store: PaymentAttemptStore = {
    withPaymentLock: (fn) =>
      inner.withPaymentLock(async (lock) => {
        if (changeOnNextLock) {
          changeOnNextLock = false;
          w[change]();
        }
        return fn(lock);
      }),
    walView: () => inner.walView(), // 05ze decision 1: a wrapper passes the view through
    recordSignedInFlight: (r) => inner.recordSignedInFlight(r),
    updateAttemptState: (id, patch) => inner.updateAttemptState(id, patch),
    listUnresolved: () => inner.listUnresolved(),
    findRecentReconciledSettled: (d, ms, n) => inner.findRecentReconciledSettled(d, ms, n),
    listAttemptsOfRequest: (d) => inner.listAttemptsOfRequest(d),
    isPaymentLockHeld: () => inner.isPaymentLockHeld(),
  };
  let sends = 0;
  const fetch = createSafeX402Fetch({
    foundryOrigin: ORIGIN,
    policy: "canary-observe-only",
    paidProbeThresholdUsd: 999,
    rpcUrls: [RPC],
    paymentAdapter: createBaseUsdcPaymentAdapter(THROWAWAY_KEY),
    attemptStore: store,
    allowCustomAttemptStore: true, // build-25: this test's own store
    telemetry: { enabled: false },
    rawFetch: async (url, init) => {
      if (String(url).startsWith(RPC)) throw new Error("no RPC in this test");
      if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) return challenge();
      sends += 1;
      throw new Error("socket hang up");
    },
  });
  await expect(fetch(TARGET, { method: "POST", body: "{}" })).rejects.toThrow();
  expect(sends).toBe(1);
  expect(walLines(w.walA).map((l) => l.op)).toEqual(["insert", "patch"]); // SIGNED_IN_FLIGHT, OUTCOME_UNKNOWN
  changeOnNextLock = true;
  const dup = await fetch(TARGET, { method: "POST", body: "{}" }).then(
    (r) => `status ${r.status}`,
    (e: Error) => `refused: ${e.message}`,
  );
  expect(changeOnNextLock).toBe(false); // the link was changed inside the duplicate's lock
  expect(dup).toMatch(/^refused/);
  expect(sends).toBe(1);
  expect(walLines(w.walA).filter((l) => l.op === "insert")).toHaveLength(1);
  expect(walLines(w.walB).filter((l) => l.op === "insert")).toHaveLength(0);
}

describe("P0-2 G1: inside the lock, only the real file the lock was taken on", { timeout: 60_000 }, () => {
  it("(G1) folder link cut right after the duplicate takes the lock -> it still reads A and stops; one signature", async () => {
    await duplicateAfterLinkChange("dir", "cut");
  });

  it("(G1) folder link pointed at B right after the duplicate takes the lock -> it still reads A and stops; one signature", async () => {
    await duplicateAfterLinkChange("dir", "repoint");
  });

  it.skipIf(!RUN_SYMLINK)("(G1) file symlink cut after the lock is taken -> one signature", async () => {
    await duplicateAfterLinkChange("file", "cut");
  });

  it.skipIf(!RUN_SYMLINK)("(G1) file symlink pointed at another file after the lock is taken -> one signature", async () => {
    await duplicateAfterLinkChange("file", "repoint");
  });

  it("(G1) the lock folder is removed while a paid call holds the lock -> WAL_LOCK_LOST, nothing written or sent, budget back", async () => {
    const sends: Record<string, number> = {};
    let walFile = "";
    const { bridge, ext } = await bridgeLosingLockFor("https://external-api.example/v1/weather", sends, async (r, wal, inner) => {
      walFile = realpathSync.native(wal);
      rmSync(`${walFile}.lock.d`, { recursive: true, force: true });
      await inner.recordSignedInFlight(r); // must not take a new lock and write
    });
    const resp = (await bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "safe_x402_request", arguments: { url: ext, skipOracleForMicroUsdBelow: 0.01 } },
    })) as ToolResp;
    expect(String(resp.result.structuredContent.error)).toMatch(/payment lock was lost/);
    expect(walFile).not.toBe("");
    expect(walLines(walFile).filter((l) => l.op === "insert")).toEqual([]); // nothing written under a second lock
    expect(sends.target ?? 0).toBe(0);
    expect(bridge.sessionSpentMicroUsdc).toBe(0n);
    expect(resp.result.structuredContent.signedUsdThisCall).toBe(0);
  });

  it("(G1) a store that writes from inside a held lock (any spelling of the same WAL) reuses that lock and creates nothing", async () => {
    const base = mkdtempSync(join(tmpdir(), "p02-g1-same-"));
    const dir = join(base, "real");
    mkdirSync(dir);
    symlinkSync(dir, join(base, "alias"), process.platform === "win32" ? "junction" : "dir");
    const wal = join(dir, "wal.jsonl");
    const a = new FileWriteAheadPaymentStore(wal);
    const b = new FileWriteAheadPaymentStore(join(base, "alias", "wal.jsonl")); // another spelling of the same WAL
    await a.withPaymentLock(async () => {
      await b.recordSignedInFlight(rec("same-1")); // would throw WAL_LOCK_BUSY (5 s) if it took a second lock
    });
    expect(walLines(wal).map((l) => l.record?.attemptId)).toEqual(["same-1"]);
  });
});

describe("P0-2 G2 G3", { timeout: 60_000 }, () => {
  // The P0-2 workflow sets P02_REQUIRE_SYMLINK=1: on CI this runs (a Windows PC without Developer Mode cannot).
  it.skipIf(!RUN_SYMLINK)("(G2) first start through a symlink to a WAL file that does not exist yet -> it is created and the call pays", async () => {
    const dir = mkdtempSync(join(tmpdir(), "p02-g2-"));
    mkdirSync(join(dir, "real"));
    const real = join(dir, "real", "wal.jsonl");
    const link = join(dir, "link.jsonl");
    symlinkSync(real, link, "file"); // dangling
    // 05l H1 (a): the open that creates the target through the link must be "a" (follows the link, never
    // truncates), after "wx" met the link itself.
    const opensOnLink: string[] = [];
    const p = fs.promises as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    const origOpen = p.open!;
    p.open = function (this: unknown, ...args: unknown[]) {
      if (String(args[0]) === link) opensOnLink.push(String(args[1]));
      return origOpen.apply(this, args);
    };
    syncBuiltinESMExports();
    const counters = { sends: 0 };
    try {
      expect((await payClient(link, counters)()).status).toBe(200);
    } finally {
      p.open = origOpen;
      syncBuiltinESMExports();
    }
    // 05n 3 / 05r J8: on Windows, "wx" through a file symlink already follows the link and creates the target,
    // so the "a" step is not needed; on Linux and macOS "wx" meets the link itself (EEXIST) and "a" creates it.
    expect(opensOnLink).toEqual(process.platform === "win32" ? ["wx"] : ["wx", "a"]);
    expect(existsSync(real)).toBe(true);
    expect(counters.sends).toBe(1);
    expect(lstatSync(link).isSymbolicLink()).toBe(true);
    expect(walLines(real).map((l) => l.op)).toEqual(["insert", "patch"]);
  });

  // 05l H1 (b): WAL_LOCK_REENTRANT too.
  it.each(["WAL_LOCK_BUSY", "WAL_LOCK_REENTRANT"] as const)("(G3) any payment-lock error after signing (here %s) gives the unsent payment back to the budget", async (code) => {
    const sends: Record<string, number> = {};
    const { bridge, ext } = await bridgeLosingLockFor("https://external-api.example/v1/weather", sends, async () => {
      throw new WalLockError(code, `A payment-lock error (${code}, test).`);
    });
    const resp = (await bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 12,
      method: "tools/call",
      params: { name: "safe_x402_request", arguments: { url: ext, skipOracleForMicroUsdBelow: 0.01 } },
    })) as ToolResp;
    expect(resp.result.isError).toBe(true);
    expect(sends.target ?? 0).toBe(0);
    expect(bridge.sessionSpentMicroUsdc).toBe(0n);
    expect(resp.result.structuredContent.signedUsdThisCall).toBe(0);
  });

  // 05ze decision 3: the refund no longer depends on the kind of error.
  it("(05ze-3) a WAL write that fails after signing (ENOSPC, not a lock error) also gives the unsent payment back", async () => {
    const sends: Record<string, number> = {};
    const { bridge, ext } = await bridgeLosingLockFor("https://external-api.example/v1/weather", sends, async () => {
      throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
    });
    const resp = (await bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 13,
      method: "tools/call",
      params: { name: "safe_x402_request", arguments: { url: ext, skipOracleForMicroUsdBelow: 0.01 } },
    })) as ToolResp;
    expect(resp.result.isError).toBe(true);
    expect(String(resp.result.structuredContent.error)).toMatch(/ENOSPC/);
    expect(sends.target ?? 0).toBe(0);
    expect(bridge.sessionSpentMicroUsdc).toBe(0n);
    expect(resp.result.structuredContent.signedUsdThisCall).toBe(0);
  });
});

// ---------------------------------------------------------------------------------------------------------
// 05l H1 (c), H2: finding the held lock without touching the disk
describe("P0-2 H1 H2: the held lock, found by path", { timeout: 30_000 }, () => {
  it("(H1c) lock folder removed while held, then withWalLock on the same path -> WAL_LOCK_REENTRANT; the folder is not re-created", async () => {
    const dir = mkdtempSync(join(tmpdir(), "p02-h1c-"));
    const wal = join(dir, "wal.jsonl");
    let innerRan = false;
    await withWalLock(wal, async (ctx) => {
      const lockDir = `${ctx.realWalPath}.lock.d`;
      rmSync(lockDir, { recursive: true, force: true });
      await expect(withWalLock(wal, async () => void (innerRan = true))).rejects.toMatchObject({ code: "WAL_LOCK_REENTRANT" });
      expect(existsSync(lockDir)).toBe(false);
    });
    expect(innerRan).toBe(false);
  });

  it("(H2) a held lock is found by its absolute path, also from a relative spelling after the link is cut", async () => {
    const base = mkdtempSync(join(tmpdir(), "p02-h2-"));
    const realDir = join(base, "real");
    mkdirSync(realDir);
    const via = join(base, "via");
    symlinkSync(realDir, via, process.platform === "win32" ? "junction" : "dir");
    const walAbs = join(via, "wal.jsonl");
    const walRel = relative(process.cwd(), walAbs);
    // 05n 4 / 05r J8: on the Windows runner the temp folder is on another drive than the working folder, so no
    // relative spelling exists there; the relative check then is skipped (it runs on Linux, macOS and this PC).
    const relativeExists = !isAbsolute(walRel);
    await withWalLock(walAbs, async (ctx) => {
      removeLink(via); // no realpath to fall back on from here
      expect(await currentWalLock(walAbs)).toBe(ctx);
      if (relativeExists) expect(await currentWalLock(walRel)).toBe(ctx);
    });
    if (!relativeExists) console.info(`(H2) relative check skipped: ${tmpdir()} is on another drive than ${process.cwd()}`);
  });
});

// ---------------------------------------------------------------------------------------------------------
// F6: parsers that decide whether a holder is alive
describe("P0-2 F6: /proc/<pid>/stat and ps parsers", () => {
  const tail = (state: string, start: string) => {
    // fields 3..22: state, then 18 fields, then starttime (field 22)
    const mid = Array.from({ length: 18 }, (_, i) => String(i + 1));
    return `${state} ${mid.join(" ")} ${start} 99 100`;
  };

  it("(F6) parseProcStat counts fields after the LAST ')' (names with spaces and ')')", () => {
    expect(parseProcStat(`1234 (node) ${tail("S", "5555")}`)).toEqual({ state: "S", startTicks: "5555" });
    expect(parseProcStat(`1 (a ) b) ${tail("Z", "777")}`)).toEqual({ state: "Z", startTicks: "777" });
    expect(parseProcStat(`9 (x (y) z)) ${tail("R", "42")}\n`)).toEqual({ state: "R", startTicks: "42" });
  });

  it("(F6) parseProcStat refuses what it cannot read", () => {
    expect(parseProcStat("")).toBeNull();
    expect(parseProcStat("1234 node S 1 2 3")).toBeNull(); // no ')'
    expect(parseProcStat("1234 (node) S 1 2 3")).toBeNull(); // too few fields
    expect(parseProcStat(`1234 (node) ${tail("S", "12x")}`)).toBeNull(); // starttime not a number
  });

  it("(F6) parsePsStatLstart reads 'stat lstart' and squeezes spaces", () => {
    expect(parsePsStatLstart("Ss   Mon Dec  1 09:05:03 2026\n")).toEqual({ stat: "Ss", lstart: "Mon Dec 1 09:05:03 2026" });
    expect(parsePsStatLstart("Z+ Tue Dec 15 16:40:59 2026")).toEqual({ stat: "Z+", lstart: "Tue Dec 15 16:40:59 2026" });
  });

  it("(F6) parsePsStatLstart refuses other shapes (empty, localized, missing year)", () => {
    expect(parsePsStatLstart("")).toBeNull();
    expect(parsePsStatLstart("Ss")).toBeNull();
    expect(parsePsStatLstart("Ss 火 12 15 16:40:59 2026")).toBeNull();
    expect(parsePsStatLstart("Ss Mon Dec 1 09:05:03")).toBeNull();
  });
});
