/**
 * P0-2 stage 10 (05z K1-K7, K9): one test (or more) per fix, each made to fail by a broken version of that fix
 * (relay/.../repro/run-mutations-stage10.mjs).
 *  K1  the second pass looks first at what ran together with the call; a block carries the record as it is now;
 *      an attempt gone from the WAL stops failover too
 *  K2  compaction keeps what was added since the last one; a call that saw two compactions since it arrived refuses
 *  K3  the arrival copy is taken before the unpaid request (SDK and MCP paths)
 *  K4  a relative WAL path is fixed against the working folder of the store's creation
 *  K5  a ticket placed over a changed basis is never released by a marker, even when removing it fails
 *  K6  a live ticket below a dead top ticket holds everyone back
 *  K7  a WAL replaced or removed while the lock is held is the lock lost: nothing written, nothing created
 *  K9  a lock folder that cannot be written refuses at once
 */
import fs, { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { spawn, type ChildProcess } from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import {
  FileWriteAheadPaymentStore,
  FoundryLocalMcpBridge,
  OFFICIAL_BASE_USDC,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  fetchWithSafeFailover,
  type PaymentAttemptStore,
} from "../packages/x402-safe-fetch/src/index.js";
import { clearSdkDiagnostics, getRecentSdkDiagnostics } from "../packages/x402-safe-fetch/src/diagnostics.js";
import { readArrival, runGuardedPaidSection, type ArrivalCopy, type PaidSectionBlock } from "../packages/x402-safe-fetch/src/paidSection.js";
import { createKeyedMutex } from "../packages/x402-safe-fetch/src/walStore.js";
import { currentWalLock, withWalLock, type WalLockContext } from "../packages/x402-safe-fetch/src/walLock.js";
import type {
  BaseUsdcReconciliationResult,
  PaymentAttemptRecord,
  PaymentWalView,
} from "../packages/x402-safe-fetch/src/types.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = join(HERE, "..", "packages", "x402-safe-fetch", "dist"); // `npm run build:sdk` first (K6 holder only)
const HOLD = join(HERE, "p02Clock", "hold.mjs"); // holds until killed (a timer keeps it alive on Windows too)
const THROWAWAY_KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const TARGET = "https://api.example.test/paid";
const FALLBACK = "https://api2.example.test/paid";
const RPC = "https://rpc.example.test";
const FOREIGN_ID = "e".repeat(32);
const D = "digest-k";
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const iso = (ms = Date.now()) => new Date(ms).toISOString();
const children: ChildProcess[] = [];

afterAll(() => {
  for (const c of children.splice(0)) if (c.exitCode === null) c.kill("SIGKILL");
});

function newWal(name: string) {
  return join(mkdtempSync(join(tmpdir(), `p02-s10-${name}-`)), "wal.jsonl");
}
function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => (resolve = r));
  return { promise, resolve };
}
async function deadPid(): Promise<number> {
  const p = spawn(process.execPath, ["-e", "0"], { stdio: "ignore" });
  const pid = p.pid!;
  await new Promise((r) => p.once("exit", r));
  await sleep(100);
  return pid;
}

function rec(id: string, over: Partial<PaymentAttemptRecord> = {}): PaymentAttemptRecord {
  return {
    attemptId: id,
    requestDigest: D,
    targetUrl: TARGET,
    method: "POST",
    authorizer: `0x${"12".repeat(20)}`,
    payTo: `0x${"11".repeat(20)}`,
    asset: OFFICIAL_BASE_USDC,
    amountAtomic: "2000",
    nonce: `0x${id.padStart(64, "0").replace(/[^0-9a-f]/gi, "a")}`,
    validBefore: String(Math.floor(Date.now() / 1000) + 300),
    state: "SIGNED_IN_FLIGHT",
    createdAtUtc: iso(),
    updatedAtUtc: iso(),
    ...over,
  };
}
const result = (status: string): BaseUsdcReconciliationResult =>
  ({
    status,
    safeToRetry: status === "CONFIRMED_NOT_SETTLED",
    settled: status === "SETTLED" ? true : status === "CONFIRMED_NOT_SETTLED" ? false : null,
    latestBlockTimestampSec: null,
    unlockAtTimestampSec: 0,
    rpcIndex: 0,
    blockNumber: 1,
  }) as BaseUsdcReconciliationResult;

/** One paid call's guarded section on `store`; signing writes an attempt of its own. */
let ownSeq = 0;
async function section(
  store: FileWriteAheadPaymentStore,
  opts: { arrival?: PaymentWalView; reconcile?: (dup: PaymentAttemptRecord) => Promise<BaseUsdcReconciliationResult> | null } = {},
) {
  // 05zzk §2: the section's arrival copy is required; without one given, it is taken here, as a path does.
  const arrival: ArrivalCopy = opts.arrival ? { kind: "view", atMs: Date.now(), view: opts.arrival } : await readArrival(store);
  return runGuardedPaidSection<{ signed?: string; blocked?: PaidSectionBlock }>({
    store,
    digestMutex: createKeyedMutex(),
    requestDigest: D,
    settledRetryCooldownMs: 0,
    arrival,
    localCooldownGet: () => null,
    localCooldownSet: () => {},
    reconcile: opts.reconcile ?? (() => null),
    onBlocked: (b) => ({ blocked: b }),
    signAndRecord: async () => {
      const id = `own-${++ownSeq}`;
      await store.recordSignedInFlight(rec(id));
      return { signed: id };
    },
  });
}

interface Hooks {
  /** Runs when the call reads the WAL at its very start (its arrival copy). */
  onArrival?: () => void;
  /** Runs before this "process" takes the payment lock. */
  lockGate?: () => Promise<unknown>;
  /** Runs before the unpaid request is answered (the 402 round trip). */
  beforeChallenge?: () => Promise<void>;
  /** Runs when the payee has the signed payment, before it answers. */
  beforeAnswer?: (url: string) => Promise<void>;
  /** The first this-many reads of the WAL view fail (EBUSY), as with a reader or AV holding the file. */
  failViews?: number;
  /** The read of the WAL view with this number (1 = the arrival read) fails (EBUSY). */
  failViewAt?: number;
  /** The adapter's first signing throws this value. */
  refuseSignsWith?: unknown;
  /** The wrapper does not pass walView through (05ze decision 1). */
  noView?: boolean;
  /** Counts every call of walView, failed ones too. */
  viewCount?: { n: number };
  /** Writing the signed attempt fails with ENOSPC (05ze decision 3). */
  recordFails?: boolean;
  /** The unpaid request is answered free (200, or an MCP result that needs no payment). */
  free?: boolean;
}

/** The store of one "process" on the shared WAL, as the SDK sees it (with walView). */
function wrapStore(wal: string, hooks: Hooks): PaymentAttemptStore {
  const inner = new FileWriteAheadPaymentStore(wal);
  let views = 0;
  let viewCalls = 0;
  const store: PaymentAttemptStore = {
    withPaymentLock: async (fn) => {
      await hooks.lockGate?.();
      return inner.withPaymentLock(fn);
    },
    recordSignedInFlight: async (r) => {
      if (hooks.recordFails) throw Object.assign(new Error("ENOSPC: no space left on device, write"), { code: "ENOSPC" });
      return inner.recordSignedInFlight(r);
    },
    updateAttemptState: (id, patch) => inner.updateAttemptState(id, patch),
    listUnresolved: () => inner.listUnresolved(),
    findRecentReconciledSettled: (d, w, n) => inner.findRecentReconciledSettled(d, w, n),
    listAttemptsOfRequest: (d) => inner.listAttemptsOfRequest(d),
    walView: async () => {
      if (hooks.viewCount) hooks.viewCount.n += 1;
      if ((viewCalls += 1) === hooks.failViewAt) {
        throw Object.assign(new Error("EBUSY: resource busy or locked"), { code: "EBUSY" });
      }
      if (hooks.failViews && hooks.failViews > 0) {
        hooks.failViews -= 1;
        throw Object.assign(new Error("EBUSY: resource busy or locked"), { code: "EBUSY" });
      }
      const v = await inner.walView();
      if ((views += 1) === 1) hooks.onArrival?.();
      return v;
    },
    isPaymentLockHeld: () => inner.isPaymentLockHeld(),
  };
  if (hooks.noView) delete store.walView;
  return store;
}

function challenge() {
  const payload = {
    x402Version: 2,
    accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"11".repeat(20)}`, amount: "2000" }],
  };
  return new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": btoa(JSON.stringify(payload)) } });
}

/** One SDK "process": its own store on the shared WAL and its own fetch. */
/** The adapter; with `refuseSignsWith`, its first signing throws that value (a user's adapter may throw a string). */
function adapterFor(hooks: Hooks) {
  const base = createBaseUsdcPaymentAdapter(THROWAWAY_KEY);
  if (!("refuseSignsWith" in hooks)) return base;
  let refused = false;
  return {
    ...base,
    createPaymentHeaders: async (...a: Parameters<typeof base.createPaymentHeaders>) => {
      if (!refused) {
        refused = true;
        throw hooks.refuseSignsWith;
      }
      return base.createPaymentHeaders(...a);
    },
  };
}

function client(wal: string, sends: Record<string, number>, hooks: Hooks = {}) {
  return createSafeX402Fetch({
    foundryOrigin: "https://foundry.example.test",
    policy: "canary-observe-only",
    paidProbeThresholdUsd: 999, // no oracle call
    rpcUrls: [RPC],
    paymentAdapter: adapterFor(hooks),
    attemptStore: wrapStore(wal, hooks),
    allowCustomAttemptStore: true, // build-25: this test's own store
    telemetry: { enabled: false },
    rawFetch: async (url, init) => {
      const u = String(url);
      if (u.startsWith(RPC)) throw new Error("no RPC in this test");
      if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
        await hooks.beforeChallenge?.();
        if (hooks.free) return Response.json({ free: true });
        return challenge();
      }
      sends[u] = (sends[u] ?? 0) + 1;
      await hooks.beforeAnswer?.(u);
      return Response.json({ ok: true });
    },
  });
}
const total = (sends: Record<string, number>) => Object.values(sends).reduce((a, b) => a + b, 0);
const POST = { method: "POST", body: "{}" } as const;

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 K1: the second pass", { timeout: 30_000 }, () => {
  it("(K1) while this call reconciles, another process reconciles the same record, signs again and is paid: refused as settled together, not signed", async () => {
    const wal = newWal("k1-first");
    const other = new FileWriteAheadPaymentStore(wal);
    await other.recordSignedInFlight(rec("x")); // in flight, its process gone
    const b = new FileWriteAheadPaymentStore(wal);
    const r = await section(b, {
      reconcile: async () => {
        await other.updateAttemptState("x", { state: "RECONCILED_NOT_SETTLED", updatedAtUtc: iso() });
        await other.recordSignedInFlight(rec("y"));
        await other.updateAttemptState("y", { state: "SETTLED_CONFIRMED", updatedAtUtc: iso() });
        return result("CONFIRMED_NOT_SETTLED");
      },
    });
    expect(r.signed).toBeUndefined();
    expect(r.blocked).toMatchObject({ kind: "settledTogether", record: { attemptId: "y", state: "SETTLED_CONFIRMED" } });
    expect((await b.listAttemptsOfRequest(D)).map((x) => x.attemptId).sort()).toEqual(["x", "y"]);
  });

  it("(K1) a block carries the record as it is in the WAL now, not the copy of the first pass", async () => {
    const wal = newWal("k1-now");
    const owner = new FileWriteAheadPaymentStore(wal);
    await owner.recordSignedInFlight(rec("x"));
    const b = new FileWriteAheadPaymentStore(wal);
    const r = await section(b, {
      reconcile: async () => {
        await owner.updateAttemptState("x", { state: "OUTCOME_UNKNOWN", updatedAtUtc: iso() });
        return result("PENDING_WINDOW");
      },
    });
    expect(r.signed).toBeUndefined();
    expect(r.blocked).toMatchObject({ kind: "unresolved", record: { attemptId: "x", state: "OUTCOME_UNKNOWN" } });
  });

  it("(K1) an attempt in flight when the call arrived and gone from the WAL by its lock: refused, and failover stops (the fallback is not paid)", async () => {
    const wal = newWal("k1-gone");
    const sends: Record<string, number> = {};
    const aSending = deferred();
    const aAnswer = deferred();
    const a = client(wal, sends, {
      beforeAnswer: async () => {
        aSending.resolve();
        await aAnswer.promise;
      },
    });
    const bArrived = deferred();
    const gone = deferred();
    const b = client(wal, sends, { onArrival: () => bArrived.resolve(), lockGate: () => gone.promise });
    const callA = a(TARGET, POST);
    await aSending.promise;
    const failover = fetchWithSafeFailover({ safeFetch: b, candidates: [TARGET, FALLBACK], failoverOnUnknownOutcome: true, requestInit: { ...POST } });
    await bArrived.promise; // B saw A in flight
    aAnswer.resolve();
    expect((await callA).status).toBe(200);
    writeFileSync(wal, ""); // A's settled record is gone (as if compacted away)
    gone.resolve();
    await expect(failover).rejects.toThrow(/no longer in the WAL/);
    expect(sends[TARGET]).toBe(1);
    expect(sends[FALLBACK] ?? 0).toBe(0);
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 K2: compaction and a call that waited", { timeout: 30_000 }, () => {
  it("(K2) a settled record added since the last compaction survives the next one whatever its time, and only that one", async () => {
    const wal = newWal("k2-keep");
    const s = new FileWriteAheadPaymentStore(wal);
    const old = iso(Date.now() - 3 * 3600_000); // as if the clock moved 3 h on meanwhile
    await s.recordSignedInFlight(rec("a", { createdAtUtc: old, updatedAtUtc: old }));
    await s.updateAttemptState("a", { state: "SETTLED_CONFIRMED", updatedAtUtc: old });
    const ids = async () => (await s.walView()).records.map((r) => r.attemptId);
    await s.compact();
    expect(await ids()).toEqual(["a"]);
    await s.compact();
    expect(await ids()).toEqual([]);
  });

  it("(K2) a call that saw the WAL compacted twice since it arrived refuses (WAL_COMPACTED_WHILE_WAITING), one compaction signs", async () => {
    const wal = newWal("k2-chain");
    const s = new FileWriteAheadPaymentStore(wal);
    const once = await s.walView();
    await s.compact();
    const r1 = await section(s, { arrival: once });
    expect(r1.signed).toBeDefined();
    const before = await s.walView();
    await s.compact();
    await s.compact();
    await expect(section(s, { arrival: before })).rejects.toMatchObject({ code: "WAL_COMPACTED_WHILE_WAITING" });
    expect((await s.walView()).records.map((r) => r.attemptId)).toEqual([r1.signed]);
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 K3: the arrival copy is taken before the unpaid request", { timeout: 30_000 }, () => {
  it("(K3) SDK: the same call paid and settled by another process during this call's 402 round trip is not paid again", async () => {
    const wal = newWal("k3-sdk");
    const sends: Record<string, number> = {};
    const bArrived = deferred();
    const aDone = deferred();
    const b = client(wal, sends, { onArrival: () => bArrived.resolve(), beforeChallenge: () => aDone.promise });
    const a = client(wal, sends);
    const callB = b(TARGET, POST);
    await bArrived.promise;
    expect((await a(TARGET, POST)).status).toBe(200);
    aDone.resolve();
    await expect(callB).rejects.toThrow(/settled \(SETTLED_CONFIRMED\) while this call was waiting/);
    expect(total(sends)).toBe(1);
  });

  it("(K3) MCP paid tool: the same, before the unpaid POST", async () => {
    const wal = newWal("k3-mcp");
    const challengeB64 = btoa(
      JSON.stringify({
        x402Version: 2,
        accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"55".repeat(20)}`, amount: "500" }],
      }),
    );
    let sends = 0;
    const bridgeFor = (hooks: Hooks) =>
      new FoundryLocalMcpBridge({
        privateKeyHex: THROWAWAY_KEY,
        foundryOrigin: "https://foundry.example.test",
        attemptStore: wrapStore(wal, hooks),
        allowCustomAttemptStore: true, // build-25: this test's own store
        rpcUrls: [RPC],
        dnsLookup: async () => ["93.184.216.34"],
        rawFetch: async (input, init) => {
          if (String(input).startsWith(RPC)) throw new Error("no RPC in this test");
          const body = JSON.parse(String(init?.body ?? "{}"));
          if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
            await hooks.beforeChallenge?.();
            return Response.json({
              jsonrpc: "2.0",
              id: body.id ?? 1,
              result: { isError: true, structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: challengeB64 } },
            });
          }
          sends += 1;
          return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: { content: [{ type: "text", text: "{}" }], structuredContent: { ok: true } } });
        },
      });
    const call = (bridge: FoundryLocalMcpBridge) =>
      bridge.handleRpcMessage({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "same_tool", arguments: { q: 1 } } }) as Promise<{
        result: { isError?: boolean; structuredContent: Record<string, unknown> };
      }>;
    const bArrived = deferred();
    const aDone = deferred();
    const b = bridgeFor({ onArrival: () => bArrived.resolve(), beforeChallenge: () => aDone.promise });
    const a = bridgeFor({});
    const callB = call(b);
    await bArrived.promise;
    expect((await call(a)).result.isError).not.toBe(true);
    aDone.resolve();
    const resB = await callB;
    expect(resB.result.isError).toBe(true);
    expect(resB.result.structuredContent).toMatchObject({ code: "SETTLED_CONFIRMED", doNotRetry: true });
    expect(sends).toBe(1);
    expect(b.sessionSpentMicroUsdc).toBe(0n);
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 review of 05z (2026-12-16): failover and a failed arrival read", { timeout: 30_000 }, () => {
  it("(R1) the same call paid by another process, then two compactions while this call waited: refused as settled together, the fallback is not paid", async () => {
    const wal = newWal("r1-paid");
    const sends: Record<string, number> = {};
    const bArrived = deferred();
    const go = deferred();
    const b = client(wal, sends, { onArrival: () => bArrived.resolve(), lockGate: () => go.promise });
    const a = client(wal, sends);
    const failover = fetchWithSafeFailover({ safeFetch: b, candidates: [TARGET, FALLBACK], requestInit: { ...POST } });
    await bArrived.promise;
    expect((await a(TARGET, POST)).status).toBe(200);
    const c = new FileWriteAheadPaymentStore(wal);
    await c.compact();
    await c.compact();
    go.resolve();
    await expect(failover).rejects.toThrow(/settled \(SETTLED_CONFIRMED\) while this call was waiting/);
    expect(sends[TARGET]).toBe(1);
    expect(sends[FALLBACK] ?? 0).toBe(0);
  });

  it("(R1) two compactions while this call waited and nothing of the call left: WAL_COMPACTED_WHILE_WAITING, and failover stops (nothing paid anywhere)", async () => {
    const wal = newWal("r1-compacted");
    const sends: Record<string, number> = {};
    const bArrived = deferred();
    const go = deferred();
    const b = client(wal, sends, { onArrival: () => bArrived.resolve(), lockGate: () => go.promise });
    const failover = fetchWithSafeFailover({ safeFetch: b, candidates: [TARGET, FALLBACK], requestInit: { ...POST } });
    await bArrived.promise;
    const c = new FileWriteAheadPaymentStore(wal);
    await c.compact();
    await c.compact();
    go.resolve();
    await expect(failover).rejects.toMatchObject({ code: "WAL_COMPACTED_WHILE_WAITING" });
    expect(total(sends)).toBe(0);
  });

  // 05zzd (outside bundle 2, question 2 (b)): the first failed arrival read refuses a paid call; it is not read
  // again (a copy read again after the same call was settled meanwhile would let the call be signed as a new one).
  // 05zzk §2 (plan A): the failure is a value of the call; the unpaid request still goes (a free answer is
  // returned as is), and the call is refused once it is known to be paid, before anything is signed.
  it("(R2) the arrival read fails once: the unpaid request goes, then refused (WAL_LOCK_BUSY) before signing, not read again, nothing sent, failover stops", async () => {
    const wal = newWal("r2-once");
    const sends: Record<string, number> = {};
    const viewCount = { n: 0 };
    let requests = 0;
    const b = client(wal, sends, {
      failViews: 1,
      viewCount,
      beforeChallenge: async () => {
        requests += 1;
      },
    });
    clearSdkDiagnostics();
    await expect(fetchWithSafeFailover({ safeFetch: b, candidates: [TARGET, FALLBACK], requestInit: { ...POST } })).rejects.toMatchObject({
      code: "WAL_LOCK_BUSY",
    });
    expect(viewCount.n).toBe(1);
    expect(requests).toBe(1); // the target's unpaid request only; the fallback is never asked
    expect(total(sends)).toBe(0);
    expect(insertsIn(wal)).toEqual([]);
    // Both diagnostics are kept (05zzd 1).
    const events = getRecentSdkDiagnostics().map((d) => d.event);
    expect(events).toContain("wal_arrival_read_failed");
    expect(events).toContain("wal_lock_refused");
  });

  it("(R2) MCP paid tool: the arrival read fails once: refused, not read again, nothing sent, the budget untouched", async () => {
    const counter = { sends: 0 };
    const viewCount = { n: 0 };
    const wal = newWal("r2-mcp");
    const b = mcpBridgeOn(wal, { failViews: 1, viewCount }, counter);
    clearSdkDiagnostics();
    const res = await callTool(b);
    const events = getRecentSdkDiagnostics().map((d) => d.event);
    expect(events).toContain("wal_arrival_read_failed");
    expect(events).toContain("wal_lock_refused");
    expect(res.result.isError).toBe(true);
    expect(String(res.result.structuredContent.error)).toMatch(/could not be read when this call started/);
    expect(viewCount.n).toBe(1);
    expect(counter.sends).toBe(0);
    expect(b.sessionSpentMicroUsdc).toBe(0n);
    expect(insertsIn(wal)).toEqual([]);
  });

  // 05zzk §2 4: in safeFetch the refusal comes after the 402 and the local checks, before the Oracle: its fee is
  // never signed (nor is the Oracle even asked) for a call that is then refused.
  it("(R2-oracle) the target's arrival read fails: refused before the Oracle, whose fee is not signed", async () => {
    const wal = newWal("r2-oracle");
    let oracleAsked = 0;
    let signed = 0;
    const f = createSafeX402Fetch({
      foundryOrigin: "https://foundry.example.test",
      paidProbeThresholdUsd: 0, // the Oracle's paid probe would be called
      rpcUrls: [RPC],
      paymentAdapter: createBaseUsdcPaymentAdapter(THROWAWAY_KEY),
      attemptStore: wrapStore(wal, { failViews: 1 }),
      allowCustomAttemptStore: true, // build-25: this test's own store
      telemetry: { enabled: false },
      rawFetch: async (url, init) => {
        const u = String(url);
        if (u.startsWith(RPC)) throw new Error("no RPC in this test");
        if (new Headers(init?.headers).has("PAYMENT-SIGNATURE")) signed += 1;
        if (u.includes("/v1/oracle/")) {
          oracleAsked += 1;
          return challenge();
        }
        return challenge();
      },
    });
    await expect(f(TARGET, POST)).rejects.toMatchObject({ code: "WAL_LOCK_BUSY" });
    expect(oracleAsked).toBe(0);
    expect(signed).toBe(0);
    expect(insertsIn(wal)).toEqual([]);
  });

  // 05zzk §2 6 (P4): a free answer is not changed by a failed arrival read, and nothing is recorded as refused.
  it("(R2-free) SDK: the arrival read fails, the answer is free (200): returned as is, no wal_lock_refused", async () => {
    const wal = newWal("r2-free-sdk");
    const sends: Record<string, number> = {};
    const b = client(wal, sends, { failViews: 1, free: true });
    clearSdkDiagnostics();
    const res = await b(TARGET, POST);
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ free: true });
    const events = getRecentSdkDiagnostics().map((d) => d.event);
    expect(events).toContain("wal_arrival_read_failed");
    expect(events).not.toContain("wal_lock_refused");
    expect(total(sends)).toBe(0);
  });

  it("(R2-free) MCP: the arrival read fails, the tool needs no payment: its result as is, no wal_lock_refused", async () => {
    const counter = { sends: 0 };
    const b = mcpBridgeOn(newWal("r2-free-mcp"), { failViews: 1, free: true }, counter);
    clearSdkDiagnostics();
    const res = await callTool(b);
    expect(res.result.isError).toBeFalsy();
    expect(res.result.structuredContent).toEqual({ free: true });
    const events = getRecentSdkDiagnostics().map((d) => d.event);
    expect(events).toContain("wal_arrival_read_failed");
    expect(events).not.toContain("wal_lock_refused");
    expect(counter.sends).toBe(0);
  });

  // 05zzk §6: the third paid path, the MCP tool safe_x402_request, without and with the Oracle's paid check.
  it.each([
    ["without the Oracle", 1],
    ["with the Oracle's paid check", 0],
  ] as const)("(R2-safe) safe_x402_request %s: the arrival read fails: refused before signing, the Oracle not asked, nothing sent, the budget untouched", async (_n, skip) => {
    const counter = { sends: 0, oracle: 0 };
    const viewCount = { n: 0 };
    const wal = newWal(`r2-safe-${skip}`);
    const b = safeBridgeOn(wal, { failViews: 1, viewCount }, counter);
    clearSdkDiagnostics();
    const res = await callSafe(b, skip);
    expect(res.result.isError).toBe(true);
    expect(String(res.result.structuredContent.error)).toMatch(/could not be read when this call started/);
    expect(viewCount.n).toBe(1);
    expect(counter.oracle).toBe(0);
    expect(counter.sends).toBe(0);
    expect(b.sessionSpentMicroUsdc).toBe(0n);
    expect(insertsIn(wal)).toEqual([]);
    const events = getRecentSdkDiagnostics().map((d) => d.event);
    expect(events).toContain("wal_arrival_read_failed");
    expect(events).toContain("wal_lock_refused");
  });

  it("(R2-free) safe_x402_request: the arrival read fails, the target is free (200): its answer as is, no wal_lock_refused", async () => {
    const counter = { sends: 0, oracle: 0 };
    const b = safeBridgeOn(newWal("r2-safe-free"), { failViews: 1, free: true }, counter);
    clearSdkDiagnostics();
    const res = await callSafe(b, 0);
    expect(res.result.isError).toBeFalsy();
    expect(res.result.structuredContent).toMatchObject({ httpStatus: 200, data: { free: true } });
    const events = getRecentSdkDiagnostics().map((d) => d.event);
    expect(events).toContain("wal_arrival_read_failed");
    expect(events).not.toContain("wal_lock_refused");
    expect(counter.oracle + counter.sends).toBe(0);
  });

  it("(R2-corrupt) a damaged WAL line on the MCP paths (remote tool, safe_x402_request with the Oracle): WAL_UNREADABLE with the line, nothing signed", async () => {
    const wal = newWal("r2-corrupt-mcp");
    const text = `${JSON.stringify({ op: "insert", record: rec("ok") })}\n{"op":"insert","record":\n${JSON.stringify({ op: "insert", record: rec("ok2") })}\n`;
    writeFileSync(wal, text);
    const remote = { sends: 0 };
    const r1 = await callTool(mcpBridgeOn(wal, {}, remote));
    expect(r1.result.isError).toBe(true);
    expect(String(r1.result.structuredContent.error)).toMatch(/damaged \(Corrupted WAL entry at line 2/);
    expect(remote.sends).toBe(0);
    const safe = { sends: 0, oracle: 0 };
    const r2 = await callSafe(safeBridgeOn(wal, {}, safe), 0);
    expect(r2.result.isError).toBe(true);
    expect(String(r2.result.structuredContent.error)).toMatch(/damaged \(Corrupted WAL entry at line 2/);
    expect(safe.oracle + safe.sends).toBe(0);
    expect(readFileSync(wal, "utf8")).toBe(text); // the WAL as written, nothing added
  });

  // 05zzk P5: a damaged line is not a passing failure: WAL_UNREADABLE with the line number and the parse error as
  // cause, never "Try again". A free call still goes.
  it("(R2-corrupt) a damaged WAL line: a paid call is refused as WAL_UNREADABLE with the line and its cause; a free one goes", async () => {
    const wal = newWal("r2-corrupt");
    writeFileSync(wal, `${JSON.stringify({ op: "insert", record: rec("ok") })}\nnot json at all\n${JSON.stringify({ op: "insert", record: rec("ok2") })}\n`);
    const sends: Record<string, number> = {};
    const err = await client(wal, sends)(TARGET, POST).then(
      () => null,
      (e: unknown) => e as { code?: string; message?: string; cause?: unknown },
    );
    expect(err?.code).toBe("WAL_UNREADABLE");
    expect(String(err?.message)).toMatch(/Corrupted WAL entry at line 2/);
    expect(String(err?.message)).not.toMatch(/Try again/);
    expect((err?.cause as { message?: string } | undefined)?.message).toMatch(/Corrupted WAL entry at line 2/);
    expect(total(sends)).toBe(0);
    const free = await client(wal, sends, { free: true })(TARGET, POST);
    expect(free.status).toBe(200);
  });

  it("(R3) the WAL cannot be read inside the lock after another process paid the same call: WAL_UNREADABLE, and failover stops (the fallback is not paid)", async () => {
    const wal = newWal("r3");
    const sends: Record<string, number> = {};
    const bArrived = deferred();
    const go = deferred();
    // B's reads of the view: 1 = arrival (fine), 2 = the first look inside the lock (fails).
    const b = client(wal, sends, { failViewAt: 2, onArrival: () => bArrived.resolve(), lockGate: () => go.promise });
    const a = client(wal, sends);
    const failover = fetchWithSafeFailover({ safeFetch: b, candidates: [TARGET, FALLBACK], requestInit: { ...POST } });
    await bArrived.promise;
    expect((await a(TARGET, POST)).status).toBe(200);
    go.resolve();
    await expect(failover).rejects.toMatchObject({ code: "WAL_UNREADABLE" });
    expect(sends[TARGET]).toBe(1);
    expect(sends[FALLBACK] ?? 0).toBe(0);
  });

  it.each([["a string", "adapter refused"], ["undefined", undefined]])(
    "(R3b) the adapter refuses by throwing %s: not taken for an unreadable WAL, failover goes on as in 0.4.6",
    async (_name, thrown) => {
      const wal = newWal("r3b");
      const sends: Record<string, number> = {};
      const b = client(wal, sends, { refuseSignsWith: thrown });
      const res = await fetchWithSafeFailover({ safeFetch: b, candidates: [TARGET, FALLBACK], requestInit: { ...POST } });
      expect(res.selectedUrl).toBe(FALLBACK);
      expect(res.attempts[0]?.outcomeState).toBe("PRE_SIGN_FAILED");
      expect(sends[TARGET] ?? 0).toBe(0);
      expect(sends[FALLBACK]).toBe(1);
    },
  );

  it("(R2) the arrival read keeps failing: only the unpaid request goes, refused before signing (WAL_LOCK_BUSY), nothing sent", async () => {
    const wal = newWal("r2-always");
    const sends: Record<string, number> = {};
    let requests = 0;
    const b = client(wal, sends, {
      failViews: 3,
      beforeChallenge: async () => {
        requests += 1;
      },
    });
    await expect(b(TARGET, POST)).rejects.toMatchObject({ code: "WAL_LOCK_BUSY" });
    expect(requests).toBe(1);
    expect(total(sends)).toBe(0);
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 K4: a relative WAL path", { timeout: 30_000 }, () => {
  it("(K4) is fixed against the working folder when the store was made; a later chdir never moves the WAL", async () => {
    const dir1 = mkdtempSync(join(tmpdir(), "p02-s10-k4a-"));
    const dir2 = mkdtempSync(join(tmpdir(), "p02-s10-k4b-"));
    const orig = process.cwd();
    process.chdir(dir1);
    try {
      const s = new FileWriteAheadPaymentStore("rel-wal.jsonl");
      process.chdir(dir2);
      await s.recordSignedInFlight(rec("k4"));
      expect(existsSync(join(dir1, "rel-wal.jsonl"))).toBe(true);
      expect(existsSync(join(dir2, "rel-wal.jsonl"))).toBe(false);
      expect(existsSync(join(dir2, "rel-wal.jsonl.lock.d"))).toBe(false);
    } finally {
      process.chdir(orig);
    }
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 K5: a ticket placed over a changed basis", { timeout: 30_000 }, () => {
  it("(K5) removing it fails: no release marker is written, the call is refused, the new holder keeps the lock, the ticket is removed later", async () => {
    const wal = newWal("k5");
    writeFileSync(wal, "");
    const lockDir = `${realpathSync.native(wal)}.lock.d`;
    mkdirSync(lockDir);
    writeFileSync(join(lockDir, "g-1"), JSON.stringify({ v: 1, gen: 1, instanceId: FOREIGN_ID, pid: 1, platform: process.platform, acquiredAtMs: Date.now() }));
    writeFileSync(join(lockDir, `g-1.${FOREIGN_ID}.rel`), "");

    const p = fs.promises as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    const origWriteFile = p.writeFile!;
    const origUnlink = p.unlink!;
    const cHolding = deferred();
    const cGate = deferred();
    let cCtx: WalLockContext | null = null;
    let cRun: Promise<unknown> | null = null;
    let hooked = false;
    let failUnlink = true;
    p.writeFile = async function (this: unknown, ...args: unknown[]) {
      const path = String(args[0]);
      if (!hooked && path.startsWith(lockDir) && /[\\/]t-[0-9a-f]{32}-[0-9a-f]+$/.test(path)) {
        hooked = true;
        renameSync(lockDir, `${lockDir}.moved`); // the folder is replaced; C starts a new series and holds g-1
        cRun = withWalLock(wal, async (ctx) => {
          cCtx = ctx;
          cHolding.resolve();
          await cGate.promise;
        });
        await cHolding.promise;
      }
      return origWriteFile.apply(this, args);
    };
    p.unlink = async function (this: unknown, ...args: unknown[]) {
      if (failUnlink && /[\\/]g-2$/.test(String(args[0]))) throw Object.assign(new Error("EPERM: held open"), { code: "EPERM" });
      return origUnlink.apply(this, args);
    };
    syncBuiltinESMExports();
    try {
      let bRan = false;
      const t0 = Date.now();
      await expect(
        withWalLock(
          wal,
          async () => {
            bRan = true;
          },
          { diskWaitMs: 10_000 },
        ),
      ).rejects.toMatchObject({ code: "WAL_LOCK_BUSY" });
      expect(Date.now() - t0).toBeLessThan(5_000); // refused after a few tries, not at the end of the wait
      expect(bRan).toBe(false);
      expect(readdirSync(lockDir).filter((n) => n.startsWith("g-2."))).toEqual([]); // never a release marker
      // While the stranded g-2 is on top, C reads its lock as lost (it writes nothing more: the safe side) and
      // everyone else waits for g-2, a ticket of this live process.
      expect(await (cCtx as WalLockContext | null)!.isHeld()).toBe(false);
      failUnlink = false;
      for (let i = 0; i < 40 && readdirSync(lockDir).includes("g-2"); i++) await sleep(100);
      expect(readdirSync(lockDir)).not.toContain("g-2"); // taken away in the background
      expect(readdirSync(lockDir).filter((n) => n.startsWith("g-2."))).toEqual([]);
      expect(await (cCtx as WalLockContext | null)!.isHeld()).toBe(true); // C holds again
      cGate.resolve();
      await cRun;
      expect(await withWalLock(wal, async () => "next")).toBe("next");
    } finally {
      p.writeFile = origWriteFile;
      p.unlink = origUnlink;
      syncBuiltinESMExports();
      cGate.resolve();
    }
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 K6: a live ticket below a dead top ticket", { timeout: 30_000 }, () => {
  it("(K6) 05x 5B: a placer died after putting its ticket over a live holder; the next call waits for the live one and is refused", async () => {
    expect(existsSync(join(DIST, "walLock.js")), "run `npm run build:sdk` first").toBe(true);
    const wal = newWal("k6");
    const heldFile = `${wal}.held`;
    const holder = spawn(process.execPath, [HOLD, DIST, wal, heldFile], { stdio: "ignore" });
    children.push(holder);
    for (let i = 0; i < 300 && !existsSync(heldFile); i++) await sleep(50);
    const { gen } = JSON.parse(readFileSync(heldFile, "utf8")) as { gen: number };
    const lockDir = `${realpathSync.native(wal)}.lock.d`;
    const live = JSON.parse(readFileSync(join(lockDir, `g-${gen}`), "utf8")) as Record<string, unknown>;
    // The dead placer's ticket, one above: a real ticket of this machine with another instance and a dead pid.
    writeFileSync(
      join(lockDir, `g-${gen + 1}`),
      JSON.stringify({ ...live, gen: gen + 1, instanceId: FOREIGN_ID, pid: await deadPid(), pipe: `\\\\.\\pipe\\foundry-x402-${FOREIGN_ID}` }),
    );
    let ran = false;
    await expect(
      withWalLock(
        wal,
        async () => {
          ran = true;
        },
        { diskWaitMs: 1_000 },
      ),
    ).rejects.toMatchObject({ code: "WAL_LOCK_BUSY" });
    expect(ran).toBe(false);
    holder.kill("SIGKILL");
    await new Promise((r) => (holder.exitCode !== null ? r(null) : holder.once("exit", r)));
    expect(await withWalLock(wal, async () => "after", { diskWaitMs: 5_000 })).toBe("after"); // both dead now
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 K7: the WAL is the file the lock was taken on", { timeout: 30_000 }, () => {
  it("(K7) another file renamed over the WAL while the lock is held: WAL_LOCK_LOST, nothing written to either", async () => {
    const wal = newWal("k7-replaced");
    const s = new FileWriteAheadPaymentStore(wal);
    await s.recordSignedInFlight(rec("before"));
    const other = join(dirname(wal), "other.jsonl");
    writeFileSync(other, "");
    await expect(
      s.withPaymentLock(async () => {
        renameSync(other, wal);
        await s.recordSignedInFlight(rec("k7"));
      }),
    ).rejects.toMatchObject({ code: "WAL_LOCK_LOST" });
    expect(readFileSync(wal, "utf8")).toBe("");
  });

  it("(K7) the WAL removed while the lock is held: WAL_LOCK_LOST, no new WAL is created", async () => {
    const wal = newWal("k7-removed");
    const s = new FileWriteAheadPaymentStore(wal);
    await s.recordSignedInFlight(rec("before"));
    await expect(
      s.withPaymentLock(async () => {
        unlinkSync(wal);
        await s.recordSignedInFlight(rec("k7b"));
      }),
    ).rejects.toMatchObject({ code: "WAL_LOCK_LOST" });
    expect(existsSync(wal)).toBe(false);
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 K9: a lock folder that cannot be written", { timeout: 30_000 }, () => {
  it.each(["ENOSPC", "EACCES", "EROFS"])("(K9) %s on the ticket write refuses at once (WAL_LOCK_DIR_UNWRITABLE), not after the wait", async (code) => {
    const wal = newWal(`k9-${code}`);
    writeFileSync(wal, "");
    const lockDir = `${realpathSync.native(wal)}.lock.d`;
    const p = fs.promises as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    const origWriteFile = p.writeFile!;
    const origOpen = p.open!;
    const inLockDir = (x: unknown) => String(x).startsWith(lockDir);
    p.writeFile = async function (this: unknown, ...args: unknown[]) {
      if (inLockDir(args[0])) throw Object.assign(new Error(`${code}: test`), { code });
      return origWriteFile.apply(this, args);
    };
    p.open = async function (this: unknown, ...args: unknown[]) {
      if (inLockDir(args[0])) throw Object.assign(new Error(`${code}: test`), { code });
      return origOpen.apply(this, args);
    };
    syncBuiltinESMExports();
    try {
      const t0 = Date.now();
      await expect(withWalLock(wal, async () => "x", { diskWaitMs: 5_000 })).rejects.toMatchObject({ code: "WAL_LOCK_DIR_UNWRITABLE" });
      expect(Date.now() - t0).toBeLessThan(2_000);
    } finally {
      p.writeFile = origWriteFile;
      p.open = origOpen;
      syncBuiltinESMExports();
    }
  });
});

// ---------------------------------------------------------------------------------------------------------
// 05ze (2026-12-16) decisions 1 and 3
function mcpBridgeOn(wal: string, hooks: Hooks, counter: { sends: number }) {
  const challengeB64 = btoa(
    JSON.stringify({
      x402Version: 2,
      accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"55".repeat(20)}`, amount: "500" }],
    }),
  );
  return new FoundryLocalMcpBridge({
    privateKeyHex: THROWAWAY_KEY,
    foundryOrigin: "https://foundry.example.test",
    attemptStore: wrapStore(wal, hooks),
    allowCustomAttemptStore: true, // build-25: this test's own store
    rpcUrls: [RPC],
    dnsLookup: async () => ["93.184.216.34"],
    rawFetch: async (input, init) => {
      if (String(input).startsWith(RPC)) throw new Error("no RPC in this test");
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
        if (hooks.free) return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: { content: [{ type: "text", text: "{}" }], structuredContent: { free: true } } });
        return Response.json({
          jsonrpc: "2.0",
          id: body.id ?? 1,
          result: { isError: true, structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: challengeB64 } },
        });
      }
      counter.sends += 1;
      return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: { content: [{ type: "text", text: "{}" }], structuredContent: { ok: true } } });
    },
  });
}
const callTool = (bridge: FoundryLocalMcpBridge) =>
  bridge.handleRpcMessage({ jsonrpc: "2.0", id: 5, method: "tools/call", params: { name: "same_tool", arguments: { q: 1 } } }) as Promise<{
    result: { isError?: boolean; structuredContent: Record<string, unknown> };
  }>;
/** The MCP tool safe_x402_request on a store of `wal` (05zzk §6): TARGET answers 402 (or, `free`, 200); the Oracle 402. */
function safeBridgeOn(wal: string, hooks: Hooks, counter: { sends: number; oracle: number }) {
  return new FoundryLocalMcpBridge({
    privateKeyHex: THROWAWAY_KEY,
    foundryOrigin: "https://foundry.example.test",
    attemptStore: wrapStore(wal, hooks),
    allowCustomAttemptStore: true, // build-25: this test's own store
    rpcUrls: [RPC],
    dnsLookup: async () => ["93.184.216.34"],
    rawFetch: async (input, init) => {
      const u = String(input);
      if (u.startsWith(RPC)) throw new Error("no RPC in this test");
      const paid = new Headers(init?.headers).has("PAYMENT-SIGNATURE");
      if (u.includes("/v1/oracle/x402-counterparty")) {
        counter.oracle += 1;
        return challenge();
      }
      if (!paid) return hooks.free ? Response.json({ free: true }) : challenge();
      counter.sends += 1;
      return Response.json({ ok: true });
    },
  });
}
const callSafe = (bridge: FoundryLocalMcpBridge, skipOracleBelowUsd: number) =>
  bridge.handleRpcMessage({
    jsonrpc: "2.0",
    id: 7,
    method: "tools/call",
    params: { name: "safe_x402_request", arguments: { url: TARGET, method: "POST", body: { q: 7 }, skipOracleForMicroUsdBelow: skipOracleBelowUsd } },
  }) as Promise<{ result: { isError?: boolean; structuredContent: Record<string, unknown> } }>;
const insertsIn = (wal: string) =>
  existsSync(wal) ? readFileSync(wal, "utf8").split("\n").filter((l) => l.includes('"op":"insert"')) : [];

describe("P0-2 05ze decision 1: a shared store without walView refuses paid calls", { timeout: 30_000 }, () => {
  it("(D1) SDK: refused before signing with WAL_STORE_WITHOUT_VIEW and the fix in one sentence; nothing sent, nothing written", async () => {
    const wal = newWal("d1-sdk");
    const sends: Record<string, number> = {};
    const f = client(wal, sends, { noView: true });
    const err = await f(TARGET, POST).then(
      () => null,
      (e: unknown) => e as { code?: string; message?: string },
    );
    expect(err?.code).toBe("WAL_STORE_WITHOUT_VIEW");
    expect(String(err?.message)).toMatch(/pass walView through the wrapper/);
    expect(total(sends)).toBe(0);
    expect(insertsIn(wal)).toEqual([]);
  });

  it("(D1) failover stops too: the fallback has the same store", async () => {
    const wal = newWal("d1-fo");
    const sends: Record<string, number> = {};
    const f = client(wal, sends, { noView: true });
    await expect(fetchWithSafeFailover({ safeFetch: f, candidates: [TARGET, FALLBACK], requestInit: { ...POST } })).rejects.toMatchObject({
      code: "WAL_STORE_WITHOUT_VIEW",
    });
    expect(total(sends)).toBe(0);
  });

  it("(D1) MCP paid tool: refused, nothing sent, the budget untouched", async () => {
    const counter = { sends: 0 };
    const b = mcpBridgeOn(newWal("d1-mcp"), { noView: true }, counter);
    const res = await callTool(b);
    expect(res.result.isError).toBe(true);
    expect(JSON.stringify(res.result.structuredContent)).toMatch(/walView/);
    expect(counter.sends).toBe(0);
    expect(b.sessionSpentMicroUsdc).toBe(0n);
  });

  it("(D1) with walView passed through, the same wrapper pays", async () => {
    const wal = newWal("d1-ok");
    const sends: Record<string, number> = {};
    expect((await client(wal, sends, {})(TARGET, POST)).status).toBe(200);
    expect(total(sends)).toBe(1);
  });
});

describe("P0-2 05ze: the arrival copy does not wait in the store's op queue", { timeout: 30_000 }, () => {
  it("(Q1) while a slow write of another call of the same process is in the store's op queue (slow disk, AV), walView outside the lock returns at once", async () => {
    const wal = newWal("q1");
    const store = new FileWriteAheadPaymentStore(wal);
    await store.recordSignedInFlight(rec("seen"));
    // A write inside the store's op queue that takes long (as the stress preload's 500 ms SETTLED writes did:
    // four in a row kept a call's arrival read waiting 2 s, 04-build-11 section 2).
    const slow = deferred();
    const queued = (store as unknown as { enqueueOp: (fn: () => Promise<void>) => Promise<void> }).enqueueOp(() => slow.promise);
    await sleep(20);
    const t0 = Date.now();
    const view = await Promise.race([store.walView(), sleep(1500).then(() => null)]);
    const tookMs = Date.now() - t0;
    slow.resolve();
    await queued;
    expect(view, "walView waited behind the slow write in the queue").not.toBeNull();
    expect(tookMs).toBeLessThan(1000);
    expect(view!.records.map((r) => r.attemptId)).toEqual(["seen"]);
  });

  // 05zx: after B1, Q1 runs the path without awaits. The path that waits keeps 05ze's rule too (not in the queue
  // outside this WAL's lock): it is taken before the store's preload is done, and when the chain holds a lock,
  // as here, another WAL's.
  it("(Q1b) the same, on the path that waits: the call's chain holds another WAL's lock", async () => {
    const wal = newWal("q1b");
    const other = newWal("q1b-other");
    const store = new FileWriteAheadPaymentStore(wal);
    await store.recordSignedInFlight(rec("seen"));
    const slow = deferred();
    const queued = (store as unknown as { enqueueOp: (fn: () => Promise<void>) => Promise<void> }).enqueueOp(() => slow.promise);
    await sleep(20);
    const { view, tookMs } = await withWalLock(other, async () => {
      const t0 = Date.now();
      const v = await Promise.race([store.walView(), sleep(1500).then(() => null)]);
      return { view: v, tookMs: Date.now() - t0 };
    });
    slow.resolve();
    await queued;
    expect(view, "walView waited behind the slow write in the queue").not.toBeNull();
    expect(tookMs).toBeLessThan(1000);
    expect(view!.records.map((r) => r.attemptId)).toEqual(["seen"]);
  });

  // 05zzd (outside bundle 2, question 1): Q2 is judged, at the two outer entries of a paid call: the MCP bridge's
  // paid tool call (handleRpcMessage -> handleRemoteFoundryToolCall) and safeX402Fetch. Each is called WITHOUT
  // await; in that same tick the first readFile issued must be the WAL's, by its absolute path. Then the arrival
  // copy (walView's result) must be that one read's bytes: no second readFile of the WAL before walView settles,
  // and its records are those of the bytes read. (Before the store's preload is done the call takes the path
  // that waits: Q1b.)
  // 05zzk P1: the MCP tool safe_x402_request takes its copy at its head, before its DNS check, and its safe fetch
  // uses it (no second read): it is in Q2 now (it was a known exception, 05zzd).
  // 05zzk P2: `cold`: the store is made in the same tick as the call (no warm-up, no preload done): the read must
  // still be issued in that tick (the store gets ready synchronously with process.getBuiltinModule).

  const q2Probe = async (
    label: string,
    wal: string,
    build: () => { store: FileWriteAheadPaymentStore; start: () => Promise<unknown> },
    cold = false,
  ) => {
    await new FileWriteAheadPaymentStore(wal).recordSignedInFlight(rec("seen"));
    let built = cold ? undefined : build();
    if (built) await built.store.walView(); // warm: the store's preload is done by now
    const norm = (p: string) => {
      let x = p;
      try {
        x = realpathSync.native(p);
      } catch {
        // not there: compare as given
      }
      return process.platform === "win32" ? x.toLowerCase() : x;
    };
    const isWal = (p: string) => norm(p) === norm(wal);
    const reads: { path: string; bytes?: string }[] = [];
    const origRead = fs.promises.readFile;
    fs.promises.readFile = function (this: unknown, p: unknown, ...rest: unknown[]) {
      const out = (origRead as (...a: unknown[]) => Promise<unknown>).call(this, p, ...rest);
      const r: { path: string; bytes?: string } = { path: String(p) };
      reads.push(r);
      out.then(
        (b) => (r.bytes = String(b)),
        () => {},
      );
      return out;
    } as typeof origRead;
    syncBuiltinESMExports();
    // The arrival copy: walView's own promise, taken without adding any await.
    built ??= build(); // cold: made here, in the tick of the call
    const { store, start } = built;
    let viewP: Promise<PaymentWalView> | undefined;
    const origView = store.walView;
    store.walView = function (this: FileWriteAheadPaymentStore) {
      const p = origView.call(this);
      viewP ??= p;
      return p;
    };
    let pending: Promise<unknown> | undefined;
    let first: { path: string } | undefined;
    let walReadsAtView = -1;
    let view: PaymentWalView | undefined;
    try {
      pending = start();
      first = reads[0] ? { path: reads[0].path } : undefined;
      if (viewP) {
        viewP.then(
          () => (walReadsAtView = reads.filter((r) => isWal(r.path)).length),
          () => {},
        );
        view = await viewP.catch(() => undefined);
      }
    } finally {
      fs.promises.readFile = origRead;
      syncBuiltinESMExports();
      delete (store as { walView?: unknown }).walView; // back to the class's method
    }
    await pending?.catch(() => undefined);
    const firstRead = reads[0];
    const sameTick = !!first && isWal(first.path) && isAbsolute(first.path);
    const idsRead = (firstRead?.bytes ?? "")
      .split("\n")
      .filter((l) => l.includes('"op":"insert"'))
      .map((l) => JSON.parse(l).record.attemptId as string);
    console.log(
      `P02Q2 ${label} sameTick=${sameTick} firstRead=${first ? JSON.stringify(first.path) : "none"} walReadsAtView=${walReadsAtView} viewIds=${JSON.stringify(view?.records.map((r) => r.attemptId))}`,
    );
    expect(first, `${label}: no readFile was issued in the tick the call was made`).toBeDefined();
    expect(isWal(first!.path), `${label}: the first readFile of the call's tick was not the WAL (${first!.path})`).toBe(true);
    expect(isAbsolute(first!.path), `${label}: the WAL was read by a relative path`).toBe(true);
    expect(walReadsAtView, `${label}: the WAL was read more than once before the arrival copy was taken`).toBe(1);
    expect(view?.records.map((r) => r.attemptId), `${label}: the arrival copy is not the bytes of its one read`).toEqual(idsRead);
    expect(idsRead).toEqual(["seen"]);
  };

  /** A bridge on a new store of `wal`: Foundry's paid tools ask for 500 micro-USDC; any other URL answers 402. */
  const q2Bridge = (wal: string) => {
    const store = new FileWriteAheadPaymentStore(wal);
    const challengeB64 = btoa(
      JSON.stringify({
        x402Version: 2,
        accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"55".repeat(20)}`, amount: "500" }],
      }),
    );
    const bridge = new FoundryLocalMcpBridge({
      privateKeyHex: THROWAWAY_KEY,
      foundryOrigin: "https://foundry.example.test",
      attemptStore: store,
      rpcUrls: [RPC],
      dnsLookup: async () => {
        await sleep(5); // a DNS answer takes time: the copy must not be taken after it (05zzk P1)
        return ["93.184.216.34"];
      },
      rawFetch: async (input, init) => {
        const u = String(input);
        if (u.startsWith(RPC)) throw new Error("no RPC in this test");
        if (!u.startsWith("https://foundry.example.test")) {
          return new Headers(init?.headers).has("PAYMENT-SIGNATURE") ? Response.json({ ok: true }) : challenge();
        }
        const body = JSON.parse(String(init?.body ?? "{}"));
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
          return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: { isError: true, structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: challengeB64 } } });
        }
        return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: { content: [{ type: "text", text: "{}" }], structuredContent: { ok: true } } });
      },
    });
    return { store, bridge };
  };
  const q2Sdk = (wal: string) => {
    const store = new FileWriteAheadPaymentStore(wal);
    const f = createSafeX402Fetch({
      foundryOrigin: "https://foundry.example.test",
      policy: "canary-observe-only",
      paidProbeThresholdUsd: 999, // no oracle call
      rpcUrls: [RPC],
      paymentAdapter: createBaseUsdcPaymentAdapter(THROWAWAY_KEY),
      attemptStore: store,
      telemetry: { enabled: false },
      rawFetch: async (url, init) => {
        if (String(url).startsWith(RPC)) throw new Error("no RPC in this test");
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) return challenge();
        return Response.json({ ok: true });
      },
    });
    return { store, start: () => f(TARGET, POST) };
  };
  const mcpTool = (wal: string) => {
    const { store, bridge } = q2Bridge(wal);
    return { store, start: () => bridge.handleRpcMessage({ jsonrpc: "2.0", id: 9, method: "tools/call", params: { name: "q2_tool", arguments: { q: 2 } } }) };
  };
  const safeRequest = (wal: string) => {
    const { store, bridge } = q2Bridge(wal);
    return {
      store,
      start: () =>
        bridge.handleRpcMessage({ jsonrpc: "2.0", id: 10, method: "tools/call", params: { name: "safe_x402_request", arguments: { url: TARGET, method: "POST", body: { q: 3 }, skipOracleForMicroUsdBelow: 1 } } }),
    };
  };

  it.each([
    ["MCP paid tool", "mcp", mcpTool],
    ["safeX402Fetch", "sdk", q2Sdk],
    ["MCP safe_x402_request (05zzk P1: before its DNS check)", "safe", safeRequest],
  ] as const)("(Q2) %s: called without await, its tick issues the WAL's readFile by its absolute path, and the arrival copy is that one read", async (_n, label, make) => {
    const wal = newWal(`q2-${label}`);
    await q2Probe(label, wal, () => make(wal));
  });

  it.each([
    ["MCP paid tool", "mcp-cold", mcpTool],
    ["safeX402Fetch", "sdk-cold", q2Sdk],
    ["MCP safe_x402_request", "safe-cold", safeRequest],
  ] as const)("(Q2-cold, 05zzk P2) %s: the store made in the same tick as the call: the read is still issued in that tick", async (_n, label, make) => {
    const wal = newWal(`q2-${label}`);
    await q2Probe(label, wal, () => make(wal), true);
  });

  // 05zzk P1: the copy taken at safe_x402_request's head is the call's only copy: its safe fetch does not read the
  // WAL again outside the lock (it is handed the copy inside the package), and the call is paid once.
  it("(P1) safe_x402_request: one arrival read outside the lock, taken before the DNS answer; the call is paid once", async () => {
    const wal = newWal("p1-once");
    const { store, bridge } = q2Bridge(wal);
    await store.walView();
    const outside: string[] = [];
    const origView = store.walView;
    store.walView = function (this: FileWriteAheadPaymentStore) {
      const p = origView.call(this);
      void currentWalLock(wal).then((held) => {
        if (!held) outside.push("read");
      });
      return p;
    };
    const res = (await bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 11,
      method: "tools/call",
      params: { name: "safe_x402_request", arguments: { url: TARGET, method: "POST", body: { q: 4 }, skipOracleForMicroUsdBelow: 1 } },
    })) as { result: { isError?: boolean; structuredContent: Record<string, unknown> } };
    delete (store as { walView?: unknown }).walView;
    expect(res.result.isError, JSON.stringify(res.result.structuredContent)).toBeFalsy();
    expect(res.result.structuredContent.httpStatus).toBe(200);
    expect(outside).toEqual(["read"]);
    expect(insertsIn(wal)).toHaveLength(1);
  });

  // 05zzk P2: where the store cannot be made ready at once (no process.getBuiltinModule; here hidden while the
  // store is made), an arrival copy that could not be read at the call's start is never taken later: a paid call
  // is refused (WAL_LOCK_BUSY), a free one goes on.
  it("(P2-late) the store is not ready when the call starts: the paid call is refused, nothing sent; a free call goes on", async () => {
    const wal = newWal("p2-late");
    const hide = () => {
      const p = process as { getBuiltinModule?: unknown };
      const saved = p.getBuiltinModule;
      p.getBuiltinModule = undefined;
      return () => {
        p.getBuiltinModule = saved;
      };
    };
    const make = (free: boolean) => {
      const sends: Record<string, number> = {};
      const restore = hide();
      let store: FileWriteAheadPaymentStore;
      try {
        store = new FileWriteAheadPaymentStore(wal);
      } finally {
        restore();
      }
      const f = createSafeX402Fetch({
        foundryOrigin: "https://foundry.example.test",
        policy: "canary-observe-only",
        paidProbeThresholdUsd: 999,
        rpcUrls: [RPC],
        paymentAdapter: createBaseUsdcPaymentAdapter(THROWAWAY_KEY),
        attemptStore: store,
        telemetry: { enabled: false },
        rawFetch: async (url, init) => {
          const u = String(url);
          if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) return free ? Response.json({ free: true }) : challenge();
          sends[u] = (sends[u] ?? 0) + 1;
          return Response.json({ ok: true });
        },
      });
      return { f, sends };
    };
    const paid = make(false);
    await expect(paid.f(TARGET, POST)).rejects.toMatchObject({ code: "WAL_LOCK_BUSY" });
    expect(total(paid.sends)).toBe(0);
    expect(insertsIn(wal)).toEqual([]);
    const freeCall = make(true);
    expect((await freeCall.f(TARGET, POST)).status).toBe(200);
  });

  // 05zzr 2 (05zzq §2): a process with no getBuiltinModule at all (Node 20.0-20.15; engines ">=20.0.0") is never left
  // refusing: once the store's preload is done, a paid call on each entry is paid once. In a child process, so that
  // the SDK's modules are loaded by the asynchronous path only (this test process has them loaded already).
  it("(P2-after-preload, 05zzr) no getBuiltinModule in the process: after the preload, a paid call on each entry is paid once, never WAL_LOCK_BUSY", async () => {
    const work = mkdtempSync(join(tmpdir(), "p02-s10-nbg-"));
    const child = spawn(process.execPath, [join(HERE, "p02Clock", "no-builtin-getter.mjs"), DIST, work], { stdio: ["ignore", "pipe", "pipe"] });
    children.push(child);
    let stdout = "";
    let stderr = "";
    child.stdout!.on("data", (d) => (stdout += d));
    child.stderr!.on("data", (d) => (stderr += d));
    const code = await new Promise<number | null>((r) => child.once("exit", r));
    expect(code, stderr).toBe(0);
    const out = JSON.parse(stdout.trim().split("\n").pop()!);
    console.log(`P02NBG ${JSON.stringify(out)}`);
    expect(out.getter).toBe("none");
    expect(out.paths.sdk).toEqual({ status: 200, sends: 1, inserts: 1 });
    expect(out.paths.mcp).toMatchObject({ isError: false, sends: 1, inserts: 1 });
    expect(out.paths.safe).toMatchObject({ isError: false, httpStatus: 200, sends: 1, inserts: 1 });
    expect(JSON.stringify(out)).not.toMatch(/WAL_LOCK_BUSY|could not be read when this call started/);
  });
});

describe("P0-2 05ze decision 3: a signed payment that was not sent gives its debit back, whatever stopped it", { timeout: 30_000 }, () => {
  it("(D3) MCP paid tool: the attempt write fails with ENOSPC after signing -> nothing sent, the budget back to 0", async () => {
    const counter = { sends: 0 };
    const b = mcpBridgeOn(newWal("d3-mcp"), { recordFails: true }, counter);
    const res = await callTool(b);
    expect(res.result.isError).toBe(true);
    expect(JSON.stringify(res.result.structuredContent)).toMatch(/ENOSPC/);
    expect(counter.sends).toBe(0);
    expect(b.sessionSpentMicroUsdc).toBe(0n);
  });
});
