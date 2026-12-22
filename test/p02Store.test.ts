/**
 * P0-2 stage 3: patches, reconciliation, compaction and orphan patches on a WAL shared by processes.
 * Letters follow 03-design.md section 8: (h) (h2) (i) (k) (l) (m) (n2) (n3) (g).
 * No outside network: every RPC and payee is a function in this file; real children use 127.0.0.1 nowhere.
 */
import { execFileSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { appendFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import {
  FileWriteAheadPaymentStore,
  FoundryLocalMcpBridge,
  OFFICIAL_BASE_USDC,
  X402OutcomeUnknownError,
  clearSdkDiagnostics,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  getRecentSdkDiagnostics,
  type PaymentAttemptRecord,
} from "../packages/x402-safe-fetch/src/index.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const REPO = join(HERE, "..");
const PKG = join(REPO, "packages", "x402-safe-fetch");
const STORE_CHILD = join(HERE, "p02Store", "child.mjs");
const RENAME_FAIL = join(HERE, "p02Store", "rename-fail-preload.mjs");
const COUNT_SPAWN = join(HERE, "p02Store", "count-spawn-preload.mjs");
const LOCK_CHILD = join(HERE, "walLock", "child.mjs");
const HOLD_OPEN_PS1 = join(HERE, "p02Store", "hold-open.ps1");
// (l) reads across with 0.4.6 as published. `packages/x402-safe-fetch/dist` is not in git and `npm test`
// rebuilds it from this branch, so 0.4.6 is built here from its own commit (the v0.4.6 version bump).
const REV_046 = process.env.P02_046_REV ?? "6a39f9ba412e4342918853b852e3983b8aa222e7";
// A shallow clone (the main CI checks out depth 1) does not have that commit: (l) is then skipped, unless
// P02_REQUIRE_046=1 (the P0-2 workflow sets it and checks out the full history), where it must run.
const HAS_046 = spawnSync("git", ["-C", REPO, "cat-file", "-e", `${REV_046}^{commit}`]).status === 0;
const RUN_046 = HAS_046 || process.env.P02_REQUIRE_046 === "1";
const THROWAWAY_KEY = `0x${"88".repeat(32)}`;
const TARGET = "https://api.example.test/paid";
const RPC = "https://rpc.example.test";
const AUTH_STATE_SELECTOR = "0xe94a0102"; // authorizationState(address,bytes32)

let BUILD = "";
let DIST_046 = "";
const children: ChildProcess[] = [];

const tsc = (project: string, outDir: string) => {
  execFileSync(process.execPath, [join(REPO, "node_modules", "typescript", "bin", "tsc"), "-p", project, "--outDir", outDir]);
  writeFileSync(join(outDir, "package.json"), JSON.stringify({ type: "module" }));
};

/** Builds the SDK of commit REV_046 (its src and tsconfig, read with git) into `<root>/build046`. */
function build046(root: string): string {
  const git = (...args: string[]) => execFileSync("git", ["-C", REPO, ...args]);
  const files = git("ls-tree", "-r", "--name-only", REV_046, "packages/x402-safe-fetch/src")
    .toString("utf8")
    .split(/\r?\n/)
    .filter(Boolean);
  for (const f of [...files, "packages/x402-safe-fetch/tsconfig.build.json"]) {
    const out = join(root, "src046", f);
    mkdirSync(dirname(out), { recursive: true });
    writeFileSync(out, git("show", `${REV_046}:${f}`));
  }
  const outDir = join(root, "build046");
  tsc(join(root, "src046", "packages", "x402-safe-fetch", "tsconfig.build.json"), outDir);
  return outDir;
}

beforeAll(() => {
  // Inside the repo's node_modules (ignored by git) so that the builds resolve @noble/* like the package does.
  const root = mkdtempSync(join(REPO, "node_modules", ".p02-store-build-"));
  BUILD = join(root, "build");
  tsc(join(PKG, "tsconfig.build.json"), BUILD);
}, 120_000);
afterEach(() => {
  for (const c of children.splice(0)) if (c.exitCode === null) c.kill("SIGKILL");
});
afterAll(() => {
  for (const c of children.splice(0)) if (c.exitCode === null) c.kill("SIGKILL");
  if (BUILD) rmSync(dirname(BUILD), { recursive: true, force: true }); // only the build this file made
});

const newWal = (name: string) => join(mkdtempSync(join(tmpdir(), `p02-store-${name}-`)), "wal.jsonl");
const nowSec = () => Math.floor(Date.now() / 1000);
const iso = (ms = Date.now()) => new Date(ms).toISOString();

function rec(id: string, over: Partial<PaymentAttemptRecord> = {}): PaymentAttemptRecord {
  return {
    attemptId: id,
    requestDigest: `digest-${id}`,
    targetUrl: TARGET,
    method: "POST",
    authorizer: `0x${"12".repeat(20)}`,
    payTo: `0x${"11".repeat(20)}`,
    asset: OFFICIAL_BASE_USDC,
    amountAtomic: "2000",
    nonce: `0x${id.padStart(64, "0").replace(/[^0-9a-f]/gi, "a")}`,
    validBefore: String(nowSec() + 300), // PaymentAttemptRecord.validBefore is a string (seconds)
    state: "SIGNED_IN_FLIGHT",
    createdAtUtc: iso(),
    updatedAtUtc: iso(),
    ...over,
  };
}

/** A fake Base RPC: fresh block at `now`; `authorizationState` from `used()`. `onAuthState` runs before it answers. */
function fakeRpc(opts: { used?: () => boolean; onAuthState?: () => Promise<void> } = {}) {
  const calls: string[] = [];
  const handle = async (init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    calls.push(body.method);
    if (body.method === "eth_getBlockByNumber") {
      return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: { number: "0x100", timestamp: `0x${nowSec().toString(16)}`, hash: `0x${"ab".repeat(32)}` } });
    }
    const data = String(body.params?.[0]?.data ?? "");
    if (!data.startsWith(AUTH_STATE_SELECTOR)) {
      return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: `0x${"0".repeat(64)}` }); // balanceOf etc.: 0
    }
    await opts.onAuthState?.();
    return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: `0x${"0".repeat(63)}${opts.used?.() ? "1" : "0"}` });
  };
  return { calls, handle };
}

function challenge(amount = "2000") {
  const payload = { x402Version: 2, accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"11".repeat(20)}`, amount }] };
  return new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": btoa(JSON.stringify(payload)) } });
}

/** A paying client on `wal`. `paid()` decides the payee's answer to a signed request. */
function client(
  wal: string,
  opts: {
    rpc?: ReturnType<typeof fakeRpc>;
    paid?: (url: string) => Promise<Response>;
    lockWaitMs?: number;
    /** Signing delay chosen from the challenge (the adapter is not told the URL). */
    signDelayMs?: (challengeJson: string) => number;
    amountFor?: (url: string) => string;
  } = {},
) {
  const counters = { sends: 0 };
  const store = new FileWriteAheadPaymentStore(wal, opts.lockWaitMs === undefined ? undefined : { lockWaitMs: opts.lockWaitMs });
  const base = createBaseUsdcPaymentAdapter(THROWAWAY_KEY);
  const paymentAdapter = opts.signDelayMs
    ? {
        ...base,
        createPaymentHeaders: async (...args: Parameters<typeof base.createPaymentHeaders>) => {
          const delay = opts.signDelayMs!(JSON.stringify(args[1], (_k, v) => (typeof v === "bigint" ? v.toString() : v)));
          if (delay > 0) await new Promise((r) => setTimeout(r, delay));
          return base.createPaymentHeaders(...args);
        },
      }
    : base;
  const fetch = createSafeX402Fetch({
    foundryOrigin: "https://foundry.example.test",
    policy: "canary-observe-only",
    paidProbeThresholdUsd: 999,
    rpcUrls: [RPC],
    paymentAdapter,
    attemptStore: store,
    telemetry: { enabled: false },
    rawFetch: async (url, init) => {
      if (String(url).startsWith(RPC)) {
        if (!opts.rpc) throw new Error("no RPC in this test");
        return opts.rpc.handle(init);
      }
      if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) return challenge(opts.amountFor?.(String(url)));
      counters.sends += 1;
      return opts.paid ? opts.paid(String(url)) : Response.json({ ok: true });
    },
  });
  return { store, fetch, counters };
}

const pay = (c: ReturnType<typeof client>, url = TARGET) => c.fetch(url, { method: "POST", body: "{}" });

/** Lines of the WAL as objects. */
const walLines = (wal: string) =>
  readFileSync(wal, "utf8")
    .split("\n")
    .filter((l) => l.trim())
    .map((l) => JSON.parse(l));
/** The lines without compaction markers (05z K2: every compaction ends with one). */
const recordLines = (wal: string) => walLines(wal).filter((l) => l.op !== "compact");
const appendLine =(wal: string, entry: unknown) => {
  mkdirSync(dirname(wal), { recursive: true });
  appendFileSync(wal, `${JSON.stringify(entry)}\n`);
};

/** Makes the single unresolved record's authorization expired (so the RPC can prove it unsettled). */
function expireValidBefore(wal: string) {
  const past = nowSec() - 120;
  const text = readFileSync(wal, "utf8")
    .replace(/"validBefore":"\d+"/g, `"validBefore":"${past}"`) // the fetch path stores it as a string
    .replace(/"validBefore":\d+/g, `"validBefore":${past}`);
  if (text === readFileSync(wal, "utf8")) throw new Error("SETUP: no validBefore to expire");
  writeFileSync(wal, text);
}

describe("P0-2 stage 3 (h): orphan patches pause signing only while their authorization may be live", { timeout: 30_000 }, () => {
  it("(h) an orphan with ref.validBefore in the future pauses every paid call; once expired, it is ignored", async () => {
    const wal = newWal("h1");
    appendLine(wal, { op: "patch", attemptId: "gone", patch: { state: "SETTLED_CONFIRMED", updatedAtUtc: iso() }, ref: { requestDigest: "x", authorizer: null, nonce: "0x1", validBefore: nowSec() + 2 } });
    const c = client(wal);
    await expect(c.store.listUnresolved()).rejects.toThrow(/record is missing.*no payment is signed until then/);
    await expect(pay(c)).rejects.toThrow(/record is missing/);
    expect(c.counters.sends).toBe(0);

    // validBefore + 6 s later the orphan no longer matters.
    const wal2 = newWal("h1b");
    appendLine(wal2, { op: "patch", attemptId: "gone", patch: { state: "SETTLED_CONFIRMED", updatedAtUtc: iso() }, ref: { requestDigest: "x", authorizer: null, nonce: "0x1", validBefore: nowSec() - 7 } });
    clearSdkDiagnostics();
    const c2 = client(wal2);
    expect(await c2.store.listUnresolved()).toEqual([]);
    expect((await pay(c2)).status).toBe(200);
    expect(c2.counters.sends).toBe(1);
    expect(getRecentSdkDiagnostics().map((d) => d.event)).toContain("wal_orphan_patch_expired_ignored");
  });

  it("(h) no ref (0.4.6 line) or a null validBefore: paused for 11 minutes after updatedAtUtc; no updatedAtUtc: ignored", async () => {
    const cases: Array<[string, unknown, boolean]> = [
      ["no ref, recent", { op: "patch", attemptId: "a", patch: { state: "OUTCOME_UNKNOWN", updatedAtUtc: iso(Date.now() - 10 * 60_000) } }, true],
      ["no ref, 12 min old", { op: "patch", attemptId: "a", patch: { state: "OUTCOME_UNKNOWN", updatedAtUtc: iso(Date.now() - 12 * 60_000) } }, false],
      ["null validBefore, recent", { op: "patch", attemptId: "a", patch: { state: "OUTCOME_UNKNOWN", updatedAtUtc: iso() }, ref: { requestDigest: "x", authorizer: null, nonce: null, validBefore: null } }, true],
      ["no updatedAtUtc", { op: "patch", attemptId: "a", patch: { state: "OUTCOME_UNKNOWN" } }, false],
      ["unreadable updatedAtUtc", { op: "patch", attemptId: "a", patch: { state: "OUTCOME_UNKNOWN", updatedAtUtc: "yesterday-ish" } }, false],
    ];
    for (const [name, line, paused] of cases) {
      const wal = newWal("h2cases");
      appendLine(wal, line);
      const out = await new FileWriteAheadPaymentStore(wal).listUnresolved().then(() => "ok", (e) => String(e?.message));
      expect({ name, paused: out !== "ok" }).toEqual({ name, paused });
    }
  });

  it("(h) compaction keeps orphans that are still live and drops expired ones", async () => {
    const wal = newWal("h3");
    const store = new FileWriteAheadPaymentStore(wal);
    await store.recordSignedInFlight(rec("k1"));
    await store.updateAttemptState("k1", { state: "RECONCILED_NOT_SETTLED", updatedAtUtc: iso() });
    appendLine(wal, { op: "patch", attemptId: "live", patch: { state: "SETTLED_CONFIRMED", updatedAtUtc: iso() }, ref: { requestDigest: "x", authorizer: null, nonce: "0x1", validBefore: nowSec() + 60 } });
    appendLine(wal, { op: "patch", attemptId: "old", patch: { state: "SETTLED_CONFIRMED", updatedAtUtc: iso() }, ref: { requestDigest: "y", authorizer: null, nonce: "0x2", validBefore: nowSec() - 60 } });
    await store.compact();
    const ids = recordLines(wal).map((l) => l.attemptId ?? l.record?.attemptId);
    expect(ids).toEqual(["live"]); // k1 resolved -> dropped; the live orphan stays; the expired one goes
    await expect(store.listUnresolved()).rejects.toThrow(/payment attempt live/);
  });

  it("(h2) late patch: B reconciles A's record, compaction drops it, A's patch lands -> an expired orphan, no pause", async () => {
    const wal = newWal("h2");
    const a = new FileWriteAheadPaymentStore(wal);
    const b = new FileWriteAheadPaymentStore(wal);
    const r = rec("late", { validBefore: String(nowSec() - 30) }); // B could only prove it unsettled after its window
    await a.recordSignedInFlight(r);
    await b.updateAttemptState("late", { state: "RECONCILED_NOT_SETTLED", updatedAtUtc: iso() });
    await b.compact();
    expect(recordLines(wal)).toEqual([]);
    await a.updateAttemptState("late", { state: "OUTCOME_UNKNOWN", updatedAtUtc: iso() }); // A's response finally fails
    const [orphan] = recordLines(wal);
    expect(orphan).toMatchObject({ op: "patch", attemptId: "late", ref: { requestDigest: r.requestDigest, nonce: r.nonce, validBefore: r.validBefore } });
    expect(await b.listUnresolved()).toEqual([]);
  });
});

describe("P0-2 stage 3 (k)(m): results of reconciliation are written only over an unchanged record", { timeout: 30_000 }, () => {
  it("(m) the original call settles while the duplicate's RPC runs -> the duplicate is refused, one signature", async () => {
    const wal = newWal("m1");
    // First call: the payee received it, the connection dropped -> OUTCOME_UNKNOWN.
    const first = client(wal, { paid: async () => { throw new Error("socket hang up"); } });
    await expect(pay(first)).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expireValidBefore(wal);
    const [{ record }] = walLines(wal);
    // During the duplicate's RPC, the first call's own late patch arrives: SETTLED_CONFIRMED.
    const other = new FileWriteAheadPaymentStore(wal);
    const rpc = fakeRpc({ onAuthState: async () => void (await other.updateAttemptState(record.attemptId, { state: "SETTLED_CONFIRMED", updatedAtUtc: iso() })) });
    const dup = client(wal, { rpc });
    await expect(pay(dup)).rejects.toThrow(/Blocked duplicate retry/);
    expect(dup.counters.sends).toBe(0);
    expect(rpc.calls).toContain("eth_call"); // the RPC did prove it unsettled; only the re-read stopped it
    const states = walLines(wal).filter((l) => l.op === "patch").map((l) => l.patch.state);
    expect(states).toEqual(["OUTCOME_UNKNOWN", "SETTLED_CONFIRMED"]); // nothing written over it
  });

  // 05c F6: the second pass must also stop on a NEW attempt of the same request that appeared during the RPC
  // (paidSection.ts: the remaining unresolved records, then the settled-together / cooldown check).
  it("(m) a new unresolved attempt of the same request appears during the RPC -> refused, nothing sent", async () => {
    const wal = newWal("m3");
    const first = client(wal, { paid: async () => { throw new Error("socket hang up"); } });
    await expect(pay(first)).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expireValidBefore(wal);
    const [{ record }] = walLines(wal);
    const other = new FileWriteAheadPaymentStore(wal);
    const rpc = fakeRpc({
      onAuthState: async () =>
        void (await other.recordSignedInFlight({ ...record, attemptId: "late-1", nonce: `0x${"cd".repeat(32)}`, validBefore: nowSec() + 300, state: "SIGNED_IN_FLIGHT", updatedAtUtc: iso() })),
    });
    const dup = client(wal, { rpc });
    await expect(pay(dup)).rejects.toThrow(/unresolved signed attempt late-1/);
    expect(dup.counters.sends).toBe(0);
  });

  it("(m) a new attempt of the same request appears AND settles during the RPC -> refused (settled together)", async () => {
    const wal = newWal("m4");
    const first = client(wal, { paid: async () => { throw new Error("socket hang up"); } });
    await expect(pay(first)).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expireValidBefore(wal);
    const [{ record }] = walLines(wal);
    const other = new FileWriteAheadPaymentStore(wal);
    const rpc = fakeRpc({
      onAuthState: async () => {
        await other.recordSignedInFlight({ ...record, attemptId: "late-2", nonce: `0x${"ce".repeat(32)}`, validBefore: nowSec() + 300, state: "SIGNED_IN_FLIGHT", updatedAtUtc: iso() });
        await other.updateAttemptState("late-2", { state: "SETTLED_CONFIRMED", updatedAtUtc: iso() });
      },
    });
    const dup = client(wal, { rpc });
    await expect(pay(dup)).rejects.toThrow(/late-2 .*settled \(SETTLED_CONFIRMED\) while this call was waiting/);
    expect(dup.counters.sends).toBe(0);
  });

  it("(m) every seen record proven CONFIRMED_NOT_SETTLED and written -> the duplicate signs", async () => {
    const wal = newWal("m2");
    const first = client(wal, { paid: async () => { throw new Error("socket hang up"); } });
    await expect(pay(first)).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expireValidBefore(wal);
    const rpc = fakeRpc();
    const dup = client(wal, { rpc });
    expect((await pay(dup)).status).toBe(200);
    expect(dup.counters.sends).toBe(1);
    const patched = walLines(wal).filter((l) => l.op === "patch").map((l) => l.patch.state);
    expect(patched).toContain("RECONCILED_NOT_SETTLED");
  });

  it("(k) reconcile:true never writes over another process's SETTLED_CONFIRMED, and survives a compaction meanwhile", async () => {
    const wal = newWal("k");
    const seed = new FileWriteAheadPaymentStore(wal);
    await seed.recordSignedInFlight(rec("s1", { validBefore: String(nowSec() - 120) }));
    await seed.recordSignedInFlight(rec("s2", { validBefore: String(nowSec() - 120) }));
    const other = new FileWriteAheadPaymentStore(wal);
    let n = 0;
    const rpc = fakeRpc({
      onAuthState: async () => {
        n += 1;
        if (n === 1) await other.updateAttemptState("s1", { state: "SETTLED_CONFIRMED", updatedAtUtc: iso() });
        if (n === 2) await other.compact(); // s1 is settled now; s2 stays (unresolved)
      },
    });
    const bridge = new FoundryLocalMcpBridge({
      privateKeyHex: THROWAWAY_KEY,
      foundryOrigin: "https://foundry.example.test",
      walFilePath: wal,
      rpcUrls: [RPC],
      dnsLookup: async () => ["93.184.216.34"],
      rawFetch: async (url, init) => (String(url).startsWith(RPC) ? rpc.handle(init) : Response.json({})),
    });
    const resp = (await bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "foundry_wallet_status", arguments: { reconcile: true } },
    })) as { result: { structuredContent: { reconciledAttempts: Array<Record<string, unknown>>; walError?: string } } };
    const sc = resp.result.structuredContent;
    expect(sc.walError).toBeUndefined();
    // The output keeps 0.4.6's fields only (no new field); what was written is checked in the WAL below.
    // 05z K10 (05x 8-6): s1 was settled by another process while it was reconciled: reported as it is now.
    expect(sc.reconciledAttempts.map((r) => [r.attemptId, r.status, r.safeToRetry, r.settled])).toEqual([
      ["s1", "SETTLED", false, true],
      ["s2", "CONFIRMED_NOT_SETTLED", true, false],
    ]);
    expect(Object.keys(sc.reconciledAttempts[0]!).sort()).toEqual(["attemptId", "safeToRetry", "settled", "status", "targetUrl"]);
    const final = new Map<string, string>();
    for (const l of walLines(wal)) {
      if (l.op === "insert") final.set(l.record.attemptId, l.record.state);
      if (l.op === "patch" && final.has(l.attemptId)) final.set(l.attemptId, l.patch.state);
    }
    expect(final.get("s1")).toBe("SETTLED_CONFIRMED"); // kept by compaction (recent settlement), not overwritten
    expect(final.get("s2")).toBe("RECONCILED_NOT_SETTLED"); // written after the compaction: not lost
  });
});

describe("P0-2 stage 3 (n2)(n3): writes after a send, and waits inside one process", { timeout: 30_000 }, () => {
  it("(n2) the patch after a send cannot get the lock (another process holds it) -> not written, diagnostic, call stays blocked", async () => {
    const wal = newWal("n2");
    const holder = await startLockChild();
    let holdId = "";
    const c = client(wal, {
      lockWaitMs: 300,
      paid: async () => {
        holdId = await holder.hold(wal); // another process takes the lock right after we sent
        return Response.json({ ok: true });
      },
    });
    clearSdkDiagnostics();
    expect((await pay(c)).status).toBe(200);
    const events = getRecentSdkDiagnostics().map((d) => `${d.event}:${d.exceptionType}`);
    expect(events).toContain("wal_update_settled_failed:WalLockError:WAL_LOCK_BUSY");
    expect(walLines(wal).map((l) => l.op)).toEqual(["insert"]); // no patch, so no orphan either
    holder.release(holdId);
    await holder.done(holdId);
    await expect(pay(c)).rejects.toThrow(/unresolved signed attempt/);
    expect(c.counters.sends).toBe(1);
  });

  // 15 (build-21) 3: what the stress run of build-20 (hold0, seed 21) is thought to have met, made on purpose: another
  // process holds the lock longer than the default wait (5 s) right after the bridge sent the payment. The record
  // stays unresolved in a run without a kill, and the call is still never signed twice.
  it("(n2b) MCP remote tool: another process holds the lock past the default wait right after the send -> the record stays unresolved, the same call is refused, reconciliation settles it", async () => {
    const wal = newWal("n2b");
    const holder = await startLockChild();
    let holdId = "";
    let used = false;
    let sends = 0;
    const rpc = fakeRpc({ used: () => used });
    const challengeB64 = challenge("500").headers.get("PAYMENT-REQUIRED");
    // A new bridge per call, as another process would be: no cooldown kept in memory.
    const callTool = async () => {
      const bridge = new FoundryLocalMcpBridge({
        privateKeyHex: THROWAWAY_KEY,
        foundryOrigin: "https://foundry.example.test",
        walFilePath: wal,
        rpcUrls: [RPC],
        rawFetch: async (url, init) => {
          if (String(url).startsWith(RPC)) return rpc.handle(init);
          const id = JSON.parse(String(init?.body ?? "{}")).id ?? 1;
          if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
            return Response.json({ jsonrpc: "2.0", id, result: { isError: true, structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: challengeB64 } } });
          }
          sends += 1;
          holdId = await holder.hold(wal); // the payment is at the payee; the lock is taken before the answer
          return Response.json({ jsonrpc: "2.0", id, result: { content: [{ type: "text", text: "{}" }], structuredContent: { ok: true } } });
        },
      });
      const resp = (await bridge.handleRpcMessage({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "same_tool", arguments: { q: 1 } },
      })) as { result: { isError?: boolean; structuredContent: { ok?: boolean; error?: string } } };
      return resp.result;
    };
    const states = () => walLines(wal).map((l) => (l.op === "insert" ? l.record.state : l.patch.state));

    clearSdkDiagnostics();
    const t0 = Date.now();
    const first = await callTool();
    expect(first.structuredContent.ok).toBe(true); // paid and answered
    expect(Date.now() - t0).toBeGreaterThanOrEqual(4_900); // the write after the send waited the default 5 s
    // (4) the diagnostic, (1) the record left unresolved with no kill.
    expect(getRecentSdkDiagnostics().map((d) => `${d.event}:${d.exceptionType}`)).toContain("wal_update_mcp_settled_failed:WalLockError:WAL_LOCK_BUSY");
    expect(states()).toEqual(["SIGNED_IN_FLIGHT"]);
    // (2) refused while the lock is held, and after it is released while the payment is not on the chain yet.
    const held = await callTool();
    expect(held.isError).toBe(true);
    expect(held.structuredContent.error).toMatch(/no payment was signed/);
    holder.release(holdId);
    await holder.done(holdId);
    const pending = await callTool();
    expect(pending.isError).toBe(true);
    expect(pending.structuredContent.error).toMatch(/unresolved attempt .* exists in WAL/);
    expect(states()).toEqual(["SIGNED_IN_FLIGHT"]);
    // (3) the chain shows it paid: reconciled as settled, still refused, never signed again.
    used = true;
    const settled = await callTool();
    expect(settled.isError).toBe(true);
    expect(settled.structuredContent.error).toMatch(/settled on-chain \(RECONCILED_SETTLED\), response was lost/);
    expect(states()).toEqual(["SIGNED_IN_FLIGHT", "RECONCILED_SETTLED"]);
    expect(sends).toBe(1);
  }, 60_000);

  it("(n4) safe_x402_request takes the payment lock once (never nested) and records the attempt in the WAL", async () => {
    const wal = newWal("n4");
    const extUrl = "https://external-api.example/v1/weather";
    let sends = 0;
    const bridge = new FoundryLocalMcpBridge({
      privateKeyHex: THROWAWAY_KEY,
      foundryOrigin: "https://foundry.example.test",
      walFilePath: wal,
      rpcUrls: [RPC],
      dnsLookup: async () => ["93.184.216.34"],
      rawFetch: async (url, init) => {
        const u = String(url);
        if (u.startsWith(RPC)) return fakeRpc().handle(init);
        if (u === extUrl) {
          if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) return challenge("2000");
          sends += 1;
          return Response.json({ tempC: 22 });
        }
        return Response.json({}, { status: 404 });
      },
    });
    const resp = (await bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "safe_x402_request", arguments: { url: extUrl, skipOracleForMicroUsdBelow: 0.01 } },
    })) as { result: { isError: boolean; structuredContent: { error?: string; data?: { tempC: number } } } };
    expect(resp.result.structuredContent.error).toBeUndefined(); // a nested lock would throw WAL_LOCK_REENTRANT
    expect(resp.result.isError).toBe(false);
    expect(resp.result.structuredContent.data?.tempC).toBe(22);
    expect(sends).toBe(1);
    expect(walLines(wal).map((l) => l.op === "insert" ? "insert" : l.patch.state)).toEqual(["insert", "SETTLED_CONFIRMED"]);
    expect(existsSync(`${realpathSync.native(wal)}.lock.d`)).toBe(true); // the lock was used
  });

  it("(n3) one process: a slow signer (6 s) and a different call at the same time -> neither is refused", async () => {
    const wal = newWal("n3");
    const c = client(wal, {
      amountFor: (url) => (url.endsWith("/slow") ? "2001" : "2000"),
      signDelayMs: (challengeJson) => (challengeJson.includes('"2001"') ? 6_000 : 0),
    });
    const t0 = Date.now();
    const [slow, fast] = await Promise.all([pay(c, `${TARGET}/slow`), pay(c, `${TARGET}/fast`)]);
    expect([slow.status, fast.status]).toEqual([200, 200]);
    expect(Date.now() - t0).toBeGreaterThanOrEqual(6_000);
    expect(c.counters.sends).toBe(2);
  }, 30_000);
});

// Each child reads its own identity once (reg.exe takes ~2 s on Windows), so these get a longer limit.
describe("P0-2 stage 3 (i)(g): compaction rename failures, and paths that must not touch the lock (real child processes)", { timeout: 60_000 }, () => {
  const runChild = (scenario: string, env: Record<string, string>, preload: string) => {
    const wal = newWal(`child-${scenario}`);
    const r = spawnSync(process.execPath, ["--import", pathToFileURL(preload).href, STORE_CHILD, BUILD, scenario, wal], {
      encoding: "utf8",
      env: { ...process.env, ...env },
      timeout: 60_000,
    });
    if (r.status !== 0) throw new Error(`child failed: ${r.stderr}`);
    return JSON.parse(r.stdout.trim().split("\n").pop()!);
  };

  it("(i) a rename that fails once is retried, and the compaction completes", () => {
    const out = runChild("compact", { P02_RENAME_FAILS: "1" }, RENAME_FAIL);
    expect(out.compact).toBe("ok");
    expect(out.renameCalls).toBe(2);
    expect(out.bytesAfter).toBeLessThan(out.bytesBefore);
    expect(out.tmpLeft).toEqual([]);
    expect(out.unresolved).toEqual(["r0"]);
  });

  it("(i) two failed renames: the original WAL is kept and replays, so signing goes on", () => {
    const out = runChild("compact", { P02_RENAME_FAILS: "2" }, RENAME_FAIL);
    expect(out.compact).toBe("ok");
    expect(out.renameCalls).toBe(2);
    expect(out.bytesAfter).toBe(out.bytesBefore);
    expect(out.tmpLeft).toEqual([]);
    expect(out.unresolved).toEqual(["r0"]);
    expect(out.diags.filter((d: string) => d.startsWith("wal_compact_rename_failed:"))).toHaveLength(1);
  });

  it("(i) two failed renames and the original WAL no longer replays: it throws, and signing stops", () => {
    // The WAL is broken at the second failure, after both compaction reads: only the fallback replay sees it.
    const out = runChild("compact", { P02_RENAME_FAILS: "2", P02_CORRUPT_ON_FAIL: "2" }, RENAME_FAIL);
    expect(out.renameCalls).toBe(2);
    expect(out.compact).toMatch(/^threw: Corrupted WAL entry/);
    expect(out.tmpLeft).toEqual([]);
    expect(String(out.unresolved)).toMatch(/^threw: Corrupted WAL entry/);
  });

  it("(F5) after two failed renames, automatic compaction pauses: later patches neither rewrite the WAL nor retry the rename", () => {
    const out = runChild("autocompact", { P02_RENAME_FAILS: "1000" }, RENAME_FAIL);
    expect(out.writes).toBe("ok");
    expect(out.renameCalls).toBe(2); // the first automatic compaction only (one try and one retry)
    expect(out.diags.filter((d: string) => d.startsWith("wal_compact_rename_failed:"))).toHaveLength(1);
    expect(out.tmpLeft).toEqual([]);
    expect(out.unresolved).toBe(0);
  });

  it("(g) ping, tools/list, status without reconcile and a free tool make no lock folder, no pipe, no child process", () => {
    const out = runChild("free", {}, COUNT_SPAWN);
    expect(out.results.map((r: { error: unknown }) => r.error)).toEqual([null, null, null, null]);
    expect(out.lockDirExists).toBe(false);
    expect(out.pipeOpen).toBe(false);
    expect(out.spawns).toEqual([]);
  });
});

// ---------- (i) with a real reader: another program (PowerShell) holds the WAL open ----------
/** Opens `path` for reading in PowerShell with the given FileShare and keeps it open until close(). */
async function holdOpen(path: string, share: "ReadWrite" | "None") {
  const ps = spawn("powershell.exe", ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", HOLD_OPEN_PS1, path, share], {
    stdio: ["pipe", "pipe", "pipe"],
  });
  children.push(ps);
  let out = "";
  ps.stdout!.on("data", (d) => (out += String(d)));
  ps.stderr!.on("data", (d) => (out += String(d)));
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error(`PowerShell did not open the WAL: ${out}`)), 30_000);
    ps.stdout!.on("data", () => {
      if (/^open\b/m.test(out)) {
        clearTimeout(timer);
        resolve();
      }
    });
    ps.once("exit", (code) => {
      clearTimeout(timer);
      reject(new Error(`PowerShell exited ${code}: ${out}`));
    });
  });
  return {
    close: () =>
      new Promise<string>((resolve) => {
        ps.once("exit", () => resolve(out));
        ps.stdin!.end("\n");
      }),
  };
}

/** A WAL of 20 resolved records (over nothing unresolved), so compaction would empty it. */
async function fillResolved(wal: string) {
  const store = new FileWriteAheadPaymentStore(wal);
  for (let i = 0; i < 20; i++) {
    await store.recordSignedInFlight(rec(`f${i}`));
    await store.updateAttemptState(`f${i}`, { state: "RECONCILED_NOT_SETTLED", updatedAtUtc: iso() });
  }
  return store;
}

describe.skipIf(process.platform !== "win32")("P0-2 stage 3 (i): a real reader holds the WAL open (Windows, PowerShell)", { timeout: 60_000 }, () => {
  it("(i) shared for read and write, not delete: both renames fail, the original WAL stays, and a payment is still signed", async () => {
    const wal = newWal("real-reader-rw");
    const store = await fillResolved(wal);
    const before = readFileSync(wal, "utf8");
    clearSdkDiagnostics();
    const reader = await holdOpen(wal, "ReadWrite");
    try {
      await expect(store.compact()).resolves.toBeUndefined();
      expect(readFileSync(wal, "utf8")).toBe(before); // the original WAL, not replaced
      expect(readdirSync(dirname(wal)).filter((n) => n.endsWith(".compact.tmp"))).toEqual([]);
      const failed = getRecentSdkDiagnostics().filter((d) => d.event === "wal_compact_rename_failed");
      expect(failed).toHaveLength(1);
      // Signing goes on while the reader still has the file open.
      const c = client(wal, { rpc: fakeRpc() });
      const res = await pay(c);
      expect(res.status).toBe(200);
      expect(c.counters.sends).toBe(1);
      expect(walLines(wal).at(-1)).toMatchObject({ op: "patch", patch: { state: "SETTLED_CONFIRMED" } });
    } finally {
      await reader.close();
    }
    // Once the reader is gone, compaction goes through.
    await store.compact();
    expect(readFileSync(wal, "utf8").length).toBeLessThan(before.length);
  });

  it("(i) not shared at all (FileShare None): nothing can read the WAL, so nothing is signed; once closed, signing goes on", async (ctx) => {
    const wal = newWal("real-reader-none");
    const store = await fillResolved(wal);
    const before = readFileSync(wal, "utf8");
    const reader = await holdOpen(wal, "None");
    // 05n 5 / 05r J8: first check that the reader really holds the file (a read of our own fails). On the CI
    // runner it did not; then this case cannot be made there, and the test says so instead of failing.
    let gripped = false;
    try {
      readFileSync(wal);
    } catch (e) {
      gripped = /^(EBUSY|EPERM|EACCES)$/.test(String((e as { code?: string }).code));
    }
    if (!gripped) {
      await reader.close();
      console.info("  (i) skipped: the FileShare None reader did not hold the WAL on this machine (a plain read still worked)");
      ctx.skip();
      return;
    }
    const c = client(wal, { rpc: fakeRpc() });
    let compactOutcome = "";
    let payOutcome = "";
    try {
      compactOutcome = await store.compact().then(
        () => "ok",
        (e) => `threw ${(e as { code?: string }).code ?? ""} ${(e as Error).message}`,
      );
      payOutcome = await pay(c).then(
        (r) => `status ${r.status}`,
        (e) => `threw ${(e as Error).name}: ${(e as Error).message}`,
      );
      expect(compactOutcome).toMatch(/^threw (EBUSY|EPERM|EACCES)/);
      expect(payOutcome).toMatch(/^threw/);
      expect(c.counters.sends).toBe(0);
    } finally {
      await reader.close();
    }
    expect(readFileSync(wal, "utf8")).toBe(before); // untouched
    const res = await pay(c);
    expect(res.status).toBe(200);
    expect(c.counters.sends).toBe(1);
    console.log(`  (i) FileShare None: compact -> ${compactOutcome.slice(0, 120)} | pay -> ${payOutcome.slice(0, 160)}`);
  });
});

describe.skipIf(!RUN_046)("P0-2 stage 3 (l): WALs written by 0.4.6 and by this version read across", { timeout: 30_000 }, () => {
  beforeAll(() => {
    DIST_046 = build046(dirname(BUILD)); // throws if the commit is missing (only when P02_REQUIRE_046=1)
  }, 120_000);
  const load046 = async () => (await import(pathToFileURL(join(DIST_046, "index.js")).href)) as typeof import("../packages/x402-safe-fetch/src/index.js");

  it("(l) a WAL written by 0.4.6 (unresolved, cooldown, an old ref-less orphan) is read the same", async () => {
    const old = await load046();
    // It is 0.4.6: no lock module, no payment lock on the store.
    expect(existsSync(join(DIST_046, "walLock.js"))).toBe(false);
    expect(typeof (old.FileWriteAheadPaymentStore.prototype as { withPaymentLock?: unknown }).withPaymentLock).toBe("undefined");
    const wal = newWal("l1");
    const s046 = new old.FileWriteAheadPaymentStore(wal);
    await s046.recordSignedInFlight(rec("u1"));
    await s046.recordSignedInFlight(rec("c1"));
    await s046.updateAttemptState("c1", { state: "RECONCILED_SETTLED", updatedAtUtc: iso() });
    appendLine(wal, { op: "patch", attemptId: "ancient", patch: { state: "OUTCOME_UNKNOWN", updatedAtUtc: iso(Date.now() - 60 * 60_000) } });
    const now = new FileWriteAheadPaymentStore(wal);
    expect((await now.listUnresolved()).map((r) => r.attemptId)).toEqual((await s046.listUnresolved()).map((r) => r.attemptId));
    expect((await now.findRecentReconciledSettled(rec("c1").requestDigest, 120_000))?.attemptId).toBe("c1");
  });

  it("(l) a WAL written by this version (refs on patches, a live orphan kept by compaction) is read by 0.4.6", async () => {
    const old = await load046();
    const wal = newWal("l2");
    const now = new FileWriteAheadPaymentStore(wal);
    await now.recordSignedInFlight(rec("u1"));
    await now.recordSignedInFlight(rec("d1"));
    await now.updateAttemptState("d1", { state: "SETTLED_CONFIRMED", updatedAtUtc: iso() });
    appendLine(wal, { op: "patch", attemptId: "live", patch: { state: "SETTLED_CONFIRMED", updatedAtUtc: iso() }, ref: { requestDigest: "x", authorizer: null, nonce: "0x1", validBefore: nowSec() + 60 } });
    await now.compact();
    expect(walLines(wal).some((l) => l.op === "patch" && l.ref)).toBe(true);
    const s046 = new old.FileWriteAheadPaymentStore(wal);
    expect((await s046.listUnresolved()).map((r) => r.attemptId)).toEqual(["u1"]); // 0.4.6 ignores the orphan
  });

  // 05zzp P7: the barrier stays a line of its own, so a WAL this version sealed reads in 0.4.6 too. (05zzx B (iii):
  // a fragment followed by a newline alone is no longer sealed; it is refused, in this version as in 0.4.6.)
  it.each([
    ["the barrier was not begun", ""],
  ])("(l, 05zzp P7) a fragment that %s, sealed by this version's next append, is read by 0.4.6", async (_n, tail) => {
    const old = await load046();
    const wal = newWal("l3");
    writeFileSync(wal, `${JSON.stringify({ op: "insert", record: rec("u1") })}\n{"op":"insert","record":{"attemptId":"cut${tail}`);
    const now = new FileWriteAheadPaymentStore(wal);
    await now.recordSignedInFlight(rec("u2"));
    const s046 = new old.FileWriteAheadPaymentStore(wal);
    expect((await s046.listUnresolved()).map((r) => r.attemptId).sort()).toEqual(["u1", "u2"]);
  });

  // 05zzp P7, the limit: a barrier cut short is read by this version only (0.4.6 never read it either).
  it("(l, 05zzp P7) a fragment followed by a barrier cut short, sealed by this version: read by this version; 0.4.6 still calls it damaged", async () => {
    const old = await load046();
    const wal = newWal("l4");
    writeFileSync(wal, `${JSON.stringify({ op: "insert", record: rec("u1") })}\n{"op":"insert","record":{"attemptId":"cut\n{"op":"tail_`);
    const now = new FileWriteAheadPaymentStore(wal);
    await now.recordSignedInFlight(rec("u2"));
    expect((await new FileWriteAheadPaymentStore(wal).listUnresolved()).map((r) => r.attemptId).sort()).toEqual(["u1", "u2"]);
    await expect(new old.FileWriteAheadPaymentStore(wal).listUnresolved()).rejects.toThrow(/Corrupted WAL entry at line 2/);
  });
});

// ---------- a real second process holding the lock (test/walLock/child.mjs) ----------
async function startLockChild() {
  const proc = spawn(process.execPath, [LOCK_CHILD, BUILD], { stdio: ["ignore", "inherit", "inherit", "ipc"] });
  children.push(proc);
  const held = new Map<string, () => void>();
  const done = new Map<string, () => void>();
  let seq = 0;
  await new Promise<void>((res, rej) => {
    proc.once("error", rej);
    proc.on("message", (m: { t: string; id?: string }) => {
      if (m.t === "ready") res();
      if (m.t === "held" && m.id) held.get(m.id)?.();
      if (m.t === "done" && m.id) done.get(m.id)?.();
    });
  });
  const doneP = new Map<string, Promise<void>>();
  return {
    async hold(wal: string): Promise<string> {
      const id = `h${++seq}`;
      const h = new Promise<void>((r) => held.set(id, r));
      doneP.set(id, new Promise<void>((r) => done.set(id, r)));
      proc.send({ cmd: "run", id, op: "lock", wal, waitRelease: true, diskWaitMs: 5_000 });
      await h;
      return id;
    },
    release(id: string) {
      proc.send({ cmd: "release", id });
    },
    done(id: string) {
      return doneP.get(id)!;
    },
  };
}
