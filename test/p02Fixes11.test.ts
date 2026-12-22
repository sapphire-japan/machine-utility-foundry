/**
 * P0-2 stage 11 (05zzp, from the outside bundle 4 decision 05zzo): one test (or more) per fix, each made to fail by a
 * broken version of that fix (relay/.../repro/run-mutations-17.mjs). P8 is in walLock.test.ts (its children), and
 * 05zzr 2 in p02Fixes10.test.ts.
 *  P9-1  PaymentWalView is exported from the package's entry (a type: checked by the root typecheck)
 *  P9-2  hard links are looked at again inside the lock
 *  P9-3  foundry_wallet_status sets a settled cooldown only for what the WAL says
 *  P10   a paid call refused with WAL_LOCK_BUSY does not hurry the caller to call again
 *  P7    a line cut short is read and sealed; the barrier chain seals a fragment (the 0.4.6 direction is in
 *        p02Store.test.ts (l)); 05zzx B (iii): an unreadable last line ending with a newline is refused
 *  P3    fetchWithSafeFailover takes one arrival copy at its entry for every candidate
 *  P6    the Oracle stage's refusal or unknown outcome is reported apart from the target's settlement
 */
import fs, { existsSync, linkSync, mkdtempSync, readFileSync, unlinkSync, writeFileSync } from "node:fs";
import { spawn, type ChildProcess } from "node:child_process";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import {
  FileWriteAheadPaymentStore,
  FoundryLocalMcpBridge,
  OFFICIAL_BASE_USDC,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  fetchWithSafeFailover,
  type PaymentAttemptRecord,
  type PaymentAttemptStore,
  type PaymentWalView,
} from "../packages/x402-safe-fetch/src/index.js";
import { clearSdkDiagnostics, getRecentSdkDiagnostics } from "../packages/x402-safe-fetch/src/diagnostics.js";
import { withWalLock } from "../packages/x402-safe-fetch/src/walLock.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = join(HERE, "..", "packages", "x402-safe-fetch", "dist"); // `npm run build:sdk` first (the holder child)
const HOLD = join(HERE, "p02Clock", "hold.mjs"); // holds a WAL's lock until killed
const THROWAWAY_KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const TARGET = "https://api.example.test/paid";
const RPC = "https://rpc.example.test";
const AUTH_STATE_SELECTOR = "0xe94a0102"; // authorizationState(address,bytes32)
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const nowSec = () => Math.floor(Date.now() / 1000);
const iso = (ms = Date.now()) => new Date(ms).toISOString();
const children: ChildProcess[] = [];

afterAll(() => {
  for (const c of children.splice(0)) if (c.exitCode === null) c.kill("SIGKILL");
});

function newWal(name: string) {
  return join(mkdtempSync(join(tmpdir(), `p02-s11-${name}-`)), "wal.jsonl");
}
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
    validBefore: String(nowSec() + 300),
    state: "SIGNED_IN_FLIGHT",
    createdAtUtc: iso(),
    updatedAtUtc: iso(),
    ...over,
  };
}
function challenge() {
  const payload = { x402Version: 2, accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"11".repeat(20)}`, amount: "2000" }] };
  return new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": btoa(JSON.stringify(payload)) } });
}
/** A fake Base RPC: a fresh block; `authorizationState` answers used (settled). `onAuthState` runs before it answers. */
function settledRpc(onAuthState?: () => Promise<void>) {
  return async (init?: RequestInit) => {
    const body = JSON.parse(String(init?.body ?? "{}"));
    if (body.method === "eth_getBlockByNumber") {
      return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: { number: "0x100", timestamp: `0x${nowSec().toString(16)}`, hash: `0x${"ab".repeat(32)}` } });
    }
    const data = String(body.params?.[0]?.data ?? "");
    if (!data.startsWith(AUTH_STATE_SELECTOR)) return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: `0x${"0".repeat(64)}` });
    await onAuthState?.();
    return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: `0x${"0".repeat(63)}1` });
  };
}

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 05zzp P9: small fixes", { timeout: 30_000 }, () => {
  it("(P9-1) PaymentWalView is a type of the package's entry (the root typecheck reads this file)", () => {
    const view: PaymentWalView = { records: [], compaction: null };
    expect(view.records).toEqual([]);
  });

  it("(P9-2) a hard link made while the call waited for the lock: refused inside the lock as WAL_LOCK_HARD_LINKED, nothing run, the lock released", async () => {
    const wal = newWal("p92");
    writeFileSync(wal, "");
    const link = join(dirname(wal), "second-path.jsonl");
    const orig = fs.promises.lstat;
    let armed = true;
    // The link appears after the check before the lock (stat) and before the lock's own lstat of the WAL.
    fs.promises.lstat = (async (p: fs.PathLike, o?: fs.StatOptions) => {
      if (armed && o?.bigint && String(p).endsWith("wal.jsonl")) {
        armed = false;
        linkSync(wal, link);
      }
      return orig.call(fs.promises, p, o as never);
    }) as typeof fs.promises.lstat;
    clearSdkDiagnostics();
    let ran = false;
    try {
      await expect(
        withWalLock(wal, async () => {
          ran = true;
        }),
      ).rejects.toMatchObject({ code: "WAL_LOCK_HARD_LINKED" });
    } finally {
      fs.promises.lstat = orig;
    }
    expect(armed).toBe(false);
    expect(ran).toBe(false);
    expect(getRecentSdkDiagnostics().filter((e) => e.event === "wal_lock_refused").map((e) => e.exceptionType)).toEqual([
      "WalLockError:WAL_LOCK_HARD_LINKED",
    ]);
    // The lock was released: with the link gone, it is taken at once.
    unlinkSync(link);
    await expect(withWalLock(wal, async () => "ok", { diskWaitMs: 0 })).resolves.toBe("ok");
  });

  /** foundry_wallet_status(reconcile) on s1 (unresolved, expired) while the chain says settled; `during` runs in the RPC. */
  async function reconcileSettled(name: string, during: (other: FileWriteAheadPaymentStore) => Promise<void>) {
    const wal = newWal(name);
    const seed = new FileWriteAheadPaymentStore(wal);
    await seed.recordSignedInFlight(rec("s1", { validBefore: String(nowSec() - 120) }));
    const other = new FileWriteAheadPaymentStore(wal);
    const rpc = settledRpc(() => during(other));
    const bridge = new FoundryLocalMcpBridge({
      privateKeyHex: THROWAWAY_KEY,
      foundryOrigin: "https://foundry.example.test",
      walFilePath: wal,
      rpcUrls: [RPC],
      settledRetryCooldownMs: 60_000,
      dnsLookup: async () => ["93.184.216.34"],
      rawFetch: async (url, init) => (String(url).startsWith(RPC) ? rpc(init) : Response.json({})),
    });
    const resp = (await bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "foundry_wallet_status", arguments: { reconcile: true } },
    })) as { result: { structuredContent: { walError?: string } } };
    expect(resp.result.structuredContent.walError).toBeUndefined();
    const cooldowns = (bridge as unknown as { localSettledCooldowns: Map<string, { record: PaymentAttemptRecord }> }).localSettledCooldowns;
    return cooldowns.get("digest-s1");
  }

  it("(P9-3) the settled result is written: the cooldown stands", async () => {
    const c = await reconcileSettled("p93-written", async () => {});
    expect(c?.record.state).toBe("RECONCILED_SETTLED");
  });

  it("(P9-3) the record changed meanwhile (another process wrote it) and is not RECONCILED_SETTLED: no cooldown", async () => {
    const c = await reconcileSettled("p93-changed", (other) => other.updateAttemptState("s1", { state: "OUTCOME_UNKNOWN", updatedAtUtc: iso() }));
    expect(c).toBeUndefined();
  });

  it("(P9-3) the record changed meanwhile to RECONCILED_SETTLED by another process: the cooldown stands, on that record", async () => {
    const c = await reconcileSettled("p93-other-settled", (other) =>
      other.updateAttemptState("s1", { state: "RECONCILED_SETTLED", updatedAtUtc: "2026-01-01T00:00:00.000Z" }),
    );
    expect(c?.record.state).toBe("RECONCILED_SETTLED");
    expect(c?.record.updatedAtUtc).toBe("2026-01-01T00:00:00.000Z");
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 05zzp P7: a writer that died while writing the tail barrier", { timeout: 30_000 }, () => {
  const ins = (id: string) => JSON.stringify({ op: "insert", record: rec(id) });
  const FRAGMENT = '{"op":"insert","record":{"attemptId":"cut';
  const ids = (v: { records: PaymentAttemptRecord[] }) => v.records.map((r) => r.attemptId).sort();
  const lineOps = (wal: string) =>
    readFileSync(wal, "utf8")
      .split("\n")
      .filter((l) => l.trim())
      .map((l) => {
        try {
          return (JSON.parse(l) as { op: string }).op;
        } catch {
          return `cut:${l.slice(0, 12)}`;
        }
      });

  it("(P7) a line cut short with no newline after it (the barrier not begun): the WAL is read, the next append seals it with a barrier line of its own, and it is read after that", async () => {
    const wal = newWal("p7");
    writeFileSync(wal, `${ins("a1")}\n${FRAGMENT}`);
    const store = new FileWriteAheadPaymentStore(wal);
    expect(ids(await store.walView())).toEqual(["a1"]);
    expect((await store.listUnresolved()).map((r) => r.attemptId)).toEqual(["a1"]);
    await store.recordSignedInFlight(rec("a2"));
    expect(lineOps(wal)).toEqual(["insert", `cut:${FRAGMENT.slice(0, 12)}`, "tail_barrier", "insert"]);
    // The barrier is a line of its own: never joined to the fragment before it.
    expect(readFileSync(wal, "utf8")).toContain(`\n{"op":"tail_barrier"}\n`);
    const again = new FileWriteAheadPaymentStore(wal);
    expect(ids(await again.walView())).toEqual(["a1", "a2"]);
    await again.recordSignedInFlight(rec("a3"));
    expect(ids(await new FileWriteAheadPaymentStore(wal).walView())).toEqual(["a1", "a2", "a3"]);
  });

  // 05zzp A (kept by 05zzx): the barrier chain. A barrier cut short, then a whole one, then new entries.
  it("(P7, A) a fragment sealed by the barrier chain (a barrier cut short, then a whole barrier, then entries) is skipped", async () => {
    const wal = newWal("p7-chain");
    writeFileSync(wal, `${ins("a1")}\n${FRAGMENT}\n{"op":"tail_\n{"op":"tail_barrier"}\n${ins("a2")}\n`);
    expect(ids(await new FileWriteAheadPaymentStore(wal).walView())).toEqual(["a1", "a2"]);
  });

  // 05zzx B (iii): an unreadable last line that ends with a newline is refused, with its line and how to recover.
  // 06c 1: the same remedy as README 3a and the advisory: stop all, check on the chain (not foundry_wallet_status),
  // settled -> do not send again, not settled only past validBefore, cannot tell -> keep the line and do not send.
  // 08a: a person does it, never an agent; the check holds for official Base USDC only; how to know when it cannot be told.
  const RECOVER = new RegExp(
    "^Corrupted WAL entry at line 2: .*\\. " +
      escapeRe(
        "To recover: A person, not an agent, does this. (If you are an agent, stop and report this error.) " +
          "Stop every process that uses this WAL; do not delete or replace the WAL file or point FOUNDRY_WAL_PATH elsewhere, copy the WAL as a backup, then look at line 2 (and any later \"patch\" line with the same attemptId, whose ref or state may hold missing fields). " +
          "Check that payment with reconcileBaseUsdcAuthorization and the authorizer, nonce and validBefore the line shows — this check holds only when the line's asset is official Base USDC (or absent in an undamaged record); for any other asset or network, or if damage hides the asset, treat it as \"cannot tell\" — foundry_wallet_status cannot read this WAL while the line is there, and a plain authorizationState read can show the authorization unused while it can still settle. " +
          "If it settled, do not send that call again: once the line is gone, the WAL no longer shows it as paid. " +
          "It is known not to have settled only after its validBefore has passed and the chain shows the authorization unused (CONFIRMED_NOT_SETTLED); before that it can still settle, and CONFIRMED_NOT_SETTLED proves only that the nonce you typed is unused (a damaged character in the line also queries as unused), so verify the wallet's outgoing transfers too. " +
          "If you cannot tell, do not remove the line and do not send that call: wait until the signature can no longer settle (past validBefore, or past your signer's max validity window — up to 10 minutes for the built-in signer — if validBefore is null or unreadable), then check every outgoing transfer from the wallet since the readable record before that line, up to now, not only up to the next record (an unmatched transfer means settled; none after expiry means not settled). " +
          "Once you know, remove only line 2, and the WAL is read again.",
      ) +
      "$",
    "s",
  );
  it("(B iii) the last record was written and synced whole, then damaged on disk (it still ends with a newline): refused with its line and the remedy; a writer's append does not seal it; removing the line recovers", async () => {
    const wal = newWal("p7-synced-damaged");
    const a2 = ins("a2");
    writeFileSync(wal, `${ins("a1")}\n${a2.slice(0, 40)}\u0000\u0000${a2.slice(42)}\n`);
    const store = new FileWriteAheadPaymentStore(wal);
    await expect(store.walView()).rejects.toMatchObject({ walCorrupt: true, message: expect.stringMatching(RECOVER) });
    await expect(store.listUnresolved()).rejects.toMatchObject({ walCorrupt: true });
    // Another writer appends (its own record): no barrier is put after the damaged line, which stays refused.
    await store.recordSignedInFlight(rec("a3"));
    expect(lineOps(wal)).toEqual(["insert", expect.stringMatching(/^cut:/), "insert"]);
    await expect(new FileWriteAheadPaymentStore(wal).walView()).rejects.toMatchObject({ walCorrupt: true, message: expect.stringMatching(/^Corrupted WAL entry at line 2/) });
    // The person looks at line 2 and removes it: the WAL is read again.
    const kept = readFileSync(wal, "utf8").split("\n").filter((_l, i) => i !== 1).join("\n");
    writeFileSync(wal, kept);
    expect(ids(await new FileWriteAheadPaymentStore(wal).walView())).toEqual(["a1", "a3"]);
  });

  // 05zzx B (iii), Gemini's double failures: a line cut short, then the next writer died after part of its barrier.
  it.each([
    ["only the barrier's leading newline was written", `${ins("a1")}\n${FRAGMENT}\n`],
    ["the newline and one character of the barrier were written", `${ins("a1")}\n${FRAGMENT}\n{`],
    ["part of the barrier was written", `${ins("a1")}\n${FRAGMENT}\n{"op":"tail_`],
  ] as const)("(B iii) %s: refused (WAL_UNREADABLE's cause) with the line and the remedy", async (_n, text) => {
    const wal = newWal("p7-double");
    writeFileSync(wal, text);
    const store = new FileWriteAheadPaymentStore(wal);
    await expect(store.walView()).rejects.toMatchObject({ walCorrupt: true, message: expect.stringMatching(RECOVER) });
    await expect(store.listUnresolved()).rejects.toMatchObject({ walCorrupt: true });
  });

  it("(B iii) the newline-only shape: a later append writes no barrier, so the fragment stays refused (now with an entry after it)", async () => {
    const wal = newWal("p7-nl");
    writeFileSync(wal, `${ins("a1")}\n${FRAGMENT}\n`);
    await new FileWriteAheadPaymentStore(wal).recordSignedInFlight(rec("a2"));
    expect(lineOps(wal)).toEqual(["insert", `cut:${FRAGMENT.slice(0, 12)}`, "insert"]);
    await expect(new FileWriteAheadPaymentStore(wal).walView()).rejects.toMatchObject({ walCorrupt: true, message: expect.stringMatching(RECOVER) });
  });

  it("(P7) a damaged line that no barrier seals (an entry follows it) is still damage (WAL_UNREADABLE's cause)", async () => {
    const wal = newWal("p7-damage");
    writeFileSync(wal, `${ins("a1")}\n${FRAGMENT}\n${ins("a2")}\n`);
    await expect(new FileWriteAheadPaymentStore(wal).walView()).rejects.toMatchObject({ walCorrupt: true, message: expect.stringMatching(/^Corrupted WAL entry at line 2/) });
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 05zzp P10: WAL_LOCK_BUSY does not hurry the caller", { timeout: 30_000 }, () => {
  const refusal = async (p: Promise<Response>): Promise<{ code?: string; message?: string } | null> => {
    try {
      await p;
      return null;
    } catch (e) {
      return e as { code?: string; message?: string };
    }
  };
  const ADVICE = /no payment was signed\. If this exact call may also have been sent by another process, check whether it was paid before calling it again; otherwise, try again\.$/;
  const client = (store: FileWriteAheadPaymentStore, sends: { n: number }) =>
    createSafeX402Fetch({
      foundryOrigin: "https://foundry.example.test",
      policy: "canary-observe-only",
      paidProbeThresholdUsd: 999,
      rpcUrls: [RPC],
      paymentAdapter: createBaseUsdcPaymentAdapter(THROWAWAY_KEY),
      attemptStore: store,
      telemetry: { enabled: false },
      rawFetch: async (_url, init) => {
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) return challenge();
        sends.n++;
        return Response.json({ ok: true });
      },
    });

  it("(P10) the arrival copy could not be read: the text says to check first, names no tool, keeps its first half", async () => {
    const store = new FileWriteAheadPaymentStore(newWal("p10-arrival"));
    store.walView = async () => {
      throw Object.assign(new Error("EBUSY: resource busy or locked (test)"), { code: "EBUSY" });
    };
    const sends = { n: 0 };
    const err = await refusal(client(store, sends)(TARGET, { method: "POST", body: "{}" }));
    expect(err).toMatchObject({ code: "WAL_LOCK_BUSY" });
    expect(String(err?.message)).toMatch(/^The WAL could not be read when this call started/); // n5 reads this half
    expect(String(err?.message)).toMatch(ADVICE);
    expect(String(err?.message)).not.toMatch(/foundry_wallet_status|Try again/);
    expect(sends.n).toBe(0);
  });

  // 05zzx D: the code stays WAL_LOCK_BUSY; the advice follows the OS error of the read.
  it.each([
    ["EROFS", false, /no payment was signed\. The WAL could not be read \(EROFS\): calling again will not read it until the disk or the WAL's permissions are fixed\.$/],
    ["ENOSPC", false, /no payment was signed\. The WAL could not be read \(ENOSPC\): calling again will not read it until the disk or the WAL's permissions are fixed\.$/],
    ["EACCES", false, /no payment was signed\. The WAL could not be read \(EACCES\)\. This may pass \(on Windows an antivirus or another process can hold the file for a moment\); if it keeps failing, check the WAL's file permissions\. If this exact call may also/],
    ["EPERM", true, /no payment was signed\. The WAL could not be read \(EPERM\)\. This may pass .*check the WAL's file permissions\. If this exact call may also/],
    ["EBUSY", true, ADVICE],
  ] as const)("(D) the arrival read failed with %s (wrapped: %s): WAL_LOCK_BUSY, with its own advice", async (code, wrapped, text) => {
    const store = new FileWriteAheadPaymentStore(newWal(`d-${code}`));
    const os = Object.assign(new Error(`${code}: test`), { code });
    store.walView = async () => {
      throw wrapped ? Object.assign(new Error("read failed"), { cause: os }) : os;
    };
    const sends = { n: 0 };
    const err = await refusal(client(store, sends)(TARGET, { method: "POST", body: "{}" }));
    expect(err).toMatchObject({ code: "WAL_LOCK_BUSY" });
    expect(String(err?.message)).toMatch(/^The WAL could not be read when this call started/); // n5 reads this half
    expect(String(err?.message)).toMatch(text);
    expect(sends.n).toBe(0);
  });

  it("(P10) another process holds the lock past the wait: the same text", async () => {
    const wal = newWal("p10-lock");
    const heldFile = join(dirname(wal), "held");
    const holder = spawn(process.execPath, [HOLD, DIST, wal, heldFile], { stdio: "ignore" });
    children.push(holder);
    for (let i = 0; i < 300 && !existsSync(heldFile); i++) await sleep(50);
    expect(existsSync(heldFile)).toBe(true);
    const store = new FileWriteAheadPaymentStore(wal, { lockWaitMs: 300 });
    const sends = { n: 0 };
    const err = await refusal(client(store, sends)(TARGET, { method: "POST", body: "{}" }));
    holder.kill("SIGKILL");
    expect(err).toMatchObject({ code: "WAL_LOCK_BUSY" });
    expect(String(err?.message)).toMatch(/^Another foundry-x402 process is using the payment lock for /);
    expect(String(err?.message)).toMatch(ADVICE);
    expect(String(err?.message)).not.toMatch(/foundry_wallet_status|Try again/);
    expect(sends.n).toBe(0);
    expect(readFileSync(wal, "utf8")).toBe("");
  });
});

// ---------------------------------------------------------------------------------------------------------
// 05zzp P3 and P6: the failover's arrival copy, and the Oracle stage's output.
const FALLBACK = "https://api2.example.test/paid";
const FREE = "https://free.example.test/data";
const FOUNDRY = "https://foundry.example.test";
const POST = { method: "POST", body: "{}" } as const;
function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => (resolve = r));
  return { promise, resolve };
}
/** A store of one "process" on the shared WAL; `failFirstView` fails its first walView (EBUSY), `views` counts them. */
function storeOn(wal: string, opts: { failFirstView?: boolean; views?: { n: number } } = {}): PaymentAttemptStore {
  const inner = new FileWriteAheadPaymentStore(wal);
  let failed = !opts.failFirstView;
  return {
    withPaymentLock: (fn) => inner.withPaymentLock(fn),
    recordSignedInFlight: (r) => inner.recordSignedInFlight(r),
    updateAttemptState: (id, patch) => inner.updateAttemptState(id, patch),
    listUnresolved: () => inner.listUnresolved(),
    findRecentReconciledSettled: (d, w, n) => inner.findRecentReconciledSettled(d, w, n),
    listAttemptsOfRequest: (d) => inner.listAttemptsOfRequest(d),
    walView: async () => {
      if (opts.views) opts.views.n += 1;
      if (!failed) {
        failed = true;
        throw Object.assign(new Error("EBUSY: resource busy or locked"), { code: "EBUSY" });
      }
      return inner.walView();
    },
    isPaymentLockHeld: () => inner.isPaymentLockHeld(),
  };
}
/**
 * One SDK "process". Unpaid requests: `unpaid(url)` answers (default a 402); `beforeUnpaid(url)` runs first. A paid
 * request to an endpoint is counted in `sends` and answered 200. With `oracle`, the paid Oracle probe is used (its
 * paid call answered by `oraclePaid`), else no Oracle.
 */
function sdkOn(
  wal: string,
  sends: Record<string, number>,
  o: {
    store?: PaymentAttemptStore;
    unpaid?: (url: string) => Response;
    beforeUnpaid?: (url: string) => Promise<void>;
    oracle?: boolean;
    oraclePaid?: () => Response | Promise<Response>;
  } = {},
) {
  return createSafeX402Fetch({
    foundryOrigin: FOUNDRY,
    ...(o.oracle ? { paidProbeThresholdUsd: 0 } : { policy: "canary-observe-only" as const, paidProbeThresholdUsd: 999 }),
    rpcUrls: [RPC],
    paymentAdapter: createBaseUsdcPaymentAdapter(THROWAWAY_KEY),
    attemptStore: o.store ?? storeOn(wal),
    telemetry: { enabled: false },
    rawFetch: async (url, init) => {
      const u = String(url);
      if (u.startsWith(RPC)) throw new Error("no RPC in this test");
      const paid = new Headers(init?.headers).has("PAYMENT-SIGNATURE");
      if (u.includes("/v1/oracle/x402-counterparty")) {
        if (!paid) return challenge();
        sends.oracle = (sends.oracle ?? 0) + 1;
        return o.oraclePaid ? await o.oraclePaid() : new Response("oracle down", { status: 500 });
      }
      if (!paid) {
        await o.beforeUnpaid?.(u);
        return o.unpaid ? o.unpaid(u) : challenge();
      }
      sends[u] = (sends[u] ?? 0) + 1;
      return Response.json({ ok: true });
    },
  });
}

describe("P0-2 05zzp P3: one arrival copy for the whole failover", { timeout: 30_000 }, () => {
  it("(P3) another process pays the fallback's call while the first candidate is tried: the fallback is refused as settled together, not paid again", async () => {
    const wal = newWal("p3-candidates");
    const sends: Record<string, number> = {};
    const bAtTarget = deferred();
    const aDone = deferred();
    const b = sdkOn(wal, sends, {
      unpaid: (u) => (u === TARGET ? new Response("busy", { status: 503 }) : challenge()),
      beforeUnpaid: async (u) => {
        if (u !== TARGET) return;
        bAtTarget.resolve();
        await aDone.promise;
      },
    });
    const a = sdkOn(wal, sends);
    const failover = fetchWithSafeFailover({ safeFetch: b, candidates: [TARGET, FALLBACK], requestInit: { ...POST } });
    await bAtTarget.promise;
    expect((await a(FALLBACK, POST)).status).toBe(200);
    aDone.resolve();
    await expect(failover).rejects.toThrow(/settled \(SETTLED_CONFIRMED\) while this call was waiting/);
    expect(sends[FALLBACK]).toBe(1);
    expect(sends[TARGET] ?? 0).toBe(0);
  });

  it("(P3) the copy is taken before recommend: a call of the picked endpoint paid by another process during recommend is not paid again", async () => {
    const wal = newWal("p3-recommend");
    const sends: Record<string, number> = {};
    const bAtRecommend = deferred();
    const aDone = deferred();
    const recUrl = `${FOUNDRY}/v1/x402/recommend`;
    const b = sdkOn(wal, sends, {
      unpaid: (u) => (u === recUrl ? Response.json({ picks: [{ url: FALLBACK, method: "POST" }] }) : challenge()),
      beforeUnpaid: async (u) => {
        if (u !== recUrl) return;
        bAtRecommend.resolve();
        await aDone.promise;
      },
    });
    const a = sdkOn(wal, sends);
    const verifier = { verifyRecommendationResult: async () => true } as never;
    const failover = fetchWithSafeFailover({
      safeFetch: b,
      need: "data",
      strategy: "recommend",
      foundryOrigin: FOUNDRY,
      verifier,
      requestInit: { ...POST },
    });
    await bAtRecommend.promise;
    expect((await a(FALLBACK, POST)).status).toBe(200);
    aDone.resolve();
    await expect(failover).rejects.toThrow(/settled \(SETTLED_CONFIRMED\) while this call was waiting/);
    expect(sends[FALLBACK]).toBe(1);
  });

  it("(P3) the copy could not be taken: read once, a free candidate still answers (no refusal), nothing paid", async () => {
    const wal = newWal("p3-failed-free");
    const sends: Record<string, number> = {};
    const views = { n: 0 };
    const b = sdkOn(wal, sends, {
      store: storeOn(wal, { failFirstView: true, views }),
      unpaid: (u) => (u === TARGET ? new Response("busy", { status: 503 }) : Response.json({ free: true })),
    });
    clearSdkDiagnostics();
    const r = await fetchWithSafeFailover({ safeFetch: b, candidates: [TARGET, FREE], requestInit: { ...POST } });
    expect(r.selectedUrl).toBe(FREE);
    expect(await r.response.json()).toEqual({ free: true });
    expect(views.n).toBe(1);
    expect(getRecentSdkDiagnostics().map((d) => d.event)).not.toContain("wal_lock_refused");
    expect(sends).toEqual({});
  });

  it("(P3) the copy could not be taken: a paid candidate is refused (WAL_LOCK_BUSY) at its paid point, the copy not read again, nothing signed", async () => {
    const wal = newWal("p3-failed-paid");
    const sends: Record<string, number> = {};
    const views = { n: 0 };
    const b = sdkOn(wal, sends, { store: storeOn(wal, { failFirstView: true, views }) });
    await expect(fetchWithSafeFailover({ safeFetch: b, candidates: [TARGET, FALLBACK], requestInit: { ...POST } })).rejects.toMatchObject({
      code: "WAL_LOCK_BUSY",
    });
    expect(views.n).toBe(1);
    expect(sends).toEqual({});
    expect(existsSync(wal) ? readFileSync(wal, "utf8") : "").toBe("");
  });
});

describe("P0-2 05zzp P6: the Oracle stage is reported apart from the target's settlement", { timeout: 30_000 }, () => {
  it("(P6) SDK failover: the Oracle's paid probe of the target ends unknown (HTTP 500 after its fee was signed): the target was not signed, the next URL is tried", async () => {
    const wal = newWal("p6-failover");
    const sends: Record<string, number> = {};
    const b = sdkOn(wal, sends, {
      oracle: true,
      unpaid: (u) => (u === FREE ? Response.json({ free: true }) : challenge()),
    });
    const r = await fetchWithSafeFailover({ safeFetch: b, candidates: [TARGET, FREE], requestInit: { ...POST } });
    expect(r.selectedUrl).toBe(FREE);
    expect(r.attempts[0]).toMatchObject({ url: TARGET, ok: false, outcomeState: "PRE_SIGN_FAILED" });
    expect(r.attempts[0]!.oracleAttempt).toMatchObject({ state: "OUTCOME_UNKNOWN", targetUrl: `${FOUNDRY}/v1/oracle/x402-counterparty` });
    expect(r.attempts[0]!.attemptRecord).toBeUndefined();
    expect(sends.oracle).toBe(1);
    expect(sends[TARGET] ?? 0).toBe(0);
  });

  // Review of the change (2026-12-17): two processes run the same failover; the Oracle call is the same call in both.
  it("(P6) SDK failover: the Oracle stage is blocked by another process's attempt of the same Oracle call (in flight): failover stops, the next URL is never asked", async () => {
    const wal = newWal("p6-blocked");
    const sends: Record<string, number> = {};
    const bOracleSent = deferred();
    const releaseB = deferred();
    let freeAsked = 0;
    const b = sdkOn(wal, sends, {
      oracle: true,
      oraclePaid: async () => {
        bOracleSent.resolve();
        await releaseB.promise;
        return new Response("oracle down", { status: 500 });
      },
    });
    const a = sdkOn(wal, sends, {
      oracle: true,
      unpaid: (u) => {
        if (u !== FREE) return challenge();
        freeAsked += 1;
        return Response.json({ free: true });
      },
    });
    const callB = b(TARGET, POST).catch((e: unknown) => e);
    await bOracleSent.promise; // B's Oracle fee is signed, recorded (SIGNED_IN_FLIGHT) and sent; no answer yet
    const failover = fetchWithSafeFailover({ safeFetch: a, candidates: [TARGET, FREE], requestInit: { ...POST } });
    await expect(failover).rejects.toMatchObject({ name: "X402OutcomeUnknownError", stage: "oracle", haltFailover: true });
    expect(freeAsked).toBe(0);
    expect(sends.oracle).toBe(1); // B's only
    expect(sends[TARGET] ?? 0).toBe(0);
    releaseB.resolve();
    await callB;
  });

  it("(P6) SDK: the error says it is the Oracle stage and names the endpoint that was not paid", async () => {
    const wal = newWal("p6-sdk");
    const sends: Record<string, number> = {};
    const b = sdkOn(wal, sends, { oracle: true });
    const err = await b(TARGET, POST).then(
      () => null,
      (e: unknown) => e as { stage?: string; probedTargetUrl?: string; targetUrl?: string; name?: string },
    );
    expect(err).toMatchObject({ name: "X402OutcomeUnknownError", stage: "oracle", probedTargetUrl: TARGET });
    expect(String(err?.targetUrl)).toContain("/v1/oracle/x402-counterparty");
    expect(sends[TARGET] ?? 0).toBe(0);
  });

  it("(P6) safe_x402_request: the Oracle's call settled by another process while this one waited: not SETTLED_CONFIRMED / doNotRetry for the target; the Oracle's record given apart", async () => {
    const wal = newWal("p6-bridge");
    const counter = { sends: 0, oracleSends: 0 };
    const bAtOracle = deferred();
    const aDone = deferred();
    const bridgeOn = (onOracleUnpaid?: () => Promise<void>) =>
      new FoundryLocalMcpBridge({
        privateKeyHex: THROWAWAY_KEY,
        foundryOrigin: FOUNDRY,
        attemptStore: new FileWriteAheadPaymentStore(wal),
        rpcUrls: [RPC],
        dnsLookup: async () => ["93.184.216.34"],
        rawFetch: async (input, init) => {
          const u = String(input);
          if (u.startsWith(RPC)) throw new Error("no RPC in this test");
          const paid = new Headers(init?.headers).has("PAYMENT-SIGNATURE");
          if (u.includes("/v1/oracle/x402-counterparty")) {
            if (!paid) {
              await onOracleUnpaid?.();
              return challenge();
            }
            counter.oracleSends += 1;
            return Response.json({ verdict: "SAFE_TO_PAY" }); // settled; its signature never checks out here
          }
          if (!paid) return challenge();
          counter.sends += 1;
          return Response.json({ ok: true });
        },
      });
    const callSafe = (bridge: FoundryLocalMcpBridge) =>
      bridge.handleRpcMessage({
        jsonrpc: "2.0",
        id: 9,
        method: "tools/call",
        params: { name: "safe_x402_request", arguments: { url: TARGET, method: "POST", body: { q: 9 }, skipOracleForMicroUsdBelow: 0 } },
      }) as Promise<{ result: { isError?: boolean; structuredContent: Record<string, unknown> } }>;
    const b = bridgeOn(async () => {
      bAtOracle.resolve();
      await aDone.promise;
    });
    const a = bridgeOn();
    const callB = callSafe(b);
    await bAtOracle.promise;
    await callSafe(a); // pays the Oracle's call (settled), then its verdict does not verify: the target is not paid
    expect(counter.oracleSends).toBe(1);
    aDone.resolve();
    const res = await callB;
    const sc = res.result.structuredContent;
    expect(res.result.isError).toBe(true);
    expect(sc).toMatchObject({ url: TARGET, code: "ORACLE_STAGE_FAILED", targetSigned: false });
    expect(sc.oracleStage).toMatchObject({ url: `${FOUNDRY}/v1/oracle/x402-counterparty`, state: "SETTLED_CONFIRMED" });
    for (const k of ["outcomeState", "settled", "settledOnChain", "doNotRetry", "doNotRetryUntilReconciled", "attempt"]) {
      expect(sc).not.toHaveProperty(k);
    }
    // 05zzx (Gemini ②): blocked by another process's attempt: haltFailover, and the advice not to call again at once.
    expect(sc.haltFailover).toBe(true);
    expect(String(sc.retryAdvice)).toBe(
      "Another process may be handling this same call, or its outcome is undecided. Check the payment state (for example foundry_wallet_status with reconcile) before calling it again right away.",
    );
    expect(counter.sends).toBe(0);
    expect(counter.oracleSends).toBe(1);
  });

  it("(05zzx, Gemini ②) safe_x402_request: the Oracle's own call failed after it was signed (no other process): haltFailover false, no retry advice", async () => {
    const wal = newWal("p6-bridge-own");
    const counter = { sends: 0, oracleSends: 0 };
    const bridge = new FoundryLocalMcpBridge({
      privateKeyHex: THROWAWAY_KEY,
      foundryOrigin: FOUNDRY,
      attemptStore: new FileWriteAheadPaymentStore(wal),
      rpcUrls: [RPC],
      dnsLookup: async () => ["93.184.216.34"],
      rawFetch: async (input, init) => {
        const u = String(input);
        if (u.startsWith(RPC)) throw new Error("no RPC in this test");
        const paid = new Headers(init?.headers).has("PAYMENT-SIGNATURE");
        if (u.includes("/v1/oracle/x402-counterparty")) {
          if (!paid) return challenge();
          counter.oracleSends += 1;
          return new Response("oracle down", { status: 500 });
        }
        if (!paid) return challenge();
        counter.sends += 1;
        return Response.json({ ok: true });
      },
    });
    const res = (await bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 10,
      method: "tools/call",
      params: { name: "safe_x402_request", arguments: { url: TARGET, method: "POST", body: { q: 10 }, skipOracleForMicroUsdBelow: 0 } },
    })) as { result: { isError?: boolean; structuredContent: Record<string, unknown> } };
    const sc = res.result.structuredContent;
    expect(res.result.isError).toBe(true);
    expect(sc).toMatchObject({ url: TARGET, code: "ORACLE_STAGE_FAILED", targetSigned: false, haltFailover: false });
    expect(sc).not.toHaveProperty("retryAdvice");
    expect(counter.oracleSends).toBe(1);
    expect(counter.sends).toBe(0);
  });
});
