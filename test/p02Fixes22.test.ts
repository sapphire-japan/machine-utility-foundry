/**
 * build-22 (relay 23): one test or more per fix, each of which fails on 73a03ee.
 *  1  a call that starts inside the wait after a payment was found settled is not signed, however late it signs
 *  2  the late SETTLED_CONFIRMED of the payment's own call does not end that wait (file and memory)
 *  3  safe_x402_request records the payment as settled only once it has read the answer
 *  4  in memory, calls that ran together are told by the process's own numbers, not by what the store still holds
 *  5  route-plan and recommend use the failover's own arrival copy
 *  6  a signed request never follows a redirect
 *  7  a delivery report that fails changes nothing about the payment
 *  8  what safe_x402_request answers when it cut the answer itself (time, size)
 * No network: the payee, the chain and its RPC are the `world` below.
 */
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  FileWriteAheadPaymentStore,
  FoundryLocalMcpBridge,
  InMemoryPaymentAttemptStore,
  OFFICIAL_BASE_USDC,
  X402OutcomeUnknownError,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  fetchWithSafeFailover,
  type PaymentAttemptStore,
} from "../packages/x402-safe-fetch/src/index.js";
import { clearSdkDiagnostics, getRecentSdkDiagnostics } from "../packages/x402-safe-fetch/src/diagnostics.js";
import { endCall, noteSettled, settledSince, startCall } from "../packages/x402-safe-fetch/src/callLedger.js";
import { runGuardedPaidSection, type PaidSectionBlock } from "../packages/x402-safe-fetch/src/paidSection.js";
import { createKeyedMutex } from "../packages/x402-safe-fetch/src/walStore.js";
import type { PaymentAttemptRecord } from "../packages/x402-safe-fetch/src/types.js";

const KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const FOUNDRY = "https://foundry.example.test";
const TARGET = "https://api.example.test/paid";
const FALLBACK = "https://api2.example.test/paid";
const RPC = "https://rpc.example.test";
const D = "digest-22";
const LIMIT = 131_072;
const iso = (ms = Date.now()) => new Date(ms).toISOString();
const newWal = () => join(mkdtempSync(join(tmpdir(), "p02-b22-")), "wal.jsonl");
const b64 = (o: unknown) => btoa(JSON.stringify(o));
const POST = { method: "POST", body: "{}" } as const;

function deferred<T = void>() {
  let resolve!: (v: T) => void;
  const promise = new Promise<T>((r) => (resolve = r));
  return { promise, resolve };
}

interface Paid {
  url: string;
  init: RequestInit;
  receipt: Record<string, string>;
}
interface WorldOptions {
  /** The payee's answer to the n-th signed request (1 = the first). The chain shows it paid by then. */
  onPaid?: (n: number, p: Paid) => Response | Promise<Response>;
  /** Runs before the n-th unpaid request is answered. */
  onUnpaid?: (n: number) => unknown;
}
function world(opts: WorldOptions = {}) {
  const paid: Paid[] = [];
  const onChain = new Set<string>();
  let unpaid = 0;
  const rawFetch = async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    const url = String(input);
    if (url.startsWith(RPC)) {
      const q = JSON.parse(String(init.body));
      if (q.method === "eth_getBlockByNumber") {
        const timestamp = `0x${Math.floor(Date.now() / 1000).toString(16)}`;
        return Response.json({ jsonrpc: "2.0", id: q.id, result: { number: "0x10", timestamp, hash: `0x${"ab".repeat(32)}` } });
      }
      const used = onChain.has(`0x${String(q.params[0].data).slice(-64)}`);
      return Response.json({ jsonrpc: "2.0", id: q.id, result: `0x${"0".repeat(63)}${used ? "1" : "0"}` });
    }
    const isMcp = url === `${FOUNDRY}/mcp`;
    const signature = new Headers(init.headers).get("payment-signature");
    if (!signature) {
      await opts.onUnpaid?.((unpaid += 1));
      const required = b64({
        x402Version: 2,
        accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"11".repeat(20)}`, amount: "2000", maxTimeoutSeconds: 300 }],
      });
      if (isMcp) {
        return Response.json({ jsonrpc: "2.0", id: 1, result: { structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: required } } });
      }
      return new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": required } });
    }
    const nonce = JSON.parse(atob(signature)).payload.authorization.nonce as string;
    onChain.add(nonce.toLowerCase());
    const receipt = { "PAYMENT-RESPONSE": b64({ success: true, transaction: nonce, network: "eip155:8453" }) };
    const p = { url, init, receipt };
    paid.push(p);
    if (opts.onPaid) return opts.onPaid(paid.length, p);
    return isMcp ? Response.json({ jsonrpc: "2.0", id: 1, result: { content: [] } }) : Response.json({ ok: true }, { headers: receipt });
  };
  return { rawFetch, paid };
}
type World = ReturnType<typeof world>;

const sdk = (w: World, attemptStore: PaymentAttemptStore | undefined, over: Partial<Parameters<typeof createSafeX402Fetch>[0]> = {}) =>
  createSafeX402Fetch({
    foundryOrigin: FOUNDRY,
    policy: "canary-observe-only",
    paidProbeThresholdUsd: 999, // no Oracle call
    rpcUrls: [RPC],
    paymentAdapter: createBaseUsdcPaymentAdapter(KEY),
    ...(attemptStore ? { attemptStore } : {}),
    telemetry: { enabled: false },
    rawFetch: w.rawFetch,
    ...over,
  });
const bridge = (w: World, over: ConstructorParameters<typeof FoundryLocalMcpBridge>[0] = {}) =>
  new FoundryLocalMcpBridge({
    foundryOrigin: FOUNDRY,
    privateKeyHex: KEY,
    rpcUrls: [RPC],
    rawFetch: w.rawFetch,
    dnsLookup: async () => ["93.184.216.34"],
    ...over,
  });
type Answer = Record<string, any>;
const tool = async (b: FoundryLocalMcpBridge, name: string, args: Record<string, unknown>): Promise<Answer> => {
  const r = (await b.handleRpcMessage({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name, arguments: args } })) as any;
  return { isError: r.result.isError === true, ...r.result.structuredContent };
};
const safeRequest = (b: FoundryLocalMcpBridge) =>
  tool(b, "safe_x402_request", { url: TARGET, method: "POST", body: "{}", skipOracleForMicroUsdBelow: 0.05 });
const states = async (wal: string) => (await new FileWriteAheadPaymentStore(wal).walView()).records.map((r) => r.state);

/** The three ways a paid call reaches the guard, each call a "process" of its own on one WAL. */
const PATHS: Array<[string, (w: World, wal: string) => Promise<boolean>]> = [
  [
    "SDK",
    (w, wal) =>
      sdk(w, new FileWriteAheadPaymentStore(wal))(TARGET, POST).then(
        (r) => r.ok,
        () => false,
      ),
  ],
  ["safe_x402_request", async (w, wal) => !(await safeRequest(bridge(w, { walFilePath: wal }))).isError],
  ["Foundry paid tool", async (w, wal) => !(await tool(bridge(w, { walFilePath: wal }), "paid_tool", { a: 1 })).isError],
];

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
    nonce: `0x${"a".repeat(64)}`,
    validBefore: String(Math.floor(Date.now() / 1000) + 300),
    state: "SIGNED_IN_FLIGHT",
    createdAtUtc: iso(),
    updatedAtUtc: iso(),
    ...over,
  };
}
/** The guard alone, for a call that started `startedAgoMs` ago. */
const guard = (store: PaymentAttemptStore, startedAgoMs: number, records?: PaymentAttemptRecord[]) =>
  runGuardedPaidSection<"signed" | PaidSectionBlock>({
    store,
    digestMutex: createKeyedMutex(),
    requestDigest: D,
    settledRetryCooldownMs: 120_000,
    arrival: {
      atMs: Date.now() - startedAgoMs,
      ...(records ? { kind: "view" as const, view: { records, compaction: null } } : { kind: "notShared" as const }),
    },
    localCooldownGet: () => null,
    localCooldownSet: () => {},
    reconcile: () => null,
    onBlocked: (b) => b,
    signAndRecord: async () => "signed",
  });

let unhandled: unknown[] = [];
const onUnhandled = (err: unknown) => void unhandled.push(err);
beforeEach(() => {
  clearSdkDiagnostics();
  unhandled = [];
  process.on("unhandledRejection", onUnhandled);
});
afterEach(() => {
  process.off("unhandledRejection", onUnhandled);
  vi.restoreAllMocks();
});
const events = () => getRecentSdkDiagnostics().map((d) => d.event);

// ---------------------------------------------------------------------------------------------------------
describe("build-22 1 and 2: the wait after a payment was found settled on chain", { timeout: 30_000 }, () => {
  const settled = (agoMs: number) => rec("a", { state: "RECONCILED_SETTLED", updatedAtUtc: iso(Date.now() - agoMs) });

  it("(1) a call that started inside the wait is not signed after it ran out", async () => {
    const a = settled(122_000); // 117 s old when the call started, 122 s now
    const store = new FileWriteAheadPaymentStore(newWal());
    await store.recordSignedInFlight(a);
    expect(await guard(store, 5_000, [a])).toMatchObject({ kind: "cooldown", record: { attemptId: "a" } });
  });

  it("(1) nor when the record is gone by then", async () => {
    const store = new FileWriteAheadPaymentStore(newWal());
    expect(await guard(store, 5_000, [settled(10_000)])).toMatchObject({ kind: "cooldown", record: { attemptId: "a" } });
  });

  it("(1, control) a call that started after the wait is a new call", async () => {
    const a = settled(126_000);
    const store = new FileWriteAheadPaymentStore(newWal());
    await store.recordSignedInFlight(a);
    expect(await guard(store, 5_000, [a])).toBe("signed");
  });

  it.each([
    ["file", () => new FileWriteAheadPaymentStore(newWal())],
    ["memory", () => new InMemoryPaymentAttemptStore()],
  ] as const)("(2, %s) a late SETTLED_CONFIRMED keeps the state and the time, and adds what it knows", async (_n, make) => {
    const store: PaymentAttemptStore = make();
    await store.recordSignedInFlight(rec("a"));
    const at = iso(Date.now() - 1_000);
    await store.updateAttemptState("a", { state: "RECONCILED_SETTLED", updatedAtUtc: at });
    await store.updateAttemptState("a", { state: "SETTLED_CONFIRMED", updatedAtUtc: iso(), httpStatus: 200, txHash: "0xfeed" });
    const now = await store.findRecentReconciledSettled!(D, 120_000);
    expect(now).toMatchObject({ attemptId: "a", state: "RECONCILED_SETTLED", updatedAtUtc: at, httpStatus: 200, txHash: "0xfeed" });
  });

  it("(2, control) OUTCOME_UNKNOWN still replaces it: the next call reconciles again", async () => {
    const store = new FileWriteAheadPaymentStore(newWal());
    await store.recordSignedInFlight(rec("a"));
    await store.updateAttemptState("a", { state: "RECONCILED_SETTLED", updatedAtUtc: iso() });
    await store.updateAttemptState("a", { state: "OUTCOME_UNKNOWN", updatedAtUtc: iso() });
    expect((await store.listUnresolved()).map((r) => r.state)).toEqual(["OUTCOME_UNKNOWN"]);
  });

  it.each(PATHS)("(2, %s) A pays and waits; B finds it settled; A's answer comes; C, inside the wait, is not signed", async (_n, call) => {
    const wal = newWal();
    const sent = deferred();
    const answer = deferred();
    const w = world({
      onPaid: async (_k, p) => {
        sent.resolve();
        await answer.promise;
        return p.url.endsWith("/mcp") ? Response.json({ jsonrpc: "2.0", id: 1, result: { content: [] } }) : Response.json({ ok: true }, { headers: p.receipt });
      },
    });
    const a = call(w, wal);
    await sent.promise;
    expect(await call(w, wal)).toBe(false); // B
    expect(await states(wal)).toEqual(["RECONCILED_SETTLED"]);
    answer.resolve();
    expect(await a).toBe(true); // A's caller gets its answer as before
    expect(await call(w, wal)).toBe(false); // C
    expect(w.paid).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("build-22 3: safe_x402_request records the payment as settled once it has read the answer", { timeout: 30_000 }, () => {
  /** A 200 whose body gives one chunk, then waits for `then`. */
  const stream = (headers: Record<string, string>, then: (c: ReadableStreamDefaultController<Uint8Array>) => unknown) =>
    new Response(
      new ReadableStream<Uint8Array>({
        async start(c) {
          c.enqueue(new TextEncoder().encode('{"part":1}'));
          await then(c);
        },
      }),
      { headers },
    );

  it.each([
    ["with a settlement receipt", true],
    ["without one", false],
  ])("(3) the answer is cut, %s: OUTCOME_UNKNOWN, and the same call is reconciled, not signed", async (_n, withReceipt) => {
    const wal = newWal();
    const w = world({ onPaid: (_k, p) => stream(withReceipt ? p.receipt : {}, (c) => c.error(new TypeError("terminated"))) });
    const first = await safeRequest(bridge(w, { walFilePath: wal }));
    expect(first).toMatchObject({ isError: true, code: "OUTCOME_UNKNOWN", doNotRetryUntilReconciled: true });
    expect(await states(wal)).toEqual(["OUTCOME_UNKNOWN"]);
    expect(await safeRequest(bridge(w, { walFilePath: wal }))).toMatchObject({ isError: true, code: "RECONCILED_SETTLED", doNotRetry: true });
    expect(w.paid).toHaveLength(1);
  });

  it("(3) until the end of the answer the WAL says SIGNED_IN_FLIGHT; then SETTLED_CONFIRMED with status and hash", async () => {
    const wal = newWal();
    const reading = deferred();
    const end = deferred();
    const w = world({
      onPaid: (_k, p) =>
        stream(p.receipt, async (c) => {
          reading.resolve();
          await end.promise;
          c.close();
        }),
    });
    const first = safeRequest(bridge(w, { walFilePath: wal }));
    await reading.promise;
    await new Promise((r) => setTimeout(r, 50));
    expect(await states(wal)).toEqual(["SIGNED_IN_FLIGHT"]);
    end.resolve();
    expect(await first).toMatchObject({ isError: false, httpStatus: 200, data: { part: 1 } });
    const [r] = (await new FileWriteAheadPaymentStore(wal).walView()).records;
    expect(r).toMatchObject({ state: "SETTLED_CONFIRMED", httpStatus: 200, txHash: r!.nonce });
  });

  it("(3) the answer was read but that cannot be recorded: the caller still gets it, and the record stays in flight", async () => {
    const inner = new InMemoryPaymentAttemptStore();
    const attemptStore: PaymentAttemptStore = {
      recordSignedInFlight: (r) => inner.recordSignedInFlight(r),
      updateAttemptState: () => {
        throw Object.assign(new Error("ENOSPC"), { code: "ENOSPC" });
      },
      listUnresolved: () => inner.listUnresolved(),
      findRecentReconciledSettled: (...a) => inner.findRecentReconciledSettled(...a), // build-25: asked of a store of one's own
    };
    const w = world({ onPaid: (_k, p) => stream(p.receipt, (c) => c.close()) });
    expect(await safeRequest(bridge(w, { attemptStore, allowCustomAttemptStore: true }))).toMatchObject({ isError: false, data: { part: 1 } });
    expect(inner.getAll().map((r) => r.state)).toEqual(["SIGNED_IN_FLIGHT"]);
    expect(events()).toContain("wal_update_settled_failed");
  });

  it("(3, a known limit) the SDK used directly records it at the 200's headers", async () => {
    const wal = newWal();
    const w = world({ onPaid: (_k, p) => stream(p.receipt, () => {}) });
    await sdk(w, new FileWriteAheadPaymentStore(wal))(TARGET, POST);
    expect(await states(wal)).toEqual(["SETTLED_CONFIRMED"]);
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("build-22 4: calls that ran together, with a store in memory", { timeout: 30_000 }, () => {
  const outcome = (p: Promise<Response>) => p.then(() => "paid", (e: unknown) => (e instanceof X402OutcomeUnknownError ? `refused:${e.attempt.state}` : String(e)));

  it.each([
    ["the default store", () => new InMemoryPaymentAttemptStore()],
    ["a store that dropped the settled record", () => new InMemoryPaymentAttemptStore({ maxEntries: 1 })],
  ])("(4, %s) the second call's 402 comes after the first is paid: signed once", async (_n, make) => {
    const store = make();
    const late = deferred();
    const w = world({ onUnpaid: (n) => (n === 2 ? late.promise : undefined) });
    const safeFetch = sdk(w, store);
    const first = outcome(safeFetch(TARGET, POST));
    const second = outcome(safeFetch(TARGET, POST));
    expect(await first).toBe("paid");
    store.prune();
    late.resolve();
    expect(await second).toBe("refused:SETTLED_CONFIRMED");
    expect(w.paid).toHaveLength(1);
  });

  it("(4) three at once, the third waiting behind the second's look at the chain: signed once", async () => {
    const sent = deferred();
    const answer = deferred();
    const w = world({
      onPaid: async (_k, p) => {
        sent.resolve();
        await answer.promise;
        return Response.json({ ok: true }, { headers: p.receipt });
      },
    });
    const safeFetch = sdk(w, undefined, { settledRetryCooldownMs: 0 }); // no wait: only the overlap can stop them
    const first = outcome(safeFetch(TARGET, POST));
    await sent.promise;
    const others = [outcome(safeFetch(TARGET, POST)), outcome(safeFetch(TARGET, POST))];
    expect((await Promise.all(others)).every((o) => o.startsWith("refused:"))).toBe(true);
    answer.resolve();
    expect(await first).toBe("paid");
    expect(w.paid).toHaveLength(1);
  });

  it("(4) two safe_x402_request of one bridge without a file: signed once", async () => {
    const late = deferred();
    const w = world({ onUnpaid: (n) => (n === 2 ? late.promise : undefined) });
    const b = bridge(w);
    const first = safeRequest(b);
    const second = safeRequest(b);
    expect(await first).toMatchObject({ isError: false });
    late.resolve();
    expect(await second).toMatchObject({ isError: true, code: "SETTLED_CONFIRMED", doNotRetry: true });
    expect(w.paid).toHaveLength(1);
  });

  it("(4, control) one after the other: two calls, two payments", async () => {
    const w = world();
    const safeFetch = sdk(w, undefined);
    expect(await outcome(safeFetch(TARGET, POST))).toBe("paid");
    expect(await outcome(safeFetch(TARGET, POST))).toBe("paid");
    expect(w.paid).toHaveLength(2);
  });

  it("(4) the wait is judged as of the call's start", async () => {
    const store = new InMemoryPaymentAttemptStore();
    store.recordSignedInFlight(rec("a", { state: "RECONCILED_SETTLED", updatedAtUtc: iso(Date.now() - 122_000) }));
    expect(await guard(store, 5_000)).toMatchObject({ kind: "cooldown" });
    expect(await guard(store, 1_000)).toBe("signed");
  });

  it("(4) a settlement is kept while a call that started before it runs, and dropped after", () => {
    const mutex = createKeyedMutex();
    const old = startCall(mutex);
    const payer = startCall(mutex);
    noteSettled(mutex, D, rec("a"));
    const later = startCall(mutex);
    endCall(payer);
    expect(settledSince(old, D)?.attemptId).toBe("a");
    expect(settledSince(later, D)).toBeNull();
    endCall(old);
    expect(settledSince(old, D)).toBeNull(); // dropped: only `later` runs, and it started after
    endCall(later);
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("build-22 5: route-plan and recommend use the failover's own arrival copy", { timeout: 30_000 }, () => {
  it.each(["route-plan", "recommend"] as const)("(5, %s) paid by another process just after this failover started: not signed again", async (strategy) => {
    const wal = newWal();
    const w = world({ onPaid: () => Response.json({}) }); // not a signed plan: each failover ends there
    const failover = (attemptStore: PaymentAttemptStore, own = false) =>
      fetchWithSafeFailover({ safeFetch: sdk(w, attemptStore, { allowCustomAttemptStore: own }), need: "search", strategy, foundryOrigin: FOUNDRY, rawFetch: w.rawFetch });
    const mine = new FileWriteAheadPaymentStore(wal);
    let views = 0;
    const walView = mine.walView.bind(mine);
    mine.walView = async () => {
      const v = await walView();
      if ((views += 1) === 1) await failover(new FileWriteAheadPaymentStore(wal)).catch(() => {}); // the other process
      return v;
    };
    // build-25: a built-in store with a method replaced (walView above) is a store of this test's own.
    await expect(failover(mine, true)).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expect(w.paid.map((p) => p.url)).toEqual([`${FOUNDRY}/v1/x402/${strategy}`]);
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("build-22 6: a signed request never follows a redirect", { timeout: 30_000 }, () => {
  it.each([
    ["follow, asked for", TARGET, { ...POST, redirect: "follow" }, "manual"],
    ["a Request object's default", new Request(TARGET, POST), undefined, "manual"],
    ["nothing asked for", TARGET, POST, "manual"],
    ["error, asked for", TARGET, { ...POST, redirect: "error" }, "error"],
  ] as const)("(6) %s", async (_n, input, init, want) => {
    const w = world();
    await sdk(w, undefined)(input, init as RequestInit | undefined);
    expect(w.paid.map((p) => p.init.redirect)).toEqual([want]);
  });

  it("(6) also when the adapter signs only on its second try (the constructor's own fetch)", async () => {
    const w = world();
    const base = createBaseUsdcPaymentAdapter(KEY);
    let tries = 0;
    const paymentAdapter = {
      ...base,
      createPaymentHeaders: async (...a: Parameters<typeof base.createPaymentHeaders>) =>
        (tries += 1) === 1 ? (null as unknown as Record<string, string>) : base.createPaymentHeaders(...a),
    };
    await sdk(w, undefined, { paymentAdapter })(TARGET, { ...POST, redirect: "follow" });
    expect(w.paid.map((p) => p.init.redirect)).toEqual(["manual"]);
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("build-22 7: a delivery report that fails changes nothing about the payment", { timeout: 30_000 }, () => {
  it("(7) waitUntil throws: the answer is returned, and a failover pays one URL", async () => {
    const w = world();
    const safeFetch = sdk(w, undefined, {
      telemetry: {
        waitUntil: () => {
          throw new TypeError("Illegal invocation");
        },
      },
    });
    const r = await fetchWithSafeFailover({ safeFetch, candidates: [TARGET, FALLBACK], requestInit: POST });
    expect(r.selectedUrl).toBe(TARGET);
    expect(w.paid.map((p) => p.url)).toEqual([TARGET]);
    expect(events()).toContain("telemetry_wait_until_failed");
  });

  it("(7) waitUntil returns a promise that fails: no unhandled rejection", async () => {
    const waitUntil = (() => Promise.reject(new Error("closed"))) as unknown as (p: Promise<unknown>) => void;
    const res = await sdk(world(), undefined, { telemetry: { waitUntil } })(TARGET, POST);
    expect(res.ok).toBe(true);
    await new Promise((r) => setTimeout(r, 20));
    expect(unhandled).toEqual([]);
  });

  it("(7) the body is already read when the report wants a copy: no unhandled rejection, the call stays settled", async () => {
    const store = new InMemoryPaymentAttemptStore();
    const w = world({ onPaid: () => Response.json({ ok: true }) }); // no receipt: the report looks for the hash
    const res = await sdk(w, store, {
      telemetry: {},
      resolveMissingTxHash: async () => null,
      validateDelivery: () => new Promise<boolean>((r) => setTimeout(() => r(true), 20)),
    })(TARGET, POST);
    expect(await res.json()).toEqual({ ok: true });
    await new Promise((r) => setTimeout(r, 60));
    expect(unhandled).toEqual([]);
    expect(events()).toContain("telemetry_failed");
    expect(store.getAll().map((r) => r.state)).toEqual(["SETTLED_CONFIRMED"]);
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("build-22 8: what safe_x402_request answers when it cut the answer itself", { timeout: 30_000 }, () => {
  /** The bridge's own 30 s limit runs out after 60 ms instead. */
  const shortLimit = () => {
    const real = AbortSignal.timeout.bind(AbortSignal);
    vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => real(ms === 30_000 ? 60 : ms));
  };
  const cut = (signal: AbortSignal, fail: (reason: unknown) => void) => signal.addEventListener("abort", () => fail(signal.reason));

  it.each([
    ["while the answer is read", (p: Paid) => new Response(new ReadableStream({ start: (c) => cut(p.init.signal!, (r) => c.error(r)) }), { headers: p.receipt })],
    ["before the answer starts", (p: Paid) => new Promise<Response>((_ok, no) => cut(p.init.signal!, no))],
  ])("(8) its time limit, %s", async (_n, onPaid) => {
    shortLimit();
    const r = await safeRequest(bridge(world({ onPaid: (_k, p) => onPaid(p) })));
    expect(r).toMatchObject({ isError: true, code: "OUTCOME_UNKNOWN", timedOut: true, doNotRetry: true });
    expect(r.retryAdvice).toMatch(/30-second limit.*may already have settled.*pays again/);
  });

  it("(8, control) the limit runs out before anything is signed: no word of a payment", async () => {
    shortLimit();
    const w = world({ onUnpaid: () => new Promise((_ok, no) => setTimeout(() => no(new DOMException("timed out", "TimeoutError")), 80)) });
    const r = await safeRequest(bridge(w));
    expect(r.isError).toBe(true);
    expect(r).not.toHaveProperty("timedOut");
    expect(w.paid).toHaveLength(0);
  });

  it.each([
    ["one byte more than the limit", LIMIT + 1, true],
    ["exactly the limit", LIMIT, false],
  ])("(8) its size limit: %s", async (_n, size, truncated) => {
    const wal = newWal();
    const w = world({ onPaid: (_k, p) => new Response("x".repeat(size), { headers: p.receipt }) });
    const r = await safeRequest(bridge(w, { walFilePath: wal }));
    expect(r.isError).toBe(false);
    expect(r.data).toHaveLength(LIMIT);
    expect(r.truncated).toBe(truncated ? true : undefined);
    if (truncated) expect(r.truncatedNote).toMatch(/pays again/);
    expect(await states(wal)).toEqual(["SETTLED_CONFIRMED"]);
    expect(readFileSync(wal, "utf8")).not.toContain("OUTCOME_UNKNOWN");
  });
});
