/**
 * build-23 (relay 26): the Oracle's stage only. The target's own guards are as they were.
 *  A  an Oracle payment that ran together with this call and is settled does not refuse it (as in 0.4.6)
 *  B  a call that would be refused is refused before the Oracle's fee is paid for it
 * build-24 (relay 27):
 *  D  a store without a payment lock that answers late: a payment settled meanwhile is still seen
 *  E  a call whose own signal is aborted signs nothing any more
 * No network: the payee, the Oracle (its verdicts signed with a key made here), the chain and its RPC are the
 * `world` below.
 */
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  FileWriteAheadPaymentStore,
  FoundryLocalMcpBridge,
  InMemoryPaymentAttemptStore,
  OFFICIAL_BASE_USDC,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  fetchWithSafeFailover,
  type PaymentAttemptStore,
} from "../packages/x402-safe-fetch/src/index.js";
import { endCall, noteSettled } from "../packages/x402-safe-fetch/src/callLedger.js";
import { readArrival, runGuardedPaidSection, type PaidSectionBlock } from "../packages/x402-safe-fetch/src/paidSection.js";
import { createKeyedMutex } from "../packages/x402-safe-fetch/src/walStore.js";
import type { PaymentAttemptRecord } from "../packages/x402-safe-fetch/src/types.js";

const KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const FOUNDRY = "https://foundry.example.test";
const TARGET = "https://api.example.test/paid";
const RPC = "https://rpc.example.test";
const PAYTO = `0x${"11".repeat(20)}`;
const newWal = () => join(mkdtempSync(join(tmpdir(), "p02-b23-")), "wal.jsonl");
const b64 = (o: unknown) => btoa(JSON.stringify(o));
const iso = (ms = Date.now()) => new Date(ms).toISOString();

const { publicKey, privateKey } = generateKeyPairSync("ed25519");
const canonical = (v: any): string =>
  v === null || typeof v !== "object"
    ? JSON.stringify(v)
    : `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`).join(",")}}`;
function verdictFor(targetUrl: string) {
  const terms = { payTo: PAYTO, asset: OFFICIAL_BASE_USDC, amountAtomic: "2000" };
  const signed = { targetUrl, verdict: "SAFE_TO_PAY", trustScore: 90, probedAtUtc: iso() };
  const snapshotSha256 = "c".repeat(64);
  const probeSha256 = createHash("sha256").update(canonical({ ...signed, ...terms, ledgerSnapshotSha256: snapshotSha256 })).digest("hex");
  return {
    ...signed,
    httpStatus: 402,
    latencyMs: 1,
    x402Version: 2,
    paymentTerms: terms,
    historicalReputation: { ledgerProof: { snapshotSha256 } },
    findings: [],
    probeSha256,
    cryptographicAttestation: {
      alg: "EdDSA",
      kid: "k1",
      jwksUrl: `${FOUNDRY}/.well-known/jwks.json`,
      digestSha256: probeSha256,
      signatureBase64Url: sign(null, Buffer.from(`muf-verdict-v1:${probeSha256}`), privateKey).toString("base64url"),
    },
  };
}

interface WorldOptions {
  /** The target's answer to its n-th signed request (1 = the first). The chain shows it paid by then. */
  onTargetPaid?: (n: number, receipt: Record<string, string>) => Response | Promise<Response>;
  /** Runs before the Oracle's n-th unpaid request is answered. */
  onOracleUnpaid?: (n: number) => unknown;
  /** Runs once the Oracle's n-th fee is on chain, before its answer. */
  onOraclePaid?: (n: number) => unknown;
}
function world(opts: WorldOptions = {}) {
  const onChain = new Set<string>();
  const paid = { oracle: 0, target: 0, bodies: [] as string[] };
  let oracleUnpaid = 0;
  const rawFetch = async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    const url = String(input);
    if (init.signal?.aborted) throw init.signal.reason; // as a real fetch does: nothing is sent
    if (url.endsWith("/.well-known/jwks.json")) {
      return Response.json({ keys: [{ ...publicKey.export({ format: "jwk" }), kid: "k1" }] });
    }
    if (url.startsWith(RPC)) {
      const q = JSON.parse(String(init.body));
      if (q.method === "eth_getBlockByNumber") {
        const timestamp = `0x${Math.floor(Date.now() / 1000).toString(16)}`;
        return Response.json({ jsonrpc: "2.0", id: q.id, result: { number: "0x10", timestamp, hash: `0x${"ab".repeat(32)}` } });
      }
      const used = onChain.has(`0x${String(q.params[0].data).slice(-64)}`);
      return Response.json({ jsonrpc: "2.0", id: q.id, result: `0x${"0".repeat(63)}${used ? "1" : "0"}` });
    }
    const isOracle = url.includes("/v1/oracle/");
    const signature = new Headers(init.headers).get("payment-signature");
    if (!signature) {
      if (isOracle) await opts.onOracleUnpaid?.((oracleUnpaid += 1));
      const accepts = [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: PAYTO, amount: "2000", maxTimeoutSeconds: 300 }];
      return new Response("pay first", { status: 402, headers: { "PAYMENT-REQUIRED": b64({ x402Version: 2, accepts }) } });
    }
    const nonce = JSON.parse(atob(signature)).payload.authorization.nonce as string;
    onChain.add(nonce.toLowerCase());
    const receipt = { "PAYMENT-RESPONSE": b64({ success: true, transaction: nonce, network: "eip155:8453" }) };
    if (isOracle) {
      paid.oracle += 1;
      await opts.onOraclePaid?.(paid.oracle);
      return Response.json(verdictFor(JSON.parse(String(init.body)).targetUrl), { headers: receipt });
    }
    paid.target += 1;
    paid.bodies.push(String(init.body));
    return opts.onTargetPaid?.(paid.target, receipt) ?? Response.json({ ok: true }, { headers: receipt });
  };
  return { rawFetch, paid };
}
type World = ReturnType<typeof world>;

const sdk = (w: World, attemptStore: PaymentAttemptStore, over: Partial<Parameters<typeof createSafeX402Fetch>[0]> = {}) =>
  createSafeX402Fetch({
    foundryOrigin: FOUNDRY,
    rpcUrls: [RPC],
    paymentAdapter: createBaseUsdcPaymentAdapter(KEY),
    attemptStore,
    telemetry: { enabled: false },
    rawFetch: w.rawFetch,
    ...over,
  });
const bridge = (w: World, over: ConstructorParameters<typeof FoundryLocalMcpBridge>[0]) =>
  new FoundryLocalMcpBridge({
    foundryOrigin: FOUNDRY,
    privateKeyHex: KEY,
    rpcUrls: [RPC],
    rawFetch: w.rawFetch,
    dnsLookup: async () => ["93.184.216.34"],
    ...over,
  });
const safeRequest = async (b: FoundryLocalMcpBridge, body: string, more: object = {}): Promise<Record<string, any>> => {
  const params = { name: "safe_x402_request", arguments: { url: TARGET, method: "POST", body, ...more } };
  const r = (await b.handleRpcMessage({ jsonrpc: "2.0", id: 7, method: "tools/call", params })) as any;
  return { isError: r.result.isError === true, ...r.result.structuredContent };
};

/** A caller is one process: a function that makes one call with this body and tells whether it was answered. */
type Caller = (body: string) => Promise<boolean>;
const sdkCaller = (f: ReturnType<typeof createSafeX402Fetch>): Caller => (body) =>
  f(TARGET, { method: "POST", body }).then((r) => r.ok, () => false);
const bridgeCaller = (b: FoundryLocalMcpBridge): Caller => async (body) => !(await safeRequest(b, body)).isError;
/** Two callers that see each other's payments, in each way there is. */
const PAIRS: Array<[string, (w: World) => [Caller, Caller]]> = [
  ["SDK, one process in memory", (w) => {
    const c = sdkCaller(sdk(w, new InMemoryPaymentAttemptStore()));
    return [c, c];
  }],
  ["SDK, two processes on one WAL", (w) => {
    const wal = newWal();
    return [sdkCaller(sdk(w, new FileWriteAheadPaymentStore(wal))), sdkCaller(sdk(w, new FileWriteAheadPaymentStore(wal)))];
  }],
  ["safe_x402_request, one process in memory", (w) => {
    const c = bridgeCaller(bridge(w, { attemptStore: new InMemoryPaymentAttemptStore() }));
    return [c, c];
  }],
  ["safe_x402_request, two processes on one WAL", (w) => {
    const wal = newWal();
    return [bridgeCaller(bridge(w, { walFilePath: wal })), bridgeCaller(bridge(w, { walFilePath: wal }))];
  }],
];

/** The second call starts first and waits for the Oracle's 402 until the first call is wholly done. */
async function overlapped(pair: (w: World) => [Caller, Caller], bodies: [string, string]) {
  let secondAtOracle!: () => void;
  let firstDone!: () => void;
  const atOracle = new Promise<void>((r) => (secondAtOracle = r));
  const done = new Promise<void>((r) => (firstDone = r));
  const w = world({
    onOracleUnpaid: async (n) => {
      if (n !== 1) return;
      secondAtOracle();
      await done;
    },
  });
  const [first, second] = pair(w);
  const secondCall = second(bodies[1]);
  await atOracle;
  const firstOk = await first(bodies[0]);
  firstDone();
  return { firstOk, secondOk: await secondCall, paid: w.paid };
}

afterEach(() => {
  vi.restoreAllMocks();
});

// ---------------------------------------------------------------------------------------------------------
describe("build-23 A: two calls of one URL share the Oracle's call, not the target's", { timeout: 30_000 }, () => {
  it.each(PAIRS)("(A) %s: different bodies: the Oracle of the first is settled: both targets are paid, once each", async (_n, pair) => {
    const r = await overlapped(pair, ['{"q":1}', '{"q":2}']);
    expect(r).toMatchObject({ firstOk: true, secondOk: true, paid: { target: 2, oracle: 2 } });
    expect(r.paid.bodies).toEqual(['{"q":1}', '{"q":2}']);
  });

  it.each(PAIRS)("(A) %s: the same body: the target is still paid once", async (_n, pair) => {
    const r = await overlapped(pair, ['{"q":1}', '{"q":1}']);
    expect(r).toMatchObject({ firstOk: true, secondOk: false, paid: { target: 1 } });
  });
});

const D = "digest-23";
const rec = (id: string, over: Partial<PaymentAttemptRecord> = {}): PaymentAttemptRecord => ({
  attemptId: id,
  requestDigest: D,
  targetUrl: TARGET,
  method: "POST",
  authorizer: `0x${"12".repeat(20)}`,
  payTo: PAYTO,
  asset: OFFICIAL_BASE_USDC,
  amountAtomic: "2000",
  nonce: `0x${"a".repeat(64)}`,
  validBefore: String(Math.floor(Date.now() / 1000) + 300),
  state: "SIGNED_IN_FLIGHT",
  createdAtUtc: iso(),
  updatedAtUtc: iso(),
  ...over,
});
type Over = Partial<Parameters<typeof runGuardedPaidSection<"signed" | PaidSectionBlock>>[0]>;
/** The guard alone, on a WAL, for a call that found `before` in it at its start. */
const guard = (store: PaymentAttemptStore, before: PaymentAttemptRecord[], over: Over) =>
  runGuardedPaidSection<"signed" | PaidSectionBlock>({
    store,
    digestMutex: createKeyedMutex(),
    requestDigest: D,
    settledRetryCooldownMs: 120_000,
    arrival: { kind: "view", atMs: Date.now(), view: { records: before, compaction: null } },
    localCooldownGet: () => null,
    localCooldownSet: () => {},
    reconcile: () => null,
    onBlocked: (b) => b,
    signAndRecord: async () => "signed",
    ...over,
  });
const walWith = async (...records: PaymentAttemptRecord[]) => {
  const store = new FileWriteAheadPaymentStore(newWal());
  for (const r of records) await store.recordSignedInFlight(r);
  return store;
};
const notSettled = async () => ({ status: "CONFIRMED_NOT_SETTLED", safeToRetry: true }) as any;

describe("build-23 A: what still refuses the Oracle's fee", { timeout: 30_000 }, () => {
  const paysAgainOnceSettled = true;
  const confirmed = rec("a", { state: "SETTLED_CONFIRMED" });

  it("(A) settled since this call started: paid again for the Oracle, refused for any other call", async () => {
    expect(await guard(await walWith(confirmed), [], { paysAgainOnceSettled })).toBe("signed");
    expect(await guard(await walWith(confirmed), [], {})).toMatchObject({ kind: "settledTogether" });
  });

  it("(A) in flight when this call started, settled now: the same", async () => {
    expect(await guard(await walWith(confirmed), [rec("a")], { paysAgainOnceSettled })).toBe("signed");
    expect(await guard(await walWith(confirmed), [rec("a")], {})).toMatchObject({ kind: "settledTogether" });
  });

  it("(A) found settled on chain since this call started (RECONCILED_SETTLED): refused", async () => {
    const store = await walWith(rec("a", { state: "RECONCILED_SETTLED" }));
    expect(await guard(store, [], { paysAgainOnceSettled })).toMatchObject({ kind: "settledTogether" });
  });

  it("(A) in flight when this call started, gone now: refused", async () => {
    expect(await guard(await walWith(), [rec("a")], { paysAgainOnceSettled })).toMatchObject({ kind: "settledTogether", gone: true });
  });

  it("(A) unresolved now: refused", async () => {
    expect(await guard(await walWith(rec("a")), [], { paysAgainOnceSettled })).toMatchObject({ kind: "unresolved" });
  });

  it("(A) unresolved when this call looked, settled while it looked at the chain: refused", async () => {
    const store = await walWith(rec("a"));
    const reconcile = async () => {
      await store.updateAttemptState("a", { state: "SETTLED_CONFIRMED", updatedAtUtc: iso() });
      return notSettled();
    };
    expect(await guard(store, [], { paysAgainOnceSettled, reconcile })).toMatchObject({ kind: "settledTogether" });
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("build-23 B: no Oracle fee for a call that is refused", { timeout: 30_000 }, () => {
  const cut = (receipt: Record<string, string>) =>
    new Response(
      new ReadableStream({
        start(c) {
          c.enqueue(new TextEncoder().encode('{"part":1,'));
          setTimeout(() => c.error(new TypeError("terminated")), 5);
        },
      }),
      { headers: receipt },
    );

  it.each([
    ["on a WAL", () => ({ walFilePath: newWal() })],
    ["in memory", () => ({ attemptStore: new InMemoryPaymentAttemptStore() })],
  ])("(B) safe_x402_request %s: the answer was cut, then the same call 4 times: target 1, Oracle 1", async (_n, store) => {
    const w = world({ onTargetPaid: (_k, receipt) => cut(receipt) });
    const b = bridge(w, store());
    const answers = [await safeRequest(b, "{}")];
    const spent = answers[0]!.sessionSpentUsd;
    for (let i = 0; i < 4; i++) answers.push(await safeRequest(b, "{}"));
    expect(w.paid).toMatchObject({ target: 1, oracle: 1 });
    for (const a of answers.slice(1)) {
      expect(a.isError).toBe(true);
      expect(a.code).not.toBe("ORACLE_STAGE_FAILED"); // the target's own refusal, not the Oracle's
      expect(a.sessionSpentUsd).toBe(spent);
    }
  });

  it("(B) the earlier payment is proven not settled: the call is paid, after one Oracle fee", async () => {
    const w = world({
      onTargetPaid: (n, receipt) => {
        if (n === 1) throw new TypeError("connection dropped");
        return Response.json({ ok: true }, { headers: receipt });
      },
    });
    const wal = newWal();
    await expect(sdk(w, new FileWriteAheadPaymentStore(wal), { paidProbeThresholdUsd: 999 })(TARGET, { method: "POST", body: "{}" })).rejects.toThrow();
    // The same record as if its authorization had run out unused.
    const [sent] = (await new FileWriteAheadPaymentStore(wal).walView()).records;
    const store = await walWith({ ...sent!, nonce: `0x${"b".repeat(64)}`, validBefore: String(Math.floor(Date.now() / 1000) - 60) });
    const res = await sdk(w, store)(TARGET, { method: "POST", body: "{}" });
    expect(res.ok).toBe(true);
    expect(w.paid).toMatchObject({ target: 2, oracle: 1 });
    expect((await store.walView()).records.filter((r) => r.targetUrl === TARGET).map((r) => r.state)).toEqual([
      "RECONCILED_NOT_SETTLED",
      "SETTLED_CONFIRMED",
    ]);
  });

  it("(B) the look writes nothing when it lets the call go on, and the real guard proves the record again", async () => {
    const store = await walWith(rec("a", { state: "OUTCOME_UNKNOWN" }));
    const reconcile = vi.fn(notSettled);
    expect(await guard(store, [], { lookOnly: true, reconcile })).toBe("signed");
    expect((await store.walView()).records.map((r) => r.state)).toEqual(["OUTCOME_UNKNOWN"]);
    expect(await guard(store, [], { reconcile })).toBe("signed");
    expect(reconcile).toHaveBeenCalledTimes(2);
    expect((await store.walView()).records.map((r) => r.state)).toEqual(["RECONCILED_NOT_SETTLED"]);
  });

  it("(B) after the look the target's 402 is still whole for the payment adapter", async () => {
    const w = world();
    const inner = createBaseUsdcPaymentAdapter(KEY);
    const read: string[] = [];
    const paymentAdapter: typeof inner = {
      ...inner,
      createPaymentHeaders: async (res, parsed) => {
        read.push(await res.clone().text());
        return inner.createPaymentHeaders(res, parsed);
      },
    };
    const f = sdk(w, new InMemoryPaymentAttemptStore(), { paymentAdapter });
    expect((await f(TARGET, { method: "POST", body: "{}" })).ok).toBe(true);
    expect(read).toEqual(["pay first", "pay first"]); // the Oracle's, then the target's
  });

  it("(B) the look allows nothing: paid by another process during the Oracle's step, the target is refused", async () => {
    const wal = newWal();
    let other: Promise<Response> | undefined;
    const w = world({
      onOraclePaid: async () => {
        other = sdk(w, new FileWriteAheadPaymentStore(wal), { paidProbeThresholdUsd: 999 })(TARGET, { method: "POST", body: "{}" });
        await other;
      },
    });
    await expect(sdk(w, new FileWriteAheadPaymentStore(wal))(TARGET, { method: "POST", body: "{}" })).rejects.toMatchObject({
      name: "X402OutcomeUnknownError",
      stage: "target",
    });
    expect((await other)!.ok).toBe(true);
    expect(w.paid).toMatchObject({ target: 1, oracle: 1 });
  });

  it("(B) a call that pays no Oracle fee does not look twice: a verdict already held, or the check skipped", async () => {
    const locks = vi.spyOn(FileWriteAheadPaymentStore.prototype, "withPaymentLock");
    const taken = async (call: () => Promise<Response>) => {
      const before = locks.mock.calls.length;
      expect((await call()).ok).toBe(true);
      return locks.mock.calls.length - before;
    };
    const w = world();
    const f = sdk(w, new FileWriteAheadPaymentStore(newWal()));
    expect(await taken(() => f(TARGET, { method: "POST", body: '{"q":1}' }))).toBe(3); // the look, the Oracle, the target
    expect(await taken(() => f(TARGET, { method: "POST", body: '{"q":2}' }))).toBe(1); // the verdict is held
    const skips = sdk(w, new FileWriteAheadPaymentStore(newWal()), { paidProbeThresholdUsd: 999 });
    expect(await taken(() => skips(TARGET, { method: "POST", body: "{}" }))).toBe(1);
    expect(w.paid).toMatchObject({ target: 3, oracle: 1 });
  });
});

// ---------------------------------------------------------------------------------------------------------
const gate = () => {
  let open!: () => void;
  const opened = new Promise<void>((r) => (open = r));
  return { open, opened };
};
/** A store of the user's own: no payment lock, and every answer comes later. */
function lateStore(hooks: { beforeList?: (n: number) => unknown; beforeUpdate?: () => unknown } = {}) {
  const inner = new InMemoryPaymentAttemptStore();
  let lists = 0;
  const store: PaymentAttemptStore = {
    recordSignedInFlight: async (r) => inner.recordSignedInFlight(r),
    updateAttemptState: async (id, patch) => {
      await hooks.beforeUpdate?.();
      inner.updateAttemptState(id, patch);
    },
    listUnresolved: async () => {
      await hooks.beforeList?.((lists += 1));
      return inner.listUnresolved();
    },
    findRecentReconciledSettled: async (...a) => inner.findRecentReconciledSettled(...a),
  };
  return { inner, store };
}

describe("build-24 D: a store without a payment lock that answers late", { timeout: 30_000 }, () => {
  it.each<[string, (w: World, store: PaymentAttemptStore) => Caller]>([
    // build-25: a store of one's own is let through only with allowCustomAttemptStore.
    ["SDK", (w, store) => sdkCaller(sdk(w, store, { paidProbeThresholdUsd: 999, allowCustomAttemptStore: true }))],
    ["safe_x402_request", (w, attemptStore) => {
      const b = bridge(w, { attemptStore, allowCustomAttemptStore: true });
      return async (body) => !(await safeRequest(b, body, { skipOracleForMicroUsdBelow: 0.05 })).isError;
    }],
  ])("(D) %s: the first call settles while the store answers the second: paid once", async (_n, make) => {
    const [firstSent, firstMayEnd, secondAsks] = [gate(), gate(), gate()];
    let firstCall: Promise<boolean> | undefined;
    const { store } = lateStore({
      beforeList: async (n) => {
        if (n !== 2) return;
        secondAsks.open();
        await firstCall;
      },
    });
    const w = world({
      onTargetPaid: async (n, receipt) => {
        if (n === 1) {
          firstSent.open();
          await firstMayEnd.opened;
        }
        return Response.json({ ok: true }, { headers: receipt });
      },
    });
    const call = make(w, store);
    firstCall = call("{}");
    await firstSent.opened;
    const secondCall = call("{}");
    await secondAsks.opened;
    firstMayEnd.open();
    expect([await firstCall, await secondCall, w.paid.target]).toEqual([true, false, 1]);
  });

  /** The guard alone, for a call that finds one unresolved record in a store without a payment lock. */
  const secondPass = async (when: "chain" | "write") => {
    const digestMutex = createKeyedMutex();
    const settle = () => noteSettled(digestMutex, D, rec("a", { state: "SETTLED_CONFIRMED" }));
    const { inner, store } = lateStore(when === "write" ? { beforeUpdate: settle } : {});
    inner.recordSignedInFlight(rec("a"));
    const arrival = await readArrival(store, digestMutex);
    try {
      return await guard(store, [], {
        digestMutex,
        arrival,
        reconcile: async () => {
          if (when === "write") return notSettled();
          settle();
          return { status: "PENDING_WINDOW", safeToRetry: false } as any;
        },
      });
    } finally {
      endCall(arrival.call);
    }
  };

  it("(D) the second look: settled while the store is told what the chain said: refused", async () => {
    expect(await secondPass("write")).toMatchObject({ kind: "settledTogether" });
  });

  it("(D) settled while the chain is asked: refused as settled, which stops failover, not as unresolved", async () => {
    expect(await secondPass("chain")).toMatchObject({ kind: "settledTogether" });
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("build-24 E: a call whose own signal is aborted signs nothing any more", { timeout: 30_000 }, () => {
  const timedOut = () => new DOMException("The operation was aborted due to timeout", "TimeoutError");
  const notPaid = { name: "X402BlockedError", reasonCode: "ABORTED_BEFORE_SIGNING" };
  const post = { method: "POST", body: "{}" };

  it.each<[string, () => PaymentAttemptStore]>([
    ["on a WAL", () => new FileWriteAheadPaymentStore(newWal())],
    ["in memory", () => new InMemoryPaymentAttemptStore()],
  ])("(E) safe_x402_request %s: the Oracle takes longer than the time limit: only its fee is spent, and the next call is paid", async (_n, make) => {
    const limit = new AbortController();
    const realTimeout = AbortSignal.timeout.bind(AbortSignal);
    let limits = 0;
    vi.spyOn(AbortSignal, "timeout").mockImplementation((ms) => (ms === 30_000 && ++limits === 1 ? limit.signal : realTimeout(ms)));
    const w = world({ onOraclePaid: (n) => n === 1 && limit.abort(timedOut()) });
    const attemptStore = make();
    const recorded = vi.spyOn(attemptStore, "recordSignedInFlight");
    // build-25: a built-in store with a method replaced (the spy) is a store of this test's own.
    const b = bridge(w, { attemptStore, allowCustomAttemptStore: true });
    const cutOff = await safeRequest(b, "{}");
    expect(limits).toBe(1);
    expect(cutOff).toMatchObject({ isError: true, code: "ABORTED_BEFORE_SIGNING", targetSigned: false, signedUsdThisCall: 0.002, sessionSpentUsd: 0.002 });
    expect(cutOff).not.toHaveProperty("doNotRetry");
    expect(recorded.mock.calls.map(([r]) => r.targetUrl)).toEqual([`${FOUNDRY}/v1/oracle/x402-counterparty`]);
    expect(await safeRequest(b, "{}")).toMatchObject({ isError: false, httpStatus: 200 });
    expect(w.paid).toMatchObject({ target: 1, oracle: 2 });
  });

  it.each<[string, (signal: AbortSignal) => [string | Request, RequestInit?]]>([
    ["init", (signal) => [TARGET, { ...post, signal }]],
    ["a Request", (signal) => [new Request(TARGET, { ...post, signal })]],
  ])("(E) SDK, the signal of %s: aborted during the Oracle's step: the payment adapter is not asked for the target", async (_n, args) => {
    const c = new AbortController();
    const w = world({ onOraclePaid: () => c.abort(timedOut()) });
    const paymentAdapter = createBaseUsdcPaymentAdapter(KEY);
    const signed = vi.spyOn(paymentAdapter, "createPaymentHeaders");
    const store = new InMemoryPaymentAttemptStore();
    await expect(sdk(w, store, { paymentAdapter })(...args(c.signal))).rejects.toMatchObject({ ...notPaid, targetUrl: TARGET });
    expect(signed).toHaveBeenCalledTimes(1); // the Oracle's
    expect(store.listUnresolved()).toEqual([]);
  });

  it("(E) aborted while an earlier payment is looked up on Base: not signed, and that result is kept", async () => {
    const c = new AbortController();
    const w = world();
    const rawFetch: typeof w.rawFetch = async (input, init) => {
      if (String(input).startsWith(RPC)) c.abort(timedOut());
      return w.rawFetch(input, init);
    };
    const store = new FileWriteAheadPaymentStore(newWal());
    const f = sdk(w, store, { rawFetch, paidProbeThresholdUsd: 999 });
    const requestDigest = createHash("sha256").update(`POST\n${TARGET}\n{}`).digest("hex");
    await store.recordSignedInFlight(rec("a", { requestDigest, validBefore: String(Math.floor(Date.now() / 1000) - 60) }));
    await expect(f(TARGET, { ...post, signal: c.signal })).rejects.toMatchObject(notPaid);
    expect((await store.walView()).records.map((r) => r.state)).toEqual(["RECONCILED_NOT_SETTLED"]);
    expect((await f(TARGET, post)).ok).toBe(true);
    expect(w.paid.target).toBe(1);
  });

  it("(E) aborted before the Oracle's fee is signed: that is not paid either", async () => {
    const c = new AbortController();
    const w = world({ onOracleUnpaid: () => c.abort(timedOut()) });
    await expect(sdk(w, new InMemoryPaymentAttemptStore())(TARGET, { ...post, signal: c.signal })).rejects.toMatchObject(notPaid);
    expect(w.paid).toMatchObject({ target: 0, oracle: 0 });
  });

  it("(E) failover: the next URL is not paid either", async () => {
    const c = new AbortController();
    const w = world({ onOraclePaid: () => c.abort(timedOut()) });
    const safeFetch = sdk(w, new InMemoryPaymentAttemptStore());
    const run = fetchWithSafeFailover({ safeFetch, candidates: [TARGET, `${TARGET}/2`], requestInit: { ...post, signal: c.signal }, foundryOrigin: FOUNDRY, rawFetch: w.rawFetch });
    await expect(run).rejects.toThrow("All 2 candidate x402 endpoints failed");
    expect(w.paid).toMatchObject({ target: 0, oracle: 1 });
  });
});

// ---------------------------------------------------------------------------------------------------------
// build-26 (relay 36, 8; relay 35a, 1-2). A store without a payment lock: the look right before signing (build-24 D)
// reads what pass 1 saw in flight, too. Up to build-25 no test saw that for the Oracle's fee: with the line that
// remembers it removed (`seenInFlight.add`), every test of "build-23 A" still passed. The guard alone, as above.
describe("build-23 A, on a store without a payment lock (build-26): the Oracle's fee after a payment seen in flight", { timeout: 30_000 }, () => {
  const paysAgainOnceSettled = true;
  const turns = async (n: number) => {
    for (let i = 0; i < n; i += 1) await null;
  };

  it("(A) the built-in in-memory store: the fee is never signed once a payment this call saw in flight is numbered settled", async () => {
    const outcomes = new Set<string>();
    // The earlier payment's 2xx answer is taken in `n` turns of the microtask queue after this call asked the chain:
    // before the second look at the store, between that look and the signing, and after the signing.
    for (let n = 0; n <= 80; n += 1) {
      const digestMutex = createKeyedMutex();
      const store = new InMemoryPaymentAttemptStore();
      store.recordSignedInFlight(rec("a"));
      let settled = false;
      let signedAfterSettled = false;
      // As safeFetch does for a 2xx answer: numbered settled, then the store is told, with no await in between.
      const settle = () => {
        settled = true;
        noteSettled(digestMutex, D, rec("a", { state: "SETTLED_CONFIRMED" }));
        store.updateAttemptState("a", { state: "SETTLED_CONFIRMED", updatedAtUtc: iso() });
      };
      const arrival = await readArrival(store, digestMutex);
      try {
        const out = await guard(store, [], {
          digestMutex,
          arrival,
          paysAgainOnceSettled,
          reconcile: async () => {
            void turns(n).then(settle);
            return notSettled();
          },
          signAndRecord: async () => {
            signedAfterSettled = settled;
            return "signed";
          },
        });
        expect(signedAfterSettled, `settled ${n} turns after the chain was asked`).toBe(false);
        outcomes.add(out === "signed" ? "signed" : out.kind);
      } finally {
        endCall(arrival.call);
      }
    }
    // The turns reach both sides of the signing: refused (as settled together; as unresolved when it settled between
    // this call's two reads of the store, as in 0.4.6), and signed before it settled.
    expect([...outcomes].sort()).toEqual(["settledTogether", "signed", "unresolved"]);
  });

  it("(A) a store of one's own that answers late: settled while the store is told what the chain said: the fee is refused", async () => {
    const digestMutex = createKeyedMutex();
    const { inner, store } = lateStore({ beforeUpdate: () => noteSettled(digestMutex, D, rec("a", { state: "SETTLED_CONFIRMED" })) });
    inner.recordSignedInFlight(rec("a"));
    const arrival = await readArrival(store, digestMutex);
    try {
      expect(await guard(store, [], { digestMutex, arrival, paysAgainOnceSettled, reconcile: notSettled })).toMatchObject({ kind: "settledTogether" });
    } finally {
      endCall(arrival.call);
    }
  });

  it("(A) as 26 A wants it: a fee that settled, and that this call did not see in flight, does not refuse this call's fee", async () => {
    const digestMutex = createKeyedMutex();
    const store = new InMemoryPaymentAttemptStore();
    const arrival = await readArrival(store, digestMutex);
    try {
      // Another call's fee, signed and settled after this call started; this call never saw it in flight.
      store.recordSignedInFlight(rec("a"));
      store.updateAttemptState("a", { state: "SETTLED_CONFIRMED", updatedAtUtc: iso() });
      noteSettled(digestMutex, D, rec("a", { state: "SETTLED_CONFIRMED" }));
      expect(await guard(store, [], { digestMutex, arrival, paysAgainOnceSettled })).toBe("signed");
      // The target itself is refused in the same place (the promise of section 3b).
      expect(await guard(store, [], { digestMutex, arrival })).toMatchObject({ kind: "settledTogether" });
    } finally {
      endCall(arrival.call);
    }
  });
});
