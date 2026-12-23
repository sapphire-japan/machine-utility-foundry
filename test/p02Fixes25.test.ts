/**
 * build-25 (relay 34): the gate at the entries. A store that is not one of the two built in is refused when the
 * fetch or the MCP bridge is made, before anything is asked, signed or recorded, unless
 * `allowCustomAttemptStore: true` is passed and the store has `listUnresolved` and `findRecentReconciledSettled`.
 * The paying path is as it was in build-24.
 * No network: the payee and the chain are the `world` below. The Oracle's check is skipped in every call.
 */
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  FileWriteAheadPaymentStore,
  FoundryLocalMcpBridge,
  InMemoryPaymentAttemptStore,
  OFFICIAL_BASE_USDC,
  X402AttemptStoreError,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  wrapFetchWithSafeX402,
  type PaymentAttemptRecord,
  type PaymentAttemptStore,
} from "../packages/x402-safe-fetch/src/index.js";

const KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const FOUNDRY = "https://foundry.example.test";
const TARGET = "https://api.example.test/paid";
const RPC = "https://rpc.example.test";
const PAYTO = `0x${"11".repeat(20)}`;
const newWal = () => join(mkdtempSync(join(tmpdir(), "p02-b25-")), "wal.jsonl");
const b64 = (o: unknown) => btoa(JSON.stringify(o));

function world() {
  const seen = { asked: 0, paid: 0 };
  const onChain = new Set<string>();
  const rawFetch = async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    seen.asked += 1;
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
    const signature = new Headers(init.headers).get("payment-signature");
    if (!signature) {
      const accepts = [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: PAYTO, amount: "2000", maxTimeoutSeconds: 300 }];
      return new Response("pay first", { status: 402, headers: { "PAYMENT-REQUIRED": b64({ x402Version: 2, accepts }) } });
    }
    const nonce = JSON.parse(atob(signature)).payload.authorization.nonce as string;
    onChain.add(nonce.toLowerCase());
    if (url === TARGET) seen.paid += 1;
    return Response.json({ ok: true }, { headers: { "PAYMENT-RESPONSE": b64({ success: true, transaction: nonce, network: "eip155:8453" }) } });
  };
  return { rawFetch, seen };
}
type World = ReturnType<typeof world>;

/** What a caller passes for the store, also what the types do not allow. */
interface StoreOptions {
  attemptStore?: unknown;
  allowCustomAttemptStore?: unknown;
}
/** Makes the fetch or the bridge with these options, and gives back one paid call of TARGET (true: answered). */
type Entry = (w: World, o: StoreOptions) => () => Promise<boolean>;
const sdkOptions = (w: World, o: StoreOptions) =>
  ({
    foundryOrigin: FOUNDRY,
    rpcUrls: [RPC],
    paymentAdapter: createBaseUsdcPaymentAdapter(KEY),
    telemetry: { enabled: false },
    rawFetch: w.rawFetch,
    paidProbeThresholdUsd: 999,
    ...o,
  }) as Parameters<typeof createSafeX402Fetch>[0];
const ENTRIES: Array<[string, Entry]> = [
  ["createSafeX402Fetch", (w, o) => {
    const f = createSafeX402Fetch(sdkOptions(w, o));
    return () => f(TARGET, { method: "POST", body: "{}" }).then((r) => r.ok);
  }],
  ["wrapFetchWithSafeX402", (w, o) => {
    const f = wrapFetchWithSafeX402(w.rawFetch, sdkOptions(w, o));
    return () => f(TARGET, { method: "POST", body: "{}" }).then((r) => r.ok);
  }],
  ["new FoundryLocalMcpBridge", (w, o) => {
    const b = new FoundryLocalMcpBridge({
      foundryOrigin: FOUNDRY,
      privateKeyHex: KEY,
      rpcUrls: [RPC],
      rawFetch: w.rawFetch,
      dnsLookup: async () => ["93.184.216.34"],
      ...o,
    } as ConstructorParameters<typeof FoundryLocalMcpBridge>[0]);
    return async () => {
      const params = { name: "safe_x402_request", arguments: { url: TARGET, method: "POST", body: "{}", skipOracleForMicroUsdBelow: 0.05 } };
      const r = (await b.handleRpcMessage({ jsonrpc: "2.0", id: 7, method: "tools/call", params })) as any;
      return r.result.isError !== true;
    };
  }],
];

const REFUSED = { name: "X402AttemptStoreError", code: "ATTEMPT_STORE_NOT_BUILT_IN" };
/** What making it threw (undefined: it was made). */
const refusal = (make: () => unknown): unknown => {
  try {
    make();
  } catch (err) {
    return err;
  }
  return undefined;
};

type StoreFn = "recordSignedInFlight" | "updateAttemptState" | "listUnresolved" | "findRecentReconciledSettled";
/** A store of the user's own, over a built-in one; `omit` leaves functions out, as the type allows for two of them. */
function ownStore(omit: StoreFn[] = []) {
  const inner = new InMemoryPaymentAttemptStore();
  const all = {
    recordSignedInFlight: vi.fn((r: PaymentAttemptRecord) => inner.recordSignedInFlight(r)),
    updateAttemptState: vi.fn((id: string, patch: Parameters<PaymentAttemptStore["updateAttemptState"]>[1]) => inner.updateAttemptState(id, patch)),
    listUnresolved: vi.fn(() => inner.listUnresolved()),
    findRecentReconciledSettled: vi.fn((digest: string, withinMs: number, nowMs?: number) => inner.findRecentReconciledSettled(digest, withinMs, nowMs)),
  };
  const store = Object.fromEntries(Object.entries(all).filter(([name]) => !omit.includes(name as StoreFn))) as unknown as PaymentAttemptStore;
  return { store, inner, touched: () => Object.values(all).reduce((n, f) => n + f.mock.calls.length, 0) };
}
/** As README 3a told up to build-24: an object around the file store that passes everything on. */
function fileWrapper(wal: string) {
  const inner = new FileWriteAheadPaymentStore(wal);
  const store: PaymentAttemptStore = {
    withPaymentLock: (fn) => inner.withPaymentLock(fn),
    recordSignedInFlight: (r) => inner.recordSignedInFlight(r),
    updateAttemptState: (id, patch) => inner.updateAttemptState(id, patch),
    listUnresolved: () => inner.listUnresolved(),
    findRecentReconciledSettled: (...a) => inner.findRecentReconciledSettled(...a),
    patchIfUnchanged: (...a) => inner.patchIfUnchanged(...a),
    listAttemptsOfRequest: (d) => inner.listAttemptsOfRequest(d),
    walView: () => inner.walView(),
    isPaymentLockHeld: () => inner.isPaymentLockHeld(),
  };
  return store;
}

describe.each(ENTRIES)("build-25, %s: only the two built-in stores, unless allowCustomAttemptStore", { timeout: 30_000 }, (_name, entry) => {
  it("a store of your own is refused when it is made: nothing is asked, signed or recorded", () => {
    const w = world();
    const { store, touched } = ownStore();
    const paymentAdapter = { ...createBaseUsdcPaymentAdapter(KEY) };
    const signs = vi.spyOn(paymentAdapter, "createPaymentHeaders");
    const err = refusal(() => entry(w, { attemptStore: store, paymentAdapter } as StoreOptions));
    expect(err).toMatchObject(REFUSED);
    expect(err).toBeInstanceOf(X402AttemptStoreError);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toContain("allowCustomAttemptStore");
    expect(signs).not.toHaveBeenCalled();
    expect(touched()).toBe(0);
    expect(w.seen).toEqual({ asked: 0, paid: 0 });
  });

  it("with allowCustomAttemptStore: true and both functions it is made, and a call is paid once and recorded", async () => {
    const w = world();
    const { store, inner } = ownStore();
    const call = entry(w, { attemptStore: store, allowCustomAttemptStore: true });
    expect(await call()).toBe(true);
    expect(w.seen.paid).toBe(1);
    expect(inner.getAll().map((r) => r.state)).toEqual(["SETTLED_CONFIRMED"]);
  });

  it.each([[undefined], [false], ["true"], [1], [{}]])("allowCustomAttemptStore: %j does not let a store of your own through", (flag) => {
    const w = world();
    const { store, touched } = ownStore();
    expect(refusal(() => entry(w, { attemptStore: store, allowCustomAttemptStore: flag }))).toMatchObject(REFUSED);
    expect(touched()).toBe(0);
    expect(w.seen.asked).toBe(0);
  });

  it.each<[string, StoreFn[]]>([
    ["listUnresolved", ["listUnresolved"]],
    ["findRecentReconciledSettled", ["findRecentReconciledSettled"]],
    ["listUnresolved and findRecentReconciledSettled", ["listUnresolved", "findRecentReconciledSettled"]],
  ])("with the flag, a store without %s is refused, and the refusal names what is missing", (missing, omit) => {
    const w = world();
    const { store, touched } = ownStore(omit);
    const err = refusal(() => entry(w, { attemptStore: store, allowCustomAttemptStore: true }));
    expect(err).toMatchObject(REFUSED);
    expect((err as Error).message).toContain(missing);
    expect(touched()).toBe(0);
    expect(w.seen.asked).toBe(0);
  });

  it.each<[StoreFn]>([["listUnresolved"], ["findRecentReconciledSettled"]])("with the flag, %s that is not a function is refused", (name) => {
    for (const notAFunction of [null, [], "x", {}]) {
      const { store } = ownStore();
      const withIt = { ...store, [name]: notAFunction };
      expect(refusal(() => entry(world(), { attemptStore: withIt, allowCustomAttemptStore: true }))).toMatchObject(REFUSED);
    }
  });

  it("a class that extends a built-in store is a store of your own", async () => {
    class MyMemory extends InMemoryPaymentAttemptStore {}
    class MyFile extends FileWriteAheadPaymentStore {}
    for (const make of [() => new MyMemory(), () => new MyFile(newWal())]) {
      const w = world();
      expect(refusal(() => entry(w, { attemptStore: make() }))).toMatchObject(REFUSED);
      expect(w.seen.asked).toBe(0);
      expect(await entry(w, { attemptStore: make(), allowCustomAttemptStore: true })()).toBe(true);
      expect(w.seen.paid).toBe(1);
    }
  });

  it("an object around the file store that passes everything on (walView too) is a store of your own", () => {
    const w = world();
    expect(refusal(() => entry(w, { attemptStore: fileWrapper(newWal()) }))).toMatchObject(REFUSED);
    expect(w.seen.asked).toBe(0);
    // With the flag it is made: the protection between calls that overlap is not promised for it (README 3b).
    expect(refusal(() => entry(w, { attemptStore: fileWrapper(newWal()), allowCustomAttemptStore: true }))).toBeUndefined();
  });

  it("a built-in store with a method replaced, and a Proxy that wraps its methods, are stores of your own", () => {
    for (const make of [() => new InMemoryPaymentAttemptStore(), () => new FileWriteAheadPaymentStore(newWal())]) {
      const patched = make() as PaymentAttemptStore;
      const before = patched.listUnresolved!.bind(patched);
      patched.listUnresolved = async () => (await before()).slice(0, 0);
      expect(refusal(() => entry(world(), { attemptStore: patched }))).toMatchObject(REFUSED);

      const proxied = new Proxy(make(), {
        get: (target, key) => {
          const value = Reflect.get(target, key);
          return typeof value === "function" ? (...args: unknown[]) => value.apply(target, args) : value;
        },
      });
      expect(refusal(() => entry(world(), { attemptStore: proxied }))).toMatchObject(REFUSED);
    }
  });

  // The review of build-25: the paying path also reads functions that a built-in class does not have (an in-memory
  // store has no withPaymentLock and no walView). One added to a built-in store changes which way a paid call goes,
  // as one replaced does.
  it("a built-in store with a function added, also as a Proxy shows it, is a store of your own", () => {
    const locked = new InMemoryPaymentAttemptStore() as PaymentAttemptStore;
    locked.withPaymentLock = (fn) => fn({ assertHeld: async () => {} });
    locked.walView = async () => ({ records: [], compaction: null });
    expect(refusal(() => entry(world(), { attemptStore: locked }))).toMatchObject(REFUSED);

    for (const name of ["withPaymentLock", "walView", "listAttemptsOfRequest", "isPaymentLockHeld", "patchIfUnchanged"]) {
      const one = new InMemoryPaymentAttemptStore();
      (one as unknown as Record<string, unknown>)[name] = async () => null;
      expect(refusal(() => entry(world(), { attemptStore: one })), name).toMatchObject(REFUSED);
    }

    const shown = new Proxy(new InMemoryPaymentAttemptStore(), {
      get: (target, key, receiver) =>
        key === "walView" ? async () => ({ records: [], compaction: null }) : Reflect.get(target, key, receiver),
    });
    expect(refusal(() => entry(world(), { attemptStore: shown }))).toMatchObject(REFUSED);
  });

  // What the check does not see, as README 3a says: it is made once, and it compares the functions the store shows
  // then. A Proxy that shows exactly the class's own functions is taken as the built-in store it stands for.
  it("not seen: a Proxy that shows the class's own functions", () => {
    expect(refusal(() => entry(world(), { attemptStore: new Proxy(new InMemoryPaymentAttemptStore(), {}) }))).toBeUndefined();
  });

  it.each<[string, () => StoreOptions, number]>([
    ["InMemoryPaymentAttemptStore", () => ({ attemptStore: new InMemoryPaymentAttemptStore() }), 1],
    ["FileWriteAheadPaymentStore", () => ({ attemptStore: new FileWriteAheadPaymentStore(newWal()) }), 1],
    ["attemptStore: false", () => ({ attemptStore: false }), 2],
    ["no attemptStore", () => ({}), _name === "wrapFetchWithSafeX402" ? 2 : 1],
  ])("%s is taken as before, with or without the flag", async (_store, options, paidAfterTwoCalls) => {
    for (const flag of [undefined, true]) {
      const w = world();
      const call = entry(w, { ...options(), allowCustomAttemptStore: flag });
      // The same call at once, twice: paid once where a record is kept, twice where none is (as in build-24).
      const answered = await Promise.all([call(), call()].map((c) => c.catch(() => false)));
      expect(answered.filter(Boolean).length).toBe(paidAfterTwoCalls);
      expect(w.seen.paid).toBe(paidAfterTwoCalls);
    }
  });
});

describe("build-25: the stores of relay 32 (holes 1, 4 and 5) are refused at every entry", () => {
  it.each(ENTRIES)("%s", (_name, entry) => {
    const hole1 = ownStore(["listUnresolved"]).store; // no listUnresolved
    const hole5 = ownStore(["findRecentReconciledSettled"]).store; // no findRecentReconciledSettled
    const inner = new FileWriteAheadPaymentStore(newWal());
    const hole4: PaymentAttemptStore = {
      ...fileWrapper(newWal()),
      walView: async () => {
        await new Promise((r) => setTimeout(r, 5)); // waits inside walView before it reads
        return inner.walView();
      },
    };
    for (const attemptStore of [hole1, hole4, hole5]) {
      const w = world();
      expect(refusal(() => entry(w, { attemptStore }))).toMatchObject(REFUSED);
      expect(w.seen.asked).toBe(0);
    }
    // The flag does not let holes 1 and 5 through either: the function is missing.
    for (const attemptStore of [hole1, hole5]) {
      expect(refusal(() => entry(world(), { attemptStore, allowCustomAttemptStore: true }))).toMatchObject(REFUSED);
    }
  });
});
