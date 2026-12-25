/**
 * build-25 (relay 34): the gate at the entries. A store that is not one of the two built in is refused when the
 * fetch or the MCP bridge is made, before anything is asked, signed or recorded, unless
 * `allowCustomAttemptStore: true` is passed and the store has `listUnresolved` and `findRecentReconciledSettled`.
 * The paying path is as it was in build-24.
 * build-26 (relay 36, 1 to 5), at the end of this file: what the review of build-25 found in the gate.
 *  1  only `undefined`, `null` and `false` are "no store of your own"; `""`, `0` and `NaN` are refused
 *     (0.4.8, build-32: null is the same as undefined at every entry. At the two entries that have a default
 *     store, createSafeX402Fetch and the bridge, "no record" is `false` alone; wrapFetchWithSafeX402 has none)
 *  2  the MCP bridge looks at its store once, when it is made, and passes no flag of its own to its fetch
 *  3  a name of the class or of the store's interface on the store itself, also as a getter, is seen; no getter is run
 *  4  a store of another copy of the package: the refusal says that the package is loaded twice
 *  5  `PaymentAttemptStore` asks for `listUnresolved` and `findRecentReconciledSettled` (a test of the type: tsc)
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

// ---------------------------------------------------------------------------------------------------------
// build-26 (relay 36): what the review of build-25 found in the gate. The paying path is not touched.
const BUILT_IN: Array<[string, () => PaymentAttemptStore, { prototype: object }]> = [
  ["InMemoryPaymentAttemptStore", () => new InMemoryPaymentAttemptStore(), InMemoryPaymentAttemptStore],
  ["FileWriteAheadPaymentStore", () => new FileWriteAheadPaymentStore(newWal()), FileWriteAheadPaymentStore],
];
/** Every name of `PaymentAttemptStore`, as attemptStoreGate.ts lists them. */
const STORE_NAMES = [
  "withPaymentLock",
  "recordSignedInFlight",
  "updateAttemptState",
  "listUnresolved",
  "findRecentReconciledSettled",
  "listRecentReconciledSettled", // build-33 (1.4)
  "patchIfUnchanged",
  "listAttemptsOfRequest",
  "walView",
  "isPaymentLockHeld",
];
const twice = async (call: () => Promise<boolean>) => (await Promise.all([call(), call()].map((c) => c.catch(() => false)))).filter(Boolean).length;

describe.each(ENTRIES)("build-26, %s: the gate after the review of build-25", { timeout: 30_000 }, (name, entry) => {
  // 1: `if (!store) return` let every falsy value through as "no store".
  it.each<[string, unknown]>([['""', ""], ["0", 0], ["NaN", Number.NaN], ["0n", 0n]])(
    "(1) attemptStore: %s is not 'no store': refused, with or without the flag, and nothing is asked",
    (_shown, value) => {
      for (const flag of [undefined, true]) {
        const w = world();
        expect(refusal(() => entry(w, { attemptStore: value, allowCustomAttemptStore: flag }))).toMatchObject(REFUSED);
        expect(w.seen.asked).toBe(0);
      }
    },
  );

  // 0.4.8 (P0-3, build-32): null is the same as undefined at every entry. Up to 0.4.7 createSafeX402Fetch took a
  // null (from JavaScript; the type does not allow it) as "no record" and paid the same call twice here.
  it("(1) undefined and null are 'nothing written' (the entry's default), false is 'no record'; none of them is a store of your own", async () => {
    const byDefault = name === "wrapFetchWithSafeX402" ? 2 : 1; // createSafeX402Fetch and the bridge: an in-memory store; the wrapper: none
    // The same call at once, twice: paid once where a record is kept, twice where none is.
    const paid: Array<[unknown, number]> = [
      [undefined, byDefault],
      [null, byDefault],
      [false, 2], // no record
    ];
    for (const [value, expected] of paid) {
      for (const flag of [undefined, true]) {
        const w = world();
        expect(await twice(entry(w, { attemptStore: value, allowCustomAttemptStore: flag })), String(value)).toBe(expected);
        expect(w.seen.paid, String(value)).toBe(expected);
      }
    }
  });

  // 3: the look compared what the store shows; a getter on the store itself that answers with the class's own
  // function was run and taken as the class's function.
  it.each(BUILT_IN)("(3) %s with a name of its class or of the interface on the object itself, also as a getter: a store of your own; no getter is run", (_n, make, Class) => {
    const ofClass = (fn: string): unknown => Object.getOwnPropertyDescriptor(Class.prototype, fn)?.value;
    // Both kinds of name: those of the interface, and the functions only the class has (`getAll`, `prune`, ...).
    const onlyOfClass = Object.getOwnPropertyNames(Class.prototype).filter(
      (n) => n !== "constructor" && typeof ofClass(n) === "function" && !STORE_NAMES.includes(n),
    );
    expect(onlyOfClass.length).toBeGreaterThan(0);
    for (const fn of [...STORE_NAMES, ...onlyOfClass]) {
      let ran = 0;
      const withGetter = make();
      // Answers as the class does now (also for a name the class does not have: undefined); it can answer otherwise later.
      Object.defineProperty(withGetter, fn, { configurable: true, get: () => ((ran += 1), ofClass(fn)) });
      expect(refusal(() => entry(world(), { attemptStore: withGetter })), `getter ${fn}`).toMatchObject(REFUSED);
      expect(ran, `getter ${fn}`).toBe(0);

      const withValue = make();
      Object.defineProperty(withValue, fn, { configurable: true, writable: true, value: ofClass(fn) });
      expect(refusal(() => entry(world(), { attemptStore: withValue })), `value ${fn}`).toMatchObject(REFUSED);
    }
  });

  it.each(BUILT_IN)("(3) %s as the package makes it has none of these names as its own, also after a paid call", async (_n, make, Class) => {
    const looked = new Set([...Object.getOwnPropertyNames(Class.prototype), ...STORE_NAMES]);
    const store = make();
    const own = () => [...Object.getOwnPropertyNames(store), ...Object.getOwnPropertySymbols(store).map(String)].filter((k) => looked.has(k));
    expect(own()).toEqual([]);
    const w = world();
    expect(await entry(w, { attemptStore: store })()).toBe(true);
    expect(own()).toEqual([]);
    // A second fetch or bridge on the store that was used is made as the first was.
    expect(refusal(() => entry(w, { attemptStore: store }))).toBeUndefined();
  });

  // 4: a store made by another copy of the package has a class of the same name, and is not this copy's class.
  it("(4) a class with a built-in class's name that is not this copy's class: the refusal says the package is loaded twice", () => {
    // A class whose name is `className` (a class written under that name here would be renamed by the test's
    // compiler, since it hides the import; so the name is set).
    const classNamed = (className: string, Base?: new () => object) => {
      const made = Base
        ? class extends Base {}
        : class {
            recordSignedInFlight() {}
            updateAttemptState() {}
            listUnresolved() { return []; }
            findRecentReconciledSettled() { return null; }
          };
      Object.defineProperty(made, "name", { value: className });
      return made;
    };
    for (const className of ["InMemoryPaymentAttemptStore", "FileWriteAheadPaymentStore"]) {
      const OfAnotherCopy = classNamed(className);
      expect(OfAnotherCopy.name).toBe(className);
      const err = refusal(() => entry(world(), { attemptStore: new OfAnotherCopy() })) as Error;
      expect(err).toMatchObject(REFUSED);
      expect(err.message).toContain(`named ${className}`);
      expect(err.message).toContain("loaded twice");
      expect(err.message).toContain("Do not pass allowCustomAttemptStore for that");
    }

    // Not said of any other store of one's own: another name, a subclass of this copy's class (whatever its name),
    // a built-in store that was changed, a Proxy around one.
    const SubclassOfThisCopy = classNamed("InMemoryPaymentAttemptStore", InMemoryPaymentAttemptStore);
    expect(SubclassOfThisCopy.name).toBe("InMemoryPaymentAttemptStore");
    const subclassOfThisCopy = new SubclassOfThisCopy();
    const changed = new InMemoryPaymentAttemptStore() as PaymentAttemptStore;
    changed.listUnresolved = () => [];
    const proxied = new Proxy(new InMemoryPaymentAttemptStore(), { get: (t, k) => (k === "walView" ? async () => null : Reflect.get(t, k)) });
    for (const store of [ownStore().store, subclassOfThisCopy, changed, proxied, fileWrapper(newWal())]) {
      const err = refusal(() => entry(world(), { attemptStore: store })) as Error;
      expect(err).toMatchObject(REFUSED);
      expect(err.message).not.toContain("loaded twice");
    }
  });
});

// 0.4.8 (P0-3, build-32), what follows from null being the same as undefined: createSafeX402Fetch's default store
// needs a paymentAdapter, as it always did when nothing was written. Up to 0.4.7 a null with no paymentAdapter made
// a fetch that kept no record; now it is refused when the fetch is made. `false` makes that fetch, as before.
describe("build-32: createSafeX402Fetch with no paymentAdapter", () => {
  it("undefined and null are refused when the fetch is made (the default store needs a paymentAdapter); with false the fetch is made", () => {
    const w = world();
    const make = (attemptStore: unknown) => () =>
      createSafeX402Fetch({ ...sdkOptions(w, { attemptStore }), paymentAdapter: undefined } as unknown as Parameters<typeof createSafeX402Fetch>[0]);
    for (const value of [undefined, null]) expect(make(value), String(value)).toThrow("attemptStore requires paymentAdapter");
    expect(typeof make(false)()).toBe("function");
    expect(w.seen.asked).toBe(0);
  });
});

// build-33 (relay 49, B8). With nothing (or null) written for the store, a call whose answer was lost and that the
// chain then shows paid is not signed again within the wait after it (settledRetryCooldownMs, 120 s by default). The
// test above holds "one record for two calls at once" only.
// Two things hold this wait, and either is enough: the record the default store keeps (retainSettledMs), and the
// fetch's own memory of what it found paid (localCooldownGet in safeFetch.ts). So a default store that dropped such
// a record at once changes nothing a caller can see, and no test of what the fetch does catches that alone (the
// outside review's breakage B8: run with it, this test passes and one signed request goes out). It fails when the
// wait is really gone for null: with that breakage and the fetch's own memory gone as well.
describe("build-33: createSafeX402Fetch with no store written, or null: a payment found on chain is not signed again within the wait after it", { timeout: 30_000 }, () => {
  it.each<[string, unknown]>([["nothing written", undefined], ["null", null]])("(attemptStore: %s) the answer is lost, the chain shows it paid: the same call is not signed again within the wait", async (_shown, value) => {
    const w = world();
    let lost = 0;
    const rawFetch: World["rawFetch"] = async (input, init = {}) => {
      const answer = await w.rawFetch(input, init);
      if (String(input) === TARGET && new Headers(init.headers).get("payment-signature") && lost++ === 0) {
        throw new TypeError("fetch failed (the answer was lost; the test)");
      }
      return answer;
    };
    const f = createSafeX402Fetch({ ...sdkOptions(w, { attemptStore: value }), rawFetch });
    const outcome = () =>
      f(TARGET, { method: "POST", body: "{}" }).then(
        (r) => `answered ${r.status}`,
        (e: { name?: string; message?: string }) => `${e.name}: ${/cooldown/.test(String(e.message)) ? "cooldown" : /RECONCILED_SETTLED/.test(String(e.message)) ? "RECONCILED_SETTLED" : "-"}`,
      );
    // 1: signed, the answer is lost. 2: the chain is asked, and shows it paid. 3: within the wait after that.
    expect([await outcome(), await outcome(), await outcome()]).toEqual([
      "X402OutcomeUnknownError: -",
      "X402OutcomeUnknownError: RECONCILED_SETTLED",
      "X402OutcomeUnknownError: cooldown",
    ]);
    expect(w.seen.paid, "signed requests that reached the payee").toBe(1);
  });
});

describe("build-26: a store of another copy of the package, loaded a second time", () => {
  it("(4) the classes of a second copy of walStore are not this copy's: refused, and the refusal says so", async () => {
    // The same source loaded once more, as a second install of the package would be.
    const again = "../packages/x402-safe-fetch/src/walStore.js?secondCopy";
    const copy = (await import(/* @vite-ignore */ again)) as typeof import("../packages/x402-safe-fetch/src/walStore.js");
    expect(copy.InMemoryPaymentAttemptStore).not.toBe(InMemoryPaymentAttemptStore);
    for (const store of [new copy.InMemoryPaymentAttemptStore(), new copy.FileWriteAheadPaymentStore(newWal())]) {
      const w = world();
      const err = refusal(() => createSafeX402Fetch(sdkOptions(w, { attemptStore: store }))) as Error;
      expect(err).toMatchObject(REFUSED);
      expect(err.message).toContain("loaded twice");
      expect(w.seen.asked).toBe(0);
    }
  });
});

// 2: the bridge looked at its store when it was made, and then again each time it made a fetch for a request, with
// a flag of its own: a built-in store changed in between was refused in words about a flag the caller never passed.
describe("build-26: the MCP bridge looks at its store once, when it is made", { timeout: 30_000 }, () => {
  const bridgeEntry = ENTRIES.find(([n]) => n === "new FoundryLocalMcpBridge")![1];

  it.each<["listUnresolved" | "findRecentReconciledSettled"]>([["listUnresolved"], ["findRecentReconciledSettled"]])(
    "(2) a built-in store that loses %s after the bridge was made is not looked at again: no refusal, no word of a flag",
    async (fn) => {
      const w = world();
      const store = new InMemoryPaymentAttemptStore();
      const bridge = new FoundryLocalMcpBridge({
        foundryOrigin: FOUNDRY,
        privateKeyHex: KEY,
        rpcUrls: [RPC],
        rawFetch: w.rawFetch,
        dnsLookup: async () => ["93.184.216.34"],
        attemptStore: store,
      });
      // Changed afterwards; README 3a: a store you change afterwards is not looked at again.
      (store as unknown as Record<string, unknown>)[fn] = undefined;
      const params = { name: "safe_x402_request", arguments: { url: TARGET, method: "POST", body: "{}", skipOracleForMicroUsdBelow: 0.05 } };
      const answer = (await bridge.handleRpcMessage({ jsonrpc: "2.0", id: 7, method: "tools/call", params })) as any;
      const text = JSON.stringify(answer);
      expect(text).not.toContain("allowCustomAttemptStore");
      expect(text).not.toContain("ATTEMPT_STORE_NOT_BUILT_IN");
      expect(answer.result.isError).not.toBe(true);
      expect(w.seen.paid).toBe(1);
    },
  );

  it("(2) a store of one's own that the bridge took with the flag is used by every request, though the bridge passes no flag on", async () => {
    const w = world();
    const { store, inner } = ownStore();
    const call = bridgeEntry(w, { attemptStore: store, allowCustomAttemptStore: true });
    expect([await call(), await call()]).toEqual([true, true]); // one after the other: two calls, two payments
    expect(w.seen.paid).toBe(2);
    expect(inner.getAll().map((r) => r.state)).toEqual(["SETTLED_CONFIRMED", "SETTLED_CONFIRMED"]);
  });

  it("(2) the options of a fetch the caller makes carry no mark: the store is looked at each time one is made", () => {
    const w = world();
    const options = sdkOptions(w, { attemptStore: ownStore().store, allowCustomAttemptStore: true });
    expect(refusal(() => createSafeX402Fetch(options))).toBeUndefined();
    (options as StoreOptions).allowCustomAttemptStore = false;
    expect(refusal(() => createSafeX402Fetch(options))).toMatchObject(REFUSED);
    expect(refusal(() => wrapFetchWithSafeX402(w.rawFetch, options))).toMatchObject(REFUSED);
  });
});

// 5: the type. Up to build-25 the two functions were optional in `PaymentAttemptStore`, so TypeScript let through a
// store that the gate then refused. The two `@ts-expect-error` lines are what tests the type: with a `?` back in
// types.ts, tsc reports that line as an unused directive (`npm run typecheck`; vitest does not check types).
describe.each(ENTRIES)("build-26, %s: the type asks for the two functions the gate asks for", (_name, entry) => {
  it("(5) a store without listUnresolved or without findRecentReconciledSettled is not a PaymentAttemptStore, and is refused with the same code", () => {
    const two = { recordSignedInFlight: () => {}, updateAttemptState: () => {} };
    const all: PaymentAttemptStore = { ...two, listUnresolved: () => [], findRecentReconciledSettled: () => null };
    // @ts-expect-error build-26: listUnresolved is required
    const noList: PaymentAttemptStore = { ...two, findRecentReconciledSettled: () => null };
    // @ts-expect-error build-26: findRecentReconciledSettled is required
    const noFind: PaymentAttemptStore = { ...two, listUnresolved: () => [] };

    expect(refusal(() => entry(world(), { attemptStore: all, allowCustomAttemptStore: true }))).toBeUndefined();
    // One code, with or without the flag; which function is missing is in the message only.
    for (const [attemptStore, missing, there] of [[noList, "listUnresolved", "findRecentReconciledSettled"], [noFind, "findRecentReconciledSettled", "listUnresolved"]] as const) {
      const withFlag = refusal(() => entry(world(), { attemptStore, allowCustomAttemptStore: true })) as X402AttemptStoreError;
      expect(withFlag).toMatchObject(REFUSED);
      expect(withFlag.message).toContain(`has no function ${missing}:`);
      expect(withFlag.message).not.toContain(`has no function ${there}`);
      expect(refusal(() => entry(world(), { attemptStore }))).toMatchObject(REFUSED);
    }
  });
});
