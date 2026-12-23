import { X402AttemptStoreError, type PaymentAttemptStore } from "./types.js";
import { FileWriteAheadPaymentStore, InMemoryPaymentAttemptStore } from "./walStore.js";

/**
 * build-25 (relay 34): which `attemptStore` a fetch or the MCP bridge takes. Checked once, when it is made
 * (`wrapFetchWithSafeX402`, `createSafeX402Fetch`, `new FoundryLocalMcpBridge`), before any request, signature or
 * record. Nothing here is on the paying path: a store that was let through is used exactly as in build-24.
 *
 * Why: what the paying path promises about calls that overlap was tested with the two built-in stores only. A
 * store of the user's own can lose it without any error: with no `listUnresolved`, with reads that do not show a
 * write that has ended, with a wait inside `walView`, or, in the MCP bridge, with no `findRecentReconciledSettled`
 * (relay 32a, holes 1, 2, 4 and 5). So such a store is refused unless the caller says, with
 * `allowCustomAttemptStore: true`, that the store is their own; then only the two functions whose absence can be
 * seen are asked for.
 */
const BUILT_IN_STORES = [InMemoryPaymentAttemptStore, FileWriteAheadPaymentStore] as const;
const NEEDED_FROM_A_CUSTOM_STORE = ["listUnresolved", "findRecentReconciledSettled"] as const;
/**
 * Every name of `PaymentAttemptStore`: what the paying path may read from a store, also the names a built-in class
 * does not have (an in-memory store has no `withPaymentLock` and no `walView`; one added to it changes which way a
 * paid call goes).
 */
const STORE_NAMES = [
  "withPaymentLock",
  "recordSignedInFlight",
  "updateAttemptState",
  "listUnresolved",
  "findRecentReconciledSettled",
  "patchIfUnchanged",
  "listAttemptsOfRequest",
  "walView",
  "isPaymentLockHeld",
] as const satisfies readonly (keyof PaymentAttemptStore)[];
/** Does not compile when a name is added to `PaymentAttemptStore` and not to the list above. */
const EVERY_STORE_NAME_IS_LISTED: Exclude<keyof PaymentAttemptStore, (typeof STORE_NAMES)[number]> extends never ? true : never = true;
void EVERY_STORE_NAME_IS_LISTED;

/** Reads a property of anything; a getter or a Proxy that throws counts as not there. */
function read(from: unknown, name: string): unknown {
  try {
    return (from as Record<string, unknown>)[name];
  } catch {
    return undefined;
  }
}

/**
 * True for an object whose class is one of this package's two store classes themselves and that shows, now, exactly
 * that class's functions: every function of the class is still the class's own, and no name of `PaymentAttemptStore`
 * that the class does not have is there. A subclass, an object around a built-in store, a built-in store with a
 * function replaced or added (directly, or as a Proxy shows it), and a store made by another copy of this package are
 * all stores of the user's own.
 *
 * Not seen: a store that is changed after this look (it is made once, when the fetch or the bridge is made), a change
 * made to the class itself (its prototype), a Proxy or an object made from the class's prototype that shows
 * exactly the class's own functions, and a built-in store whose own data was replaced (its private fields, which
 * TypeScript does not let a caller reach).
 */
function isBuiltInStore(store: unknown): boolean {
  if (store === null || typeof store !== "object") return false;
  let proto: unknown;
  try {
    proto = Object.getPrototypeOf(store);
  } catch {
    return false;
  }
  for (const builtIn of BUILT_IN_STORES) {
    if (proto !== builtIn.prototype) continue;
    const names = new Set<string>([...Object.getOwnPropertyNames(builtIn.prototype), ...STORE_NAMES]);
    names.delete("constructor");
    for (const name of names) {
      const ofClass = Object.getOwnPropertyDescriptor(builtIn.prototype, name)?.value as unknown;
      // A name of the store's interface is compared also when the class does not have it (it must not be there).
      if (typeof ofClass !== "function" && !(STORE_NAMES as readonly string[]).includes(name)) continue;
      if (read(store, name) !== ofClass) return false;
    }
    return true;
  }
  return false;
}

/**
 * Throws `X402AttemptStoreError` unless `store` may be used:
 *  - nothing, or `false`: no store was passed (the caller's default, or no record), as before;
 *  - one of the two built-in stores: as before;
 *  - anything else: only with `allowCustomAttemptStore === true`, and only if it has `listUnresolved` and
 *    `findRecentReconciledSettled` as functions. The check of `WAL_STORE_WITHOUT_VIEW` still applies to it later.
 * It calls no function of the store.
 */
export function assertAttemptStoreAllowed(store: unknown, allowCustomAttemptStore: unknown): void {
  if (!store) return;
  if (isBuiltInStore(store)) return;
  if (allowCustomAttemptStore !== true) {
    throw new X402AttemptStoreError(
      "attemptStore is not one of the two stores built into foundry-x402 (an InMemoryPaymentAttemptStore or a FileWriteAheadPaymentStore made by this copy of the package, with no function replaced or added). A subclass, an object around a built-in store, and any other store are stores of your own. Nothing was signed or recorded. Use a built-in store, or pass allowCustomAttemptStore: true; with a store of your own, foundry-x402 does not promise that the same call made several times at once is paid only once.",
    );
  }
  const missing = NEEDED_FROM_A_CUSTOM_STORE.filter((name) => typeof read(store, name) !== "function");
  if (missing.length > 0) {
    throw new X402AttemptStoreError(
      `allowCustomAttemptStore is true, but attemptStore has no function ${missing.join(" and ")}: a store of your own must have both listUnresolved and findRecentReconciledSettled. Nothing was signed or recorded.`,
    );
  }
}
