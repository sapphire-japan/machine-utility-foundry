import type { KeyedMutex } from "./walStore.js";
import type {
  BaseUsdcReconciliationResult,
  PaymentAttemptRecord,
  PaymentAttemptStore,
  PaymentLock,
} from "./types.js";

/** Why a paid call was not signed. Each path maps it to its 0.4.6 wording. */
export type PaidSectionBlock =
  | { kind: "cooldown"; record: PaymentAttemptRecord }
  /** An attempt of the same request settled after this call arrived (it waited for another process). */
  | { kind: "settledTogether"; record: PaymentAttemptRecord }
  | { kind: "reconciledSettled"; record: PaymentAttemptRecord; dup: PaymentAttemptRecord }
  | { kind: "unresolved"; record: PaymentAttemptRecord };

export interface GuardedPaidSectionParams<T> {
  store: PaymentAttemptStore | undefined;
  digestMutex: KeyedMutex;
  requestDigest: string;
  settledRetryCooldownMs: number;
  /** The path's in-process cooldown memory (0.4.6 `localSettledCooldowns`). */
  localCooldownGet(nowMs: number): PaymentAttemptRecord | null;
  localCooldownSet(record: PaymentAttemptRecord): void;
  /** On-chain reconciliation of one unresolved record; null when it cannot be reconciled (0.4.6 rule). */
  reconcile(dup: PaymentAttemptRecord): Promise<BaseUsdcReconciliationResult> | null;
  /** The path's early return for a block (or its thrown error). Runs outside the payment lock. */
  onBlocked(block: PaidSectionBlock): Promise<T> | T;
  /**
   * Runs inside the payment lock, after every guard passed and the lock was checked again:
   * budget check -> sign -> debit with no await in between, then the SIGNED_IN_FLIGHT record (fsync),
   * then `lock.assertHeld()` once more before returning (D2). Nothing may be sent from here.
   */
  signAndRecord(lock: PaymentLock | null): Promise<T>;
}

type PassResult<T> = { block: PaidSectionBlock } | { done: T } | { matching: PaymentAttemptRecord[] };
type Outcome = { dup: PaymentAttemptRecord; status: "notSettled" | "settled" | "unresolved" };

const isUnresolved = (r: PaymentAttemptRecord) => r.state === "SIGNED_IN_FLIGHT" || r.state === "OUTCOME_UNKNOWN";

/**
 * The guarded part of one paid call (P0-2, 03-design 4.1), shared by the SDK path and the MCP paid-tool path.
 *  - Pass 1, inside the payment lock: re-read the WAL; settled cooldown [A]; unresolved records of the same
 *    request [B]. With none, sign at once (still inside the lock).
 *  - Otherwise leave the lock, reconcile on chain (the network is never used inside the lock), take the lock
 *    again, re-read, and write each result only for a record that is unchanged (same state and nonce).
 *  - Sign only if every record seen in pass 1 was proven CONFIRMED_NOT_SETTLED + safeToRetry, every result
 *    was written, and no other unresolved record of the request exists now (D9). Else block, as 0.4.6 does.
 * Stores without a payment lock (in memory) run the same steps under the in-process digest mutex only.
 */
export function runGuardedPaidSection<T>(p: GuardedPaidSectionParams<T>): Promise<T> {
  const store = p.store;
  // When this call arrived. An attempt of the same request that settled at or after this moment ran together
  // with this call: in one process the digest mutex would have shown it as in flight. Waiting for another
  // process's lock must not turn that duplicate into a "new call" (03-design 1: new only if it ARRIVED after).
  const arrivedAtMs = Date.now();
  const withLock = <R>(fn: (lock: PaymentLock | null) => Promise<R>): Promise<R> =>
    store?.withPaymentLock ? store.withPaymentLock(fn) : fn(null);

  const cooldownBlock = async (): Promise<PaidSectionBlock | null> => {
    const together = store?.findSettledSince ? await store.findSettledSince(p.requestDigest, arrivedAtMs) : null;
    if (together) return { kind: "settledTogether", record: together };
    if (p.settledRetryCooldownMs <= 0) return null;
    const nowMs = Date.now();
    let recent = store?.findRecentReconciledSettled
      ? await store.findRecentReconciledSettled(p.requestDigest, p.settledRetryCooldownMs, nowMs)
      : null;
    if (!recent) recent = p.localCooldownGet(nowMs);
    return recent ? { kind: "cooldown", record: recent } : null;
  };
  const unresolvedOfRequest = async (): Promise<PaymentAttemptRecord[]> => {
    const all = store?.listUnresolved ? await store.listUnresolved() : [];
    return all.filter((u) => u.requestDigest === p.requestDigest && isUnresolved(u));
  };
  const signNow = async (lock: PaymentLock | null): Promise<PassResult<T>> => {
    await lock?.assertHeld();
    return { done: await p.signAndRecord(lock) };
  };

  return p.digestMutex.runExclusive(p.requestDigest, async () => {
    const first = await withLock<PassResult<T>>(async (lock) => {
      const block = await cooldownBlock();
      if (block) return { block };
      const matching = await unresolvedOfRequest();
      if (matching.length === 0) return signNow(lock);
      return { matching };
    });
    if ("block" in first) return p.onBlocked(first.block);
    if ("done" in first) return first.done;

    // Outside the lock. 0.4.6 order: stop at the first record not proven unsettled.
    const outcomes: Outcome[] = [];
    for (const dup of first.matching) {
      const pending = p.reconcile(dup);
      const recon = pending ? await pending : null;
      if (recon && recon.status === "CONFIRMED_NOT_SETTLED" && recon.safeToRetry) {
        outcomes.push({ dup, status: "notSettled" });
        continue;
      }
      outcomes.push({ dup, status: recon && recon.status === "SETTLED" ? "settled" : "unresolved" });
      break;
    }

    const second = await withLock<PassResult<T>>(async (lock) => {
      const now = await unresolvedOfRequest();
      const byId = new Map(now.map((r) => [r.attemptId, r] as const));
      const reconIso = new Date().toISOString();
      let notWritten: PaymentAttemptRecord | null = null;
      for (const o of outcomes) {
        if (o.status === "unresolved") continue;
        const cur = byId.get(o.dup.attemptId);
        if (!cur || cur.state !== o.dup.state || cur.nonce !== o.dup.nonce) {
          notWritten ??= o.dup; // someone else changed it meanwhile: never overwrite
          continue;
        }
        await store!.updateAttemptState(o.dup.attemptId, {
          state: o.status === "settled" ? "RECONCILED_SETTLED" : "RECONCILED_NOT_SETTLED",
          updatedAtUtc: reconIso,
        });
        byId.delete(o.dup.attemptId);
      }
      const settled = outcomes.find((o) => o.status === "settled");
      if (settled) {
        const record: PaymentAttemptRecord = { ...settled.dup, state: "RECONCILED_SETTLED", updatedAtUtc: reconIso };
        p.localCooldownSet(record);
        return { block: { kind: "reconciledSettled", record, dup: settled.dup } };
      }
      const stuck = outcomes.find((o) => o.status === "unresolved");
      if (stuck) return { block: { kind: "unresolved", record: stuck.dup } };
      if (notWritten) return { block: { kind: "unresolved", record: notWritten } };
      const other = byId.values().next();
      if (!other.done) return { block: { kind: "unresolved", record: other.value } };
      const block = await cooldownBlock();
      if (block) return { block };
      return signNow(lock);
    });
    if ("block" in second) return p.onBlocked(second.block);
    if ("done" in second) return second.done;
    throw new Error("unreachable: second pass must sign or block");
  });
}
