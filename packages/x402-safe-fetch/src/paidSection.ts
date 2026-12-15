import type { KeyedMutex } from "./walStore.js";
import { WalLockError } from "./walLock.js";
import type {
  BaseUsdcReconciliationResult,
  PaymentAttemptRecord,
  PaymentAttemptStore,
  PaymentLock,
} from "./types.js";

/** Why a paid call was not signed. Each path maps it to its 0.4.6 wording. */
export type PaidSectionBlock =
  | { kind: "cooldown"; record: PaymentAttemptRecord }
  /**
   * An attempt of the same request that was in flight when this call arrived, or that appeared after it arrived,
   * is settled now: it ran together with this call (05r J1). `gone`: an attempt in flight when this call arrived
   * is no longer in the WAL (compacted), so whether it settled is not known; not signed either (the safe side).
   */
  | { kind: "settledTogether"; record: PaymentAttemptRecord; gone?: boolean }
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
const isSettled = (r: PaymentAttemptRecord) => r.state === "SETTLED_CONFIRMED" || r.state === "RECONCILED_SETTLED";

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
export async function runGuardedPaidSection<T>(p: GuardedPaidSectionParams<T>): Promise<T> {
  const store = p.store;
  // 05r J3: a paid call started from inside a paid call of the same store (for example by a payment adapter)
  // is refused before it waits for anything: waiting for the digest mutex or the lock it is inside never ends.
  if (store?.isPaymentLockHeld && (await store.isPaymentLockHeld())) {
    throw new WalLockError(
      "WAL_LOCK_REENTRANT",
      "A paid call tried to take the payment lock it is already inside (for example from a payment adapter); no payment was signed.",
    );
  }
  // 05r J1: what the WAL held for this request when this call arrived (read outside the lock; no clock is
  // compared). Inside the lock, an attempt that was in flight then, or that is new since, and is settled now ran
  // together with this call: in one process the digest mutex would have shown it in flight. A call that arrives
  // after an attempt settled sees it settled already and is a new call, as in 0.4.6. Only stores shared between
  // processes have it; the in-memory store keeps 0.4.6's behaviour.
  const arrival =
    store?.withPaymentLock && store.listAttemptsOfRequest
      ? new Map((await store.listAttemptsOfRequest(p.requestDigest)).map((r) => [r.attemptId, r] as const))
      : null;
  const ranTogether = async (): Promise<PaidSectionBlock | null> => {
    if (!arrival || !store?.listAttemptsOfRequest) return null;
    const now = new Map((await store.listAttemptsOfRequest(p.requestDigest)).map((r) => [r.attemptId, r] as const));
    for (const [id, then] of arrival) {
      if (!isUnresolved(then)) continue;
      const cur = now.get(id);
      if (!cur) return { kind: "settledTogether", record: then, gone: true };
      if (isSettled(cur)) return { kind: "settledTogether", record: cur };
    }
    for (const [id, cur] of now) {
      if (!arrival.has(id) && isSettled(cur)) return { kind: "settledTogether", record: cur };
    }
    return null;
  };
  const withLock = <R>(fn: (lock: PaymentLock | null) => Promise<R>): Promise<R> =>
    store?.withPaymentLock ? store.withPaymentLock(fn) : fn(null);

  const cooldownBlock = async (): Promise<PaidSectionBlock | null> => {
    const together = await ranTogether();
    if (together) return together;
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
