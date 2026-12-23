import type { KeyedMutex } from "./walStore.js";
import type { PaymentAttemptRecord } from "./types.js";

/**
 * Which calls of one process ran together (23 §4). A store in memory has no arrival copy, and what it still holds
 * cannot be relied on (it drops settled records when it is full), so this is kept beside the digest mutex, for as
 * long as the mutex lives: one row of numbers for "a call started" and "a call of this digest is known settled".
 * A call that finds, inside the mutex, a settlement numbered after its own start ran together with the paid call.
 * No clock is compared. Stores shared between processes use the WAL's own arrival copy instead (paidSection.ts).
 */
export interface CallStart {
  readonly seq: number;
  readonly mutex: KeyedMutex;
}

interface Ledger {
  seq: number;
  /** Calls running now, oldest first (a Set keeps the order they were added in). */
  running: Set<CallStart>;
  /** Per digest, the last settlement learned, oldest first. */
  settled: Map<string, { seq: number; record: PaymentAttemptRecord }>;
}

const ledgers = new WeakMap<KeyedMutex, Ledger>();

/** Numbers a call's start. Every start needs its `endCall`, on every way out. */
export function startCall(mutex: KeyedMutex): CallStart {
  let ledger = ledgers.get(mutex);
  if (!ledger) ledgers.set(mutex, (ledger = { seq: 0, running: new Set(), settled: new Map() }));
  const call: CallStart = { seq: ++ledger.seq, mutex };
  ledger.running.add(call);
  return call;
}

/** The call is over: settlements that no running call started before are dropped. */
export function endCall(call: CallStart | undefined): void {
  const ledger = call && ledgers.get(call.mutex);
  if (!ledger || !ledger.running.delete(call)) return;
  const oldest = ledger.running.values().next();
  for (const [digest, s] of ledger.settled) {
    if (!oldest.done && s.seq > oldest.value.seq) break;
    ledger.settled.delete(digest);
  }
}

/**
 * A payment of `digest` is known settled now. Called before the store is told, so a check made AFTER the store was read
 * sees every payment the store no longer shows as unresolved (paidSection.ts looks right before it signs).
 */
export function noteSettled(mutex: KeyedMutex, digest: string, record: PaymentAttemptRecord): void {
  const ledger = ledgers.get(mutex);
  if (!ledger || ledger.running.size === 0) return;
  ledger.settled.delete(digest); // to the end of the row
  ledger.settled.set(digest, { seq: ++ledger.seq, record });
}

/** The settlement of `digest` learned after `call` started, if any. */
export function settledSince(call: CallStart | undefined, digest: string): PaymentAttemptRecord | null {
  const s = call && ledgers.get(call.mutex)?.settled.get(digest);
  return s && s.seq > call.seq ? s.record : null;
}
