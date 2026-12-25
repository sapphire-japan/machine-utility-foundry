import { noteSettled, settledSince, startCall, type CallStart } from "./callLedger.js";
import { recordSdkDiagnostic } from "./diagnostics.js";
import type { KeyedMutex } from "./walStore.js";
import { BUSY_RETRY_ADVICE, WalLockError } from "./walLock.js";
import type {
  BaseUsdcReconciliationResult,
  PaymentAttemptRecord,
  PaymentAttemptStore,
  PaymentLock,
  PaymentWalView,
} from "./types.js";

/** Why a paid call was not signed. Each path maps it to its 0.4.6 wording. */
export type PaidSectionBlock =
  | { kind: "cooldown"; record: PaymentAttemptRecord }
  /**
   * An attempt of the same request that was in flight when this call arrived (or while it waited), or that
   * appeared after it arrived, is settled now: it ran together with this call (05r J1). `gone`: such an attempt
   * is no longer in the WAL (compacted), so whether it settled is not known; not signed either (the safe side).
   * Either way the call is never paid again at another URL (05z K1).
   */
  | { kind: "settledTogether"; record: PaymentAttemptRecord; gone?: boolean }
  | { kind: "reconciledSettled"; record: PaymentAttemptRecord; dup: PaymentAttemptRecord }
  | { kind: "unresolved"; record: PaymentAttemptRecord };

export interface GuardedPaidSectionParams<T> {
  store: PaymentAttemptStore | undefined;
  digestMutex: KeyedMutex;
  requestDigest: string;
  settledRetryCooldownMs: number;
  /**
   * What the store held when this call arrived, read by the path at its very start, before its unpaid request
   * (05z K3; see `readArrival`). Required (05zzk §2): the section never reads it itself. A failed copy refuses
   * the call at the section's entry, before the digest mutex.
   */
  arrival: ArrivalCopy;
  /**
   * 26 A, the Oracle's own fee only: an attempt of the same call that ran together with this one and is
   * SETTLED_CONFIRMED does not refuse it (as in 0.4.6): two calls of one URL with different bodies share the Oracle's
   * call, and each needs its verdict. One this call itself saw in flight, or a RECONCILED_SETTLED, still does.
   */
  paysAgainOnceSettled?: boolean;
  /**
   * 26 B: a look ahead, before the Oracle's fee is paid for a call that would be refused. `signAndRecord` signs
   * nothing, and a record proven not settled is left as it is, so the real section proves it again itself.
   */
  lookOnly?: boolean;
  /**
   * 0.4.8 (P0-3 C). Other digests under which a record of the store is a record of this same call. The path is
   * given records the section has just read, and answers, for each record that its writer wrote in another way than
   * this path writes (the MCP bridge: Foundry's address spelled differently), the `requestDigest` this very call has
   * when written that way. From then on the section takes a record under `requestDigest` or under any digest
   * answered so far as a record of this call, in every list of records it reads: the copy taken when the call
   * arrived, the WAL inside the lock, the unresolved records, and the records as they are now in pass 2. What the
   * path writes, and what is told apart inside this process (the digest mutex, callLedger.ts), stays under
   * `requestDigest` alone.
   * The wait after a payment found on chain (build-33): on a store shared between processes the first two lists
   * cover it. A store in memory is asked for every record found paid within the wait
   * (`listRecentReconciledSettled`), so the wait holds under another spelling for as long as the store keeps the
   * record (its `retainSettledMs`, 10 minutes by default); after that, and on a store of the user's own without
   * that function, it holds only where the path's own memory answers (`localCooldownGet`: the MCP bridge that found
   * the payment itself).
   * Absent: `requestDigest` alone, as up to 0.4.7.
   */
  sameCallDigests?(records: readonly PaymentAttemptRecord[]): Promise<Iterable<string>>;
  /**
   * The path's in-process cooldown memory (0.4.6 `localSettledCooldowns`). build-33: it may answer later (the MCP
   * bridge looks through what it remembers for a record of this call written another way).
   */
  localCooldownGet(nowMs: number): PaymentAttemptRecord | null | Promise<PaymentAttemptRecord | null>;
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
 * A call's arrival copy (05zzk §2, plan A): one value per call, never a flag of the process.
 *  - `notShared`: the store is not shared between processes (no payment lock); 0.4.6's behaviour.
 *  - `view`: what the shared WAL held when the call started.
 *  - `failed`: the copy could not be taken. A free call goes on as before; a paid call is refused before anything
 *    is signed (`refuseIfArrivalFailed`), with `code` and `message` (and `cause`) as built here.
 * Every copy also says when the call started (23 §1, §4): `atMs`, taken before anything is read, and `call`, its
 * number in the process (callLedger.ts), which whoever took the copy ends with `endCall` when the call is over.
 */
export type ArrivalCopy = { readonly atMs: number; readonly call?: CallStart } & (
  | { readonly kind: "notShared" }
  | { readonly kind: "view"; readonly view: PaymentWalView }
  | {
      readonly kind: "failed";
      readonly code: "WAL_LOCK_BUSY" | "WAL_UNREADABLE" | "WAL_STORE_WITHOUT_VIEW";
      readonly message: string;
      readonly cause?: unknown;
    }
);

/** Whether `err` says the WAL's content is damaged (a line that is not JSON; walStore `replayWal`), not a passing failure. */
function isWalCorruption(err: unknown): boolean {
  return Boolean(err && typeof err === "object" && (err as { walCorrupt?: unknown }).walCorrupt === true);
}

/** The OS error code of a failed read (`err.code`, or the code of an error it wraps). */
function errnoCodeOf(err: unknown): string | undefined {
  for (let e: unknown = err, depth = 0; e && typeof e === "object" && depth < 4; depth++) {
    const code = (e as { code?: unknown }).code;
    if (typeof code === "string" && /^E[A-Z]+$/.test(code)) return code;
    e = (e as { cause?: unknown }).cause;
  }
  return undefined;
}

/**
 * 05zzx D: what a caller should do after the arrival read failed, by the OS error. The code stays WAL_LOCK_BUSY
 * (failover stops on it either way); only the advice differs.
 *  - EROFS, ENOSPC: lasting; calling again will not read the WAL until the disk or its permissions are fixed.
 *  - EACCES, EPERM: may pass (on Windows an antivirus or another process can hold the file for a moment); if it
 *    keeps failing, check the WAL's permissions.
 *  - anything else (EBUSY and other sharing violations): the advice of every other WAL_LOCK_BUSY.
 */
function arrivalReadAdvice(err: unknown): string {
  const code = errnoCodeOf(err);
  if (code === "EROFS" || code === "ENOSPC") {
    return `The WAL could not be read (${code}): calling again will not read it until the disk or the WAL's permissions are fixed.`;
  }
  if (code === "EACCES" || code === "EPERM") {
    return `The WAL could not be read (${code}). This may pass (on Windows an antivirus or another process can hold the file for a moment); if it keeps failing, check the WAL's file permissions. ${BUSY_RETRY_ADVICE}`;
  }
  return BUSY_RETRY_ADVICE;
}

/**
 * What a store shared between processes holds now, read by a call at its very start: before its unpaid request,
 * and in `safeFetch` before the Oracle and JWKS steps too (P0-2, 05z K3). Two processes sent the same call at once
 * then see each other's attempt as one that ran together, however fast the 402 answers.
 * The read is issued in the same tick as this function is called (no await before `walView`). It is read once,
 * never again (05zzd), and never rejects: its result is a value (05zzk §2), awaited before the unpaid request.
 * A failure is `failed`: a passing one (the file held by a reader or AV, or a copy that could not be taken at the
 * call's start) as WAL_LOCK_BUSY; a damaged WAL as WAL_UNREADABLE with the original text (05zzk P5), since trying
 * again does not help. `wal_lock_refused` is recorded only when a paid call is refused for it.
 */
export async function readArrival(
  store: PaymentAttemptStore | undefined | false | null,
  digestMutex?: KeyedMutex,
): Promise<ArrivalCopy> {
  const started = { atMs: Date.now(), ...(digestMutex ? { call: startCall(digestMutex) } : {}) };
  if (!store || !store.withPaymentLock) return { ...started, kind: "notShared" };
  if (!store.walView) {
    // A store with a payment lock but no view (for example a wrapper around FileWriteAheadPaymentStore): free
    // calls go on; a paid call is refused (05ze decision 1).
    if (!warnedNoView) {
      warnedNoView = true;
      recordSdkDiagnostic("wal_store_without_view", new Error("store has withPaymentLock but no walView"));
    }
    return { ...started, kind: "failed", code: "WAL_STORE_WITHOUT_VIEW", message: STORE_WITHOUT_VIEW_MESSAGE };
  }
  // 05z K3 (review 2026-12-16): a failed read must not fall back to a later one, which would open again the
  // window this read closes. 05zzd (outside bundle 2, question 2 (b)): no second read either, however short the
  // wait (a copy read again after the same call was settled meanwhile would show that settle as already there,
  // and the call would be signed as a new one).
  try {
    return { ...started, kind: "view", view: await store.walView() };
  } catch (err) {
    recordSdkDiagnostic("wal_arrival_read_failed", err);
    if (isWalCorruption(err)) {
      return {
        ...started,
        kind: "failed",
        code: "WAL_UNREADABLE",
        message: `The payment WAL is damaged (${err instanceof Error ? err.message : String(err)}), so a payment of the same call by another process could not be told apart; no payment was signed. Trying again does not help until the WAL is repaired.`,
        cause: err,
      };
    }
    return {
      ...started,
      kind: "failed",
      code: "WAL_LOCK_BUSY",
      message: `The WAL could not be read when this call started, so a payment of the same call by another process could not be told apart; no payment was signed. ${arrivalReadAdvice(err)}`,
      cause: err,
    };
  }
}
let warnedNoView = false;

const STORE_WITHOUT_VIEW_MESSAGE =
  "This payment store has a payment lock but no walView (for example a wrapper around FileWriteAheadPaymentStore), so a payment of the same call by another process could not be told apart; no payment was signed. To fix it, pass walView through the wrapper as well (walView: () => inner.walView()).";

/**
 * Refuses a paid call whose arrival copy could not be taken (05zzk §2): throws the WalLockError the copy carries
 * (so `fetchWithSafeFailover` never goes on to another URL) and records `wal_lock_refused`. Does nothing for a
 * copy that was taken or a store that is not shared. Called once a call is known to be paid, before anything is
 * signed or paid for it (in `safeFetch` before the Oracle too), and at the start of the paid section.
 */
export function refuseIfArrivalFailed(arrival: ArrivalCopy): void {
  if (arrival.kind !== "failed") return;
  const err = new WalLockError(arrival.code, arrival.message);
  if (arrival.cause !== undefined) (err as { cause?: unknown }).cause = arrival.cause;
  recordSdkDiagnostic("wal_lock_refused", err);
  throw err;
}

/**
 * The guarded part of one paid call (P0-2, 03-design 4.1), shared by the SDK path and the MCP paid-tool path.
 *  - Pass 1, inside the payment lock: re-read the WAL; what ran together with this call [J1]; settled cooldown
 *    [A]; unresolved records of the same request [B]. With none, sign at once (still inside the lock).
 *  - Otherwise leave the lock, reconcile on chain (the network is never used inside the lock), take the lock
 *    again, and first look again at what ran together with this call (05z K1); then write each result only for
 *    a record that is unchanged (same state and nonce).
 *  - Sign only if every record seen in pass 1 was proven CONFIRMED_NOT_SETTLED + safeToRetry, every result
 *    was written, and no other unresolved record of the request exists now (D9). Else block, as 0.4.6 does,
 *    with the record as it is in the WAL now.
 * Stores without a payment lock (in memory) run the same steps under the in-process digest mutex only; what ran
 * together with this call is told by the process's own numbers (callLedger.ts), not by what the store still holds.
 */
export async function runGuardedPaidSection<T>(p0: GuardedPaidSectionParams<T>): Promise<T> {
  // 05zzk §2: the one check at the section's entry, before the digest mutex: a call whose arrival copy could not be
  // taken is refused before anything is signed (the last line of defence; safeFetch refuses before the Oracle).
  refuseIfArrivalFailed(p0.arrival);
  // Review of 05z (2026-12-16): an error of the store while this call checks the WAL (before signing) means
  // that whether the same call was paid by another process is not known. It becomes a WalLockError, so that
  // fetchWithSafeFailover stops instead of paying the next URL. Errors of the path's own steps (signing,
  // reconciliation on chain, its early return) pass through unchanged.
  // Any thrown value counts (a string or undefined from a user's adapter too), so it is kept as is, not in a WeakSet.
  let ownThrew = false;
  let ownErr: unknown;
  const note = (err: unknown): never => {
    ownThrew = true;
    ownErr = err;
    throw err;
  };
  const mark = <A extends unknown[], R>(fn: (...a: A) => R) => (...a: A): R => {
    try {
      const r = fn(...a);
      if (r && typeof (r as { then?: unknown }).then === "function") {
        return (r as unknown as Promise<unknown>).catch(note) as unknown as R;
      }
      return r;
    } catch (err) {
      return note(err);
    }
  };
  const p: GuardedPaidSectionParams<T> = {
    ...p0,
    reconcile: mark(p0.reconcile),
    onBlocked: mark(p0.onBlocked),
    signAndRecord: mark(p0.signAndRecord),
  };
  try {
    return await runGuardedPaidSectionInner(p);
  } catch (err) {
    if (err instanceof WalLockError || (ownThrew && err === ownErr) || !p.store?.withPaymentLock) throw err;
    const msg = err instanceof Error ? err.message : String(err);
    const wrapped = new WalLockError(
      "WAL_UNREADABLE",
      `The payment WAL could not be read or written while this call checked it (${msg}), so whether the same call was paid meanwhile by another process is not known; no payment was signed.`,
    );
    (wrapped as { cause?: unknown }).cause = err;
    recordSdkDiagnostic("wal_lock_refused", wrapped);
    throw wrapped;
  }
}

async function runGuardedPaidSectionInner<T>(p: GuardedPaidSectionParams<T>): Promise<T> {
  const store = p.store;
  // 05ze decision 1: a shared store without a view cannot tell the same call run at once by another process
  // (05z K2 and K3 need the view), so a paid call on it is refused before anything is signed.
  if (store && store.withPaymentLock && !store.walView) {
    const err = new WalLockError("WAL_STORE_WITHOUT_VIEW", STORE_WITHOUT_VIEW_MESSAGE);
    recordSdkDiagnostic("wal_lock_refused", err);
    throw err;
  }
  // 05r J3: a paid call started from inside a paid call of the same store (for example by a payment adapter)
  // is refused before it waits for anything: waiting for the digest mutex or the lock it is inside never ends.
  if (store?.isPaymentLockHeld && (await store.isPaymentLockHeld())) {
    const err = new WalLockError(
      "WAL_LOCK_REENTRANT",
      "A paid call tried to take the payment lock it is already inside (for example from a payment adapter); no payment was signed.",
    );
    recordSdkDiagnostic("wal_lock_refused", err); // 05z K9
    throw err;
  }
  // 0.4.8 (P0-3 C): the digests under which a record is a record of this call: the call's own, and the ones the
  // path answers for the records read so far (`sameCallDigests`). The set only grows, and every list of records is
  // shown to the path before it is filtered, so a record of this call written another way is never left out of a read.
  // A path that names no other digests (the SDK's fetch) is not made to wait for anything here.
  const digests = new Set<string>([p.requestDigest]);
  const learn = async (records: readonly PaymentAttemptRecord[]) => {
    for (const d of await p.sameCallDigests!(records)) digests.add(d);
  };
  const ofRequest = async (records: readonly PaymentAttemptRecord[]) => {
    if (p.sameCallDigests) await learn(records);
    return new Map(records.filter((r) => digests.has(r.requestDigest)).map((r) => [r.attemptId, r] as const));
  };

  // 05r J1 / 05z K3: what the WAL held for this request when this call arrived (no clock is compared). Inside
  // the lock, an attempt that was in flight then, or that is new since, and is settled now ran together with
  // this call. A call that arrives after an attempt's own call confirmed it settled is a new call, as in 0.4.6;
  // one that arrives while it is RECONCILED_SETTLED (paid, its own call perhaps still running) waits out the
  // cooldown (23 §1). Only stores shared between processes have it; in memory, callLedger.ts tells the same.
  // `compaction` (05z K2): the WAL's last compaction then; undefined for stores that do not report it.
  // 05zzk §2: the copy the path took at the call's start, never one read here (the branch that read it here when
  // none was given is gone). A shared store with no copy is refused: nothing tells this call apart otherwise.
  let arrival: { byId: Map<string, PaymentAttemptRecord>; compaction: string | null | undefined } | null = null;
  if (store?.withPaymentLock) {
    if (p.arrival.kind !== "view") {
      const err = new WalLockError(
        "WAL_LOCK_BUSY",
        "No copy of the WAL was taken when this call started, so a payment of the same call by another process could not be told apart; no payment was signed.",
      );
      recordSdkDiagnostic("wal_lock_refused", err);
      throw err;
    }
    arrival = { byId: await ofRequest(p.arrival.view.records), compaction: p.arrival.view.compaction?.id ?? null };
  }
  const readNow = async () => {
    if (store!.walView) {
      const v = await store!.walView();
      return { byId: await ofRequest(v.records), compaction: v.compaction };
    }
    return { byId: await ofRequest(await store!.listAttemptsOfRequest!(p.requestDigest)), compaction: undefined };
  };
  /** The attempts this call saw in flight in pass 1. */
  const seenInFlight = new Set<string>();
  const refusedAsSettled = (r: PaymentAttemptRecord) =>
    isSettled(r) && !(p.paysAgainOnceSettled && r.state === "SETTLED_CONFIRMED" && !seenInFlight.has(r.attemptId));
  const ranTogether = async (): Promise<PaidSectionBlock | null> => {
    if (!arrival) return null;
    const now = await readNow();
    // What the WAL still shows first: a settled or gone attempt of the same call is the clearer answer, and it
    // stops failover (05z K1).
    for (const [id, then] of arrival.byId) {
      if (then.state === "RECONCILED_SETTLED") {
        // 23 §1: judged as of this call's start, whatever the record says now: the wait may have run out while this
        // call was under way, or the record may be gone.
        const settledMs = Date.parse(then.updatedAtUtc);
        if (p.settledRetryCooldownMs > 0 && Number.isFinite(settledMs) && p.arrival.atMs - settledMs < p.settledRetryCooldownMs) {
          return { kind: "cooldown", record: then };
        }
        continue;
      }
      if (!isUnresolved(then)) continue;
      const cur = now.byId.get(id);
      if (!cur) return { kind: "settledTogether", record: then, gone: true };
      if (refusedAsSettled(cur)) return { kind: "settledTogether", record: cur };
    }
    for (const [id, cur] of now.byId) {
      if (!arrival.byId.has(id) && refusedAsSettled(cur)) return { kind: "settledTogether", record: cur };
    }
    // 05z K2: a compaction keeps every record added since the compaction before it. One compaction since this
    // call arrived dropped nothing added after it arrived; more than one may have. Then whether the same call
    // was paid meanwhile is not known: refused without signing, with a code of its own that never reads as
    // "try again" and that stops failover (fetchWithSafeFailover never goes on after a WalLockError).
    if (arrival.compaction !== undefined && now.compaction !== undefined) {
      const nowId = now.compaction?.id ?? null;
      if (nowId !== arrival.compaction && !(now.compaction && now.compaction.prev === arrival.compaction)) {
        const err = new WalLockError(
          "WAL_COMPACTED_WHILE_WAITING",
          "The WAL was compacted more than once while this call waited, so whether the same call was paid meanwhile by another process is not known; no payment was signed. Check with foundry_wallet_status before calling again, and do not call another endpoint instead.",
        );
        recordSdkDiagnostic("wal_lock_refused", err);
        throw err;
      }
    }
    return null;
  };
  const withLock = <R>(fn: (lock: PaymentLock | null) => Promise<R>): Promise<R> =>
    store?.withPaymentLock ? store.withPaymentLock(fn) : fn(null);

  /** 23 §4, stores without a payment lock: the same call became known settled in this process after this one started. */
  const settledMeanwhile = (): PaidSectionBlock | null => {
    if (!store || store.withPaymentLock) return null;
    const settled = settledSince(p.arrival.call, p.requestDigest);
    return settled && refusedAsSettled(settled) ? { kind: "settledTogether", record: settled } : null;
  };
  const cooldownBlock = async (): Promise<PaidSectionBlock | null> => {
    const together = (await ranTogether()) ?? settledMeanwhile();
    if (together) return together;
    if (p.settledRetryCooldownMs <= 0) return null;
    // In memory the wait is judged as of the call's start (23 §4); on a shared store ranTogether did that already.
    // 0.4.8 (P0-3 C): on a shared store a record of this call written another way was already judged by
    // ranTogether, from the arrival copy and the WAL as it is now. A store in memory has neither.
    const nowMs = store && !store.withPaymentLock ? p.arrival.atMs : Date.now();
    let recent = store?.findRecentReconciledSettled
      ? await store.findRecentReconciledSettled(p.requestDigest, p.settledRetryCooldownMs, nowMs)
      : null;
    if (!recent) recent = await p.localCooldownGet(nowMs);
    return recent ? { kind: "cooldown", record: recent } : null;
  };
  const unresolvedOfRequest = async (): Promise<PaymentAttemptRecord[]> => {
    const all = store?.listUnresolved ? await store.listUnresolved() : [];
    if (p.sameCallDigests) await learn(all);
    return all.filter((u) => digests.has(u.requestDigest) && isUnresolved(u));
  };
  /**
   * 0.4.8 (build-33), a store in memory: the wait after a payment found on chain, for a record of this call that was
   * written another way. The store is asked for every record found paid within the wait, and the path says which of
   * them are records of this call (the newest one counts). Up to build-32 the store was asked under the call's own
   * digest alone (in `cooldownBlock`), and a bridge given the same store with Foundry's address spelled another way
   * signed the same call again within the wait.
   * It is asked each time straight after the unresolved records were read, never before: a record that goes from
   * undecided to found-paid is then seen in one of the two lists whenever that happens (undecided when the first
   * was read, or found paid when the second is).
   */
  const waitUnderAnotherSpelling = async (): Promise<PaidSectionBlock | null> => {
    if (p.settledRetryCooldownMs <= 0 || !p.sameCallDigests || !store?.listRecentReconciledSettled || store.withPaymentLock) return null;
    const found = await store.listRecentReconciledSettled(p.settledRetryCooldownMs, p.arrival.atMs);
    await learn(found);
    let newest: PaymentAttemptRecord | null = null;
    for (const r of found) {
      if (digests.has(r.requestDigest) && (!newest || Date.parse(r.updatedAtUtc) > Date.parse(newest.updatedAtUtc))) newest = r;
    }
    return newest ? { kind: "cooldown", record: newest } : null;
  };
  const signNow = async (lock: PaymentLock | null): Promise<PassResult<T>> => {
    await lock?.assertHeld();
    // 27 D: looked at again after the store's last answer, with no await before the signing. A payment is numbered
    // settled before the store is told, so one the store no longer showed as unresolved is seen here.
    const block = settledMeanwhile();
    if (block) return { block };
    return { done: await p.signAndRecord(lock) };
  };

  return p.digestMutex.runExclusive(p.requestDigest, async () => {
    const first = await withLock<PassResult<T>>(async (lock) => {
      const block = await cooldownBlock();
      if (block) return { block };
      const matching = await unresolvedOfRequest();
      if (matching.length > 0) return { matching };
      const waiting = await waitUnderAnotherSpelling();
      return waiting ? { block: waiting } : signNow(lock);
    });
    if ("block" in first) return p.onBlocked(first.block);
    if ("done" in first) return first.done;

    for (const r of first.matching) seenInFlight.add(r.attemptId);
    // 05z K1: the records seen in flight in pass 1 were in flight while this call waited: if one of them is
    // settled or gone by pass 2, it ran together with this call.
    if (arrival) for (const r of first.matching) if (!arrival.byId.has(r.attemptId)) arrival.byId.set(r.attemptId, r);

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
      // 05z K1: first what ran together with this call. Another process may have reconciled the same record,
      // signed again and been paid while this call reconciled; this call's results are about the past then.
      const block = await cooldownBlock();
      if (block) return { block };
      const now = await unresolvedOfRequest();
      const waiting = await waitUnderAnotherSpelling();
      if (waiting) return { block: waiting };
      const byId = new Map(now.map((r) => [r.attemptId, r] as const));
      // The records as they are in the WAL now, in any state (shared stores only).
      const current = store?.listAttemptsOfRequest ? new Map<string, PaymentAttemptRecord>() : null;
      if (current) {
        for (const d of digests) for (const r of await store!.listAttemptsOfRequest!(d)) current.set(r.attemptId, r);
      }
      const asNow = (r: PaymentAttemptRecord) => current?.get(r.attemptId) ?? byId.get(r.attemptId) ?? null;
      const reconIso = new Date().toISOString();
      let notWritten: PaymentAttemptRecord | null = null;
      for (const o of outcomes) {
        if (o.status === "unresolved") continue;
        const cur = byId.get(o.dup.attemptId);
        if (!cur || cur.state !== o.dup.state || cur.nonce !== o.dup.nonce) {
          notWritten ??= o.dup; // someone else changed it meanwhile: never overwrite
          continue;
        }
        if (o.status === "settled" || !p.lookOnly) {
          await store!.updateAttemptState(o.dup.attemptId, {
            state: o.status === "settled" ? "RECONCILED_SETTLED" : "RECONCILED_NOT_SETTLED",
            updatedAtUtc: reconIso,
          });
        }
        byId.delete(o.dup.attemptId);
      }
      const settled = outcomes.find((o) => o.status === "settled");
      if (settled) {
        const record: PaymentAttemptRecord = { ...settled.dup, state: "RECONCILED_SETTLED", updatedAtUtc: reconIso };
        p.localCooldownSet(record);
        noteSettled(p.digestMutex, p.requestDigest, record);
        return { block: { kind: "reconciledSettled", record, dup: settled.dup } };
      }
      // Every block below returns the record as it is in the WAL now, never the pass-1 copy (05z K1).
      const stuck = outcomes.find((o) => o.status === "unresolved");
      if (stuck) return { block: blockFor(stuck.dup) };
      if (notWritten) {
        // An unresolved attempt of the request now (for example one another process signed meanwhile) first.
        const other = byId.values().next();
        if (!other.done) return { block: { kind: "unresolved", record: other.value } };
        return { block: blockFor(notWritten) };
      }
      const other = byId.values().next();
      if (!other.done) return { block: { kind: "unresolved", record: other.value } };
      return signNow(lock);

      function blockFor(seen: PaymentAttemptRecord): PaidSectionBlock {
        const cur = asNow(seen);
        if (!cur) {
          // Gone from a shared store: it may have settled; never paid again elsewhere. In memory: as 0.4.6.
          return current ? { kind: "settledTogether", record: seen, gone: true } : { kind: "unresolved", record: seen };
        }
        if (isSettled(cur)) return { kind: "settledTogether", record: cur };
        return { kind: "unresolved", record: cur };
      }
    });
    if ("block" in second) return p.onBlocked(second.block);
    if ("done" in second) return second.done;
    throw new Error("unreachable: second pass must sign or block");
  });
}
