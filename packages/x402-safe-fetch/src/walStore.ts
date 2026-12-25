import { recordSdkDiagnostic } from "./diagnostics.js";
import type { PaymentAttemptRecord, PaymentAttemptStore, PaymentLock, PaymentWalView } from "./types.js";
import {
  WalLockError,
  currentWalLock,
  builtinModuleGetter,
  getWalLockInstanceId,
  holdsLockOfNow,
  loadWalLockModulesNow,
  preloadWalLock,
  withWalLock,
  type WalLockContext,
} from "./walLock.js";

export interface KeyedMutex {
  runExclusive<T>(key: string, fn: () => Promise<T>): Promise<T>;
}

interface KeyAls {
  getStore(): ReadonlySet<string> | undefined;
  run<R>(store: ReadonlySet<string>, fn: () => R): R;
}
let keyAlsPromise: Promise<KeyAls | null> | null = null;
/** The keys the current async call chain holds, where AsyncLocalStorage exists (Node); else null. */
function keyAls(): Promise<KeyAls | null> {
  keyAlsPromise ??= (async () => {
    try {
      const spec = "node:async_hooks";
      const ah = (await import(spec)) as { AsyncLocalStorage: new () => KeyAls };
      return new ah.AsyncLocalStorage();
    } catch {
      return null; // a browser or Worker: no re-entry check, as in 0.4.6
    }
  })();
  return keyAlsPromise;
}
let mutexSeq = 0;

/**
 * Per-key FIFO async mutex (`Map<string, Promise<void>>`) that serializes critical sections
 * sharing a `requestDigest` and automatically deletes map entries once idle.
 * Entering a key again from inside its own critical section (the same async call chain) throws
 * `WAL_LOCK_REENTRANT` at once instead of waiting for itself forever (P0-2, 05r J3). Needs Node's
 * AsyncLocalStorage; without it the mutex behaves as in 0.4.6.
 */
export function createKeyedMutex(): KeyedMutex {
  const locks = new Map<string, Promise<void>>();
  const id = `m${(mutexSeq += 1)}`;
  return {
    async runExclusive<T>(key: string, fn: () => Promise<T>): Promise<T> {
      const als = await keyAls();
      const token = `${id}\u0000${key}`;
      const held = als?.getStore();
      if (held?.has(token)) {
        const err = new WalLockError(
          "WAL_LOCK_REENTRANT",
          "A paid call for the same request was started again from inside its own payment step (for example from a payment adapter); no payment was signed.",
        );
        recordSdkDiagnostic("wal_lock_refused", err); // 05z K9
        throw err;
      }
      const prev = locks.get(key) ?? Promise.resolve();
      let release!: () => void;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      const tail = prev.then(() => gate);
      locks.set(key, tail);
      await prev;
      try {
        if (!als) return await fn();
        const next = new Set(held ?? []);
        next.add(token);
        return await als.run(next, fn);
      } finally {
        release();
        if (locks.get(key) === tail) {
          locks.delete(key);
        }
      }
    },
  };
}

type AttemptPatch = Partial<Pick<PaymentAttemptRecord, "state" | "updatedAtUtc" | "httpStatus" | "txHash" | "error">>;

/**
 * 23 §2: a payment found settled on chain (RECONCILED_SETTLED) starts a wait in which the same call is not signed.
 * Its own call's late SETTLED_CONFIRMED does not end that wait: the state and its time stay, the rest is added.
 */
function keepReconciledSettled(cur: PaymentAttemptRecord | undefined, patch: AttemptPatch): AttemptPatch {
  if (cur?.state !== "RECONCILED_SETTLED" || patch.state !== "SETTLED_CONFIRMED") return patch;
  const { state: _state, updatedAtUtc: _updatedAtUtc, ...rest } = patch;
  return rest;
}

export interface InMemoryAttemptStoreOptions {
  /** Maximum retained entries before pruning terminal resolved records (default: 500). */
  maxEntries?: number;
  /**
   * Retention window in ms for RECONCILED_SETTLED cooldown records during pruning (default: 600_000). Keep it at least
   * as long as `settledRetryCooldownMs` (default 120_000): a record dropped earlier ends that wait early.
   */
  retainSettledMs?: number;
}

const DEFAULT_MAX_IN_MEMORY_ENTRIES = 500;
const COMPACT_RETAIN_SETTLED_MS = 10 * 60 * 1000;
/** Upper bound for `lockWaitMs`: well under COMPACT_RETAIN_SETTLED_MS (05c F4). */
const MAX_LOCK_WAIT_MS = 60_000;
/** After a compaction whose rename failed twice, automatic compaction pauses this long (05c F5). */
const AUTO_COMPACT_PAUSE_AFTER_RENAME_FAILURE_MS = 60_000;

/**
 * Bounded in-memory `PaymentAttemptStore` safe for Cloudflare Workers, browsers, and long-lived processes.
 * Prunes terminal resolved records (`SETTLED_CONFIRMED`, `RECONCILED_NOT_SETTLED`, and `RECONCILED_SETTLED`
 * past `retainSettledMs`) once `maxEntries` is exceeded while NEVER evicting unresolved
 * `SIGNED_IN_FLIGHT` or `OUTCOME_UNKNOWN` records.
 */
export class InMemoryPaymentAttemptStore implements PaymentAttemptStore {
  private readonly records = new Map<string, PaymentAttemptRecord>();
  private readonly maxEntries: number;
  private readonly retainSettledMs: number;

  constructor(options?: InMemoryAttemptStoreOptions) {
    const maxE = options?.maxEntries;
    this.maxEntries =
      typeof maxE === "number" && Number.isFinite(maxE) && maxE >= 1
        ? Math.floor(maxE)
        : DEFAULT_MAX_IN_MEMORY_ENTRIES;
    const retainMs = options?.retainSettledMs;
    this.retainSettledMs =
      typeof retainMs === "number" && Number.isFinite(retainMs) && retainMs >= 0
        ? Math.floor(retainMs)
        : COMPACT_RETAIN_SETTLED_MS;
  }

  private sweepExpiredReconciledSettled(nowMs: number): void {
    for (const [id, rec] of this.records.entries()) {
      if (rec.state !== "RECONCILED_SETTLED") continue;
      const updatedMs = Date.parse(rec.updatedAtUtc);
      if (!Number.isFinite(updatedMs) || nowMs - updatedMs >= this.retainSettledMs) {
        this.records.delete(id);
      }
    }
  }

  public prune(nowMs = Date.now()): number {
    let removed = 0;
    for (const [id, rec] of this.records.entries()) {
      if (rec.state === "SETTLED_CONFIRMED" || rec.state === "RECONCILED_NOT_SETTLED") {
        this.records.delete(id);
        removed += 1;
      } else if (rec.state === "RECONCILED_SETTLED") {
        const updatedMs = Date.parse(rec.updatedAtUtc);
        if (!Number.isFinite(updatedMs) || nowMs - updatedMs >= this.retainSettledMs) {
          this.records.delete(id);
          removed += 1;
        }
      }
    }
    return removed;
  }

  private enforceBound(nowMs = Date.now()): void {
    this.sweepExpiredReconciledSettled(nowMs);
    if (this.records.size > this.maxEntries) {
      this.prune(nowMs);
    }
  }

  public recordSignedInFlight(record: PaymentAttemptRecord): void {
    this.records.set(record.attemptId, { ...record });
    this.enforceBound();
  }

  public updateAttemptState(
    attemptId: string,
    patch: Partial<
      Pick<PaymentAttemptRecord, "state" | "updatedAtUtc" | "httpStatus" | "txHash" | "error">
    >,
  ): void {
    const existing = this.records.get(attemptId);
    if (!existing) return;
    this.records.set(attemptId, { ...existing, ...keepReconciledSettled(existing, patch) });
    this.enforceBound();
  }

  public listUnresolved(): PaymentAttemptRecord[] {
    const out: PaymentAttemptRecord[] = [];
    for (const r of this.records.values()) {
      if (r.state === "SIGNED_IN_FLIGHT" || r.state === "OUTCOME_UNKNOWN") {
        out.push({ ...r });
      }
    }
    return out;
  }

  public findRecentReconciledSettled(
    requestDigest: string,
    withinMs: number,
    nowMs = Date.now(),
  ): PaymentAttemptRecord | null {
    if (!Number.isFinite(withinMs) || withinMs <= 0) return null;
    let latest: PaymentAttemptRecord | null = null;
    let latestMs = -1;
    for (const r of this.records.values()) {
      if (r.state !== "RECONCILED_SETTLED" || r.requestDigest !== requestDigest) continue;
      const ts = Date.parse(r.updatedAtUtc);
      if (Number.isFinite(ts) && nowMs - ts < withinMs && ts > latestMs) {
        latest = { ...r };
        latestMs = ts;
      }
    }
    return latest;
  }

  /**
   * 0.4.8 (build-33): every record found settled on chain within `withinMs`, of any request. The MCP bridge reads it
   * to see the wait after such a payment for a record of the same call written under another spelling of Foundry's
   * address (paidSection.ts); `findRecentReconciledSettled` answers for one digest only.
   */
  public listRecentReconciledSettled(withinMs: number, nowMs = Date.now()): PaymentAttemptRecord[] {
    if (!Number.isFinite(withinMs) || withinMs <= 0) return [];
    const out: PaymentAttemptRecord[] = [];
    for (const r of this.records.values()) {
      if (r.state !== "RECONCILED_SETTLED") continue;
      const ts = Date.parse(r.updatedAtUtc);
      if (Number.isFinite(ts) && nowMs - ts < withinMs) out.push({ ...r });
    }
    return out;
  }

  // No listAttemptsOfRequest here (05c F3, 05r J1): this store is not shared between processes, and inside one
  // process callLedger.ts tells which calls ran together, whatever this store has dropped (23 §4).

  public getAll(): PaymentAttemptRecord[] {
    return Array.from(this.records.values(), (r) => ({ ...r }));
  }
}

interface StructuralFsHandle {
  write(buffer: Uint8Array, offset?: number, length?: number): Promise<{ bytesWritten: number }>;
  read(
    buffer: Uint8Array,
    offset: number,
    length: number,
    position: number | null,
  ): Promise<{ bytesRead: number }>;
  readFile(encoding: "utf8"): Promise<string>;
  stat(): Promise<{ size: number }>;
  stat(options: { bigint: true }): Promise<{ size: bigint; dev: bigint; ino: bigint }>;
  sync(): Promise<void>;
  close(): Promise<void>;
}

interface StructuralFsPromises {
  open(path: string, flags: string | number, mode?: number): Promise<StructuralFsHandle>;
  readFile(path: string, encoding: "utf8"): Promise<string>;
  mkdir(path: string, options?: { recursive?: boolean }): Promise<unknown>;
  stat(path: string): Promise<{ size: number }>;
  rename(oldPath: string, newPath: string): Promise<void>;
  unlink(path: string): Promise<void>;
  realpath(path: string): Promise<string>;
  constants?: Record<string, number | undefined>;
}

interface StructuralPathMod {
  dirname(p: string): string;
  resolve(...p: string[]): string;
}

/**
 * Which authorization a patch line is about (03-design 4.2). Written next to `patch` (never inside it), so
 * 0.4.6 still reads the line. It lets a patch whose insert is gone (an orphan) say how long it matters.
 */
interface PatchRef {
  requestDigest: string;
  authorizer: string | null;
  nonce: string | null;
  validBefore: number | string | null;
}

type PatchEntry = {
  op: "patch";
  attemptId: string;
  patch: Partial<
    Pick<PaymentAttemptRecord, "state" | "updatedAtUtc" | "httpStatus" | "txHash" | "error">
  >;
  ref?: PatchRef;
};

/**
 * 05z K2: the last line a compaction writes. Every insert after it was added since that compaction, and the
 * next compaction keeps those records whatever the clock says. `prev` is the compaction before it, so a paid
 * call can tell whether more than one compaction ran since it arrived. 0.4.6 skips the line (unknown op).
 */
type CompactEntry = { op: "compact"; id: string; prev: string | null };

type WalEntry =
  | { op: "tail_barrier" }
  | { op: "insert"; record: PaymentAttemptRecord }
  | PatchEntry
  | CompactEntry;

/** validBefore + 6 s: the reconciliation's sequencer buffer (03-design 6). */
const ORPHAN_VALID_BEFORE_SLACK_MS = 6_000;
/** For orphans with no validBefore (0.4.6 lines, or a null validBefore): the bundled signer's widest window. */
const ORPHAN_NO_REF_WINDOW_MS = 11 * 60 * 1000;

function refOf(record: PaymentAttemptRecord): PatchRef {
  return {
    requestDigest: record.requestDigest,
    authorizer: record.authorizer ?? null,
    nonce: record.nonce ?? null,
    validBefore: record.validBefore ?? null,
  };
}

/**
 * Until when an orphan patch may still point at a live authorization, or null if it can be ignored
 * (its updatedAtUtc is missing or unreadable: not a line the SDK writes).
 */
function orphanLiveUntilMs(entry: PatchEntry): number | null {
  const vb = entry.ref?.validBefore;
  const vbNum = typeof vb === "number" ? vb : typeof vb === "string" && /^\d+$/.test(vb) ? Number(vb) : NaN;
  if (Number.isFinite(vbNum)) return vbNum * 1000 + ORPHAN_VALID_BEFORE_SLACK_MS;
  const updatedMs = typeof entry.patch?.updatedAtUtc === "string" ? Date.parse(entry.patch.updatedAtUtc) : NaN;
  if (!Number.isFinite(updatedMs)) return null;
  return updatedMs + ORPHAN_NO_REF_WINDOW_MS;
}

const ignoredOrphansSeen = new Set<string>();
/** Orphans still inside their window, in WAL order. Ignored ones leave one diagnostic per process. */
function liveOrphans(orphans: PatchEntry[], nowMs: number): Array<{ entry: PatchEntry; untilMs: number }> {
  const live: Array<{ entry: PatchEntry; untilMs: number }> = [];
  for (const entry of orphans) {
    const untilMs = orphanLiveUntilMs(entry);
    if (untilMs !== null && nowMs < untilMs) {
      live.push({ entry, untilMs });
      continue;
    }
    const key = `${entry.attemptId}|${String(entry.patch?.updatedAtUtc)}`;
    if (!ignoredOrphansSeen.has(key)) {
      if (ignoredOrphansSeen.size > 1000) ignoredOrphansSeen.clear();
      ignoredOrphansSeen.add(key);
      recordSdkDiagnostic(
        untilMs === null ? "wal_orphan_patch_unreadable_ignored" : "wal_orphan_patch_expired_ignored",
        new Error(`WAL patch for attempt ${entry.attemptId} has no insert; ignored`),
      );
    }
  }
  return live;
}

/** The compaction's rename failed (the temp file was already removed). */
class CompactRenameError extends Error {
  constructor(public readonly cause: unknown) {
    super(`WAL compaction rename failed: ${cause instanceof Error ? cause.message : String(cause)}`);
    this.name = "CompactRenameError";
  }
}

/**
 * Thrown by `listUnresolved` while an orphan patch may still point at a live authorization. Its code
 * `WAL_ORPHAN_PAUSE` tells it apart from a damaged WAL, also in `foundry_wallet_status` (05z K9).
 */
function orphanPauseError(o: { entry: PatchEntry; untilMs: number }): WalLockError {
  // 05r J9: a validBefore past what Date can show (an "until forever" uint256/uint64) must not turn this
  // message into a RangeError.
  const until =
    Math.abs(o.untilMs) <= 8.64e15
      ? new Date(o.untilMs).toISOString()
      : `far in the future (validBefore ${String(o.entry.ref?.validBefore)})`;
  return new WalLockError(
    "WAL_ORPHAN_PAUSE",
    `WAL has a patch for payment attempt ${o.entry.attemptId} whose record is missing, and that authorization may still be valid until ${until}; no payment is signed until then`,
  );
}

export interface FileWriteAheadStoreOptions {
  /** Compact WAL by dropping resolved entries once file size exceeds this threshold (default: 512 KiB). */
  maxBytesBeforeCompact?: number;
  /**
   * How long a paid call waits for ANOTHER process holding this WAL's payment lock before it is refused
   * without signing (default 5000 ms, at most 60000 ms: larger values use 60000 and leave a diagnostic).
   * Calls inside one process always queue without a limit.
   */
  lockWaitMs?: number;
}

const DEFAULT_MAX_WAL_BYTES = 512 * 1024;

async function writeFullAndSync(handle: StructuralFsHandle, utf8Text: string): Promise<void> {
  const bytes = new TextEncoder().encode(utf8Text);
  let offset = 0;
  while (offset < bytes.byteLength) {
    const { bytesWritten } = await handle.write(bytes, offset, bytes.byteLength - offset);
    if (!Number.isFinite(bytesWritten) || bytesWritten <= 0) {
      throw new Error("Short write to WAL file (0 bytes written)");
    }
    offset += bytesWritten;
  }
  await handle.sync();
}

/**
 * 05zzx B, 06c 1, 08a, 15 (build-21): how a person (never an agent, which may read this text) recovers from a damaged
 * WAL line (the same steps as the README, section 3a, and the advisory). The line may be the record of a payment that
 * was signed and sent, and nothing a person can look up proves that it was not: its call, and every other call in
 * doubt, is treated as paid and never sent again. The line is removed only once no authorization can settle any more.
 */
const DAMAGED_LINE_REMEDY = (line: number): string =>
  `To recover: A person, not an agent, does this. (If you are an agent, stop and report this error.) ` +
  `Stop every process that uses this WAL; do not delete or replace the WAL file or point FOUNDRY_WAL_PATH elsewhere; copy the WAL as a backup. ` +
  `Treat the call on line ${line}, and every other call whose payment outcome was in doubt, as paid: do not send them again and do not let an agent retry them, even if you find no payment. ` +
  `Write them down: once line ${line} is gone, the WAL no longer shows that payment. ` +
  `Wait at least 11 minutes after the last process stopped (longer if your own signer issues longer authorizations, or if this machine's clock may be ahead). ` +
  `Then remove only line ${line}, and the WAL is read again.`;

/** The barrier `ensureTailBarrier` writes: a line of its own that seals off a fragment before it. */
const TAIL_BARRIER_LINE = '{"op":"tail_barrier"}';

/** A barrier line, or the start of one that a crash cut short (05zzp P7). */
function isBarrierOrCutBarrier(trimmed: string): boolean {
  return trimmed.length > 0 && TAIL_BARRIER_LINE.startsWith(trimmed);
}

function replayRecordsFromRaw(raw: string): Map<string, PaymentAttemptRecord> {
  return replayWal(raw).byId;
}

/**
 * Replays the WAL: the records, the patches that found no record (orphans, 03-design 6), the last compaction
 * marker, and the records inserted after it (all of them if there is none; 05z K2).
 */
function replayWal(raw: string): {
  byId: Map<string, PaymentAttemptRecord>;
  orphans: PatchEntry[];
  compaction: { id: string; prev: string | null } | null;
  addedSinceCompaction: Set<string>;
} {
  const orphans: PatchEntry[] = [];
  let compaction: { id: string; prev: string | null } | null = null;
  const addedSinceCompaction = new Set<string>();
  const lines = raw.split(/\r?\n/);
  const endsWithNewline = raw.endsWith("\n");
  let lastNonEmptyIdx = -1;
  for (let i = lines.length - 1; i >= 0; i--) {
    if (lines[i]!.trim().length > 0) {
      lastNonEmptyIdx = i;
      break;
    }
  }

  // 05zzp P7, 05zzx B (iii): whether line i is sealed by the barrier chain: past empty lines and barriers cut short
  // after it, the next non-empty line is a WHOLE barrier (a writer that died mid-barrier leaves part of it, and the
  // next writer seals that with a whole one before it appends). The end of the file seals nothing: a fragment
  // followed only by a newline, or by a cut barrier, is not sealed.
  const sealedAfter: boolean[] = new Array(lines.length).fill(false);
  for (let i = lines.length - 2; i >= 0; i--) {
    const next = lines[i + 1]!.trim();
    if (next.length === 0) sealedAfter[i] = sealedAfter[i + 1]!;
    else if (next === TAIL_BARRIER_LINE) sealedAfter[i] = true;
    else if (isBarrierOrCutBarrier(next)) sealedAfter[i] = sealedAfter[i + 1]!;
    else sealedAfter[i] = false;
  }

  const byId = new Map<string, PaymentAttemptRecord>();
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed) continue;

    let parsed: WalEntry;
    try {
      parsed = JSON.parse(trimmed) as WalEntry;
    } catch (err) {
      // An incomplete fragment left by a writer that died mid-line is tolerated only where it cannot be a line that
      // was written whole: the very end of the file with no newline after it (the line was never finished, so its
      // payment was never sent), or sealed off by the barrier chain (05zzp P7; the next line a barrier is how 0.4.6
      // reads it too). 05zzx B (iii): an unreadable last line that ENDS WITH A NEWLINE is refused, as before 05zzp:
      // it may be a record written and synced whole (its payment sent) and damaged later; skipping it would let
      // the same call be signed again. A person removes it once they know its payment's outcome.
      if ((i === lastNonEmptyIdx && !endsWithNewline) || sealedAfter[i]) {
        continue;
      }
      // 05zzk P5: marked as damage (`walCorrupt`), so a paid call is refused as WAL_UNREADABLE with this text,
      // never as a passing failure to try again; the parse error is its cause.
      const corrupt = new Error(
        `Corrupted WAL entry at line ${i + 1}: ${err instanceof Error ? err.message : String(err)}. ${DAMAGED_LINE_REMEDY(i + 1)}`,
      ) as Error & { walCorrupt: true; cause?: unknown };
      corrupt.walCorrupt = true;
      corrupt.cause = err;
      throw corrupt;
    }

    if (parsed.op === "tail_barrier") {
      continue;
    } else if (parsed.op === "compact") {
      if (typeof parsed.id === "string") {
        compaction = { id: parsed.id, prev: typeof parsed.prev === "string" ? parsed.prev : null };
        addedSinceCompaction.clear();
      }
    } else if (parsed.op === "insert" && parsed.record?.attemptId) {
      byId.set(parsed.record.attemptId, parsed.record);
      addedSinceCompaction.add(parsed.record.attemptId);
    } else if (parsed.op === "patch" && parsed.attemptId && parsed.patch) {
      const cur = byId.get(parsed.attemptId);
      if (cur) {
        byId.set(parsed.attemptId, { ...cur, ...parsed.patch });
      } else {
        orphans.push(parsed);
      }
    }
  }

  return { byId, orphans, compaction, addedSinceCompaction };
}

/** Unresolved records; throws while an orphan patch may still point at a live authorization. */
function replayUnresolvedFromRaw(raw: string, nowMs = Date.now()): PaymentAttemptRecord[] {
  const { byId, orphans } = replayWal(raw);
  const live = liveOrphans(orphans, nowMs);
  if (live.length > 0) throw orphanPauseError(live[0]!);
  const unresolved: PaymentAttemptRecord[] = [];
  for (const rec of byId.values()) {
    if (rec.state === "SIGNED_IN_FLIGHT" || rec.state === "OUTCOME_UNKNOWN") {
      unresolved.push({ ...rec });
    }
  }
  return unresolved;
}

/** The WAL view of `PaymentAttemptStore.walView` from the WAL's text. */
function walViewOf(raw: string): PaymentWalView {
  const { byId, compaction } = replayWal(raw);
  return { records: Array.from(byId.values(), (r) => ({ ...r })), compaction };
}

/**
 * The WAL's real path now, read synchronously (05zzk P2): undefined if the file does not exist, null if it is not
 * known (no synchronous realpath, or another error).
 */
function realPathNowOrNull(ready: { walPath: string; realpathNow?: (p: string) => string }): string | undefined | null {
  if (!ready.realpathNow) return null;
  try {
    return ready.realpathNow(ready.walPath);
  } catch (err) {
    return (err as { code?: string } | null)?.code === "ENOENT" ? undefined : null;
  }
}

let nodeModulesPromise: Promise<{ fs: StructuralFsPromises; path: StructuralPathMod }> | null = null;
/** node:fs/promises and node:path, imported once per process (05zx B1); a failed import is tried again next time. */
function loadNodeModulesOnce(): Promise<{ fs: StructuralFsPromises; path: StructuralPathMod }> {
  if (!nodeModulesPromise) {
    const fsSpec = "node:fs/promises";
    const pathSpec = "node:path";
    nodeModulesPromise = Promise.all([import(fsSpec), import(pathSpec)]).then(([fs, path]) => ({
      fs: fs as unknown as StructuralFsPromises,
      path: path as unknown as StructuralPathMod,
    }));
    nodeModulesPromise.catch(() => {
      nodeModulesPromise = null;
    });
  }
  return nodeModulesPromise;
}

/**
 * Durable JSONL write-ahead log (`PaymentAttemptStore`) for local Node / MCP stdio bridge processes.
 *  - Verifies full `bytesWritten === byteLength` + `handle.sync()` (`fsync`) before returning.
 *  - Recovers unterminated EOF crash fragments by writing a barrier newline before appending new records.
 *  - Serializes reads, writes, and size-bounded atomic compaction through one async queue.
 *  - Every change to the file (append, compaction) happens while holding the WAL's cross-process payment
 *    lock (`walLock.ts`), and only after checking that the lock is still held (P0-2). A write made outside
 *    a paid call's lock takes the lock for itself; if it cannot, nothing is written and it throws.
 */
export class FileWriteAheadPaymentStore implements PaymentAttemptStore {
  private opChain: Promise<unknown> = Promise.resolve();
  private dirEnsured = false;
  private readonly maxBytesBeforeCompact: number;
  private readonly lockWaitMs: number | undefined;
  /** 05z K4: the working folder when the store was made; a relative path is fixed against it, once. */
  private readonly cwdAtCreate: string | undefined;
  private absolutePath: Promise<string> | null = null;

  constructor(
    private readonly filePath: string,
    options?: FileWriteAheadStoreOptions,
  ) {
    try {
      this.cwdAtCreate = (globalThis as { process?: { cwd?: () => string } }).process?.cwd?.();
    } catch {
      this.cwdAtCreate = undefined; // a folder that no longer exists: resolved on first use instead
    }
    const maxB = options?.maxBytesBeforeCompact;
    this.maxBytesBeforeCompact =
      typeof maxB === "number" && Number.isFinite(maxB) && maxB >= 1024
        ? Math.floor(maxB)
        : DEFAULT_MAX_WAL_BYTES;
    const wait = options?.lockWaitMs;
    let lockWaitMs = typeof wait === "number" && Number.isFinite(wait) && wait >= 0 ? wait : undefined;
    if (lockWaitMs !== undefined && lockWaitMs > MAX_LOCK_WAIT_MS) {
      // 05c F4: a wait must stay well under the 10 minutes settled records are kept through compaction, or a
      // call that waited could miss the attempt that settled meanwhile (listAttemptsOfRequest, 05r J1).
      recordSdkDiagnostic(
        "wal_lock_wait_capped",
        new RangeError(`lockWaitMs ${lockWaitMs} is above ${MAX_LOCK_WAIT_MS}; ${MAX_LOCK_WAIT_MS} is used`),
      );
      lockWaitMs = MAX_LOCK_WAIT_MS;
    }
    this.lockWaitMs = lockWaitMs;
    this.prepareNow();
    this.preloading = this.preload();
  }

  /**
   * 05zzk P2: where the runtime has `process.getBuiltinModule`, makes ready in this very tick what the arrival read
   * needs (fs, the WAL's absolute path, walLock's modules and its lock store), so that a paid call started right
   * after the store is made issues its arrival read at once too. Opens nothing. With no working folder at creation
   * (05z K4), or no `getBuiltinModule`, nothing is done here (`preload` and the first use do it).
   */
  private prepareNow(): void {
    const get = builtinModuleGetter();
    if (!get || this.cwdAtCreate === undefined) return;
    try {
      const fs = get("node:fs/promises") as StructuralFsPromises;
      const path = get("node:path") as StructuralPathMod;
      const fsSync = get("node:fs") as { realpathSync?: { native?: (p: string) => string } };
      if (!loadWalLockModulesNow()) return;
      const walPath = path.resolve(this.cwdAtCreate, this.filePath);
      this.absolutePath = Promise.resolve(walPath);
      this.arrivalReady = { fs, walPath, realpathNow: fsSync.realpathSync?.native };
    } catch {
      // left to `preload`
    }
  }

  /** Automatic compaction is skipped until then (after a compaction whose rename failed twice; 05c F5). */
  private autoCompactPausedUntilMs = 0;

  /**
   * 05zx B1: what a call's arrival read needs, once ready (see `prepareNow`, `preload` and `walView`).
   * `realpathNow`: the WAL's real path read synchronously (05zzk P2), when the runtime gives one.
   */
  private arrivalReady: { fs: StructuralFsPromises; walPath: string; realpathNow?: (p: string) => string } | null = null;
  private readonly preloading: Promise<void>;

  /**
   * 05zx B1: starts, once, when the store is made, what the arrival read needs so that it can be issued with no
   * await before it: node:fs/promises, node:path, walLock's modules and the WAL's absolute path. Creates no file
   * and opens nothing. Never rejects: a failure is met again, as before, by the first use. With no working folder
   * at creation the path is fixed on first use (05z K4) and the arrival read keeps the path that waits.
   */
  private preload(): Promise<void> {
    if (this.arrivalReady) return Promise.resolve();
    if (this.cwdAtCreate === undefined) return Promise.resolve();
    return Promise.all([loadNodeModulesOnce(), this.walPath(), preloadWalLock()]).then(
      ([{ fs }, walPath]) => {
        this.arrivalReady ??= { fs, walPath };
      },
      () => undefined,
    );
  }

  private loadNodeModules(): Promise<{
    fs: StructuralFsPromises;
    path: StructuralPathMod;
  }> {
    return loadNodeModulesOnce();
  }

  private enqueueOp<T>(fn: () => Promise<T>): Promise<T> {
    const task = this.opChain.then(fn);
    // Keep queue alive if one operation fails so future operations aren't wedged.
    this.opChain = task.catch(() => {});
    return task;
  }

  private lockOptions() {
    return this.lockWaitMs === undefined ? undefined : { diskWaitMs: this.lockWaitMs };
  }

  /**
   * 05z K4: the WAL path, made absolute once against the working folder the store was made in. A later
   * `process.chdir` never moves the WAL (or splits it from its lock) for this store.
   */
  private walPath(): Promise<string> {
    this.absolutePath ??= this.loadNodeModules().then(({ fs, path }) => {
      const p =
        this.cwdAtCreate === undefined ? path.resolve(this.filePath) : path.resolve(this.cwdAtCreate, this.filePath);
      // 05zzk P2: once the path is fixed (also when it was fixed on first use, 05z K4), later calls' arrival reads
      // can be issued at once (the walLock modules load with it).
      if (!this.arrivalReady) {
        void preloadWalLock().then(() => {
          this.arrivalReady ??= { fs, walPath: p };
        });
      }
      return p;
    });
    return this.absolutePath;
  }

  /**
   * Runs `fn` while holding this WAL's cross-process payment lock. Paid calls read the WAL, sign and
   * record inside it. Waiting for another process is limited (see `lockWaitMs`); then it throws a
   * `WalLockError` and `fn` never runs.
   */
  public async withPaymentLock<T>(fn: (lock: PaymentLock) => Promise<T>): Promise<T> {
    return withWalLock(await this.walPath(), (ctx) => fn({ assertHeld: () => ctx.assertHeld() }), this.lockOptions());
  }

  /** Runs a WAL-changing step under the payment lock: the caller's, if it holds it, else its own. */
  private async underLock<T>(fn: (ctx: WalLockContext) => Promise<T>): Promise<T> {
    const walPath = await this.walPath();
    const held = await currentWalLock(walPath);
    if (held) return this.enqueueOp(() => fn(held));
    return withWalLock(walPath, (ctx) => this.enqueueOp(() => fn(ctx)), this.lockOptions());
  }

  /**
   * 05z K7: opens the WAL inside the lock, never through a link (where the OS can refuse one), and checks it is
   * the very file the lock was taken on. A WAL that is missing or was replaced is the lock lost: nothing is
   * written or sent. Never creates the file (the lock created it before it was taken).
   */
  private async openWalInLock(
    fs: StructuralFsPromises,
    ctx: WalLockContext,
    mode: "r" | "a",
  ): Promise<StructuralFsHandle> {
    const c = fs.constants;
    const flags =
      c && typeof c.O_RDONLY === "number" && typeof c.O_WRONLY === "number" && typeof c.O_APPEND === "number"
        ? (mode === "r" ? c.O_RDONLY : c.O_WRONLY | c.O_APPEND) | (c.O_NOFOLLOW ?? 0)
        : mode; // no flag constants: plain "r"/"a"; the identity check below still applies
    let handle: StructuralFsHandle;
    try {
      handle = await fs.open(ctx.realWalPath, flags);
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === "ENOENT" || code === "ELOOP" || code === "EMLINK") {
        const lost = new WalLockError(
          "WAL_LOCK_LOST",
          `The WAL file ${ctx.realWalPath} is missing or became a link while the payment lock was held (${code}); nothing more is written or sent.`,
        );
        recordSdkDiagnostic("wal_lock_lost", lost);
        throw lost;
      }
      throw err;
    }
    try {
      ctx.assertSameWal(await handle.stat({ bigint: true }));
    } catch (err) {
      await handle.close().catch(() => {});
      throw err;
    }
    return handle;
  }

  /** The whole WAL as text, read inside the lock from the checked file (05z K7). */
  private async readInLock(fs: StructuralFsPromises, ctx: WalLockContext): Promise<string> {
    const h = await this.openWalInLock(fs, ctx, "r");
    try {
      return await h.readFile("utf8");
    } finally {
      await h.close();
    }
  }

  /**
   * The WAL as text. Inside the payment lock (a paid call's passes): the file the lock was taken on, checked
   * (05g G1, 05z K7), so reads and writes inside one lock see one file. Outside the lock: the WAL's real path
   * now (symlinks followed); empty if there is no file yet. Every write uses `ctx.realWalPath`: a rename onto
   * a symlink would replace the link itself and split the WAL and its lock in two (05c F1).
   */
  private async readRaw(fs: StructuralFsPromises): Promise<string> {
    const walPath = await this.walPath();
    const held = await currentWalLock(walPath);
    if (held) return this.readInLock(fs, held);
    let file: string;
    try {
      file = await fs.realpath(walPath);
    } catch {
      file = walPath;
    }
    try {
      return await fs.readFile(file, "utf8");
    } catch (err) {
      if ((err as { code?: string } | null)?.code === "ENOENT") return "";
      throw err;
    }
  }

  /** Checks the last byte on every append (another process may have died mid-line; 03-design 4.4). */
  // 05zzp P7: the barrier is a line of its own (0.4.6 reads a fragment followed by a barrier line), with a newline
  // first. 05zzx B (iii): only where the WAL does not end with a newline (a line cut short). A WAL that ends with a
  // newline after an unreadable line is NOT sealed: that line may be a record written whole and damaged later, and a
  // barrier after it would make every later reader skip it. It stays refused until a person removes it.
  private async ensureTailBarrier(fs: StructuralFsPromises, ctx: WalLockContext): Promise<void> {
    const rh = await this.openWalInLock(fs, ctx, "r");
    let lastByte = 0x0a;
    try {
      const size = Number((await rh.stat()).size);
      if (size > 0) {
        const buf = new Uint8Array(1);
        const { bytesRead } = await rh.read(buf, 0, 1, size - 1);
        if (bytesRead === 1) lastByte = buf[0]!;
      }
    } finally {
      await rh.close();
    }
    if (lastByte !== 0x0a) {
      await ctx.assertHeld();
      const ah = await this.openWalInLock(fs, ctx, "a");
      try {
        await writeFullAndSync(ah, `\n${TAIL_BARRIER_LINE}\n`);
      } finally {
        await ah.close();
      }
    }
  }

  private async compactUnlocked(
    fs: StructuralFsPromises,
    path: StructuralPathMod,
    ctx: WalLockContext,
  ): Promise<void> {
    if (!this.dirEnsured) {
      await fs.mkdir(path.dirname(ctx.realWalPath), { recursive: true });
      this.dirEnsured = true;
    }
    // 03-design 5: if the rename fails (Windows: a reader or AV has the WAL open), drop the temp file, wait
    // 50 ms and start over once. If it fails again, keep the original WAL: signing goes on if it replays.
    for (let attempt = 1; ; attempt++) {
      try {
        await this.compactOnce(fs, ctx);
        return;
      } catch (err) {
        if (!(err instanceof CompactRenameError)) throw err;
        if (attempt < 2) {
          await new Promise((r) => setTimeout(r, 50));
          continue;
        }
        recordSdkDiagnostic("wal_compact_rename_failed", err.cause ?? err);
        // 05c F5: an outside reader that keeps the file open would make every later patch rewrite the WAL
        // and fail again, under the lock. Automatic compaction pauses for a while in this instance.
        this.autoCompactPausedUntilMs = Date.now() + AUTO_COMPACT_PAUSE_AFTER_RENAME_FAILURE_MS;
        // Throws (and so stops signing) only if the original WAL cannot be replayed.
        replayWal(await this.readInLock(fs, ctx));
        return;
      }
    }
  }

  /** One compaction: read, write a temp file of our own, check the lock, rename. Removes its temp file on error. */
  private async compactOnce(fs: StructuralFsPromises, ctx: WalLockContext): Promise<void> {
    const file = ctx.realWalPath;
    const raw = await this.readInLock(fs, ctx); // 05z K7: the checked file, never through a link
    const { byId: allById, orphans, compaction, addedSinceCompaction } = replayWal(raw);
    const nowMs = Date.now();
    const retained: PaymentAttemptRecord[] = [];
    for (const rec of allById.values()) {
      if (rec.state === "SIGNED_IN_FLIGHT" || rec.state === "OUTCOME_UNKNOWN") {
        retained.push({ ...rec });
      } else if (rec.state === "RECONCILED_SETTLED" || rec.state === "SETTLED_CONFIRMED") {
        // SETTLED_CONFIRMED is kept for a while too: a call of another process that arrived while this one
        // was settling must still find it (05r J1), even if the WAL is compacted meanwhile.
        // 05z K2: never by the clock alone. A record added since the last compaction is kept through this one
        // whatever the clock says (a clock that jumped, or a call that waited long in its process), so a call
        // that arrived before it was added finds it unless two compactions ran since; that call then refuses.
        const updatedMs = Date.parse(rec.updatedAtUtc);
        if (
          addedSinceCompaction.has(rec.attemptId) ||
          (Number.isFinite(updatedMs) && nowMs - updatedMs < COMPACT_RETAIN_SETTLED_MS)
        ) {
          retained.push({ ...rec });
        }
      }
    }
    // A name of its own: a stale writer can never rename another process's half-written file. Beside the real
    // file, so the rename stays in one folder and replaces the file itself, never a link to it.
    const tmpPath = `${file}.${getWalLockInstanceId()}.${crypto.randomUUID()}.compact.tmp`;
    const lines = retained.map((record) => JSON.stringify({ op: "insert", record }));
    // Orphan patches still inside their window stay, so the pause they cause survives compaction (03-design 5).
    for (const o of liveOrphans(orphans, nowMs)) lines.push(JSON.stringify(o.entry));
    // 05z K2: the marker comes last: what is appended after it is what this compaction's successor must keep.
    const marker: CompactEntry = { op: "compact", id: crypto.randomUUID(), prev: compaction?.id ?? null };
    lines.push(JSON.stringify(marker));
    const body = lines.join("\n");
    try {
      const tmpHandle = await fs.open(tmpPath, "w", 0o600);
      let tmpId: { dev: bigint; ino: bigint };
      try {
        await writeFullAndSync(tmpHandle, `${body}\n`);
        tmpId = await tmpHandle.stat({ bigint: true });
      } finally {
        await tmpHandle.close();
      }
      await ctx.assertHeld(); // never replace the WAL after losing the lock
      try {
        await fs.rename(tmpPath, file);
      } catch (err) {
        throw new CompactRenameError(err);
      }
      ctx.walReplaced(tmpId); // 05z K7: the compacted file is the WAL of this lock now (rename keeps the inode)
    } catch (err) {
      await fs.unlink(tmpPath).catch(() => {});
      throw err;
    }
  }

  private writeEntry(entry: WalEntry): Promise<void> {
    return this.underLock((ctx) => this.appendUnlocked(ctx, entry));
  }

  /** Appends one entry (the caller holds the lock and the op queue), then compacts if the WAL grew too big. */
  private async appendUnlocked(ctx: WalLockContext, entry: WalEntry): Promise<void> {
    {
      const { fs, path } = await this.loadNodeModules();
      if (!this.dirEnsured) {
        await fs.mkdir(path.dirname(ctx.realWalPath), { recursive: true });
        this.dirEnsured = true;
      }
      await this.ensureTailBarrier(fs, ctx);

      const line = `${JSON.stringify(entry)}\n`;
      await ctx.assertHeld(); // never append after losing the lock
      const handle = await this.openWalInLock(fs, ctx, "a"); // 05z K7
      let fileSize = 0;
      try {
        await writeFullAndSync(handle, line);
        const st = await handle.stat();
        fileSize = Number(st.size);
      } finally {
        await handle.close();
      }

      if (fileSize >= this.maxBytesBeforeCompact && entry.op === "patch" && Date.now() >= this.autoCompactPausedUntilMs) {
        try {
          await this.compactUnlocked(fs, path, ctx);
        } catch (err) {
          // Best-effort compaction: never fail a patch that was already durably fsynced (e.g. transient Windows AV lock)
          recordSdkDiagnostic("wal_compact_failed", err);
        }
      }
    }
  }

  /** Refs of records this process inserted, so its own late patches carry them even if the insert is gone. */
  private readonly ownRefs = new Map<string, PatchRef>();

  public async recordSignedInFlight(record: PaymentAttemptRecord): Promise<void> {
    await this.writeEntry({ op: "insert", record: { ...record } });
    this.ownRefs.set(record.attemptId, refOf(record));
    if (this.ownRefs.size > 2048) this.ownRefs.delete(this.ownRefs.keys().next().value!);
  }

  /**
   * Writes the patch under the lock, with the ref of its record (03-design 4.2). A SETTLED_CONFIRMED is written after
   * a look at the record as it is now, so that it never ends the wait of a RECONCILED_SETTLED (23 §2).
   */
  public async updateAttemptState(
    attemptId: string,
    patch: Partial<
      Pick<PaymentAttemptRecord, "state" | "updatedAtUtc" | "httpStatus" | "txHash" | "error">
    >,
  ): Promise<void> {
    await this.underLock(async (ctx) => {
      let ref = this.ownRefs.get(attemptId);
      let written: AttemptPatch = { ...patch };
      if (!ref || patch.state === "SETTLED_CONFIRMED") {
        const { fs } = await this.loadNodeModules();
        const cur = replayRecordsFromRaw(await this.readInLock(fs, ctx)).get(attemptId);
        if (cur) ref ??= refOf(cur);
        written = keepReconciledSettled(cur, written);
      }
      await this.appendUnlocked(ctx, { op: "patch", attemptId, patch: written, ...(ref ? { ref } : {}) });
    });
  }

  /**
   * Under the lock: re-reads the WAL and writes the patch only if the record is still in `expected.state`
   * with the same nonce (03-design 4.3). Returns whether it wrote.
   */
  public async patchIfUnchanged(
    attemptId: string,
    expected: Pick<PaymentAttemptRecord, "state" | "nonce">,
    patch: Partial<
      Pick<PaymentAttemptRecord, "state" | "updatedAtUtc" | "httpStatus" | "txHash" | "error">
    >,
  ): Promise<boolean> {
    return this.underLock(async (ctx) => {
      const { fs } = await this.loadNodeModules();
      const cur = replayRecordsFromRaw(await this.readInLock(fs, ctx)).get(attemptId);
      if (!cur || cur.state !== expected.state || (cur.nonce ?? null) !== (expected.nonce ?? null)) return false;
      await this.appendUnlocked(ctx, { op: "patch", attemptId, patch: { ...patch }, ref: refOf(cur) });
      return true;
    });
  }

  public listUnresolved(): Promise<PaymentAttemptRecord[]> {
    return this.enqueueOp(async () => {
      const { fs } = await this.loadNodeModules();
      return replayUnresolvedFromRaw(await this.readRaw(fs));
    });
  }

  public findRecentReconciledSettled(
    requestDigest: string,
    withinMs: number,
    nowMs = Date.now(),
  ): Promise<PaymentAttemptRecord | null> {
    return this.enqueueOp(async () => {
      if (!Number.isFinite(withinMs) || withinMs <= 0) return null;
      const { fs } = await this.loadNodeModules();
      const allById = replayRecordsFromRaw(await this.readRaw(fs));
      let latest: PaymentAttemptRecord | null = null;
      let latestMs = -1;
      for (const r of allById.values()) {
        if (r.state !== "RECONCILED_SETTLED" || r.requestDigest !== requestDigest) continue;
        const ts = Date.parse(r.updatedAtUtc);
        if (Number.isFinite(ts) && nowMs - ts < withinMs && ts > latestMs) {
          latest = { ...r };
          latestMs = ts;
        }
      }
      return latest;
    });
  }

  /** Every record of `requestDigest`, in any state (05r J1; see `PaymentAttemptStore.listAttemptsOfRequest`). */
  public listAttemptsOfRequest(requestDigest: string): Promise<PaymentAttemptRecord[]> {
    return this.enqueueOp(async () => {
      const { fs } = await this.loadNodeModules();
      const allById = replayRecordsFromRaw(await this.readRaw(fs));
      const out: PaymentAttemptRecord[] = [];
      for (const r of allById.values()) if (r.requestDigest === requestDigest) out.push({ ...r });
      return out;
    });
  }

  /** The whole WAL now, with its last compaction (05z K2/K3; see `PaymentAttemptStore.walView`). */
  public walView(): Promise<PaymentWalView> {
    // 05zx B1 (both outside reviews, 05zs/05zt): outside any payment lock, once the preload is done, the arrival
    // copy's readFile is issued in this very call, with no await before it: nothing else of this process can run
    // between the call's start and its read. readFile follows a link as realpath + readFile did; a missing file
    // is an empty WAL, as before. Otherwise (not preloaded yet, or this chain may hold a lock): the path below.
    // 05zzk P2: "outside any lock" is now "outside this WAL's lock", known without waiting (a lock of another WAL
    // held by this chain no longer sends the read to the path that waits).
    const ready = this.arrivalReady;
    const holds = ready ? holdsLockOfNow(ready.walPath, () => realPathNowOrNull(ready)) : null;
    if (ready && holds === false) {
      let raw: Promise<string>;
      try {
        raw = ready.fs.readFile(ready.walPath, "utf8");
      } catch (err) {
        raw = Promise.reject(err);
      }
      return raw.then(walViewOf, (err: unknown) => {
        if ((err as { code?: string } | null)?.code === "ENOENT") return walViewOf("");
        throw err;
      });
    }
    return this.walViewAfterPreload();
  }

  /**
   * `walView` when it could not be issued at once: before the store is ready, or when this chain may hold this
   * WAL's lock. Inside the lock it reads in the op queue (the paid section's own reads). Outside the lock it is a
   * call's arrival copy that could not be read at the call's start (05zzk P2): it is never returned as a copy taken
   * then (another process may have paid and settled the same call meanwhile, and this call would be signed as a new
   * one); it rejects instead, and a paid call is refused for it (WAL_LOCK_BUSY), a free one goes on.
   */
  private async walViewAfterPreload(): Promise<PaymentWalView> {
    await this.preloading;
    if (await currentWalLock(await this.walPath())) {
      return this.enqueueOp(async () => {
        const { fs } = await this.loadNodeModules();
        return walViewOf(await this.readRaw(fs));
      });
    }
    const late = new Error(
      "The WAL's arrival copy could not be read at the start of this call (the store was not ready yet), so it is not taken later.",
    ) as Error & { code: string };
    late.code = "WAL_ARRIVAL_NOT_READY";
    throw late;
  }

  /** Whether the current async call chain already holds this WAL's payment lock (05r J3). Touches no disk. */
  public async isPaymentLockHeld(): Promise<boolean> {
    return (await currentWalLock(await this.walPath())) !== null;
  }

  public compact(): Promise<void> {
    return this.underLock(async (ctx) => {
      const { fs, path } = await this.loadNodeModules();
      await this.compactUnlocked(fs, path, ctx);
    });
  }
}
