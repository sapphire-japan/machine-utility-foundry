import { recordSdkDiagnostic } from "./diagnostics.js";
import type { PaymentAttemptRecord, PaymentAttemptStore, PaymentLock } from "./types.js";
import {
  WalLockError,
  currentWalLock,
  getWalLockInstanceId,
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
        throw new WalLockError(
          "WAL_LOCK_REENTRANT",
          "A paid call for the same request was started again from inside its own payment step (for example from a payment adapter); no payment was signed.",
        );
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

export interface InMemoryAttemptStoreOptions {
  /** Maximum retained entries before pruning terminal resolved records (default: 500). */
  maxEntries?: number;
  /** Retention window in ms for RECONCILED_SETTLED cooldown records during pruning (default: 600_000). */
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
    this.records.set(attemptId, { ...existing, ...patch });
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

  // No listAttemptsOfRequest here (05c F3, 05r J1): this store is not shared between processes, and inside one
  // process the digest mutex already hands a duplicate the in-flight record. It adds no new limit (00i 3-7).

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
  stat(): Promise<{ size: number }>;
  sync(): Promise<void>;
  close(): Promise<void>;
}

interface StructuralFsPromises {
  open(path: string, flags: string, mode?: number): Promise<StructuralFsHandle>;
  readFile(path: string, encoding: "utf8"): Promise<string>;
  mkdir(path: string, options?: { recursive?: boolean }): Promise<unknown>;
  stat(path: string): Promise<{ size: number }>;
  rename(oldPath: string, newPath: string): Promise<void>;
  unlink(path: string): Promise<void>;
  realpath(path: string): Promise<string>;
}

interface StructuralPathMod {
  dirname(p: string): string;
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

type WalEntry = { op: "tail_barrier" } | { op: "insert"; record: PaymentAttemptRecord } | PatchEntry;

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

/** Thrown by `listUnresolved` while an orphan patch may still point at a live authorization. */
function orphanPauseError(o: { entry: PatchEntry; untilMs: number }): Error {
  // 05r J9: a validBefore past what Date can show (an "until forever" uint256/uint64) must not turn this
  // message into a RangeError.
  const until =
    Math.abs(o.untilMs) <= 8.64e15
      ? new Date(o.untilMs).toISOString()
      : `far in the future (validBefore ${String(o.entry.ref?.validBefore)})`;
  return new Error(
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

function replayRecordsFromRaw(raw: string): Map<string, PaymentAttemptRecord> {
  return replayWal(raw).byId;
}

/** Replays the WAL: the records, and the patches that found no record (orphans, 03-design 6). */
function replayWal(raw: string): { byId: Map<string, PaymentAttemptRecord>; orphans: PatchEntry[] } {
  const orphans: PatchEntry[] = [];
  const lines = raw.split(/\r?\n/);
  const endsWithNewline = raw.endsWith("\n");
  let lastNonEmptyIdx = -1;
  for (let i = lines.length - 1; i >= 0; i--) {
    if (lines[i]!.trim().length > 0) {
      lastNonEmptyIdx = i;
      break;
    }
  }

  const byId = new Map<string, PaymentAttemptRecord>();
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed) continue;

    let parsed: WalEntry;
    try {
      parsed = JSON.parse(trimmed) as WalEntry;
    } catch (err) {
      // Tolerate an incomplete EOF fragment only if it is still at the tail without `\n` OR was
      // explicitly sealed off by `ensureTailBarrier` (`op: tail_barrier`) on recovery.
      const nextTrimmed = i + 1 < lines.length ? lines[i + 1]!.trim() : "";
      if ((i === lastNonEmptyIdx && !endsWithNewline) || nextTrimmed === '{"op":"tail_barrier"}') {
        continue;
      }
      throw new Error(
        `Corrupted WAL entry at line ${i + 1}: ${err instanceof Error ? err.message : String(err)}`,
      );
    }

    if (parsed.op === "tail_barrier") {
      continue;
    } else if (parsed.op === "insert" && parsed.record?.attemptId) {
      byId.set(parsed.record.attemptId, parsed.record);
    } else if (parsed.op === "patch" && parsed.attemptId && parsed.patch) {
      const cur = byId.get(parsed.attemptId);
      if (cur) {
        byId.set(parsed.attemptId, { ...cur, ...parsed.patch });
      } else {
        orphans.push(parsed);
      }
    }
  }

  return { byId, orphans };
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

  constructor(
    private readonly filePath: string,
    options?: FileWriteAheadStoreOptions,
  ) {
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
  }

  /** Automatic compaction is skipped until then (after a compaction whose rename failed twice; 05c F5). */
  private autoCompactPausedUntilMs = 0;

  private async loadNodeModules(): Promise<{
    fs: StructuralFsPromises;
    path: StructuralPathMod;
  }> {
    const fsSpec = "node:fs/promises";
    const pathSpec = "node:path";
    const fs = (await import(fsSpec)) as unknown as StructuralFsPromises;
    const path = (await import(pathSpec)) as unknown as StructuralPathMod;
    return { fs, path };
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
   * Runs `fn` while holding this WAL's cross-process payment lock. Paid calls read the WAL, sign and
   * record inside it. Waiting for another process is limited (see `lockWaitMs`); then it throws a
   * `WalLockError` and `fn` never runs.
   */
  public withPaymentLock<T>(fn: (lock: PaymentLock) => Promise<T>): Promise<T> {
    return withWalLock(this.filePath, (ctx) => fn({ assertHeld: () => ctx.assertHeld() }), this.lockOptions());
  }

  /** Runs a WAL-changing step under the payment lock: the caller's, if it holds it, else its own. */
  private async underLock<T>(fn: (ctx: WalLockContext) => Promise<T>): Promise<T> {
    const held = await currentWalLock(this.filePath);
    if (held) return this.enqueueOp(() => fn(held));
    return withWalLock(this.filePath, (ctx) => this.enqueueOp(() => fn(ctx)), this.lockOptions());
  }

  /**
   * The file a read uses. Inside the payment lock (a paid call's passes): the real path the lock was taken
   * on, even if the link was cut or pointed elsewhere since, so reads and writes inside one lock see one
   * file (05g G1). Outside the lock: the WAL's real path now (symlinks followed), or `this.filePath` if it
   * cannot be resolved (no file yet). Every write uses `ctx.realWalPath`: a rename onto a symlink would
   * replace the link itself and split the WAL and its lock in two (05c F1).
   */
  private async readPath(fs: StructuralFsPromises): Promise<string> {
    const held = await currentWalLock(this.filePath);
    if (held) return held.realWalPath;
    try {
      return await fs.realpath(this.filePath);
    } catch {
      return this.filePath;
    }
  }

  /** Checks the last byte on every append (another process may have died mid-line; 03-design 4.4). */
  private async ensureTailBarrier(fs: StructuralFsPromises, ctx: WalLockContext): Promise<void> {
    const file = ctx.realWalPath;
    try {
      const info = await fs.stat(file);
      if (info.size > 0) {
        const rh = await fs.open(file, "r");
        let lastByte = 0x0a;
        try {
          const buf = new Uint8Array(1);
          const { bytesRead } = await rh.read(buf, 0, 1, info.size - 1);
          if (bytesRead === 1) lastByte = buf[0]!;
        } finally {
          await rh.close();
        }
        if (lastByte !== 0x0a) {
          await ctx.assertHeld();
          const ah = await fs.open(file, "a", 0o600);
          try {
            await writeFullAndSync(ah, '\n{"op":"tail_barrier"}\n');
          } finally {
            await ah.close();
          }
        }
      }
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === "ENOENT") return;
      throw err;
    }
  }

  private async readUnresolvedUnlocked(fs: StructuralFsPromises, file: string): Promise<PaymentAttemptRecord[]> {
    let raw: string;
    try {
      raw = await fs.readFile(file, "utf8");
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === "ENOENT") return [];
      throw err;
    }
    return replayUnresolvedFromRaw(raw);
  }

  private async readAllRecordsUnlocked(
    fs: StructuralFsPromises,
    file: string,
  ): Promise<Map<string, PaymentAttemptRecord>> {
    let raw: string;
    try {
      raw = await fs.readFile(file, "utf8");
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === "ENOENT") return new Map();
      throw err;
    }
    return replayRecordsFromRaw(raw);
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
        replayWal(await fs.readFile(ctx.realWalPath, "utf8"));
        return;
      }
    }
  }

  /** One compaction: read, write a temp file of our own, check the lock, rename. Removes its temp file on error. */
  private async compactOnce(fs: StructuralFsPromises, ctx: WalLockContext): Promise<void> {
    const file = ctx.realWalPath;
    let raw: string;
    try {
      raw = await fs.readFile(file, "utf8");
    } catch (err) {
      if ((err as { code?: string } | null)?.code === "ENOENT") raw = "";
      else throw err;
    }
    const { byId: allById, orphans } = replayWal(raw);
    const nowMs = Date.now();
    const retained: PaymentAttemptRecord[] = [];
    for (const rec of allById.values()) {
      if (rec.state === "SIGNED_IN_FLIGHT" || rec.state === "OUTCOME_UNKNOWN") {
        retained.push({ ...rec });
      } else if (rec.state === "RECONCILED_SETTLED" || rec.state === "SETTLED_CONFIRMED") {
        // SETTLED_CONFIRMED is kept for a while too: a call of another process that arrived while this one
        // was settling must still find it (listAttemptsOfRequest, 05r J1), even if the WAL is compacted meanwhile.
        const updatedMs = Date.parse(rec.updatedAtUtc);
        if (Number.isFinite(updatedMs) && nowMs - updatedMs < COMPACT_RETAIN_SETTLED_MS) {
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
    const body = lines.join("\n");
    try {
      const tmpHandle = await fs.open(tmpPath, "w", 0o600);
      try {
        if (body.length > 0) {
          await writeFullAndSync(tmpHandle, `${body}\n`);
        } else {
          await tmpHandle.sync();
        }
      } finally {
        await tmpHandle.close();
      }
      await ctx.assertHeld(); // never replace the WAL after losing the lock
      try {
        await fs.rename(tmpPath, file);
      } catch (err) {
        throw new CompactRenameError(err);
      }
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
      const handle = await fs.open(ctx.realWalPath, "a", 0o600);
      let fileSize = 0;
      try {
        await writeFullAndSync(handle, line);
        const st = await handle.stat();
        fileSize = st.size;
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

  /** Writes the patch under the lock, with the ref of its record (03-design 4.2). */
  public async updateAttemptState(
    attemptId: string,
    patch: Partial<
      Pick<PaymentAttemptRecord, "state" | "updatedAtUtc" | "httpStatus" | "txHash" | "error">
    >,
  ): Promise<void> {
    await this.underLock(async (ctx) => {
      let ref = this.ownRefs.get(attemptId);
      if (!ref) {
        const { fs } = await this.loadNodeModules();
        const cur = (await this.readAllRecordsUnlocked(fs, ctx.realWalPath)).get(attemptId);
        if (cur) ref = refOf(cur);
      }
      await this.appendUnlocked(ctx, { op: "patch", attemptId, patch: { ...patch }, ...(ref ? { ref } : {}) });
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
      const cur = (await this.readAllRecordsUnlocked(fs, ctx.realWalPath)).get(attemptId);
      if (!cur || cur.state !== expected.state || (cur.nonce ?? null) !== (expected.nonce ?? null)) return false;
      await this.appendUnlocked(ctx, { op: "patch", attemptId, patch: { ...patch }, ref: refOf(cur) });
      return true;
    });
  }

  public listUnresolved(): Promise<PaymentAttemptRecord[]> {
    return this.enqueueOp(async () => {
      const { fs } = await this.loadNodeModules();
      return this.readUnresolvedUnlocked(fs, await this.readPath(fs));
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
      const allById = await this.readAllRecordsUnlocked(fs, await this.readPath(fs));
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
      const allById = await this.readAllRecordsUnlocked(fs, await this.readPath(fs));
      const out: PaymentAttemptRecord[] = [];
      for (const r of allById.values()) if (r.requestDigest === requestDigest) out.push({ ...r });
      return out;
    });
  }

  /** Whether the current async call chain already holds this WAL's payment lock (05r J3). Touches no disk. */
  public async isPaymentLockHeld(): Promise<boolean> {
    return (await currentWalLock(this.filePath)) !== null;
  }

  public compact(): Promise<void> {
    return this.underLock(async (ctx) => {
      const { fs, path } = await this.loadNodeModules();
      await this.compactUnlocked(fs, path, ctx);
    });
  }
}
