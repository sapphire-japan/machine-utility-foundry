import { recordSdkDiagnostic } from "./diagnostics.js";
import type { PaymentAttemptRecord, PaymentAttemptStore } from "./types.js";

export interface KeyedMutex {
  runExclusive<T>(key: string, fn: () => Promise<T>): Promise<T>;
}

/**
 * Per-key FIFO async mutex (`Map<string, Promise<void>>`) that serializes critical sections
 * sharing a `requestDigest` and automatically deletes map entries once idle.
 */
export function createKeyedMutex(): KeyedMutex {
  const locks = new Map<string, Promise<void>>();
  return {
    async runExclusive<T>(key: string, fn: () => Promise<T>): Promise<T> {
      const prev = locks.get(key) ?? Promise.resolve();
      let release!: () => void;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      const tail = prev.then(() => gate);
      locks.set(key, tail);
      await prev;
      try {
        return await fn();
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
}

interface StructuralPathMod {
  dirname(p: string): string;
}

type WalEntry =
  | { op: "tail_barrier" }
  | { op: "insert"; record: PaymentAttemptRecord }
  | {
      op: "patch";
      attemptId: string;
      patch: Partial<
        Pick<PaymentAttemptRecord, "state" | "updatedAtUtc" | "httpStatus" | "txHash" | "error">
      >;
    };

export interface FileWriteAheadStoreOptions {
  /** Compact WAL by dropping resolved entries once file size exceeds this threshold (default: 512 KiB). */
  maxBytesBeforeCompact?: number;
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
      }
    }
  }

  return byId;
}

function replayUnresolvedFromRaw(raw: string): PaymentAttemptRecord[] {
  const byId = replayRecordsFromRaw(raw);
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
 */
export class FileWriteAheadPaymentStore implements PaymentAttemptStore {
  private opChain: Promise<unknown> = Promise.resolve();
  private dirEnsured = false;
  private tailVerified = false;
  private readonly maxBytesBeforeCompact: number;

  constructor(
    private readonly filePath: string,
    options?: FileWriteAheadStoreOptions,
  ) {
    const maxB = options?.maxBytesBeforeCompact;
    this.maxBytesBeforeCompact =
      typeof maxB === "number" && Number.isFinite(maxB) && maxB >= 1024
        ? Math.floor(maxB)
        : DEFAULT_MAX_WAL_BYTES;
  }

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

  private async ensureTailBarrier(fs: StructuralFsPromises): Promise<void> {
    if (this.tailVerified) return;
    try {
      const info = await fs.stat(this.filePath);
      if (info.size > 0) {
        const rh = await fs.open(this.filePath, "r");
        let lastByte = 0x0a;
        try {
          const buf = new Uint8Array(1);
          const { bytesRead } = await rh.read(buf, 0, 1, info.size - 1);
          if (bytesRead === 1) lastByte = buf[0]!;
        } finally {
          await rh.close();
        }
        if (lastByte !== 0x0a) {
          const ah = await fs.open(this.filePath, "a", 0o600);
          try {
            await writeFullAndSync(ah, '\n{"op":"tail_barrier"}\n');
          } finally {
            await ah.close();
          }
        }
      }
      this.tailVerified = true;
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === "ENOENT") {
        this.tailVerified = true;
        return;
      }
      throw err;
    }
  }

  private async readUnresolvedUnlocked(fs: StructuralFsPromises): Promise<PaymentAttemptRecord[]> {
    let raw: string;
    try {
      raw = await fs.readFile(this.filePath, "utf8");
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === "ENOENT") return [];
      throw err;
    }
    return replayUnresolvedFromRaw(raw);
  }

  private async readAllRecordsUnlocked(
    fs: StructuralFsPromises,
  ): Promise<Map<string, PaymentAttemptRecord>> {
    let raw: string;
    try {
      raw = await fs.readFile(this.filePath, "utf8");
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === "ENOENT") return new Map();
      throw err;
    }
    return replayRecordsFromRaw(raw);
  }

  private async compactUnlocked(fs: StructuralFsPromises, path: StructuralPathMod): Promise<void> {
    if (!this.dirEnsured) {
      await fs.mkdir(path.dirname(this.filePath), { recursive: true });
      this.dirEnsured = true;
    }
    const allById = await this.readAllRecordsUnlocked(fs);
    const nowMs = Date.now();
    const retained: PaymentAttemptRecord[] = [];
    for (const rec of allById.values()) {
      if (rec.state === "SIGNED_IN_FLIGHT" || rec.state === "OUTCOME_UNKNOWN") {
        retained.push({ ...rec });
      } else if (rec.state === "RECONCILED_SETTLED") {
        const updatedMs = Date.parse(rec.updatedAtUtc);
        if (Number.isFinite(updatedMs) && nowMs - updatedMs < COMPACT_RETAIN_SETTLED_MS) {
          retained.push({ ...rec });
        }
      }
    }
    const tmpPath = `${this.filePath}.compact.tmp`;
    const body = retained.map((record) => JSON.stringify({ op: "insert", record })).join("\n");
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
    await fs.rename(tmpPath, this.filePath);
    this.tailVerified = true;
  }

  private writeEntry(entry: WalEntry): Promise<void> {
    return this.enqueueOp(async () => {
      const { fs, path } = await this.loadNodeModules();
      if (!this.dirEnsured) {
        await fs.mkdir(path.dirname(this.filePath), { recursive: true });
        this.dirEnsured = true;
      }
      await this.ensureTailBarrier(fs);

      const line = `${JSON.stringify(entry)}\n`;
      const handle = await fs.open(this.filePath, "a", 0o600);
      let fileSize = 0;
      try {
        await writeFullAndSync(handle, line);
        const st = await handle.stat();
        fileSize = st.size;
      } finally {
        await handle.close();
      }

      if (fileSize >= this.maxBytesBeforeCompact && entry.op === "patch") {
        try {
          await this.compactUnlocked(fs, path);
        } catch (err) {
          // Best-effort compaction: never fail a patch that was already durably fsynced (e.g. transient Windows AV lock)
          recordSdkDiagnostic("wal_compact_failed", err);
        }
      }
    });
  }

  public async recordSignedInFlight(record: PaymentAttemptRecord): Promise<void> {
    await this.writeEntry({ op: "insert", record: { ...record } });
  }

  public async updateAttemptState(
    attemptId: string,
    patch: Partial<
      Pick<PaymentAttemptRecord, "state" | "updatedAtUtc" | "httpStatus" | "txHash" | "error">
    >,
  ): Promise<void> {
    await this.writeEntry({ op: "patch", attemptId, patch: { ...patch } });
  }

  public listUnresolved(): Promise<PaymentAttemptRecord[]> {
    return this.enqueueOp(async () => {
      const { fs } = await this.loadNodeModules();
      return this.readUnresolvedUnlocked(fs);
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
      const allById = await this.readAllRecordsUnlocked(fs);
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

  public compact(): Promise<void> {
    return this.enqueueOp(async () => {
      const { fs, path } = await this.loadNodeModules();
      await this.compactUnlocked(fs, path);
    });
  }
}
