import type { PaymentAttemptRecord, PaymentAttemptStore } from "./types.js";

/**
 * In-memory `PaymentAttemptStore` safe for Cloudflare Workers, browsers, and tests.
 */
export class InMemoryPaymentAttemptStore implements PaymentAttemptStore {
  private readonly records = new Map<string, PaymentAttemptRecord>();

  public recordSignedInFlight(record: PaymentAttemptRecord): void {
    this.records.set(record.attemptId, { ...record });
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

  public getAll(): PaymentAttemptRecord[] {
    return Array.from(this.records.values(), (r) => ({ ...r }));
  }
}

interface StructuralFsHandle {
  write(data: string, position?: number | null, encoding?: string): Promise<unknown>;
  sync(): Promise<void>;
  close(): Promise<void>;
}

interface StructuralFsPromises {
  open(path: string, flags: string, mode?: number): Promise<StructuralFsHandle>;
  readFile(path: string, encoding: "utf8"): Promise<string>;
  mkdir(path: string, options?: { recursive?: boolean }): Promise<unknown>;
}

interface StructuralPathMod {
  dirname(p: string): string;
}

type WalEntry =
  | { op: "insert"; record: PaymentAttemptRecord }
  | {
      op: "patch";
      attemptId: string;
      patch: Partial<
        Pick<PaymentAttemptRecord, "state" | "updatedAtUtc" | "httpStatus" | "txHash" | "error">
      >;
    };

/**
 * Durable JSONL write-ahead log (`PaymentAttemptStore`) for local Node / MCP stdio bridge processes.
 * Every `SIGNED_IN_FLIGHT` and state transition is flushed with `handle.sync()` (`fsync`) strictly
 * before returning, ensuring a process restart or crash never strands an in-flight EIP-3009 nonce.
 */
export class FileWriteAheadPaymentStore implements PaymentAttemptStore {
  private writeChain: Promise<void> = Promise.resolve();
  private dirEnsured = false;

  constructor(private readonly filePath: string) {}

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

  private enqueueWrite(entry: WalEntry): Promise<void> {
    const task = this.writeChain.then(async () => {
      const { fs, path } = await this.loadNodeModules();
      if (!this.dirEnsured) {
        await fs.mkdir(path.dirname(this.filePath), { recursive: true });
        this.dirEnsured = true;
      }
      const line = `${JSON.stringify(entry)}\n`;
      const handle = await fs.open(this.filePath, "a", 0o600);
      try {
        await handle.write(line, null, "utf8");
        await handle.sync();
      } finally {
        await handle.close();
      }
    });
    // Keep queue alive if one write fails so future operations aren't permanently wedged.
    this.writeChain = task.catch(() => {});
    return task;
  }

  public async recordSignedInFlight(record: PaymentAttemptRecord): Promise<void> {
    await this.enqueueWrite({ op: "insert", record: { ...record } });
  }

  public async updateAttemptState(
    attemptId: string,
    patch: Partial<
      Pick<PaymentAttemptRecord, "state" | "updatedAtUtc" | "httpStatus" | "txHash" | "error">
    >,
  ): Promise<void> {
    await this.enqueueWrite({ op: "patch", attemptId, patch: { ...patch } });
  }

  public async listUnresolved(): Promise<PaymentAttemptRecord[]> {
    await this.writeChain;
    const { fs } = await this.loadNodeModules();
    let raw: string;
    try {
      raw = await fs.readFile(this.filePath, "utf8");
    } catch (err) {
      const code = (err as { code?: string } | null)?.code;
      if (code === "ENOENT") return [];
      throw err;
    }

    const byId = new Map<string, PaymentAttemptRecord>();
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed) continue;
      let parsed: WalEntry;
      try {
        parsed = JSON.parse(trimmed) as WalEntry;
      } catch {
        // Ignore an incomplete trailing line from an interrupted OS write
        continue;
      }
      if (parsed.op === "insert" && parsed.record?.attemptId) {
        byId.set(parsed.record.attemptId, parsed.record);
      } else if (parsed.op === "patch" && parsed.attemptId && parsed.patch) {
        const cur = byId.get(parsed.attemptId);
        if (cur) {
          byId.set(parsed.attemptId, { ...cur, ...parsed.patch });
        }
      }
    }

    const unresolved: PaymentAttemptRecord[] = [];
    for (const rec of byId.values()) {
      if (rec.state === "SIGNED_IN_FLIGHT" || rec.state === "OUTCOME_UNKNOWN") {
        unresolved.push({ ...rec });
      }
    }
    return unresolved;
  }
}
