/**
 * P0-2 stage 2: the paid path holds the WAL's cross-process payment lock, and never writes the WAL or
 * sends a signed payment after losing it (04-build-1b: assertHeld before every WAL change and after the
 * SIGNED_IN_FLIGHT fsync, before sending). Letters follow 03-design.md section 8 (n).
 *
 * "Losing the lock" is made the way it happens for real: a newer generation appears in the lock folder
 * (another process took the lock after a person deleted the folder, or after a wrong death verdict).
 */
import { existsSync, mkdtempSync, readFileSync, readdirSync, realpathSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  FileWriteAheadPaymentStore,
  FoundryLocalMcpBridge,
  OFFICIAL_BASE_USDC,
  X402OutcomeUnknownError,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  type PaymentAttemptRecord,
  type PaymentAttemptStore,
} from "../packages/x402-safe-fetch/src/index.js";

const THROWAWAY_KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const TARGET = "https://api.example.test/paid";
const FOREIGN_ID = "f".repeat(32);

function newWal(name: string) {
  return join(mkdtempSync(join(tmpdir(), `p02-paid-${name}-`)), "wal.jsonl");
}

/** Another holder appears: a newer generation (already released, so later callers may proceed). */
function loseLock(wal: string): number {
  const lockDir = `${realpathSync.native(wal)}.lock.d`;
  const gens = readdirSync(lockDir)
    .map((n) => /^g-(\d+)$/.exec(n))
    .filter((m): m is RegExpExecArray => m !== null)
    .map((m) => Number(m[1]));
  const next = Math.max(0, ...gens) + 1;
  const ticket = { v: 1, gen: next, instanceId: FOREIGN_ID, pid: 1, platform: process.platform, acquiredAtMs: Date.now() };
  writeFileSync(join(lockDir, `g-${next}`), JSON.stringify(ticket));
  writeFileSync(join(lockDir, `g-${next}.${FOREIGN_ID}.rel`), "");
  return next;
}

function challenge(amount = "2000") {
  const payload = {
    x402Version: 2,
    accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"11".repeat(20)}`, amount }],
  };
  return new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": btoa(JSON.stringify(payload)) } });
}

// Each test takes the lock several times; with the lock tests' busy-looping children running in parallel,
// vitest's default 5 s limit is too tight on this PC.
describe("P0-2 stage 2: no WAL write and no send after the payment lock is lost", { timeout: 30_000 }, () => {
  it("(n) lock lost after the SIGNED_IN_FLIGHT fsync: nothing is sent, the record stays, the same call is refused next", async () => {
    const wal = newWal("d2");
    const inner = new FileWriteAheadPaymentStore(wal);
    let loseAfterRecord = true;
    const store: PaymentAttemptStore = {
      withPaymentLock: (fn) => inner.withPaymentLock(fn),
      walView: () => inner.walView(), // 05ze decision 1: a wrapper passes the view through
      recordSignedInFlight: async (r: PaymentAttemptRecord) => {
        await inner.recordSignedInFlight(r); // durable (fsync) ...
        if (loseAfterRecord) loseLock(wal); // ... then the lock is lost before sending
      },
      updateAttemptState: (id, patch) => inner.updateAttemptState(id, patch),
      listUnresolved: () => inner.listUnresolved(),
      findRecentReconciledSettled: (d, w, n) => inner.findRecentReconciledSettled(d, w, n),
    };
    let sends = 0;
    let rpcCalls = 0;
    const safe = createSafeX402Fetch({
      foundryOrigin: "https://foundry.example.test",
      policy: "canary-observe-only",
      paidProbeThresholdUsd: 999, // no oracle call
      rpcUrls: ["https://rpc.example.test"],
      paymentAdapter: createBaseUsdcPaymentAdapter(THROWAWAY_KEY),
      attemptStore: store,
      allowCustomAttemptStore: true, // build-25: this test's own store
      telemetry: { enabled: false },
      rawFetch: async (url, init) => {
        if (String(url).startsWith("https://rpc.example.test")) {
          rpcCalls += 1;
          throw new Error("no RPC in this test");
        }
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) return challenge();
        sends += 1;
        return Response.json({ ok: true });
      },
    });

    await expect(safe(TARGET, { method: "POST", body: "{}" })).rejects.toMatchObject({ code: "WAL_LOCK_LOST" });
    expect(sends).toBe(0);
    const unresolved = await inner.listUnresolved();
    expect(unresolved).toHaveLength(1);
    expect(unresolved[0]).toMatchObject({ state: "SIGNED_IN_FLIGHT", targetUrl: TARGET });

    // The record blocks the same call (reconciliation cannot prove it unsettled here): still nothing sent.
    loseAfterRecord = false;
    const again = safe(TARGET, { method: "POST", body: "{}" });
    await expect(again).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    await expect(again).rejects.toThrow(/unresolved signed attempt/);
    expect(rpcCalls).toBeGreaterThan(0); // reconciliation was tried (outside the lock) and failed closed
    expect(sends).toBe(0);
    expect(await inner.listUnresolved()).toHaveLength(1);
  });

  it("(n) MCP paid tool: lock lost after the SIGNED_IN_FLIGHT fsync -> nothing is sent, the budget is given back", async () => {
    const wal = newWal("mcp-d2");
    const inner = new FileWriteAheadPaymentStore(wal);
    const store: PaymentAttemptStore = {
      withPaymentLock: (fn) => inner.withPaymentLock(fn),
      walView: () => inner.walView(), // 05ze decision 1: a wrapper passes the view through
      recordSignedInFlight: async (r: PaymentAttemptRecord) => {
        await inner.recordSignedInFlight(r);
        loseLock(wal);
      },
      updateAttemptState: (id, patch) => inner.updateAttemptState(id, patch),
      listUnresolved: () => inner.listUnresolved(),
      findRecentReconciledSettled: (d, w, n) => inner.findRecentReconciledSettled(d, w, n),
      listAttemptsOfRequest: (d) => inner.listAttemptsOfRequest(d),
      isPaymentLockHeld: () => inner.isPaymentLockHeld(),
    };
    const origin = "https://foundry.example.test";
    const challengeB64 = btoa(
      JSON.stringify({
        x402Version: 2,
        accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"55".repeat(20)}`, amount: "500" }],
      }),
    );
    let sends = 0;
    const bridge = new FoundryLocalMcpBridge({
      privateKeyHex: THROWAWAY_KEY,
      foundryOrigin: origin,
      attemptStore: store,
      allowCustomAttemptStore: true, // build-25: this test's own store
      rpcUrls: ["https://rpc.example.test"],
      dnsLookup: async () => ["93.184.216.34"],
      rawFetch: async (input, init) => {
        const u = String(input);
        if (u.startsWith("https://rpc.example.test")) throw new Error("no RPC in this test");
        const body = JSON.parse(String(init?.body ?? "{}"));
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
          return Response.json({
            jsonrpc: "2.0",
            id: body.id ?? 1,
            result: { isError: true, structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: challengeB64 } },
          });
        }
        sends += 1;
        return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: { content: [{ type: "text", text: "{}" }], structuredContent: { ok: true } } });
      },
    });
    const resp = (await bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 7,
      method: "tools/call",
      params: { name: "same_tool", arguments: { q: "lost" } },
    })) as { result: { isError: boolean; structuredContent: { error?: string } } };
    expect(resp.result.isError).toBe(true);
    expect(String(resp.result.structuredContent.error)).toMatch(/payment lock was lost/);
    expect(sends).toBe(0);
    expect(bridge.sessionSpentMicroUsdc).toBe(0n);
    const unresolved = await inner.listUnresolved();
    expect(unresolved).toHaveLength(1);
    expect(unresolved[0]?.state).toBe("SIGNED_IN_FLIGHT");
  });

  it("(n) a WAL append after the lock is lost fails with WAL_LOCK_LOST and writes nothing", async () => {
    const wal = newWal("append");
    const store = new FileWriteAheadPaymentStore(wal);
    const record: PaymentAttemptRecord = {
      attemptId: "a1",
      requestDigest: "d1",
      targetUrl: TARGET,
      method: "POST",
      authorizer: null,
      payTo: null,
      asset: null,
      amountAtomic: null,
      nonce: null,
      validBefore: null,
      state: "SIGNED_IN_FLIGHT",
      createdAtUtc: new Date().toISOString(),
      updatedAtUtc: new Date().toISOString(),
    };
    await store.recordSignedInFlight(record); // outside any paid call: takes the lock for itself
    const before = readFileSync(wal, "utf8");
    const codes = await store.withPaymentLock(async (lock) => {
      await lock.assertHeld();
      loseLock(wal);
      const out: string[] = [];
      for (const write of [
        () => store.updateAttemptState("a1", { state: "SETTLED_CONFIRMED", updatedAtUtc: new Date().toISOString() }),
        () => store.recordSignedInFlight({ ...record, attemptId: "a2" }),
      ]) {
        out.push(await write().then(() => "WRITTEN", (e) => String(e?.code)));
      }
      return out;
    });
    expect(codes).toEqual(["WAL_LOCK_LOST", "WAL_LOCK_LOST"]);
    expect(readFileSync(wal, "utf8")).toBe(before);
  });

  it("(n) compaction after the lock is lost never replaces the WAL and leaves no temp file", async () => {
    const wal = newWal("compact");
    const store = new FileWriteAheadPaymentStore(wal, { maxBytesBeforeCompact: 1024 * 1024 });
    const now = new Date().toISOString();
    for (let i = 0; i < 5; i++) {
      await store.recordSignedInFlight({
        attemptId: `s${i}`,
        requestDigest: `d${i}`,
        targetUrl: TARGET,
        method: "POST",
        authorizer: null,
        payTo: null,
        asset: null,
        amountAtomic: null,
        nonce: null,
        validBefore: null,
        state: "SIGNED_IN_FLIGHT",
        createdAtUtc: now,
        updatedAtUtc: now,
      });
      await store.updateAttemptState(`s${i}`, { state: "SETTLED_CONFIRMED", updatedAtUtc: now });
    }
    const before = readFileSync(wal, "utf8");
    const code = await store.withPaymentLock(async () => {
      loseLock(wal);
      return store.compact().then(
        () => "COMPACTED",
        (e) => String(e?.code),
      );
    });
    expect(code).toBe("WAL_LOCK_LOST");
    expect(readFileSync(wal, "utf8")).toBe(before); // all ten lines still there
    expect(readdirSync(dirname(wal)).filter((n) => n.endsWith(".compact.tmp"))).toEqual([]);
    expect(existsSync(`${wal}.compact.tmp`)).toBe(false);
  });
});

/** One "process": its own store on the shared WAL and its own fetch. `lockGate` delays taking the lock. */
function paidClient(wal: string, counters: { sends: number }, lockGate?: Promise<unknown>) {
  const inner = new FileWriteAheadPaymentStore(wal);
  const store: PaymentAttemptStore = {
    withPaymentLock: async (fn) => {
      await lockGate; // waiting for another process's lock, as long as that process takes
      return inner.withPaymentLock(fn);
    },
    walView: () => inner.walView(), // 05ze decision 1: a wrapper passes the view through
    recordSignedInFlight: (r) => inner.recordSignedInFlight(r),
    updateAttemptState: (id, patch) => inner.updateAttemptState(id, patch),
    listUnresolved: () => inner.listUnresolved(),
    findRecentReconciledSettled: (d, w, n) => inner.findRecentReconciledSettled(d, w, n),
    listAttemptsOfRequest: (d) => inner.listAttemptsOfRequest(d),
    isPaymentLockHeld: () => inner.isPaymentLockHeld(),
  };
  return createSafeX402Fetch({
    foundryOrigin: "https://foundry.example.test",
    policy: "canary-observe-only",
    paidProbeThresholdUsd: 999,
    rpcUrls: ["https://rpc.example.test"],
    paymentAdapter: createBaseUsdcPaymentAdapter(THROWAWAY_KEY),
    attemptStore: store,
    allowCustomAttemptStore: true, // build-25: this test's own store
    telemetry: { enabled: false },
    rawFetch: async (url, init) => {
      if (String(url).startsWith("https://rpc.example.test")) throw new Error("no RPC in this test");
      if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) return challenge();
      counters.sends += 1;
      return Response.json({ ok: true }); // the payee settles and answers at once
    },
  });
}

describe("P0-2 stage 2: a call that waited for another process's lock is not a new call", { timeout: 30_000 }, () => {
  it("(o) the same call arriving while another process signs, sends and settles it is refused, not signed again", async () => {
    const wal = newWal("together");
    const counters = { sends: 0 };
    let releaseB!: () => void;
    const bMayLock = new Promise<void>((r) => (releaseB = r));
    const a = paidClient(wal, counters);
    const b = paidClient(wal, counters, bMayLock);

    const callB = b(TARGET, { method: "POST", body: "{}" }); // B arrives first, then waits for the lock ...
    const resA = await a(TARGET, { method: "POST", body: "{}" }); // ... while A signs, sends and settles
    expect(resA.status).toBe(200);
    releaseB(); // only now B gets the lock: A's attempt is SETTLED_CONFIRMED, nothing is unresolved

    await expect(callB).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    await expect(callB).rejects.toThrow(/settled \(SETTLED_CONFIRMED\) while this call was waiting/);
    expect(counters.sends).toBe(1);
  });

  it("(o) the same call arriving after the first one settled is a new call and is paid (0.4.6 behaviour)", async () => {
    const wal = newWal("after");
    const counters = { sends: 0 };
    const a = paidClient(wal, counters);
    const b = paidClient(wal, counters);
    expect((await a(TARGET, { method: "POST", body: "{}" })).status).toBe(200);
    // No pause (05q 6): B arrives right after A's settlement was recorded, possibly in the same millisecond.
    expect((await b(TARGET, { method: "POST", body: "{}" })).status).toBe(200);
    expect(counters.sends).toBe(2);
  });

  it("(J1) no clock is compared: one after another in the same millisecond, and after the clock moved back, both are paid", async () => {
    const wal = newWal("clock");
    const counters = { sends: 0 };
    const a = paidClient(wal, counters);
    const b = paidClient(wal, counters);
    vi.useFakeTimers({ toFake: ["Date"] }); // only Date: timers and the lock's waits run as usual
    try {
      const t = Date.now();
      vi.setSystemTime(t);
      expect((await a(TARGET, { method: "POST", body: "{}" })).status).toBe(200);
      vi.setSystemTime(t); // the second call sees the very same millisecond as the first one's settlement
      expect((await b(TARGET, { method: "POST", body: "{}" })).status).toBe(200);
      vi.setSystemTime(t - 30_000); // the clock moved back by 30 s (NTP)
      expect((await a(TARGET, { method: "POST", body: "{}" })).status).toBe(200);
    } finally {
      vi.useRealTimers();
    }
    expect(counters.sends).toBe(3);
  });

  it("(o) a settled record survives compaction long enough for a waiting process to find it", async () => {
    const wal = newWal("compact-keep");
    const store = new FileWriteAheadPaymentStore(wal);
    const t0 = Date.now();
    const iso = new Date(t0).toISOString();
    await store.recordSignedInFlight({
      attemptId: "k1",
      requestDigest: "dk",
      targetUrl: TARGET,
      method: "POST",
      authorizer: null,
      payTo: null,
      asset: null,
      amountAtomic: null,
      nonce: null,
      validBefore: null,
      state: "SIGNED_IN_FLIGHT",
      createdAtUtc: iso,
      updatedAtUtc: iso,
    });
    await store.updateAttemptState("k1", { state: "SETTLED_CONFIRMED", updatedAtUtc: iso });
    await store.compact();
    expect(await store.listAttemptsOfRequest("dk")).toEqual([
      expect.objectContaining({ attemptId: "k1", state: "SETTLED_CONFIRMED" }),
    ]);
    expect(await store.listAttemptsOfRequest("other")).toEqual([]);
  });
});
