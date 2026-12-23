/**
 * P0-2 stage 8 (05r J1-J5, J9): one test (or more) per fix, each made to fail by a broken version of that fix
 * (relay/.../repro/run-mutations-stage8.mjs).
 *  J1  a call is checked against what the WAL held for its request when it ARRIVED (no clock is compared)
 *  J2  a settled attempt (SETTLED_CONFIRMED) stops failover, and the MCP fields say "do not retry"
 *  J3  a paid call started from inside a paid call of the same store is refused at once (no endless wait)
 *  J4  a ticket placed over a same-numbered ticket of a new series is taken back (05q 4)
 *  J5  a WAL with more than one hard link is never used to pay
 *  J9  orphan text with a huge validBefore; the lock ticket rewritten from byte 0; the 402 body closed on throw
 */
import fs, {
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { spawn } from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import {
  FileWriteAheadPaymentStore,
  FoundryLocalMcpBridge,
  OFFICIAL_BASE_USDC,
  X402OutcomeUnknownError,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  fetchWithSafeFailover,
  type PaymentAttemptStore,
} from "../packages/x402-safe-fetch/src/index.js";
import { runGuardedPaidSection } from "../packages/x402-safe-fetch/src/paidSection.js";
import { createKeyedMutex, type KeyedMutex } from "../packages/x402-safe-fetch/src/walStore.js";
import { withWalLock, type WalLockContext } from "../packages/x402-safe-fetch/src/walLock.js";

const THROWAWAY_KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const TARGET = "https://api.example.test/paid";
const FALLBACK = "https://api2.example.test/paid";
const RPC = "https://rpc.example.test";
const FOREIGN_ID = "f".repeat(32);
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));

function newWal(name: string) {
  return join(mkdtempSync(join(tmpdir(), `p02-s8-${name}-`)), "wal.jsonl");
}

function challengePayload(amount = "2000") {
  return {
    x402Version: 2,
    accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"11".repeat(20)}`, amount }],
  };
}
function challenge(body: BodyInit | null = null) {
  return new Response(body, { status: 402, headers: { "PAYMENT-REQUIRED": btoa(JSON.stringify(challengePayload())) } });
}

/** A pid that certainly does not exist any more. */
async function deadPid(): Promise<number> {
  const p = spawn(process.execPath, ["-e", "0"], { stdio: "ignore" });
  const pid = p.pid!;
  await new Promise((r) => p.once("exit", r));
  await sleep(100);
  return pid;
}

function deferred() {
  let resolve!: () => void;
  const promise = new Promise<void>((r) => (resolve = r));
  return { promise, resolve };
}

interface ClientHooks {
  /** Runs before this "process" takes the payment lock (it waits for another process as long as that takes). */
  lockGate?: () => Promise<unknown>;
  /** Called on every read of the WAL's records of one request (the first one is the call's arrival). */
  onList?: (n: number) => void;
  /** Runs when the payee has the signed payment, before it answers. */
  beforeAnswer?: (url: string) => Promise<void>;
}

/** One "process": its own store on the shared WAL and its own fetch. */
function client(wal: string, sends: Record<string, number>, hooks: ClientHooks = {}) {
  const inner = new FileWriteAheadPaymentStore(wal);
  let lists = 0;
  const store: PaymentAttemptStore = {
    withPaymentLock: async (fn) => {
      await hooks.lockGate?.();
      return inner.withPaymentLock(fn);
    },
    // 05ze decision 1: a wrapper passes the view through. Since 05z K3 the arrival is this read, so it is the
    // "arrival" the onList hook marks (before K3 it was the first listAttemptsOfRequest).
    walView: async () => {
      const v = await inner.walView();
      hooks.onList?.((lists += 1));
      return v;
    },
    recordSignedInFlight: (r) => inner.recordSignedInFlight(r),
    updateAttemptState: (id, patch) => inner.updateAttemptState(id, patch),
    listUnresolved: () => inner.listUnresolved(),
    findRecentReconciledSettled: (d, w, n) => inner.findRecentReconciledSettled(d, w, n),
    listAttemptsOfRequest: async (d) => {
      const out = await inner.listAttemptsOfRequest(d);
      hooks.onList?.((lists += 1));
      return out;
    },
    isPaymentLockHeld: () => inner.isPaymentLockHeld(),
  };
  const fetch = createSafeX402Fetch({
    foundryOrigin: "https://foundry.example.test",
    policy: "canary-observe-only",
    paidProbeThresholdUsd: 999, // no oracle call
    rpcUrls: [RPC],
    paymentAdapter: createBaseUsdcPaymentAdapter(THROWAWAY_KEY),
    attemptStore: store,
    allowCustomAttemptStore: true, // build-25: this test's own store
    telemetry: { enabled: false },
    rawFetch: async (url, init) => {
      const u = String(url);
      if (u.startsWith(RPC)) throw new Error("no RPC in this test");
      if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) return challenge();
      sends[u] = (sends[u] ?? 0) + 1;
      await hooks.beforeAnswer?.(u);
      return Response.json({ ok: true });
    },
  });
  return { fetch, inner };
}

const total = (sends: Record<string, number>) => Object.values(sends).reduce((a, b) => a + b, 0);
const POST = { method: "POST", body: "{}" } as const;

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 J1: the same call is judged by what the WAL held when it arrived", { timeout: 30_000 }, () => {
  it("(J1) 05q 1: a call arriving while another process's attempt is in flight is refused, though that attempt's settlement carries an earlier time", async () => {
    const wal = newWal("j1-inflight");
    const sends: Record<string, number> = {};
    const aSending = deferred();
    const aAnswer = deferred();
    const a = client(wal, sends, {
      beforeAnswer: async () => {
        aSending.resolve();
        await aAnswer.promise;
      },
    });
    const bArrived = deferred();
    const aDone = deferred();
    const b = client(wal, sends, {
      onList: (n) => n === 1 && bArrived.resolve(),
      lockGate: () => aDone.promise,
    });

    const callA = a.fetch(TARGET, POST);
    await aSending.promise; // A signed, recorded SIGNED_IN_FLIGHT, left the lock, and is sending
    // A third process holds the lock, so A's settlement (timed when the answer comes) is written only later.
    const c = new FileWriteAheadPaymentStore(wal);
    const cHolding = deferred();
    const cGate = deferred();
    const cRun = c.withPaymentLock(async () => {
      cHolding.resolve();
      await cGate.promise;
    });
    await cHolding.promise;
    aAnswer.resolve(); // A gets 200 now and takes its settlement time, then waits for C
    await sleep(40);
    const callB = b.fetch(TARGET, POST); // B arrives after that time, while A's record is still SIGNED_IN_FLIGHT
    await bArrived.promise;
    cGate.resolve();
    await cRun;
    expect((await callA).status).toBe(200); // A's SETTLED_CONFIRMED is written (with the earlier time)
    aDone.resolve(); // only now B gets the lock
    await expect(callB).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    await expect(callB).rejects.toThrow(/settled \(SETTLED_CONFIRMED\) while this call was waiting/);
    expect(total(sends)).toBe(1);
  });

  it("(J1) an attempt in flight when the call arrived and gone from the WAL by the time it gets the lock: refused (the safe side)", async () => {
    const wal = newWal("j1-gone");
    const sends: Record<string, number> = {};
    const aSending = deferred();
    const aAnswer = deferred();
    const a = client(wal, sends, {
      beforeAnswer: async () => {
        aSending.resolve();
        await aAnswer.promise;
      },
    });
    const bArrived = deferred();
    const gone = deferred();
    const b = client(wal, sends, {
      onList: (n) => n === 1 && bArrived.resolve(),
      lockGate: () => gone.promise,
    });
    const callA = a.fetch(TARGET, POST);
    await aSending.promise;
    const callB = b.fetch(TARGET, POST); // B sees A in flight
    await bArrived.promise;
    aAnswer.resolve();
    expect((await callA).status).toBe(200);
    writeFileSync(wal, ""); // compaction dropped A's settled record (10 minutes later, say)
    gone.resolve();
    await expect(callB).rejects.toThrow(/was in flight when this call arrived and is no longer in the WAL/);
    expect(total(sends)).toBe(1);
  });

  it("(J1) an attempt reconciled as NOT settled after the call arrived does not stop it (0.4.6: a proven-unsettled attempt is no duplicate)", async () => {
    const wal = newWal("j1-notsettled");
    const sends: Record<string, number> = {};
    const seed = new FileWriteAheadPaymentStore(wal);
    // A record of the same request needs its digest: take the record of a first, paid call.
    const first = client(wal, sends);
    expect((await first.fetch(TARGET, POST)).status).toBe(200);
    const settled = readFileSync(wal, "utf8")
      .split("\n")
      .filter(Boolean)
      .map((l) => JSON.parse(l) as { op: string; record?: { requestDigest: string } })
      .find((e) => e.op === "insert")!.record as Parameters<FileWriteAheadPaymentStore["recordSignedInFlight"]>[0];
    const digest = settled.requestDigest;
    const now = new Date().toISOString();
    await seed.recordSignedInFlight({ ...settled, attemptId: "x-open", state: "SIGNED_IN_FLIGHT", updatedAtUtc: now });
    const bArrived = deferred();
    const proven = deferred();
    const b = client(wal, sends, {
      onList: (n) => n === 1 && bArrived.resolve(),
      lockGate: () => proven.promise,
    });
    const callB = b.fetch(TARGET, POST);
    await bArrived.promise; // B saw x-open in flight
    await seed.updateAttemptState("x-open", { state: "RECONCILED_NOT_SETTLED", updatedAtUtc: now });
    proven.resolve();
    expect((await callB).status).toBe(200);
    expect(total(sends)).toBe(2);
    expect((await seed.listAttemptsOfRequest(digest)).map((r) => r.state).sort()).toEqual([
      "RECONCILED_NOT_SETTLED",
      "SETTLED_CONFIRMED",
      "SETTLED_CONFIRMED",
    ]);
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 J2: a settled attempt is never paid again", { timeout: 30_000 }, () => {
  it("(J2) fetchWithSafeFailover with failoverOnUnknownOutcome stops at a SETTLED_CONFIRMED refusal; the fallback is not paid", async () => {
    const wal = newWal("j2-failover");
    const sends: Record<string, number> = {};
    const bArrived = deferred();
    const aDone = deferred();
    const b = client(wal, sends, {
      onList: (n) => n === 1 && bArrived.resolve(),
      lockGate: () => aDone.promise,
    });
    const a = client(wal, sends);
    const failover = fetchWithSafeFailover({
      safeFetch: b.fetch,
      candidates: [TARGET, FALLBACK],
      failoverOnUnknownOutcome: true,
      requestInit: { ...POST },
    });
    await bArrived.promise; // B arrived at TARGET; A pays the same call meanwhile
    expect((await a.fetch(TARGET, POST)).status).toBe(200);
    aDone.resolve();
    await expect(failover).rejects.toThrow(/settled \(SETTLED_CONFIRMED\) while this call was waiting/);
    expect(sends[TARGET]).toBe(1);
    expect(sends[FALLBACK] ?? 0).toBe(0);
  });

  it("(J2) MCP paid tool: the refusal of a call that ran together with a settled one says SETTLED_CONFIRMED / doNotRetry", async () => {
    const wal = newWal("j2-mcp");
    const origin = "https://foundry.example.test";
    const challengeB64 = btoa(
      JSON.stringify({
        x402Version: 2,
        accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"55".repeat(20)}`, amount: "500" }],
      }),
    );
    let sends = 0;
    const bridgeFor = (hooks: ClientHooks) => {
      const inner = new FileWriteAheadPaymentStore(wal);
      let lists = 0;
      const store: PaymentAttemptStore = {
        withPaymentLock: async (fn) => {
          await hooks.lockGate?.();
          return inner.withPaymentLock(fn);
        },
        // 05ze decision 1: a wrapper passes the view through. Since 05z K3 the arrival is this read, so it is the
        // "arrival" the onList hook marks (before K3 it was the first listAttemptsOfRequest).
        walView: async () => {
          const v = await inner.walView();
          hooks.onList?.((lists += 1));
          return v;
        },
        recordSignedInFlight: (r) => inner.recordSignedInFlight(r),
        updateAttemptState: (id, patch) => inner.updateAttemptState(id, patch),
        listUnresolved: () => inner.listUnresolved(),
        findRecentReconciledSettled: (d, w, n) => inner.findRecentReconciledSettled(d, w, n),
        listAttemptsOfRequest: async (d) => {
          const out = await inner.listAttemptsOfRequest(d);
          hooks.onList?.((lists += 1));
          return out;
        },
        isPaymentLockHeld: () => inner.isPaymentLockHeld(),
      };
      return new FoundryLocalMcpBridge({
        privateKeyHex: THROWAWAY_KEY,
        foundryOrigin: origin,
        attemptStore: store,
        allowCustomAttemptStore: true, // build-25: this test's own store
        rpcUrls: [RPC],
        dnsLookup: async () => ["93.184.216.34"],
        rawFetch: async (input, init) => {
          if (String(input).startsWith(RPC)) throw new Error("no RPC in this test");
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
    };
    const call = (bridge: FoundryLocalMcpBridge) =>
      bridge.handleRpcMessage({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "same_tool", arguments: { q: 1 } } }) as Promise<{
        result: { isError?: boolean; structuredContent: Record<string, unknown> };
      }>;
    const bArrived = deferred();
    const aDone = deferred();
    const b = bridgeFor({ onList: (n) => n === 1 && bArrived.resolve(), lockGate: () => aDone.promise });
    const a = bridgeFor({});
    const callB = call(b);
    await bArrived.promise;
    const resA = await call(a);
    expect(resA.result.isError).not.toBe(true);
    aDone.resolve();
    const resB = await callB;
    expect(resB.result.isError).toBe(true);
    expect(resB.result.structuredContent).toMatchObject({
      code: "SETTLED_CONFIRMED",
      outcomeState: "SETTLED_CONFIRMED",
      doNotRetry: true,
    });
    expect(resB.result.structuredContent.doNotRetryUntilReconciled).toBeUndefined();
    expect(String(resB.result.structuredContent.error)).toMatch(/while this call was waiting/);
    expect(sends).toBe(1);
    expect(b.sessionSpentMicroUsdc).toBe(0n);
  });
});

// ---------------------------------------------------------------------------------------------------------
/** 0.4.6's digest mutex, with no re-entry check: shows what the paid section's own entry check stops. */
function plainMutex(): KeyedMutex {
  const locks = new Map<string, Promise<void>>();
  return {
    async runExclusive<T>(key: string, fn: () => Promise<T>): Promise<T> {
      const prev = locks.get(key) ?? Promise.resolve();
      let release!: () => void;
      const gate = new Promise<void>((r) => (release = r));
      const tail = prev.then(() => gate);
      locks.set(key, tail);
      await prev;
      try {
        return await fn();
      } finally {
        release();
        if (locks.get(key) === tail) locks.delete(key);
      }
    },
  };
}
const outcome = (p: Promise<unknown>, ms = 3000) =>
  Promise.race([
    p.then(
      (v) => `resolved ${String(v)}`,
      (e: { code?: string }) => String(e?.code ?? e),
    ),
    sleep(ms).then(() => "still waiting"),
  ]);

describe("P0-2 J3: a paid call started from inside its own paid step is refused at once", { timeout: 30_000 }, () => {
  it("(J3) the paid section refuses re-entry from inside its lock before waiting on the digest mutex; the lock is free afterwards", async () => {
    const wal = newWal("j3-section");
    const store = new FileWriteAheadPaymentStore(wal);
    const digestMutex = plainMutex();
    const section = (inner: boolean): Promise<string> =>
      runGuardedPaidSection<string>({
        store,
        digestMutex,
        requestDigest: "same",
        settledRetryCooldownMs: 0,
        arrival: { kind: "view", atMs: Date.now(), view: { records: [], compaction: null } }, // 05zzk §2: required
        localCooldownGet: () => null,
        localCooldownSet: () => {},
        reconcile: () => null,
        onBlocked: () => {
          throw new Error("blocked");
        },
        signAndRecord: async () => (inner ? section(false) : "signed"),
      });
    expect(await outcome(section(true))).toBe("WAL_LOCK_REENTRANT");
    expect(await outcome(withWalLock(wal, async () => "free"))).toBe("resolved free");
  });

  it("(J3) the keyed mutex refuses the same key from the same call chain; other keys and other chains are unchanged", async () => {
    const m = createKeyedMutex();
    expect(await outcome(m.runExclusive("k", () => m.runExclusive("k", async () => "inner")))).toBe("WAL_LOCK_REENTRANT");
    expect(await m.runExclusive("k", () => m.runExclusive("j", async () => "other key"))).toBe("other key");
    const order: number[] = [];
    await Promise.all([
      m.runExclusive("k", async () => {
        order.push(1);
        await sleep(20);
        order.push(2);
      }),
      m.runExclusive("k", async () => {
        order.push(3);
      }),
    ]);
    expect(order).toEqual([1, 2, 3]); // two separate calls still queue in order
  });

  it("(J3) 05p 1: a payment adapter that pays the same URL again from inside the payment is refused; nothing is sent; the next call is paid", async () => {
    const wal = newWal("j3-adapter");
    const sends: Record<string, number> = {};
    const store = new FileWriteAheadPaymentStore(wal);
    const base = createBaseUsdcPaymentAdapter(THROWAWAY_KEY);
    let reenter = true;
    // eslint-disable-next-line prefer-const
    let safe: ReturnType<typeof createSafeX402Fetch>;
    safe = createSafeX402Fetch({
      foundryOrigin: "https://foundry.example.test",
      policy: "canary-observe-only",
      paidProbeThresholdUsd: 999,
      rpcUrls: [RPC],
      paymentAdapter: {
        ...base,
        createPaymentHeaders: async (res, parsed) => {
          if (reenter) {
            reenter = false;
            await safe(TARGET, POST); // the same request, from inside the payment step
          }
          return base.createPaymentHeaders(res, parsed);
        },
      },
      attemptStore: store,
      telemetry: { enabled: false },
      rawFetch: async (url, init) => {
        if (String(url).startsWith(RPC)) throw new Error("no RPC in this test");
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) return challenge();
        sends[String(url)] = (sends[String(url)] ?? 0) + 1;
        return Response.json({ ok: true });
      },
    });
    expect(await outcome(safe(TARGET, POST))).toBe("WAL_LOCK_REENTRANT");
    expect(total(sends)).toBe(0);
    expect(await outcome(safe(TARGET, POST).then((r) => r.status))).toBe("resolved 200");
    expect(total(sends)).toBe(1);
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 J4: a ticket placed over a new series' same-numbered ticket is taken back", { timeout: 30_000 }, () => {
  // "released": A left its release marker. "dead": A's process is gone (a real ticket of this machine, with a pid
  // that no longer exists). Both bases must be the very g-1 that was judged: its writer, and its marker.
  it.each(["released", "dead"] as const)("(J4) 05q 4, g-1 judged %s: the folder is replaced between judging g-1 and placing g-2; the new g-1 holder keeps the lock until it releases", async (basis) => {
    const wal = newWal("j4");
    writeFileSync(wal, "");
    const lockDir = `${realpathSync.native(wal)}.lock.d`;
    let ticketA: Record<string, unknown>;
    if (basis === "released") {
      mkdirSync(lockDir);
      // A (another process, gone now) held g-1 and released it.
      ticketA = { v: 1, gen: 1, instanceId: FOREIGN_ID, pid: 1, platform: process.platform, acquiredAtMs: Date.now() };
      writeFileSync(join(lockDir, `g-1.${FOREIGN_ID}.rel`), "");
    } else {
      // A real ticket of this machine (taken and released once here), then made A's: another instance, a dead pid.
      await withWalLock(wal, async () => {});
      const real = JSON.parse(readFileSync(join(lockDir, "g-1"), "utf8")) as Record<string, unknown>;
      rmSync(lockDir, { recursive: true, force: true });
      mkdirSync(lockDir);
      ticketA = { ...real, gen: 1, instanceId: FOREIGN_ID, pid: await deadPid() };
    }
    writeFileSync(join(lockDir, "g-1"), JSON.stringify(ticketA));

    const p = fs.promises as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    const origWriteFile = p.writeFile!;
    const cHolding = deferred();
    const cGate = deferred();
    let cCtx: WalLockContext | null = null;
    let cRun: Promise<unknown> | null = null;
    let hooked = false;
    p.writeFile = async function (this: unknown, ...args: unknown[]) {
      const path = String(args[0]);
      if (!hooked && path.startsWith(lockDir) && /[\\/]t-[0-9a-f]{32}-[0-9a-f]+$/.test(path)) {
        hooked = true;
        // B judged g-1 "released" and is about to place g-2. Meanwhile a person moves the folder away and C
        // starts a new series: C holds g-1 of the new folder, alive.
        renameSync(lockDir, `${lockDir}.moved`);
        cRun = withWalLock(wal, async (ctx) => {
          cCtx = ctx;
          cHolding.resolve();
          await cGate.promise;
        });
        await cHolding.promise;
      }
      return origWriteFile.apply(this, args);
    };
    syncBuiltinESMExports();
    let cReleased = false;
    let bRanWhileCHeld = false;
    try {
      const bRun = withWalLock(
        wal,
        async () => {
          if (!cReleased) bRanWhileCHeld = true;
          return "b";
        },
        { diskWaitMs: 10_000 },
      );
      await cHolding.promise;
      await sleep(500); // B had time to place g-2, check, and (if broken) take the lock or pass over it
      expect(bRanWhileCHeld).toBe(false);
      expect(await (cCtx as WalLockContext | null)!.isHeld()).toBe(true); // C holds again: B took g-2 back
      cReleased = true;
      cGate.resolve();
      await cRun;
      expect(await bRun).toBe("b");
      expect(bRanWhileCHeld).toBe(false);
    } finally {
      p.writeFile = origWriteFile;
      syncBuiltinESMExports();
    }
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 J5: a hard-linked WAL is never used to pay", { timeout: 30_000 }, () => {
  it("(J5) 05p 3: both paths of a hard-linked WAL are refused (WAL_LOCK_HARD_LINKED), nothing is sent; one path again works", async () => {
    const wal = newWal("j5");
    writeFileSync(wal, "");
    const other = newWal("j5-other");
    linkSync(wal, other);
    await expect(withWalLock(wal, async () => 1)).rejects.toMatchObject({ code: "WAL_LOCK_HARD_LINKED" });
    await expect(withWalLock(other, async () => 1)).rejects.toMatchObject({ code: "WAL_LOCK_HARD_LINKED" });
    const sends: Record<string, number> = {};
    const pay = client(other, sends);
    await expect(pay.fetch(TARGET, POST)).rejects.toMatchObject({ code: "WAL_LOCK_HARD_LINKED" });
    expect(total(sends)).toBe(0);
    unlinkSync(other);
    expect(await withWalLock(wal, async () => 1)).toBe(1);
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-2 J9: small edges", { timeout: 30_000 }, () => {
  const orphanLine = (validBefore: string | null) =>
    `${JSON.stringify({
      op: "patch",
      attemptId: "ghost",
      patch: { state: "OUTCOME_UNKNOWN", updatedAtUtc: new Date().toISOString() },
      ...(validBefore === null ? {} : { ref: { requestDigest: "d", authorizer: null, nonce: "0x01", validBefore } }),
    })}\n`;

  it("(J9) an orphan patch whose validBefore is past what a Date can show still gives the orphan message, not a RangeError", async () => {
    const wal = newWal("j9-orphan");
    writeFileSync(wal, orphanLine("18446744073709551615"));
    const store = new FileWriteAheadPaymentStore(wal);
    const err = await store.listUnresolved().then(
      () => null,
      (e: Error) => e,
    );
    expect(err).not.toBeInstanceOf(RangeError);
    expect(err?.message).toMatch(/whose record is missing.*far in the future \(validBefore 18446744073709551615\)/);
  });

  it("(J9) without hard links, a ticket write that fails half-way is written again from byte 0 (readable, the lock is taken)", async () => {
    const wal = newWal("j9-ticket");
    writeFileSync(wal, "");
    const p = fs.promises as unknown as Record<string, (...a: unknown[]) => Promise<unknown>>;
    const orig = { link: p.link!, open: p.open! };
    let partialDone = false;
    p.link = async () => {
      throw Object.assign(new Error("EPERM: no hard links here"), { code: "EPERM" });
    };
    p.open = async function (this: unknown, ...args: unknown[]) {
      const h = (await orig.open.apply(this, args)) as Record<string | symbol, unknown>;
      if (args[1] !== "wx" || !/[\\/]g-\d+$/.test(String(args[0]))) return h;
      return new Proxy(h, {
        get(target, key) {
          const v = Reflect.get(target, key) as unknown;
          if (typeof v !== "function") return v;
          const fn = (v as (...a: unknown[]) => Promise<unknown>).bind(target);
          if (key === "writeFile") {
            return async (data: string) => {
              if (partialDone) return fn(data);
              partialDone = true;
              await fn(String(data).slice(0, 12));
              throw Object.assign(new Error("EIO: write cut off"), { code: "EIO" });
            };
          }
          if (key === "write") {
            return async (buf: Uint8Array, off: number, len: number, pos: number) => {
              if (partialDone) return fn(buf, off, len, pos);
              partialDone = true;
              await fn(buf, off, Math.min(len, 12), pos);
              throw Object.assign(new Error("EIO: write cut off"), { code: "EIO" });
            };
          }
          return fn;
        },
      });
    };
    syncBuiltinESMExports();
    try {
      const ticket = await withWalLock(
        wal,
        async (ctx) => readFileSync(join(`${ctx.realWalPath}.lock.d`, `g-${ctx.gen}`), "utf8"),
        { diskWaitMs: 1500 },
      ).catch(() => "NOT TAKEN");
      expect(partialDone).toBe(true);
      expect(ticket).not.toBe("NOT TAKEN");
      expect(JSON.parse(String(ticket))).toMatchObject({ v: 1, gen: 1 });
    } finally {
      Object.assign(p, orig);
      syncBuiltinESMExports();
    }
  });

  it("(J9) the 402 body is closed also when the paid section throws (orphan pause)", async () => {
    const wal = newWal("j9-body");
    writeFileSync(wal, orphanLine(null)); // a live orphan: no payment is signed for 11 minutes
    const store = new FileWriteAheadPaymentStore(wal);
    let cancelled = 0;
    let sends = 0;
    const safe = createSafeX402Fetch({
      foundryOrigin: "https://foundry.example.test",
      policy: "canary-observe-only",
      paidProbeThresholdUsd: 999,
      rpcUrls: [RPC],
      paymentAdapter: createBaseUsdcPaymentAdapter(THROWAWAY_KEY),
      attemptStore: store,
      telemetry: { enabled: false },
      rawFetch: async (_url, init) => {
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
          const body = new ReadableStream<Uint8Array>({
            pull(c) {
              c.enqueue(new TextEncoder().encode("{}"));
            },
            cancel() {
              cancelled += 1;
            },
          });
          return challenge(body);
        }
        sends += 1;
        return Response.json({ ok: true });
      },
    });
    await expect(safe(TARGET, POST)).rejects.toThrow(/whose record is missing/);
    expect(cancelled).toBe(1);
    expect(sends).toBe(0);
  });
});
