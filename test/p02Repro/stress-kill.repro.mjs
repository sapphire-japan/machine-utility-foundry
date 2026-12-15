// P0-2 stress (05l, added 18:45): many REAL `cli.js mcp` processes on ONE WAL, the same calls mixed across
// processes, many rounds, and processes killed (SIGKILL) at random moments. Everything runs on 127.0.0.1
// (preload.mjs blocks every other host); the key is the repo tests' never-funded key.
//
//   node stress-kill.repro.mjs <dist> [--procs 10] [--keys 8] [--rounds 30] [--kill 0.6] [--late 0.4] [--seed 1]
//
// Each round, every live process makes one call per key (args {k}), in a random order. The same key from two
// processes in one round is the same call. The payee holds each paid request 200-600 ms. Most calls start at
// once; a share (--late, 05r) starts 100-1300 ms later, i.e. while other calls of the same key are being sent,
// answered, or having their settlement written (stress-preload.mjs holds 1 in 3 SETTLED_CONFIRMED writes for
// 500 ms: 05q 1, the payee has answered but the WAL still says SIGNED_IN_FLIGHT).
// In some rounds 1-2 processes are killed after a random delay; they are restarted for the next round.
// "Settled on chain" = the payee received the payment (the fake RPC answers authorizationState from that).
//
// Counted and checked:
//  1. doubles = 0: two payments of the same call (same round and key) where the later call ARRIVED (05r J1: its
//     first WAL read for the request, outside the lock, as the process reports it) before the earlier payment
//     was first written as settled (its own SETTLED_CONFIRMED, or RECONCILED_SETTLED by another process). Such a call saw the earlier one unresolved or not at all, so it must not
//     sign. A call whose read overlaps that write is counted as "ambiguous", not judged. For a build that does not
//     report arrivals (0.4.6, 9180caa), the server's answer to its unpaid request stands for the arrival (earlier
//     than the real arrival, so a stricter test).
//  2. crash-retry doubles = 0: a payment of a key while an earlier payment of that key, whose process was
//     killed and which settled on chain, was still unresolved in the WAL, or within 115 s of its
//     reconciliation as RECONCILED_SETTLED (the CLI's cooldown is 120 s).
//  3. leftovers: attempts a killed process left (they never end as their own SETTLED_CONFIRMED). They block
//     calls of that key ("blocked" = refusals as unresolved, as settled on chain, or in the cooldown after it),
//     and are reconciled: by another process's paid call (RPC check), or at the end by
//     foundry_wallet_status {reconcile:true} after every authorization window has passed. At the end:
//     0 unresolved records; a leftover the payee received is RECONCILED_SETTLED, one it did not is
//     RECONCILED_NOT_SETTLED; and leftovers appear only in rounds with a kill.
//  4. every answer is a payment or a known refusal; no other error.
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const DIST = argv[0] && !argv[0].startsWith("-") ? argv[0] : join(HERE, "..", "..", "packages", "x402-safe-fetch", "dist");
const opt = (name, def) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 && argv[i + 1] !== undefined ? Number(argv[i + 1]) : def;
};
const PROCS = opt("procs", 10);
const KEYS = opt("keys", 8);
const ROUNDS = opt("rounds", 30);
const KILL_RATE = opt("kill", 0.6);
const LATE = opt("late", 0.4);
const SEED = opt("seed", 1);

const PRELOAD = pathToFileURL(join(HERE, "preload.mjs")).href;
const STRESS_PRELOAD = pathToFileURL(join(HERE, "stress-preload.mjs")).href;
const THROWAWAY_KEY = "0x" + "88".repeat(32);
const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const FAKE_PAYEE = "0x" + "55".repeat(20);
const CHALLENGE_B64 = Buffer.from(
  JSON.stringify({
    x402Version: 2,
    accepts: [{ scheme: "exact", network: "eip155:8453", asset: USDC, payTo: FAKE_PAYEE, amount: "500", maxTimeoutSeconds: 30 }],
  }),
).toString("base64");
const COOLDOWN_CHECK_MS = 115_000; // the CLI's cooldown is 120 s; 5 s of slack for clocks and scheduling

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const withTimeout = (p, ms, what) => Promise.race([p, sleep(ms).then(() => Promise.reject(new Error(`SETUP timeout: ${what}`)))]);
function rng(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}
const rand = rng(SEED);

// ---------- fake Foundry origin + payee + fake RPC (127.0.0.1 only) ----------
function startFakes() {
  const st = { round: 0, unpaid: [], paid: [], settled: new Map(), pending: 0, rpcCalls: 0 };
  const server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const json = (o) => {
        try {
          res.setHeader("content-type", "application/json");
          res.end(JSON.stringify(o));
        } catch {}
      };
      const body = raw ? JSON.parse(raw) : {};
      if (req.url.startsWith("/rpc")) {
        st.rpcCalls += 1;
        const now = Math.floor(Date.now() / 1000);
        if (body.method === "eth_getBlockByNumber") {
          return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { number: "0x100", timestamp: "0x" + now.toString(16), hash: "0x" + "ab".repeat(32) } });
        }
        if (body.method === "eth_call") {
          const data = String(body.params?.[0]?.data ?? body.params?.[0]?.input ?? "");
          const nonce = ("0x" + data.slice(-64)).toLowerCase();
          return json({ jsonrpc: "2.0", id: body.id ?? 1, result: "0x" + (st.settled.has(nonce) ? "1" : "0").padStart(64, "0") });
        }
        return json({ jsonrpc: "2.0", id: body.id ?? 1, result: "0x" + "0".repeat(64) });
      }
      if (body.method !== "tools/call") return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { tools: [] } });
      const proc = String(req.headers["x-p02-proc"] ?? "?");
      const key = body.params?.arguments?.k;
      const sigB64 = req.headers["payment-signature"];
      if (!sigB64) {
        st.unpaid.push({ round: st.round, proc, key, at: Date.now() });
        return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { isError: true, structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: CHALLENGE_B64 } } });
      }
      const sig = JSON.parse(Buffer.from(String(sigB64), "base64").toString("utf8"));
      const nonce = String(sig?.payload?.authorization?.nonce ?? "").toLowerCase();
      const rec = { round: st.round, proc, key, nonce, recvAt: Date.now(), respAt: null };
      st.paid.push(rec);
      st.settled.set(nonce, rec);
      st.pending += 1;
      setTimeout(() => {
        rec.respAt = Date.now();
        st.pending -= 1;
        json({ jsonrpc: "2.0", id: body.id ?? 1, result: { content: [{ type: "text", text: "{}" }], structuredContent: { ok: true } } });
      }, 200 + Math.floor(Math.random() * 400));
    });
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () =>
      resolve({
        origin: `http://127.0.0.1:${server.address().port}`,
        st,
        async idle() {
          while (st.pending > 0) await sleep(20);
        },
        close: () => new Promise((r) => server.close(r)),
      }),
    ),
  );
}

// ---------- a real `cli.js mcp` process ----------
function startCli(label, { origin, walPath, events }) {
  const env = { ...process.env };
  delete env.MAX_PAYMENT_USD;
  delete env.SESSION_BUDGET_USD;
  Object.assign(env, {
    EVM_PRIVATE_KEY: THROWAWAY_KEY,
    FOUNDRY_BASE_URL: origin,
    FOUNDRY_WAL_PATH: walPath,
    P02_LOCAL_ORIGIN: origin,
    P02_PROC_LABEL: label,
    P02_DIST: DIST,
    P02_PAUSE_COMPACT_RENAME: "0",
    P02_PAUSE_ARMED_APPEND: "0",
  });
  const child = spawn(process.execPath, ["--import", PRELOAD, "--import", STRESS_PRELOAD, join(DIST, "cli.js"), "mcp"], {
    env,
    stdio: ["pipe", "pipe", "pipe", "ipc"],
  });
  let buf = "";
  let stderr = "";
  const waiters = new Map();
  let dead = false;
  const exited = new Promise((r) => child.on("exit", r));
  child.on("exit", () => {
    dead = true;
    for (const w of waiters.values()) w({ killed: true });
    waiters.clear();
  });
  child.stdout.on("data", (d) => {
    buf += d;
    let nl;
    while ((nl = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      waiters.get(msg.id)?.(msg);
      waiters.delete(msg.id);
    }
  });
  child.stderr.on("data", (d) => (stderr += d));
  child.on("message", (m) => events?.push({ ...m, proc: label }));
  child.stdin.on("error", () => {});
  let nextId = 1;
  const api = {
    label,
    get dead() {
      return dead;
    },
    get stderr() {
      return stderr;
    },
    exited,
    send(method, params) {
      const id = nextId++;
      if (dead) return Promise.resolve({ killed: true });
      const p = new Promise((r) => waiters.set(id, r));
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      return p;
    },
    call: (name, args) => api.send("tools/call", { name, arguments: args }),
    kill: () => child.kill("SIGKILL"),
  };
  return api;
}

async function startReady(label, opts) {
  const p = startCli(label, opts);
  const init = await withTimeout(
    p.send("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "p02-stress", version: "0" } }),
    30_000,
    `${label} initialize`,
  );
  if (init.killed) throw new Error(`SETUP: ${label} exited at start: ${p.stderr.slice(0, 300)}`);
  return p;
}

// ---------- WAL replay ----------
function replayWal(walPath) {
  const byId = new Map();
  if (!existsSync(walPath)) return byId;
  for (const line of readFileSync(walPath, "utf8").split("\n")) {
    if (!line.trim()) continue;
    let e;
    try {
      e = JSON.parse(line);
    } catch {
      continue; // a line cut by a kill; the SDK skips it the same way
    }
    if (e.op === "insert" && e.record) byId.set(e.record.attemptId, { ...e.record });
    else if (e.op === "patch" && byId.has(e.attemptId)) Object.assign(byId.get(e.attemptId), e.patch);
  }
  return byId;
}
const UNRESOLVED = new Set(["SIGNED_IN_FLIGHT", "OUTCOME_UNKNOWN"]);

function classify(msg) {
  if (msg.killed) return { kind: "killed" };
  const sc = msg.result?.structuredContent ?? {};
  if (!msg.result?.isError) return { kind: "paid" };
  const e = String(sc.error ?? "");
  let m;
  if ((m = /unresolved attempt (\S+) /.exec(e))) return { kind: "unresolved", id: m[1] };
  if (/in flight when this call arrived and is no longer in the WAL/.test(e)) return { kind: "gone" };
  if (/while this call was waiting/.test(e)) return { kind: "settledTogether" };
  if (/automatic retry paused during cooldown/.test(e)) return { kind: "cooldown" };
  if (/\(RECONCILED_SETTLED\), response was lost/.test(e)) return { kind: "reconciledSettled" };
  if (/payment lock/i.test(e)) return { kind: "lockRefused" };
  if (/no payment is signed until/.test(e)) return { kind: "orphanPause" };
  return { kind: "other", error: e.slice(0, 300) };
}

test(`P0-2 stress: ${PROCS} processes x ${KEYS} shared calls x ${ROUNDS} rounds, late calls ${LATE}, random kills -> no call signed twice`, { timeout: 30 * 60_000 }, async (t) => {
  const fakes = await startFakes();
  const st = fakes.st;
  const dir = mkdtempSync(join(tmpdir(), "p02stress-"));
  const walPath = join(dir, "wal.jsonl");
  const events = []; // from stress-preload.mjs: {t:"arrival"|"settled", proc, ...}
  const opts = { origin: fakes.origin, walPath, events };
  const procs = [];
  t.after(async () => {
    for (const p of procs) if (p && !p.dead) p.kill();
    await fakes.close();
  });

  const counts = { calls: 0, late: 0, paid: 0, killed: 0, unresolved: 0, settledTogether: 0, gone: 0, cooldown: 0, reconciledSettled: 0, lockRefused: 0, orphanPause: 0, other: 0 };
  const others = [];
  const kills = [];
  // Every attempt seen in the WAL (scanned after each round): where it came from and how it ended. A live
  // process ends its own attempt as SETTLED_CONFIRMED; an attempt that ends RECONCILED_* or stays unresolved
  // was left by a killed process ("leftover"), and was resolved by another process's RPC check.
  const seen = new Map(); // attemptId -> { round, killRound, digest, nonce, validBefore }
  const t0 = Date.now();
  let roundsEndAt = Infinity;

  const scanWal = (round, killedThisRound) => {
    const wal = replayWal(walPath);
    for (const [id, r] of wal) {
      if (!seen.has(id)) seen.set(id, { round, killRound: killedThisRound, digest: r.requestDigest, nonce: String(r.nonce).toLowerCase(), validBefore: Number(r.validBefore), createdAt: Date.parse(r.createdAtUtc) });
    }
    return wal;
  };

  for (let i = 0; i < PROCS; i++) procs.push(await startReady(`P${i + 1}`, opts));

  for (let round = 1; round <= ROUNDS; round++) {
    st.round = round;
    for (let i = 0; i < PROCS; i++) if (procs[i].dead) procs[i] = await startReady(`P${i + 1}`, opts);
    const calls = [];
    for (const p of procs) {
      const keys = Array.from({ length: KEYS }, (_, k) => k).sort(() => rand() - 0.5);
      for (const k of keys) {
        // 05r: some calls arrive while others of the same key are being sent or settled.
        const late = rand() < LATE ? 100 + Math.floor(rand() * 1200) : 0;
        if (late) counts.late += 1;
        const res = late ? sleep(late).then(() => p.call("stress_tool", { k })) : p.call("stress_tool", { k });
        calls.push({ round, proc: p.label, key: k, late, res });
      }
    }
    counts.calls += calls.length;
    let killedThisRound = [];
    if (rand() < KILL_RATE) {
      const n = PROCS >= 6 && rand() < 0.3 ? 2 : 1;
      const victims = [...procs].sort(() => rand() - 0.5).slice(0, n);
      const delay = Math.floor(rand() * 700);
      killedThisRound = victims.map((v) => v.label);
      kills.push({ round, victims: killedThisRound, delay });
      setTimeout(() => victims.forEach((v) => v.kill()), delay);
    }
    const results = await withTimeout(Promise.all(calls.map((c) => c.res)), 180_000, `round ${round}`);
    await Promise.all(procs.filter((p) => killedThisRound.includes(p.label)).map((p) => p.exited));
    await fakes.idle();
    await sleep(50);
    results.forEach((msg, i) => {
      const c = classify(msg);
      counts[c.kind] += 1;
      if (c.kind === "other") others.push({ round, proc: calls[i].proc, key: calls[i].key, error: c.error });
    });
    scanWal(round, killedThisRound.length > 0);
  }
  roundsEndAt = Date.now();

  // End: every authorization window has passed, then one fresh process reconciles everything left.
  for (const p of procs) if (!p.dead) p.kill();
  await Promise.all(procs.map((p) => p.exited));
  const walBefore = replayWal(walPath);
  const maxVbMs = Math.max(0, ...[...walBefore.values()].filter((r) => UNRESOLVED.has(r.state)).map((r) => Number(r.validBefore) * 1000));
  // The RPC check proves "not settled" only once a block is 6 s past validBefore (evmSigner.ts, the default
  // sequencerBufferSec, as in 0.4.6); 4 s more for scheduling.
  const waitMs = Math.max(0, maxVbMs + 10_000 - Date.now());
  console.log(`  stress: waiting ${Math.round(waitMs / 1000)} s for the last authorization window`);
  await sleep(waitMs);
  const finalProc = await startReady("F", opts);
  procs.push(finalProc);
  const status = await withTimeout(finalProc.call("foundry_wallet_status", { reconcile: true }), 120_000, "final reconcile");
  const statusSc = status.result?.structuredContent ?? {};
  const walEnd = scanWal(ROUNDS + 1, false);
  const unresolvedEnd = [...walEnd.values()].filter((r) => UNRESOLVED.has(r.state));
  const keyOfDigest = new Map();
  for (const s of seen.values()) {
    const pay = st.settled.get(s.nonce);
    if (pay) keyOfDigest.set(s.digest, pay.key);
  }
  const leftovers = new Map();
  let compactedAway = 0; // only resolved records are compacted; whose they were is no longer known
  for (const [id, s] of seen) {
    const r = walEnd.get(id);
    if (!r) {
      compactedAway += 1;
      continue;
    }
    const state = r.state;
    if (state === "SETTLED_CONFIRMED") continue;
    const pay = st.settled.get(s.nonce);
    const resolvedAt = r && !UNRESOLVED.has(r.state) ? Date.parse(r.updatedAtUtc) : undefined;
    leftovers.set(id, {
      ...s,
      state,
      sent: Boolean(pay),
      recvAt: pay?.recvAt ?? null,
      key: pay?.key ?? keyOfDigest.get(s.digest) ?? null,
      resolvedAt,
      resolvedBy: resolvedAt === undefined ? null : resolvedAt <= roundsEndAt ? "a paid call" : "final status",
    });
  }
  const leftoversWithoutKill = [...leftovers.values()].filter((l) => !l.killRound).length;
  const blockedByLeftover = counts.unresolved + counts.reconciledSettled + counts.cooldown;

  // 1. doubles within a round, judged by what the later call could see when it arrived (05r J1)
  const doubles = [];
  const ambiguous = [];
  const byRoundKey = new Map();
  for (const p of st.paid) {
    const k = `${p.round}:${p.key}`;
    if (!byRoundKey.has(k)) byRoundKey.set(k, []);
    byRoundKey.get(k).push(p);
  }
  const attemptOfNonce = new Map([...seen].map(([id, s]) => [s.nonce, { id, ...s }]));
  // The first write that made each attempt settled in the WAL, by whichever process wrote it: from then on a
  // newly arriving call sees it settled and is a new call (05r J1).
  const settledEv = new Map();
  for (const e of events) if (e.t === "settled" && !(settledEv.get(e.attemptId)?.writeStart <= e.writeStart)) settledEv.set(e.attemptId, e);
  const arrivals = events.filter((e) => e.t === "arrival");
  const arrivalMode = arrivals.length > 0 ? "reported arrival" : "402 answer (no arrival reported by this build)";
  // Calls that arrived while an attempt of the same request was in flight: its record already written, its
  // settlement not yet (05q 1). Every one of them must end without a payment of its own (check 1).
  const midSend = arrivals.filter((e) =>
    [...seen].some(([id, s]) => {
      const w = settledEv.get(id);
      return s.digest === e.digest && s.createdAt <= e.readStart && w && e.readDone < w.writeStart;
    }),
  ).length;
  let byLeftover = 0;
  let settledUnseen = 0;
  for (const pays of byRoundKey.values()) {
    pays.sort((a, b) => a.recvAt - b.recvAt);
    for (let j = 1; j < pays.length; j++) {
      const p2 = pays[j];
      const a2 = attemptOfNonce.get(p2.nonce);
      const arr = arrivals.filter((e) => e.proc === p2.proc && a2 && e.digest === a2.digest && e.readDone <= p2.recvAt).pop();
      const u2 = st.unpaid.filter((u) => u.round === p2.round && u.proc === p2.proc && u.key === p2.key && u.at <= p2.recvAt).pop();
      const from = arr ? arr.readStart : u2?.at; // when its view of the WAL may start
      const to = arr ? arr.readDone : u2?.at; // when it is complete
      for (let i = 0; i < j; i++) {
        const p1 = pays[i];
        const a1 = attemptOfNonce.get(p1.nonce);
        const s1 = a1 ? settledEv.get(a1.id) : undefined;
        if (!s1) {
          // p1 never wrote SETTLED_CONFIRMED itself: a leftover of a killed process (judged by check 2), or a
          // write whose report was lost with a kill.
          if (a1 && leftovers.has(a1.id)) byLeftover += 1;
          else settledUnseen += 1;
          continue;
        }
        const pair = { round: p1.round, key: p1.key, first: p1, second: p2, arrival: arr ?? null, unpaidAt: u2?.at ?? null, settledWrite: s1 };
        if (from === undefined || to < s1.writeStart) doubles.push(pair);
        else if (from < s1.writtenAt) ambiguous.push(pair);
      }
    }
  }
  // 2. paid again over a settled leftover of a killed process
  const crashRetryDoubles = [];
  for (const l of leftovers.values()) {
    // Not sent: nothing settled, so a later payment is not a double. Compacted: settled records are kept
    // 10 minutes, so this happens only in very long runs; its reconcile time is unknown, so it is skipped.
    if (!l.sent || l.state === "COMPACTED_AFTER_RESOLVED") continue;
    const tr = l.resolvedAt ?? Infinity;
    for (const p of st.paid) {
      if (p.key !== l.key || p.recvAt <= l.recvAt || p.nonce === String(l.nonce).toLowerCase()) continue;
      if (p.recvAt < tr || p.recvAt - tr < COOLDOWN_CHECK_MS) crashRetryDoubles.push({ leftover: l, payment: p });
    }
  }
  // 3. leftovers resolved correctly
  const wrongResolution = [...leftovers.entries()].filter(
    ([, l]) => l.state !== "COMPACTED_AFTER_RESOLVED" && l.state !== (l.sent ? "RECONCILED_SETTLED" : "RECONCILED_NOT_SETTLED"),
  );
  const resolvedInRounds = [...leftovers.values()].filter((l) => l.resolvedBy === "a paid call").length;
  const resolvedAtEnd = [...leftovers.values()].filter((l) => l.resolvedBy === "final status").length;
  const summary = {
    procs: PROCS,
    keys: KEYS,
    rounds: ROUNDS,
    seed: SEED,
    seconds: Math.round((Date.now() - t0) / 1000),
    calls: counts.calls,
    payments: st.paid.length,
    outcomes: counts,
    killRounds: kills.length,
    processesKilled: kills.reduce((a, k) => a + k.victims.length, 0),
    leftovers: leftovers.size,
    leftoversSent: [...leftovers.values()].filter((l) => l.sent).length,
    leftoversWithoutKill,
    blockedByLeftover,
    compactedAway,
    resolvedInRounds,
    resolvedAtEnd,
    unresolvedAtEnd: unresolvedEnd.length,
    statusUnresolvedCount: statusSc.unresolvedOutcomeUnknownCount ?? null,
    doubleCheckBy: arrivalMode,
    arrivalsReported: arrivals.length,
    settledWritesReported: settledEv.size,
    laterPaymentsOverLeftover: byLeftover,
    laterPaymentsOverUnreportedSettle: settledUnseen,
    arrivalsMidSend: midSend,
    ambiguous: ambiguous.length,
    doubles: doubles.length,
    crashRetryDoubles: crashRetryDoubles.length,
    wrongResolution: wrongResolution.length,
    rpcCalls: st.rpcCalls,
  };
  console.log(`  stress summary: ${JSON.stringify(summary)}`);
  for (const d of doubles.slice(0, 5)) console.log(`  DOUBLE: ${JSON.stringify(d)}`);
  for (const d of crashRetryDoubles.slice(0, 5)) console.log(`  CRASH-RETRY DOUBLE: ${JSON.stringify(d)}`);
  for (const w of wrongResolution.slice(0, 5)) console.log(`  WRONG RESOLUTION: ${JSON.stringify(w)}`);
  for (const o of others.slice(0, 5)) console.log(`  OTHER ERROR: ${JSON.stringify(o)}`);
  if (statusSc.walError) console.log(`  final status walError: ${statusSc.walError}`);

  assert.equal(doubles.length, 0, "a call was signed twice in one round");
  assert.equal(crashRetryDoubles.length, 0, "a call was paid again over a settled payment of a killed process");
  assert.equal(counts.other, 0, "an answer was neither a payment nor a known refusal");
  assert.equal(leftoversWithoutKill, 0, "an unresolved record was left in a round without a kill");
  assert.equal(unresolvedEnd.length, 0, "unresolved records remain after the final reconcile");
  assert.equal(statusSc.walError, undefined);
  assert.equal(wrongResolution.length, 0, "a leftover was reconciled to the wrong state");
  assert.ok(counts.paid > 0, "nothing was paid");
  if (KILL_RATE > 0 && ROUNDS >= 3) assert.ok(kills.length > 0, "no process was killed");
  if (LATE > 0 && ROUNDS >= 3 && arrivals.length > 0) assert.ok(midSend > 0, "no call arrived while another of its request was in flight");
});
