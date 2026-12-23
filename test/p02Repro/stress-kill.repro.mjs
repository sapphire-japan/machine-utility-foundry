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
//     05zzk M1: the arrival is the call's first WAL read as stress-preload.mjs 5 reports it (the old mark, a read of
//     listAttemptsOfRequest, was no longer made), and every time is in one clock: the processes' hrtime, in which
//     the payee takes its receipt too (it compared two processes' Date.now before, up to 8.6 ms apart on Windows).
//  1c. (05zzk M1/§3, no clock) copyDoubles = 0: two payments (distinct nonces) of the same round and key on the
//     fake chain where neither call's arrival copy (the text its arrival read returned) held the other's payment
//     as settled (19 §4: RECONCILED_SETTLED counts only once 115 s old). copyMissing = 0: every payment's call
//     reported its arrival copy (fail-closed). A call that
//     arrived mid-send is one whose arrival copy held an attempt of its request in flight.
//     26 A (build-23), checks 1, 1c, 5 and 6: the Oracle's fee (keys "o<k>") may be paid again once an earlier one is
//     settled by its own answer, also by a call that ran together with it: such a pair is counted (oraclePaidAgain),
//     not judged. One signed before that settlement was written is a double as before. Check 2 is unchanged.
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
//
// 05z K8 (added 2026-12-16; 04-build-9 section 4, proposals 1-4). Options:
//   --hold <min>-<max> | --hold <n>   how long the payee holds each paid request, ms (default 200-600; 0 = at once)
//   --late-ms <min>-<max>             delay of a late call, ms (default 100-1300)
//   --kill-ms <min>-<max>             delay of a kill after the round starts, ms (default 0-700)
//   --delays 0|1                      stress-preload.mjs holds (signed send 400 ms, SETTLED write 500 ms; default 1)
//   --paths remote,safe,oracle        the paid paths (05zzk §6), key k by the (k mod n)-th: the bridge's remote tool
//                                     (default), safe_x402_request without and with the Oracle's paid check
//   --pair                            the PAIR mode: 2 processes, 1 key, 150 rounds, payee answers at once, no preload
//                                     holds, late calls 1-80 ms, kill rate 0.3 at 0-60 ms (the natural-timing repro
//                                     run with this tool's kills and late calls). Any option above still overrides.
//   --mid-send-check 0|1              05zzx E: whether arrivalsMidSend > 0 is a check of this run. Default: 1 with the
//                                     preload holds (--delays 1, the stage that makes calls arrive mid-send), 0 with
//                                     natural timing (--delays 0, the pair's default): there it is printed only, and
//                                     P02_MIDSEND_OUT=<file> appends one JSON line per run, which the workflow sums
//                                     over all its OS jobs (test/p02Repro/mid-send-total.mjs: fails only if the sum is 0).
// Measured by call START (each process reports when a paid tool call started and when its first WAL read was
// done, stress-preload.mjs 5; one clock, process.hrtime: host-wide monotonic, 05zj A). S = the time the earlier
// payment of the same round and key was first written settled in the WAL (writeStart of that write).
//  5. startDoubles = 0: two payments (distinct nonces) of the same round and key where the later call STARTED
//     before S of the earlier one and its first WAL read was done before S (so it could not have seen the settle).
//     A later call that started before S but whose first read overlapped the write is "startAmbiguous"; one whose
//     read began after the write was synced is "startReadAfterSettle" (it saw the settle: a new call by 05z K3).
//     Both are printed, not judged; "startLiteral" (printed) counts all three: started before S, whatever it read.
//  6. startGroupsOver1 = 0: per round and key, the payments of calls that started (and read) before S of the
//     round's first payment: at most 1.
//  7. sameCallAtOnce: pairs (the round's first paid call, another call of the same key) where the other call
//     started before S. How much "same call at once" the run really contained (printed, no pass rule).
//  8. With P02_TRACE=1 the processes also load trace-preload.mjs (records only), the test reads their traces after
//     every round, joined per child process and read once at the end (05zzd: evidence.mjs viewsByInstance), and checks:
//     twoHoldersAtOnce = 0: lock holds of two different processes overlapping in time;
//     passOverLive = 0: a ticket passed over without its release marker while process.kill(pid, 0) said the pid
//     exists and the holder had not been killed by this test. A pass-over of a holder this test had already
//     killed (kill0 can still say "exists" for an unreaped zombie) is printed as passOverKilledHolder.
//     The trace of a process's last round is lost when it is killed (printed as traceInstancesKilled).
// Summary lines start with P02STRESS.
import { test as nodeTest } from "node:test";
import { notice, withCiAnnotations } from "./ci-annotations.mjs";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, existsSync, appendFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { overlaps, viewsByInstance } from "./evidence.mjs";
import { PAYEE_HOST, fakeJwks, fakeVerdict } from "./fake-oracle.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const argv = process.argv.slice(2);
const DIST = argv[0] && !argv[0].startsWith("-") ? argv[0] : join(HERE, "..", "..", "packages", "x402-safe-fetch", "dist");
const opt = (name, def) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 && argv[i + 1] !== undefined ? Number(argv[i + 1]) : def;
};
const optStr = (name) => {
  const i = argv.indexOf(`--${name}`);
  return i >= 0 && argv[i + 1] !== undefined ? String(argv[i + 1]) : undefined;
};
const range = (name, def) => {
  const s = optStr(name);
  if (s === undefined) return def;
  let m;
  if ((m = /^(\d+)$/.exec(s))) return [Number(m[1]), Number(m[1])];
  if ((m = /^(\d+)-(\d+)$/.exec(s)) && Number(m[1]) <= Number(m[2])) return [Number(m[1]), Number(m[2])];
  throw new Error(`--${name} takes <ms> or <min>-<max> ms, got "${s}"`);
};
const inRange = ([lo, hi], r) => lo + Math.floor(r * (hi - lo));
const PAIR = argv.includes("--pair");
const PROCS = opt("procs", PAIR ? 2 : 10);
const KEYS = opt("keys", PAIR ? 1 : 8);
const ROUNDS = opt("rounds", PAIR ? 150 : 30);
const KILL_RATE = opt("kill", PAIR ? 0.3 : 0.6);
const LATE = opt("late", PAIR ? 0.5 : 0.4);
const SEED = opt("seed", 1);
const HOLD = range("hold", PAIR ? [0, 0] : [200, 600]);
const LATE_MS = range("late-ms", PAIR ? [1, 80] : [100, 1300]);
const KILL_MS = range("kill-ms", PAIR ? [0, 60] : [0, 700]);
const DELAYS = opt("delays", PAIR ? 0 : 1) !== 0;
const MID_SEND_CHECK = opt("mid-send-check", DELAYS ? 1 : 0) !== 0;
const TRACE = process.env.P02_TRACE === "1";
// 05zzk §6: the paid paths the calls take, key k by PATHS[k % PATHS.length]: "remote" (the bridge's remote Foundry
// tool, as before), "safe" (the MCP tool safe_x402_request to a paid external target, the Oracle skipped), "oracle"
// (the same with the Oracle's paid check first: the Oracle's fee is a paid call of its own, judged as key "o<k>").
const PATHS = (optStr("paths") ?? "remote").split(",");
if (!PATHS.length || PATHS.some((p) => !["remote", "safe", "oracle"].includes(p))) throw new Error(`--paths takes remote,safe,oracle, got "${optStr("paths")}"`);
const MODE = PAIR ? "pair" : "stress";
// 05zx: the provisional limit E of entryLag (call start -> arrival readFile issued), printed only; its value and
// whether it judges anything are decided after outside bundle 2.
const ENTRY_LAG_LIMIT_MS = 100;
// 05zm E: on GitHub, one ::error with every failed check of this run (title: mode and seed).
const test = withCiAnnotations(nodeTest, () => `stress-kill ${MODE} seed=${SEED}${TRACE ? " trace" : ""} failed`);

const PRELOAD = pathToFileURL(join(HERE, "preload.mjs")).href;
const STRESS_PRELOAD = pathToFileURL(join(HERE, "stress-preload.mjs")).href;
const TRACE_PRELOAD = pathToFileURL(join(HERE, "trace-preload.mjs")).href;
// 05zj A: the host-wide monotonic clock (ms). performance.timeOrigin is fixed per process at start and was
// measured 5-11 ms apart between processes on one Windows host (04-build-12 1.3); hrtime is one clock for all.
const perfNow = () => Number(process.hrtime.bigint()) / 1e6;
const THROWAWAY_KEY = "0x" + "88".repeat(32);
const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const FAKE_PAYEE = "0x" + "55".repeat(20);
const CHALLENGE_B64 = Buffer.from(
  JSON.stringify({
    x402Version: 2,
    accepts: [{ scheme: "exact", network: "eip155:8453", asset: USDC, payTo: FAKE_PAYEE, amount: "500", maxTimeoutSeconds: 30 }],
  }),
).toString("base64");
const ORACLE_CHALLENGE_B64 = Buffer.from(
  JSON.stringify({
    x402Version: 2,
    accepts: [{ scheme: "exact", network: "eip155:8453", asset: USDC, payTo: "0x" + "22".repeat(20), amount: "1000", maxTimeoutSeconds: 30 }],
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
  let origin = "";
  // A payment the payee received ("settled on chain"); answered after the payee's hold. `recvAtP`: the host-wide
  // hrtime clock (05zzk M1: the clock check 1 now uses, the one the processes report in).
  const receive = (key, callKey, sub, proc, sigB64, answerWith) => {
    const sig = JSON.parse(Buffer.from(String(sigB64), "base64").toString("utf8"));
    const nonce = String(sig?.payload?.authorization?.nonce ?? "").toLowerCase();
    const rec = { round: st.round, proc, key, callKey, sub, nonce, recvAt: Date.now(), recvAtP: perfNow(), respAt: null };
    st.paid.push(rec);
    st.settled.set(nonce, rec);
    st.pending += 1;
    const answer = () => {
      rec.respAt = Date.now();
      st.pending -= 1;
      answerWith();
    };
    // --hold 0: the payee answers at once (as in the natural-timing repro).
    if (HOLD[1] === 0) answer();
    else setTimeout(answer, inRange(HOLD, Math.random()));
  };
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
      const proc = String(req.headers["x-p02-proc"] ?? "?");
      const sigB64 = req.headers["payment-signature"];
      // 05zzk §6: the Oracle (its JWKS, its paid check) and the external payee of safe_x402_request.
      const path = new URL(req.url, "http://p02").pathname;
      if (path === "/.well-known/jwks.json") return void fakeJwks().then(json);
      const isOracle = path === "/v1/oracle/x402-counterparty";
      if (isOracle || path.startsWith("/payee/")) {
        const target = isOracle ? String(body.targetUrl ?? "") : `https://${PAYEE_HOST}${req.url.slice("/payee".length)}`;
        const callKey = Number(new URL(target).searchParams.get("k"));
        const key = isOracle ? `o${callKey}` : callKey;
        if (!sigB64) {
          st.unpaid.push({ round: st.round, proc, key, at: Date.now(), atP: perfNow() });
          res.statusCode = 402;
          res.setHeader("PAYMENT-REQUIRED", isOracle ? ORACLE_CHALLENGE_B64 : CHALLENGE_B64);
          return json({});
        }
        return receive(key, callKey, isOracle ? "oracle" : "safe", proc, sigB64, () =>
          isOracle ? void fakeVerdict(origin, target, FAKE_PAYEE, "500").then(json) : json({ ok: true, k: callKey }),
        );
      }
      if (body.method !== "tools/call") return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { tools: [] } });
      const key = body.params?.arguments?.k;
      if (!sigB64) {
        st.unpaid.push({ round: st.round, proc, key, at: Date.now(), atP: perfNow() });
        return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { isError: true, structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: CHALLENGE_B64 } } });
      }
      receive(key, key, "remote", proc, sigB64, () =>
        json({ jsonrpc: "2.0", id: body.id ?? 1, result: { content: [{ type: "text", text: "{}" }], structuredContent: { ok: true } } }),
      );
    });
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () =>
      resolve({
        origin: (origin = `http://127.0.0.1:${server.address().port}`),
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
// Every child started (05z K8): to tell a live holder from one this test killed, and the calls of a restarted
// process (same label) from those of the one before it.
const children = []; // { label, inst, pid, startedAt, killAt, exitAt } (perf clock)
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
  if (!DELAYS) env.P02_STRESS_DELAYS = "0";
  const imports = ["--import", PRELOAD, "--import", STRESS_PRELOAD, ...(TRACE ? ["--import", TRACE_PRELOAD] : [])];
  const child = spawn(process.execPath, [...imports, join(DIST, "cli.js"), "mcp"], {
    env,
    stdio: ["pipe", "pipe", "pipe", "ipc"],
  });
  const info = { label, inst: children.length, pid: child.pid, startedAt: perfNow(), killAt: null, exitAt: null };
  children.push(info);
  let buf = "";
  let stderr = "";
  const waiters = new Map();
  let dead = false;
  const exited = new Promise((r) => child.on("exit", r));
  child.on("exit", () => {
    info.exitAt = perfNow();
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
  const traceWaiters = [];
  child.on("message", (m) => {
    if (m?.t === "trace") return traceWaiters.splice(0).forEach((w) => w(m));
    if (m?.t === "trace-ready") return;
    events?.push({ ...m, proc: label, inst: info.inst });
  });
  child.stdin.on("error", () => {});
  let nextId = 1;
  const api = {
    label,
    inst: info.inst,
    pid: child.pid,
    lastId: null,
    get dead() {
      return dead;
    },
    get stderr() {
      return stderr;
    },
    exited,
    send(method, params) {
      const id = nextId++;
      api.lastId = id;
      if (dead) return Promise.resolve({ killed: true });
      const p = new Promise((r) => waiters.set(id, r));
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      return p;
    },
    call: (name, args) => api.send("tools/call", { name, arguments: args }),
    kill: () => {
      if (info.killAt === null && !dead) info.killAt = perfNow();
      child.kill("SIGKILL");
    },
    /** With P02_TRACE=1: this process's trace since the last dump; null if it is dead or does not answer. */
    dumpTrace() {
      if (dead) return Promise.resolve(null);
      const got = new Promise((r) => traceWaiters.push(r));
      try {
        child.send({ t: "trace-dump" });
      } catch {
        return Promise.resolve(null);
      }
      return Promise.race([got, exited.then(() => null), new Promise((r) => setTimeout(() => r(null), 10_000).unref())]);
    },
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
    else if (e.op === "patch" && byId.has(e.attemptId)) {
      const r = byId.get(e.attemptId);
      // The success of a payment another call found settled first: the only patch without a state (walStore.ts
      // keepReconciledSettled). An ambiguous 200 carries OUTCOME_UNKNOWN.
      if (r.state === "RECONCILED_SETTLED" && e.patch.state === undefined && e.patch.httpStatus !== undefined) r.ownAnswered = true;
      Object.assign(r, e.patch);
    }
  }
  return byId;
}
const UNRESOLVED = new Set(["SIGNED_IN_FLIGHT", "OUTCOME_UNKNOWN"]);

// 05zzd: refusals without signing, by WalLockError.code (stress-preload.mjs 6): the lock not taken in time
// (WAL_LOCK_BUSY, which since 05zzd is also the refusal of a failed arrival read), and the WAL not readable while
// the call checked it (WAL_UNREADABLE). Neither signs; both say "try again". Text is the fallback only, for a
// code that did not reach the test.
const LOCK_REFUSAL_CODES = new Set(["WAL_LOCK_BUSY", "WAL_UNREADABLE"]);
function classify(msg, code) {
  if (msg.killed) return { kind: "killed" };
  const sc = msg.result?.structuredContent ?? {};
  if (!msg.result?.isError) return { kind: "paid" };
  const e = String(sc.error ?? "");
  if (code && LOCK_REFUSAL_CODES.has(code)) return { kind: "lockRefused", code };
  let m;
  // safe_x402_request returns its refusals as results (no code reaches the test): sorted by text; its texts are
  // the SDK's (safeFetch.ts onBlocked), the bridge's remote tool has its own for the same blocks.
  if ((m = /unresolved (?:signed )?attempt (\S+) /.exec(e))) return { kind: "unresolved", id: m[1] };
  if (/in flight when this call arrived and is no longer in the WAL/.test(e)) return { kind: "gone" };
  if (/while this call was waiting/.test(e)) return { kind: "settledTogether" };
  if (/automatic retry paused during cooldown/.test(e)) return { kind: "cooldown" };
  if (/\(RECONCILED_SETTLED\), response was lost/.test(e)) return { kind: "reconciledSettled" };
  if (/payment lock/i.test(e)) return { kind: "lockRefused", code: "WAL_LOCK_BUSY?" };
  if (/could not be read when this call started/.test(e)) return { kind: "lockRefused", code: "WAL_LOCK_BUSY?" };
  if (/payment WAL could not be read or written while this call checked it/.test(e)) return { kind: "lockRefused", code: "WAL_UNREADABLE?" };
  if (/No copy of the WAL was taken when this call started/.test(e)) return { kind: "lockRefused", code: "WAL_LOCK_BUSY?" };
  if (/no payment is signed until/.test(e)) return { kind: "orphanPause" };
  return { kind: "other", error: e.slice(0, 300) };
}

test(`P0-2 ${MODE}: ${PROCS} processes x ${KEYS} shared calls x ${ROUNDS} rounds, payee hold ${HOLD.join("-")} ms, late calls ${LATE} (${LATE_MS.join("-")} ms), kills ${KILL_RATE}, paths ${PATHS.join(",")}${TRACE ? ", lock trace on" : ""} -> no call signed twice`, { timeout: 30 * 60_000 }, async (t) => {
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
  const errCodeOf = new Map(); // `${inst}:${rpcId}` -> WalLockError.code of a refused call (stress-preload.mjs 6)
  let evScan = 0;
  const lockRefusedByCode = {}; // code -> count ("...?" = known by its text only)
  // Every attempt seen in the WAL (scanned after each round): where it came from and how it ended. A live
  // process ends its own attempt as SETTLED_CONFIRMED; an attempt that ends RECONCILED_* or stays unresolved
  // was left by a killed process ("leftover"), and was resolved by another process's RPC check. Since build-22 (23 §2)
  // an attempt that another call found settled first stays RECONCILED_SETTLED when its own success comes (a patch with
  // no state): `ownAnswered`, not counted as left without a kill, but its cooldown is checked like the others'. Kept here
  // once seen: a compaction folds the patches away.
  const seen = new Map(); // attemptId -> { round, killRound, digest, nonce, validBefore }
  const t0 = Date.now();
  let roundsEndAt = Infinity;

  const scanWal = (round, killedThisRound) => {
    const wal = replayWal(walPath);
    for (const [id, r] of wal) {
      if (!seen.has(id)) seen.set(id, { round, killRound: killedThisRound, digest: r.requestDigest, nonce: String(r.nonce).toLowerCase(), validBefore: Number(r.validBefore), createdAt: Date.parse(r.createdAtUtc), ownAnswered: false });
      if (r.ownAnswered) seen.get(id).ownAnswered = true;
    }
    return wal;
  };

  // 05z K8: with P02_TRACE=1, the lock holds and the judgements of every process, read after every round.
  // 05zzd (iv): the dumps are kept as read and joined per child process (inst, never by label: a child restarted
  // after a kill has the same label) once all rounds are done (viewTraces), so a hold that spans two dumps is one
  // hold. A killed child's events since its last dump are lost (it cannot answer); M4 (the fake chain's payment
  // count) covers what it did, not the lock evidence.
  const traced = { dumps: 0, lostDumps: 0, holds: [], judges: [], raw: [] };
  const collectTraces = async (list) => {
    if (!TRACE) return;
    const live = list.filter((p) => p && !p.dead);
    const dumps = await Promise.all(live.map((p) => p.dumpTrace()));
    dumps.forEach((d, i) => {
      if (!d) return void (traced.lostDumps += 1);
      traced.dumps += 1;
      traced.raw.push({ inst: live[i].inst, label: `${live[i].label}#${live[i].inst}`, self: d.inst, events: d.events });
    });
  };
  const viewTraces = () => {
    for (const { inst, view: v } of viewsByInstance(traced.raw)) {
      for (const h of v.holds) traced.holds.push({ ...h, inst });
      for (const j of v.judges) traced.judges.push({ ...j, by: inst });
    }
  };
  const allCalls = [];

  for (let i = 0; i < PROCS; i++) procs.push(await startReady(`P${i + 1}`, opts));
  await collectTraces(procs); // the start-up's events (kept: joined with the rounds' per process)

  for (let round = 1; round <= ROUNDS; round++) {
    st.round = round;
    for (let i = 0; i < PROCS; i++) if (procs[i].dead) procs[i] = await startReady(`P${i + 1}`, opts);
    const calls = [];
    for (const p of procs) {
      const keys = Array.from({ length: KEYS }, (_, k) => k).sort(() => rand() - 0.5);
      for (const k of keys) {
        // 05r: some calls arrive while others of the same key are being sent or settled.
        const late = rand() < LATE ? inRange(LATE_MS, rand()) : 0;
        if (late) counts.late += 1;
        const path = PATHS[k % PATHS.length];
        const c = { round, proc: p.label, inst: p.inst, key: k, path, late, rpcId: null };
        const go = () => {
          const r =
            path === "remote"
              ? p.call("stress_tool", { k })
              : p.call("safe_x402_request", { url: `https://${PAYEE_HOST}/paid?k=${k}`, method: "POST", body: { k }, skipOracleForMicroUsdBelow: path === "oracle" ? 0 : 1 });
          c.rpcId = p.lastId;
          return r;
        };
        c.res = late ? sleep(late).then(go) : go();
        calls.push(c);
      }
    }
    allCalls.push(...calls);
    counts.calls += calls.length;
    let killedThisRound = [];
    if (rand() < KILL_RATE) {
      const n = PROCS >= 6 && rand() < 0.3 ? 2 : 1;
      const victims = [...procs].sort(() => rand() - 0.5).slice(0, n);
      const delay = inRange(KILL_MS, rand());
      killedThisRound = victims.map((v) => v.label);
      kills.push({ round, victims: killedThisRound, delay });
      setTimeout(() => victims.forEach((v) => v.kill()), delay);
    }
    const results = await withTimeout(Promise.all(calls.map((c) => c.res)), 180_000, `round ${round}`);
    await Promise.all(procs.filter((p) => killedThisRound.includes(p.label)).map((p) => p.exited));
    await fakes.idle();
    await sleep(50);
    for (; evScan < events.length; evScan++) {
      const e = events[evScan];
      if (e.t === "callError") errCodeOf.set(`${e.inst}:${e.rpcId}`, e.code);
    }
    results.forEach((msg, i) => {
      const c = classify(msg, errCodeOf.get(`${calls[i].inst}:${calls[i].rpcId}`));
      counts[c.kind] += 1;
      if (c.kind === "lockRefused") lockRefusedByCode[c.code] = (lockRefusedByCode[c.code] ?? 0) + 1;
      if (c.kind === "other") others.push({ round, proc: calls[i].proc, key: calls[i].key, error: c.error });
    });
    scanWal(round, killedThisRound.length > 0);
    await collectTraces(procs);
  }
  roundsEndAt = Date.now();
  const roundsEndP = perfNow();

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
  await collectTraces([finalProc]);
  if (TRACE) viewTraces();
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
      ownAnswered: state === "RECONCILED_SETTLED" && s.ownAnswered,
      sent: Boolean(pay),
      recvAt: pay?.recvAt ?? null,
      key: pay?.key ?? keyOfDigest.get(s.digest) ?? null,
      resolvedAt,
      resolvedBy: resolvedAt === undefined ? null : resolvedAt <= roundsEndAt ? "a paid call" : "final status",
    });
  }
  const leftoversWithoutKill = [...leftovers.values()].filter((l) => !l.killRound && !l.ownAnswered).length;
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
  // The arrival copy of every call (stress-preload.mjs 5: the first WAL read issued inside the call, and what that
  // copy held), by `${inst}:${rpcId}`; the Oracle's own arrival inside safe_x402_request apart (stress-preload 8).
  const startOf = new Map(); // `${inst}:${rpcId}` -> { at, readStart, readDone, first, ok, settled: Set, inFlight: Set }
  const oracleArrivalOf = new Map(); // the same, for the Oracle's paid call of that tool call
  const stamp = (e) => {
    const k = `${e.inst}:${e.rpcId}`;
    if (!startOf.has(k)) startOf.set(k, {});
    return startOf.get(k);
  };
  const copyOf = (e) => ({ readStart: e.readStart, readDone: e.readDone, ok: e.ok !== false && Array.isArray(e.settledNoncesSeen), settled: new Set(e.settledNoncesSeen ?? []), reconciledAgeMs: new Map(e.reconciledNoncesSeen ?? []), inFlight: new Set(e.inFlightNoncesSeen ?? []) });
  for (const e of events) {
    if (e.t === "start" && e.at !== undefined) stamp(e).at = e.at; // before 05zx
    if (e.t === "startAt") stamp(e).at = e.at; // 05zx: taken after the "start" send, right before the call
    if (e.t === "arrivalRead" && e.sub === "oracle") oracleArrivalOf.set(`${e.inst}:${e.rpcId}`, { at: e.readStart, first: false, ...copyOf(e) });
    else if (e.t === "arrivalRead") Object.assign(stamp(e), { first: e.first === true, ...copyOf(e), ...(e.at !== undefined ? { at: e.at } : {}) });
  }
  const arrivalsReported = [...startOf.values()].filter((s) => s.readDone !== undefined).length + oracleArrivalOf.size;
  const callsByRoundKey = new Map();
  for (const c of allCalls) {
    const k = `${c.round}:${c.key}`;
    if (!callsByRoundKey.has(k)) callsByRoundKey.set(k, []);
    callsByRoundKey.get(k).push(c);
  }
  // The call a payment belongs to (an Oracle fee belongs to the tool call of the key it checked), and its arrival.
  const callOfPayment = (p) => (callsByRoundKey.get(`${p.round}:${p.callKey ?? p.key}`) ?? []).find((c) => c.proc === p.proc);
  const arrivalOfPayment = (p) => {
    const c = callOfPayment(p);
    if (!c || c.rpcId === null) return undefined;
    const k = `${c.inst}:${c.rpcId}`;
    return p.sub === "oracle" ? oracleArrivalOf.get(k) : startOf.get(k);
  };
  // The first write that made an attempt settled, in the hrtime clock (05zzk M1: one clock, the processes').
  const settledP = new Map();
  for (const e of events) if (e.t === "settled" && e.writeStartP !== undefined && !(settledP.get(e.attemptId)?.writeStartP <= e.writeStartP)) settledP.set(e.attemptId, e);
  const settleOfPayment = (p) => {
    const a = attemptOfNonce.get(p.nonce);
    return a ? settledP.get(a.id) : undefined;
  };
  // 26 A: p2, an Oracle fee, was signed after p1, an earlier fee for the same URL, was written SETTLED_CONFIRMED. By the
  // two processes' Date.now (20 ms of slack: they were up to 8.6 ms apart), and by hrtime: p2 reached the payee after
  // that write began. A write whose report was lost with a kill: the time the record itself holds.
  const oraclePairs = new Set();
  const oracleMayPayAgain = (p1, p2) => {
    if (p1.sub !== "oracle" || p2.sub !== "oracle") return false;
    const [a1, a2] = [attemptOfNonce.get(p1.nonce), attemptOfNonce.get(p2.nonce)];
    if (!a1 || !a2) return false;
    const w = settledP.get(a1.id);
    const r1 = walEnd.get(a1.id);
    if ((w ?? r1)?.state !== "SETTLED_CONFIRMED") return false;
    const ok = a2.createdAt >= (w ? w.writeStart : Date.parse(r1.updatedAtUtc)) - 20 && (!w || p2.recvAtP >= w.writeStartP);
    if (ok) oraclePairs.add(`${p1.nonce} ${p2.nonce}`);
    return ok;
  };
  const arrivalMode = arrivalsReported > 0 ? "reported arrival (hrtime)" : "402 answer (no arrival reported by this build)";
  // The key of every attempt seen in the WAL (by its payment, else by its request's).
  const keyOfNonce = new Map([...seen.values()].map((s) => [s.nonce, st.settled.get(s.nonce)?.key ?? keyOfDigest.get(s.digest)]));
  // 05zzk M1: calls whose arrival copy held an attempt of the same request in flight (its record written, its
  // settlement not): calls that arrived mid-send. Every one of them must end without a payment of its own.
  let midSend = 0;
  for (const c of allCalls) {
    if (c.rpcId === null) continue;
    const k = `${c.inst}:${c.rpcId}`;
    for (const [a, key] of [[startOf.get(k), c.key], [oracleArrivalOf.get(k), `o${c.key}`]]) {
      if (a?.inFlight && [...a.inFlight].some((n) => keyOfNonce.get(n) === key)) midSend += 1;
    }
  }
  // 1 (05r J1, 05zzk M1: kept, in one clock: the processes' hrtime, which the payee's receipt is taken in too):
  // the later call's arrival read was done before the earlier payment's first settled write began.
  let byLeftover = 0;
  let settledUnseen = 0;
  for (const pays of byRoundKey.values()) {
    pays.sort((a, b) => a.recvAtP - b.recvAtP);
    for (let j = 1; j < pays.length; j++) {
      const p2 = pays[j];
      const arr0 = arrivalOfPayment(p2);
      const arr = arr0?.readDone !== undefined && arr0.readDone <= p2.recvAtP ? arr0 : undefined;
      const u2 = st.unpaid.filter((u) => u.round === p2.round && u.proc === p2.proc && u.key === p2.key && u.atP <= p2.recvAtP).pop();
      const from = arr ? arr.readStart : u2?.atP; // when its view of the WAL may start
      const to = arr ? arr.readDone : u2?.atP; // when it is complete
      for (let i = 0; i < j; i++) {
        const p1 = pays[i];
        if (oracleMayPayAgain(p1, p2)) continue;
        const a1 = attemptOfNonce.get(p1.nonce);
        const s1 = a1 ? settledP.get(a1.id) : undefined;
        if (!s1) {
          // p1 never wrote SETTLED_CONFIRMED itself: a leftover of a killed process (judged by check 2), or a
          // write whose report was lost with a kill.
          if (a1 && leftovers.has(a1.id)) byLeftover += 1;
          else settledUnseen += 1;
          continue;
        }
        const pair = { round: p1.round, key: p1.key, first: p1, second: p2, arrival: arr ?? null, unpaidAtP: u2?.atP ?? null, settledWrite: s1 };
        if (from === undefined || to < s1.writeStartP) doubles.push(pair);
        else if (from < s1.writtenAtP) ambiguous.push(pair);
      }
    }
  }
  // 1c (05zzk M1/§3, no clock): two payments (distinct nonces) of the same round and key on the fake chain, where
  // neither call's arrival copy held the other's payment as settled: neither saw the other paid, so the two ran as
  // one call and it was paid twice. A payment whose call reported no arrival copy fails too (fail-closed).
  // 19 §4 (build-22): RECONCILED_SETTLED in the copy says "paid", not "its own call is over": the call must wait. It
  // counts as settled only once the cooldown had run out when the copy was read.
  const sawOver = (copy, nonce) => copy.settled.has(nonce) || copy.reconciledAgeMs.get(nonce) >= COOLDOWN_CHECK_MS;
  const copyCheck = { pairs: 0, sawOtherSettled: 0, doubles: [], noCopy: [] };
  for (const pays of byRoundKey.values()) {
    for (const p of pays) {
      const a = arrivalOfPayment(p);
      if (!a || !a.ok) copyCheck.noCopy.push({ round: p.round, key: p.key, proc: p.proc, sub: p.sub, nonce: p.nonce.slice(0, 12), arrival: a ? "read failed" : "none" });
    }
    for (let j = 1; j < pays.length; j++) {
      for (let i = 0; i < j; i++) {
        const [p1, p2] = [pays[i], pays[j]];
        if (p1.nonce === p2.nonce || oracleMayPayAgain(p1, p2)) continue;
        const [a1, a2] = [arrivalOfPayment(p1), arrivalOfPayment(p2)];
        if (!a1?.ok || !a2?.ok) continue; // counted in noCopy
        copyCheck.pairs += 1;
        if (sawOver(a2, p1.nonce) || sawOver(a1, p2.nonce)) copyCheck.sawOtherSettled += 1;
        else copyCheck.doubles.push({ round: p1.round, key: p1.key, first: { proc: p1.proc, sub: p1.sub, nonce: p1.nonce.slice(0, 12) }, second: { proc: p2.proc, sub: p2.sub, nonce: p2.nonce.slice(0, 12) }, firstCopy: { settled: a1.settled.size, inFlight: a1.inFlight.size, otherReconciledAgeMs: a1.reconciledAgeMs.get(p2.nonce) ?? null }, secondCopy: { settled: a2.settled.size, inFlight: a2.inFlight.size, otherReconciledAgeMs: a2.reconciledAgeMs.get(p1.nonce) ?? null } });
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

  // 5-7 (05z K8): judged by when each call STARTED (stress-preload.mjs 5), one clock for all processes. An Oracle
  // fee is a call of its own: its start is its arrival read.
  const startsReported = [...startOf.values()].filter((s) => s.at !== undefined).length;
  const callStart = (c) => (c && c.rpcId !== null ? startOf.get(`${c.inst}:${c.rpcId}`) : undefined);
  const startOfPayment = (p) => arrivalOfPayment(p);
  const sm = { startDoubles: [], startAmbiguous: [], startReadAfterSettle: 0, startLiteral: [], startGroupsOver1: [], maxPaidBeforeFirstSettle: 0, sameCallAtOnce: 0, sameCallAtOnceReadBefore: 0, groupsNoSettleSeen: 0, callsNoStart: 0 };
  // Where a call stood to a settle write w: "before" (started before it and read before it), "overlap" (started
  // before it, read while it was written), "readAfter" (started before it, read after it was synced), "after".
  const standing = (s, w) => {
    if (!(s.at < w.writeStartP)) return "after";
    if (s.readDone === undefined || s.readDone < w.writeStartP) return "before";
    if (s.readStart > w.writtenAtP) return "readAfter";
    return "overlap";
  };
  for (const [rk, pays] of byRoundKey) {
    const sorted = [...pays].sort((a, b) => a.recvAt - b.recvAt);
    const w1 = settleOfPayment(sorted[0]);
    const firstCall = callOfPayment(sorted[0]);
    if (!w1) sm.groupsNoSettleSeen += 1;
    else {
      // 7: other calls of the same round and key that started before the first payment was settled.
      for (const c of callsByRoundKey.get(rk) ?? []) {
        if (c === firstCall) continue;
        const s = callStart(c);
        if (!s || s.at === undefined) {
          if (c.rpcId !== null) sm.callsNoStart += 1;
          continue;
        }
        const where = standing(s, w1);
        if (where !== "after") sm.sameCallAtOnce += 1;
        if (where === "before") sm.sameCallAtOnceReadBefore += 1;
      }
      // 6: payments of calls that started (and read) before the first settle.
      const before = sorted.filter((p) => {
        const s = startOfPayment(p);
        return p === sorted[0] || (s?.at !== undefined && standing(s, w1) === "before" && !oracleMayPayAgain(sorted[0], p));
      });
      sm.maxPaidBeforeFirstSettle = Math.max(sm.maxPaidBeforeFirstSettle, before.length);
      if (before.length > 1) sm.startGroupsOver1.push({ roundKey: rk, payments: before.map((p) => ({ proc: p.proc, nonce: p.nonce.slice(0, 12) })) });
    }
    // 5: every later payment against every earlier one.
    for (let j = 1; j < sorted.length; j++) {
      const p2 = sorted[j];
      const s2 = startOfPayment(p2);
      for (let i = 0; i < j; i++) {
        const p1 = sorted[i];
        if (p1.nonce === p2.nonce || oracleMayPayAgain(p1, p2)) continue;
        const w = settleOfPayment(p1);
        if (!w || !s2 || s2.at === undefined) continue; // counted by check 1 / groupsNoSettleSeen / callsNoStart
        const where = standing(s2, w);
        const pair = { roundKey: rk, first: { proc: p1.proc, nonce: p1.nonce.slice(0, 12), settleWriteStart: w.writeStartP, settleWritten: w.writtenAtP, by: w.proc }, second: { proc: p2.proc, nonce: p2.nonce.slice(0, 12), start: s2.at, readStart: s2.readStart, readDone: s2.readDone } };
        if (where === "before") sm.startDoubles.push(pair);
        else if (where === "overlap") sm.startAmbiguous.push(pair);
        else if (where === "readAfter") sm.startReadAfterSettle += 1;
        // 05ze decision 2: each startLiteral item, with how far its first WAL read ended after the earlier
        // payment's settle write began (gapMs) and how long that read took (readMs). gapMs > readMs means the
        // read only began after the write had begun: more than one read's width, which fails the run.
        if (where !== "after") {
          const known = s2.readDone !== undefined && s2.readStart !== undefined;
          sm.startLiteral.push({
            kind: where,
            gapMs: known ? +(s2.readDone - w.writeStartP).toFixed(3) : null,
            readMs: known ? +(s2.readDone - s2.readStart).toFixed(3) : null,
            entryLagMs: known ? +(s2.readStart - s2.at).toFixed(3) : null,
            ...pair,
          });
        }
      }
    }
  }

  // 8 (05z K8): the lock itself, from the traces.
  // twoHoldersAtOnce: holds overlapping when a hold ends where its release marker's write was called (05zj A).
  // onReturn: the same with the end where that write returned (the measure up to CI 4), printed, not judged.
  const lockCheck = { twoHoldersAtOnce: [], onReturn: [], passOverKill0Exists: 0, passOverLive: [], passOverKilledHolder: 0, passOverNotEsrch: [] };
  if (TRACE) {
    const byInst = new Map();
    for (const h of traced.holds) {
      if (!byInst.has(h.inst)) byInst.set(h.inst, { holds: [] });
      byInst.get(h.inst).holds.push(h);
    }
    const insts = [...byInst.keys()];
    for (let a = 0; a < insts.length; a++) {
      for (let b = a + 1; b < insts.length; b++) {
        lockCheck.twoHoldersAtOnce.push(...overlaps(byInst.get(insts[a]), byInst.get(insts[b])));
        lockCheck.onReturn.push(...overlaps(byInst.get(insts[a]), byInst.get(insts[b]), "returned"));
      }
    }
    for (const j of traced.judges) {
      if (!/^PASSED OVER WITHOUT A MARKER/.test(j.verdict)) continue;
      // 05zzd (Gemini, printed only, not judged): every pass-over whose kill(pid, 0) did not say ESRCH (none seen
      // too), of a holder this test had not killed. The Linux /proc and Windows pipe checks that can rightly judge
      // a holder dead are not in the trace, so this may count right judgements.
      if (j.kill !== "ESRCH") {
        const h = children.filter((c) => c.pid === j.pid && c.startedAt <= j.t).pop();
        const goneAt = h ? Math.min(h.killAt ?? Infinity, h.exitAt ?? Infinity) : Infinity;
        if (!(goneAt <= j.t)) lockCheck.passOverNotEsrch.push({ ...j, holder: h ? `${h.label}#${h.inst}` : "not a child of this test" });
      }
      if (j.kill !== "exists") continue;
      lockCheck.passOverKill0Exists += 1;
      // The holder: the child with that pid started before the judgement (pids can be reused).
      const holder = children.filter((c) => c.pid === j.pid && c.startedAt <= j.t).pop();
      const gone = holder ? Math.min(holder.killAt ?? Infinity, holder.exitAt ?? Infinity) : Infinity;
      if (gone <= j.t) lockCheck.passOverKilledHolder += 1;
      else lockCheck.passOverLive.push({ ...j, holder: holder ? `${holder.label}#${holder.inst}` : "not a child of this test", by: j.by });
    }
  }
  const traceInstancesKilled = children.filter((c) => c.killAt !== null && c.killAt < roundsEndP).length;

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
    arrivalsReported,
    settledWritesReported: settledP.size,
    copyPairs: copyCheck.pairs,
    copySawOtherSettled: copyCheck.sawOtherSettled,
    copyDoubles: copyCheck.doubles.length,
    copyMissing: copyCheck.noCopy.length,
    paths: PATHS.join(","),
    paymentsBySub: st.paid.reduce((a, p) => ((a[p.sub] = (a[p.sub] ?? 0) + 1), a), {}),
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
  const P = (s) => console.log(`P02STRESS ${s}`);
  P(`mode=${MODE} procs=${PROCS} keys=${KEYS} rounds=${ROUNDS} seed=${SEED} hold=${HOLD.join("-")}ms late=${LATE}@${LATE_MS.join("-")}ms kill=${KILL_RATE}@${KILL_MS.join("-")}ms preloadDelays=${DELAYS ? 1 : 0} trace=${TRACE ? 1 : 0} paths=${PATHS.join(",")} seconds=${summary.seconds}`);
  P(`calls=${counts.calls} payments=${st.paid.length} paid=${counts.paid} killed=${counts.killed} killRounds=${kills.length} processesKilled=${summary.processesKilled} outcomes=${JSON.stringify(counts)}`);
  P(`by arrival copy (05zzk M1, check 1c, no clock): copyDoubles=${copyCheck.doubles.length} copyMissing=${copyCheck.noCopy.length} pairs=${copyCheck.pairs} sawOtherSettled=${copyCheck.sawOtherSettled} oraclePaidAgain=${oraclePairs.size} paths=${PATHS.join(",")} paymentsBySub=${JSON.stringify(summary.paymentsBySub)}`);
  P(`by arrival (05r, check 1, hrtime since 05zzk M1): doubles=${doubles.length} ambiguous=${ambiguous.length} doubleCheckBy="${arrivalMode}" arrivalsReported=${arrivalsReported} arrivalsMidSend=${midSend} laterPaymentsOverLeftover=${byLeftover} laterPaymentsOverUnreportedSettle=${settledUnseen}`);
  // 05zzy: what a leftover of a round without a kill was (printed; check 3 judges the count).
  for (const [id, l] of [...leftovers].filter(([, x]) => !x.killRound && !x.ownAnswered).slice(0, 5)) {
    P(`LEFTOVER-WITHOUT-KILL ${JSON.stringify({ id, round: l.round, state: l.state, sent: l.sent, key: l.key, createdAt: l.createdAt, recvAt: l.recvAt, resolvedAt: l.resolvedAt, resolvedBy: l.resolvedBy, roundsEndAt })}`);
  }
  for (const d of copyCheck.doubles.slice(0, 5)) P(`COPY-DOUBLE ${JSON.stringify(d)}`);
  for (const d of copyCheck.noCopy.slice(0, 5)) P(`COPY-MISSING ${JSON.stringify(d)}`);
  // startLiteral: every later payment whose call started before the earlier payment's settled write began, however
  // its first read stood to that write (= startDoubles + startAmbiguous + startReadAfterSettle). Printed, not judged.
  P(`by start (05z K8): startDoubles=${sm.startDoubles.length} startLiteral=${sm.startDoubles.length + sm.startAmbiguous.length + sm.startReadAfterSettle} startGroupsOver1=${sm.startGroupsOver1.length} maxPaidBeforeFirstSettle=${sm.maxPaidBeforeFirstSettle} startAmbiguous=${sm.startAmbiguous.length} startReadAfterSettle=${sm.startReadAfterSettle} startsReported=${startsReported} callsNoStart=${sm.callsNoStart} groupsNoSettleSeen=${sm.groupsNoSettleSeen}`);
  P(`same call at once: sameCallAtOnce=${sm.sameCallAtOnce} (of which read before the settle: ${sm.sameCallAtOnceReadBefore}) over ${byRoundKey.size} paid round-keys`);
  P(`crash/leftovers: crashRetryDoubles=${crashRetryDoubles.length} leftovers=${leftovers.size} leftoversWithoutKill=${leftoversWithoutKill} reconciledThenOwnAnswer=${[...leftovers.values()].filter((l) => l.ownAnswered).length} wrongResolution=${wrongResolution.length} unresolvedAtEnd=${unresolvedEnd.length} otherErrors=${counts.other}`);
  // 05zzd: how often the arrival read failed (each one refused its call, WAL_LOCK_BUSY; on Windows an AV or another
  // reader holding the WAL would show here), and the refusals by code. Printed, not judged.
  const arrivalFails = events.filter((e) => e.t === "arrivalReadFailed");
  const arrivalFailCodes = {};
  for (const e of arrivalFails) arrivalFailCodes[e.code ?? "none"] = (arrivalFailCodes[e.code ?? "none"] ?? 0) + 1;
  const refusalLine = `refusals (05zzd, printed only): lockRefused=${counts.lockRefused} byCode=${JSON.stringify(lockRefusedByCode)} wal_arrival_read_failed=${arrivalFails.length} arrivalFailByCode=${JSON.stringify(arrivalFailCodes)}`;
  P(refusalLine);
  // 05zzp P11: how big the WAL is at the end, and how often a compaction could not rename its file into place (on
  // Windows a reader or an AV holding the WAL; stress-preload.mjs 9, a lower bound). Counted only, no pass or fail.
  const walText = existsSync(walPath) ? readFileSync(walPath, "utf8") : "";
  P(`WAL at the end (05zzp P11, counted only): bytes=${Buffer.byteLength(walText, "utf8")} lines=${walText.split("\n").filter((l) => l.trim() !== "").length} wal_compact_rename_failed=${events.filter((e) => e.t === "diag" && e.event === "wal_compact_rename_failed").length} (lower bound: polled in each process)`);
  // 15 (build-21) 3: writes after a send that failed (the lock held past the wait): each leaves an unresolved record in a
  // round without a kill (p02Store.test.ts n2b). Printed only, no pass or fail.
  const updateFails = {};
  for (const e of events) if (e.t === "diag" && e.event.startsWith("wal_update_")) updateFails[e.event] = (updateFails[e.event] ?? 0) + 1;
  P(`WAL writes after a send that failed (15 build-21, printed only): ${JSON.stringify(updateFails)} (lower bound: polled in each process)`);
  if (TRACE) P(`lock trace (05zj A): twoHoldersAtOnce=${lockCheck.twoHoldersAtOnce.length} workAfterRelease=${traced.holds.filter((h) => h.workAfterRelease).length} workAfter=${lockCheck.twoHoldersAtOnce.filter((o) => o.workAfter).length} onReturn=${lockCheck.onReturn.length} onReturnWorkAfter=${lockCheck.onReturn.filter((o) => o.workAfter).length} onReturnMs=${JSON.stringify(lockCheck.onReturn.slice(0, 20).map((o) => o.overlapMs))} basis=${JSON.stringify([...lockCheck.twoHoldersAtOnce, ...lockCheck.onReturn].slice(0, 20).map((o) => o.second.basis?.split(" ")[0] ?? null))} (basis: how the later holder judged the ticket below before placing; "released" = the marker was on disk first; hold end = release marker write called, or the holder's last WAL write or lockOut if later (workAfterRelease); onReturn = that write returned, printed only)`);
  if (TRACE) P(`lock trace: twoHoldersAtOnce=${lockCheck.twoHoldersAtOnce.length} passOverLive=${lockCheck.passOverLive.length} passOverNotEsrch=${lockCheck.passOverNotEsrch.length} (05zzd, printed only: not ESRCH, holder not killed; /proc and pipe checks are not traced) passOverKill0Exists=${lockCheck.passOverKill0Exists} passOverKilledHolder=${lockCheck.passOverKilledHolder} holds=${traced.holds.length} judgements=${traced.judges.length} dumps=${traced.dumps} lostDumps=${traced.lostDumps} traceInstancesKilled=${traceInstancesKilled}`);
  else P(`lock trace: off (set P02_TRACE=1)`);
  // 05ze decision 2: every startLiteral item is printed with its gap. 05zx: "gap wider than the read" no longer
  // fails the run (both outside reviews, 05zs/05zt: it demands entryLag 0); it is printed only.
  const literalWide = sm.startLiteral.filter((x) => x.gapMs === null || x.gapMs > x.readMs);
  // 05zx: the replacement yardstick, PRINTED ONLY (rule 2: a stop yardstick goes to the two outside reviews before
  // it decides anything; its limit is set after outside bundle 2): the largest entryLag of a startLiteral item,
  // how many are over ENTRY_LAG_LIMIT_MS, and how many have no entryLag measured.
  const litLags = sm.startLiteral.map((x) => x.entryLagMs).filter((v) => typeof v === "number");
  const litNoLag = sm.startLiteral.length - litLags.length;
  const litOverE = litLags.filter((v) => v > ENTRY_LAG_LIMIT_MS).length;
  P(`entryLag limit (05zx, printed only, not judged): limitMs=${ENTRY_LAG_LIMIT_MS} startLiteral=${sm.startLiteral.length} maxEntryLagMs=${litLags.length ? Math.max(...litLags) : "-"} overLimit=${litOverE} entryLagUnmeasured=${litNoLag}`);
  // 05zx: entryLag and read length over all calls with a start and a first read, first read of each process apart.
  const lagRows = [...startOf.values()].filter((s) => s.at !== undefined && s.readStart !== undefined && s.readDone !== undefined);
  const dist = (xs) => {
    if (!xs.length) return "n=0";
    const v = [...xs].sort((a, b) => a - b);
    const q = (p) => v[Math.min(v.length - 1, Math.ceil(p * v.length) - 1)].toFixed(3);
    return `n=${v.length} p50=${q(0.5)} p99=${q(0.99)} max=${v[v.length - 1].toFixed(3)}`;
  };
  const lagLines = [];
  for (const [name, rows] of [["warm", lagRows.filter((s) => !s.first)], ["firstOfProcess", lagRows.filter((s) => s.first)]]) {
    lagLines.push(`entryLag/read (05zx, ${name}): entryLagMs ${dist(rows.map((s) => s.readStart - s.at))} | readMs ${dist(rows.map((s) => s.readDone - s.readStart))}`);
    P(lagLines.at(-1));
  }
  P(`startLiteral (05ze decision 2): count=${sm.startLiteral.length} wide=${literalWide.length} gapsMs=${JSON.stringify(sm.startLiteral.map((x) => [x.kind, x.gapMs, x.readMs, x.entryLagMs]))} (each [kind, read end - settle write start, read length, read start - call start])`);
  for (const x of literalWide.slice(0, 5)) P(`START-LITERAL-WIDE ${JSON.stringify(x)}`);
  for (const d of sm.startDoubles.slice(0, 5)) P(`START-DOUBLE ${JSON.stringify(d)}`);
  for (const g of sm.startGroupsOver1.slice(0, 5)) P(`START-GROUP-OVER-1 ${JSON.stringify(g)}`);
  for (const d of sm.startAmbiguous.slice(0, 3)) P(`start-ambiguous ${JSON.stringify(d)}`);
  for (const o of lockCheck.twoHoldersAtOnce.slice(0, 5)) P(`TWO-HOLDERS ${JSON.stringify(o)}`);
  for (const j of lockCheck.passOverLive.slice(0, 5)) P(`PASS-OVER-LIVE ${JSON.stringify(j)}`);
  for (const d of doubles.slice(0, 5)) console.log(`  DOUBLE: ${JSON.stringify(d)}`);
  // 05zzd: with the lock trace on, what both processes did around a double (trace events in the hrtime clock; the
  // payee's times are moved to it by the settle write's two clocks), and the second call's own start and first read.
  if (TRACE) {
    for (const d of doubles.slice(0, 3)) {
      // 05zzk M1: every time here is in the one hrtime clock (the payee's receipt too).
      const lo = (d.unpaidAtP ?? d.second.recvAtP) - 400;
      const hi = d.second.recvAtP + 100;
      const c2 = callOfPayment(d.second);
      const s2 = callStart(c2);
      console.log(`  DOUBLE-EVIDENCE second call ${JSON.stringify({ call: c2 ? { proc: c2.proc, inst: c2.inst, rpcId: c2.rpcId, late: c2.late } : null, start: s2 ?? null, settleWriteP: [d.settledWrite.writeStartP, d.settledWrite.writtenAtP], unpaidAtP: d.unpaidAtP, paid1AtP: d.first.recvAtP, paid2AtP: d.second.recvAtP })}`);
      const rows = [];
      for (const r of traced.raw) for (const e of r.events) if (e.t >= lo && e.t <= hi) rows.push([e.t, r.label, e]);
      rows.sort((a, b) => a[0] - b[0]);
      for (const [t, label, e] of rows.slice(0, 200)) {
        const { t: _t, k, ...rest } = e;
        console.log(`  DOUBLE-EVIDENCE ${t.toFixed(3)} ${label} ${k} ${JSON.stringify(rest).slice(0, 300)}`);
      }
    }
  }
  for (const d of crashRetryDoubles.slice(0, 5)) console.log(`  CRASH-RETRY DOUBLE: ${JSON.stringify(d)}`);
  for (const w of wrongResolution.slice(0, 5)) console.log(`  WRONG RESOLUTION: ${JSON.stringify(w)}`);
  for (const o of others.slice(0, 5)) console.log(`  OTHER ERROR: ${JSON.stringify(o)}`);
  if (statusSc.walError) console.log(`  final status walError: ${statusSc.walError}`);

  // 05zj C: every check is judged and every failure printed (one failing check used to hide the ones after it, as
  // decision 2's literalWide hid the lock checks in CI 4); the test then fails on the list.
  const failed = [];
  const check = (ok, what) => {
    if (!ok) failed.push(what);
  };
  check(doubles.length === 0, `a call was signed twice in one round (doubles=${doubles.length})`);
  check(startsReported > 0, "no call start was reported (stress-preload.mjs 5): the start-time checks saw nothing");
  check(sm.startDoubles.length === 0, `a call that started before the first payment of its key was settled was signed too (startDoubles=${sm.startDoubles.length})`);
  check(sm.startGroupsOver1.length === 0, `more than one payment among calls that all started before the first settle (startGroupsOver1=${sm.startGroupsOver1.length})`);
  if (TRACE) {
    check(traced.holds.length > 0, "the lock trace shows no hold at all");
    check(lockCheck.twoHoldersAtOnce.length === 0, `two processes held the payment lock at once (twoHoldersAtOnce=${lockCheck.twoHoldersAtOnce.length})`);
    check(lockCheck.passOverLive.length === 0, `a live holder's ticket was passed over without its release marker (passOverLive=${lockCheck.passOverLive.length})`);
    check(traced.holds.every((h) => !h.workAfterRelease), `a holder wrote the WAL or was still in its locked function after its own release marker (workAfterRelease=${traced.holds.filter((h) => h.workAfterRelease).length})`);
  }
  check(crashRetryDoubles.length === 0, `a call was paid again over a settled payment of a killed process (crashRetryDoubles=${crashRetryDoubles.length})`);
  check(counts.other === 0, `an answer was neither a payment nor a known refusal (other=${counts.other})`);
  check(leftoversWithoutKill === 0, `an unresolved record was left in a round without a kill (${leftoversWithoutKill})`);
  check(unresolvedEnd.length === 0, `unresolved records remain after the final reconcile (${unresolvedEnd.length})`);
  check(statusSc.walError === undefined, `final status walError: ${statusSc.walError}`);
  check(wrongResolution.length === 0, `a leftover was reconciled to the wrong state (${wrongResolution.length})`);
  check(counts.paid > 0, "nothing was paid");
  if (KILL_RATE > 0 && ROUNDS >= 3) check(kills.length > 0, "no process was killed");
  // 05zzx E: a check of the run only at the stage that makes calls arrive mid-send (--delays 1). With natural timing
  // a run may see none by chance (macOS pair: 4 and 17 payments in 300 calls, CI 7); there it is printed, and the
  // workflow fails only if the sum over all its OS jobs is 0 (mid-send-total.mjs).
  const midSendJudged = MID_SEND_CHECK && LATE > 0 && ROUNDS >= 3 && arrivalsReported > 0;
  if (midSendJudged) check(midSend > 0, "no call's arrival copy held an attempt of its request in flight (no call arrived mid-send)");
  else P(`arrivalsMidSend=${midSend} arrivalsReported=${arrivalsReported} (05zzx E: printed only in this run${MID_SEND_CHECK ? "" : "; summed over the workflow's OS jobs"})`);
  if (process.env.P02_MIDSEND_OUT) {
    mkdirSync(dirname(process.env.P02_MIDSEND_OUT), { recursive: true });
    appendFileSync(
      process.env.P02_MIDSEND_OUT,
      `${JSON.stringify({ mode: MODE, seed: SEED, delays: DELAYS, judgedPerRun: midSendJudged, midSend, arrivalsReported, payments: st.paid.length, platform: process.platform, node: process.version })}\n`,
    );
  }
  // 05zzk M1/§3: the clock-free net.
  check(copyCheck.doubles.length === 0, `two payments of one call where neither call's arrival copy held the other as settled (copyDoubles=${copyCheck.doubles.length})`);
  check(copyCheck.noCopy.length === 0, `a payment on the chain whose call reported no arrival copy (copyMissing=${copyCheck.noCopy.length})`);
  for (const p of PATHS) check(st.paid.some((x) => x.sub === (p === "oracle" ? "oracle" : p)), `no payment on the ${p} path`);
  P(`failed checks: ${failed.length}${failed.length ? ` -> ${JSON.stringify(failed)}` : ""}`);
  // 05zm E: the key numbers as one GitHub ::notice (only on GitHub Actions); a failure adds one ::error at exit.
  notice(`stress-kill ${MODE} seed=${SEED}${TRACE ? " trace" : ""} ${failed.length ? "FAILED" : "passed"}`, [
    `paths=${PATHS.join(",")} copyDoubles=${copyCheck.doubles.length} copyMissing=${copyCheck.noCopy.length} copyPairs=${copyCheck.pairs} (05zzk M1, no clock)`,
    `calls=${counts.calls} payments=${st.paid.length} doubles=${doubles.length} crashRetryDoubles=${crashRetryDoubles.length} unresolvedAtEnd=${unresolvedEnd.length} otherErrors=${counts.other}`,
    `by start (05z K8): startDoubles=${sm.startDoubles.length} startLiteral=${sm.startLiteral.length} startGroupsOver1=${sm.startGroupsOver1.length} maxPaidBeforeFirstSettle=${sm.maxPaidBeforeFirstSettle} startsReported=${startsReported}`,
    TRACE
      ? `lock trace (05zj A): twoHoldersAtOnce=${lockCheck.twoHoldersAtOnce.length} workAfterRelease=${traced.holds.filter((h) => h.workAfterRelease).length} workAfter=${lockCheck.twoHoldersAtOnce.filter((o) => o.workAfter).length} onReturn=${lockCheck.onReturn.length} maxOnReturnMs=${Math.max(0, ...lockCheck.onReturn.map((o) => o.overlapMs))} passOverLive=${lockCheck.passOverLive.length} passOverNotEsrch=${lockCheck.passOverNotEsrch.length} (printed only) holds=${traced.holds.length} lostDumps=${traced.lostDumps}`
      : "lock trace: off",
    // 05zzd (v): the overlaps counted only when a hold ends where its marker's write returned (printed, not judged),
    // and how each later holder judged the ticket below its own (clock-free evidence of the order).
    ...(TRACE
      ? [
          `lock trace onReturn (05zzd v, printed only): onReturnMs=${JSON.stringify(lockCheck.onReturn.slice(0, 10).map((o) => o.overlapMs))} basis=${JSON.stringify([...lockCheck.twoHoldersAtOnce, ...lockCheck.onReturn].slice(0, 10).map((o) => o.second.basis ?? null))}`,
        ]
      : []),
    `startLiteral (05ze decision 2): count=${sm.startLiteral.length} wide=${literalWide.length} (printed only) maxEntryLagMs=${litLags.length ? Math.max(...litLags) : "-"} overLimit${ENTRY_LAG_LIMIT_MS}=${litOverE} entryLagUnmeasured=${litNoLag} items=${JSON.stringify(sm.startLiteral.slice(0, 5).map((x) => [x.kind, x.gapMs, x.readMs, x.entryLagMs]))}`,
    ...lagLines,
    refusalLine,
    `WAL writes after a send that failed (19 §4, printed only, lower bound): ${JSON.stringify(updateFails)}`,
    `failed checks: ${failed.length}`,
  ]);
  assert.deepEqual(failed, [], `failed checks: ${failed.join("; ")}`);
});
