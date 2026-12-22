// P0-2: the lock after the wall clock moves (03-design 8, "OS"). Run on a CI runner, never on a person's PC:
// the workflow moves the runner's clock between the two phases.
//   node clock-check.mjs <builtSdkDir> <stateDir> prepare
//   (move the clock by <shiftSec>)
//   node clock-check.mjs <builtSdkDir> <stateDir> check <shiftSec>
// prepare: a LIVE holder (keeps running) and a DEAD holder (killed while holding) on two WALs.
// check:   - the clock really moved by about <shiftSec> (0 = not moved, for a dry run);
//          - the live holder is never passed over (BUSY, or on Windows possibly UNVERIFIABLE);
//          - Linux/macOS: kernelId is the same as before, and the dead holder is recognised as dead (taken over);
//          - Windows: kernelId is estimated from the clock, so after a move the dead holder may only be
//            "unverifiable" (stops until a person clears it). Taking over is also fine. Printed either way.
// Prints one JSON line. Exit 1 if an expectation fails. No network.
import { spawn } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const HOLD = join(HERE, "hold.mjs");
const [dist, dir, phase, shiftArg = "0"] = process.argv.slice(2);
if (!dist || !dir || !["prepare", "check"].includes(phase)) {
  console.error("usage: clock-check.mjs <builtSdkDir> <stateDir> prepare|check [shiftSec]");
  process.exit(2);
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const wal = (name) => join(dir, `${name}.jsonl`);
const STATE = join(dir, "state.json");
const DIGEST = "clock-check-digest";
/** A payment attempt record of DIGEST (shape as the SDK writes it). */
function record(id) {
  const now = new Date().toISOString();
  return {
    attemptId: id,
    requestDigest: DIGEST,
    targetUrl: "https://api.example.test/paid",
    method: "POST",
    authorizer: `0x${"12".repeat(20)}`,
    payTo: `0x${"11".repeat(20)}`,
    asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    amountAtomic: "2000",
    nonce: `0x${"ab".repeat(32)}`,
    validBefore: String(Math.floor(Date.now() / 1000) + 300),
    state: "SIGNED_IN_FLIGHT",
    createdAtUtc: now,
    updatedAtUtc: now,
  };
}

function latestTicket(walPath) {
  const lockDir = `${walPath}.lock.d`;
  const gens = readdirSync(lockDir)
    .map((n) => /^g-(\d+)$/.exec(n))
    .filter(Boolean)
    .map((m) => Number(m[1]));
  if (gens.length === 0) return null;
  return JSON.parse(readFileSync(join(lockDir, `g-${Math.max(...gens)}`), "utf8"));
}

/** Starts a process that holds the lock of `walPath` forever; resolves when it holds it. */
async function startHolder(walPath, { detached = false } = {}) {
  const heldFile = `${walPath}.held`;
  const child = spawn(process.execPath, [HOLD, dist, walPath, heldFile], { detached, stdio: "ignore" });
  if (detached) child.unref();
  for (let i = 0; i < 600 && !existsSync(heldFile); i++) await sleep(100);
  if (!existsSync(heldFile)) throw new Error(`holder of ${walPath} did not take the lock`);
  return child;
}

async function tryLock(lockMod, walPath, diskWaitMs) {
  try {
    await lockMod.withWalLock(walPath, async () => {}, { diskWaitMs });
    return "ACQUIRED";
  } catch (e) {
    return e?.code ?? String(e);
  }
}

if (phase === "prepare") {
  mkdirSync(dir, { recursive: true });
  const live = await startHolder(wal("live"), { detached: true });
  const dead = await startHolder(wal("dead"));
  if (dead.exitCode !== null || live.exitCode !== null) throw new Error("a holder exited by itself");
  const exited = new Promise((r) => dead.once("exit", r));
  dead.kill("SIGKILL");
  await exited;
  // 05z K2: a paid call arrives (its view of the WAL is kept), then another process pays the same request and
  // settles it, all before the clock moves.
  const store = new (await import(pathToFileURL(join(dist, "index.js")).href)).FileWriteAheadPaymentStore(wal("compact"));
  const arrival = await store.walView();
  await store.recordSignedInFlight(record("paid-before-move"));
  await store.updateAttemptState("paid-before-move", { state: "SETTLED_CONFIRMED", updatedAtUtc: new Date().toISOString() });
  const state = { platform: process.platform, nowMs: Date.now(), livePid: live.pid, liveTicket: latestTicket(wal("live")), deadTicket: latestTicket(wal("dead")), arrival };
  writeFileSync(STATE, JSON.stringify(state));
  console.log(JSON.stringify({ phase, ...state }));
  process.exit(0);
}

// check
const shiftSec = Number(shiftArg);
const state = JSON.parse(readFileSync(STATE, "utf8"));
const lockMod = await import(pathToFileURL(join(dist, "walLock.js")).href);
const out = { phase, platform: process.platform, shiftSec, failures: [] };
const fail = (msg) => out.failures.push(msg);
try {
  out.clockMovedSec = Math.round((Date.now() - state.nowMs) / 1000);
  if (shiftSec !== 0 && Math.abs(out.clockMovedSec - shiftSec) > Math.max(600, Math.abs(shiftSec) * 0.25)) {
    fail(`the clock did not move by about ${shiftSec} s (moved ${out.clockMovedSec} s)`);
  }

  // This process's identity after the move, as written in a fresh ticket.
  const probe = await startHolder(wal("probe"));
  const now = latestTicket(wal("probe"));
  probe.kill("SIGKILL");
  out.kernelIdBefore = state.liveTicket?.kernelId ?? null;
  out.kernelIdAfter = now?.kernelId ?? null;
  if (process.platform === "win32") {
    out.bootSecBefore = state.liveTicket?.bootSec ?? null;
    out.bootSecAfter = now?.bootSec ?? null;
  } else if (!out.kernelIdBefore || out.kernelIdBefore !== out.kernelIdAfter) {
    fail(`kernelId changed or missing: ${out.kernelIdBefore} -> ${out.kernelIdAfter}`);
  }

  out.live = await tryLock(lockMod, wal("live"), 1500);
  const liveOk = process.platform === "win32" ? ["WAL_LOCK_BUSY", "WAL_LOCK_HOLDER_UNVERIFIABLE"] : ["WAL_LOCK_BUSY"];
  if (!liveOk.includes(out.live)) fail(`a LIVE holder was not respected: ${out.live}`);

  out.dead = await tryLock(lockMod, wal("dead"), 3000);
  const deadOk = process.platform === "win32" ? ["ACQUIRED", "WAL_LOCK_HOLDER_UNVERIFIABLE"] : ["ACQUIRED"];
  if (!deadOk.includes(out.dead)) fail(`the DEAD holder: ${out.dead}`);

  // 05z K2: the record settled before the move is 2 h old by the clock now. The first compaction must keep it
  // (added since the last compaction), and the call that arrived before it was paid must not sign. After two
  // more compactions it may be gone; that call must then be refused, never signed.
  const { FileWriteAheadPaymentStore } = await import(pathToFileURL(join(dist, "index.js")).href);
  const { runGuardedPaidSection } = await import(pathToFileURL(join(dist, "paidSection.js")).href);
  const { createKeyedMutex } = await import(pathToFileURL(join(dist, "walStore.js")).href);
  const store = new FileWriteAheadPaymentStore(wal("compact"));
  const ids = async () => (await store.walView()).records.map((r) => r.attemptId);
  const section = () =>
    runGuardedPaidSection({
      store,
      digestMutex: createKeyedMutex(),
      requestDigest: DIGEST,
      settledRetryCooldownMs: 0,
      arrival: { atMs: Date.now(), kind: "view", view: state.arrival }, // 05zzk §2: the arrival copy is a value of three states
      localCooldownGet: () => null,
      localCooldownSet: () => {},
      reconcile: () => null,
      onBlocked: (b) => `BLOCKED_${b.kind}`,
      signAndRecord: async () => "SIGNED",
    }).catch((e) => e?.code ?? String(e));
  await store.compact();
  out.compactKept = (await ids()).includes("paid-before-move");
  if (!out.compactKept) fail("the first compaction after +2 h dropped a record added since the last compaction");
  out.callAfterOneCompaction = await section();
  if (out.callAfterOneCompaction !== "BLOCKED_settledTogether") fail(`after one compaction: ${out.callAfterOneCompaction}`);
  await store.compact();
  await store.compact();
  out.compactDroppedLater = !(await ids()).includes("paid-before-move");
  out.callAfterThreeCompactions = await section();
  if (out.callAfterThreeCompactions === "SIGNED") fail("after three compactions the call that arrived before the payment signed");
} finally {
  try {
    process.kill(state.livePid, "SIGKILL");
  } catch {}
}
console.log(JSON.stringify(out));
process.exit(out.failures.length ? 1 : 0);
