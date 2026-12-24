// P0-3 A, the heavy check: with the SDK's own lock code and NOTHING injected, is the lock of a living, responsive
// holder ever taken by someone else on this machine?
//
//   node test/p03Lock/live-holder-takeover.repro.mjs <dist dir with walLock.js> [--rounds 50] [--copies 128]
//        [--wait-ms 1500] [--load 16]
//
// One holder process takes the lock on a fresh WAL path and keeps it (its event loop stays free). One other process
// holds <copies> separate copies of the SDK's lock module (each copy has its own instanceId and its own pipe, as
// bundled copies of the SDK in one app have: the lock test (j2)); all copies ask for the same lock at once and wait
// <wait-ms>. The holder releases only after every copy has answered. So any copy that got the lock got it while a
// living holder held it. <load> more processes only burn CPU meanwhile (a busy PC).
//
// Why the defaults are this heavy: on Windows the lock asks a holder's pipe whether the holder lives, and the pipe of
// a LIVING holder answers ENOENT at times. On an ordinary 12-thread PC that answer was not seen with 8 CPU burners
// and 64 copies (0 of 91,409 probes), and it was seen with 16 and 128 (315 of 64,433 probes in 50 rounds); with
// those, foundry-x402 0.4.7 had a living holder's lock taken in 1 round of 50. The tests in
// test/p03LockLiveHolder.test.ts put that answer in the way on every run; this file is the check with the real pipe.
//
// Exit code 1 when any round had a living holder's lock taken, or the holder found at its end that it had lost the
// lock; 0 otherwise. The summary also says how the real pipe answered (pipe-observe-preload.mjs, which only counts).
// `realEnoentSeen: false` on Windows means this run never met the answer it is here for: a pass of such a run says
// less. (Linux and macOS do not use the pipe: the check runs there too, and the counts stay 0.)
//
// It takes a few minutes at the defaults and keeps every CPU busy meanwhile, and whether a broken lock is caught in
// one run is a matter of chance: it is a check to run before a release, not a test for every push.
// Nothing is paid, nothing is sent; the only files are lock folders under a fresh temp folder.
import { spawn } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const mode = process.argv[2];

if (mode === "waiters") {
  const [dist, copiesArg, warmDir] = process.argv.slice(3);
  const href = pathToFileURL(join(dist, "walLock.js")).href;
  const copies = [];
  for (let i = 0; i < Number(copiesArg); i++) copies.push(await import(`${href}?copy=${i}`));
  // Each copy reads its own identity and starts its pipe once, as a long-running process would have.
  for (const [i, m] of copies.entries()) await m.withWalLock(join(warmDir, `warm-${i}.jsonl`), async () => {}, { diskWaitMs: 0 });
  process.on("message", async (msg) => {
    if (!msg?.wal) return;
    const results = await Promise.all(
      copies.map(async (m) => {
        const t0 = Date.now();
        try {
          const r = await m.withWalLock(msg.wal, async (ctx) => ({ gen: ctx.gen, enteredAt: Date.now() }), { diskWaitMs: msg.waitMs });
          return { ok: true, ...r, ms: Date.now() - t0 };
        } catch (e) {
          return { ok: false, code: e?.code ?? String(e), ms: Date.now() - t0 };
        }
      }),
    );
    process.send({ done: true, results });
  });
  process.send({ ready: true, instanceIds: copies.length });
} else {
  const dist = process.argv[2];
  const num = (name, dflt) => (process.argv.includes(name) ? Number(process.argv[process.argv.indexOf(name) + 1]) : dflt);
  const rounds = num("--rounds", 50);
  const copies = num("--copies", 128);
  const waitMs = num("--wait-ms", 1500);
  const loadCount = num("--load", 16);
  if (!dist || dist.startsWith("--")) {
    throw new Error("usage: node live-holder-takeover.repro.mjs <dist dir with walLock.js> [--rounds n] [--copies n] [--wait-ms n] [--load n]");
  }
  const holderChild = join(HERE, "..", "walLock", "child.mjs"); // the lock tests' own child (IPC only)
  const observer = pathToFileURL(join(HERE, "pipe-observe-preload.mjs")).href;
  const work = mkdtempSync(join(tmpdir(), "p03-live-holder-"));
  const stop = (child) =>
    new Promise((res) => {
      if (child.exitCode !== null || child.signalCode !== null) return res();
      child.once("exit", () => res());
      child.kill("SIGKILL");
    });
  // The CPU burners end with this process also when it is killed from outside: each spins 200 ms at a time and
  // leaves when its IPC channel to this process closes (and after 30 minutes at the latest).
  const BURN =
    'const end=Date.now()+1800000;process.on("disconnect",()=>process.exit(0));' +
    "const spin=()=>{if(Date.now()>end)process.exit(0);const e=Date.now()+200;while(Date.now()<e){}setImmediate(spin)};spin()";
  const load = Array.from({ length: loadCount }, () => spawn(process.execPath, ["-e", BURN], { stdio: ["ignore", "ignore", "ignore", "ipc"] }));

  const holder = spawn(process.execPath, [holderChild, dist], { stdio: ["ignore", "inherit", "inherit", "ipc"] });
  const heldWaiters = new Map();
  const doneWaiters = new Map();
  let holderInfo = null;
  const holderReady = new Promise((res) => {
    holder.on("message", (m) => {
      if (m.t === "ready") {
        holderInfo = { pid: m.pid, instanceId: m.instanceId };
        res();
      } else if (m.t === "held") heldWaiters.get(m.id)?.(m);
      else if (m.t === "done") doneWaiters.get(m.id)?.(m);
    });
  });
  await holderReady;
  let seq = 0;
  const holderLock = (wal, extra) => {
    const id = `op${++seq}`;
    const held = new Promise((res) => heldWaiters.set(id, res));
    const done = new Promise((res) => doneWaiters.set(id, res));
    holder.send({ cmd: "run", id, op: "lock", wal, ...extra });
    return { id, held, done };
  };
  // warm-up, as the SDK's tests do: the holder reads its identity once
  await holderLock(join(work, "warm-holder.jsonl"), { diskWaitMs: 0 }).done;

  const waiters = spawn(process.execPath, ["--import", observer, process.argv[1], "waiters", dist, String(copies), work], {
    stdio: ["ignore", "inherit", "inherit", "ipc"],
  });
  await new Promise((res, rej) => {
    waiters.once("error", rej);
    waiters.on("message", (m) => m?.ready && res());
  });

  console.log(
    JSON.stringify({
      case: "setup",
      node: process.version,
      platform: process.platform,
      dist,
      rounds,
      copiesOfTheLockModuleInTheWaitingProcess: copies,
      waitMs,
      cpuBurningProcesses: loadCount,
      holderPid: holderInfo.pid,
    }),
  );
  let roundsWithTakeover = 0;
  let roundsHolderLost = 0;
  const allCodes = {};
  for (let r = 1; r <= rounds; r++) {
    const wal = join(mkdtempSync(join(work, `round${r}-`)), "wal.jsonl");
    const hold = holderLock(wal, { waitRelease: true });
    const h = await hold.held;
    const answered = new Promise((res) => {
      const on = (m) => {
        if (m?.done) {
          waiters.off("message", on);
          res(m.results);
        }
      };
      waiters.on("message", on);
    });
    waiters.send({ wal, waitMs });
    const results = await answered;
    // Only now is the holder told to release: it was alive and holding the whole time.
    holder.send({ cmd: "release", id: hold.id });
    const end = await hold.done;
    const got = results.filter((x) => x.ok);
    const codes = {};
    for (const x of results) {
      const k = x.ok ? "GOT_THE_LOCK" : x.code;
      codes[k] = (codes[k] ?? 0) + 1;
      allCodes[k] = (allCodes[k] ?? 0) + 1;
    }
    if (got.length) roundsWithTakeover++;
    if (end.stillHeld === false) roundsHolderLost++;
    console.log(
      JSON.stringify({
        round: r,
        holderGen: h.gen,
        waiters: codes,
        firstTakeoverAfterMs: got.length ? Math.min(...got.map((x) => x.enteredAt)) - h.startAt : null,
        gensTakenWhileTheHolderLived: got.map((x) => x.gen).sort((a, b) => a - b).slice(0, 6),
        holderStillHeldAtItsEnd: end.stillHeld,
      }),
    );
  }
  // how the real pipe answered the waiting process's probes (counted only; see pipe-observe-preload.mjs)
  const pipe = await Promise.race([
    new Promise((res) => {
      waiters.on("message", (m) => m?.t === "p03-obs" && res(m.counts));
      waiters.send({ t: "p03-obs" });
    }),
    new Promise((res) => setTimeout(() => res(null), 5000)),
  ]);
  const failed = roundsWithTakeover > 0 || roundsHolderLost > 0;
  console.log(
    JSON.stringify({
      case: "summary",
      rounds,
      roundsInWhichALivingHoldersLockWasTaken: roundsWithTakeover,
      roundsInWhichTheHolderFoundItHadLostTheLock: roundsHolderLost,
      waiterAnswers: allCodes,
      realPipeProbes: pipe ? { total: pipe.total, connect: pipe.connect, errors: pipe.errors } : "not counted",
      realEnoentSeen: pipe ? (pipe.errors?.ENOENT ?? 0) > 0 : null,
      verdict: failed ? "FAIL: a living holder's lock was taken" : "pass",
    }),
  );
  await Promise.all([stop(holder), stop(waiters), ...load.map(stop)]);
  process.exit(failed ? 1 : 0);
}
