// Child process for test/walLock.test.ts. Talks to the parent over IPC only.
// argv[2] = directory holding the built walLock.js
import { rm } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { Worker } from "node:worker_threads";

const dist = process.argv[2];
const href = pathToFileURL(join(dist, "walLock.js")).href;
const mod = await import(href);
const waiters = new Map();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const send = (x) => process.send(x);

async function lockOp(m, lockMod = mod) {
  const t0 = Date.now();
  try {
    const r = await lockMod.withWalLock(
      m.wal,
      async (ctx) => {
        const startAt = Date.now();
        send({ t: "held", id: m.id, gen: ctx.gen, startAt });
        if (m.freezeMs) {
          const end = Date.now() + m.freezeMs;
          while (Date.now() < end) {
            /* block the event loop */
          }
        }
        if (m.holdMs) await sleep(m.holdMs);
        if (m.waitRelease) await new Promise((res) => waiters.set(m.id, res));
        let innerCode;
        if (m.reentrant) {
          try {
            await lockMod.withWalLock(m.wal, async () => {});
            innerCode = "NO_ERROR";
          } catch (e) {
            innerCode = e?.code ?? String(e);
          }
        }
        const stillHeld = await ctx.isHeld();
        if (m.throwInside) throw Object.assign(new Error("boom"), { code: "TEST_BOOM" });
        return { startAt, endAt: Date.now(), stillHeld, innerCode, gen: ctx.gen };
      },
      m.diskWaitMs === undefined ? undefined : { diskWaitMs: m.diskWaitMs },
    );
    return { ok: true, ms: Date.now() - t0, ...r };
  } catch (e) {
    return { ok: false, code: e?.code ?? String(e), ms: Date.now() - t0 };
  }
}

async function run(m) {
  if (m.op === "lock") return lockOp(m);
  if (m.op === "paths") return { ok: true, paths: await Promise.all(m.wals.map((w) => mod.resolveWalLockPaths(w))) };
  if (m.op === "parallel") {
    // Several lock calls in this one process at once (different spellings of the same WAL).
    const results = await Promise.all(m.calls.map((c, i) => lockOp({ ...c, id: `${m.id}:${i}` })));
    return { ok: true, results };
  }
  if (m.op === "secondCopy") {
    // A second copy of the module in the same process (different instanceId).
    const copy = await import(`${href}?copy=2`);
    const holder = lockOp({ id: `${m.id}:a`, wal: m.wal, holdMs: m.holdMs });
    await sleep(100);
    const other = await lockOp({ id: `${m.id}:b`, wal: m.wal, diskWaitMs: m.diskWaitMs }, copy);
    const first = await holder;
    return { ok: true, first, other, ids: [mod.getWalLockInstanceId(), copy.getWalLockInstanceId()] };
  }
  if (m.op === "workerHoldTerminate") {
    const code = `
      const { parentPort } = require("node:worker_threads");
      import(${JSON.stringify(href)}).then((m) => m.withWalLock(${JSON.stringify(m.wal)}, async () => {
        parentPort.postMessage("held");
        await new Promise(() => {});
      }));`;
    const w = new Worker(code, { eval: true });
    await new Promise((res) => w.on("message", (x) => x === "held" && res()));
    await w.terminate();
    return { ok: true };
  }
  if (m.op === "hasPipe") return { ok: true, hasPipe: mod.hasWalLockPipe() };
  if (m.op === "diag") {
    // The SDK's in-process diagnostics ring (what a refused call left behind).
    const diag = await import(pathToFileURL(join(dist, "diagnostics.js")).href);
    return { ok: true, events: diag.getRecentSdkDiagnostics() };
  }
  if (m.op === "rmdir") {
    await rm(m.path, { recursive: true, force: true });
    return { ok: true };
  }
  return { ok: false, code: "UNKNOWN_OP" };
}

process.on("message", (m) => {
  if (m.cmd === "release") {
    waiters.get(m.id)?.();
    return;
  }
  if (m.cmd === "exit") process.exit(0);
  if (m.cmd === "run") {
    run(m).then(
      (r) => send({ t: "done", id: m.id, ...r }),
      (e) => send({ t: "done", id: m.id, ok: false, code: e?.code ?? String(e) }),
    );
  }
});

send({ t: "ready", pid: process.pid, instanceId: mod.getWalLockInstanceId() });
