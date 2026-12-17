// Preload for stress-kill.repro.mjs, loaded AFTER preload.mjs (which keeps every request on 127.0.0.1).
//  1. Tags each request to the test's own server with this process's label (header x-p02-proc), so the
//     test can tell which process made which call.
//  2. Holds about 1 in 3 signed payments for 400 ms before sending them. The attempt is already durable in
//     the WAL then, so a kill in that time leaves a record whose payment never left: the case a later RPC check
//     must resolve as not settled. Only WHEN changes, not what is sent.
//  3. (05r) Holds about 1 in 3 SETTLED_CONFIRMED writes for 500 ms: the payee has answered and the call has
//     taken its settlement time, but the WAL still says SIGNED_IN_FLIGHT (05q 1: a slow disk, or a wait for the
//     lock). Only WHEN changes, not what is written.
//  4. (05r) Tells the test (IPC) two moments it cannot see from outside:
//     - {t:"arrival", digest, readStart, readDone}: a paid call's first read of the WAL for its request, outside
//       the lock (the moment the call ARRIVED, 05r J1);
//     - {t:"settled", attemptId, state, writeStart, writtenAt}: when a patch that makes an attempt settled
//       (its own SETTLED_CONFIRMED, or RECONCILED_SETTLED by any process's RPC check) was written and synced.
//     With them a "double" is judged by what the call could see, not guessed from the server's times.
//  5. (05z K8) Tells the test when each paid tool call STARTED and when its first WAL read was done, in the
//     clock process.hrtime (ms; host-wide monotonic, comparable across processes on one host; 05zj A):
//     - {t:"start", rpcId, name, key} then {t:"startAt", rpcId, at}: FoundryLocalMcpBridge.handleRemoteFoundryToolCall
//       was entered; `at` is taken after the first send, right before the call (05zx) (the
//       call starts; 05z K3 takes the arrival copy right after this, before the unpaid request);
//     - {t:"arrivalRead", rpcId, at, readStart, readDone, first}: the first WAL readFile issued inside that call
//       (05zx: where readFile is issued; first = the process's first one).
//     The "settled" message also carries writeStartP / writtenAtP in the same clock.
//  6. (05zzd) {t:"callError", rpcId, code}: the code of what refused a paid tool call (WalLockError.code), and
//     {t:"arrivalReadFailed", rpcId, code}: its arrival read failed (wal_arrival_read_failed). Watched only.
//  P02_STRESS_DELAYS=0 turns the holds of 2 and 3 off (natural timing); anything else keeps them (default).
// Nothing is written to stdout.
import { AsyncLocalStorage } from "node:async_hooks";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const LOCAL = process.env.P02_LOCAL_ORIGIN;
const LABEL = process.env.P02_PROC_LABEL ?? "?";
const WAL = process.env.FOUNDRY_WAL_PATH;
const DIST = process.env.P02_DIST;
const DELAYS = process.env.P02_STRESS_DELAYS !== "0";
const inner = globalThis.fetch;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
// 05zj A: the host-wide monotonic clock (ms). performance.timeOrigin is fixed per process at start and was
// measured 5-11 ms apart between processes on one Windows host (04-build-12 1.3); hrtime is one clock for all.
const perfNow = () => Number(process.hrtime.bigint()) / 1e6;
const callCtx = new AsyncLocalStorage();
const realOf = (p) => {
  try {
    return fs.realpathSync.native(p);
  } catch {
    return p;
  }
};
const same = (a, b) => (process.platform === "win32" ? a.toLowerCase() === b.toLowerCase() : a === b);

globalThis.fetch = async (input, init) => {
  const href = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  if (LOCAL && new URL(href).origin === new URL(LOCAL).origin && !(input instanceof Request)) {
    const headers = new Headers(init?.headers);
    headers.set("x-p02-proc", LABEL);
    if (DELAYS && headers.has("payment-signature") && Math.random() < 1 / 3) await sleep(400);
    return inner(input, { ...init, headers });
  }
  return inner(input, init);
};

// 3 + 4b: the WAL append handle. A SETTLED_CONFIRMED patch line may wait before it is written; once synced,
// the test is told.
if (WAL) {
  const origOpen = fs.promises.open;
  fs.promises.open = async function patchedOpen(p, flags, mode) {
    const handle = await origOpen.call(this, p, flags, mode);
    // 05z K7: the SDK opens the WAL for append with numeric flags (O_APPEND, and O_NOFOLLOW where it exists).
    const forAppend = flags === "a" || (typeof flags === "number" && (flags & fs.constants.O_APPEND) !== 0);
    if (!forAppend || !same(realOf(String(p)), realOf(WAL))) return handle;
    let settled = null;
    const origWrite = handle.write.bind(handle);
    const origSync = handle.sync.bind(handle);
    handle.write = async (buf, ...rest) => {
      const text = typeof buf === "string" ? buf : Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength).toString("utf8");
      const m = /"op":"patch","attemptId":"([^"]+)","patch":\{[^}]*"state":"(SETTLED_CONFIRMED|RECONCILED_SETTLED)"/.exec(text);
      if (m && !settled) {
        if (DELAYS && m[2] === "SETTLED_CONFIRMED" && Math.random() < 1 / 3) await sleep(500);
        settled = { attemptId: m[1], state: m[2], writeStart: Date.now(), writeStartP: perfNow() };
      }
      return origWrite(buf, ...rest);
    };
    handle.sync = async () => {
      const r = await origSync();
      if (settled) process.send?.({ t: "settled", ...settled, writtenAt: Date.now(), writtenAtP: perfNow() });
      settled = null;
      return r;
    };
    return handle;
  };
  syncBuiltinESMExports();
}

// 4a: arrival. The same module instance the CLI uses (same file URL), so its store class is the one patched.
if (DIST) {
  const mod = await import(pathToFileURL(join(DIST, "walStore.js")).href);
  const proto = mod.FileWriteAheadPaymentStore?.prototype;
  if (proto && typeof proto.listAttemptsOfRequest === "function" && typeof proto.isPaymentLockHeld === "function") {
    const orig = proto.listAttemptsOfRequest;
    proto.listAttemptsOfRequest = async function (digest) {
      const outside = !(await this.isPaymentLockHeld());
      const readStart = Date.now();
      const out = await orig.call(this, digest);
      if (outside) process.send?.({ t: "arrival", digest, readStart, readDone: Date.now() });
      return out;
    };
  }
  // 5: the call's start, before anything of the SDK's runs for it. 05zx: `at` is taken after the IPC send of
  // "start" and right before the call, so the send is not in entryLag (04-build-12 2.2: p99 2.6 ms); it goes
  // to the test in "startAt", sent once the call's synchronous part has run (the arrival read is issued by then
  // where it has no await before it).
  const bridge = (await import(pathToFileURL(join(DIST, "mcpStdioBridge.js")).href)).FoundryLocalMcpBridge?.prototype;
  if (bridge && typeof bridge.handleRemoteFoundryToolCall === "function") {
    const origCall = bridge.handleRemoteFoundryToolCall;
    bridge.handleRemoteFoundryToolCall = function (id, name, args) {
      process.send?.({ t: "start", rpcId: id, name, key: args?.k });
      const ctx = { id, read: false, view: false, at: 0 };
      ctx.at = perfNow();
      const out = callCtx.run(ctx, () => origCall.call(this, id, name, args));
      process.send?.({ t: "startAt", rpcId: id, at: ctx.at });
      // 05zzd: what refused the call, by its code (WalLockError.code), so the test sorts refusals by code, not by
      // text. Only watches: `out` itself is returned unchanged.
      out.then(undefined, (err) => process.send?.({ t: "callError", rpcId: id, code: typeof err?.code === "string" ? err.code : null, name: err?.name ?? null }));
      return out;
    };
  }
  // 05zzd: a failed arrival read (readArrival -> walView, the first walView of the call; it refuses the call with
  // WAL_LOCK_BUSY and records wal_arrival_read_failed). Only watches: walView is called as before, with no await
  // added, and its promise is returned unchanged.
  if (proto && typeof proto.walView === "function") {
    const origView = proto.walView;
    proto.walView = function (...a) {
      const ctx = callCtx.getStore();
      const out = origView.apply(this, a);
      if (ctx && !ctx.view) {
        ctx.view = true;
        Promise.resolve(out).then(undefined, (err) => process.send?.({ t: "arrivalReadFailed", rpcId: ctx.id, code: typeof err?.code === "string" ? err.code : null }));
      }
      return out;
    };
  }
}

// 5: the first WAL read inside a call (the arrival copy: readArrival -> walView -> readFile of the WAL, outside the
// lock). 05zx: measured where fs.promises.readFile is ISSUED for the WAL, so the same moment is measured before
// and after the store reads without awaits first (05zx B1); the read runs in the call's async context, so the
// call it belongs to is known. `first`: the first such read of this process (just after it started: modules
// load then).
let arrivalReadsSeen = 0;
// Whether `p` is the WAL, with as little synchronous work as can be (the read is in flight meanwhile): the path as
// given first (the SDK reads it by its absolute path after B1), then the WAL's real path, found once it exists.
let walReal = null;
const isWal = (p) => {
  if (same(p, WAL)) return true;
  if (walReal === null && fs.existsSync(WAL)) walReal = realOf(WAL);
  return walReal !== null && same(realOf(p), walReal);
};
if (DIST && WAL) {
  const origReadFile = fs.promises.readFile;
  fs.promises.readFile = function (p, ...rest) {
    const ctx = callCtx.getStore();
    if (!ctx || ctx.read || typeof p !== "string") return origReadFile.call(this, p, ...rest);
    const readStart = perfNow();
    const out = origReadFile.call(this, p, ...rest);
    if (!isWal(p)) return out;
    ctx.read = true;
    const first = arrivalReadsSeen++ === 0;
    const tell = () => process.send?.({ t: "arrivalRead", rpcId: ctx.id, at: ctx.at, readStart, readDone: perfNow(), first });
    out.then(tell, tell);
    return out;
  };
  syncBuiltinESMExports();
}
