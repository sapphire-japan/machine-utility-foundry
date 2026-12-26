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
//     - {t:"arrivalRead", rpcId, at, readStart, readDone, first, ok, settledNoncesSeen, reconciledNoncesSeen, inFlightNoncesSeen}: the
//       first WAL readFile issued inside that call (05zx: where readFile is issued; first = the process's first
//       one), and (05zzk M1) what the copy it returned held: the nonces of the attempts settled in it and of those
//       in flight (ok: false = the read failed, no copy). With sub: "oracle", the same for the Oracle's own paid
//       call inside safe_x402_request (8).
//     The "settled" message also carries writeStartP / writtenAtP in the same clock.
//  6. (05zzd) {t:"callError", rpcId, code}: the code of what refused a paid tool call (WalLockError.code), and
//     {t:"arrivalReadFailed", rpcId, code}: its arrival read failed (wal_arrival_read_failed). Watched only.
//  7. (05zzk §6) safe_x402_request's paid target https://payee.p02-stress.test/... passes its DNS check (a public
//     address) and is served by the test's 127.0.0.1 server under /payee/...; its calls are watched as in 5.
//  8. (05zzk M1) the Oracle's arrival copy (see 5, sub: "oracle").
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

// 7. (05zzk §6) safe_x402_request's paid target: https://payee.p02-stress.test/... resolves to a public address (its
// DNS check passes) and is served by the test's own 127.0.0.1 server under /payee/... No outside network.
const PAYEE_HOST = "payee.p02-stress.test";
if (LOCAL) {
  const dnsp = (await import("node:dns/promises")).default;
  const origLookup = dnsp.lookup;
  dnsp.lookup = async function (host, opts) {
    if (String(host).toLowerCase() === PAYEE_HOST) return opts?.all ? [{ address: "93.184.216.34", family: 4 }] : { address: "93.184.216.34", family: 4 };
    return origLookup.call(this, host, opts);
  };
  syncBuiltinESMExports();
}
// (relay 51; build-33) This preload stands in for DNS: the payee's name is served by the test's own 127.0.0.1 server.
// An answer that came through DNS names the address that was called (Response.url). The routed answer named
// 127.0.0.1 instead, and from build-33 the package takes an answer that names another address for one that came
// back through a redirect and does not pay it (PAYMENT_REQUIRED_AFTER_REDIRECT): the safe and oracle paths paid
// nothing. So the routed answer is given the address it was called by, without the fragment, as the runtime writes
// it. Nothing else of the answer changes, and no other answer is touched.
const asCalled = (res, calledAs) => (calledAs === null ? res : Object.defineProperty(res, "url", { value: calledAs, configurable: true }));
globalThis.fetch = async (input, init) => {
  let href = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
  let calledAs = null;
  if (LOCAL && !(input instanceof Request)) {
    const u = new URL(href);
    if (u.hostname === PAYEE_HOST) {
      const called = new URL(u.href);
      called.hash = "";
      calledAs = called.href;
      href = `${LOCAL}/payee${u.pathname}${u.search}`;
      input = href;
    } else if (u.origin === new URL(LOCAL).origin && u.pathname === "/v1/oracle/x402-counterparty" && !new Headers(init?.headers).has("payment-signature")) {
      // 8. (05zzk M1) the Oracle's own arrival copy: the last WAL read of the call issued before the Oracle's unpaid
      // request (executePaidOracleCall awaits its arrival read to a value, then asks the Oracle).
      const ctx = callCtx.getStore();
      if (ctx?.lastRead) ctx.lastRead.then((info) => process.send?.({ t: "arrivalRead", sub: "oracle", rpcId: ctx.id, at: info.readStart, ...info }));
    }
  }
  if (LOCAL && new URL(href).origin === new URL(LOCAL).origin && !(input instanceof Request)) {
    const headers = new Headers(init?.headers);
    headers.set("x-p02-proc", LABEL);
    if (DELAYS && headers.has("payment-signature") && Math.random() < 1 / 3) await sleep(400);
    return asCalled(await inner(input, { ...init, headers }), calledAs);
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
  // 05zzk §6: the MCP tool safe_x402_request (and the Oracle's paid call inside it), entered through
  // handleRpcMessage, which reaches handleSafeX402RequestTool with no await before it. The tool returns its
  // refusals as results (no callError); the test sorts them by their text.
  if (bridge && typeof bridge.handleRpcMessage === "function") {
    const origRpc = bridge.handleRpcMessage;
    bridge.handleRpcMessage = function (msg, ...rest) {
      if (msg?.method !== "tools/call" || msg?.params?.name !== "safe_x402_request") return origRpc.call(this, msg, ...rest);
      const id = msg.id;
      process.send?.({ t: "start", rpcId: id, name: "safe_x402_request", key: msg.params?.arguments?.body?.k });
      const ctx = { id, read: false, view: false, at: 0, lastRead: null };
      ctx.at = perfNow();
      const out = callCtx.run(ctx, () => origRpc.call(this, msg, ...rest));
      process.send?.({ t: "startAt", rpcId: id, at: ctx.at });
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
/**
 * 05zzk M1: the nonces (lower case) of the attempts settled (SETTLED_CONFIRMED) and in flight (SIGNED_IN_FLIGHT,
 * OUTCOME_UNKNOWN) in a WAL text, replayed as the store does (inserts, then patches by attemptId); a line that is
 * not JSON (cut by an append in progress) is skipped. 19 §4 (build-22): RECONCILED_SETTLED apart, as
 * [nonce, how long ago in ms at `nowMs`]: paid, but its own call may still be running.
 */
function noncesIn(text, nowMs) {
  const byId = new Map();
  for (const line of text.split(/\r?\n/)) {
    const s = line.trim();
    if (!s) continue;
    let e;
    try {
      e = JSON.parse(s);
    } catch {
      continue;
    }
    if (e?.op === "insert" && e.record?.attemptId) byId.set(e.record.attemptId, { ...e.record });
    else if (e?.op === "patch" && e.attemptId && byId.has(e.attemptId)) Object.assign(byId.get(e.attemptId), e.patch ?? {});
  }
  const settled = [];
  const reconciled = [];
  const inFlight = [];
  for (const r of byId.values()) {
    if (typeof r.nonce !== "string") continue;
    const n = r.nonce.toLowerCase();
    if (r.state === "SETTLED_CONFIRMED") settled.push(n);
    else if (r.state === "RECONCILED_SETTLED") reconciled.push([n, nowMs - Date.parse(r.updatedAtUtc)]);
    else if (r.state === "SIGNED_IN_FLIGHT" || r.state === "OUTCOME_UNKNOWN") inFlight.push(n);
  }
  return { settled, reconciled, inFlight };
}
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
    if (!ctx || typeof p !== "string") return origReadFile.call(this, p, ...rest);
    const readStart = perfNow();
    const readStartMs = Date.now(); // the clock updatedAtUtc is written in
    const out = origReadFile.call(this, p, ...rest);
    if (!isWal(p)) return out;
    // 05zzk M1/§3: what this copy held, from the very text the read returned (no clock): the nonces of the
    // attempts settled in it, and of those in flight. `ok: false` when the read failed (no copy); a WAL that is
    // not there yet is an empty copy (the store reads it so).
    // Only the raw text is kept here; it is parsed when (and if) it is reported, so a read inside the lock costs no
    // more than before.
    const raw = out.then(
      (data) => ({ text: typeof data === "string" ? data : Buffer.isBuffer(data) ? data.toString("utf8") : null, readDone: perfNow() }),
      (err) => ({ text: err?.code === "ENOENT" ? "" : null, readDone: perfNow() }),
    );
    const info = { then: (f) => raw.then(({ text, readDone }) => {
      const seen = text === null ? null : noncesIn(text, readStartMs);
      return f({ readStart, readDone, ok: seen !== null, settledNoncesSeen: seen?.settled ?? [], reconciledNoncesSeen: seen?.reconciled ?? [], inFlightNoncesSeen: seen?.inFlight ?? [] });
    }) };
    ctx.lastRead = info; // every WAL read of the call; the Oracle's arrival is the last one before its request (8)
    if (ctx.read) return out;
    ctx.read = true;
    const first = arrivalReadsSeen++ === 0;
    info.then((i) => process.send?.({ t: "arrivalRead", rpcId: ctx.id, at: ctx.at, first, ...i }));
    return out;
  };
  syncBuiltinESMExports();
}

// 9. (05zzp P11; 15 build-21) {t:"diag", event} for each SDK diagnostic wal_compact_rename_failed and each
//    wal_update_*_failed (what a paid call could not write into the WAL after its send) of this process. The SDK
//    keeps only its last 64 diagnostics and offers no listener, so they are polled (every 100 ms): a count from these
//    is a lower bound (a killed process sends nothing of its last 100 ms). Watched only.
if (DIST) {
  const diag = await import(pathToFileURL(join(DIST, "diagnostics.js")).href);
  const keyOf = (d) => `${d.event}|${d.timestampUtc}|${d.exceptionType}`;
  let lastKey = null;
  setInterval(() => {
    const list = diag.getRecentSdkDiagnostics();
    const from = lastKey === null ? 0 : list.map(keyOf).lastIndexOf(lastKey) + 1;
    for (const d of list.slice(from)) if (d.event === "wal_compact_rename_failed" || /^wal_update_\w+_failed$/.test(d.event)) process.send?.({ t: "diag", event: d.event });
    if (list.length > 0) lastKey = keyOf(list[list.length - 1]);
  }, 100).unref();
}
