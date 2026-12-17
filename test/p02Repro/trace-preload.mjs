// Evidence preload for the P0-2 repro (05v). Loaded with `node --import` ONLY when the repro runs with
// P02_TRACE=1; without it nothing here is loaded and nothing changes. It never changes WHAT the SDK does (same
// arguments, results, errors and order); it adds only the small cost of recording, so steps take slightly
// longer. Every hook calls the original at once and records what was asked and answered, in memory. The
// repro asks for the record over IPC ({t:"trace-dump"}) between rounds; nothing is written to disk or stdout.
//
// Recorded (time = process.hrtime in ms: host-wide monotonic, comparable across processes on one host; 05zj A):
//  - list:     FileWriteAheadPaymentStore.listAttemptsOfRequest — inside or outside the payment lock (the one
//              outside is the call's arrival copy, 05r J1) and the records it returned (id, state, nonce).
//  - unres:    listUnresolved — the unresolved records it returned.
//  - lockReq / lockErr: withPaymentLock asked, refused.
//  - lockIn / lockOut: (05zzd) ANY hold of the lock entered and left (paid calls, patch writes and compaction alike;
//              hooked where walLock runs the locked function, once per hold). The generation held is the last
//              ticket this process placed before lockIn; lockOut comes before the release marker's write.
//  - dir:      readdir of the lock folder (tickets and release markers).
//  - ticket:   a ticket read (gen, writer instance, pid, lstart).
//  - place:    link / open wx of g-N (a ticket placed or not, with the error code).
//  - rel / unlink: release marker written, ticket or marker removed.
//  - kill0:    process.kill(pid, 0) and its result (exists / ESRCH / EPERM).
//  - exec:     a child process (macOS: /bin/ps, /usr/sbin/sysctl) with its output: a FRESH ps reading. A judge
//              that reads no ps after kill0 used the cached reading (or needed none).
//  - wal:      a WAL line written and synced (op, attemptId, state, requestDigest), or (05zzd) the WAL replaced by
//              compaction's rename (op "compact").
//  - http:     the unpaid request's 402 and the paid request sent (nonce), as this process saw them.
import { AsyncLocalStorage } from "node:async_hooks";
import cp from "node:child_process";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

// 05zj A: the host-wide monotonic clock (ms); see stress-kill.repro.mjs (performance.timeOrigin differs per process).
const now = () => Number(process.hrtime.bigint()) / 1e6;
const events = [];
const rec = (k, o) => events.push({ t: now(), k, ...o });
const short = (s, n = 8) => (s === undefined || s === null ? s : String(s).slice(0, n));
const isLockPath = (p) => /\.lock\.d([\\/]|$)/.test(String(p));
const base = (p) => String(p).split(/[\\/]/).pop();
const dirOf = (p) => String(p).slice(0, String(p).length - base(p).length - 1);
const records = (list) => (Array.isArray(list) ? list.map((r) => ({ id: short(r.attemptId), state: r.state, nonce: short(r.nonce, 12), digest: short(r.requestDigest, 12) })) : list);

// ---- the store (same module instance as the CLI: same file URL) ----
const DIST = process.env.P02_DIST;
let self = null; // this process's lock instance id (to tell its own tickets from the other's)
if (DIST) {
  try {
    self = (await import(pathToFileURL(join(DIST, "walLock.js")).href)).getWalLockInstanceId?.() ?? null;
  } catch {}
}
process.on("message", (m) => {
  if (m && m.t === "trace-dump") {
    process.send?.({ t: "trace", pid: process.pid, inst: short(self), events: events.splice(0) });
  }
});
if (DIST) {
  const mod = await import(pathToFileURL(join(DIST, "walStore.js")).href);
  const proto = mod.FileWriteAheadPaymentStore?.prototype;
  if (proto) {
    const origList = proto.listAttemptsOfRequest;
    if (origList) {
      proto.listAttemptsOfRequest = async function (digest) {
        const inLock = this.isPaymentLockHeld ? await this.isPaymentLockHeld() : null;
        const t0 = now();
        const out = await origList.call(this, digest);
        rec("list", { inLock, digest: short(digest, 12), t0, records: records(out) });
        return out;
      };
    }
    const origUnres = proto.listUnresolved;
    proto.listUnresolved = async function () {
      const t0 = now();
      try {
        const out = await origUnres.call(this);
        rec("unres", { t0, records: records(out) });
        return out;
      } catch (e) {
        rec("unres", { t0, error: String(e?.message ?? e).slice(0, 160) });
        throw e;
      }
    };
    // A paid call asks for the lock (lockReq) and may be refused (lockErr). Its lockIn / lockOut come from the hook
    // below, as for every other hold.
    const origLock = proto.withPaymentLock;
    proto.withPaymentLock = function (fn) {
      const id = Math.random().toString(16).slice(2, 8);
      rec("lockReq", { id });
      return origLock.call(this, fn).catch((e) => {
        rec("lockErr", { id, code: e?.code, msg: String(e?.message ?? e).slice(0, 160) });
        throw e;
      });
    };
  }
}

// 05zzd (i): lockIn / lockOut of EVERY hold (paid calls, patch writes, compaction), once each. walLock.withWalLock
// runs the locked function as `mods.als.run(nextHeld, () => fn(ctx))` once the lock is on disk, and releases it
// (releaseDisk) only after that returns. An ESM export cannot be replaced from outside, so the hook is on
// AsyncLocalStorage.prototype.run, for a store that is the lock's map (a Map whose new entry is a lock context:
// gen, realWalPath, assertHeld). lockIn is recorded before the function starts; lockOut when it has settled,
// before withWalLock goes on to releaseDisk (the release marker is written after lockOut).
{
  const origRun = AsyncLocalStorage.prototype.run;
  const lockCtxOf = (als, store) => {
    if (!(store instanceof Map)) return null;
    const before = als.getStore();
    for (const [key, ctx] of store) {
      if (before instanceof Map && before.get(key) === ctx) continue;
      if (ctx && typeof ctx === "object" && typeof ctx.gen === "number" && typeof ctx.assertHeld === "function" && "realWalPath" in ctx) return ctx;
    }
    return null;
  };
  AsyncLocalStorage.prototype.run = function (store, cb, ...args) {
    const ctx = lockCtxOf(this, store);
    if (!ctx) return origRun.call(this, store, cb, ...args);
    rec("lockIn", { gen: ctx.gen });
    let out;
    try {
      out = origRun.call(this, store, cb, ...args);
    } catch (e) {
      rec("lockOut", { gen: ctx.gen, threw: true });
      throw e;
    }
    if (!out || typeof out.then !== "function") {
      rec("lockOut", { gen: ctx.gen });
      return out;
    }
    return out.then(
      (v) => {
        rec("lockOut", { gen: ctx.gen });
        return v;
      },
      (e) => {
        rec("lockOut", { gen: ctx.gen, threw: true });
        throw e;
      },
    );
  };
}

// ---- fs/promises: the lock folder and the WAL ----
const P = fs.promises;
const wrap = (name, fn) => {
  const orig = P[name];
  P[name] = async function (...args) {
    return fn(orig.bind(this), ...args);
  };
};
wrap("readdir", async (orig, p, ...rest) => {
  const out = await orig(p, ...rest);
  if (isLockPath(p)) rec("dir", { names: out.map(String).filter((n) => /^g-\d+/.test(n)).sort() });
  return out;
});
wrap("readFile", async (orig, p, ...rest) => {
  try {
    const out = await orig(p, ...rest);
    if (isLockPath(p) && /^g-\d+$/.test(base(p))) {
      let t = null;
      try {
        t = JSON.parse(String(out));
      } catch {}
      rec("ticket", { name: base(p), inst: short(t?.instanceId), pid: t?.pid, lstart: t?.lstart, raw: t ? undefined : String(out).slice(0, 60) });
    }
    return out;
  } catch (e) {
    if (isLockPath(p) && /^g-\d+$/.test(base(p))) rec("ticket", { name: base(p), error: e?.code });
    throw e;
  }
});
wrap("link", async (orig, src, dst) => {
  try {
    const out = await orig(src, dst);
    if (isLockPath(dst)) rec("place", { how: "link", name: base(dst), ok: true, dir: dirOf(dst) });
    return out;
  } catch (e) {
    if (isLockPath(dst)) rec("place", { how: "link", name: base(dst), ok: false, code: e?.code });
    throw e;
  }
});
// 05zj A: "start" is taken before the marker's write is called. The marker cannot exist on disk before that, so
// no other process can pass over this ticket before it; and everything this process did in the lock (its WAL
// writes are awaited) was done before it. The event's own t (the write returned) can come after another
// process already saw the marker and placed the next ticket.
wrap("writeFile", async (orig, p, data, opts) => {
  const start = now();
  const out = await orig(p, data, opts);
  if (isLockPath(p) && /\.rel$/.test(base(p))) rec("rel", { name: base(p), start });
  return out;
});
wrap("unlink", async (orig, p) => {
  const out = await orig(p);
  if (isLockPath(p) && /^g-\d+/.test(base(p))) rec("unlink", { name: base(p) });
  return out;
});
const WAL = process.env.FOUNDRY_WAL_PATH;
// The WAL's names, worked out once (no file-system call per open inside the lock): the path given and its real
// path (the SDK opens the WAL by its real path: macOS /private/var..., Windows the long name).
const norm = (p) => (process.platform === "win32" ? String(p).toLowerCase() : String(p));
let walNames = null;
const isWal = (p) => {
  if (!WAL) return false;
  if (!walNames) {
    try {
      walNames = new Set([norm(WAL), norm(fs.realpathSync.native(WAL))]);
    } catch {
      return norm(p) === norm(WAL); // not created yet: try again next time
    }
  }
  return walNames.has(norm(p));
};
// 05zzd (ii): compaction replaces the WAL by a rename of its temp file onto it (inside the lock); it changes the WAL
// as a write does, so it is recorded as one (op "compact"), when the rename has returned.
wrap("rename", async (orig, src, dst) => {
  const out = await orig(src, dst);
  if (isWal(dst)) rec("wal", { op: "compact", from: base(src) });
  return out;
});
wrap("open", async (orig, p, flags, mode) => {
  let handle;
  try {
    handle = await orig(p, flags, mode);
  } catch (e) {
    if (isLockPath(p) && flags === "wx") rec("place", { how: "wx", name: base(p), ok: false, code: e?.code });
    throw e;
  }
  if (isLockPath(p) && flags === "wx") rec("place", { how: "wx", name: base(p), ok: true, dir: dirOf(p) });
  // 05z K7: the SDK opens the WAL for append with numeric flags (O_APPEND, and O_NOFOLLOW where it exists).
  const forAppend = flags === "a" || (typeof flags === "number" && (flags & fs.constants.O_APPEND) !== 0);
  if (forAppend && isWal(p)) {
    const origWrite = handle.write.bind(handle);
    const origSync = handle.sync.bind(handle);
    let pending = null;
    handle.write = async (buf, ...rest) => {
      const text = typeof buf === "string" ? buf : Buffer.from(buf.buffer, buf.byteOffset, buf.byteLength).toString("utf8");
      try {
        const e = JSON.parse(text.trim());
        pending = { op: e.op, id: short(e.attemptId ?? e.record?.attemptId), state: e.patch?.state ?? e.record?.state, digest: short(e.record?.requestDigest, 12), nonce: short(e.record?.nonce, 12) };
      } catch {
        pending = { op: "?", text: text.slice(0, 40) };
      }
      return origWrite(buf, ...rest);
    };
    handle.sync = async () => {
      const r = await origSync();
      if (pending) rec("wal", pending);
      pending = null;
      return r;
    };
  }
  return handle;
});

// ---- liveness checks ----
const origKill = process.kill.bind(process);
process.kill = function (pid, sig) {
  if (sig === 0) {
    try {
      const r = origKill(pid, 0);
      rec("kill0", { pid, result: "exists" });
      return r;
    } catch (e) {
      rec("kill0", { pid, result: e?.code ?? "error" });
      throw e;
    }
  }
  return origKill(pid, sig);
};
const origExecFile = cp.execFile;
cp.execFile = function (file, args, opts, cb) {
  const t0 = now();
  const callback = typeof opts === "function" ? opts : cb;
  const wrapped = (err, stdout, stderr) => {
    rec("exec", { file: base(file), args: Array.isArray(args) ? args.join(" ") : args, t0, ms: Math.round(now() - t0), err: err ? (err.code ?? err.signal ?? "error") : null, out: typeof stdout === "string" ? stdout.trim().slice(0, 120) : null });
    callback?.(err, stdout, stderr);
  };
  return typeof opts === "function" ? origExecFile.call(this, file, args, wrapped) : origExecFile.call(this, file, args, opts, wrapped);
};
syncBuiltinESMExports();

// ---- http as this process saw it ----
const innerFetch = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const h = new Headers(init?.headers);
  const sig = h.get("payment-signature");
  let nonce;
  if (sig) {
    try {
      nonce = short(JSON.parse(Buffer.from(sig, "base64").toString("utf8"))?.payload?.authorization?.nonce, 12);
    } catch {}
    rec("http", { what: "paid-send", nonce });
  }
  const res = await innerFetch(input, init);
  if (!sig && init?.method === "POST") {
    let tool;
    try {
      tool = JSON.parse(String(init.body))?.params?.name;
    } catch {}
    if (tool) rec("http", { what: "unpaid-answer", tool, status: res.status });
  }
  if (sig) rec("http", { what: "paid-answer", nonce, status: res.status });
  return res;
};
process.send?.({ t: "trace-ready" });
