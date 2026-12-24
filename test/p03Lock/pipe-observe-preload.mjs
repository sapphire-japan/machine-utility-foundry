// Preload for test/p03Lock/live-holder-takeover.repro.mjs (Windows). An observer, not an injection: it wraps
// net.connect for the SDK's liveness pipes (`\\.\pipe\foundry-x402-*`), passes every call on to the real connect
// unchanged, and only counts how each one ended ("connect", or the error's code such as ENOENT). So a run can say
// whether the real pipe of a living holder answered ENOENT at all during that run.
//   over IPC   {t: "p03-obs"} is answered with {t: "p03-obs", counts: {pid, total, connect, errors: {CODE: n}}}
//   P03_OBS_DIR (optional)   a folder; the process also keeps obs-<pid>.json there, rewritten about once a second and
//                            after every error
// Nothing is sent anywhere else.
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import net from "node:net";
import path from "node:path";

const dir = process.env.P03_OBS_DIR;
const counts = { pid: process.pid, total: 0, connect: 0, errors: {}, firstErrorAtMs: null };
let dirty = false;
const flush = () => {
  if (!dir || !dirty) return;
  dirty = false;
  try {
    fs.writeFileSync(path.join(dir, `obs-${process.pid}.json`), JSON.stringify(counts));
  } catch {
    // an observer never disturbs the run
  }
};

const originalConnect = net.connect;
net.connect = function (...args) {
  const sock = originalConnect.apply(this, args);
  const p = typeof args[0] === "string" ? args[0] : args[0]?.path;
  if (typeof p === "string" && p.startsWith("\\\\.\\pipe\\foundry-x402-")) {
    counts.total++;
    dirty = true;
    let seen = false;
    sock.once("connect", () => {
      if (seen) return;
      seen = true;
      counts.connect++;
      dirty = true;
    });
    sock.once("error", (err) => {
      if (seen) return;
      seen = true;
      const code = String(err?.code ?? "unknown");
      counts.errors[code] = (counts.errors[code] ?? 0) + 1;
      counts.firstErrorAtMs ??= Date.now();
      dirty = true;
      flush();
    });
  }
  return sock;
};
net.createConnection = net.connect;
syncBuiltinESMExports();
setInterval(flush, 1000).unref();
process.on("message", (m) => {
  if (m?.t === "p03-obs") process.send?.({ t: "p03-obs", counts });
});
