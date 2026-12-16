// Preload for test (j5) in test/p02Design8.test.ts (Windows). Wraps net.createServer for the SDK's liveness
// pipe (`\\.\pipe\foundry-x402-*`) only, without touching the SDK:
//   P02D8_LISTEN_DELAY_MS  the real listen() starts this much later (a slow pipe start)
//   P02D8_ERROR_AFTER_MS   this long after the pipe is listening, an 'error' event is emitted on its server
//   P02D8_PIPE_LOG         a file that gets one JSON line per step: {step, atMs, name}
import fs from "node:fs";
import net from "node:net";
import { syncBuiltinESMExports } from "node:module";

const delayMs = Number(process.env.P02D8_LISTEN_DELAY_MS ?? 0);
const errorAfterMs = process.env.P02D8_ERROR_AFTER_MS === undefined ? null : Number(process.env.P02D8_ERROR_AFTER_MS);
const log = process.env.P02D8_PIPE_LOG;
const note = (step, name) => {
  if (log) fs.appendFileSync(log, `${JSON.stringify({ step, atMs: Date.now(), name })}\n`);
};

const originalCreateServer = net.createServer;
net.createServer = function (...args) {
  const server = originalCreateServer.apply(this, args);
  const originalListen = server.listen;
  server.listen = function (path, cb) {
    if (typeof path !== "string" || !path.startsWith("\\\\.\\pipe\\foundry-x402-")) {
      return originalListen.apply(this, arguments);
    }
    note("listen-called", path);
    const start = () =>
      originalListen.call(server, path, () => {
        note("listening", path);
        if (errorAfterMs !== null) {
          setTimeout(() => {
            note("error-emitted", path);
            server.emit("error", Object.assign(new Error("injected pipe server error (test)"), { code: "EPIPE" }));
          }, errorAfterMs).unref();
        }
        cb?.();
      });
    if (delayMs > 0) setTimeout(start, delayMs);
    else start();
    return server;
  };
  return server;
};
syncBuiltinESMExports();
