// Preload for test/p03LockLiveHolder.test.ts (Windows). Wraps net.connect for the SDK's liveness pipes
// (`\\.\pipe\foundry-x402-*`) only, without touching the SDK. The process that loads it gets a chosen answer when it
// probes ANOTHER process's pipe; everything else (the pipes themselves, pids, the lock folder) stays real.
//   P03_PIPE_ANSWER   "ENOENT": such a connect fails with ENOENT, as Windows answers when no instance of the pipe
//                     exists. Seen from a LIVING holder in a restricted sandbox (the 5th connect on), and on plain
//                     Windows when many connects arrive at once on a busy PC (relay 45a, part A).
//                     unset: the real connect.
//   P03_PIPE_LOG      a file that gets one JSON line per wrapped connect: {atMs, pipe, answer}
import { EventEmitter } from "node:events";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import net from "node:net";

const answer = process.env.P03_PIPE_ANSWER ?? "";
const log = process.env.P03_PIPE_LOG;
const note = (pipe, given) => {
  if (log) fs.appendFileSync(log, `${JSON.stringify({ atMs: Date.now(), pipe, answer: given })}\n`);
};

const originalConnect = net.connect;
net.connect = function (...args) {
  const path = typeof args[0] === "string" ? args[0] : args[0]?.path;
  if (typeof path !== "string" || !path.startsWith("\\\\.\\pipe\\foundry-x402-")) {
    return originalConnect.apply(this, args);
  }
  if (answer !== "ENOENT") {
    note(path, "real");
    return originalConnect.apply(this, args);
  }
  note(path, "ENOENT");
  const sock = new EventEmitter();
  sock.destroy = () => {};
  setImmediate(() => {
    const err = Object.assign(new Error(`connect ENOENT ${path} (injected by the test)`), {
      code: "ENOENT",
      errno: -4058,
      syscall: "connect",
      address: path,
    });
    sock.emit("error", err);
  });
  return sock;
};
net.createConnection = net.connect;
syncBuiltinESMExports();
