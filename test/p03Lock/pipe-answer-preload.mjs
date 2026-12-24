// Preload for test/p03LockLiveHolder.test.ts and test/walLock.test.ts (Windows). Wraps net.connect for the SDK's
// liveness pipes (`\\.\pipe\foundry-x402-*`) only, without touching the SDK. The process that loads it gets a chosen
// answer when it probes ANOTHER process's pipe; everything else (the pipes themselves, pids, the lock folder) stays
// real.
//   P03_PIPE_ANSWER   one answer, or a list with commas: the n-th such connect gets the n-th answer, and the last
//                     answer is given to every connect after that. Unset or empty: the real connect.
//                       real      the real connect
//                       ENOENT    the connect fails with ENOENT, as Windows answers when no instance of the pipe
//                                 exists. Seen from a LIVING holder in a restricted sandbox (the 5th connect on),
//                                 and on plain Windows when many connects arrive at once on a busy PC (relay 45a,
//                                 part A; 46a, part 4).
//                       EACCES    the connect fails with another error (a pipe this process may not open)
//                       NOANSWER  neither "connect" nor "error" ever comes (every instance of a frozen holder's
//                                 pipe is busy): the SDK's own 1 s limit ends the probe
//                     Examples: "ENOENT" (every probe); "real,real,real,real,ENOENT" (the sandbox: four connects,
//                     then ENOENT for good).
//   P03_PIPE_LOG      a file that gets one JSON line per wrapped connect: {atMs, pipe, answer}
import { EventEmitter } from "node:events";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import net from "node:net";

const KNOWN = new Set(["real", "ENOENT", "EACCES", "NOANSWER"]);
const answers = (process.env.P03_PIPE_ANSWER ?? "")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean);
for (const a of answers) if (!KNOWN.has(a)) throw new Error(`pipe-answer-preload: unknown answer ${JSON.stringify(a)}`);
const log = process.env.P03_PIPE_LOG;
const note = (pipe, given) => {
  if (log) fs.appendFileSync(log, `${JSON.stringify({ atMs: Date.now(), pipe, answer: given })}\n`);
};
const ERRNO = { ENOENT: -4058, EACCES: -4092 };
let seen = 0;

const originalConnect = net.connect;
net.connect = function (...args) {
  const path = typeof args[0] === "string" ? args[0] : args[0]?.path;
  if (typeof path !== "string" || !path.startsWith("\\\\.\\pipe\\foundry-x402-")) {
    return originalConnect.apply(this, args);
  }
  const answer = answers.length === 0 ? "real" : answers[Math.min(seen, answers.length - 1)];
  seen += 1;
  note(path, answer);
  if (answer === "real") return originalConnect.apply(this, args);
  const sock = new EventEmitter();
  sock.destroy = () => {};
  if (answer === "NOANSWER") return sock;
  setImmediate(() => {
    const err = Object.assign(new Error(`connect ${answer} ${path} (injected by the test)`), {
      code: answer,
      errno: ERRNO[answer],
      syscall: "connect",
      address: path,
    });
    sock.emit("error", err);
  });
  return sock;
};
net.createConnection = net.connect;
syncBuiltinESMExports();
