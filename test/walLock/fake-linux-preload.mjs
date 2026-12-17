// Preload for test (P12, 05zzp) on any OS: the process says it is Linux, and the /proc files the lock reads are
// answered here, so that how a ticket is judged can be checked where there is no real Linux (the real Linux test is
// p02Design8 (c3)). Process liveness (`kill(pid, 0)`) stays real.
//   boot id   "11111111-2222-3333-4444-555555555555" (every process of this test is on this "kernel")
//   pid ns    "pid:[4026531836]"
//   time ns   P02_FAKE_TIMENS: a value, or "ENOENT" (no time namespaces in this kernel), or "EACCES" (unreadable)
//   /proc/<pid>/stat  state S; start ticks "100" for this process, P02_FAKE_OTHER_TICKS (default "999") for others
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";

Object.defineProperty(process, "platform", { value: "linux" });
const timeNs = process.env.P02_FAKE_TIMENS ?? "time:[4026531834]";
const otherTicks = process.env.P02_FAKE_OTHER_TICKS ?? "999";
const fail = (code) => Object.assign(new Error(`${code} (test)`), { code });
const statOf = (pid, ticks) => `${pid} (node) S ${Array.from({ length: 18 }, () => "0").join(" ")} ${ticks} 0 0`;

const originalReadFile = fs.promises.readFile;
fs.promises.readFile = async (path, options) => {
  const p = String(path);
  if (p === "/proc/sys/kernel/random/boot_id") return "11111111-2222-3333-4444-555555555555\n";
  const m = /^\/proc\/(\d+)\/stat$/.exec(p);
  if (m) return statOf(m[1], Number(m[1]) === process.pid ? "100" : otherTicks);
  return originalReadFile.call(fs.promises, path, options);
};
const originalReadlink = fs.promises.readlink;
fs.promises.readlink = async (path, options) => {
  const p = String(path);
  if (p === "/proc/self/ns/pid") return "pid:[4026531836]";
  if (p === "/proc/self/ns/time") {
    if (timeNs === "ENOENT" || timeNs === "EACCES") throw fail(timeNs);
    return timeNs;
  }
  return originalReadlink.call(fs.promises, path, options);
};
syncBuiltinESMExports();
