// Preload for test/walLock.test.ts ((k6u)), any OS. While the file named by P03_KILL_ANSWER_FLAG exists, asking
// whether the process P03_KILL_ANSWER_PID exists (`process.kill(pid, 0)`) fails with an error that says neither
// "no such process" (ESRCH) nor "it exists, but is not yours" (EPERM). The lock reads that as "unknown": it could not
// find out whether the holder lives. The same goes for `process.kill(pid)` with no signal named, for that pid and
// while the flag exists (nothing in the test calls it). Every other call of process.kill, and everything else, stays real.
// build-33 ((d2)): P03_KILL_ANSWER_CODE names another error to fail with. EPERM is the answer for a process that
// exists and is not this user's.
import { existsSync } from "node:fs";

const flag = process.env.P03_KILL_ANSWER_FLAG;
const pid = Number(process.env.P03_KILL_ANSWER_PID);
const code = process.env.P03_KILL_ANSWER_CODE || "EIO";
const realKill = process.kill.bind(process);
process.kill = (target, signal) => {
  if (flag && target === pid && (signal === 0 || signal === undefined) && existsSync(flag)) {
    throw Object.assign(new Error(`kill ${code} (put in the way by the test) pid ${target}`), { code, syscall: "kill" });
  }
  return realKill(target, signal);
};
