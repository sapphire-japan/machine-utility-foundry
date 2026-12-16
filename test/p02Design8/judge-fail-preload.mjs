// Preload for test (c) in test/p02Design8.test.ts (Linux, macOS). Only the reads ABOUT ONE OTHER pid fail;
// this process's own identity (its own /proc/<pid>/stat, its own `ps`, sysctl, boot_id) is read normally.
//   P02D8_TARGET_PID  the other holder's pid
//   P02D8_FAIL_MODE   linux: "throw" (EACCES) or "garbage" (unparsable text)
//                     macOS: "empty" (ps prints nothing, exit 0) or "exit1" (ps exits 1, as for a gone pid)
//   P02D8_FAIL_LOG    a file that gets one line per faked read
import cp from "node:child_process";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";

const pid = String(process.env.P02D8_TARGET_PID ?? "");
const mode = process.env.P02D8_FAIL_MODE ?? "";
const log = process.env.P02D8_FAIL_LOG;
const note = (what) => {
  if (log) fs.appendFileSync(log, `${what}\n`);
};

if (pid) {
  const originalReadFile = fs.promises.readFile;
  fs.promises.readFile = async function (path, options) {
    if (path === `/proc/${pid}/stat`) {
      note(`readFile ${path} ${mode}`);
      if (mode === "throw") {
        throw Object.assign(new Error(`EACCES: permission denied, open '${path}' (test)`), { code: "EACCES" });
      }
      if (mode === "garbage") return "";
    }
    return originalReadFile.apply(this, arguments);
  };

  const originalExecFile = cp.execFile;
  cp.execFile = function (file, args, options, cb) {
    if (file === "/bin/ps" && Array.isArray(args) && args.includes("-p") && args[args.indexOf("-p") + 1] === pid) {
      note(`execFile ${file} ${args.join(" ")} ${mode}`);
      const callback = typeof options === "function" ? options : cb;
      if (mode === "empty") {
        queueMicrotask(() => callback(null, "", ""));
        return undefined;
      }
      if (mode === "exit1") {
        const err = Object.assign(new Error("Command failed: /bin/ps (test)"), { code: 1 });
        queueMicrotask(() => callback(err, "", ""));
        return undefined;
      }
    }
    return originalExecFile.apply(this, arguments);
  };
}
syncBuiltinESMExports();
