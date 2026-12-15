// Preload for test (c3): child processes cannot be started (permission model, AppLocker, no PATH).
import cp from "node:child_process";
import { syncBuiltinESMExports } from "node:module";

cp.execFile = (_file, _args, _opts, cb) => {
  const err = Object.assign(new Error("spawn ENOENT (test)"), { code: "ENOENT" });
  queueMicrotask(() => cb(err, ""));
  return undefined;
};
syncBuiltinESMExports();
