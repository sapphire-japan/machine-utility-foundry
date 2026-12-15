// Preload for test (g): counts every child process this process starts.
import cp from "node:child_process";
import { syncBuiltinESMExports } from "node:module";

globalThis.__p02Spawns = [];
for (const name of ["spawn", "execFile", "exec", "fork", "spawnSync", "execFileSync", "execSync"]) {
  const orig = cp[name];
  cp[name] = function counted(...args) {
    globalThis.__p02Spawns.push(`${name} ${String(args[0])}`);
    return orig.apply(this, args);
  };
}
syncBuiltinESMExports();
