// Preload for test (P8, 05zzp): in the lock folder named by P02_FLAKY_DIR, the first read of a ticket g-<n> fails
// once (a passing sharing violation on Windows, so the ticket does not read back as ours), and the first release
// marker (.rel) cannot be written once (ENOSPC). Every later read and write goes through.
import fs from "node:fs";
import { basename, dirname, resolve } from "node:path";
import { syncBuiltinESMExports } from "node:module";

const dir = process.env.P02_FLAKY_DIR ? resolve(process.env.P02_FLAKY_DIR).toLowerCase() : null;
const inDir = (p) => dir !== null && typeof p === "string" && resolve(dirname(p)).toLowerCase() === dir;
let readFailed = false;
let relFailed = false;

const originalReadFile = fs.promises.readFile;
fs.promises.readFile = async (path, options) => {
  if (!readFailed && inDir(path) && /^g-\d+$/.test(basename(path))) {
    readFailed = true;
    throw Object.assign(new Error("EBUSY: resource busy or locked, open (test)"), { code: "EBUSY" });
  }
  return originalReadFile.call(fs.promises, path, options);
};
const originalWriteFile = fs.promises.writeFile;
fs.promises.writeFile = async (path, data, options) => {
  if (!relFailed && inDir(path) && String(path).endsWith(".rel")) {
    relFailed = true;
    throw Object.assign(new Error("ENOSPC: no space left on device (test)"), { code: "ENOSPC" });
  }
  return originalWriteFile.call(fs.promises, path, data, options);
};
syncBuiltinESMExports();
