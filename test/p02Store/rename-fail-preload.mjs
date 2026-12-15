// Preload for test (i): the next P02_RENAME_FAILS renames of a `*.compact.tmp` fail with EPERM, as when a
// reader or antivirus on Windows has the WAL open. With P02_CORRUPT_ON_FAIL=1, each failure also appends a
// broken line in the middle of the WAL at that failure (1-based), so the original can no longer be replayed.
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";

let left = Number(process.env.P02_RENAME_FAILS ?? "0");
const corruptAt = Number(process.env.P02_CORRUPT_ON_FAIL ?? "0"); // corrupt the WAL at this failure (1-based)
let failures = 0;
globalThis.__p02RenameCalls = 0;
const orig = fs.promises.rename;
fs.promises.rename = async function patchedRename(src, dst) {
  if (String(src).endsWith(".compact.tmp")) {
    globalThis.__p02RenameCalls += 1;
    if (left > 0) {
      left -= 1;
      failures += 1;
      if (failures === corruptAt) fs.appendFileSync(String(dst), "\nnot json\n{}\n");
      throw Object.assign(new Error("EPERM: operation not permitted, rename (test)"), { code: "EPERM" });
    }
  }
  return orig.call(this, src, dst);
};
syncBuiltinESMExports();
