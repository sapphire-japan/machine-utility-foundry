// Preload for test (e5): writing a release marker fails while the flag file named by
// P02_FAIL_REL_FLAG exists (disk full, permissions, AV quarantine).
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";

const flag = process.env.P02_FAIL_REL_FLAG;
const original = fs.promises.writeFile;
fs.promises.writeFile = async (path, data, options) => {
  if (flag && typeof path === "string" && path.endsWith(".rel") && fs.existsSync(flag)) {
    throw Object.assign(new Error("ENOSPC: no space left on device (test)"), { code: "ENOSPC" });
  }
  return original.call(fs.promises, path, data, options);
};
syncBuiltinESMExports();
