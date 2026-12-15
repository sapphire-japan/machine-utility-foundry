// Preload for test (e6): pretend the file system has no hard links (exFAT, vboxsf, some shares).
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";

fs.promises.link = async () => {
  throw Object.assign(new Error("EPERM: operation not permitted, link (test)"), { code: "EPERM" });
};
syncBuiltinESMExports();
