// Preload for test (e8): no hard links, and the body of an O_EXCL ticket cannot be written
// (disk full right after the create), so the ticket stays empty.
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";

const fail = (what) => Object.assign(new Error(`${what} (test)`), { code: what.split(":")[0] });
fs.promises.link = async () => {
  throw fail("EPERM: operation not permitted, link");
};
const originalOpen = fs.promises.open;
fs.promises.open = async (path, flags, mode) => {
  const handle = await originalOpen.call(fs.promises, path, flags, mode);
  if (typeof path === "string" && /[\\/]g-\d+$/.test(path) && flags === "wx") {
    handle.writeFile = async () => {
      throw fail("ENOSPC: no space left on device, write");
    };
    // 05r J9: the ticket body is written with positional writes from byte 0.
    handle.write = async () => {
      throw fail("ENOSPC: no space left on device, write");
    };
  }
  return handle;
};
syncBuiltinESMExports();
