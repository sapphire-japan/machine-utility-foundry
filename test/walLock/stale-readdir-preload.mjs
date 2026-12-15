// Preload for tests (e3) and (Fable 1-3): a stale directory view.
// While the file named by P02_READDIR_PAUSE exists, a listing of a `.lock.d` folder is taken,
// then held back (the marker P02_READDIR_PAUSED is written) until that file is removed,
// and the OLD listing is returned. The folder may have changed in between.
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";

const pauseFlag = process.env.P02_READDIR_PAUSE;
const pausedMarker = process.env.P02_READDIR_PAUSED;
const original = fs.promises.readdir;
fs.promises.readdir = async (path, options) => {
  const names = await original.call(fs.promises, path, options);
  if (pauseFlag && typeof path === "string" && path.endsWith(".lock.d") && fs.existsSync(pauseFlag)) {
    fs.writeFileSync(pausedMarker, JSON.stringify(names));
    while (fs.existsSync(pauseFlag)) await new Promise((r) => setTimeout(r, 20));
  }
  return names;
};
syncBuiltinESMExports();
