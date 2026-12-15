// Preload for tests (e3) and (Fable 1-3): a process acts on a view of the lock folder that has gone stale.
// While the file named by P02_PAUSE_FLAG exists, the first matching file operation inside a `.lock.d`
// folder is held back (the marker P02_PAUSED is written) until that file is removed.
//   P02_PAUSE_AT=link      pause just before the temp ticket is hard-linked to g-<n> (the decision is made)
//   P02_PAUSE_AT=tmpwrite  pause just before the temp ticket is written (the decision is made, nothing on disk yet)
import fs from "node:fs";
import { basename, dirname } from "node:path";
import { syncBuiltinESMExports } from "node:module";

const flag = process.env.P02_PAUSE_FLAG;
const marker = process.env.P02_PAUSED;
const at = process.env.P02_PAUSE_AT;

async function maybePause(op, path) {
  if (!flag || op !== at || typeof path !== "string") return;
  if (!dirname(path).endsWith(".lock.d") || !basename(path).startsWith("t-")) return;
  if (!fs.existsSync(flag)) return;
  fs.writeFileSync(marker, JSON.stringify({ op, names: fs.readdirSync(dirname(path)) }));
  while (fs.existsSync(flag)) await new Promise((r) => setTimeout(r, 20));
}

const originalLink = fs.promises.link;
fs.promises.link = async (from, to) => {
  await maybePause("link", from);
  return originalLink.call(fs.promises, from, to);
};
const originalWriteFile = fs.promises.writeFile;
fs.promises.writeFile = async (path, data, options) => {
  await maybePause("tmpwrite", path);
  return originalWriteFile.call(fs.promises, path, data, options);
};
syncBuiltinESMExports();
