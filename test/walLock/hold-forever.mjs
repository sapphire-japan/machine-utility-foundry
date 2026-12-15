// Holds the WAL lock forever and reports through a file (no IPC), so it can run under `sh -c`.
// argv: <distDir> <walPath> <heldFile>
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [dist, wal, heldFile] = process.argv.slice(2);
const mod = await import(pathToFileURL(join(dist, "walLock.js")).href);
await mod.withWalLock(wal, async (ctx) => {
  writeFileSync(heldFile, JSON.stringify({ pid: process.pid, gen: ctx.gen }));
  await new Promise(() => {});
});
