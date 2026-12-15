// Holds the WAL lock until killed, and says so through a file. A timer keeps the process alive
// (the lock's Windows pipe is unref'd, so an empty promise alone would let Node exit).
// argv: <builtSdkDir> <walPath> <heldFile>
import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [dist, wal, heldFile] = process.argv.slice(2);
const mod = await import(pathToFileURL(join(dist, "walLock.js")).href);
setInterval(() => {}, 1 << 30);
await mod.withWalLock(wal, async (ctx) => {
  writeFileSync(heldFile, JSON.stringify({ pid: process.pid, gen: ctx.gen }));
  await new Promise(() => {});
});
