// Preload for the P0-2 reproduction. Loaded with `node --import` into each REAL `cli.js mcp` process.
// It does two things and nothing else:
//  1. Network guard: only the test's own 127.0.0.1 server is reachable. The SDK's default Base RPC hosts
//     are redirected to the test's FAKE RPC on 127.0.0.1. Every other host throws. No outside network.
//  2. Ordering control (process A only, P02_PAUSE_COMPACT_RENAME=1): the FIRST rename of `<wal>.compact.tmp`
//     onto the WAL waits until the test says "go". It does not change what is renamed or what was read;
//     it only fixes WHEN the rename happens, so the interleaving that occurs by chance in production
//     (STATE 2 イ: 4/6 runs at the default 512 KiB) happens on every run.
// Nothing is written to stdout (it carries the MCP protocol). Messages go over the IPC channel only.
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import path from "node:path";

const LOCAL = process.env.P02_LOCAL_ORIGIN; // e.g. http://127.0.0.1:12345
const RPC_HOSTS = new Set(["mainnet.base.org", "base-rpc.publicnode.com"]);
const realFetch = globalThis.fetch.bind(globalThis);

globalThis.fetch = async (input, init) => {
  const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
  if (LOCAL && url.origin === new URL(LOCAL).origin) return realFetch(input, init);
  if (RPC_HOSTS.has(url.hostname)) {
    return realFetch(`${LOCAL}/rpc?host=${encodeURIComponent(url.hostname)}`, init);
  }
  throw new Error(`p02 guard: blocked outside network: ${url.href}`);
};

if (process.env.P02_PAUSE_COMPACT_RENAME === "1") {
  let paused = false;
  let release = null;
  const go = new Promise((r) => (release = r));
  process.on("message", (m) => {
    if (m && m.t === "go") release();
  });
  const origRename = fs.promises.rename;
  fs.promises.rename = async function patchedRename(src, dst) {
    if (!paused && String(src).endsWith(".compact.tmp")) {
      paused = true;
      let walBytesAtPause = -1;
      try {
        walBytesAtPause = fs.statSync(String(dst)).size;
      } catch {}
      let tmpBytes = -1;
      try {
        tmpBytes = fs.statSync(String(src)).size;
      } catch {}
      process.send?.({ t: "paused", src: String(src), dst: String(dst), walBytesAtPause, tmpBytes });
      await go;
    }
    return origRename.call(this, src, dst);
  };
  syncBuiltinESMExports(); // make `await import("node:fs/promises")` (walStore.ts:297) see the wrapper
}
// Ordering control for path (1) of the advisory (process A only, P02_PAUSE_ARMED_APPEND=1):
// after the test sends {t:"arm"}, the NEXT open of the WAL for append (= the SIGNED_IN_FLIGHT insert that
// walStore.ts:413 writes after the pre-sign guard has already read the WAL and the payment is signed) waits
// until {t:"go-append"}. Again only WHEN changes, not what.
if (process.env.P02_PAUSE_ARMED_APPEND === "1") {
  const walPath = String(process.env.FOUNDRY_WAL_PATH);
  // 05r J7: the SDK opens the WAL by its real path (macOS: /private/var/... for /var/...; Windows: the long name
  // for an 8.3 short one), so both sides are compared as real paths, never as the strings given.
  const realOf = (p) => {
    let r;
    try {
      r = fs.realpathSync.native(p);
    } catch {
      r = path.resolve(p);
    }
    return process.platform === "win32" ? r.toLowerCase() : r;
  };
  let armed = false;
  let releaseAppend = null;
  const goAppend = new Promise((r) => (releaseAppend = r));
  process.on("message", (m) => {
    if (m && m.t === "arm") {
      armed = true;
      process.send?.({ t: "armed" });
    }
    if (m && m.t === "go-append") releaseAppend();
  });
  const origOpen = fs.promises.open;
  fs.promises.open = async function patchedOpen(p, flags, mode) {
    // 05z K7: the SDK opens the WAL for append with numeric flags (O_APPEND, and O_NOFOLLOW where it exists).
    const forAppend = flags === "a" || (typeof flags === "number" && (flags & fs.constants.O_APPEND) !== 0);
    if (armed && forAppend && realOf(String(p)) === realOf(walPath)) {
      armed = false;
      process.send?.({ t: "paused-append" });
      await goAppend;
    }
    return origOpen.call(this, p, flags, mode);
  };
  syncBuiltinESMExports();
}
process.send?.({ t: "preload-ready", pid: process.pid, pause: process.env.P02_PAUSE_COMPACT_RENAME === "1" });
