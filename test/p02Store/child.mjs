// One-shot child for test/p02Store.test.ts. argv[2] = built SDK dir, argv[3] = scenario, argv[4] = WAL path.
// Prints one JSON line with what it saw. Never touches the network.
import { existsSync, readFileSync, readdirSync, statSync } from "node:fs";
import { dirname, join } from "node:path";
import { pathToFileURL } from "node:url";

const [dist, scenario, wal] = process.argv.slice(2);
const sdk = await import(pathToFileURL(join(dist, "index.js")).href);
const diags = () => sdk.getRecentSdkDiagnostics().map((d) => `${d.event}:${d.exceptionType}`);
const tmpLeft = () => readdirSync(dirname(wal)).filter((n) => n.endsWith(".compact.tmp"));
const out = { scenario };

if (scenario === "compact") {
  // (i): a WAL with resolved records over the threshold; compact it while the preload fails renames.
  const store = new sdk.FileWriteAheadPaymentStore(wal, { maxBytesBeforeCompact: 1024 * 1024 });
  const now = new Date().toISOString();
  for (let i = 0; i < 20; i++) {
    const rec = { attemptId: `r${i}`, requestDigest: `d${i}`, targetUrl: "https://api.example.test/x", method: "POST", authorizer: null, payTo: null, asset: null, amountAtomic: null, nonce: null, validBefore: null, state: "SIGNED_IN_FLIGHT", createdAtUtc: now, updatedAtUtc: now };
    await store.recordSignedInFlight(rec);
    if (i > 0) await store.updateAttemptState(`r${i}`, { state: "RECONCILED_NOT_SETTLED", updatedAtUtc: now });
  }
  out.bytesBefore = statSync(wal).size;
  out.compact = await store.compact().then(() => "ok", (e) => `threw: ${e?.message ?? e}`);
  out.bytesAfter = statSync(wal).size;
  out.renameCalls = globalThis.__p02RenameCalls ?? null;
  out.tmpLeft = tmpLeft();
  out.unresolved = await store.listUnresolved().then((u) => u.map((r) => r.attemptId), (e) => `threw: ${e?.message ?? e}`);
  out.diags = diags();
} else if (scenario === "autocompact") {
  // 05c F5: every rename fails (an outside reader keeps the WAL open). Many patches over a small threshold:
  // only the first automatic compaction tries the rename (twice); later patches skip compaction for 60 s.
  const store = new sdk.FileWriteAheadPaymentStore(wal, { maxBytesBeforeCompact: 1024 });
  const now = new Date().toISOString();
  out.writes = "ok";
  try {
    for (let i = 0; i < 30; i++) {
      const rec = { attemptId: `a${i}`, requestDigest: `d${i}`, targetUrl: "https://api.example.test/x", method: "POST", authorizer: null, payTo: null, asset: null, amountAtomic: null, nonce: null, validBefore: null, state: "SIGNED_IN_FLIGHT", createdAtUtc: now, updatedAtUtc: now };
      await store.recordSignedInFlight(rec);
      await store.updateAttemptState(`a${i}`, { state: "RECONCILED_NOT_SETTLED", updatedAtUtc: now });
    }
  } catch (e) {
    out.writes = `threw: ${e?.message ?? e}`;
  }
  out.renameCalls = globalThis.__p02RenameCalls ?? null;
  out.tmpLeft = tmpLeft();
  out.unresolved = await store.listUnresolved().then((u) => u.length, (e) => `threw: ${e?.message ?? e}`);
  out.diags = diags();
} else if (scenario === "free") {
  // (g): free paths of the bridge never take the lock, start a pipe or a child process.
  const sent = [];
  const bridge = new sdk.FoundryLocalMcpBridge({
    privateKeyHex: `0x${"88".repeat(32)}`,
    foundryOrigin: "https://foundry.example.test",
    walFilePath: wal,
    rpcUrls: ["https://rpc.example.test"],
    dnsLookup: async () => ["93.184.216.34"],
    rawFetch: async (input, init) => {
      const u = String(input);
      sent.push(u);
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (u.startsWith("https://rpc.example.test")) {
        return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: `0x${"0".repeat(64)}` });
      }
      if (body.method === "tools/list") return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: { tools: [] } });
      return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: { content: [{ type: "text", text: "{}" }], structuredContent: { free: true } } });
    },
  });
  const calls = [
    { jsonrpc: "2.0", id: 1, method: "ping" },
    { jsonrpc: "2.0", id: 2, method: "tools/list" },
    { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "foundry_wallet_status", arguments: {} } },
    { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "free_tool", arguments: { q: 1 } } },
  ];
  out.results = [];
  for (const c of calls) {
    const r = await bridge.handleRpcMessage(c);
    out.results.push({ id: c.id, isError: r?.result?.isError ?? null, error: r?.error?.message ?? r?.result?.structuredContent?.error ?? null });
  }
  out.lockDirExists = existsSync(`${wal}.lock.d`);
  out.walExists = existsSync(wal);
  const lockMod = await import(pathToFileURL(join(dist, "walLock.js")).href);
  out.pipeOpen = lockMod.hasWalLockPipe();
  out.spawns = globalThis.__p02Spawns;
  out.sent = sent.length;
}
out.walTail = existsSync(wal) ? readFileSync(wal, "utf8").split("\n").slice(-3) : null;
console.log(JSON.stringify(out));
