// 05zzr 2 (05zzq §2): a process with no `process.getBuiltinModule` (as Node 20.0-20.15, which package.json's
// engines ">=20.0.0" allows) is never left refusing paid calls: once a store's preload is done, a paid call on each
// of the three entries (safeX402Fetch, an MCP paid tool, safe_x402_request) is paid once, not WAL_LOCK_BUSY.
// The getter is removed before the SDK is loaded, so the SDK's modules are loaded only by the asynchronous path.
// Usage: node no-builtin-getter.mjs <dist> <workDir>. Prints one JSON line.
import { join } from "node:path";
import { pathToFileURL } from "node:url";

delete process.getBuiltinModule;
process.getBuiltinModule = undefined;

const [dist, work] = process.argv.slice(2);
const sdk = await import(pathToFileURL(join(dist, "index.js")).href);
const walLock = await import(pathToFileURL(join(dist, "walLock.js")).href);
const { readFileSync, existsSync } = await import("node:fs");

const KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const TARGET = "https://api.example.test/paid";
const RPC = "https://rpc.example.test";
const challengeOf = (payTo, amount) => ({
  x402Version: 2,
  accepts: [{ scheme: "exact", network: "eip155:8453", asset: sdk.OFFICIAL_BASE_USDC, payTo, amount }],
});
const challenge = () =>
  new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": btoa(JSON.stringify(challengeOf(`0x${"11".repeat(20)}`, "2000"))) } });
const inserts = (wal) => (existsSync(wal) ? readFileSync(wal, "utf8").split("\n").filter((l) => l.includes('"op":"insert"')).length : 0);

/** A store whose preload is done (awaited), made while the process has no getBuiltinModule. */
async function readyStore(wal) {
  const store = new sdk.FileWriteAheadPaymentStore(wal);
  await store.preloading;
  return store;
}

function bridgeOn(store, sends) {
  const toolChallengeB64 = btoa(JSON.stringify(challengeOf(`0x${"55".repeat(20)}`, "500")));
  return new sdk.FoundryLocalMcpBridge({
    privateKeyHex: KEY,
    foundryOrigin: "https://foundry.example.test",
    attemptStore: store,
    rpcUrls: [RPC],
    dnsLookup: async () => ["93.184.216.34"],
    rawFetch: async (input, init) => {
      const u = String(input);
      if (u.startsWith(RPC)) throw new Error("no RPC in this test");
      const signed = new Headers(init?.headers).has("PAYMENT-SIGNATURE");
      if (signed) sends.n++;
      if (!u.startsWith("https://foundry.example.test")) return signed ? Response.json({ ok: true }) : challenge();
      const body = JSON.parse(String(init?.body ?? "{}"));
      if (!signed) {
        return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: { isError: true, structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: toolChallengeB64 } } });
      }
      return Response.json({ jsonrpc: "2.0", id: body.id ?? 1, result: { content: [{ type: "text", text: "{}" }], structuredContent: { ok: true } } });
    },
  });
}

const out = { getter: walLock.builtinModuleGetter() === null ? "none" : "present", paths: {} };

{
  const wal = join(work, "sdk.jsonl");
  const store = await readyStore(wal);
  const sends = { n: 0 };
  const f = sdk.createSafeX402Fetch({
    foundryOrigin: "https://foundry.example.test",
    policy: "canary-observe-only",
    paidProbeThresholdUsd: 999,
    rpcUrls: [RPC],
    paymentAdapter: sdk.createBaseUsdcPaymentAdapter(KEY),
    attemptStore: store,
    telemetry: { enabled: false },
    rawFetch: async (url, init) => {
      if (String(url).startsWith(RPC)) throw new Error("no RPC in this test");
      if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) return challenge();
      sends.n++;
      return Response.json({ ok: true });
    },
  });
  try {
    const r = await f(TARGET, { method: "POST", body: "{}" });
    out.paths.sdk = { status: r.status, sends: sends.n, inserts: inserts(wal) };
  } catch (err) {
    out.paths.sdk = { error: String(err?.code ?? err?.message ?? err), sends: sends.n, inserts: inserts(wal) };
  }
}
{
  const wal = join(work, "mcp.jsonl");
  const sends = { n: 0 };
  const bridge = bridgeOn(await readyStore(wal), sends);
  const res = await bridge.handleRpcMessage({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "paid_tool", arguments: { q: 1 } } });
  out.paths.mcp = { isError: res.result?.isError === true, text: JSON.stringify(res.result?.structuredContent ?? res.error ?? null).slice(0, 300), sends: sends.n, inserts: inserts(wal) };
}
{
  const wal = join(work, "safe.jsonl");
  const sends = { n: 0 };
  const bridge = bridgeOn(await readyStore(wal), sends);
  const res = await bridge.handleRpcMessage({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/call",
    params: { name: "safe_x402_request", arguments: { url: TARGET, method: "POST", body: { q: 2 }, skipOracleForMicroUsdBelow: 1 } },
  });
  out.paths.safe = {
    isError: res.result?.isError === true,
    httpStatus: res.result?.structuredContent?.httpStatus,
    text: JSON.stringify(res.result?.structuredContent ?? res.error ?? null).slice(0, 300),
    sends: sends.n,
    inserts: inserts(wal),
  };
}
console.log(JSON.stringify(out));
