// P0-2 (05zzk §2, §6): a REAL `cli.js mcp` process on a WAL with a damaged line. The arrival copy cannot be read
// (WAL_UNREADABLE: the line and its cause, not "try again"), so on all three paid paths (the bridge's remote tool,
// safe_x402_request without and with the Oracle's paid check) nothing is signed, nothing is paid and the Oracle is
// not even asked; free calls (a remote tool that needs no payment, a free external target) are answered as before.
// Everything runs on 127.0.0.1 (preload.mjs blocks every other host; stress-preload.mjs routes the external payee).
//
//   node unreadable-wal.repro.mjs [<dist>]
import { test as nodeTest } from "node:test";
import { withCiAnnotations } from "./ci-annotations.mjs";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { PAYEE_HOST } from "./fake-oracle.mjs";

const test = withCiAnnotations(nodeTest, "unreadable-wal failed");
const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = process.argv[2] && !process.argv[2].startsWith("-") ? process.argv[2] : join(HERE, "..", "..", "packages", "x402-safe-fetch", "dist");
const THROWAWAY_KEY = "0x" + "88".repeat(32);
const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const challenge = (payTo, amount) =>
  Buffer.from(JSON.stringify({ x402Version: 2, accepts: [{ scheme: "exact", network: "eip155:8453", asset: USDC, payTo, amount, maxTimeoutSeconds: 30 }] })).toString("base64");
const TARGET_CHALLENGE = challenge("0x" + "55".repeat(20), "500");
const ORACLE_CHALLENGE = challenge("0x" + "22".repeat(20), "1000");

function startFakes() {
  const seen = { paid: 0, oracleAsked: 0, unpaid: 0, free: 0 };
  const server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const json = (o, status = 200, headers = {}) => {
        res.writeHead(status, { "content-type": "application/json", ...headers });
        res.end(JSON.stringify(o));
      };
      const body = raw ? JSON.parse(raw) : {};
      if (req.url.startsWith("/rpc")) return json({ jsonrpc: "2.0", id: body.id ?? 1, result: "0x" + "0".repeat(64) });
      const paid = Boolean(req.headers["payment-signature"]);
      if (paid) seen.paid += 1;
      const path = new URL(req.url, "http://p02").pathname;
      if (path === "/v1/oracle/x402-counterparty") {
        seen.oracleAsked += 1;
        return json({}, 402, { "PAYMENT-REQUIRED": ORACLE_CHALLENGE });
      }
      if (path === "/payee/free") {
        seen.free += 1;
        return json({ free: true });
      }
      if (path.startsWith("/payee/")) {
        seen.unpaid += paid ? 0 : 1;
        return paid ? json({ ok: true }) : json({}, 402, { "PAYMENT-REQUIRED": TARGET_CHALLENGE });
      }
      if (body.method !== "tools/call") return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { tools: [] } });
      if (body.params?.name === "free_tool") {
        seen.free += 1;
        return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { content: [{ type: "text", text: "{}" }], structuredContent: { free: true } } });
      }
      if (paid) return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { content: [{ type: "text", text: "{}" }], structuredContent: { ok: true } } });
      seen.unpaid += 1;
      return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { isError: true, structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: TARGET_CHALLENGE } } });
    });
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () => resolve({ origin: `http://127.0.0.1:${server.address().port}`, seen, close: () => new Promise((r) => server.close(r)) })),
  );
}

function startCli(origin, walPath) {
  const env = { ...process.env, EVM_PRIVATE_KEY: THROWAWAY_KEY, FOUNDRY_BASE_URL: origin, FOUNDRY_WAL_PATH: walPath, P02_LOCAL_ORIGIN: origin, P02_PROC_LABEL: "U", P02_DIST: DIST, P02_STRESS_DELAYS: "0" };
  delete env.MAX_PAYMENT_USD;
  delete env.SESSION_BUDGET_USD;
  const imports = ["--import", pathToFileURL(join(HERE, "preload.mjs")).href, "--import", pathToFileURL(join(HERE, "stress-preload.mjs")).href];
  const child = spawn(process.execPath, [...imports, join(DIST, "cli.js"), "mcp"], { env, stdio: ["pipe", "pipe", "pipe", "ipc"] });
  const waiters = new Map();
  let buf = "";
  let stderr = "";
  child.stdout.on("data", (d) => {
    buf += d;
    let nl;
    while ((nl = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      waiters.get(msg.id)?.(msg);
      waiters.delete(msg.id);
    }
  });
  child.stderr.on("data", (d) => (stderr += d));
  child.on("message", () => {});
  let nextId = 1;
  const send = (method, params) => {
    const id = nextId++;
    const p = new Promise((r) => waiters.set(id, r));
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
    return Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error(`timeout: ${method} ${JSON.stringify(params)?.slice(0, 80)} ${stderr.slice(0, 300)}`)), 30_000).unref())]);
  };
  return { send, call: (name, args) => send("tools/call", { name, arguments: args }), kill: () => child.kill("SIGKILL") };
}

test("P0-2 05zzk: a damaged WAL line -> every paid path refuses with WAL_UNREADABLE and signs nothing; free calls are answered", { timeout: 120_000 }, async (t) => {
  const fakes = await startFakes();
  const dir = mkdtempSync(join(tmpdir(), "p02unreadable-"));
  const walPath = join(dir, "wal.jsonl");
  const rec = { attemptId: "a1", requestDigest: "d".repeat(64), targetUrl: "https://x.test/", method: "POST", state: "SETTLED_CONFIRMED", nonce: "0x" + "01".repeat(32), createdAtUtc: new Date().toISOString(), updatedAtUtc: new Date().toISOString() };
  const text = `${JSON.stringify({ op: "insert", record: rec })}\n{"op":"insert","record":{"attemptId":"cut\n${JSON.stringify({ op: "insert", record: { ...rec, attemptId: "a2" } })}\n`;
  writeFileSync(walPath, text);
  const cli = startCli(fakes.origin, walPath);
  t.after(async () => {
    cli.kill();
    await fakes.close();
  });
  const init = await cli.send("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "p02-unreadable", version: "0" } });
  assert.ok(init.result, `initialize: ${JSON.stringify(init).slice(0, 300)}`);

  const results = {};
  results.freeRemote = await cli.call("free_tool", { q: 1 });
  results.freeSafe = await cli.call("safe_x402_request", { url: `https://${PAYEE_HOST}/free`, method: "POST", body: { q: 2 }, skipOracleForMicroUsdBelow: 0 });
  results.paidRemote = await cli.call("paid_tool", { q: 3 });
  results.paidSafe = await cli.call("safe_x402_request", { url: `https://${PAYEE_HOST}/paid?k=1`, method: "POST", body: { k: 1 }, skipOracleForMicroUsdBelow: 1 });
  results.paidOracle = await cli.call("safe_x402_request", { url: `https://${PAYEE_HOST}/paid?k=2`, method: "POST", body: { k: 2 }, skipOracleForMicroUsdBelow: 0 });
  const sc = (r) => r.result?.structuredContent ?? {};
  const line = (name) => `${name}: isError=${Boolean(results[name].result?.isError)} ${JSON.stringify(sc(results[name])).slice(0, 220)}`;
  for (const name of Object.keys(results)) console.log(`P02UNREADABLE ${line(name)}`);
  console.log(`P02UNREADABLE fake chain: paid=${fakes.seen.paid} oracleAsked=${fakes.seen.oracleAsked} unpaid=${fakes.seen.unpaid} free=${fakes.seen.free}`);

  const failed = [];
  const check = (ok, what) => ok || failed.push(what);
  check(!results.freeRemote.result?.isError && sc(results.freeRemote).free === true, "the free remote tool was not answered");
  check(!results.freeSafe.result?.isError && sc(results.freeSafe).httpStatus === 200, "the free external target was not answered");
  for (const name of ["paidRemote", "paidSafe", "paidOracle"]) {
    const e = String(sc(results[name]).error ?? "");
    check(results[name].result?.isError === true, `${name} was not refused`);
    check(/The payment WAL is damaged \(Corrupted WAL entry at line 2/.test(e), `${name}: not refused as a damaged WAL with its line (${e.slice(0, 160)})`);
    check(!/Try again/.test(e), `${name}: told to try again`);
  }
  check(fakes.seen.paid === 0, `a payment was sent (${fakes.seen.paid})`);
  check(fakes.seen.oracleAsked === 0, `the Oracle was asked (${fakes.seen.oracleAsked})`);
  check(readFileSync(walPath, "utf8") === text, "the WAL was changed");
  console.log(`P02UNREADABLE failed checks: ${failed.length}${failed.length ? ` -> ${JSON.stringify(failed)}` : ""}`);
  assert.deepEqual(failed, []);
});
