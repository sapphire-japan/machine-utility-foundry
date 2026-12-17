// P0-2 (n5): the harness of shared-wal-double-sign.repro.mjs + five processes x 20 different calls.
import { test as nodeTest } from "node:test";
import { withCiAnnotations } from "./ci-annotations.mjs";
// 05zm E: on GitHub, one ::error with every failed test of this file.
const test = withCiAnnotations(nodeTest, "n5-five-processes failed");
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, readFileSync, statSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST =
  process.argv[2] && !process.argv[2].startsWith("-")
    ? process.argv[2]
    : join(HERE, "..", "..", "packages", "x402-safe-fetch", "dist"); // the build of this checkout
const PRELOAD = pathToFileURL(join(HERE, "preload.mjs")).href;
const THROWAWAY_KEY = "0x" + "88".repeat(32);
const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"; // official Base USDC (what the bridge requires)
const FAKE_PAYEE = "0x" + "55".repeat(20);
const DEFAULT_COMPACT_BYTES = 512 * 1024; // walStore.ts:196
const CHALLENGE_B64 = Buffer.from(
  JSON.stringify({
    x402Version: 2,
    accepts: [{ scheme: "exact", network: "eip155:8453", asset: USDC, payTo: FAKE_PAYEE, amount: "500" }],
  }),
).toString("base64");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const withTimeout = (p, ms, what) =>
  Promise.race([p, sleep(ms).then(() => Promise.reject(new Error(`SETUP timeout: ${what}`)))]);

// ---------- fake Foundry origin + fake RPC (127.0.0.1 only) ----------
function startFakes() {
  const paid = []; // every paid request received: { tool, args, nonce, validBefore, atMs }
  const rpcCalls = [];
  const held = []; // paid requests deliberately left unanswered (payment "in flight")
  let holdNextFor = null; // tool name whose next paid request is held
  let onHeld = () => {};
  const server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const json = (o) => {
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify(o));
      };
      const body = raw ? JSON.parse(raw) : {};
      if (req.url.startsWith("/rpc")) {
        rpcCalls.push({ method: body.method, atMs: Date.now() });
        const now = Math.floor(Date.now() / 1000);
        if (body.method === "eth_getBlockByNumber") {
          return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { number: "0x100", timestamp: "0x" + now.toString(16), hash: "0x" + "ab".repeat(32) } });
        }
        return json({ jsonrpc: "2.0", id: body.id ?? 1, result: "0x" + "0".repeat(64) }); // authorizationState: unused
      }
      if (body.method !== "tools/call") {
        return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { tools: [] } });
      }
      const sigB64 = req.headers["payment-signature"];
      if (!sigB64) {
        return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { isError: true, structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: CHALLENGE_B64 } } });
      }
      const sig = JSON.parse(Buffer.from(String(sigB64), "base64").toString("utf8"));
      const au = sig?.payload?.authorization ?? {};
      const rec = { tool: body.params?.name, args: JSON.stringify(body.params?.arguments), nonce: au.nonce, validBefore: Number(au.validBefore), atMs: Date.now() };
      paid.push(rec);
      if (holdNextFor && rec.tool === holdNextFor) {
        holdNextFor = null;
        held.push(res);
        onHeld(rec);
        return;
      }
      return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { content: [{ type: "text", text: "{}" }], structuredContent: { ok: true } } });
    });
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () =>
      resolve({
        origin: `http://127.0.0.1:${server.address().port}`,
        paid,
        rpcCalls,
        holdNext(tool) {
          holdNextFor = tool;
          return new Promise((r) => (onHeld = r));
        },
        dropHeld() {
          for (const r of held.splice(0)) r.socket?.destroy(); // connection reset after the payee received it
        },
        close: () => new Promise((r) => server.close(r)),
      }),
    ),
  );
}

// ---------- a real `cli.js mcp` process, driven like an MCP app ----------
function startCli(label, { origin, walPath, pauseCompactRename, pauseArmedAppend = false }) {
  const env = { ...process.env };
  delete env.MAX_PAYMENT_USD; // keep the CLI defaults ($0.05/call, $1.00/session)
  delete env.SESSION_BUDGET_USD;
  Object.assign(env, {
    EVM_PRIVATE_KEY: THROWAWAY_KEY,
    FOUNDRY_BASE_URL: origin,
    FOUNDRY_WAL_PATH: walPath, // both processes on ONE file, as two apps on the default path would be
    P02_LOCAL_ORIGIN: origin,
    P02_PAUSE_COMPACT_RENAME: pauseCompactRename ? "1" : "0",
    P02_PAUSE_ARMED_APPEND: pauseArmedAppend ? "1" : "0",
  });
  const child = spawn(process.execPath, ["--import", PRELOAD, join(DIST, "cli.js"), "mcp"], {
    env,
    stdio: ["pipe", "pipe", "pipe", "ipc"],
  });
  let buf = "";
  let stderr = "";
  const waiters = new Map();
  const results = new Map();
  child.stdout.on("data", (d) => {
    buf += d;
    let nl;
    while ((nl = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, nl).trim();
      buf = buf.slice(nl + 1);
      if (!line) continue;
      const msg = JSON.parse(line);
      results.set(msg.id, msg);
      waiters.get(msg.id)?.(msg);
    }
  });
  child.stderr.on("data", (d) => (stderr += d));
  const ipc = [];
  const ipcWaiters = [];
  child.on("message", (m) => {
    ipc.push(m);
    for (const w of ipcWaiters.splice(0)) w(m);
  });
  let nextId = 1;
  const api = {
    label,
    child,
    get stderr() {
      return stderr;
    },
    send(method, params) {
      const id = nextId++;
      const p = results.has(id) ? Promise.resolve(results.get(id)) : new Promise((r) => waiters.set(id, r));
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      return { id, response: p };
    },
    call(name, args) {
      return api.send("tools/call", { name, arguments: args });
    },
    nextIpc(type) {
      const hit = ipc.find((m) => m.t === type);
      if (hit) return Promise.resolve(hit);
      return new Promise((r) => {
        const w = (m) => (m.t === type ? r(m) : ipcWaiters.push(w));
        ipcWaiters.push(w);
      });
    },
    kill: () => child.kill(),
  };
  return api;
}

const sc = (msg) => msg?.result?.structuredContent ?? {};
const walHas = (walPath, needle) => existsSync(walPath) && readFileSync(walPath, "utf8").includes(needle);


// (n5) 03-design 8: five real `cli.js mcp` processes on one WAL, 20 DIFFERENT paid calls each, all sent at
// once. No call may be signed twice. Calls refused because another process held the lock for 5 s are
// counted and printed (they are refused without signing, which is allowed).
test("P0-2 (n5): 5 processes x 20 different calls on one WAL -> no call signed twice", async (t) => {
  const fakes = await startFakes();
  const dir = mkdtempSync(join(tmpdir(), "p02n5-"));
  const walPath = join(dir, "wal.jsonl");
  const procs = ["P1", "P2", "P3", "P4", "P5"].map((l) => startCli(l, { origin: fakes.origin, walPath, pauseCompactRename: false }));
  t.after(async () => {
    for (const p of procs) p.kill();
    await fakes.close();
  });
  for (const p of procs) {
    await withTimeout(p.send("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "p02-test-app", version: "0" } }).response, 15_000, `${p.label} initialize`);
  }
  const t0 = Date.now();
  const calls = [];
  procs.forEach((p, pi) => {
    for (let i = 0; i < 20; i++) calls.push({ key: JSON.stringify({ p: pi, i }), res: p.call("diff_tool", { p: pi, i }).response });
  });
  const results = await withTimeout(Promise.all(calls.map((c) => c.res)), 120_000, "all 100 calls");
  const ms = Date.now() - t0;
  const errors = results.map((r) => String(sc(r).error ?? (r.result?.isError ? "isError" : "")));
  // 05zzd: a failed arrival read refuses its call at once (WAL_LOCK_BUSY, no second read), as the lock wait does;
  // it signs nothing. (WAL_UNREADABLE is NOT accepted here: in n5, with no kills, it still fails the test.)
  const ARRIVAL = /could not be read when this call started/;
  const refusal = (e) => /payment lock/i.test(e) || ARRIVAL.test(e);
  const lockRefusals = errors.filter(refusal).length;
  const arrivalRefusals = errors.filter((e) => ARRIVAL.test(e)).length;
  const otherErrors = errors.filter((e) => e && !refusal(e));
  const perCall = new Map();
  for (const s of fakes.paid.filter((x) => x.tool === "diff_tool")) perCall.set(s.args, (perCall.get(s.args) ?? 0) + 1);
  const doubled = [...perCall.values()].filter((n) => n >= 2).length;
  const signed = [...perCall.values()].reduce((a, b) => a + b, 0);
  console.log(`  n5: calls=${calls.length} signed=${signed} doubled=${doubled} lockRefusals(5 s)=${lockRefusals} wal_arrival_read_failed=${arrivalRefusals} otherErrors=${otherErrors.length} in ${ms} ms`);
  if (otherErrors.length) console.log(`  n5: first other error: ${otherErrors[0].slice(0, 200)}`);
  assert.equal(doubled, 0, "a call was signed twice");
  assert.equal(signed + lockRefusals, calls.length, "every call is either signed once or refused by the lock");
  assert.equal(otherErrors.length, 0);
});
