// P0-2 reproduction (GHSA-c6hv-85jg-gw6g): two processes share one WAL file; one process's size-bounded
// compaction drops the other's SIGNED_IN_FLIGHT record; the same paid call is then signed a SECOND time
// with a fresh EIP-3009 nonce while the first authorization is still valid.
//
// This test states the SAFE behaviour, so it FAILS on 0.4.6 (6a39f9b) and must PASS after the fix.
//
//   node --test shared-wal-double-sign.repro.mjs                 (uses the repo's built dist)
//   node shared-wal-double-sign.repro.mjs <distDir>              (any other build of the SDK)
//
// Real code under test: `<distDir>/cli.js mcp` (the same entry point MCP apps launch), started twice,
// both on the same FOUNDRY_WAL_PATH, default 512 KiB compaction, default per-call cap and session budget.
// Fakes only: a fake Foundry origin / payee and a fake Base RPC, both on 127.0.0.1 inside this test.
// Key: the throwaway test key the repo's own tests use (0x88..88), never funded. No outside network
// (preload.mjs throws on any other host). No real RPC.
import { test as nodeTest } from "node:test";
import { withCiAnnotations } from "./ci-annotations.mjs";
// 05zm E: on GitHub, one ::error with every failed test of this file.
const test = withCiAnnotations(nodeTest, "shared-wal-double-sign (GHSA-c6hv repro) failed");
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { mkdtempSync, mkdirSync, readFileSync, statSync, existsSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, dirname } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { classify, evidenceLines, processView } from "./evidence.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST =
  process.argv[2] && !process.argv[2].startsWith("-")
    ? process.argv[2]
    : join(HERE, "..", "..", "packages", "x402-safe-fetch", "dist"); // the build of this checkout
const PRELOAD = pathToFileURL(join(HERE, "preload.mjs")).href;
// 05v: with P02_TRACE=1 each process also loads trace-preload.mjs (records only; see that file), and the natural
// test prints the evidence of every round that signed twice (lines starting with P02EVIDENCE). Without it,
// nothing changes. P02_NATURAL_ROUNDS sets the natural test's rounds (default 20); P02_EVIDENCE_DIR, if set,
// also gets the raw trace of those rounds as JSON.
const TRACE = process.env.P02_TRACE === "1";
const TRACE_PRELOAD = pathToFileURL(join(HERE, "trace-preload.mjs")).href;
const NATURAL_ROUNDS = Number(process.env.P02_NATURAL_ROUNDS ?? 20);
// 05zj A: the host-wide monotonic clock (ms). performance.timeOrigin is fixed per process at start and was
// measured 5-11 ms apart between processes on one Windows host (04-build-12 1.3); hrtime is one clock for all.
const perfNow = () => Number(process.hrtime.bigint()) / 1e6;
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
      const rec = { tool: body.params?.name, args: JSON.stringify(body.params?.arguments), nonce: au.nonce, validBefore: Number(au.validBefore), atMs: Date.now(), atPerf: perfNow() };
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
    P02_DIST: DIST,
  });
  const imports = TRACE ? ["--import", PRELOAD, "--import", TRACE_PRELOAD] : ["--import", PRELOAD];
  const child = spawn(process.execPath, [...imports, join(DIST, "cli.js"), "mcp"], {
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
    /** 05v: this process's trace since the last dump (only with P02_TRACE=1). */
    dumpTrace() {
      const got = new Promise((r) => {
        const w = (m) => (m.t === "trace" ? r(m) : ipcWaiters.push(w));
        ipcWaiters.push(w);
        child.send({ t: "trace-dump" });
      });
      // Never wait for ever on a lost process: no trace is a finding, not a hang.
      const none = new Promise((r) => setTimeout(() => r({ t: "trace", pid: null, inst: null, events: [], lost: true }), 10_000).unref());
      return Promise.race([got, none]);
    },
    kill: () => child.kill(),
  };
  return api;
}

const sc = (msg) => msg?.result?.structuredContent ?? {};
const walHas = (walPath, needle) => existsSync(walPath) && readFileSync(walPath, "utf8").includes(needle);

test("P0-2: two processes on one WAL must not sign the same paid call twice (default 512 KiB compaction)", async (t) => {
  assert.ok(existsSync(join(DIST, "cli.js")), `SETUP: no cli.js in ${DIST}`);
  const fakes = await startFakes();
  const dir = mkdtempSync(join(tmpdir(), "p02-"));
  const walPath = join(dir, "wal.jsonl");
  const A = startCli("A", { origin: fakes.origin, walPath, pauseCompactRename: true });
  const B = startCli("B", { origin: fakes.origin, walPath, pauseCompactRename: false });
  t.after(async () => {
    A.kill();
    B.kill();
    await fakes.close();
  });

  const log = (s) => console.log(`  ${s}`);
  log(`dist=${DIST}`);
  log(`wal=${walPath}`);
  await withTimeout(A.nextIpc("preload-ready"), 10_000, "A preload");
  await withTimeout(B.nextIpc("preload-ready"), 10_000, "B preload");
  for (const p of [A, B]) {
    const init = await withTimeout(
      p.send("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "p02-test-app", version: "0" } }).response,
      15_000,
      `${p.label} initialize`,
    );
    assert.match(String(init.result?.instructions), /auto-signing wallet active/, `SETUP: ${p.label} has no wallet`);
  }

  // Step 1 - process A does ordinary paid calls that all succeed, until the shared WAL crosses 512 KiB and
  // A starts compacting. A has read the WAL and written <wal>.compact.tmp; it is held just before rename.
  const pausedP = A.nextIpc("paused");
  let fillCalls = 0;
  let paused = null;
  let pendingA = null;
  while (!paused && fillCalls < 5000) {
    const { response } = A.call("fill_tool", { i: fillCalls });
    fillCalls++;
    const r = await withTimeout(Promise.race([response.then(() => null), pausedP]), 20_000, `A fill call ${fillCalls}`);
    if (r) {
      paused = r;
      pendingA = response;
    }
  }
  assert.ok(paused, "SETUP: A never compacted");
  log(`A: ${fillCalls} paid calls; compaction began at WAL=${paused.walBytesAtPause} bytes (threshold ${DEFAULT_COMPACT_BYTES}); compacted tmp=${paused.tmpBytes} bytes; A is held before rename`);
  assert.ok(paused.walBytesAtPause >= DEFAULT_COMPACT_BYTES, "SETUP: compaction below the default size");

  // Step 2 - meanwhile, process B makes a paid call. B signs, durably writes SIGNED_IN_FLIGHT to the WAL,
  // and sends it. The payee receives signature #1; its response is still in flight.
  // (0.4.6: B signs at once. With a cross-process lock: B waits while A holds it, so we release A after
  //  1.5 s at the latest; B must then sign only after A's compaction, and its record must survive.)
  const heldP = fakes.holdNext("same_tool");
  const first = B.call("same_tool", { q: "same" });
  const early = await Promise.race([heldP, sleep(1500).then(() => null)]);
  log(`B: signature #1 reached the payee while A was still compacting: ${Boolean(early)}`);
  if (early) {
    const before = walHas(walPath, early.nonce);
    log(`B: its SIGNED_IN_FLIGHT record is in the WAL before A renames: ${before}`);
    assert.equal(before, true, "SETUP: B's in-flight record was not written before it was sent");
  }

  // Step 3 - A finishes its compaction (rename of the tmp it built from its earlier read).
  A.child.send({ t: "go" });
  await withTimeout(pendingA, 20_000, "A compaction finish");
  const sig1 = await withTimeout(heldP, 20_000, "B signature #1 at payee");
  log(`B: signature #1 nonce=${sig1.nonce}, validBefore=${new Date(sig1.validBefore * 1000).toISOString()}`);
  const recordAfterCompaction = walHas(walPath, sig1.nonce);
  log(`A: compaction done, WAL now ${statSync(walPath).size} bytes; B's in-flight record still in WAL: ${recordAfterCompaction}`);

  // Step 4 - B's connection drops after the payee received the payment: the outcome is unknown.
  fakes.dropHeld();
  const firstRes = await withTimeout(first.response, 30_000, "B first call result");
  log(`B: first call result outcomeState=${sc(firstRes).outcomeState} isError=${firstRes.result?.isError}`);
  assert.equal(sc(firstRes).outcomeState, "OUTCOME_UNKNOWN", "SETUP: first call did not end OUTCOME_UNKNOWN");

  // Step 5 - the agent retries the SAME call (same tool, same arguments) while signature #1 is still valid.
  const rpcBefore = fakes.rpcCalls.length;
  const retry = B.call("same_tool", { q: "same" });
  const retryRes = await withTimeout(retry.response, 30_000, "B retry result");
  const sigs = fakes.paid.filter((p) => p.tool === "same_tool");
  const retryErr = String(sc(retryRes).error ?? "");
  log(`B: retry result isError=${retryRes.result?.isError} error="${retryErr.slice(0, 90)}" (fake RPC calls during retry: ${fakes.rpcCalls.length - rpcBefore})`);
  sigs.forEach((s, k) => log(`payee: signature #${k + 1} for same_tool {q:"same"} nonce=${s.nonce} at ${new Date(s.atMs).toISOString()}`));
  if (sigs.length >= 2) {
    const left = sigs[0].validBefore - sigs[1].atMs / 1000;
    log(`when signature #2 arrived, signature #1 still had ${left.toFixed(1)} s before validBefore -> ${left > 0 ? "BOTH AUTHORIZATIONS VALID AT ONCE" : "#1 expired"}`);
  }

  const observed = {
    inFlightRecordSurvivesOtherProcessCompaction: recordAfterCompaction,
    paidSignaturesForTheSameCall: sigs.length,
    retryBlockedBeforeSigning: /Blocked duplicate paid MCP retry/.test(retryErr),
  };
  const safe = {
    inFlightRecordSurvivesOtherProcessCompaction: true,
    paidSignaturesForTheSameCall: 1,
    retryBlockedBeforeSigning: true,
  };
  log(`observed=${JSON.stringify(observed)}`);
  assert.deepStrictEqual(observed, safe, "P0-2: the same paid call was signed twice across processes sharing one WAL");
});

// Path (1) of the advisory: identical calls reaching two processes close together are both signed.
// A's pre-sign guard has read the WAL (nothing unresolved) and A has signed; A is held just before it
// appends its SIGNED_IN_FLIGHT record. B gets the same call, reads the WAL (still nothing), signs, sends.
// Then A appends and sends. Fails on 0.4.6 (two signatures), must pass after the fix.
test("P0-2 (1): the same paid call reaching two processes on one WAL together must be signed once", async (t) => {
  const fakes = await startFakes();
  const dir = mkdtempSync(join(tmpdir(), "p02s-"));
  const walPath = join(dir, "wal.jsonl");
  const A = startCli("A", { origin: fakes.origin, walPath, pauseCompactRename: false, pauseArmedAppend: true });
  const B = startCli("B", { origin: fakes.origin, walPath, pauseCompactRename: false });
  t.after(async () => {
    A.kill();
    B.kill();
    await fakes.close();
  });
  const log = (s) => console.log(`  ${s}`);
  for (const p of [A, B]) {
    await withTimeout(p.send("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "p02-test-app", version: "0" } }).response, 15_000, `${p.label} initialize`);
  }
  const armedP = A.nextIpc("armed");
  A.child.send({ t: "arm" });
  await withTimeout(armedP, 10_000, "A armed");
  const pausedP = A.nextIpc("paused-append");
  const callA = A.call("same_tool", { q: "together" });
  await withTimeout(pausedP, 20_000, "A signed, held before its WAL append");
  log("A: guard read the WAL, payment signed, held just before appending SIGNED_IN_FLIGHT");
  // (0.4.6: B finishes at once. With a cross-process lock held by A: B waits, so release A after 1.5 s.)
  const callB = B.call("same_tool", { q: "together" });
  const resBEarly = await Promise.race([callB.response, sleep(1500).then(() => null)]);
  log(`B: finished while A was held: ${Boolean(resBEarly)}`);
  A.child.send({ t: "go-append" });
  const resA = await withTimeout(callA.response, 30_000, "A result");
  const resB = await withTimeout(callB.response, 30_000, "B result");
  log(`B: same call -> isError=${resB.result?.isError} error="${String(sc(resB).error ?? "").slice(0, 90)}"`);
  log(`A: released -> isError=${resA.result?.isError} error="${String(sc(resA).error ?? "").slice(0, 90)}"`);
  const sigs = fakes.paid.filter((p) => p.tool === "same_tool");
  const refusals = [resA, resB].filter((r) => /Blocked duplicate paid MCP retry/.test(String(sc(r).error ?? ""))).length;
  log(`calls refused as a duplicate of an unresolved signed attempt: ${refusals}`);
  sigs.forEach((s, k) => log(`payee: signature #${k + 1} nonce=${s.nonce} at ${new Date(s.atMs).toISOString()} validBefore=${new Date(s.validBefore * 1000).toISOString()}`));
  if (sigs.length >= 2) {
    const left = sigs[0].validBefore - sigs[1].atMs / 1000;
    log(`when signature #2 arrived, signature #1 still had ${left.toFixed(1)} s before validBefore -> ${left > 0 ? "BOTH AUTHORIZATIONS VALID AT ONCE" : "#1 expired"}`);
  }
  log(`observed signatures=${sigs.length}`);
  assert.deepStrictEqual(
    { signatures: sigs.length, refusedAsDuplicate: refusals },
    { signatures: 1, refusedAsDuplicate: 1 },
    "P0-2 (1): the same paid call was signed by both processes (the second must be refused as a duplicate, not by a lock timeout)",
  );
});

// Path (1) with NO ordering control at all (no preload pause): 20 rounds (P02_NATURAL_ROUNDS), each round sends
// one fresh identical call to A and B at the same moment. Natural timing only. Must be 0 double-signed rounds.
test(`P0-2 (1), natural timing, no pause: ${NATURAL_ROUNDS} rounds of the same call to two processes at once`, async (t) => {
  const fakes = await startFakes();
  const dir = mkdtempSync(join(tmpdir(), "p02n-"));
  const walPath = join(dir, "wal.jsonl");
  const A = startCli("A", { origin: fakes.origin, walPath, pauseCompactRename: false });
  const B = startCli("B", { origin: fakes.origin, walPath, pauseCompactRename: false });
  t.after(async () => {
    A.kill();
    B.kill();
    await fakes.close();
  });
  for (const p of [A, B]) {
    await withTimeout(p.send("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "p02-test-app", version: "0" } }).response, 15_000, `${p.label} initialize`);
  }
  await withTimeout(A.call("fill_tool", { warm: 1 }).response, 20_000, "warm A");
  await withTimeout(B.call("fill_tool", { warm: 2 }).response, 20_000, "warm B");
  let doubled = 0;
  const ROUNDS = NATURAL_ROUNDS;
  // 05v: with P02_TRACE=1, how the other call's ARRIVAL stood to the first payment, over every round that paid.
  const arrivals = {};
  const evidenceDir = process.env.P02_EVIDENCE_DIR;
  if (TRACE) await Promise.all([A.dumpTrace(), B.dumpTrace()]); // drop the warm-up calls' trace
  for (let r = 0; r < ROUNDS; r++) {
    const args = { round: r };
    const t0 = perfNow();
    const a = A.call("same_tool", args);
    const b = B.call("same_tool", args);
    await withTimeout(Promise.all([a.response, b.response]), 30_000, `round ${r}`);
    const sigs = fakes.paid.filter((p) => p.tool === "same_tool" && p.args === JSON.stringify(args));
    const n = sigs.length;
    if (n >= 2) doubled++;
    if (!TRACE) continue;
    const [ta, tb] = await Promise.all([A.dumpTrace(), B.dumpTrace()]);
    const views = [processView("A", ta.events, ta.inst), processView("B", tb.events, tb.inst)];
    const firstSent = views.filter((v) => v.paidSend).sort((x, y) => x.paidSend.t - y.paidSend.t)[0];
    // A double is printed even when no paid send is in the trace (then the trace itself is the finding).
    if (firstSent || n >= 2) {
      const c = firstSent ? classify(firstSent, views.find((v) => v !== firstSent)) : { arrival: "? (no paid send in either trace)", settledAt: null };
      const key = `${n >= 2 ? "signed twice" : "signed once"}; other arrived ${c.arrival}`;
      arrivals[key] = (arrivals[key] ?? 0) + 1;
      if (r < Number(process.env.P02_TRACE_PRINT_ROUNDS ?? 0) && n < 2) {
        console.log(`P02EVIDENCE r${r} (sample) ${n} signature(s); the other caller arrived ${c.arrival}`);
        for (const line of evidenceLines(r, t0, views, sigs, walPath)) console.log(line);
      }
      if (n >= 2) {
        console.log(`P02EVIDENCE r${r} DOUBLE:${n} signatures; the later caller arrived ${c.arrival} (first settled in the WAL ${c.settledAt ? `at +${(c.settledAt - t0).toFixed(1)}ms` : "-"})`);
        for (const line of evidenceLines(r, t0, views, sigs, walPath)) console.log(line);
        if (evidenceDir) {
          mkdirSync(evidenceDir, { recursive: true });
          writeFileSync(join(evidenceDir, `natural-r${r}-${process.platform}-node${process.versions.node}.json`), JSON.stringify({ round: r, t0, signatures: sigs, A: ta, B: tb }, null, 1));
        }
      }
    }
  }
  if (TRACE) for (const [k, v] of Object.entries(arrivals)) console.log(`P02EVIDENCE summary: ${v}/${ROUNDS} rounds: ${k}`);
  console.log(`  natural: rounds with two signatures for the same call = ${doubled}/${ROUNDS}`);
  assert.equal(doubled, 0, `P0-2 (1) natural timing: ${doubled}/${ROUNDS} rounds signed the same call twice`);
});

// Control (passes on 0.4.6): the SAME harness, two processes on one WAL, but no compaction in between.
// B's record survives, so the pre-sign guard + fake-RPC reconciliation (PENDING_WINDOW) block the retry.
// This shows the failure above is caused by the cross-process compaction, not by the harness.
test("control: same harness without the other process's compaction -> retry is blocked, one signature", async (t) => {
  const fakes = await startFakes();
  const dir = mkdtempSync(join(tmpdir(), "p02c-"));
  const walPath = join(dir, "wal.jsonl");
  const A = startCli("A", { origin: fakes.origin, walPath, pauseCompactRename: false });
  const B = startCli("B", { origin: fakes.origin, walPath, pauseCompactRename: false });
  t.after(async () => {
    A.kill();
    B.kill();
    await fakes.close();
  });
  for (const p of [A, B]) {
    await withTimeout(p.send("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "p02-test-app", version: "0" } }).response, 15_000, `${p.label} initialize`);
  }
  await withTimeout(A.call("fill_tool", { i: 0 }).response, 20_000, "A one paid call"); // A is active on the same WAL
  const heldP = fakes.holdNext("same_tool");
  const first = B.call("same_tool", { q: "same" });
  await withTimeout(heldP, 20_000, "B signature #1 at payee");
  fakes.dropHeld();
  const firstRes = await withTimeout(first.response, 30_000, "B first call result");
  assert.equal(sc(firstRes).outcomeState, "OUTCOME_UNKNOWN");
  const rpcBefore = fakes.rpcCalls.length;
  const retryRes = await withTimeout(B.call("same_tool", { q: "same" }).response, 30_000, "B retry result");
  const sigs = fakes.paid.filter((p) => p.tool === "same_tool");
  const retryErr = String(sc(retryRes).error ?? "");
  console.log(`  control: signatures=${sigs.length}; fake RPC calls during retry=${fakes.rpcCalls.length - rpcBefore}; retry error="${retryErr.slice(0, 90)}"`);
  assert.equal(sigs.length, 1);
  assert.match(retryErr, /Blocked duplicate paid MCP retry/);
});
