// P0-2, 05zd / 05ze decision 4 (proposed in AI Lounge, 2026-12-16): a process that really dies at a fixed point of a
// paid call, then a restarted process and a live one on the same WAL call the same call at the same time. Counted on
// the fake chain (the payee marks a nonce settled when it receives the signed request; the fake RPC answers
// authorizationState from that), per call:
//   f1a  killed right after its SIGNED_IN_FLIGHT record is durable, inside the payment lock, before sending
//   f1b  killed after the lock was released, right before the signed request is sent
//        -> while the authorization's window is open: 0 settlements; both later calls are refused (the attempt is
//           not proven unsettled yet). This 0 is part of the pass rule (05zd review 5).
//        -> once the window is over (the fake RPC's block time pinned at the end of the killed attempt's window,
//           validBefore + 6 s; in the window it is pinned at its signing second): both call at once; the first to reconcile
//           writes RECONCILED_NOT_SETTLED and signs in the same call; the other is refused (ran together, or found
//           that call's new attempt in flight). Exactly 1 settlement (05zd review 2).
//   f2   the payee has the payment (settled on the fake chain) and the process is killed before the answer
//        -> both later calls (all inside the 120 s cooldown) are refused; the record ends RECONCILED_SETTLED.
//           Exactly 1 settlement, counted only for calls that started before the settle was known or inside the
//           cooldown (05zd review 1).
// The MCP CLI path is used (no failoverOnUnknownOutcome; 05zd review 4). The SDK is not changed (test code only).
// Usage: node test/p02Repro/crash-exactly-once.repro.mjs [<dist>]
// A copy of the dist whose paid section signs without waiting for the reconciliation must fail (05zd: mutation).
import { test as nodeTest } from "node:test";
import { withCiAnnotations } from "./ci-annotations.mjs";
// 05zm E: on GitHub, one ::error with every failed test of this file.
const test = withCiAnnotations(nodeTest, "crash-exactly-once (05ze decision 4) failed");
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
const DIST = process.argv[2] && !process.argv[2].startsWith("-") ? process.argv[2] : join(HERE, "..", "..", "packages", "x402-safe-fetch", "dist");
const PRELOAD = pathToFileURL(join(HERE, "preload.mjs")).href;
const CRASH_PRELOAD = pathToFileURL(join(HERE, "crash-preload.mjs")).href;
const THROWAWAY_KEY = "0x" + "88".repeat(32); // the repo tests' never-funded key
const USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const PAYEE = "0x" + "55".repeat(20);
const CHALLENGE_B64 = Buffer.from(
  JSON.stringify({ x402Version: 2, accepts: [{ scheme: "exact", network: "eip155:8453", asset: USDC, payTo: PAYEE, amount: "500", maxTimeoutSeconds: 30 }] }),
).toString("base64");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const withTimeout = (p, ms, what) => {
  let t;
  return Promise.race([p, new Promise((_, rej) => (t = setTimeout(() => rej(new Error(`timeout: ${what}`)), ms)))]).finally(() => clearTimeout(t));
};

// ---------- fake Foundry origin + payee + fake chain RPC (127.0.0.1 only) ----------
function startFakes() {
  // blockTs: the fake chain's latest block time, pinned (seconds), or null for the real clock.
  // requests: every tools/call the origin received (05zj D), with its path, raw body and payment signature.
  const st = { paid: [], settled: new Set(), blockTs: null, onPaid: null, requests: [] };
  const server = createServer((req, res) => {
    let raw = "";
    req.on("data", (c) => (raw += c));
    req.on("end", () => {
      const json = (o) => {
        try {
          res.setHeader("content-type", "application/json");
          res.end(JSON.stringify(o));
        } catch {}
      };
      const body = raw ? JSON.parse(raw) : {};
      if (req.url.startsWith("/rpc")) {
        if (body.method === "eth_getBlockByNumber") {
          const ts = st.blockTs ?? Math.floor(Date.now() / 1000);
          return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { number: "0x100", timestamp: "0x" + ts.toString(16), hash: "0x" + "ab".repeat(32) } });
        }
        if (body.method === "eth_call") {
          const data = String(body.params?.[0]?.data ?? body.params?.[0]?.input ?? "");
          const nonce = ("0x" + data.slice(-64)).toLowerCase();
          return json({ jsonrpc: "2.0", id: body.id ?? 1, result: "0x" + (st.settled.has(nonce) ? "1" : "0").padStart(64, "0") });
        }
        return json({ jsonrpc: "2.0", id: body.id ?? 1, result: "0x" + "0".repeat(64) });
      }
      if (body.method !== "tools/call") return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { tools: [] } });
      const sigB64 = req.headers["payment-signature"];
      st.requests.push({ proc: String(req.headers["x-p02-proc"] ?? "?"), path: req.url, method: req.method, body: raw, signature: sigB64 ?? null });
      if (!sigB64) {
        return json({ jsonrpc: "2.0", id: body.id ?? 1, result: { isError: true, structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: CHALLENGE_B64 } } });
      }
      const sig = JSON.parse(Buffer.from(String(sigB64), "base64").toString("utf8"));
      const nonce = String(sig?.payload?.authorization?.nonce ?? "").toLowerCase();
      st.paid.push({ proc: String(req.headers["x-p02-proc"] ?? "?"), nonce, at: Date.now() });
      st.settled.add(nonce); // the payee settles it on chain
      if (st.onPaid && st.onPaid(String(req.headers["x-p02-proc"] ?? "?")) === "noAnswer") return; // f2: never answered
      json({ jsonrpc: "2.0", id: body.id ?? 1, result: { content: [{ type: "text", text: "{}" }], structuredContent: { ok: true } } });
    });
  });
  return new Promise((resolve) =>
    server.listen(0, "127.0.0.1", () =>
      resolve({
        origin: `http://127.0.0.1:${server.address().port}`,
        st,
        close: () => {
          server.closeAllConnections?.();
          return new Promise((r) => server.close(r));
        },
      }),
    ),
  );
}

// ---------- a real `cli.js mcp` process ----------
function startCli(label, { origin, walPath, crashAt = "", crashOut = "" }) {
  const env = { ...process.env };
  delete env.MAX_PAYMENT_USD;
  delete env.SESSION_BUDGET_USD;
  Object.assign(env, {
    EVM_PRIVATE_KEY: THROWAWAY_KEY,
    FOUNDRY_BASE_URL: origin,
    FOUNDRY_WAL_PATH: walPath,
    P02_LOCAL_ORIGIN: origin,
    P02_PROC_LABEL: label,
    P02_DIST: DIST,
    P02_CRASH_AT: crashAt,
    P02_CRASH_OUT: crashOut,
    P02_PAUSE_COMPACT_RENAME: "0",
    P02_PAUSE_ARMED_APPEND: "0",
  });
  const child = spawn(process.execPath, ["--import", PRELOAD, "--import", CRASH_PRELOAD, join(DIST, "cli.js"), "mcp"], { env, stdio: ["pipe", "pipe", "pipe", "ipc"] });
  let buf = "";
  let stderr = "";
  let dead = false;
  const waiters = new Map();
  const exited = new Promise((r) => child.on("exit", (code, signal) => r({ code, signal })));
  child.on("exit", () => {
    dead = true;
    for (const w of waiters.values()) w({ killed: true });
    waiters.clear();
  });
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
  child.stdin.on("error", () => {});
  // 05zj D: the records of this process's first WAL read (crash-preload.mjs 3).
  let gotView;
  const firstView = new Promise((r) => (gotView = r));
  // 05zzd: the answer to a warm-up request (crash-preload.mjs 4).
  const warmWaiters = [];
  child.on("message", (m) => {
    if (m?.t === "firstWalView") gotView(m.records);
    if (m?.t === "warmed") warmWaiters.splice(0).forEach((w) => w(m));
  });
  let nextId = 1;
  const api = {
    label,
    exited,
    firstView,
    get dead() {
      return dead;
    },
    get stderr() {
      return stderr;
    },
    send(method, params) {
      const id = nextId++;
      if (dead) return Promise.resolve({ killed: true });
      const p = new Promise((r) => waiters.set(id, r));
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      return p;
    },
    call: (args) => api.send("tools/call", { name: "crash_tool", arguments: args }),
    /** 05zzd: takes and gives back the lock of another WAL once, so this process has read its own identity. */
    warm(otherWal) {
      const got = new Promise((r) => warmWaiters.push(r));
      child.send({ t: "warmLock", walPath: otherWal });
      return withTimeout(got, 60_000, `${label} warm-up`);
    },
    kill: () => child.kill("SIGKILL"),
  };
  return api;
}
async function startReady(label, opts) {
  const p = startCli(label, opts);
  const init = await withTimeout(p.send("initialize", { protocolVersion: "2025-11-25", capabilities: {}, clientInfo: { name: "p02-crash", version: "0" } }), 30_000, `${label} initialize`);
  if (init.killed) throw new Error(`${label} exited at start: ${p.stderr.slice(0, 300)}`);
  return p;
}

function walRecords(walPath) {
  const byId = new Map();
  if (!existsSync(walPath)) return [];
  for (const line of readFileSync(walPath, "utf8").split("\n")) {
    if (!line.trim()) continue;
    let e;
    try {
      e = JSON.parse(line);
    } catch {
      continue;
    }
    if (e.op === "insert" && e.record) byId.set(e.record.attemptId, { ...e.record });
    else if (e.op === "patch" && byId.has(e.attemptId)) Object.assign(byId.get(e.attemptId), e.patch);
  }
  return [...byId.values()];
}
function outcome(msg) {
  if (msg.killed) return "killed";
  if (!msg.result?.isError) return "paid";
  const e = String(msg.result?.structuredContent?.error ?? "");
  if (/unresolved attempt \S+ /.test(e)) return "unresolved";
  if (/while this call was waiting/.test(e)) return "settledTogether";
  if (/in flight when this call arrived and is no longer in the WAL/.test(e)) return "gone";
  if (/automatic retry paused during cooldown/.test(e)) return "cooldown";
  if (/\(RECONCILED_SETTLED\), response was lost/.test(e)) return "reconciledSettled";
  return `other: ${e.slice(0, 200)}`;
}
// 05zj D: the digest of an MCP paid call, worked out here from the request itself, not with the SDK's code: SHA-256 of
// "POST\n<url>\ntools/call\n<tool name>\n<arguments, keys sorted (RFC 8785 for these plain values)>" (the transient
// JSON-RPC id is not part of it).
const jcs = (v) =>
  v === null || typeof v !== "object"
    ? JSON.stringify(v)
    : Array.isArray(v)
      ? `[${v.map(jcs).join(",")}]`
      : `{${Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => `${JSON.stringify(k)}:${jcs(v[k])}`).join(",")}}`;
const digestOfRequest = (url, body) => {
  const msg = JSON.parse(body);
  return createHash("sha256").update(`POST\n${url}\ntools/call\n${msg.params.name}\n${jcs(msg.params.arguments)}`).digest("hex");
};
const nonceOfSignature = (b64) => JSON.parse(Buffer.from(String(b64), "base64").toString("utf8"))?.payload?.authorization?.nonce;
// What the restarted process read back from the WAL for the killed call: the one SIGNED_IN_FLIGHT record of its first
// read must name the killed call's request (digest, character for character) and its signed payment (nonce).
async function checkReadBack(at, x2, expected) {
  const records = await withTimeout(x2.firstView, 30_000, `${x2.label}'s first WAL read`);
  const left = records.filter((r) => r.state === "SIGNED_IN_FLIGHT");
  P(`${at} readBack digest=${left[0]?.requestDigest} expected=${expected.digest} nonce=${left[0]?.nonce} expected=${expected.nonce} (from ${expected.from})`);
  assert.equal(left.length, 1, `${at}: the restarted process did not read back exactly one SIGNED_IN_FLIGHT record`);
  assert.equal(left[0].requestDigest, expected.digest, `${at}: the record read back does not name the killed call's request (requestDigest)`);
  assert.equal(left[0].nonce, expected.nonce, `${at}: the record read back does not carry the signed payment's nonce`);
}
// 05zzd (outside bundle 2, Gemini): the restarted process and the live one were just started; before they are
// called at once, each reads its own lock identity (Windows: reg.exe) by taking another WAL's lock once, so that
// reading does not eat into the 5 s lock wait on a slow runner. The product is not changed (05zzd: taking the
// identity before the wait's deadline is a candidate for later, a matter of availability, not of safety).
async function warmBoth(at, walPath, ...procs) {
  const ws = await Promise.all(procs.map((p) => p.warm(join(dirname(walPath), `warm-${p.label}.jsonl`))));
  P(`${at} warm-up ms=${JSON.stringify(ws.map((w) => [w.label, w.ms]))}`);
  for (const w of ws) assert.ok(!w.error, `SETUP: ${w.label}'s warm-up failed: ${w.error}`);
}
const REFUSED_AFTER_SETTLE =new Set(["settledTogether", "cooldown", "reconciledSettled", "gone"]);
const P = (s) => console.log(`P02CRASH ${s}`);

async function setup(t) {
  const fakes = await startFakes();
  const walPath = join(mkdtempSync(join(tmpdir(), "p02crash-")), "wal.jsonl");
  const procs = [];
  t.after(async () => {
    for (const p of procs) if (!p.dead) p.kill();
    await fakes.close();
  });
  const crashOut = join(dirname(walPath), "crash-out.json");
  const start = async (label, crashAt) => {
    const p = await startReady(label, { origin: fakes.origin, walPath, crashAt, crashOut: crashAt ? crashOut : "" });
    procs.push(p);
    return p;
  };
  const crashNote = () => JSON.parse(readFileSync(crashOut, "utf8"));
  return { fakes, st: fakes.st, walPath, start, crashNote };
}

for (const at of ["f1a", "f1b"]) {
  test(`P0-2 crash ${at}: killed ${at === "f1a" ? "inside the lock right after the record is durable" : "after the lock, right before the send"} -> 0 settlements while the window is open, then exactly 1`, { timeout: 180_000 }, async (t) => {
    const { fakes, st, walPath, start, crashNote } = await setup(t);
    const x = await start("X", at);
    const first = await withTimeout(x.call({ k: 1 }), 30_000, "X's call");
    const exit = await withTimeout(x.exited, 10_000, "X's exit");
    assert.equal(first.killed, true, `X was not killed at ${at}: ${JSON.stringify(first).slice(0, 300)}`);
    assert.equal(st.paid.length, 0, "the payee got a payment from the process killed before sending");
    const left = walRecords(walPath);
    assert.deepEqual(left.map((r) => r.state), ["SIGNED_IN_FLIGHT"], "the killed call's record is not the one durable SIGNED_IN_FLIGHT");

    // The fake chain's block time is pinned (it does not move with the local clock; review of 04-build-11 F1):
    //  - in the window: the killed attempt's signing second, so the window cannot close however slow this runner is;
    //  - after it: exactly the end of the killed attempt's window (validBefore + 6 s). An attempt signed 2 s or more
    //    after the kill has validBefore >= kill + 32 s, so its own window (to >= kill + 38 s) is still open at that
    //    block time, as on a real chain.
    const vbOld = Number(left[0].validBefore);
    const signedAtS = vbOld - 30; // maxTimeoutSeconds 30
    st.blockTs = signedAtS;

    // The window is open: the restarted process and a live one call the same call at once.
    const x2 = await start("X2");
    const y = await start("Y");
    await warmBoth(at, walPath, x2, y);
    const inWindow = await withTimeout(Promise.all([x2.call({ k: 1 }), y.call({ k: 1 })]), 60_000, "calls in the window");
    const inWindowOut = inWindow.map(outcome);
    P(`${at} exit=${JSON.stringify(exit)} inWindow=${JSON.stringify(inWindowOut)} settlements=${st.paid.length}`);
    // 05zj D: the restarted process read back the killed call's request and payment. f1b: the signed request X was
    // about to send. f1a: no request was built yet; its digest from X's own unpaid request of that call (as the origin
    // received it), its nonce from the record X had just made durable (what X signed).
    const note = crashNote();
    if (at === "f1b") {
      const s = note.aboutToSend;
      await checkReadBack(at, x2, { digest: digestOfRequest(s.url, s.body), nonce: nonceOfSignature(s.signature), from: "the signed request X was about to send" });
    } else {
      const unpaid = st.requests.find((r) => r.proc === "X" && !r.signature);
      assert.ok(unpaid, "the origin got no unpaid request from X");
      await checkReadBack(at, x2, { digest: digestOfRequest(`${fakes.origin}${unpaid.path}`, unpaid.body), nonce: note.recorded.nonce, from: "X's unpaid request; the nonce X recorded" });
    }
    assert.equal(st.paid.length, 0, "a payment was signed and settled while the killed call's authorization could still settle");
    assert.deepEqual(inWindowOut, ["unresolved", "unresolved"], "a call in the window was not refused as unresolved");

    // The window is over (block time pinned at the end of the killed attempt's window; see above).
    while (Math.floor(Date.now() / 1000) < signedAtS + 2) await sleep(100);
    st.blockTs = vbOld + 6;
    const after = await withTimeout(Promise.all([x2.call({ k: 1 }), y.call({ k: 1 })]), 60_000, "calls after the window");
    const afterOut = after.map(outcome);
    const states = walRecords(walPath).map((r) => r.state).sort();
    P(`${at} afterWindow=${JSON.stringify(afterOut)} settlements=${st.paid.length} walStates=${JSON.stringify(states)}`);
    assert.equal(st.paid.length, 1, "not exactly one settlement once the window was over");
    assert.equal(afterOut.filter((o) => o === "paid").length, 1, "not exactly one of the two calls paid");
    // The other call is refused: as having run together with the paid one, or because it found that call's new
    // attempt in flight (not proven unsettled: the same "wait for the reconciliation" rule).
    assert.ok(afterOut.every((o) => o === "paid" || o === "unresolved" || REFUSED_AFTER_SETTLE.has(o)), `an unexpected answer: ${JSON.stringify(afterOut)}`);
    // build-26 (relay 36, 7): the paid call's record ends SETTLED_CONFIRMED; or RECONCILED_SETTLED, and that only when
    // the other call answered "reconciledSettled": it found that payment settled on chain before the paid call's own
    // answer was recorded, and since build-22 a late SETTLED_CONFIRMED no longer changes that state (walStore.ts,
    // keepReconciledSettled). Up to build-25 this line asked for SETTLED_CONFIRMED alone, and failed in such a run.
    const paidRecordEnds = states.includes("RECONCILED_SETTLED") && afterOut.includes("reconciledSettled") ? "RECONCILED_SETTLED" : "SETTLED_CONFIRMED";
    assert.deepEqual(states, ["RECONCILED_NOT_SETTLED", paidRecordEnds], "the killed call's record did not end RECONCILED_NOT_SETTLED, or the paid call's record did not end as its payment was found");
  });
}

test("P0-2 crash f2: the payee has the payment, the process is killed before the answer -> exactly 1 settlement; the restarted and the live process both refuse", { timeout: 180_000 }, async (t) => {
  const { fakes, st, walPath, start } = await setup(t);
  const x = await start("X");
  st.onPaid = (proc) => {
    if (proc !== "X") return "answer";
    x.kill();
    return "noAnswer";
  };
  const first = await withTimeout(x.call({ k: 2 }), 30_000, "X's call");
  await withTimeout(x.exited, 10_000, "X's exit");
  st.onPaid = null;
  assert.equal(first.killed, true, "X answered though it was to be killed");
  assert.equal(st.paid.length, 1, "the payee did not get X's payment");
  assert.deepEqual(walRecords(walPath).map((r) => r.state), ["SIGNED_IN_FLIGHT"]);

  // Window open (real block clock), both at once, then both again (inside the 120 s cooldown).
  const x2 = await start("X2");
  const y = await start("Y");
  await warmBoth("f2", walPath, x2, y);
  const once = (await withTimeout(Promise.all([x2.call({ k: 2 }), y.call({ k: 2 })]), 60_000, "first calls")).map(outcome);
  // 05zj D: the restarted process read back the request X sent and the payment the payee received.
  const sent = st.requests.find((r) => r.proc === "X" && r.signature);
  assert.ok(sent, "the origin got no signed request from X");
  await checkReadBack("f2", x2, { digest: digestOfRequest(`${fakes.origin}${sent.path}`, sent.body), nonce: nonceOfSignature(sent.signature), from: "the signed request the payee received from X" });
  const twice = (await withTimeout(Promise.all([x2.call({ k: 2 }), y.call({ k: 2 })]), 60_000, "second calls")).map(outcome);
  const states = walRecords(walPath).map((r) => r.state);
  P(`f2 first=${JSON.stringify(once)} second=${JSON.stringify(twice)} settlements=${st.paid.length} walStates=${JSON.stringify(states)}`);
  assert.equal(st.paid.length, 1, "the call was settled more than once");
  assert.ok([...once, ...twice].every((o) => REFUSED_AFTER_SETTLE.has(o)), `a call was not refused: ${JSON.stringify([...once, ...twice])}`);
  assert.deepEqual(states, ["RECONCILED_SETTLED"], "the killed call's record did not end RECONCILED_SETTLED");
});
