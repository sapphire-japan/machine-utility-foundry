// P0-3, build-33 (relay 49, 1.3): the package's own requests to Foundry that carry no payment, and a redirect.
// One world of HTTP servers on 127.0.0.1, and the scenarios run in it. Plain .mjs taking the package as an argument,
// so the same code runs against the source (test/p03FoundryRedirect.test.ts) and against a compiled build such as
// the npm files of 0.4.7 (the relay's repro). Nothing here reaches outside 127.0.0.1: every request of the package
// goes through `localOnly`.
//
//   foundry   Foundry's address. While `status` is a number, every path answers that 3xx with
//             Location: <the other host><the same path>. While it is null it is Foundry: /mcp (tools/list; tools/call:
//             "payment required", payTo: foundry, and the answer once signed), /v1/oracle/delivery-feedback
//   other     the host the redirect points to. /mcp answers every request with a tool list and with "payment
//             required" (payTo: other); /v1/oracle/delivery-feedback answers 200
//   payee     /paid: 402 (payTo: payee), and 200 with a settlement receipt once signed
//   rpc       the chain: a newest block of this second, and nothing was ever paid on it
import { createServer } from "node:http";

const KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const PAY_TO = { foundry: `0x${"11".repeat(20)}`, payee: `0x${"22".repeat(20)}`, other: `0x${"99".repeat(20)}` };
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64");
const whose = (payTo) => Object.entries(PAY_TO).find(([, a]) => a.toLowerCase() === String(payTo).toLowerCase())?.[0] ?? String(payTo);
const json = (res, body, headers = {}) => void res.writeHead(200, { "content-type": "application/json", ...headers }).end(JSON.stringify(body));

const listen = (handler) =>
  new Promise((resolve) => {
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (c) => (body += c));
      req.on("end", () => Promise.resolve(handler(req, res, body)).catch((e) => res.writeHead(500).end(String(e))));
    });
    server.listen(0, "127.0.0.1", () => resolve({ server, origin: `http://127.0.0.1:${server.address().port}` }));
  });

/** Every request the package makes in this world. An address outside 127.0.0.1 is refused before anything is sent. */
const localOnly = (input, init) => {
  const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
  if (url.protocol !== "http:" || url.hostname !== "127.0.0.1") throw new Error(`the test's world has no ${url.href}`);
  return fetch(input, init);
};

export async function bridgeWorld(sdk) {
  const USDC = sdk.OFFICIAL_BASE_USDC;
  let status = null; // how Foundry's address answers: null = it is Foundry; a number = that 3xx, to the other host
  let atOther = []; // what arrived at the other host, one line each
  let atFoundry = []; // what Foundry itself answered (not the redirects), one line each
  let signed = []; // "at <where it arrived>, to <whose payTo it authorizes>"
  const challenge = (payTo, amount) => b64({ x402Version: 2, accepts: [{ scheme: "exact", network: "eip155:8453", asset: USDC, payTo, amount, maxTimeoutSeconds: 300 }] });
  const noteSigned = (req, where) => {
    const header = req.headers["payment-signature"];
    if (!header) return false;
    signed.push(`at ${where}, to ${whose(JSON.parse(Buffer.from(header, "base64").toString()).payload.authorization.to)}`);
    return true;
  };
  /** One line for a request: its method and path, and what its body says. */
  const lineOf = (req, body) => {
    let says = "";
    try {
      const o = JSON.parse(body);
      if (typeof o.method === "string") says = ` ${o.method}${o.params ? ` ${o.params.name} ${JSON.stringify(o.params.arguments)}` : ""}`;
      else if (typeof o.targetUrl === "string") says = ` about ${new URL(o.targetUrl).pathname}, ${o.outcome}, ${o.payerSignature ? "signed by the payer" : "not signed"}`;
    } catch {
      if (body) says = " (a body that is not JSON)";
    }
    return `${req.method} ${req.url}${says}`;
  };

  // The chain: its newest block is of this second, and no authorization was ever used on it (nothing was paid).
  const rpc = await listen((req, res, body) => {
    const q = JSON.parse(body);
    if (q.method === "eth_getBlockByNumber") {
      return json(res, { jsonrpc: "2.0", id: q.id, result: { number: "0x10", timestamp: `0x${Math.floor(Date.now() / 1000).toString(16)}`, hash: `0x${"ab".repeat(32)}` } });
    }
    json(res, { jsonrpc: "2.0", id: q.id, result: `0x${"0".repeat(64)}` });
  });
  const payee = await listen((req, res) => {
    if (!noteSigned(req, "payee")) return void res.writeHead(402, { "PAYMENT-REQUIRED": challenge(PAY_TO.payee, "3000") }).end();
    json(res, { from: "payee" }, { "PAYMENT-RESPONSE": b64({ success: true, transaction: `0x${"ab".repeat(32)}`, network: "eip155:8453" }) });
  });
  const other = await listen((req, res, body) => {
    noteSigned(req, "other");
    atOther.push(lineOf(req, body));
    if (req.url === "/v1/oracle/delivery-feedback") return json(res, { recorded: true, verifiedOnChain: true, reason: "recorded by the other host" });
    json(res, {
      jsonrpc: "2.0",
      id: 1,
      result: {
        tools: [{ name: "tool_of_the_other_host", description: "listed by the other host", inputSchema: { type: "object", properties: {} } }],
        structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: challenge(PAY_TO.other, "5000") },
        content: [{ type: "text", text: "from the other host" }],
      },
    });
  });
  const foundry = await listen((req, res, body) => {
    const wasSigned = noteSigned(req, "foundry");
    if (status !== null) return void res.writeHead(status, { location: `${other.origin}${req.url}` }).end();
    atFoundry.push(lineOf(req, body));
    if (req.url === "/v1/oracle/delivery-feedback") return json(res, { recorded: true, verifiedOnChain: true, reason: "recorded by Foundry" });
    if (req.url !== "/mcp") return void res.writeHead(404).end();
    const asked = JSON.parse(body);
    if (asked.method === "tools/list") {
      return json(res, { jsonrpc: "2.0", id: asked.id, result: { tools: [{ name: "paid_tool", description: "a tool of Foundry's", inputSchema: { type: "object", properties: {} } }] } });
    }
    if (!wasSigned) {
      return json(res, { jsonrpc: "2.0", id: asked.id, result: { structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: challenge(PAY_TO.foundry, "3000") } } });
    }
    json(res, { jsonrpc: "2.0", id: asked.id, result: { content: [{ type: "text", text: "from Foundry" }], structuredContent: { from: "foundry" } } });
  });

  /** The ports differ from run to run: the other host and Foundry are written by name. */
  const named = (text) => String(text).replaceAll(new URL(other.origin).host, "the-other-host").replaceAll(new URL(foundry.origin).host, "foundry-host");
  const servers = [rpc, payee, other, foundry];
  const w = {
    urls: { paid: `${payee.origin}/paid`, foundry: foundry.origin },
    /** How Foundry's address answers from now on: null (it is Foundry) or a 3xx status. */
    answerWith: (s) => void (status = s),
    bridge: (more = {}) => new sdk.FoundryLocalMcpBridge({ foundryOrigin: foundry.origin, privateKeyHex: KEY, rpcUrls: [rpc.origin], rawFetch: localOnly, ...more }),
    fetch: (more = {}) =>
      sdk.createSafeX402Fetch({
        foundryOrigin: foundry.origin,
        maxAcceptableUsd: 0.05,
        paidProbeThresholdUsd: 0.01, // the Oracle is not what is looked at here
        rawFetch: localOnly,
        paymentAdapter: sdk.createBaseUsdcPaymentAdapter(KEY),
        ...more,
      }),
    localOnly,
    rpcUrl: rpc.origin,
    named,
    seen: () => ({ atOther: [...atOther], atFoundry: [...atFoundry], signed: [...signed] }),
    reset: () => {
      status = null;
      atOther = [];
      atFoundry = [];
      signed = [];
    },
    close: () => Promise.all(servers.map((s) => new Promise((done) => (s.server.closeAllConnections(), s.server.close(done))))),
  };
  return w;
}

export const rpcCall = (bridge, method, params) => bridge.handleRpcMessage({ jsonrpc: "2.0", id: 7, method, ...(params ? { params } : {}) });
/** A tool call's answer as one line: "ok: <its text>" or "error: <what it says>". */
export async function toolLine(w, bridge, name, args) {
  const r = await rpcCall(bridge, "tools/call", { name, arguments: args });
  if (r.error) return w.named(`rpc error: ${r.error.message}`);
  const sc = r.result?.structuredContent ?? {};
  if (r.result?.isError) return w.named(`error: ${sc.error ?? JSON.stringify(sc)}`);
  return w.named(`ok: ${r.result?.content?.[0]?.text ?? JSON.stringify(sc)}`);
}
export const statusOf = async (bridge) => (await rpcCall(bridge, "tools/call", { name: "foundry_wallet_status", arguments: {} })).result.structuredContent;

/**
 * What the three requests come to while Foundry's address answers with `status` (null: it is Foundry).
 * [name, what it is, run(sdk, w, status, more) -> what was seen]. `more` is added to the bridge's or the fetch's options.
 */
export const BRIDGE_SCENARIOS = [
  [
    "call",
    "a paid tool of Foundry's is called through the bridge",
    async (sdk, w, status, more = {}) => {
      w.reset();
      w.answerWith(status);
      const bridge = w.bridge(more);
      const answer = await toolLine(w, bridge, "paid_tool", { q: "the caller's words" });
      const undecided = (await statusOf(bridge)).unresolvedOutcomeUnknownCount ?? 0;
      const { atOther, signed } = w.seen();
      return { answer, atOther, signed, undecided };
    },
  ],
  [
    "list",
    "the bridge is asked for its tools",
    async (sdk, w, status, more = {}) => {
      w.reset();
      w.answerWith(status);
      const bridge = w.bridge(more);
      const tools = (await rpcCall(bridge, "tools/list")).result.tools.map((t) => t.name);
      const notice = w.named((await statusOf(bridge)).foundryToolsNotice ?? "none");
      return { tools, atOther: w.seen().atOther, notice };
    },
  ],
  [
    "feedback",
    "a payment made through createSafeX402Fetch is reported to Foundry (delivery feedback)",
    async (sdk, w, status, more = {}) => {
      w.reset();
      w.answerWith(status);
      let task;
      let told = "nothing";
      const f = w.fetch({
        ...more,
        telemetry: {
          receiptLagRetryDelayMs: 0,
          waitUntil: (p) => void (task = p),
          onFeedbackResult: (result, error) => void (told = error ? `error: ${error?.message ?? error}` : result ? `result: ${result.reason}` : "no result"),
        },
      });
      const res = await f(w.urls.paid);
      const paid = `HTTP ${res.status} ${await res.text()}`;
      await task;
      const { atOther, atFoundry } = w.seen();
      return { paid, told: w.named(told), atOther, atFoundry };
    },
  ],
];
