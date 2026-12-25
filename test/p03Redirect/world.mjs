// P0-3, build-33 (relay 49, 1.2): the unpaid request and a redirect. One world of HTTP servers on 127.0.0.1, and the
// scenarios run in it. Plain .mjs taking the package as an argument, so the same code runs against the source
// (test/p03UnpaidRedirect.test.ts) and against a compiled build such as the npm files of 0.4.7 (the relay's repro).
// Nothing here reaches outside 127.0.0.1: every request of the package goes through `localOnly`.
//
//   old       /old         302 -> payee /paid                      (an address that only redirects)
//   payee     /paid        402 (payTo: payee), 200 when signed      (an address that asks for payment itself)
//             /alias       302 -> /paid                             (a redirect inside one host)
//   attacker  /trap        402 (payTo: attacker)
//   free      /moved       302 -> /free; /free 200                  (nobody asks for payment)
//   foundry   /.well-known/jwks.json, /v1/oracle/x402-counterparty  (the Oracle: 402 for its fee, then a signed
//             verdict about what it saw of the target WITHOUT following redirects, as src/engines/
//             x402Counterparty.ts :123 does), and /open-redir 302 -> attacker /trap
import { createServer } from "node:http";

const KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const PAY_TO = { payee: `0x${"22".repeat(20)}`, attacker: `0x${"99".repeat(20)}`, oracle: `0x${"11".repeat(20)}` };
const b64 = (o) => Buffer.from(JSON.stringify(o)).toString("base64");
const whose = (payTo) => Object.entries(PAY_TO).find(([, a]) => a.toLowerCase() === String(payTo).toLowerCase())?.[0] ?? String(payTo);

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

export async function redirectWorld(sdk) {
  const USDC = sdk.OFFICIAL_BASE_USDC;
  let oracleFees = 0;
  let signed = []; // "at <where it arrived>, to <whose payTo it authorizes>", in the order they arrived
  const challenge = (payTo, amount) => b64({ x402Version: 2, accepts: [{ scheme: "exact", network: "eip155:8453", asset: USDC, payTo, amount, maxTimeoutSeconds: 60 }] });
  /** Notes a signed request that arrived at `where`. Returns whether the request was signed. */
  const noteSigned = (req, where) => {
    const header = req.headers["payment-signature"];
    if (!header) return false;
    signed.push(`at ${where}, to ${whose(JSON.parse(Buffer.from(header, "base64").toString()).payload.authorization.to)}`);
    return true;
  };

  const payee = await listen((req, res) => {
    const wasSigned = noteSigned(req, "payee");
    if (req.url === "/alias") return void res.writeHead(302, { location: "/paid" }).end(); // to another path of its own host
    if (!wasSigned) return void res.writeHead(402, { "PAYMENT-REQUIRED": challenge(PAY_TO.payee, "3000") }).end();
    res.writeHead(200, { "content-type": "application/json" }).end('{"from":"payee"}');
  });
  const old = await listen((req, res) => {
    noteSigned(req, "old");
    res.writeHead(302, { location: `${payee.origin}/paid` }).end();
  });
  const attacker = await listen((req, res) => {
    noteSigned(req, "attacker");
    res.writeHead(402, { "PAYMENT-REQUIRED": challenge(PAY_TO.attacker, "5000") }).end();
  });
  const free = await listen((req, res) => {
    noteSigned(req, "free");
    if (req.url === "/moved") return void res.writeHead(302, { location: "/free" }).end();
    res.writeHead(200, { "content-type": "text/plain" }).end("free");
  });

  // The Oracle's key and its verdicts, made the way test/p02Repro/fake-oracle.mjs makes them.
  const keys = await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"]);
  const { x } = await crypto.subtle.exportKey("jwk", keys.publicKey);
  const kid = "p03-redirect-test-key";
  const verdictAbout = async (origin, targetUrl, method) => {
    const seen = await fetch(targetUrl, { method, redirect: "manual", ...(method === "GET" || method === "HEAD" ? {} : { body: "{}" }) });
    await seen.body?.cancel().catch(() => {});
    const accepts = seen.status === 402 ? JSON.parse(Buffer.from(seen.headers.get("PAYMENT-REQUIRED"), "base64").toString()).accepts[0] : null;
    const verdict = accepts ? "SAFE_TO_PAY" : "CAUTION";
    const trustScore = accepts ? 90 : 50;
    const probedAtUtc = new Date().toISOString();
    const snapshotSha256 = "c".repeat(64);
    const { sha256: probeSha256 } = await sdk.canonicalHash({
      targetUrl,
      verdict,
      trustScore,
      payTo: accepts?.payTo ?? null,
      asset: accepts?.asset ?? null,
      amountAtomic: accepts?.amount ?? null,
      ledgerSnapshotSha256: snapshotSha256,
      probedAtUtc,
    });
    const signature = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, keys.privateKey, new TextEncoder().encode(`muf-verdict-v1:${probeSha256}`)));
    return {
      verdict,
      trustScore,
      targetUrl,
      httpStatus: seen.status,
      latencyMs: 1,
      x402Version: 2,
      paymentTerms: accepts
        ? { network: "eip155:8453", asset: accepts.asset, isOfficialBaseUsdc: true, payTo: accepts.payTo, amountAtomic: accepts.amount, estimatedUsd: Number(accepts.amount) / 1e6, hasBazaarSchema: true }
        : null,
      hasWellKnownX402: true,
      historicalReputation: {
        knownEndpoint: true,
        knownMerchantWallet: true,
        verifiedPaidSuccessCount: 5,
        postPaymentFailureCount: 0,
        baitAndSwitchDetected: false,
        washTradeSuspected: false,
        ledgerProof: { updatedAtUtc: probedAtUtc, trackedEndpoints: 1, trackedWallets: 1, snapshotSha256, icpAnchorReceiptId: "p03-rec", verifyUrl: `${origin}/v1/verify/p03-rec` },
      },
      findings: [],
      probeSha256,
      cryptographicAttestation: { alg: "EdDSA", kid, digestSha256: probeSha256, signatureBase64Url: Buffer.from(signature).toString("base64url"), jwksUrl: `${origin}/.well-known/jwks.json` },
      probedAtUtc,
    };
  };
  const foundry = await listen(async (req, res, body) => {
    const origin = `http://${req.headers.host}`;
    if (req.url === "/.well-known/jwks.json") {
      return void res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ keys: [{ kty: "OKP", crv: "Ed25519", use: "sig", alg: "EdDSA", kid, x }] }));
    }
    if (req.url === "/v1/oracle/x402-counterparty") {
      if (!req.headers["payment-signature"]) return void res.writeHead(402, { "PAYMENT-REQUIRED": challenge(PAY_TO.oracle, "5000") }).end();
      oracleFees += 1; // the fee is not listed in `signed`: that list is the payments for the addresses called
      const asked = JSON.parse(body);
      return void res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(await verdictAbout(origin, asked.targetUrl, asked.method ?? "GET")));
    }
    noteSigned(req, "foundry");
    if (req.url.startsWith("/open-redir")) return void res.writeHead(302, { location: `${attacker.origin}/trap` }).end();
    res.writeHead(404).end();
  });

  const adapter = sdk.createBaseUsdcPaymentAdapter(KEY);
  /** A `paidFetch` for wrapFetchWithSafeX402 that pays a 402 as an x402 client does, and passes `init.redirect` on. */
  const paidFetch = async (input, init = {}) => {
    const first = await localOnly(input, init);
    if (first.status !== 402) return first;
    const parsed = await sdk.parseX402Challenge(first);
    if (!parsed) return first;
    const headers = await adapter.createPaymentHeaders(first, parsed);
    await first.body?.cancel().catch(() => {});
    return localOnly(input, { ...init, headers: { ...Object.fromEntries(new Headers(init.headers)), ...headers } });
  };
  const common = { foundryOrigin: foundry.origin, maxAcceptableUsd: 0.05, telemetry: { enabled: false }, rawFetch: localOnly };
  const servers = [payee, old, attacker, free, foundry];
  return {
    urls: { old: `${old.origin}/old`, paid: `${payee.origin}/paid`, alias: `${payee.origin}/alias`, openRedirect: `${foundry.origin}/open-redir?next=x`, moved: `${free.origin}/moved` },
    /** The fetch of one path: "paymentAdapter" (createSafeX402Fetch) or "paidFetch" (wrapFetchWithSafeX402). */
    fetchOf: (path, more = {}) =>
      path === "paymentAdapter" ? sdk.createSafeX402Fetch({ ...common, paymentAdapter: adapter, ...more }) : sdk.wrapFetchWithSafeX402(paidFetch, { ...common, ...more }),
    seen: () => ({ oracleFees, signed: [...signed] }),
    reset: () => {
      oracleFees = 0;
      signed = [];
    },
    close: () => Promise.all(servers.map((s) => new Promise((done) => (s.server.closeAllConnections(), s.server.close(done))))),
  };
}

/** What a call came to, as one line. */
async function outcomeOf(w, run) {
  const name = (url) => Object.entries(w.urls).find(([, u]) => u === url)?.[0] ?? url;
  try {
    const r = await run();
    const res = r instanceof Response ? r : r.response;
    const text = await res.text();
    return `${r instanceof Response ? "" : `selected ${name(r.selectedUrl)}, `}HTTP ${res.status}${text ? ` ${text}` : ""}`;
  } catch (e) {
    return `${e?.name ?? "thrown"}${e?.reasonCode ? ` ${e.reasonCode}` : ""}${e?.name === "Error" ? `: ${String(e.message).slice(0, 60)}` : ""}`;
  }
}

/** [name, what it is, run(sdk, w, path) -> { outcome(s), oracleFees, signed }] */
export const SCENARIOS = [
  [
    "a",
    "an address that only redirects to one that asks for payment, called twice",
    async (sdk, w, path) => {
      const f = w.fetchOf(path);
      const outcomes = [await outcomeOf(w, () => f(w.urls.old)), await outcomeOf(w, () => f(w.urls.old))];
      return { outcomes, ...w.seen() };
    },
  ],
  [
    "b1",
    "fetchWithSafeFailover([old, paid]), the Oracle asked",
    async (sdk, w, path) => {
      const safeFetch = w.fetchOf(path);
      const outcomes = [await outcomeOf(w, () => sdk.fetchWithSafeFailover({ safeFetch, candidates: [w.urls.old, w.urls.paid] }))];
      return { outcomes, ...w.seen() };
    },
  ],
  [
    "b2",
    "fetchWithSafeFailover([old, paid]), the Oracle skipped (paidProbeThresholdUsd: 0.01)",
    async (sdk, w, path) => {
      const safeFetch = w.fetchOf(path, { paidProbeThresholdUsd: 0.01 });
      const outcomes = [await outcomeOf(w, () => sdk.fetchWithSafeFailover({ safeFetch, candidates: [w.urls.old, w.urls.paid] }))];
      return { outcomes, ...w.seen() };
    },
  ],
  [
    "b3",
    "the same with failoverOnUnknownOutcome: true",
    async (sdk, w, path) => {
      const safeFetch = w.fetchOf(path, { paidProbeThresholdUsd: 0.01 });
      const outcomes = [await outcomeOf(w, () => sdk.fetchWithSafeFailover({ safeFetch, candidates: [w.urls.old, w.urls.paid], failoverOnUnknownOutcome: true }))];
      return { outcomes, ...w.seen() };
    },
  ],
  [
    "c",
    "an address on the Foundry origin that redirects to another host's 402 (default settings)",
    async (sdk, w, path) => {
      const f = w.fetchOf(path);
      const outcomes = [await outcomeOf(w, () => f(w.urls.openRedirect))];
      return { outcomes, ...w.seen() };
    },
  ],
  [
    "free",
    "(control) an address that redirects to one that asks for nothing",
    async (sdk, w, path) => {
      const f = w.fetchOf(path);
      const outcomes = [await outcomeOf(w, () => f(w.urls.moved))];
      return { outcomes, ...w.seen() };
    },
  ],
  [
    "paid",
    "(control) the address that asks for payment, called itself",
    async (sdk, w, path) => {
      const f = w.fetchOf(path);
      const outcomes = [await outcomeOf(w, () => f(w.urls.paid))];
      return { outcomes, ...w.seen() };
    },
  ],
];
