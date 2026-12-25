/**
 * P0-3, build-34 (relay 50, 1): the five other lines that cut the dots after a host, or the slashes after a path, with
 * a regular expression.
 *
 * build-33 took /\.+$/ and /\/+$/ out of the rule that makes one address of two spellings (test/p03LongAddress.test.ts
 * says why: on a run that does not reach the end of the string their time grows with the square of its length). The
 * same two expressions were left in five lines that meet the address of the call itself:
 *
 *   x402Headers.ts    normalizeEndpointKey          the host (:48) and the path (:54)
 *   safeFetch.ts      extractNormalizedHostname     the host (:189)
 *   safeFetch.ts      resolveDynamicPriceMultiplier a host written as a key of maxDynamicPriceMultiplierByEndpoint (:221)
 *   mcpStdioBridge.ts assertSafeExternalHttpsUrl    the host (:184)
 *
 * In the MCP bridge that address comes from the agent, which may have it from a page it was given to read, and the
 * bridge answers one message at a time: while one of these lines runs, no other call is answered, and the 30 s the
 * bridge gives `safe_x402_request` do not stop it. The first two lines also meet an address that is not the caller's:
 * the `targetUrl` of the Oracle's verdict, and the addresses of a route plan (the outside review of a92c326, 4).
 *
 *  1. What each of the five gives is, letter for letter, what it gave: the functions as they were are kept in
 *     ./p03LongAddress/asItWas.ts and compared, on addresses made up by hand and on random ones. The two that are not
 *     exported are compared by what a call does: whether a per-endpoint multiplier is applied to it.
 *     (Passes before and after: this is what the fix must not change.)
 *  2. Each takes time in proportion to the length. (Fails before the fix.)
 *  3. Calls that meet such an address end in time: `safe_x402_request` and `createSafeX402Fetch` called with one, an
 *     Oracle that answers about one, a route plan that names one. (Fails before the fix.)
 * The times asked are far from both sides, as in test/p03LongAddress.test.ts: before the fix a run of 120,000 letters
 * took 7 to 9 s each time one of these lines met it, and a call meets them several times (the calls of 3 took 13 s
 * to 3.5 minutes; the bridge's own call ran out of its 30 s and answered ABORTED_BEFORE_SIGNING).
 * No network: Foundry (its keys, its Oracle, its route plan), a payee, the chain and its RPC are the `world` below.
 */
import { generateKeyPairSync, sign } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  FoundryLocalMcpBridge,
  InMemoryPaymentAttemptStore,
  OFFICIAL_BASE_USDC,
  assertSafeExternalHttpsUrl,
  canonicalHash,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  fetchWithSafeFailover,
  normalizeEndpointKey,
} from "../packages/x402-safe-fetch/src/index.js";
import { buildDeliveryFeedbackSigningMessage, withoutTrailing } from "../packages/x402-safe-fetch/src/x402Headers.js";
import * as was from "./p03LongAddress/asItWas.js";

const KEY = `0x${"88".repeat(32)}` as const; // the repo tests' never-funded key
const FOUNDRY = "https://foundry.example.test";
const RPC = "https://rpc.example.test";
const PAYEE = "https://pay.example.test";
const PAY_TO = `0x${"22".repeat(20)}`;
const N = 120_000;
/** One use of one of the functions on one address. Before the fix: 6 s and more. */
const RULE_MS = 1_000;
/** One call. Before the fix: 6 s and more for each time it met the address. */
const CALL_MS = 4_000;
const DOTS = ".".repeat(N);
const SLASHES = "/".repeat(N);
/** A host: "a", N dots, "x". */
const LONG_HOST = `a${DOTS}x`;
/** An address whose host and whose path both hold such a run. */
const LONG_BOTH = `https://${LONG_HOST}/${SLASHES}x`;
/** A long address in a message, without its letters. */
const short = (s: unknown) => (typeof s === "string" && s.length > 200 ? `<${s.length} letters: ${s.slice(0, 12)}...${s.slice(-6)}>` : s);

// A fixed seed: the random addresses are the same on every run.
function seeded(seed: number) {
  const rnd = () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
  const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)]!;
  const run = (ch: string, max: number) => ch.repeat(Math.floor(rnd() * (max + 1)));
  return { rnd, pick, run };
}

/** Addresses made up by hand: runs of "/" and "." at every place, with and without a letter after them. */
function addressesByHand(): string[] {
  const runs = [0, 1, 2, 3, 17];
  const made: string[] = [];
  for (const i of runs) {
    for (const j of runs) {
      const s = "/".repeat(i);
      const d = ".".repeat(j);
      const hosts = [
        "pay.example.test", "PAY.Example.TEST", "a", "a.b", "localhost", "foo.local", "x.nip.io", "icp0.io", "api.ic0.app", "127.0.0.1", "8.8.8.8", "8.8.8",
        "0x7f.0.0.1", "2130706433", "[::1]", "[2606:4700::1111]", "[::ffff:8.8.8.8]", "xn--r8jz45g.example", "u:p@a.b", "@a.b", "",
      ];
      for (const host of hosts) {
        for (const port of ["", ":443", ":0443", ":8443", ":"]) {
          made.push(
            `https://${host}${d}${port}${s}`,
            `https://${host}${d}${port}/paid${s}`,
            `https://${host}${d}${port}/paid${s}x`,
            `https://${host}${d}${port}${s}x${s}`,
            `https://${host}${d}x${port}/paid`,
            `https://${host}${d}${port}/paid${s}?b=2&a=1${s}`,
            `https://${host}${d}${port}/paid${s}#f${s}`,
            `http://${host}${d}${port === ":443" ? ":80" : port}/a${s}b${d}${s}`,
            `https://${host}${d}${port}/${d}${s}`,
            `HTTPS://${host}${d}${port}/a${d}`,
          );
        }
      }
      made.push(`${s}`, `${d}`, `${s}x`, `${d}x`, `x${s}`, `x${d}`, ` ${s}x${d} `, `${s}${d}\n`, `not a url${s}`, `https://${d}${s}`, `https:${s}${d}`);
    }
  }
  return made;
}

/** 40,000 random addresses: 30,000 put together from parts, 10,000 strings of letters that matter to a URL. */
function addressesAtRandom(seed: number): string[] {
  const { rnd, pick, run } = seeded(seed);
  const SCHEMES = ["https://", "https://", "HTTPS://", "http://", "https:\\\\", "https:/", "ftp://", " https://", "", "//"];
  const HOSTS = [
    "pay.example.test", "PAY.Example.TEST", "a", "a.b", "localhost", "LOCALHOST", "foo.local", "x.nip.io", "icp0.io", "127.0.0.1", "8.8.8.8", "0x7f.0.0.1",
    "08.8.8.8", "[::1]", "[::ffff:127.0.0.1]", "[2606:4700::1111]", "xn--r8jz45g.example", "例え.example", "%70ay.example.test", "u:p@a.b", "",
  ];
  const PORTS = ["", "", "", ":443", ":0443", ":80", ":8443", ":", ":00000", ":x"];
  const SEGMENTS = ["paid", "x", "", ".", "..", "%2F", "%2f", "a b", "PAID", "~", "%7E", "カフェ"];
  const TAILS = ["", "", "?b=2&a=1", "?", "?a=1&a=0", "#frag", "?a=1#f", "x", " ", "\n", "\r\n", "?q=//..", "#//..", "?&&", "?=/."];
  const LETTERS = ["/", ".", "x", ":", "?", "#", "%", " ", "\n", "A", "@", "[", "]", "\\", "&", "="];
  const addresses: string[] = [];
  for (let i = 0; i < 30_000; i++) {
    let path = "";
    for (let k = Math.floor(rnd() * 4); k > 0; k--) path += `/${run("/", 5)}${pick(SEGMENTS)}${run(".", 3)}`;
    addresses.push(`${pick(SCHEMES)}${pick(HOSTS)}${run(".", 6)}${pick(["", "", "x"])}${pick(PORTS)}${path}${run("/", 6)}${pick(TAILS)}${run("/", 3)}${run(".", 3)}${pick(["", "", " ", "x"])}`);
  }
  for (let i = 0; i < 10_000; i++) {
    let junk = "";
    for (let k = Math.floor(rnd() * 40); k > 0; k--) junk += pick(LETTERS);
    addresses.push(junk);
  }
  return addresses;
}

/** What a function made of an address: its answer, or what it threw. */
const answerOf = (f: (address: string) => unknown, address: string): string => {
  try {
    return `gave ${String(f(address))}`;
  } catch (e) {
    return `threw ${(e as Error).message}`;
  }
};
/** The inputs on which two functions differ, cut short for the message (five at most). */
const differing = (inputs: Iterable<string>, now: (s: string) => unknown, before: (s: string) => unknown) => {
  const out: string[] = [];
  for (const a of inputs) if (answerOf(now, a) !== answerOf(before, a)) out.push(JSON.stringify(a).slice(0, 200));
  return out.slice(0, 5);
};

// ---------------------------------------------------------------------------------------------------------
// Foundry's signing key for the tests, and what it signs (as test/p03Redirect/world.mjs does).
const ORACLE_KEY = generateKeyPairSync("ed25519");
const KID = "p03-b34-test-key";
const JWKS = { keys: [{ kty: "OKP", crv: "Ed25519", use: "sig", alg: "EdDSA", kid: KID, x: (ORACLE_KEY.publicKey.export({ format: "jwk" }) as { x: string }).x }] };
const attest = (digestSha256: string) => ({
  alg: "EdDSA",
  kid: KID,
  digestSha256,
  signatureBase64Url: sign(null, new TextEncoder().encode(`muf-verdict-v1:${digestSha256}`), ORACLE_KEY.privateKey).toString("base64url"),
  jwksUrl: `${FOUNDRY}/.well-known/jwks.json`,
});
const SNAPSHOT = "c".repeat(64);
/** A signed verdict: the Oracle saw `targetUrl` ask for 2000 (0.002 USDC), to be paid to PAY_TO. */
async function verdictAbout(targetUrl: string) {
  const probedAtUtc = new Date().toISOString();
  const terms = { payTo: PAY_TO, asset: OFFICIAL_BASE_USDC, amountAtomic: "2000" };
  const { sha256: probeSha256 } = await canonicalHash({ targetUrl, verdict: "SAFE_TO_PAY", trustScore: 90, ...terms, ledgerSnapshotSha256: SNAPSHOT, probedAtUtc });
  return {
    verdict: "SAFE_TO_PAY",
    trustScore: 90,
    targetUrl,
    httpStatus: 402,
    latencyMs: 1,
    x402Version: 2,
    paymentTerms: { network: "eip155:8453", isOfficialBaseUsdc: true, estimatedUsd: 0.002, hasBazaarSchema: true, ...terms },
    hasWellKnownX402: true,
    historicalReputation: {
      knownEndpoint: true,
      knownMerchantWallet: true,
      verifiedPaidSuccessCount: 5,
      postPaymentFailureCount: 0,
      baitAndSwitchDetected: false,
      washTradeSuspected: false,
      ledgerProof: { updatedAtUtc: probedAtUtc, trackedEndpoints: 1, trackedWallets: 1, snapshotSha256: SNAPSHOT, icpAnchorReceiptId: "p03-rec", verifyUrl: `${FOUNDRY}/v1/verify/p03-rec` },
    },
    findings: [],
    probeSha256,
    cryptographicAttestation: attest(probeSha256),
    probedAtUtc,
  };
}
/** A signed route plan for `need` with one route, `url`, and the verdict about it. */
async function routePlanTo(need: string, url: string) {
  const probe = await verdictAbout(url);
  const route = { url, role: "primary", method: "POST", verdict: probe.verdict, trustScore: probe.trustScore, paymentTerms: probe.paymentTerms, counterpartyProbe: probe };
  const plannedAtUtc = new Date().toISOString();
  const { sha256: routePlanSha256 } = await canonicalHash({
    need,
    primaryUrl: url,
    executableRoutes: [{ url, role: route.role, verdict: route.verdict, trustScore: route.trustScore, payTo: PAY_TO, asset: OFFICIAL_BASE_USDC, amountAtomic: "2000" }],
    snapshotSha256: SNAPSHOT,
    plannedAtUtc,
  });
  return { need, primaryUrl: url, executableRoutes: [route], quarantinedOut: [], ledgerProof: { snapshotSha256: SNAPSHOT }, plannedAtUtc, routePlanSha256, cryptographicAttestation: attest(routePlanSha256), charged: true };
}

const b64 = (o: unknown) => btoa(JSON.stringify(o));
/**
 * Foundry (its keys, its Oracle, its route plan), any other https address as a payee, the chain, its RPC.
 *   asks         what the payee asks for (the Oracle always saw 2000)
 *   oracleAbout  the address the Oracle's verdict is about, instead of the one it was asked about
 *   planTo       the address the route plan names
 */
function world(opts: { asks?: string; oracleAbout?: string; planTo?: string } = {}) {
  const signed: string[] = []; // the URL each signed request was sent to
  const onChain = new Set<string>();
  const rawFetch = async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    const url = String(input);
    if (url.startsWith(RPC)) {
      const q = JSON.parse(String(init.body));
      if (q.method === "eth_getBlockByNumber") {
        const timestamp = `0x${Math.floor(Date.now() / 1000).toString(16)}`;
        return Response.json({ jsonrpc: "2.0", id: q.id, result: { number: "0x10", timestamp, hash: `0x${"ab".repeat(32)}` } });
      }
      const used = onChain.has(`0x${String(q.params[0].data).slice(-64)}`);
      return Response.json({ jsonrpc: "2.0", id: q.id, result: `0x${"0".repeat(63)}${used ? "1" : "0"}` });
    }
    if (url === `${FOUNDRY}/.well-known/jwks.json`) return Response.json(JWKS);
    if (url === `${FOUNDRY}/v1/oracle/x402-counterparty`) return Response.json(await verdictAbout(opts.oracleAbout ?? JSON.parse(String(init.body)).targetUrl));
    if (url === `${FOUNDRY}/v1/x402/route-plan`) return Response.json(await routePlanTo(JSON.parse(String(init.body)).need, opts.planTo!));
    if (url.startsWith(`${FOUNDRY}/`)) return Response.json({ ok: true }); // what the package tells Foundry afterwards
    const signature = new Headers(init.headers).get("payment-signature");
    if (!signature) {
      const required = b64({
        x402Version: 2,
        accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: PAY_TO, amount: opts.asks ?? "2000", maxTimeoutSeconds: 300 }],
      });
      return new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": required } });
    }
    const nonce = JSON.parse(atob(signature)).payload.authorization.nonce as string;
    onChain.add(nonce.toLowerCase());
    signed.push(url);
    return Response.json({ ok: true }, { headers: { "PAYMENT-RESPONSE": b64({ success: true, transaction: nonce, network: "eip155:8453" }) } });
  };
  return { rawFetch, signed };
}
type World = ReturnType<typeof world>;

type SdkOptions = NonNullable<Parameters<typeof createSafeX402Fetch>[0]>;
const sdkFetch = (w: World, more: Partial<SdkOptions> = {}) =>
  createSafeX402Fetch({ foundryOrigin: FOUNDRY, maxAcceptableUsd: 0.05, paymentAdapter: createBaseUsdcPaymentAdapter(KEY), telemetry: { enabled: false }, rawFetch: w.rawFetch, ...more });
const bridge = (w: World) =>
  new FoundryLocalMcpBridge({ foundryOrigin: FOUNDRY, privateKeyHex: KEY, rpcUrls: [RPC], rawFetch: w.rawFetch, dnsLookup: async () => ["93.184.216.34"], attemptStore: new InMemoryPaymentAttemptStore() });
/** One tool call of the bridge, and how long it took. */
const tool = async (b: FoundryLocalMcpBridge, name: string, args: Record<string, unknown>) => {
  const start = performance.now();
  const r = (await b.handleRpcMessage({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name, arguments: args } })) as any;
  return { ms: performance.now() - start, isError: r.result.isError === true, ...r.result.structuredContent } as Record<string, any>;
};
/** One call, how long it took, and what it came to: "HTTP 200", or the reason it was refused for. */
const timed = async (run: () => Promise<Response>) => {
  const start = performance.now();
  let came: string;
  try {
    const res = await run();
    await res.body?.cancel();
    came = `HTTP ${res.status}`;
  } catch (e) {
    came = String((e as { reasonCode?: string }).reasonCode ?? short((e as Error).message));
  }
  return { ms: performance.now() - start, came };
};
/** The addresses signed requests went to, the long ones without their letters. */
const signedAt = (w: World) => w.signed.map(short);
const POST = { method: "POST", body: '{"q":"x"}' } as const;

// ---------------------------------------------------------------------------------------------------------
describe("P0-3 build-34 (1): the five lines give the same letters as they did", { timeout: 300_000 }, () => {
  describe("the cut itself, on any string: withoutTrailing(s, letter) and s.replace(/<letter>+$/, \"\")", () => {
    const CUTS: Array<["." | "/", RegExp]> = [[".", /\.+$/], ["/", /\/+$/]];

    it("on strings made up by hand", () => {
      const runs = [0, 1, 2, 3, 17];
      const made: string[] = [];
      for (const i of runs) {
        for (const j of runs) {
          const a = ".".repeat(i);
          const b = "/".repeat(j);
          made.push(`${a}`, `${b}`, `${a}${b}`, `${b}${a}`, `x${a}`, `x${b}`, `${a}x`, `${b}x`, `x${a}${b}`, `x${b}${a}`, `${a}x${a}`, `${b}x${b}`);
          made.push(`x${a}\n`, `x${b}\n`, `x${a}\n${a}`, `x${b}\n${b}`, `x${a}\r`, `x${a}\u2028`, `x${b}\u2029`, `x${a} `, `x${b} `, ` ${a}`, `\n${b}`);
          made.push(`x${a}\uff0e`, `x\uff0e${a}`, `x${b}\uff0f`, `x\uff0f${b}`, `x${a}\u3002`, `x\ud83d${a}`, `x${a}\udca9`, `\ud83d\udca9${b}`, `x\\${b}`, `x${a}\\`);
        }
      }
      for (const [letter, expression] of CUTS) {
        expect(differing(made, (s) => withoutTrailing(s, letter), (s) => s.replace(expression, "")), `the cut of "${letter}"`).toEqual([]);
      }
    });

    it("on 20,000 random strings (a fixed seed)", () => {
      const { rnd, pick } = seeded(0x50a1);
      const LETTERS = [".", ".", ".", "/", "/", "/", "x", "\n", "\r", "\u2028", "\u2029", " ", "\\", "\uff0e", "\uff0f", "\ud83d", "\udca9"];
      const strings: string[] = [];
      for (let i = 0; i < 20_000; i++) {
        let s = "";
        for (let k = Math.floor(rnd() * 14); k > 0; k--) s += pick(LETTERS);
        strings.push(s);
      }
      for (const [letter, expression] of CUTS) {
        expect(differing(strings, (s) => withoutTrailing(s, letter), (s) => s.replace(expression, "")), `the cut of "${letter}"`).toEqual([]);
      }
    });

    // The bridge reads one message of up to 4 MiB (cli.ts MAX_STDIO_FRAME_BYTES), so a run can be that long. The
    // expression is asked only where it needs no more than one pass: a run that reaches the end.
    // The four cuts take 0.1 to 0.4 s here; with the square they would take hours. The time asked is 30 s, far from
    // both, so that a slow or busy machine does not fail it. (What holds a cut that stops early is the answers.)
    const LONGEST_RUN_MS = 30_000;
    it.each(CUTS)("on a run of %s as long as the longest message the bridge reads (4,200,000 letters)", (letter, expression) => {
      const run = letter.repeat(4_200_000);
      const start = performance.now();
      const made = [withoutTrailing(`x${run}`, letter), withoutTrailing(run, letter), withoutTrailing(`${run}x`, letter), withoutTrailing(`${run}x${run}`, letter)];
      const ms = performance.now() - start;
      expect([made[0] === "x", made[1] === "", made[2] === `${run}x`, made[3] === `${run}x`], "the four answers are the expected ones").toEqual([true, true, true, true]);
      expect([made[0] === `x${run}`.replace(expression, ""), made[1] === run.replace(expression, "")], "and the expression's, where the run reaches the end").toEqual([true, true]);
      expect(ms, "milliseconds for the four").toBeLessThan(LONGEST_RUN_MS);
    });
  });

  describe("normalizeEndpointKey (x402Headers.ts, the host and the path)", () => {
    it("on addresses made up by hand", () => {
      const made = addressesByHand();
      expect(made.length).toBeGreaterThan(25_000);
      expect(differing(made, normalizeEndpointKey, was.normalizeEndpointKey)).toEqual([]);
    });

    it("on 40,000 random addresses (a fixed seed)", () => {
      const addresses = addressesAtRandom(0x50a2);
      // The generator did make both kinds: addresses the function parses, and strings it gives back trimmed.
      const parsed = addresses.filter((a) => URL.canParse(a)).length;
      expect([parsed > 10_000, addresses.length - parsed > 5_000]).toEqual([true, true]);
      expect(differing(addresses, normalizeEndpointKey, was.normalizeEndpointKey)).toEqual([]);
    });

    // The one place where what normalizeEndpointKey makes leaves the process: the words the wallet signs for Foundry
    // after a payment (the delivery feedback). In the package itself it is the key of the verdicts kept in memory.
    it("the words signed for the delivery feedback hold the same address", () => {
      const txHash = `0x${"ab".repeat(32)}`;
      const now = (a: string) => buildDeliveryFeedbackSigningMessage({ targetUrl: a, txHash, outcome: "DELIVERED_VALID" });
      const before = (a: string) => ["muf-delivery-feedback-v1", `targetUrl:${was.normalizeEndpointKey(a)}`, `txHash:${txHash}`, "outcome:DELIVERED_VALID"].join("\n");
      expect(differing(addressesByHand(), now, before)).toEqual([]);
    });
  });

  describe("assertSafeExternalHttpsUrl (mcpStdioBridge.ts, the host): the address it lets through, or the words it refuses with", () => {
    const hrefNow = (a: string) => assertSafeExternalHttpsUrl(a).href;
    const hrefBefore = (a: string) => was.assertSafeExternalHttpsUrl(a).href;

    it("on addresses made up by hand", () => {
      const made = addressesByHand();
      // Both kinds are among them: addresses let through, and addresses refused with the host in the words.
      const answers = made.map((a) => answerOf(hrefBefore, a));
      expect([answers.filter((x) => x.startsWith("gave ")).length > 1_000, answers.filter((x) => x.startsWith("threw Blocked ")).length > 1_000]).toEqual([true, true]);
      expect(differing(made, hrefNow, hrefBefore)).toEqual([]);
    });

    it("on 40,000 random addresses (a fixed seed)", () => {
      const addresses = addressesAtRandom(0x50a3);
      const answers = addresses.map((a) => answerOf(hrefBefore, a));
      expect([answers.filter((x) => x.startsWith("gave ")).length > 1_000, answers.filter((x) => x.startsWith("threw Blocked ")).length > 1_000]).toEqual([true, true]);
      expect(differing(addresses, hrefNow, hrefBefore)).toEqual([]);
    });
  });

  // extractNormalizedHostname and resolveDynamicPriceMultiplier are not exported. What they decide is which entry of
  // maxDynamicPriceMultiplierByEndpoint counts for a call, and a call shows it: the payee asks three times what the
  // Oracle saw, on a POST with a body. With the entry (5) the call is paid; without it (1) it is refused as a bait
  // and switch. The functions as they were say which of the two it has to be.
  describe("extractNormalizedHostname and resolveDynamicPriceMultiplier (safeFetch.ts): whether a per-endpoint multiplier is applied to a call", () => {
    const appliedBefore = (target: string, key: string) => was.resolveDynamicPriceMultiplier(target, 1n, { [key]: 5 }) === 5n;
    const appliedNow = async (target: string, key: string): Promise<boolean> => {
      const w = world({ asks: "6000" });
      const f = sdkFetch(w, { maxDynamicPriceMultiplier: 1, maxDynamicPriceMultiplierByEndpoint: { [key]: 5 } });
      const { came } = await timed(() => f(target, POST));
      if (came === "HTTP 200") return true;
      if (came === "SPLIT_HORIZON_BAIT_AND_SWITCH" && w.signed.length === 0) return false;
      throw new Error(`a call of ${JSON.stringify(target)} with the key ${JSON.stringify(key)} came to ${came}, signed ${w.signed.length}`);
    };
    /** The pairs on which now and before differ (five at most), and how many pairs had the multiplier applied before. */
    const compare = async (pairs: Array<[string, string]>) => {
      const differ: string[] = [];
      let applied = 0;
      for (const [target, key] of pairs) {
        const before = appliedBefore(target, key);
        if (before) applied += 1;
        if ((await appliedNow(target, key)) !== before) differ.push(`${JSON.stringify(target)} with the key ${JSON.stringify(key)}: before ${before}`);
      }
      return { differ: differ.slice(0, 5), applied };
    };

    it("on addresses and keys made up by hand: dots after the host of the address, of the key, of both; capitals; a letter after the dots", async () => {
      const targets = [
        `${PAYEE}/paid`,
        `${PAYEE}./paid`,
        `${PAYEE}.../paid`,
        `https://PAY.Example.TEST../paid`,
        `${PAYEE}:443/paid//`,
        `${PAYEE}../paid?x=1`,
        `${PAYEE}.x/paid`,
        `https://a.b./`,
        `https://a../paid`,
      ];
      const keys = [
        "pay.example.test", "PAY.EXAMPLE.TEST", "pay.example.test.", "pay.example.test....", " pay.example.test.. ", "pay.example.test.x", "pay.example.test..x", ".pay.example.test",
        "pay.example.test./", "pay.example.test/", "pay.example.test. .", ".", "...", "a.b", "A.B...", "a", "a..", "a./",
        `${PAYEE}/paid`, `https://PAY.example.test./paid/`, `${PAYEE}...:443/paid//`, `${PAYEE}/paid?x=1`, `${PAYEE}../paid/?x=1`, `${PAYEE}/other`, `http://pay.example.test/paid`,
        `${PAYEE}.`, `${PAYEE}.x/paid`, `https://a.b`, `https://a.b../`, `https://a./paid`,
      ];
      const pairs = targets.flatMap((t) => keys.map((k): [string, string] => [t, k]));
      const { differ, applied } = await compare(pairs);
      expect([pairs.length, applied > 40, pairs.length - applied > 40], "pairs; both kinds are among them").toEqual([270, true, true]);
      expect(differ).toEqual([]);
    });

    it("on 300 random pairs of an address and a key (a fixed seed)", async () => {
      const { rnd, pick, run } = seeded(0x50a4);
      const mixed = (s: string) => pick([s, s, s.toUpperCase(), s.replace(/^./, (c) => c.toUpperCase())]);
      const pairs: Array<[string, string]> = [];
      for (let i = 0; i < 300; i++) {
        const host = pick(["pay.example.test", "pay.example.test", "a.b", "x"]);
        const target = `https://${mixed(host)}${run(".", 3)}${pick(["", "", ":443"])}/${pick(["paid", "paid/", "paid//", "", "a/b"])}${pick(["", "", "?x=1"])}`;
        const keyHost = `${mixed(pick([host, host, host, "other.example"]))}${run(".", 4)}${pick(["", "", "", "", "x", "/"])}`;
        const key =
          rnd() < 0.6
            ? `${pick(["", "", " "])}${keyHost}${pick(["", "", " "])}`
            : `https://${keyHost}${pick(["", "", ":443"])}/${pick(["paid", "paid", "paid/", "paid///", "", "other"])}${pick(["", "", "?x=1", "?x=2"])}`;
        pairs.push([target, key]);
      }
      const { differ, applied } = await compare(pairs);
      expect([applied > 40, pairs.length - applied > 40], "both kinds are among them").toEqual([true, true]);
      expect(differ).toEqual([]);
    });
  });
});

// ---------------------------------------------------------------------------------------------------------
describe("P0-3 build-34 (1): each of the five lines takes time in proportion to the length of the address", { timeout: 900_000 }, () => {
  /** [what it is, the address, what normalizeEndpointKey makes of it] */
  const KEYS: Array<[string, string, string]> = [
    [`a path of ${N} "/" and then one other letter`, `${PAYEE}/${SLASHES}x`, `${PAYEE}/${SLASHES}x`],
    [`a host of ${N} "." and then one other letter`, `https://${LONG_HOST}/paid`, `https://${LONG_HOST}/paid`],
    [`a path that ends in ${N} "/"`, `${PAYEE}/paid${SLASHES}?b=2&a=1`, `${PAYEE}/paid?b=2&a=1`],
    [`a host that ends in ${N} "."`, `${PAYEE}${DOTS}/paid`, `${PAYEE}/paid`],
    [`not a URL: ${N} "/" and then one other letter`, `${SLASHES}x`, `${SLASHES}x`],
  ];
  it.each(KEYS)("normalizeEndpointKey: %s", (_what, address, expected) => {
    const start = performance.now();
    const made = normalizeEndpointKey(address);
    const ms = performance.now() - start;
    expect(made === expected, "the answer is the expected one").toBe(true);
    expect(ms, "milliseconds for one address").toBeLessThan(RULE_MS);
  });

  /** [what it is, the address] Both are let through, as they are. */
  const LET_THROUGH: Array<[string, string]> = [
    [`a host of ${N} "." and then one other letter`, `https://${LONG_HOST}/paid`],
    [`a host that ends in ${N} "."`, `${PAYEE}${DOTS}/paid`],
  ];
  it.each(LET_THROUGH)("assertSafeExternalHttpsUrl: %s", (_what, address) => {
    const start = performance.now();
    const made = assertSafeExternalHttpsUrl(address).href;
    const ms = performance.now() - start;
    expect(made === address, "the address is let through as it is").toBe(true);
    expect(ms, "milliseconds for one address").toBeLessThan(RULE_MS);
  });

  // The two lines that are not exported, each met by a call: a host written as a key of
  // maxDynamicPriceMultiplierByEndpoint (the short address of the call is not that host), and the host of the call's
  // own address (with the path short; the per-endpoint multipliers make the call read it). A call meets each of
  // these lines once, so the host is twice as long here: once took 30 s and more, against the 4 s asked.
  const LONGER_HOST = `a${".".repeat(2 * N)}x`;
  it("resolveDynamicPriceMultiplier: a key of maxDynamicPriceMultiplierByEndpoint that is such a host", async () => {
    const w = world();
    const f = sdkFetch(w, { maxDynamicPriceMultiplierByEndpoint: { [LONGER_HOST]: 5 } });
    const { ms, came } = await timed(() => f(`${PAYEE}/paid`, POST));
    expect([came, signedAt(w)]).toEqual(["HTTP 200", [`${PAYEE}/paid`]]);
    expect(ms, "milliseconds for the call").toBeLessThan(CALL_MS);
  });

  it("extractNormalizedHostname: the host of the call's own address, with per-endpoint multipliers set", async () => {
    const address = `https://${LONGER_HOST}/paid`;
    const w = world();
    const f = sdkFetch(w, { maxDynamicPriceMultiplierByEndpoint: { "pay.example.test": 5 } });
    const { ms, came } = await timed(() => f(address, POST));
    expect([came, signedAt(w)]).toEqual(["HTTP 200", [short(address)]]);
    expect(ms, "milliseconds for the call").toBeLessThan(CALL_MS);
  });
});

describe("P0-3 build-34 (1): calls that meet an address with such runs in its host and in its path end in time", { timeout: 900_000 }, () => {
  it("the bridge's safe_x402_request called with such an address: the Oracle is asked, the address is paid, within the time", async () => {
    const w = world();
    const answer = await tool(bridge(w), "safe_x402_request", { url: LONG_BOTH, ...POST });
    expect([answer.isError, short(answer.code ?? answer.error), signedAt(w)]).toEqual([false, undefined, [short(LONG_BOTH)]]);
    expect(answer.ms, "milliseconds for the tool call").toBeLessThan(CALL_MS);
  });

  it.each([
    ["no per-endpoint multipliers", {}],
    ["per-endpoint multipliers set", { maxDynamicPriceMultiplierByEndpoint: { "pay.example.test": 2, [`${PAYEE}/paid`]: 3 } }],
  ])("createSafeX402Fetch called with such an address (%s): paid, within the time", async (_what, more) => {
    const w = world();
    const f = sdkFetch(w, more);
    const { ms, came } = await timed(() => f(LONG_BOTH, POST));
    expect([came, signedAt(w)]).toEqual(["HTTP 200", [short(LONG_BOTH)]]);
    expect(ms, "milliseconds for the call").toBeLessThan(CALL_MS);
  });

  // The caller's address is short. The Oracle's verdict is signed by Foundry's key and is about another address,
  // one with such runs: the call is refused (the verdict is not about this address), and that takes no longer.
  it("the Oracle answers about such an address (createSafeX402Fetch): refused, nothing signed, within the time", async () => {
    const w = world({ oracleAbout: LONG_BOTH });
    const f = sdkFetch(w);
    const { ms, came } = await timed(() => f(`${PAYEE}/paid`, POST));
    expect([came, signedAt(w)]).toEqual(["ORACLE_SIGNATURE_INVALID", []]);
    expect(ms, "milliseconds for the call").toBeLessThan(CALL_MS);
  });

  it("the Oracle answers about such an address (the bridge's safe_x402_request): refused, nothing signed, within the time", async () => {
    const w = world({ oracleAbout: LONG_BOTH });
    const answer = await tool(bridge(w), "safe_x402_request", { url: `${PAYEE}/paid`, ...POST });
    expect([answer.isError, signedAt(w)]).toEqual([true, []]);
    expect(String(answer.error).split(LONG_BOTH).join("<the long address>")).toBe(
      `Blocked payment to ${PAYEE}/paid: Foundry verdict targetUrl (<the long address>) does not match the requested endpoint`,
    );
    expect(answer.ms, "milliseconds for the tool call").toBeLessThan(CALL_MS);
  });

  // fetchWithSafeFailover({ need }) asks Foundry for a route plan and calls the addresses in it. The plan and the
  // verdict in it are signed by Foundry's key, and the address is such an address.
  it("a route plan names such an address (fetchWithSafeFailover, per-endpoint multipliers set): the route is paid, within the time", async () => {
    const w = world({ planTo: LONG_BOTH });
    const safeFetch = sdkFetch(w, { maxDynamicPriceMultiplierByEndpoint: { "pay.example.test": 2, [`${PAYEE}/paid`]: 3 } });
    const start = performance.now();
    const out = await fetchWithSafeFailover({ safeFetch, need: "weather forecast", foundryOrigin: FOUNDRY, rawFetch: w.rawFetch, requestInit: POST });
    const ms = performance.now() - start;
    await out.response.body?.cancel();
    expect([out.response.status, short(out.selectedUrl), signedAt(w)]).toEqual([200, short(LONG_BOTH), [short(LONG_BOTH)]]);
    expect(ms, "milliseconds for the failover").toBeLessThan(CALL_MS);
  });
});
