/**
 * P0-3, build-33 (relay 49, 1.1): an address with a long run of "/" or "." that is followed by one other letter.
 *
 * The rule that makes one address of two spellings (safeFetch.ts normalizeUrlForRequestDigest) cut the dots after the
 * host and the slashes after the path with two regular expressions, /\.+$/ and /\/+$/. On a run that does not reach
 * the end of the string they try again from every letter of the run, so the time grows with the square of its length
 * (measured on Node 26: 40,000 letters took 1.9 s, and twice the length took three to four times as long). Up to 0.4.7 the
 * rule only met the address of the call itself. Since build-32 the MCP bridge applies it to the address of every
 * record in the WAL, on every paid Foundry tool call: one such record held up every later call.
 *
 *  1. The rule takes time in proportion to the length. (Fails before the fix.)
 *  2. The rule gives the same letters as it did: the rule as it was is kept below and compared, on addresses made up
 *     by hand and on random ones. (Passes before and after: this is what the fix must not change.)
 *  3. The bridge with such records in its WAL: a paid Foundry tool call is not held up. (Fails before the fix.)
 *  4. Nobody has to edit the WAL for such a record to be there: the bridge's own tool `safe_x402_request` writes one
 *     when it pays at such an address, with the address as it is. (Passes before and after: it holds how such a
 *     record gets there. The time of the calls that meet such records is held by 3.) Its address is shorter than
 *     the others here, and no time is asked of it: up to build-33 the address of a call itself still met regular
 *     expressions of the same kind, as in 0.4.7. With 120,000 letters they held that one call for some 16 s before
 *     it signed, and the bridge gives the tool 30 s, after which it answers ABORTED_BEFORE_SIGNING and signs nothing
 *     (seen with 220,000 letters). So with 120,000 letters this test was near that limit, and it failed once in a
 *     run on a busy machine; with 20,000 letters the call took 1 to 2 s on a quiet machine, and 15 s once on a busy
 *     one. build-34 took those expressions out, and test/p03LongAddressFiveLines.test.ts asks a time of such a call
 *     (120,000 letters in its host and as many in its path). The address here is left as it was.
 * The times asked of the rule are far from both sides: a run of 120,000 letters took 6 s and more per address before
 * the fix, and takes a few milliseconds at most after it. 3 asks that one tool call end within 4 s: with three such
 * records that call took 48 s before the fix; after it the whole test takes 1 to 2 s on a quiet machine, and took
 * 5 s once on a busy one.
 * No network: Foundry's /mcp, a payee, the chain and its RPC are the `world` below.
 */
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { FileWriteAheadPaymentStore, FoundryLocalMcpBridge, OFFICIAL_BASE_USDC } from "../packages/x402-safe-fetch/src/index.js";
import { normalizeUrlForRequestDigest } from "../packages/x402-safe-fetch/src/safeFetch.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const HOST = "foundry.example.test";
const FOUNDRY = `https://${HOST}`;
const RPC = "https://rpc.example.test";
const N = 120_000;
/** One use of the rule on one address. Before the fix: 6 s and more. */
const RULE_MS = 1_000;
/** One tool call of the bridge. Before the fix: 6 s and more for each such address the call meets. */
const CALL_MS = 4_000;
/** The run of "/" in the address of the call itself, in 4. Up to build-33: about a second before it signed, where 120,000 took 16 s. */
const N_OWN = 20_000;

/** [what it is, the address, what the rule makes of it] */
const LONG: Array<[string, string, string]> = [
  [`a path of ${N} "/" and then one other letter`, `${FOUNDRY}/${"/".repeat(N)}x`, `${FOUNDRY}/${"/".repeat(N)}x`],
  [`"/mcp", ${N} "/" and then one other letter`, `${FOUNDRY}/mcp${"/".repeat(N)}x`, `${FOUNDRY}/mcp${"/".repeat(N)}x`],
  [`a host of ${N} "." and then one other letter`, `https://a${".".repeat(N)}x/mcp`, `https://a${".".repeat(N)}x/mcp`],
  [`a path that ends in ${N} "/"`, `${FOUNDRY}/mcp${"/".repeat(N)}`, `${FOUNDRY}/mcp`],
  [`a host that ends in ${N} "."`, `${FOUNDRY}${".".repeat(N)}/mcp`, `${FOUNDRY}/mcp`],
  [`not a URL: ${N} "/" and then one other letter`, `${"/".repeat(N)}x`, `${"/".repeat(N)}x`],
];

/** safeFetch.ts normalizeUrlForRequestDigest as it was in 0.4.7 and up to build-32 (bee9beb :279-302), letter for letter. */
function ruleAsItWas(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    u.hash = "";
    const proto = u.protocol.toLowerCase();
    const cleanHost = u.hostname.toLowerCase().replace(/\.+$/, "");
    const cleanPort =
      u.port &&
      !((proto === "https:" && u.port === "443") || (proto === "http:" && u.port === "80"))
        ? `:${u.port}`
        : "";
    const cleanPath = u.pathname.replace(/\/+$/, "") || "/";
    let sortedSearch = "";
    if (u.search && u.search.length > 1) {
      const sp = new URLSearchParams(u.search);
      sp.sort();
      const qs = sp.toString();
      if (qs) sortedSearch = `?${qs}`;
    }
    return `${proto}//${cleanHost}${cleanPort}${cleanPath}${sortedSearch}`;
  } catch {
    return rawUrl.trim();
  }
}

describe("P0-3 build-33 (1.1): the rule takes time in proportion to the length of the address", () => {
  it.each(LONG)("%s", (_what, address, expected) => {
    const start = performance.now();
    const made = normalizeUrlForRequestDigest(address);
    const ms = performance.now() - start;
    expect(made === expected, "the rule's answer is the expected one").toBe(true);
    expect(ms, "milliseconds for one address").toBeLessThan(RULE_MS);
  });
});

// No time is asked here, so the limit is wide: with the default 5 s, the 40,000 addresses (about a second on a quiet
// machine) ran out of time once, on a machine busy with the whole suite.
describe("P0-3 build-33 (1.1): the rule gives the same letters as it did", { timeout: 60_000 }, () => {
  /** The addresses on which the two differ, cut short for the message. */
  const differing = (addresses: Iterable<string>) => {
    const out: string[] = [];
    for (const a of addresses) if (normalizeUrlForRequestDigest(a) !== ruleAsItWas(a)) out.push(JSON.stringify(a).slice(0, 200));
    return out.slice(0, 5);
  };

  it("on addresses made up by hand: runs of '/' and '.' at every place, with and without a letter after them", () => {
    const runs = [0, 1, 2, 3, 17];
    const made: string[] = [];
    for (const i of runs) {
      for (const j of runs) {
        const s = "/".repeat(i);
        const d = ".".repeat(j);
        for (const host of [HOST, HOST.toUpperCase(), "a", "127.0.0.1", "[::1]", "xn--r8jz45g.example"]) {
          for (const port of ["", ":443", ":0443", ":8443", ":"]) {
            made.push(
              `https://${host}${d}${port}${s}`,
              `https://${host}${d}${port}/mcp${s}`,
              `https://${host}${d}${port}/mcp${s}x`,
              `https://${host}${d}${port}${s}x${s}`,
              `https://${host}${d}x${port}/mcp`,
              `https://${host}${d}${port}/mcp${s}?b=2&a=1${s}`,
              `https://${host}${d}${port}/mcp${s}#f${s}`,
              `http://${host}${d}${port === ":443" ? ":80" : port}/a${s}b${d}${s}`,
              `https://${host}${d}${port}/${d}${s}`,
              `https://${host}${d}${port}/a${d}`,
            );
          }
        }
        made.push(`${s}`, `${d}`, `${s}x`, `${d}x`, `x${s}`, `x${d}`, ` ${s}x${d} `, `${s}${d}\n`, `not a url${s}`, `https://${d}${s}`, `https:${s}${d}`);
      }
    }
    expect(made.length).toBeGreaterThan(7_000);
    expect(differing(made)).toEqual([]);
  });

  it("on 40,000 random addresses (a fixed seed)", () => {
    let seed = 0x49a1;
    const rnd = () => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const pick = <T>(xs: readonly T[]): T => xs[Math.floor(rnd() * xs.length)]!;
    const run = (ch: string, max: number) => ch.repeat(Math.floor(rnd() * (max + 1)));
    const SCHEMES = ["https://", "HTTPS://", "http://", "https:\\\\", "https:/", "ftp://", " https://", "", "//"];
    const HOSTS = [HOST, "FOUNDRY.Example.TEST", "a", "a.b", "127.0.0.1", "0x7f.0.0.1", "[::1]", "[::ffff:127.0.0.1]", "xn--r8jz45g.example", "例え.example", "%66oundry.example.test", "u:p@a.b", ""];
    const PORTS = ["", "", ":443", ":0443", ":80", ":8443", ":", ":00000", ":x"];
    const SEGMENTS = ["mcp", "x", "", ".", "..", "%2F", "%2f", "a b", "MCP", "~", "%7E", "カフェ"];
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
    // The generator did make both kinds: addresses the rule parses, and strings it gives back trimmed.
    const parsed = addresses.filter((a) => URL.canParse(a)).length;
    expect([parsed > 10_000, addresses.length - parsed > 5_000]).toEqual([true, true]);
    expect(differing(addresses)).toEqual([]);
  });
});

// ---------------------------------------------------------------------------------------------------------
const b64 = (o: unknown) => btoa(JSON.stringify(o));
/** Foundry's /mcp (the host written in small or capital letters), any other https address as a payee, the chain, its RPC. */
function world() {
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
    const isMcp = url.length === `${FOUNDRY}/mcp`.length && url.toLowerCase() === `${FOUNDRY}/mcp`;
    const signature = new Headers(init.headers).get("payment-signature");
    if (!signature) {
      const required = b64({
        x402Version: 2,
        accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"11".repeat(20)}`, amount: "2000", maxTimeoutSeconds: 300 }],
      });
      if (isMcp) return Response.json({ jsonrpc: "2.0", id: 1, result: { structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: required } } });
      return new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": required } });
    }
    const nonce = JSON.parse(atob(signature)).payload.authorization.nonce as string;
    onChain.add(nonce.toLowerCase());
    signed.push(url);
    if (isMcp) return Response.json({ jsonrpc: "2.0", id: 1, result: { content: [] } });
    return Response.json({ ok: true }, { headers: { "PAYMENT-RESPONSE": b64({ success: true, transaction: nonce, network: "eip155:8453" }) } });
  };
  return { rawFetch, signed };
}
type World = ReturnType<typeof world>;

const newWal = () => join(mkdtempSync(join(tmpdir(), "p03-b33-")), "wal.jsonl");
const bridge = (w: World, wal: string, foundryOrigin = FOUNDRY) =>
  new FoundryLocalMcpBridge({
    foundryOrigin,
    privateKeyHex: KEY,
    rpcUrls: [RPC],
    rawFetch: w.rawFetch,
    dnsLookup: async () => ["93.184.216.34"],
    walFilePath: wal,
  });
/** One tool call, and how long it took. */
const tool = async (b: FoundryLocalMcpBridge, name: string, args: Record<string, unknown>) => {
  const start = performance.now();
  const r = (await b.handleRpcMessage({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name, arguments: args } })) as any;
  return { ms: performance.now() - start, isError: r.result.isError === true, ...r.result.structuredContent } as Record<string, any>;
};
const records = async (wal: string) => (await new FileWriteAheadPaymentStore(wal).walView()).records;

describe("P0-3 build-33 (1.1): the bridge with such addresses in its WAL", { timeout: 300_000 }, () => {
  it("records with such addresses, undecided: a paid Foundry tool call is not held up, is signed once, and leaves them as they are", async () => {
    // A record as 0.4.7 wrote it (p03Digest/wal-written-by-0.4.7.json), with another id, another call's digest and the long address.
    const fixture = JSON.parse(readFileSync(join(HERE, "p03Digest", "wal-written-by-0.4.7.json"), "utf8")) as {
      cases: Array<{ spelling: string; state: string; lines: string[] }>;
    };
    const like = JSON.parse(fixture.cases.find((c) => c.spelling === "normal" && c.state === "OUTCOME_UNKNOWN")!.lines[0]!).record as Record<string, unknown>;
    const odd = LONG.slice(0, 3).map(([, targetUrl], i) => ({ ...like, attemptId: `long-${i}`, requestDigest: `${i}`.repeat(64), targetUrl }));
    const wal = newWal();
    writeFileSync(wal, `${odd.map((record) => JSON.stringify({ op: "insert", record })).join("\n")}\n`);
    const w = world();
    const answer = await tool(bridge(w, wal, `https://${HOST.toUpperCase()}`), "paid_tool", { q: "same" });
    expect(answer.isError).toBe(false);
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    const after = await records(wal);
    expect(after.filter((r) => r.attemptId.startsWith("long-")).map((r) => [r.attemptId, r.state, r.targetUrl.length])).toEqual(
      odd.map((r) => [r.attemptId, like.state, r.targetUrl.length]),
    );
    expect(after.filter((r) => !r.attemptId.startsWith("long-")).map((r) => r.state)).toEqual(["SETTLED_CONFIRMED"]);
    expect(answer.ms, "milliseconds for the call").toBeLessThan(CALL_MS);
  });

  it("safe_x402_request that pays at such an address writes a record with it, as it is; the next paid Foundry tool call is paid", async () => {
    const payee = `https://pay.example.test/${"/".repeat(N_OWN)}x`;
    const wal = newWal();
    const w = world();
    const b = bridge(w, wal);
    const paid = await tool(b, "safe_x402_request", { url: payee, method: "POST", body: "{}", skipOracleForMicroUsdBelow: 0.05 });
    // What the tool answered when it did not pay, without the address (which alone would fill the message).
    expect(paid.isError, `${paid.code}: ${String(paid.error).split(payee).join("<the address>").slice(0, 300)}`).toBe(false);
    // The WAL was written by the tool alone, and the address in it is the long one, letter for letter.
    expect((await records(wal)).map((r) => [r.state, r.targetUrl === payee])).toEqual([["SETTLED_CONFIRMED", true]]);
    const answer = await tool(b, "paid_tool", { q: "same" });
    expect(answer.isError).toBe(false);
    expect(w.signed.map((u) => (u === payee ? "the payee" : u))).toEqual(["the payee", `${FOUNDRY}/mcp`]);
  });
});
