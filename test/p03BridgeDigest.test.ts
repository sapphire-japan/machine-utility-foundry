/**
 * P0-3 C (0.4.7): the MCP bridge tells "the same paid Foundry tool call" by a digest made from `foundryOrigin` as it
 * was written (only trailing slashes are cut): mcpStdioBridge.ts:451 and :1133-1138,
 *   sha256("POST\n" + foundryOrigin + "/mcp\ntools/call\n" + name + "\n" + canonical(args)).
 * The fetch's digest (safeFetch.ts normalizeUrlForRequestDigest) lower-cases the host and drops the default port and
 * a trailing dot; the bridge's does not. Two bridges on one WAL whose `FOUNDRY_BASE_URL` is the same host written
 * differently do not see each other's attempt of the same call, and both sign.
 *
 * RED on 0.4.7 (42ef51c): the cases marked RED fail until the two spellings give one digest.
 * No network: Foundry's /mcp, the chain and its RPC are the `world` below (as in p02Fixes22).
 */
import { createHash } from "node:crypto";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { FileWriteAheadPaymentStore, FoundryLocalMcpBridge, OFFICIAL_BASE_USDC } from "../packages/x402-safe-fetch/src/index.js";

const KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const HOST = "foundry.example.test";
const NORMAL = `https://${HOST}`;
const RPC = "https://rpc.example.test";
const TOOL = "paid_tool";
const ARGS = { q: "same" };
const newWal = () => join(mkdtempSync(join(tmpdir(), "p03-c-")), "wal.jsonl");
const b64 = (o: unknown) => btoa(JSON.stringify(o));

/** Foundry's /mcp under any spelling of the one host, the chain, and its RPC. */
function world(opts: { loseAnswerOf?: number } = {}) {
  const paid: string[] = []; // the URL each signed request was sent to, as it was written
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
    const u = new URL(url);
    if (u.protocol !== "https:" || u.hostname.replace(/\.+$/, "") !== HOST || u.pathname !== "/mcp") {
      throw new Error(`the test's world has no ${url}`);
    }
    const signature = new Headers(init.headers).get("payment-signature");
    if (!signature) {
      const required = b64({
        x402Version: 2,
        accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"11".repeat(20)}`, amount: "2000", maxTimeoutSeconds: 300 }],
      });
      return Response.json({ jsonrpc: "2.0", id: 1, result: { structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: required } } });
    }
    // A signed request arrived: the chain shows it paid from here on.
    const nonce = JSON.parse(atob(signature)).payload.authorization.nonce as string;
    onChain.add(nonce.toLowerCase());
    paid.push(url);
    if (paid.length === opts.loseAnswerOf) throw new TypeError("fetch failed (the answer was lost; the test)");
    return Response.json({ jsonrpc: "2.0", id: 1, result: { content: [] } });
  };
  return { rawFetch, paid };
}
type World = ReturnType<typeof world>;

const bridge = (w: World, wal: string, foundryOrigin: string) =>
  new FoundryLocalMcpBridge({
    foundryOrigin,
    privateKeyHex: KEY,
    rpcUrls: [RPC],
    rawFetch: w.rawFetch,
    dnsLookup: async () => ["93.184.216.34"],
    walFilePath: wal,
  });
const call = async (b: FoundryLocalMcpBridge) => {
  const r = (await b.handleRpcMessage({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name: TOOL, arguments: ARGS } })) as any;
  return { isError: r.result.isError === true, ...r.result.structuredContent } as Record<string, any>;
};
const records = async (wal: string) => (await new FileWriteAheadPaymentStore(wal).walView()).records;

/** The same host as NORMAL, written another way. A client reaches the same server with each of them. */
const SPELLINGS: Array<[string, string]> = [
  ["RED on 0.4.7: the host in capitals", `https://${HOST.toUpperCase()}`],
  ["RED on 0.4.7: the default port written out", `https://${HOST}:443`],
  ["RED on 0.4.7: a dot after the host", `https://${HOST}.`],
  ["control: written the same way", NORMAL],
  ["control: a slash at the end", `${NORMAL}/`],
];

describe("P0-3 C: two bridges on one WAL, the Foundry origin written two ways", { timeout: 30_000 }, () => {
  it.each(SPELLINGS)("(%s) a call whose answer was lost is not paid again through the other bridge", async (_n, other) => {
    const wal = newWal();
    const w = world({ loseAnswerOf: 1 });
    // Client 1 pays; the answer is lost: the attempt stays unresolved in the WAL.
    const first = await call(bridge(w, wal, NORMAL));
    expect(first.isError).toBe(true);
    expect((await records(wal)).map((r) => r.state)).toEqual(["OUTCOME_UNKNOWN"]);
    // Client 2 (the other spelling) makes the same call. The chain shows the first payment.
    const second = await call(bridge(w, wal, other));
    const digests = [...new Set((await records(wal)).map((r) => r.requestDigest))];
    expect(w.paid, `signed requests were sent to (digests in the WAL: ${digests.length})`).toHaveLength(1);
    expect(second.isError).toBe(true);
    expect(digests).toHaveLength(1);
  });

  it.each(SPELLINGS)("(%s) the same call through both bridges at once is paid once", async (_n, other) => {
    const wal = newWal();
    const w = world();
    const answers = await Promise.all([call(bridge(w, wal, NORMAL)), call(bridge(w, wal, other))]);
    expect(w.paid, "signed requests were sent to").toHaveLength(1);
    expect(answers.filter((a) => !a.isError)).toHaveLength(1);
  });

  // For the fix, and for upgrading: an unresolved record that 0.4.7 wrote must still be found by the next version.
  // With the origin written in its normal form (as the default is), the digest is sha256 of exactly this text. A fix
  // that changes it for such an origin must also look under this old digest (then change this test with that fix).
  it("(control, pins 0.4.7) the digest of a call under an origin in its normal form", async () => {
    const wal = newWal();
    const w = world();
    expect((await call(bridge(w, wal, NORMAL))).isError).toBe(false);
    const expected = createHash("sha256").update(`POST\n${NORMAL}/mcp\ntools/call\n${TOOL}\n{"q":"same"}`).digest("hex");
    expect((await records(wal)).map((r) => r.requestDigest)).toEqual([expected]);
  });
});
