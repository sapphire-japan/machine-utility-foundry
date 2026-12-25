/**
 * P0-3 C, build-32 (0.4.8): the MCP bridge and the address of Foundry written in more than one way.
 *
 * What changed: only what the bridge READS as "the same paid Foundry tool call". Besides the records under its own
 * digest (as 0.4.7), it takes a record whose address (`targetUrl`) is another spelling of its own address, by the
 * rule the fetch's digest already has (safeFetch.ts normalizeUrlForRequestDigest), and whose digest is the digest
 * this call has under that spelling. What it WRITES did not change: the digest 0.4.7 writes for the same spelling.
 *
 *  1. Records that foundry-x402@0.4.7 itself wrote (p03Digest/wal-written-by-0.4.7.json; its `what` and `madeBy` say
 *     how), read by this version under another spelling: undecided ones, and decided ones.
 *  2. Which spellings are one address, and which are not (two bridges of this version).
 *  3. What this version writes is what 0.4.7 wrote, so a 0.4.7 client with the same spelling still finds it.
 *  4. Where "a record of this call" begins and ends: a record under another spelling that appears after this call
 *     arrived; a record of another call at the same address; records whose address is no address.
 * No network: Foundry's /mcp, the chain and its RPC are the `world` below (as in p03BridgeDigest.test.ts).
 */
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { FileWriteAheadPaymentStore, FoundryLocalMcpBridge, InMemoryPaymentAttemptStore, OFFICIAL_BASE_USDC } from "../packages/x402-safe-fetch/src/index.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const HOST = "foundry.example.test";
const RPC = "https://rpc.example.test";
const TOOL = "paid_tool";
const ARGS = { q: "same" };
const b64 = (o: unknown) => btoa(JSON.stringify(o));
const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");
/** The digest 0.4.7 gives this call when `foundryOrigin` is written as `origin` (mcpStdioBridge.ts, 42ef51c :451, :1133-1138). */
const digestAsWritten = (origin: string) => sha256(`POST\n${origin.replace(/\/+$/, "")}/mcp\ntools/call\n${TOOL}\n{"q":"same"}`);

type State = "SIGNED_IN_FLIGHT" | "OUTCOME_UNKNOWN" | "SETTLED_CONFIRMED" | "RECONCILED_SETTLED";
type Spelling = "normal" | "capitals" | "port443" | "dot";
interface Written {
  spelling: Spelling;
  foundryOrigin: string;
  state: State;
  attemptId: string;
  requestDigest: string;
  targetUrl: string;
  nonce: string;
  lines: string[];
}
const FIXTURE = JSON.parse(readFileSync(join(HERE, "p03Digest", "wal-written-by-0.4.7.json"), "utf8")) as {
  madeBy: { package: string };
  cases: Written[];
};
const written = (spelling: Spelling, state: State): Written => {
  const c = FIXTURE.cases.find((x) => x.spelling === spelling && x.state === state);
  if (!c) throw new Error(`the fixture has no ${spelling}/${state}`);
  return c;
};
const ORIGIN: Record<Spelling, string> = {
  normal: `https://${HOST}`,
  capitals: `https://${HOST.toUpperCase()}`,
  port443: `https://${HOST}:443`,
  dot: `https://${HOST}.`,
};

/** Foundry's /mcp under any spelling of the one host (any scheme, port and path before /mcp), the chain, and its RPC. */
function world(opts: { onChain?: string[]; loseAnswerOf?: number; whenTheChainIsFirstAsked?: () => Promise<void> } = {}) {
  const signed: string[] = []; // the URL each signed request was sent to, as it was written
  const onChain = new Set((opts.onChain ?? []).map((n) => n.toLowerCase()));
  let chainAsked = false;
  const rawFetch = async (input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    const url = String(input);
    if (url.startsWith(RPC)) {
      const q = JSON.parse(String(init.body));
      if (q.method === "eth_getBlockByNumber") {
        const timestamp = `0x${Math.floor(Date.now() / 1000).toString(16)}`;
        return Response.json({ jsonrpc: "2.0", id: q.id, result: { number: "0x10", timestamp, hash: `0x${"ab".repeat(32)}` } });
      }
      if (!chainAsked) {
        chainAsked = true;
        await opts.whenTheChainIsFirstAsked?.();
      }
      const used = onChain.has(`0x${String(q.params[0].data).slice(-64)}`);
      return Response.json({ jsonrpc: "2.0", id: q.id, result: `0x${"0".repeat(63)}${used ? "1" : "0"}` });
    }
    const u = new URL(url);
    if (u.hostname.replace(/\.+$/, "") !== HOST || !u.pathname.endsWith("/mcp")) throw new Error(`the test's world has no ${url}`);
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
    signed.push(url);
    if (signed.length === opts.loseAnswerOf) throw new TypeError("fetch failed (the answer was lost; the test)");
    return Response.json({ jsonrpc: "2.0", id: 1, result: { content: [] } });
  };
  return { rawFetch, signed };
}
type World = ReturnType<typeof world>;

const newWal = () => join(mkdtempSync(join(tmpdir(), "p03-c32-")), "wal.jsonl");
const walWith = (lines: string[]) => {
  const wal = newWal();
  writeFileSync(wal, `${lines.join("\n")}\n`);
  return wal;
};
const bridge = (w: World, wal: string, foundryOrigin: string, more: { settledRetryCooldownMs?: number } = {}) =>
  new FoundryLocalMcpBridge({
    foundryOrigin,
    privateKeyHex: KEY,
    rpcUrls: [RPC],
    rawFetch: w.rawFetch,
    dnsLookup: async () => ["93.184.216.34"],
    walFilePath: wal,
    ...more,
  });
const call = async (b: FoundryLocalMcpBridge, args: Record<string, unknown> = ARGS, name = TOOL) => {
  const r = (await b.handleRpcMessage({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name, arguments: args } })) as any;
  return { isError: r.result.isError === true, ...r.result.structuredContent } as Record<string, any>;
};
const records = async (wal: string) => (await new FileWriteAheadPaymentStore(wal).walView()).records;
const states = async (wal: string) => (await records(wal)).map((r) => [r.attemptId, r.state]);

describe("P0-3 C (build-32), the fixture: what foundry-x402@0.4.7 wrote", () => {
  it("was written by 0.4.7, and each record is under the digest of the call with the address as it was written", () => {
    expect(FIXTURE.madeBy.package).toBe("foundry-x402@0.4.7");
    expect(FIXTURE.cases).toHaveLength(16);
    for (const c of FIXTURE.cases) {
      expect(c.foundryOrigin, `${c.spelling}/${c.state}`).toBe(ORIGIN[c.spelling]);
      expect(c.targetUrl, `${c.spelling}/${c.state}`).toBe(`${c.foundryOrigin}/mcp`);
      expect(c.requestDigest, `${c.spelling}/${c.state}`).toBe(digestAsWritten(c.foundryOrigin));
    }
    // Four spellings, four digests: 0.4.7 told the same call apart by the spelling.
    expect(new Set(FIXTURE.cases.map((c) => c.requestDigest)).size).toBe(4);
  });
});

/** [the spelling 0.4.7 wrote the record with, the spelling of this version's bridge]. Same host, same port, same path. */
const OTHER_SPELLING: Array<[Spelling, Spelling]> = [
  ["capitals", "normal"],
  ["capitals", "port443"],
  ["port443", "normal"],
  ["port443", "dot"],
  ["dot", "normal"],
  ["dot", "capitals"],
  ["normal", "capitals"],
  ["normal", "dot"],
];
const SAME_SPELLING: Array<[Spelling, Spelling]> = [
  ["capitals", "capitals"],
  ["port443", "port443"],
  ["dot", "dot"],
];
const A_CENTURY_MS = 100 * 365 * 24 * 3600 * 1000;

describe.each([
  ["read under another spelling", OTHER_SPELLING],
  ["(control, as in 0.4.7) read under the spelling it was written with", SAME_SPELLING],
] as const)("P0-3 C (build-32): a record 0.4.7 wrote, %s", { timeout: 30_000 }, (_title, pairs) => {
  it.each(pairs)("(written as %s, read as %s) undecided (the answer was lost), and the chain shows it paid: not signed again", async (writer, reader) => {
    const c = written(writer, "OUTCOME_UNKNOWN");
    const wal = walWith(c.lines);
    const w = world({ onChain: [c.nonce] });
    const answer = await call(bridge(w, wal, ORIGIN[reader]));
    expect(w.signed, "signed requests were sent to").toEqual([]);
    expect(answer.isError).toBe(true);
    expect(String(answer.error)).toContain(`previous attempt ${c.attemptId}`);
    expect(await states(wal)).toEqual([[c.attemptId, "RECONCILED_SETTLED"]]);
  });

  it.each(pairs)("(written as %s, read as %s) undecided (the process died while the request was out), and the chain shows it paid: not signed again", async (writer, reader) => {
    const c = written(writer, "SIGNED_IN_FLIGHT");
    const wal = walWith(c.lines);
    const w = world({ onChain: [c.nonce] });
    const answer = await call(bridge(w, wal, ORIGIN[reader]));
    expect(w.signed, "signed requests were sent to").toEqual([]);
    expect(answer.isError).toBe(true);
    expect(String(answer.error)).toContain(`previous attempt ${c.attemptId}`);
    expect(await states(wal)).toEqual([[c.attemptId, "RECONCILED_SETTLED"]]);
  });

  it.each(pairs)("(written as %s, read as %s) undecided, and the chain shows it was never paid and can no longer be: that record is closed, and the call is signed once", async (writer, reader) => {
    const c = written(writer, "OUTCOME_UNKNOWN");
    const wal = walWith(c.lines);
    const w = world();
    const answer = await call(bridge(w, wal, ORIGIN[reader]));
    expect(answer.isError).toBe(false);
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    const after = await records(wal);
    // The record 0.4.7 wrote was seen as this call's: it is the one proven unpaid and closed.
    expect(after.find((r) => r.attemptId === c.attemptId)?.state).toBe("RECONCILED_NOT_SETTLED");
    const mine = after.filter((r) => r.attemptId !== c.attemptId);
    expect(mine.map((r) => r.state)).toEqual(["SETTLED_CONFIRMED"]);
    // What this version wrote is under the digest 0.4.7 writes for this bridge's own spelling.
    expect(mine[0]!.requestDigest).toBe(written(reader, "SETTLED_CONFIRMED").requestDigest);
  });

  it.each(pairs)("(written as %s, read as %s) undecided, and closed as never paid by another process while this call asked the chain: refused with the record as it is in the WAL now; the next call is signed once", async (writer, reader) => {
    const c = written(writer, "OUTCOME_UNKNOWN");
    const wal = walWith(c.lines);
    // The other process: it proved the same record unpaid and wrote that, while this call was outside the lock.
    const w = world({
      whenTheChainIsFirstAsked: () =>
        new FileWriteAheadPaymentStore(wal).updateAttemptState(c.attemptId, { state: "RECONCILED_NOT_SETTLED", updatedAtUtc: new Date().toISOString() }),
    });
    const b = bridge(w, wal, ORIGIN[reader]);
    const answer = await call(b);
    // Not signed by this call: its own result is about a record someone else changed meanwhile.
    expect(w.signed, "signed requests were sent to").toEqual([]);
    expect(answer.isError).toBe(true);
    expect(String(answer.error)).toContain(`attempt ${c.attemptId}`);
    // The record is in the WAL, closed. A refusal that called it "no longer in the WAL" would be about another record.
    expect(String(answer.error)).not.toContain("no longer in the WAL");
    // build-33 (relay 49, B2): and the record the refusal carries is that record as it is now, not the copy this call
    // took before it asked the chain (which was still undecided).
    expect({ id: answer.attempt?.attemptId, state: answer.attempt?.state }).toEqual({ id: c.attemptId, state: "RECONCILED_NOT_SETTLED" });
    expect(await states(wal)).toEqual([[c.attemptId, "RECONCILED_NOT_SETTLED"]]);
    expect((await call(b)).isError).toBe(false);
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
  });

  it.each(pairs)("(written as %s, read as %s) decided: found paid on chain, and the wait after it is not over: not signed", async (writer, reader) => {
    const c = written(writer, "RECONCILED_SETTLED");
    const wal = walWith(c.lines);
    const w = world({ onChain: [c.nonce] });
    // The record is as old as the fixture; the wait is made long enough to still run.
    const answer = await call(bridge(w, wal, ORIGIN[reader], { settledRetryCooldownMs: A_CENTURY_MS }));
    expect(w.signed, "signed requests were sent to").toEqual([]);
    expect(answer.isError).toBe(true);
    expect(String(answer.error)).toContain(`previous attempt ${c.attemptId}`);
    expect(String(answer.error)).toContain("cooldown");
    expect(await states(wal)).toEqual([[c.attemptId, "RECONCILED_SETTLED"]]);
  });

  it.each(pairs)("(written as %s, read as %s; control) decided: answered and over. The same call later is a new call, as it is in 0.4.7 under one spelling", async (writer, reader) => {
    const c = written(writer, "SETTLED_CONFIRMED");
    const wal = walWith(c.lines);
    const w = world({ onChain: [c.nonce] });
    const answer = await call(bridge(w, wal, ORIGIN[reader]));
    expect(answer.isError).toBe(false);
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    expect((await records(wal)).map((r) => r.state)).toEqual(["SETTLED_CONFIRMED", "SETTLED_CONFIRMED"]);
  });
});

describe("P0-3 C (build-32): where 'a record of this call' begins and ends", { timeout: 30_000 }, () => {
  // The record is not in the WAL when this call arrives, and it is settled before this call is inside the lock: it is
  // in neither the copy taken at arrival nor the list of unresolved records. Only the WAL as it is read inside the
  // lock shows it, and that read has to take the other spelling too.
  it.each(OTHER_SPELLING)("(this call as %s) the same call is signed and answered through a bridge spelled as %s after this call arrived and before it is inside the lock: not signed again", async (mine, other) => {
    const wal = newWal();
    const w = world();
    const theOther = bridge(w, wal, ORIGIN[other]);
    let started = false;
    let otherAnswer: Record<string, any> | null = null;
    // This call's first request (unsigned: "what does it cost?") is held until the other bridge's whole call is over.
    const held: World = {
      signed: w.signed,
      rawFetch: async (input, init = {}) => {
        if (!started && !String(input).startsWith(RPC) && !new Headers(init.headers).get("payment-signature")) {
          started = true;
          otherAnswer = await call(theOther);
        }
        return w.rawFetch(input, init);
      },
    };
    const answer = await call(bridge(held, wal, ORIGIN[mine]));
    expect(otherAnswer!.isError, "the other bridge's call").toBe(false);
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    expect(answer.isError).toBe(true);
    const [[paidId, paidState]] = (await states(wal)) as [[string, string]];
    expect(String(answer.error)).toContain(`attempt ${paidId}`);
    expect(String(answer.error)).toContain("while this call was waiting");
    expect([paidState, (await states(wal)).length]).toEqual(["SETTLED_CONFIRMED", 1]);
  });

  // The other way round: a record at the same address, under another spelling, that is NOT this call (the same tool
  // with other arguments, or another tool with the same arguments) is left alone, and this call is paid.
  it.each(OTHER_SPELLING)("(written as %s, read as %s) an undecided record of another call at the same address is not this call's: this call is signed, and that record is left as it is", async (writer, reader) => {
    const c = written(writer, "OUTCOME_UNKNOWN");
    for (const [args, name] of [[{ q: "other" }, TOOL], [ARGS, "another_paid_tool"]] as const) {
      const wal = walWith(c.lines);
      const w = world({ onChain: [c.nonce] });
      const answer = await call(bridge(w, wal, ORIGIN[reader]), args, name);
      expect(answer.isError, name).toBe(false);
      expect(w.signed, `${name}: signed requests were sent to`).toHaveLength(1);
      const after = await records(wal);
      expect(after.find((r) => r.attemptId === c.attemptId)?.state, name).toBe("OUTCOME_UNKNOWN");
      expect(after.filter((r) => r.attemptId !== c.attemptId).map((r) => r.state), name).toEqual(["SETTLED_CONFIRMED"]);
    }
  });

  // Lines no version of this package writes (a WAL edited by hand, or by something else): the address of a record is
  // looked at before anything is made of it.
  it("undecided records whose address is empty, not a URL, not a string, or very long neither stop a call nor are taken for it", async () => {
    const like = JSON.parse(written("normal", "OUTCOME_UNKNOWN").lines[0]!).record as Record<string, unknown>;
    const odd: Array<[string, unknown]> = [
      ["odd-empty", ""],
      ["odd-words", "not a url at all"],
      ["odd-number", 5],
      ["odd-null", null],
      ["odd-object", { a: 1 }],
      ["odd-long", `https://${"a".repeat(300_000)}.example/mcp`],
    ];
    const wal = walWith(odd.map(([attemptId, targetUrl]) => JSON.stringify({ op: "insert", record: { ...like, attemptId, requestDigest: sha256(attemptId), targetUrl } })));
    const w = world();
    const answer = await call(bridge(w, wal, ORIGIN.capitals));
    expect(answer.isError).toBe(false);
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    const after = await records(wal);
    expect(after.filter((r) => r.attemptId.startsWith("odd-")).map((r) => [r.attemptId, r.state])).toEqual(odd.map(([attemptId]) => [attemptId, like.state]));
    expect(after.filter((r) => !r.attemptId.startsWith("odd-")).map((r) => r.state)).toEqual(["SETTLED_CONFIRMED"]);
  });
});

describe("P0-3 C (build-32): which spellings are one address (two bridges of this version on one WAL)", { timeout: 30_000 }, () => {
  /** A call whose answer was lost through `first`; then the same call through `second`. How many signed requests went out. */
  const lostThenAgain = async (first: string, second: string) => {
    const wal = newWal();
    const w = world({ loseAnswerOf: 1 });
    expect((await call(bridge(w, wal, first))).isError).toBe(true);
    const answer = await call(bridge(w, wal, second));
    return { signed: w.signed.length, isError: answer.isError, digests: new Set((await records(wal)).map((r) => r.requestDigest)).size };
  };

  it.each([
    ["the scheme in capitals", `https://${HOST}`, `HTTPS://${HOST}`],
    ["the default port written :0443", `https://${HOST}`, `https://${HOST}:0443`],
    ["a dot after the host and :443", `https://${HOST}`, `https://${HOST}.:443`],
    ["capitals against a dot (neither is the normal form)", `https://${HOST.toUpperCase()}`, `https://${HOST}.`],
    ["a path, against the same path with the host in capitals and a slash at the end", `https://${HOST}/base`, `https://${HOST.toUpperCase()}/base/`],
    ["http with :80 written out, against http with no port", `http://${HOST}:80`, `http://${HOST}`],
    // build-33 (relay 49, B3 and B7). More than one dot after the host; and an address with a space or a line break
    // around it, as a line of a settings file can leave it (a URL is read without them, so the bridge works with such
    // a setting, and up to 0.4.7 its records were under a digest of their own). The record keeps the address as it
    // was written, and its digest is made from exactly those letters.
    ["two dots after the host", `https://${HOST}`, `https://${HOST}..`],
    ["a space before the address", `https://${HOST}`, ` https://${HOST}`],
    ["a line break after the address", `https://${HOST}`, `https://${HOST}\n`],
    ["a tab before and a Windows line break after the address, the host in capitals", `https://${HOST}`, `\thttps://${HOST.toUpperCase()}\r\n`],
    // A % in the host is read as the letter (in the path it is not: the table of two addresses below).
    ["a letter of the host written with %", `https://${HOST}`, `https://${HOST.replace("e", "%65")}`],
  ])("(one address: %s) the call is not paid again through the other bridge, whichever was first", async (_n, a, b) => {
    expect(await lostThenAgain(a, b)).toEqual({ signed: 1, isError: true, digests: 1 });
    expect(await lostThenAgain(b, a)).toEqual({ signed: 1, isError: true, digests: 1 });
  });

  // build-33 (relay 49, B7): what such a bridge writes is what 0.4.7 wrote for the same setting: the address with its
  // space or line break in it, and the digest of the call with those letters.
  it.each([
    ["a space before the address", ` https://${HOST}`],
    ["a line break after the address", `https://${HOST}\n`],
  ])("(%s) the record carries the address as it was written, and the digest 0.4.7 made of it", async (_n, origin) => {
    const wal = newWal();
    const w = world();
    expect((await call(bridge(w, wal, origin))).isError).toBe(false);
    expect((await records(wal)).map((r) => [r.requestDigest, r.targetUrl])).toEqual([[digestAsWritten(origin), `${origin}/mcp`]]);
  });

  // Not one address by the SDK's rule. These pin where the rule ends (the README's limit): each bridge pays.
  it.each([
    ["another port", `https://${HOST}`, `https://${HOST}:8443`],
    ["http against https", `https://${HOST}`, `http://${HOST}`],
    ["a path in capitals against the same path in small letters", `https://${HOST}/base`, `https://${HOST}/BASE`],
    // build-33 (relay 49, section 3): spellings a server is likely to answer as one path, and the rule does not take
    // as one, in this version as in 0.4.7. Foundry's own address has no path. (Not in this table, the same by the
    // rule: an IPv4 address against the same address written as IPv6, [::ffff:...].)
    ["a letter of the path written with %, against the letter", `https://${HOST}/base`, `https://${HOST}/%62ase`],
    ["%7E against ~ in the path", `https://${HOST}/~base`, `https://${HOST}/%7Ebase`],
    ["the two hex digits after a % in small letters against capitals", `https://${HOST}/%e3%81%82`, `https://${HOST}/%E3%81%82`],
    ["a line break after a slash at the end (the endpoint is then //mcp)", `https://${HOST}`, `https://${HOST}/\n`],
  ])("(two addresses: %s) each bridge's call is its own", async (_n, a, b) => {
    expect(await lostThenAgain(a, b)).toEqual({ signed: 2, isError: false, digests: 2 });
  });

  it("the same call at once through two bridges, neither spelled in the normal form, is paid once", async () => {
    const wal = newWal();
    const w = world();
    const answers = await Promise.all([call(bridge(w, wal, ORIGIN.capitals)), call(bridge(w, wal, ORIGIN.port443))]);
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    expect(answers.filter((a) => !a.isError)).toHaveLength(1);
  });

  // No WAL file: one store in memory that two bridges of one process were both given (the README promises the
  // store in memory within one bridge; this is outside it). Such a store shows a call no copy of itself, so an
  // undecided record reaches the call through the list of unresolved records alone: this holds that list being read
  // by the wider rule as well.
  // Since build-33 the wait after a record was found paid on chain holds on such a store too, under any of these
  // spellings (test/p03CooldownSpelling.test.ts). Not held on such a store, with this version as before: two such
  // bridges called at once are not held apart, with one spelling or two: each has its own queue.
  it("two bridges on one store in memory: a call whose answer was lost through one is not paid again through the other", async () => {
    const attemptStore = new InMemoryPaymentAttemptStore();
    const w = world({ loseAnswerOf: 1 });
    const onStore = (foundryOrigin: string) =>
      new FoundryLocalMcpBridge({ foundryOrigin, privateKeyHex: KEY, rpcUrls: [RPC], rawFetch: w.rawFetch, dnsLookup: async () => ["93.184.216.34"], attemptStore });
    expect((await call(onStore(ORIGIN.capitals))).isError).toBe(true);
    const answer = await call(onStore(ORIGIN.port443));
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    expect(answer.isError).toBe(true);
    expect((await attemptStore.listUnresolved()).length).toBe(0);
  });
});

describe("P0-3 C (build-32): what this version writes is what 0.4.7 wrote", { timeout: 30_000 }, () => {
  // So a 0.4.7 client on the same WAL, with the address spelled the same way, still finds this version's record
  // (0.4.7 looks under its own digest only). A version that wrote one digest for every spelling would hide its
  // records from such a client.
  it.each(["normal", "capitals", "port443", "dot"] as const)("(%s) the digest and the address of the record are the ones 0.4.7 wrote for this spelling", async (spelling) => {
    const wal = newWal();
    const w = world();
    expect((await call(bridge(w, wal, ORIGIN[spelling]))).isError).toBe(false);
    const by047 = written(spelling, "SETTLED_CONFIRMED");
    expect((await records(wal)).map((r) => [r.requestDigest, r.targetUrl, r.method])).toEqual([[by047.requestDigest, by047.targetUrl, "POST"]]);
  });
});
