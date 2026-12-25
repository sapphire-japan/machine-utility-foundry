/**
 * P0-3, build-33 (relay 49, 1.4): the wait after a payment was found on chain, and a record written under another
 * spelling of Foundry's address.
 *
 * A call whose answer was lost leaves an undecided record. When the chain shows that it was paid, the record becomes
 * RECONCILED_SETTLED and the same call is not signed again for settledRetryCooldownMs (120 s by default). Since
 * build-32 the bridge takes a record written under another spelling of its own address (the host in capitals, :443, a
 * dot after the host) as a record of the same call. On a WAL file that covers this wait as well: it is read from the
 * records. On one store in memory that two bridges were given it did not:
 *   - the store was asked for a record found paid under the call's own digest alone, and a store in memory shows
 *     nothing else of a record that is no longer undecided;
 *   - the bridge's own memory of the wait was kept under the digest of the record (foundry_wallet_status) and asked
 *     for under the digest of the call.
 * So a bridge spelled another way signed the same call again within the wait, even straight after it had found the
 * payment on chain itself (the outside review of bee9beb, 3-2).
 *
 * What is asked for here: within the wait the same call is not signed again through a bridge of any of these
 * spellings, whoever found the payment and however (its own next call, or foundry_wallet_status). After the wait the
 * call is a new call, and another call is never held.
 * No network: Foundry's /mcp, the chain and its RPC are the `world` below (as in p03BridgeDigestCompat.test.ts).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { FoundryLocalMcpBridge, InMemoryPaymentAttemptStore, OFFICIAL_BASE_USDC, type PaymentAttemptStore } from "../packages/x402-safe-fetch/src/index.js";

const KEY = `0x${"88".repeat(32)}`; // the repo tests' never-funded key
const HOST = "foundry.example.test";
const RPC = "https://rpc.example.test";
const TOOL = "paid_tool";
const ARGS = { q: "same" };
const b64 = (o: unknown) => btoa(JSON.stringify(o));
const ORIGIN = {
  normal: `https://${HOST}`,
  capitals: `https://${HOST.toUpperCase()}`,
  port443: `https://${HOST}:443`,
  dot: `https://${HOST}.`,
} as const;
type Spelling = keyof typeof ORIGIN;

/** Foundry's /mcp under any spelling of the one host, the chain (a signed request that arrived is paid), and its RPC. */
function world(opts: { loseAnswerOf?: number | number[] } = {}) {
  const lost = new Set([opts.loseAnswerOf ?? []].flat()); // the signed requests (the first is 1) whose answer is lost
  const signed: string[] = []; // the URL each signed request was sent to, as it was written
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
    if (u.hostname.replace(/\.+$/, "") !== HOST || !u.pathname.endsWith("/mcp")) throw new Error(`the test's world has no ${url}`);
    const signature = new Headers(init.headers).get("payment-signature");
    if (!signature) {
      const required = b64({
        x402Version: 2,
        accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"11".repeat(20)}`, amount: "2000", maxTimeoutSeconds: 300 }],
      });
      return Response.json({ jsonrpc: "2.0", id: 1, result: { structuredContent: { paymentRequired: true, paymentRequiredHeaderBase64: required } } });
    }
    const nonce = JSON.parse(atob(signature)).payload.authorization.nonce as string;
    onChain.add(nonce.toLowerCase());
    signed.push(url);
    if (lost.has(signed.length)) throw new TypeError("fetch failed (the answer was lost; the test)");
    return Response.json({ jsonrpc: "2.0", id: 1, result: { content: [] } });
  };
  return { rawFetch, signed };
}
type World = ReturnType<typeof world>;

const onStore = (w: World, attemptStore: InMemoryPaymentAttemptStore, spelling: Spelling, more: { settledRetryCooldownMs?: number } = {}) =>
  new FoundryLocalMcpBridge({ foundryOrigin: ORIGIN[spelling], privateKeyHex: KEY, rpcUrls: [RPC], rawFetch: w.rawFetch, dnsLookup: async () => ["93.184.216.34"], attemptStore, ...more });
const tool = async (b: FoundryLocalMcpBridge, name: string, args: Record<string, unknown>) => {
  const r = (await b.handleRpcMessage({ jsonrpc: "2.0", id: 7, method: "tools/call", params: { name, arguments: args } })) as any;
  return { isError: r.result.isError === true, ...r.result.structuredContent } as Record<string, any>;
};
const call = (b: FoundryLocalMcpBridge, args: Record<string, unknown> = ARGS) => tool(b, TOOL, args);
/** foundry_wallet_status({ reconcile: true }): what it found for each undecided record. */
const foundByStatus = async (b: FoundryLocalMcpBridge) => ((await tool(b, "foundry_wallet_status", { reconcile: true })).reconciledAttempts ?? []).map((a: { status: string }) => a.status);
const sleep = (ms: number) => new Promise((done) => setTimeout(done, ms));

/** [the spelling of the bridge whose answer was lost, the spelling of the bridge that makes the same call afterwards] */
const PAIRS: Array<[Spelling, Spelling]> = [
  ["capitals", "normal"],
  ["normal", "dot"],
  ["port443", "capitals"],
  ["dot", "port443"],
];

describe("P0-3 build-33 (1.4): two bridges on one store in memory, the wait after a payment was found on chain", { timeout: 30_000 }, () => {
  it.each(PAIRS)("(lost through %s) the bridge spelled %s finds the payment itself by foundry_wallet_status, then makes the same call: not signed again", async (first, second) => {
    const store = new InMemoryPaymentAttemptStore();
    const w = world({ loseAnswerOf: 1 });
    expect((await call(onStore(w, store, first))).isError).toBe(true);
    const other = onStore(w, store, second);
    expect(await foundByStatus(other)).toEqual(["SETTLED"]);
    const answer = await call(other);
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    expect(answer.isError).toBe(true);
    expect(answer.error).toMatch(/already settled on-chain; automatic retry paused during cooldown/);
  });

  it.each(PAIRS)("(lost through %s) that bridge finds the payment by its own next call, then the bridge spelled %s makes the same call: not signed again", async (first, second) => {
    const store = new InMemoryPaymentAttemptStore();
    const w = world({ loseAnswerOf: 1 });
    const one = onStore(w, store, first);
    expect((await call(one)).isError).toBe(true);
    expect((await call(one)).error).toMatch(/settled on-chain \(RECONCILED_SETTLED\)/);
    const answer = await call(onStore(w, store, second));
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    expect(answer.error).toMatch(/already settled on-chain; automatic retry paused during cooldown/);
  });

  it.each(PAIRS)("(lost through %s) that bridge finds the payment by foundry_wallet_status, then the bridge spelled %s makes the same call: not signed again", async (first, second) => {
    const store = new InMemoryPaymentAttemptStore();
    const w = world({ loseAnswerOf: 1 });
    const one = onStore(w, store, first);
    expect((await call(one)).isError).toBe(true);
    expect(await foundByStatus(one)).toEqual(["SETTLED"]);
    const answer = await call(onStore(w, store, second));
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    expect(answer.error).toMatch(/already settled on-chain; automatic retry paused during cooldown/);
  });

  // The store in memory drops a record found paid after `retainSettledMs` (the option's own words: keep it at least as
  // long as the wait). With 0 it is gone at once, and what is left is what the bridge itself remembers.
  it("the store no longer holds the record (retainSettledMs: 0): the bridge that found the payment itself still waits, under another spelling too", async () => {
    const store = new InMemoryPaymentAttemptStore({ retainSettledMs: 0 });
    const w = world({ loseAnswerOf: 1 });
    expect((await call(onStore(w, store, "capitals"))).isError).toBe(true);
    const other = onStore(w, store, "normal");
    expect(await foundByStatus(other)).toEqual(["SETTLED"]);
    expect(store.getAll(), "records the store still holds").toHaveLength(0);
    const answer = await call(other);
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    expect(answer.error).toMatch(/already settled on-chain; automatic retry paused during cooldown/);
  });

  // The store in memory has no lock, so another caller (foundry_wallet_status, or the other bridge) can find the
  // payment while this call is between two reads of the store. The two lists this call reads are the undecided
  // records and the records found paid. Here the record goes from the one to the other straight after the first of
  // the two was read, whichever that is. It has to be seen in one of them: undecided in the first, or found paid in
  // the second. (A store of the test's own around the store in memory, to place that moment.)
  it("the record goes from undecided to found-paid between the two lists being read: it is seen in one of them, and the call is not signed again", async () => {
    const inner = new InMemoryPaymentAttemptStore();
    const w = world({ loseAnswerOf: 1 });
    expect((await call(onStore(w, inner, "capitals"))).isError).toBe(true);
    const [undecided] = inner.listUnresolved();
    let reads = 0;
    const thenFound = <T>(answer: T): T => {
      reads += 1;
      if (reads === 1) inner.updateAttemptState(undecided!.attemptId, { state: "RECONCILED_SETTLED", updatedAtUtc: new Date().toISOString() });
      return answer;
    };
    const watched: PaymentAttemptStore = {
      recordSignedInFlight: (r) => inner.recordSignedInFlight(r),
      updateAttemptState: (id, patch) => inner.updateAttemptState(id, patch),
      findRecentReconciledSettled: (digest, withinMs, nowMs) => inner.findRecentReconciledSettled(digest, withinMs, nowMs),
      listUnresolved: () => thenFound(inner.listUnresolved()),
      listRecentReconciledSettled: (withinMs, nowMs) => thenFound(inner.listRecentReconciledSettled(withinMs, nowMs)),
    };
    const other = new FoundryLocalMcpBridge({
      foundryOrigin: ORIGIN.normal,
      privateKeyHex: KEY,
      rpcUrls: [RPC],
      rawFetch: w.rawFetch,
      dnsLookup: async () => ["93.184.216.34"],
      attemptStore: watched,
      allowCustomAttemptStore: true,
    });
    const answer = await call(other);
    expect(reads, "reads of the two lists").toBeGreaterThanOrEqual(2);
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    expect(answer.isError).toBe(true);
  });

  // The second pass: the call first has an undecided record of its own to ask the chain about. That record was never
  // paid and no longer can be, so it is closed and the call would be signed; but another record of the same call,
  // written another way, was found paid within the wait.
  it("an undecided record of the call that was never paid, and one written another way that was found paid within the wait: not signed", async () => {
    const store = new InMemoryPaymentAttemptStore();
    const w = world({ loseAnswerOf: 1 });
    const one = onStore(w, store, "capitals");
    expect((await call(one)).isError).toBe(true);
    expect(await foundByStatus(one)).toEqual(["SETTLED"]);
    const [paid] = store.getAll();
    const longAgo = new Date(Date.now() - 3_600_000).toISOString();
    store.recordSignedInFlight({
      ...paid!,
      attemptId: "never-paid",
      nonce: `0x${"5e".repeat(32)}`, // not on the chain
      validBefore: String(Math.floor(Date.now() / 1000) - 3_600), // and no longer usable
      state: "OUTCOME_UNKNOWN",
      createdAtUtc: longAgo,
      updatedAtUtc: longAgo,
    });
    const answer = await call(onStore(w, store, "normal"));
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    expect(answer.error).toMatch(/already settled on-chain; automatic retry paused during cooldown/);
    expect(store.getAll().find((r) => r.attemptId === "never-paid")?.state, "the never-paid record is left as it was").toBe("OUTCOME_UNKNOWN");
  });

  describe("(controls: these pass before the fix and must keep passing)", () => {
    it("one spelling: the bridge that found the payment by foundry_wallet_status does not sign the same call again", async () => {
      const store = new InMemoryPaymentAttemptStore();
      const w = world({ loseAnswerOf: 1 });
      const one = onStore(w, store, "capitals");
      expect((await call(one)).isError).toBe(true);
      expect(await foundByStatus(one)).toEqual(["SETTLED"]);
      expect((await call(one)).error).toMatch(/already settled on-chain; automatic retry paused during cooldown/);
      expect(w.signed).toHaveLength(1);
    });

    it("once the wait is over, the same call through the bridge spelled another way is a new call: signed and answered", async () => {
      const store = new InMemoryPaymentAttemptStore();
      const w = world({ loseAnswerOf: 1 });
      const short = { settledRetryCooldownMs: 300 };
      expect((await call(onStore(w, store, "capitals", short))).isError).toBe(true);
      const other = onStore(w, store, "normal", short);
      expect(await foundByStatus(other)).toEqual(["SETTLED"]);
      await sleep(400);
      expect((await call(other)).isError).toBe(false);
      expect(w.signed).toHaveLength(2);
    });

    it("another call (other arguments) is not held by the wait: signed and answered", async () => {
      const store = new InMemoryPaymentAttemptStore();
      const w = world({ loseAnswerOf: 1 });
      expect((await call(onStore(w, store, "capitals"))).isError).toBe(true);
      const other = onStore(w, store, "normal");
      expect(await foundByStatus(other)).toEqual(["SETTLED"]);
      expect((await call(other, { q: "another" })).isError).toBe(false);
      expect(w.signed).toHaveLength(2);
    });

    it("no wait asked for (settledRetryCooldownMs: 0): the same call is signed again, as with one spelling", async () => {
      const store = new InMemoryPaymentAttemptStore();
      const w = world({ loseAnswerOf: 1 });
      const none = { settledRetryCooldownMs: 0 };
      expect((await call(onStore(w, store, "capitals", none))).isError).toBe(true);
      const other = onStore(w, store, "normal", none);
      expect(await foundByStatus(other)).toEqual(["SETTLED"]);
      expect((await call(other)).isError).toBe(false);
      expect(w.signed).toHaveLength(2);
    });
  });
});

// build-34 (relay 50, 2): four details of the same wait that no test held. The outside review of a92c326 (6) changed
// each of them and the tests above still passed (its numbers 8, 9, 6 and 7).
describe("P0-3 build-34 (2): details of the wait under another spelling", { timeout: 30_000 }, () => {
  afterEach(() => {
    vi.useRealTimers();
  });

  // 8: the bridge's own memory of the wait holds one payment for each record it found paid. They are gone through in
  // the order they were found, and one whose wait is over is passed by, not taken as the end of the list. (The store
  // holds no record here, retainSettledMs: 0, so the memory is all there is to stop a second signature.)
  it("the bridge remembers an older payment whose wait is over, and after it this call's, found under another spelling: not signed again", async () => {
    vi.useFakeTimers({ toFake: ["Date"] }); // the date stands still, and moves only where the test moves it
    const store = new InMemoryPaymentAttemptStore({ retainSettledMs: 0 });
    const w = world({ loseAnswerOf: [1, 2] });
    const one = onStore(w, store, "capitals");
    const other = onStore(w, store, "normal");
    // An older call (other arguments): its answer is lost, the other bridge finds it paid, and its wait (120 s) runs out.
    expect((await call(one, { q: "older" })).isError).toBe(true);
    expect(await foundByStatus(other)).toEqual(["SETTLED"]);
    vi.setSystemTime(Date.now() + 121_000);
    // This call: its answer is lost, the other bridge finds it paid.
    expect((await call(one)).isError).toBe(true);
    expect(await foundByStatus(other)).toEqual(["SETTLED"]);
    expect(store.getAll(), "records the store still holds").toHaveLength(0);
    const answer = await call(other);
    expect(w.signed, "signed requests were sent to").toHaveLength(2);
    expect(answer.error).toMatch(/already settled on-chain; automatic retry paused during cooldown/);
  });

  // 9: the wait is for a payment that was found on chain after its answer was lost. A call that was simply paid and
  // answered leaves no wait: the same call again is a new purchase, under the same spelling and under another.
  it.each(PAIRS)("(paid and answered through %s) the bridge spelled %s makes the same call: no wait, signed and answered", async (first, second) => {
    const store = new InMemoryPaymentAttemptStore();
    const w = world();
    expect((await call(onStore(w, store, first))).isError).toBe(false);
    expect(store.getAll().map((r) => r.state), "the record of the first call").toEqual(["SETTLED_CONFIRMED"]);
    expect(store.listRecentReconciledSettled(120_000), "records the store lists as found paid on chain").toEqual([]);
    const answer = await call(onStore(w, store, second));
    expect(answer.isError).toBe(false);
    expect(w.signed, "signed requests were sent to").toHaveLength(2);
  });

  // 6: when more than one record of the call was found paid within the wait, the answer names the newest one,
  // whichever the store lists first. The second record is put into the store after the one the bridge found.
  it.each([
    ["60 s older than the first", -60_000],
    ["1 s newer than the first", 1_000],
  ])("two records of the call found paid within the wait, the second %s: the answer names the newest", async (_what, shiftMs) => {
    const store = new InMemoryPaymentAttemptStore();
    const w = world({ loseAnswerOf: 1 });
    const one = onStore(w, store, "capitals");
    expect((await call(one)).isError).toBe(true);
    expect(await foundByStatus(one)).toEqual(["SETTLED"]);
    const [found] = store.getAll();
    store.recordSignedInFlight({ ...found!, attemptId: "the-second-record", nonce: `0x${"5e".repeat(32)}`, updatedAtUtc: new Date(Date.parse(found!.updatedAtUtc) + shiftMs).toISOString() });
    expect(store.getAll().map((r) => r.state)).toEqual(["RECONCILED_SETTLED", "RECONCILED_SETTLED"]);
    const answer = await call(onStore(w, store, "normal"));
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    expect(answer.error).toMatch(/already settled on-chain; automatic retry paused during cooldown/);
    expect(answer.attempt.attemptId, "the record the answer names").toBe(shiftMs < 0 ? found!.attemptId : "the-second-record");
  });

  // 7: whether a payment was found within the wait is judged by when the call arrived, not by when the store was
  // read. Here the call arrives within the wait (120 s), and the wait is over by the time the store has answered
  // for the unresolved records. (A store of the test's own around the store in memory: the date moves on by 121 s
  // while it answers.)
  it("the call arrives within the wait and the store answers after the wait is over: judged by its arrival, not signed again", async () => {
    vi.useFakeTimers({ toFake: ["Date"] }); // the date stands still, and moves only where the test moves it
    const inner = new InMemoryPaymentAttemptStore();
    const w = world({ loseAnswerOf: 1 });
    const one = onStore(w, inner, "capitals");
    expect((await call(one)).isError).toBe(true);
    expect(await foundByStatus(one)).toEqual(["SETTLED"]);
    let asked = 0;
    const slow: PaymentAttemptStore = {
      recordSignedInFlight: (r) => inner.recordSignedInFlight(r),
      updateAttemptState: (id, patch) => inner.updateAttemptState(id, patch),
      findRecentReconciledSettled: (digest, withinMs, nowMs) => inner.findRecentReconciledSettled(digest, withinMs, nowMs),
      listUnresolved: async () => {
        asked += 1;
        vi.setSystemTime(Date.now() + 121_000);
        return inner.listUnresolved();
      },
      listRecentReconciledSettled: (withinMs, nowMs) => inner.listRecentReconciledSettled(withinMs, nowMs),
    };
    const other = new FoundryLocalMcpBridge({
      foundryOrigin: ORIGIN.normal,
      privateKeyHex: KEY,
      rpcUrls: [RPC],
      rawFetch: w.rawFetch,
      dnsLookup: async () => ["93.184.216.34"],
      attemptStore: slow,
      allowCustomAttemptStore: true,
    });
    const answer = await call(other);
    expect(asked, "times the store was asked for the unresolved records (the date moved on each time)").toBe(1);
    expect(w.signed, "signed requests were sent to").toHaveLength(1);
    expect(answer.error).toMatch(/already settled on-chain; automatic retry paused during cooldown/);
  });
});
