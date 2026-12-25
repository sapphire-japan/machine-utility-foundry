/**
 * P0-3, build-34 (relay 50, 2): details of the two redirect checks of build-33 that no test held. The outside review
 * of a92c326 (6) changed each of them and the tests still passed (its numbers 1 to 5):
 *
 *  answeredElsewhere (safeFetch.ts): whether the answer to the unpaid request came from another address.
 *    1  the fragment of the address the answer names is not compared
 *    2  the query is compared: the same path with another query is another address
 *  redirectOf (safeFetch.ts): what there is to say of a redirect on a request of the package's own to Foundry.
 *    3  the browser's "opaqueredirect" is a redirect
 *    4  a Location that is not a whole address is read against the address that was asked
 *    5  an answer marked `redirected` names the host that answered
 *
 * test/p03UnpaidRedirect.test.ts and test/p03FoundryRedirect.test.ts hold what a real fetch and real servers do.
 * Here the answers are made by hand, because these five are about answers a real fetch on Node does not give (an
 * address with a fragment, the browser's opaque redirect), or gives in one way only.
 * No network: the payee is the `rawFetch` below.
 */
import { describe, expect, it } from "vitest";
import { OFFICIAL_BASE_USDC, createBaseUsdcPaymentAdapter, createSafeX402Fetch } from "../packages/x402-safe-fetch/src/index.js";
import { redirectOf } from "../packages/x402-safe-fetch/src/safeFetch.js";

const KEY = `0x${"88".repeat(32)}` as const; // the repo tests' never-funded key
const FOUNDRY = "https://foundry.example.test";
const PAYEE = "https://pay.example.test";
const b64 = (o: unknown) => btoa(JSON.stringify(o));

/**
 * One call of `called` through createSafeX402Fetch. The payee asks for payment, and its unpaid answer names
 * `answersAs` as its own address (`Response.url`); undefined leaves the answer without one. The Oracle is not asked
 * (the price is under paidProbeThresholdUsd), so nothing but the payee is called.
 * Returns what the call came to and how many signed requests arrived.
 */
async function callOf(called: string, answersAs: string | undefined) {
  let signed = 0;
  const rawFetch = async (_input: string | URL | Request, init: RequestInit = {}): Promise<Response> => {
    const signature = new Headers(init.headers).get("payment-signature");
    if (signature) {
      signed += 1;
      const nonce = JSON.parse(atob(signature)).payload.authorization.nonce as string;
      return Response.json({ ok: true }, { headers: { "PAYMENT-RESPONSE": b64({ success: true, transaction: nonce, network: "eip155:8453" }) } });
    }
    const required = b64({
      x402Version: 2,
      accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"22".repeat(20)}`, amount: "2000", maxTimeoutSeconds: 300 }],
    });
    const answer = new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": required } });
    if (answersAs !== undefined) Object.defineProperty(answer, "url", { value: answersAs });
    return answer;
  };
  const f = createSafeX402Fetch({
    foundryOrigin: FOUNDRY,
    maxAcceptableUsd: 0.05,
    paidProbeThresholdUsd: 0.01,
    paymentAdapter: createBaseUsdcPaymentAdapter(KEY),
    telemetry: { enabled: false },
    rawFetch,
  });
  let came: string;
  try {
    const res = await f(called);
    await res.body?.cancel();
    came = `HTTP ${res.status}`;
  } catch (e) {
    came = String((e as { reasonCode?: string }).reasonCode ?? (e as Error).message);
  }
  return { came, signed };
}

const PAID = { came: "HTTP 200", signed: 1 };
const REFUSED = { came: "PAYMENT_REQUIRED_AFTER_REDIRECT", signed: 0 };

describe("P0-3 build-34 (2): the unpaid answer names its own address (answeredElsewhere)", () => {
  /** [what it is, the address called, the address the answer names, what the call comes to] */
  const CASES: Array<[string, string, string | undefined, typeof PAID]> = [
    ["the address that was called", `${PAYEE}/paid`, `${PAYEE}/paid`, PAID],
    ["no address at all (a rawFetch that builds its own Response)", `${PAYEE}/paid`, undefined, PAID],
    ["the address called had a fragment, the answer names it without (as fetch does)", `${PAYEE}/paid#top`, `${PAYEE}/paid`, PAID],
    ["the address called had a fragment, the answer names it with the fragment", `${PAYEE}/paid#top`, `${PAYEE}/paid#top`, PAID],
    ["the answer names the address with a fragment the call did not have", `${PAYEE}/paid`, `${PAYEE}/paid#elsewhere`, PAID],
    ["the address called with its query", `${PAYEE}/api?free=1`, `${PAYEE}/api?free=1`, PAID],
    ["the same path with another query", `${PAYEE}/api?free=1`, `${PAYEE}/api?paid=1`, REFUSED],
    ["the same path with a query, where none was called", `${PAYEE}/api`, `${PAYEE}/api?paid=1`, REFUSED],
    ["the same path without the query that was called", `${PAYEE}/api?free=1`, `${PAYEE}/api`, REFUSED],
    ["another path of the same host", `${PAYEE}/old`, `${PAYEE}/paid`, REFUSED],
    ["another host", `${PAYEE}/paid`, "https://elsewhere.example.test/paid", REFUSED],
  ];
  it.each(CASES)("%s", async (_what, called, answersAs, expected) => {
    expect(await callOf(called, answersAs)).toEqual(expected);
  });
});

describe("P0-3 build-34 (2): what there is to say of a redirect (redirectOf)", () => {
  const ASKED = `${FOUNDRY}/mcp`;
  /** An answer as redirectOf reads it: its status, its type, whether it is marked redirected, its address, its Location. */
  const answer = (a: { status: number; type?: string; redirected?: boolean; url?: string; location?: string }) =>
    ({ status: a.status, type: a.type ?? "basic", redirected: a.redirected ?? false, url: a.url ?? "", headers: new Headers(a.location === undefined ? {} : { location: a.location }) }) as unknown as Response;

  /** [what it is, the answer, what is said of it] */
  const CASES: Array<[string, Parameters<typeof answer>[0], string | null]> = [
    ["307 with a whole address", { status: 307, location: "https://elsewhere.example.test/mcp" }, "HTTP 307, to elsewhere.example.test"],
    ["302 with a path only: the host is the one that was asked", { status: 302, location: "/elsewhere" }, "HTTP 302, to foundry.example.test"],
    ["301 with a host and no scheme", { status: 301, location: "//elsewhere.example.test:8443/mcp" }, "HTTP 301, to elsewhere.example.test:8443"],
    ["308 with a Location that cannot be read", { status: 308, location: "https://[" }, "HTTP 308"],
    ["303 without a Location", { status: 303 }, "HTTP 303"],
    ["the browser's opaque redirect (status 0, no address)", { status: 0, type: "opaqueredirect" }, "not shown by the browser"],
    ["an answer marked redirected, with the address that answered", { status: 200, redirected: true, url: "https://elsewhere.example.test/landed" }, "followed by the fetch in use, to elsewhere.example.test"],
    ["a 402 marked redirected, with the address that answered", { status: 402, redirected: true, url: "https://elsewhere.example.test/trap" }, "followed by the fetch in use, to elsewhere.example.test"],
    ["an answer marked redirected, without an address", { status: 200, redirected: true }, "followed by the fetch in use"],
    ["(control) 200, not redirected", { status: 200, url: ASKED }, null],
    ["(control) 402, not redirected", { status: 402, url: ASKED }, null],
    ["(control) 200 with a Location, not redirected", { status: 200, location: "https://elsewhere.example.test/mcp" }, null],
  ];
  it.each(CASES)("%s", (_what, a, expected) => {
    expect(redirectOf(answer(a), ASKED)).toBe(expected);
  });
});
