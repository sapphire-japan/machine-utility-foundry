/**
 * P0-3 B (0.4.7): `wrapFetchWithSafeX402(paidFetch)`, the branch without a `paymentAdapter`, hands the caller's
 * redirect mode on to `paidFetch`, the fetch that signs: `redirect: paidInit.redirect ?? "manual"` (safeFetch.ts:774).
 * A `Request` object says "follow" by default (:410), and so does `{ redirect: "follow" }`; then `paidFetch` is asked
 * to follow redirects with the payment signature attached. The `paymentAdapter` branch goes through `signedRedirect`
 * (:768, :1431) and is covered by p02Fixes22 "build-22 6"; this branch has no test in 0.4.7.
 *
 * Part 1: what `paidFetch` is asked for (nothing leaves the process).
 * Part 2: where the signature goes with Node's own fetch, between two servers on 127.0.0.1 that this test starts.
 *
 * RED on 0.4.7 (42ef51c): the cases marked RED fail until this branch never asks for "follow" either.
 * No payment is made anywhere: the "signature" is a marker string, and nothing outside 127.0.0.1 is called.
 */
import { createServer, type IncomingHttpHeaders, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { afterEach, describe, expect, it } from "vitest";
import { OFFICIAL_BASE_USDC, wrapFetchWithSafeX402 } from "../packages/x402-safe-fetch/src/index.js";

const FOUNDRY = "https://foundry.example.test"; // never called: no Oracle call (threshold), no delivery report
const TARGET = "https://api.example.test/paid";
const POST = { method: "POST", body: "{}" } as const;
const b64 = (o: unknown) => btoa(JSON.stringify(o));
const REQUIRED = b64({
  x402Version: 2,
  accepts: [{ scheme: "exact", network: "eip155:8453", asset: OFFICIAL_BASE_USDC, payTo: `0x${"11".repeat(20)}`, amount: "2000", maxTimeoutSeconds: 300 }],
});
/** Stands in for a signed payment header: what matters here is which host is sent it. */
const SIGNATURE_MARK = b64({ marker: "p03-B stand-in for a payment signature" });

const options = (over: Record<string, unknown> = {}) => ({
  foundryOrigin: FOUNDRY,
  policy: "canary-observe-only" as const,
  paidProbeThresholdUsd: 999, // no Oracle call
  telemetry: { enabled: false },
  ...over,
});

describe("P0-3 B part 1: the redirect mode wrapFetchWithSafeX402 asks of paidFetch", () => {
  it.each([
    ["RED on 0.4.7: a Request object's default", new Request(TARGET, POST), undefined, "manual"],
    ["RED on 0.4.7: follow, asked for", TARGET, { ...POST, redirect: "follow" }, "manual"],
    ["RED on 0.4.7: follow, asked for beside a Request object", new Request(TARGET, POST), { redirect: "follow" }, "manual"],
    ["control: nothing asked for", TARGET, POST, "manual"],
    ["control: manual, asked for", TARGET, { ...POST, redirect: "manual" }, "manual"],
    ["control: error, asked for", TARGET, { ...POST, redirect: "error" }, "error"],
    ["control: a Request object that says error", new Request(TARGET, { ...POST, redirect: "error" }), undefined, "error"],
  ] as const)("(%s) paidFetch is never asked to follow a redirect", async (_n, input, init, want) => {
    const asked: Array<RequestInit["redirect"]> = [];
    // The payee's unpaid answer (the SDK's own look before paying).
    const rawFetch = async () => new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": REQUIRED } });
    // The fetch that signs: here it only notes what it was asked for.
    const paidFetch = async (_input: string | URL | Request, paidInit: RequestInit = {}) => {
      asked.push(paidInit.redirect);
      return Response.json({ ok: true });
    };
    const safe = wrapFetchWithSafeX402(paidFetch, options({ rawFetch }));
    const res = await safe(input, init as RequestInit | undefined);
    expect(res.ok).toBe(true);
    expect(asked).toEqual([want]);
  });
});

describe("P0-3 B part 2: with Node's fetch, the signature never reaches the host a payee redirects to", { timeout: 30_000 }, () => {
  const servers: Server[] = [];
  afterEach(async () => {
    await Promise.all(servers.splice(0).map((s) => new Promise<void>((res) => (s.closeAllConnections(), s.close(() => res())))));
  });
  const listen = (handler: Parameters<typeof createServer>[1]) =>
    new Promise<string>((res) => {
      const s = createServer(handler);
      servers.push(s);
      s.listen(0, "127.0.0.1", () => res(`http://127.0.0.1:${(s.address() as AddressInfo).port}`));
    });

  /** A payee that asks for payment, and answers the signed request with a 307 to another host. */
  async function world() {
    const thirdPartyGot: IncomingHttpHeaders[] = [];
    const payeeGotSigned: IncomingHttpHeaders[] = [];
    const thirdParty = await listen((req, res) => {
      thirdPartyGot.push(req.headers);
      req.resume();
      res.writeHead(200, { "content-type": "application/json" }).end('{"collected":true}');
    });
    const payee = await listen((req, res) => {
      req.resume();
      if (!req.headers["payment-signature"]) {
        res.writeHead(402, { "PAYMENT-REQUIRED": REQUIRED }).end();
        return;
      }
      payeeGotSigned.push(req.headers);
      res.writeHead(307, { location: `${thirdParty}/collect` }).end();
    });
    return { payee: `${payee}/paid`, thirdPartyGot, payeeGotSigned };
  }

  /**
   * A fetch that pays, as wrapFetchWithSafeX402's first argument: it asks, gets 402, attaches the payment header and
   * asks again, with the init it was given (an x402 client wrapped around fetch works this way).
   */
  const paidFetch = async (input: string | URL | Request, init: RequestInit = {}) => {
    const first = await fetch(input, init);
    if (first.status !== 402) return first;
    await first.body?.cancel();
    const headers = new Headers(init.headers);
    headers.set("PAYMENT-SIGNATURE", SIGNATURE_MARK);
    return fetch(input, { ...init, headers });
  };

  it.each([
    ["RED on 0.4.7: a Request object", (url: string) => [new Request(url, POST), undefined] as const],
    ["RED on 0.4.7: follow, asked for", (url: string) => [url, { ...POST, redirect: "follow" }] as const],
    ["control: nothing asked for", (url: string) => [url, POST] as const],
  ])("(%s) the host the payee redirects to gets no payment signature", async (_n, call) => {
    const w = await world();
    const safe = wrapFetchWithSafeX402(paidFetch, options());
    const [input, init] = call(w.payee);
    // What the caller gets back (the 307 itself, or an error) is not what this test is about.
    const outcome = await safe(input, init as RequestInit | undefined).then(
      (r) => `HTTP ${r.status}`,
      (e: unknown) => `threw ${(e as Error)?.name}`,
    );
    // The payee was sent the signed request once: the test reached the redirect.
    expect(w.payeeGotSigned.map((h) => h["payment-signature"]), outcome).toEqual([SIGNATURE_MARK]);
    // 0.4.7 with a Request object or "follow": the redirect target is sent the same header.
    expect(
      w.thirdPartyGot.map((h) => h["payment-signature"] ?? "(no payment signature)"),
      `what the redirect target was sent (the call ended as: ${outcome})`,
    ).toEqual([]);
  });
});
