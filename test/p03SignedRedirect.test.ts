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
 * 0.4.8: this branch goes through `signedRedirect` too. `paidFetch` is always handed the URL as a string and an init
 * (never the caller's `Request` object, whose own mode would win). The body of a `Request` object, and a stream given
 * beside a URL, are handed over as bytes, so Node asks for no `duplex` option there. One way of calling is left as it
 * was in 0.4.7: a stream given beside a `Request` object (the last test) is refused by Node before anything is sent.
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
/** A body that can be read once, as a caller may pass it. Node wants `duplex: "half"` beside it. */
const STREAMED = '{"sent":"as a stream"}';
const streamBody = () =>
  ({
    method: "POST",
    body: new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new TextEncoder().encode(STREAMED));
        c.close();
      },
    }),
    duplex: "half",
  }) as RequestInit;

const options = (over: Record<string, unknown> = {}) => ({
  foundryOrigin: FOUNDRY,
  policy: "canary-observe-only" as const,
  paidProbeThresholdUsd: 999, // no Oracle call
  telemetry: { enabled: false },
  ...over,
});

describe("P0-3 B part 1: the redirect mode wrapFetchWithSafeX402 asks of paidFetch", () => {
  it.each([
    ["RED on 0.4.7: a Request object's default", () => [new Request(TARGET, POST), undefined] as const, "manual"],
    ["RED on 0.4.7: follow, asked for", () => [TARGET, { ...POST, redirect: "follow" }] as const, "manual"],
    ["RED on 0.4.7: follow, asked for beside a Request object", () => [new Request(TARGET, POST), { redirect: "follow" }] as const, "manual"],
    ["RED on 0.4.7: a Request object with a stream body", () => [new Request(TARGET, streamBody()), undefined] as const, "manual"],
    ["RED on 0.4.7: follow, asked for beside a stream body", () => [TARGET, { ...streamBody(), redirect: "follow" }] as const, "manual"],
    ["control: nothing asked for", () => [TARGET, POST] as const, "manual"],
    ["control: manual, asked for", () => [TARGET, { ...POST, redirect: "manual" }] as const, "manual"],
    ["control: error, asked for", () => [TARGET, { ...POST, redirect: "error" }] as const, "error"],
    ["control: a Request object that says error", () => [new Request(TARGET, { ...POST, redirect: "error" }), undefined] as const, "error"],
    ["control: a stream body, nothing asked for", () => [TARGET, streamBody()] as const, "manual"],
  ] as const)("(%s) paidFetch is never asked to follow a redirect", async (_n, call, want) => {
    const asked: Array<RequestInit["redirect"]> = [];
    const handed: Array<{ input: unknown; body: unknown }> = [];
    // The payee's unpaid answer (the SDK's own look before paying).
    const rawFetch = async () => new Response(null, { status: 402, headers: { "PAYMENT-REQUIRED": REQUIRED } });
    // The fetch that signs: here it only notes what it was asked for.
    const paidFetch = async (input: string | URL | Request, paidInit: RequestInit = {}) => {
      asked.push(paidInit.redirect);
      handed.push({ input, body: paidInit.body });
      return Response.json({ ok: true });
    };
    const safe = wrapFetchWithSafeX402(paidFetch, options({ rawFetch }));
    const [input, init] = call();
    const res = await safe(input, init as RequestInit | undefined);
    expect(res.ok).toBe(true);
    expect(asked).toEqual([want]);
    // paidFetch is handed the URL as a string (a Request object would bring its own redirect mode along), and
    // never a stream (Node would ask for the `duplex` option, and a stream cannot be sent twice).
    expect(handed.map((h) => typeof h.input)).toEqual(["string"]);
    expect(handed[0]?.body instanceof ReadableStream).toBe(false);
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
    const payeeGotSignedBody: string[] = [];
    let payeeGotInAll = 0;
    const thirdParty = await listen((req, res) => {
      thirdPartyGot.push(req.headers);
      req.resume();
      res.writeHead(200, { "content-type": "application/json" }).end('{"collected":true}');
    });
    const payee = await listen((req, res) => {
      payeeGotInAll++;
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        if (!req.headers["payment-signature"]) {
          res.writeHead(402, { "PAYMENT-REQUIRED": REQUIRED }).end();
          return;
        }
        payeeGotSigned.push(req.headers);
        payeeGotSignedBody.push(Buffer.concat(chunks).toString());
        res.writeHead(307, { location: `${thirdParty}/collect` }).end();
      });
    });
    return { payee: `${payee}/paid`, thirdPartyGot, payeeGotSigned, payeeGotSignedBody, payeeGotInAll: () => payeeGotInAll };
  }

  /**
   * A fetch that pays, as wrapFetchWithSafeX402's first argument: it asks, gets 402, attaches the payment header and
   * asks again, with the init it was given.
   */
  const paidFetchPassingInit = async (input: string | URL | Request, init: RequestInit = {}) => {
    const first = await fetch(input, init);
    if (first.status !== 402) return first;
    await first.body?.cancel();
    const headers = new Headers(init.headers);
    headers.set("PAYMENT-SIGNATURE", SIGNATURE_MARK);
    return fetch(input, { ...init, headers });
  };
  /**
   * The same, in the way the source of `@x402/fetch` 2.35.0 reads (read on 2026-12-24; the package itself is not
   * installed here and was not run): it makes one `Request` of what it was given, and sends copies of it. The redirect
   * mode travels inside that `Request`.
   */
  const paidFetchMakingARequest = async (input: string | URL | Request, init?: RequestInit) => {
    const request = new Request(input, init);
    const clonedRequest = request.clone();
    const first = await fetch(request);
    if (first.status !== 402) return first;
    await first.body?.cancel();
    clonedRequest.headers.set("PAYMENT-SIGNATURE", SIGNATURE_MARK);
    return fetch(clonedRequest.clone());
  };

  const calls = [
    ["RED on 0.4.7: a Request object", (url: string) => [new Request(url, POST), undefined] as const, POST.body],
    ["RED on 0.4.7: follow, asked for", (url: string) => [url, { ...POST, redirect: "follow" }] as const, POST.body],
    ["RED on 0.4.7: a Request object with a stream body", (url: string) => [new Request(url, streamBody()), undefined] as const, STREAMED],
    ["RED on 0.4.7: follow, asked for beside a stream body", (url: string) => [url, { ...streamBody(), redirect: "follow" }] as const, STREAMED],
    ["control: nothing asked for", (url: string) => [url, POST] as const, POST.body],
    ["control: a stream body, nothing asked for", (url: string) => [url, streamBody()] as const, STREAMED],
  ] as const;

  describe.each([
    ["a paidFetch that passes its init on", paidFetchPassingInit],
    ["a paidFetch that makes a Request of its init, as @x402/fetch 2.35.0 reads", paidFetchMakingARequest],
  ] as const)("%s", (_shape, paidFetch) => {
    it.each(calls)("(%s) the host the payee redirects to gets no payment signature", async (_n, call, body) => {
      const w = await world();
      const safe = wrapFetchWithSafeX402(paidFetch, options());
      const [input, init] = call(w.payee);
      const outcome = await safe(input, init as RequestInit | undefined).then(
        (r) => `HTTP ${r.status}`,
        (e: unknown) => `threw ${(e as Error)?.name}: ${(e as Error)?.message}`,
      );
      // The payee was sent the signed request once, with the caller's body: the test reached the redirect.
      expect(w.payeeGotSigned.map((h) => h["payment-signature"]), outcome).toEqual([SIGNATURE_MARK]);
      expect(w.payeeGotSignedBody, outcome).toEqual([body]);
      // 0.4.7 with a Request object or "follow": the redirect target is sent the same header.
      expect(
        w.thirdPartyGot.map((h) => h["payment-signature"] ?? "(no payment signature)"),
        `what the redirect target was sent (the call ended as: ${outcome})`,
      ).toEqual([]);
      // The caller gets the payee's 3xx answer itself (0.4.7 with "follow": the redirect target's 200).
      expect(outcome).toBe("HTTP 307");
    });
  });

  it("(a limit, as in 0.4.7) a stream given beside a Request object: Node refuses it before anything is sent, so nothing is signed", async () => {
    // prepareReplayableRequest reads a Request object's own body into bytes, and a stream given beside a URL too; a
    // stream given beside a Request object is handed on as it is, without `duplex`, and Node's fetch throws on it at
    // the SDK's own unpaid look. This pins only that no signature leaves.
    const w = await world();
    const safe = wrapFetchWithSafeX402(paidFetchPassingInit, options());
    const outcome = await safe(new Request(w.payee, { method: "POST" }), streamBody()).then(
      (r) => `HTTP ${r.status}`,
      (e: unknown) => `threw ${(e as Error)?.name}: ${(e as Error)?.message}`,
    );
    expect(outcome).toMatch(/^threw TypeError: .*duplex/);
    expect(w.payeeGotInAll()).toBe(0);
    expect(w.thirdPartyGot).toEqual([]);
  });
});
