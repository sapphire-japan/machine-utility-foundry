/**
 * P0-3, build-33 (relay 49, 1.2): the unpaid request, and a redirect on its way.
 *
 * Before a payment is signed the fetch sends the call once without payment, to see the HTTP 402 and its terms. That
 * request follows redirects (it is the caller's own request, and for an address that asks for no payment its answer
 * is the caller's answer). Up to build-32 a 402 that came back through a redirect was taken for the 402 of the
 * address that was called:
 *   a   an address that only redirects: the Oracle's fee was paid for it on every call, and then the call was refused
 *       (the Oracle, which does not follow redirects, saw no 402 there);
 *   b   fetchWithSafeFailover([old, paid]) where old redirects to paid: the Oracle's fee twice; with the Oracle
 *       skipped, a signature sent to old, whose answer (the redirect again) left the outcome unknown and stopped
 *       failover; with failoverOnUnknownOutcome: true, two signatures in one call;
 *   c   an address on the Foundry origin (for which the Oracle is not asked) that redirects to another host's 402:
 *       a payment to that host's payTo was signed and sent to the Foundry origin.
 * A signed request never follows a redirect, so a payment for such a 402 could not be delivered in any of these.
 *
 * What is asked for here: a 402 that came through a redirect is refused before the Oracle is asked and before
 * anything is signed (X402BlockedError PAYMENT_REQUIRED_AFTER_REDIRECT), and failover goes on to the next address.
 * An answer that is not a 402 is returned as before, redirect or not.
 *
 * Real HTTP servers on 127.0.0.1 and the real fetch (./p03Redirect/world.mjs): what a redirect looks like is the
 * runtime's own. Both ways of paying: `paymentAdapter` (createSafeX402Fetch) and a `paidFetch` of the caller's
 * (wrapFetchWithSafeX402).
 */
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import * as sdk from "../packages/x402-safe-fetch/src/index.js";
import { SCENARIOS, redirectWorld, type RedirectWorld } from "./p03Redirect/world.mjs";

const REFUSED = "X402BlockedError PAYMENT_REQUIRED_AFTER_REDIRECT";
const FROM_PAYEE = 'HTTP 200 {"from":"payee"}';
const EXPECTED: Record<string, { outcomes: string[]; oracleFees: number; signed: string[] }> = {
  a: { outcomes: [REFUSED, REFUSED], oracleFees: 0, signed: [] },
  b1: { outcomes: [`selected paid, ${FROM_PAYEE}`], oracleFees: 1, signed: ["at payee, to payee"] },
  b2: { outcomes: [`selected paid, ${FROM_PAYEE}`], oracleFees: 0, signed: ["at payee, to payee"] },
  b3: { outcomes: [`selected paid, ${FROM_PAYEE}`], oracleFees: 0, signed: ["at payee, to payee"] },
  c: { outcomes: [REFUSED], oracleFees: 0, signed: [] },
  free: { outcomes: ["HTTP 200 free"], oracleFees: 0, signed: [] },
  paid: { outcomes: [FROM_PAYEE], oracleFees: 1, signed: ["at payee, to payee"] },
};

describe.each(["paymentAdapter", "paidFetch"] as const)("P0-3 build-33 (1.2): a 402 that came through a redirect, paying through %s", { timeout: 30_000 }, (path) => {
  let w: RedirectWorld;
  beforeAll(async () => {
    w = await redirectWorld(sdk);
  });
  afterAll(() => w.close());
  beforeEach(() => w.reset());

  it.each(SCENARIOS)("(%s) %s", async (name, _what, run) => {
    expect(await run(sdk, w, path)).toEqual(EXPECTED[name]);
  });
});

describe("P0-3 build-33 (1.2): what the refusal says, and what tells it", { timeout: 30_000 }, () => {
  let w: RedirectWorld;
  beforeAll(async () => {
    w = await redirectWorld(sdk);
  });
  afterAll(() => w.close());
  beforeEach(() => w.reset());
  const thrownBy = async (run: () => Promise<unknown>) => run().then(() => null, (e: unknown) => e as sdk.X402BlockedError);

  it("the error names the address called and the host that answered, carries no terms, and says nothing was signed", async () => {
    const e = await thrownBy(() => w.fetchOf("paymentAdapter")(w.urls.openRedirect));
    expect(e).toBeInstanceOf(sdk.X402BlockedError);
    expect([e!.reasonCode, e!.targetUrl, e!.challenge, e!.oracleResult]).toEqual(["PAYMENT_REQUIRED_AFTER_REDIRECT", w.urls.openRedirect, null, null]);
    expect(e!.message).toContain(w.urls.openRedirect);
    expect(e!.message).toMatch(/answered by 127\.0\.0\.1:\d+/); // the host that answered (every host of this world is 127.0.0.1) and its port
    expect(e!.message).not.toContain("/trap");
    expect(e!.message).toMatch(/redirect/);
    expect(e!.message).toMatch(/[Nn]othing was signed/);
  });

  it("a Request object is refused the same way", async () => {
    const e = await thrownBy(() => w.fetchOf("paymentAdapter")(new Request(w.urls.old)));
    expect(e?.reasonCode).toBe("PAYMENT_REQUIRED_AFTER_REDIRECT");
    expect(w.seen()).toEqual({ oracleFees: 0, signed: [] });
  });

  // A fetch that does not say `redirected` (a polyfill over XMLHttpRequest, as React Native's) still names the
  // address that answered as the answer's `url`.
  it("an answer that is not marked `redirected` but names another address as its own (`url`) is refused", async () => {
    const noFlag = async (input: string | URL | Request, init?: RequestInit) => {
      const real = await fetch(input, init);
      const copy = new Response(real.body, { status: real.status, headers: real.headers });
      Object.defineProperty(copy, "url", { value: real.url });
      return copy;
    };
    const e = await thrownBy(() => w.fetchOf("paymentAdapter", { rawFetch: noFlag, paidProbeThresholdUsd: 0.01 })(w.urls.old));
    expect(e?.reasonCode).toBe("PAYMENT_REQUIRED_AFTER_REDIRECT");
    expect(w.seen()).toEqual({ oracleFees: 0, signed: [] });
  });

  // The other of the two signs alone: marked `redirected`, and no address of its own.
  it("an answer that is marked `redirected` and names no address of its own is refused", async () => {
    const noUrl = async (input: string | URL | Request, init?: RequestInit) => {
      const real = await fetch(input, init);
      const copy = new Response(real.body, { status: real.status, headers: real.headers });
      Object.defineProperty(copy, "redirected", { value: real.redirected });
      return copy;
    };
    const e = await thrownBy(() => w.fetchOf("paymentAdapter", { rawFetch: noUrl, paidProbeThresholdUsd: 0.01 })(w.urls.old));
    expect(e?.reasonCode).toBe("PAYMENT_REQUIRED_AFTER_REDIRECT");
    expect(e?.message).not.toContain("answered by");
    expect(w.seen()).toEqual({ oracleFees: 0, signed: [] });
  });

  // A redirect inside one host is a redirect too: the signed request would be sent to the address called, which
  // answers it with the redirect again.
  it("an address that redirects to another path of its own host is refused, by either sign alone", async () => {
    const onlyUrl = async (input: string | URL | Request, init?: RequestInit) => {
      const real = await fetch(input, init);
      const copy = new Response(real.body, { status: real.status, headers: real.headers });
      Object.defineProperty(copy, "url", { value: real.url });
      return copy;
    };
    for (const more of [{}, { rawFetch: onlyUrl }]) {
      const e = await thrownBy(() => w.fetchOf("paymentAdapter", { paidProbeThresholdUsd: 0.01, ...more })(w.urls.alias));
      expect(e?.reasonCode).toBe("PAYMENT_REQUIRED_AFTER_REDIRECT");
    }
    expect(w.seen()).toEqual({ oracleFees: 0, signed: [] });
  });

  it("(control) an answer whose `url` is the address called, written another way, is paid as before", async () => {
    const paid = new URL(w.urls.paid);
    const spelled = `HTTP://127.0.0.1:${paid.port}/x/../paid#top`;
    const res = await w.fetchOf("paymentAdapter", { paidProbeThresholdUsd: 0.01 })(spelled);
    expect([res.status, await res.text()]).toEqual([200, '{"from":"payee"}']);
    expect(w.seen()).toEqual({ oracleFees: 0, signed: ["at payee, to payee"] });
  });

  // The limit: the package sees a redirect only as far as the answer shows it. A `rawFetch` of the caller's that
  // follows the redirect and hands back an answer with neither `redirected` nor `url` hides it, and the call goes on
  // as it did up to build-32 (here: a signature sent to the address that only redirects, whose answer to it, the
  // redirect again, is what the caller gets).
  it("(the limit, as before) a rawFetch that hides the redirect: the 402 is taken for the address called", async () => {
    const hides = async (input: string | URL | Request, init?: RequestInit) => {
      const real = await fetch(input, init);
      return new Response(real.body, { status: real.status, headers: real.headers });
    };
    const res = await w.fetchOf("paymentAdapter", { rawFetch: hides, paidProbeThresholdUsd: 0.01 })(w.urls.old);
    expect(res.status).toBe(302);
    expect(w.seen()).toEqual({ oracleFees: 0, signed: ["at old, to payee"] });
  });
});
