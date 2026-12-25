/**
 * P0-3, build-33 (relay 49, 1.3): the package's own requests to Foundry that carry no payment, and a redirect at
 * Foundry's address.
 *
 * Three requests go to Foundry's address (FOUNDRY_BASE_URL / foundryOrigin) without a payment, and up to build-32
 * (and in 0.4.7) each of them followed a redirect:
 *   call      the bridge's unpaid tools/call (mcpStdioBridge.ts). The tool's arguments went to the host the redirect
 *             named; that host's "payment required" was taken for Foundry's; a payment to that host's payTo was
 *             signed and sent to Foundry's address (which answered the signed request with the redirect again, so
 *             the record stayed undecided).
 *   list      the bridge's tools/list. The tools of the host the redirect named were listed as Foundry's.
 *   feedback  the SDK's delivery feedback (safeFetch.ts). The report, signed by the payer, went to that host.
 * With 301, 302 and 303 the runtime sends a GET without the body to the other host; the rest is the same.
 *
 * What is asked for here: none of the three follows a redirect. Nothing arrives at the other host, nothing is signed,
 * nothing is recorded, and the answer says that Foundry answered with a redirect, with which status and to which
 * host, and what to look at (FOUNDRY_BASE_URL for the bridge, foundryOrigin for the SDK). For tools/list, whose
 * answer is a list, the bridge's own tools stay listed and foundry_wallet_status says it (foundryToolsNotice).
 *
 * Real HTTP servers on 127.0.0.1 and the real fetch (./p03Redirect/bridgeWorld.mjs).
 */
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import * as sdk from "../packages/x402-safe-fetch/src/index.js";
import { BRIDGE_SCENARIOS, bridgeWorld, statusOf, toolLine, rpcCall, type BridgeWorld } from "./p03Redirect/bridgeWorld.mjs";

const run = Object.fromEntries(BRIDGE_SCENARIOS.map(([name, , r]) => [name, r])) as Record<"call" | "list" | "feedback", (typeof BRIDGE_SCENARIOS)[number][2]>;
const LOCAL_TOOLS = ["foundry_wallet_status", "safe_x402_request"];
const PAID = 'HTTP 200 {"from":"payee"}';
const FEEDBACK = "POST /v1/oracle/delivery-feedback about /paid, DELIVERED_VALID, signed by the payer";
/** "…a redirect (HTTP 307, to the-other-host)…" and the setting to look at. */
const tells = (status: number, setting: string) => expect.stringMatching(new RegExp(`redirect \\(HTTP ${status}, to the-other-host\\)[^]*${setting}`));

describe("P0-3 build-33 (1.3): the package's own requests to Foundry that carry no payment do not follow a redirect", { timeout: 30_000 }, () => {
  let w: BridgeWorld;
  beforeAll(async () => {
    w = await bridgeWorld(sdk);
  });
  afterAll(() => w.close());

  describe.each([307, 308, 302, 301, 303])("Foundry's address answers with HTTP %i, to another host", (status) => {
    it("(call) a paid tool: an error that tells it; nothing at the other host, nothing signed, nothing recorded", async () => {
      expect(await run.call(sdk, w, status)).toEqual({ answer: tells(status, "FOUNDRY_BASE_URL"), atOther: [], signed: [], undecided: 0 });
    });
    it("(list) the bridge's own tools only, nothing at the other host, and foundry_wallet_status tells it", async () => {
      expect(await run.list(sdk, w, status)).toEqual({ tools: LOCAL_TOOLS, atOther: [], notice: tells(status, "FOUNDRY_BASE_URL") });
    });
    it("(feedback) the payment's answer is the caller's; the report goes nowhere and onFeedbackResult is told", async () => {
      expect(await run.feedback(sdk, w, status)).toEqual({ paid: PAID, told: tells(status, "foundryOrigin"), atOther: [], atFoundry: [] });
    });
  });

  describe("(control) Foundry's address is Foundry", () => {
    it("(call) the tool is paid for once, at Foundry, to Foundry", async () => {
      expect(await run.call(sdk, w, null)).toEqual({ answer: "ok: from Foundry", atOther: [], signed: ["at foundry, to foundry"], undecided: 0 });
    });
    it("(list) the bridge's own tools and Foundry's", async () => {
      expect(await run.list(sdk, w, null)).toEqual({ tools: [...LOCAL_TOOLS, "paid_tool"], atOther: [], notice: "none" });
    });
    it("(feedback) the report arrives at Foundry", async () => {
      expect(await run.feedback(sdk, w, null)).toEqual({ paid: PAID, told: "result: recorded by Foundry", atOther: [], atFoundry: [FEEDBACK] });
    });
  });

  // A `rawFetch` of the caller's that follows whatever it is told: the request has gone to the other host by then
  // (the package cannot take that back), but its answer is not taken for Foundry's.
  describe("a rawFetch that follows the redirect whatever it is told (HTTP 307)", () => {
    const follows = { rawFetch: (input: string | URL | Request, init?: RequestInit) => w.localOnly(input, { ...init, redirect: "follow" }) };
    it("(call) the other host's \"payment required\" is not taken: an error that tells it, nothing signed, nothing recorded", async () => {
      const seen = await run.call(sdk, w, 307, follows);
      expect(seen).toMatchObject({ answer: expect.stringMatching(/redirect[^]*FOUNDRY_BASE_URL/), signed: [], undecided: 0 });
    });
    it("(list) the other host's tools are not listed", async () => {
      expect(await run.list(sdk, w, 307, follows)).toMatchObject({ tools: LOCAL_TOOLS, notice: expect.stringMatching(/redirect[^]*FOUNDRY_BASE_URL/) });
    });
    it("(feedback) the other host's answer is not handed to onFeedbackResult as Foundry's", async () => {
      expect(await run.feedback(sdk, w, 307, follows)).toMatchObject({ paid: PAID, told: expect.stringMatching(/^error: [^]*redirect[^]*foundryOrigin/) });
    });
  });

  it("once Foundry's address answers itself again: the same bridge lists Foundry's tools, the notice is gone, and the call is paid for once", async () => {
    w.reset();
    w.answerWith(307);
    const bridge = w.bridge();
    expect((await rpcCall(bridge, "tools/list")).result.tools.map((t: { name: string }) => t.name)).toEqual(LOCAL_TOOLS);
    expect(await toolLine(w, bridge, "paid_tool", { q: "the caller's words" })).toMatch(/redirect \(HTTP 307/);
    w.answerWith(null);
    expect((await rpcCall(bridge, "tools/list")).result.tools.map((t: { name: string }) => t.name)).toEqual([...LOCAL_TOOLS, "paid_tool"]);
    expect((await statusOf(bridge)).foundryToolsNotice).toBeUndefined();
    expect(await toolLine(w, bridge, "paid_tool", { q: "the caller's words" })).toBe("ok: from Foundry");
    expect(w.seen()).toMatchObject({ atOther: [], signed: ["at foundry, to foundry"] });
  });

  it("a redirect that names no address, or one that cannot be read, is told without a host", async () => {
    const noLocation = { rawFetch: async () => new Response(null, { status: 307 }) };
    const seen = await run.call(sdk, w, null, noLocation);
    expect(seen).toMatchObject({ answer: expect.stringMatching(/redirect \(HTTP 307\)[^]*FOUNDRY_BASE_URL/), signed: [], undecided: 0 });
  });
});
