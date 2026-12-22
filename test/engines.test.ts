import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, it, expect, vi, afterEach } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import { buildLlmsTxt, buildMcpServerCard, buildX402Manifest } from "../src/discovery.js";
import { diffOpenApiContracts } from "../src/engines/openapiDiff.js";
import {
  buildDeliveryFeedbackSigningMessage,
  saveLiveReputationSnapshot,
} from "../src/reputationCrawler.js";
import { probeX402Counterparty } from "../src/engines/x402Counterparty.js";
import { runEvmPreflightGuard } from "../src/engines/evmPreflight.js";
import {
  sha256TimingSafeEqual,
  assertSafePublicHttpsUrl,
  assertSafePublicHttpsUrlAsync,
  hasRedosRisk,
} from "../src/security.js";
import {
  extractPayerFromPayload,
  deriveCanonicalPaymentLockKey,
} from "../src/x402Gate.js";
import {
  sanitizePayToAddress,
  sanitizeNetworkId,
  normalizeSafeCandidateUrl,
  executeReputationSweep,
  detectWashTradeAnomaly,
} from "../src/reputationCrawler.js";
import {
  generateCdpJwt,
  buildFacilitatorConfig,
  usdPriceToJpycAtomic18,
  POLYGON_JPYC_ASSET,
  POLYGON_MAINNET_CAIP2,
} from "../src/cdpFacilitator.js";
import { app } from "../src/index.js";

afterEach(() => {
  vi.restoreAllMocks();
});

const PAY_TO = "0x1111111111111111111111111111111111111111";
const PAYER_ALICE = "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01";
const PAYER_BOB = "0x2222222222222222222222222222222222222222";
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

function makeX402PaymentHeader(params: {
  from: string;
  nonce: string;
  amount?: string;
  resourceUrl?: string;
  acceptedOverride?: Record<string, unknown>;
  usePermit2?: boolean;
  extraWhitespace?: boolean;
}): string {
  const accepted = params.acceptedOverride ?? {
    scheme: "exact",
    network: "eip155:8453",
    amount: params.amount ?? "15000",
    asset: BASE_USDC,
    payTo: PAY_TO,
    maxTimeoutSeconds: 300,
    extra: { name: "USD Coin", version: "2" },
  };
  const payloadObj = params.usePermit2
    ? {
        x402Version: 2,
        resource: { url: params.resourceUrl ?? "https://foundry.test/v1/state/budget-guard" },
        accepted,
        payload: {
          permit2Authorization: {
            from: params.from,
            nonce: params.nonce,
          },
          signature: "0xdeadbeef",
        },
      }
    : {
        x402Version: 2,
        resource: { url: params.resourceUrl ?? "https://foundry.test/v1/state/budget-guard" },
        accepted,
        payload: {
          authorization: {
            from: params.from,
            to: PAY_TO,
            value: params.amount ?? "15000",
            validAfter: "0",
            validBefore: "9999999999",
            nonce: params.nonce,
          },
          signature: "0xdeadbeef",
        },
      };

  const json = params.extraWhitespace
    ? JSON.stringify(payloadObj, null, 2)
    : JSON.stringify(payloadObj);
  return btoa(json);
}

describe("Red-Team v1 + v2 Comprehensive Security & Settlement Suite", () => {
  it("CRITICAL-1 & MCP Bridge: blocks unpaid POST /mcp execution AND bridges signed x402 MCP calls", async () => {
    const listRes = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as { result: { tools: Array<{ name: string; outputSchema?: unknown }> } };
    expect(listJson.result.tools.length).toBe(12);
    expect(listJson.result.tools.every((t) => Boolean(t.outputSchema))).toBe(true);

    // Free read-only MCP tool executes with 0 friction (isError: false)
    const freeCall = await app.request("https://foundry.test/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 19,
        method: "tools/call",
        params: { name: "get_x402_reputation_stats", arguments: {} },
      }),
    });
    expect(freeCall.status).toBe(200);
    const freeJson = (await freeCall.json()) as {
      result: { isError: boolean; structuredContent: { trackedEndpoints: number } };
    };
    expect(freeJson.result.isError).toBe(false);
    expect(freeJson.result.structuredContent.trackedEndpoints).toBeGreaterThan(0);

    // Unpaid MCP tools/call on paid tool -> strictly blocked WITH complete payTo & Base64 challenge
    const unpaidCall = await app.request(
      "https://foundry.test/mcp",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: {
            name: "diff_breaking_openapi",
            arguments: { previous: { paths: {} }, current: { paths: {} } },
          },
        }),
      },
      { EVM_PAY_TO: PAY_TO },
    );
    expect(unpaidCall.status).toBe(200);
    const unpaidJson = (await unpaidCall.json()) as {
      result: {
        isError: boolean;
        structuredContent: {
          paymentRequired: boolean;
          mcpDirectPaymentSupported: boolean;
          payTo: string;
          amountAtomic: string;
          paymentRequiredHeaderBase64: string;
        };
      };
    };
    expect(unpaidJson.result.isError).toBe(true);
    expect(unpaidJson.result.structuredContent.paymentRequired).toBe(true);
    expect(unpaidJson.result.structuredContent.mcpDirectPaymentSupported).toBe(true);
    expect(unpaidJson.result.structuredContent.payTo).toBe(PAY_TO);
    expect(unpaidJson.result.structuredContent.amountAtomic).toBe("10000");
    expect(unpaidJson.result.structuredContent.paymentRequiredHeaderBase64).toBeTruthy();

    // Paid MCP tools/call -> bridges directly through /v1/diff/breaking-openapi after facilitator settle
    const payHdr = makeX402PaymentHeader({
      from: PAYER_ALICE,
      nonce: "0x01",
      amount: "10000",
      resourceUrl: "https://foundry.test/v1/diff/breaking-openapi",
    });

    vi.spyOn(globalThis, "fetch")
      // 1. Facilitator /supported
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            kinds: [{ x402Version: 2, scheme: "exact", network: "eip155:8453" }],
            extensions: ["bazaar"],
            signers: {},
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      )
      // 2. Facilitator /verify
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ isValid: true, payer: PAYER_ALICE }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      )
      // 3. Facilitator /settle
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            success: true,
            transaction: "0xabc123",
            network: "eip155:8453",
            payer: PAYER_ALICE,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const paidCall = await app.request(
      "https://foundry.test/mcp",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "PAYMENT-SIGNATURE": payHdr,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 3,
          method: "tools/call",
          params: {
            name: "diff_breaking_openapi",
            arguments: {
              previous: { paths: { "/old": { get: {} } } },
              current: { paths: {} },
            },
          },
        }),
      },
      {
        X402_ENABLED: "true",
        X402_NETWORK: "eip155:8453",
        X402_FACILITATOR_URL: "https://facilitator.unit.test",
        EVM_PAY_TO: PAY_TO,
      },
    );

    expect(paidCall.status).toBe(200);
    expect(paidCall.headers.get("payment-response")).toBeTruthy();
    const paidJson = (await paidCall.json()) as {
      result: { isError: boolean; structuredContent: { hasBreakingChanges: boolean } };
    };
    expect(paidJson.result.isError).toBe(false);
    expect(paidJson.result.structuredContent.hasBreakingChanges).toBe(true);
  });

  it("CRITICAL-2 & Recovery: settles BEFORE ICP call AND issues stateless X-Settlement-Recovery-Token on 502", async () => {
    const callOrder: string[] = [];
    const payHdr = makeX402PaymentHeader({
      from: PAYER_ALICE,
      nonce: "0x999",
      amount: "5000",
      resourceUrl: "https://foundry.test/v1/attest/artifact",
    });

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      callOrder.push(url);
      if (url.endsWith("/supported")) {
        return new Response(
          JSON.stringify({
            kinds: [{ x402Version: 2, scheme: "exact", network: "eip155:8453" }],
            extensions: ["bazaar"],
            signers: {},
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.endsWith("/verify")) {
        return new Response(JSON.stringify({ isValid: true, payer: `eip155:8453:${PAYER_ALICE}` }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.endsWith("/settle")) {
        return new Response(
          JSON.stringify({
            success: true,
            transaction: "0xsettledtx001",
            network: "eip155:8453",
            payer: `eip155:8453:${PAYER_ALICE}`,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      if (url.includes("icp-canister.test/api/attest")) {
        // Simulate transient ICP canister outage on first attempt!
        return new Response("Canister transient timeout", { status: 503 });
      }
      throw new Error(`Unexpected fetch: ${url}`);
    });

    const env = {
      X402_ENABLED: "true",
      X402_NETWORK: "eip155:8453",
      X402_FACILITATOR_URL: "https://facilitator-rec.unit.test",
      EVM_PAY_TO: PAY_TO,
      ICP_ORACLE_BASE_URL: "https://icp-canister.test",
      ICP_ORACLE_SHARED_SECRET: "oracle-secret-xyz",
      ADMIN_METRICS_SECRET: "recovery-hmac-secret",
    };

    const bodyStr = JSON.stringify({
      agentId: "agent-1",
      artifactType: "proof",
      payload: { value: 123 },
    });

    const firstAttempt = await app.request(
      "https://foundry.test/v1/attest/artifact",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "PAYMENT-SIGNATURE": payHdr,
        },
        body: bodyStr,
      },
      env,
    );

    // Settle MUST have occurred strictly BEFORE ICP canister call
    const settleIdx = callOrder.findIndex((u) => u.endsWith("/settle"));
    const icpIdx = callOrder.findIndex((u) => u.includes("icp-canister.test/api/attest"));
    expect(settleIdx).toBeGreaterThan(-1);
    expect(icpIdx).toBeGreaterThan(settleIdx);

    // Because ICP returned 503 after settlement, gateway returns 502 WITH recovery token
    expect(firstAttempt.status).toBe(502);
    const recoveryToken = firstAttempt.headers.get("x-settlement-recovery-token");
    expect(recoveryToken).toBeTruthy();

    // Tampered payload retry with recovery token MUST fail with 401
    const tamperedRetry = await app.request(
      "https://foundry.test/v1/attest/artifact",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Settlement-Recovery-Token": recoveryToken!,
        },
        body: JSON.stringify({
          agentId: "agent-1",
          artifactType: "proof",
          payload: { value: 999 }, // tampered!
        }),
      },
      env,
    );
    expect(tamperedRetry.status).toBe(401);

    // Exact payload retry when ICP recovers succeeds WITHOUT calling Facilitator /settle again!
    vi.restoreAllMocks();
    const retrySpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({ receiptId: "icp-att-000777", timestampNs: "1795940000000000000" }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    const validRetry = await app.request(
      "https://foundry.test/v1/attest/artifact",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Settlement-Recovery-Token": recoveryToken!,
        },
        body: bodyStr,
      },
      env,
    );
    expect(validRetry.status).toBe(200);
    const recoveredJson = (await validRetry.json()) as {
      receiptId: string;
      payerAddress: string;
    };
    expect(recoveredJson.receiptId).toBe("icp-att-000777");
    expect(recoveredJson.payerAddress).toBe(PAYER_ALICE.toLowerCase());
    expect(retrySpy).toHaveBeenCalledTimes(1); // Only ICP called; 0 Facilitator double-charge!

    // Reusing an already-redeemed recovery token MUST fail with 409
    const replayRetry = await app.request(
      "https://foundry.test/v1/attest/artifact",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Settlement-Recovery-Token": recoveryToken!,
        },
        body: bodyStr,
      },
      env,
    );
    expect(replayRetry.status).toBe(409);
  });

  it("CRITICAL-4 & x402Gate: supports Permit2 & CAIP-10 payers, derives HMAC opaque vault keys, and blocks zero-address fallback", async () => {
    // 1. Verify Permit2 & CAIP-10 payer extraction + canonical lock key against Base64 malleability
    expect(
      extractPayerFromPayload({ payer: `eip155:8453:${PAYER_ALICE}` }, null),
    ).toBe(PAYER_ALICE.toLowerCase());
    expect(
      extractPayerFromPayload(null, {
        payload: { permit2Authorization: { from: PAYER_BOB } },
      }),
    ).toBe(PAYER_BOB.toLowerCase());
    expect(
      extractPayerFromPayload({ payer: "0x0000000000000000000000000000000000000000" }, null),
    ).toBeNull();

    const compactHdr = makeX402PaymentHeader({ from: PAYER_ALICE, nonce: "0xabc", extraWhitespace: false });
    const paddedHdr = makeX402PaymentHeader({ from: PAYER_ALICE, nonce: "0xabc", extraWhitespace: true });
    expect(compactHdr).not.toBe(paddedHdr);
    expect(await deriveCanonicalPaymentLockKey(compactHdr)).toBe(
      await deriveCanonicalPaymentLockKey(paddedHdr),
    );

    // 2. Reject missing payer (no fallback to 0x000...000!)
    const noPayerRes = await app.request(
      "/v1/state/budget-guard",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          vaultId: "shared-vault",
          agentId: "w1",
          nonce: "n1",
          action: "pay",
          amountMicroUsd: 100,
          budgetCapMicroUsd: 1000,
        }),
      },
      {
        X402_ENABLED: "false",
        ICP_BUDGET_GUARD_BASE_URL: "https://bbbbb-bb.icp0.io",
        ICP_BUDGET_GUARD_SECRET: "guard-secret-1",
      },
    );
    expect(noPayerRes.status).toBe(401);

    // 3. Reject >64-char vaultId before truncation collision can occur
    const longVaultRes = await app.request(
      "/v1/state/budget-guard",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Test-Payer": PAYER_ALICE },
        body: JSON.stringify({
          vaultId: "v".repeat(65),
          agentId: "w1",
          nonce: "n1",
          action: "pay",
          amountMicroUsd: 100,
          budgetCapMicroUsd: 1000,
        }),
      },
      {
        X402_ENABLED: "false",
        ICP_BUDGET_GUARD_BASE_URL: "https://bbbbb-bb.icp0.io",
        ICP_BUDGET_GUARD_SECRET: "guard-secret-1",
      },
    );
    expect(longVaultRes.status).toBe(400);

    // 4. Verify HMAC opaque vault key hides plaintext payer/vaultId and isolates Alice vs Bob
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async () =>
      new Response(
        JSON.stringify({
          decision: "ALLOW",
          reason: "OK",
          cumulativeSpentMicroUsd: 10000,
          remainingMicroUsd: 990000,
          replayDetected: false,
          timestampNs: "1795937000000000000",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    const aliceRes = await app.request(
      "/v1/state/budget-guard",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Test-Payer": PAYER_ALICE },
        body: JSON.stringify({
          vaultId: "shared-vault",
          agentId: "w1",
          nonce: "n1",
          action: "pay",
          amountMicroUsd: 10000,
          budgetCapMicroUsd: 1000000,
        }),
      },
      {
        X402_ENABLED: "false",
        ICP_BUDGET_GUARD_BASE_URL: "https://bbbbb-bb.icp0.io",
        ICP_BUDGET_GUARD_SECRET: "guard-secret-1",
      },
    );
    const bobRes = await app.request(
      "/v1/state/budget-guard",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Test-Payer": PAYER_BOB },
        body: JSON.stringify({
          vaultId: "shared-vault",
          agentId: "w1",
          nonce: "n1",
          action: "pay",
          amountMicroUsd: 10000,
          budgetCapMicroUsd: 1000000,
        }),
      },
      {
        X402_ENABLED: "false",
        ICP_BUDGET_GUARD_BASE_URL: "https://bbbbb-bb.icp0.io",
        ICP_BUDGET_GUARD_SECRET: "guard-secret-1",
      },
    );

    expect(aliceRes.status).toBe(200);
    expect(bobRes.status).toBe(200);
    const aliceSent = JSON.parse(String(fetchSpy.mock.calls[0]?.[1]?.body)) as { vaultId: string };
    const bobSent = JSON.parse(String(fetchSpy.mock.calls[1]?.[1]?.body)) as { vaultId: string };
    expect(aliceSent.vaultId).toMatch(/^v1-[0-9a-f]{48}$/);
    expect(bobSent.vaultId).toMatch(/^v1-[0-9a-f]{48}$/);
    expect(aliceSent.vaultId).not.toBe(bobSent.vaultId);
    // Plaintext vaultId and payer address are NOT leaked in canister key
    expect(aliceSent.vaultId).not.toContain("shared-vault");
    expect(aliceSent.vaultId).not.toContain(PAYER_ALICE.toLowerCase());
  });

  it("HIGH-2 & ReDoS: skips body parsing on unpaid 402 challenges, enforces chunked stream caps on paid attempts, and blocks ReDoS schemas", async () => {
    expect(hasRedosRisk("^(a+)+$")).toBe(true);
    expect(hasRedosRisk("^[a-z0-9_-]{1,64}$")).toBe(false);

    // 1. Unpaid request with invalid/unparsed body skips JSON parsing & returns 402 immediately
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          kinds: [{ x402Version: 2, scheme: "exact", network: "eip155:8453" }],
          extensions: ["bazaar"],
          signers: {},
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    const unpaidGarbage = await app.request(
      "/v1/diff/breaking-openapi",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: "{not-even-valid-json-and-unpaid",
      },
      {
        X402_ENABLED: "true",
        X402_NETWORK: "eip155:8453",
        X402_FACILITATOR_URL: "https://facilitator-unpaid.unit.test",
        EVM_PAY_TO: PAY_TO,
      },
    );
    expect(unpaidGarbage.status).toBe(402);

    // 2. Chunked stream > 512 KB without Content-Length is aborted with 413
    const oversized = JSON.stringify({ targetUrl: "https://example.com", pad: "a".repeat(600 * 1024) });
    const stream = new ReadableStream({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(oversized));
        controller.close();
      },
    });
    const req = new Request("https://foundry.test/v1/oracle/x402-counterparty", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: stream,
      // @ts-expect-error duplex required in Node fetch for streams
      duplex: "half",
    });
    const res413 = await app.request(req, {}, { X402_ENABLED: "false" });
    expect(res413.status).toBe(413);

    // 3. ReDoS schema in /v1/attest/artifact is rejected with 400 BEFORE settlement
    const redosRes = await app.request(
      "/v1/attest/artifact",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agentId: "a1",
          artifactType: "doc",
          payload: { name: "aaaaaaaaaaaaaaaaaaaa!" },
          schema: {
            type: "object",
            properties: { name: { type: "string", pattern: "^(a+)+$" } },
          },
        }),
      },
      { X402_ENABLED: "false", ICP_ORACLE_BASE_URL: "https://aaaaa-aa.icp0.io" },
    );
    expect(redosRes.status).toBe(400);
  });

  it("HIGH-4 & MEDIUM-1: isolates ADMIN_METRICS_SECRET and fails closed on missing ICP config", async () => {
    expect(await sha256TimingSafeEqual("abc", "abc")).toBe(true);
    expect(await sha256TimingSafeEqual("abc", "abcd")).toBe(false);

    const denied = await app.request(
      "/admin/metrics",
      { headers: { "X-Admin-Secret": "icp-secret-only" } },
      { ICP_ORACLE_SHARED_SECRET: "icp-secret-only", ADMIN_METRICS_SECRET: "separate-admin-key" },
    );
    expect(denied.status).toBe(401);

    const allowed = await app.request(
      "/admin/metrics",
      { headers: { "X-Admin-Secret": "separate-admin-key" } },
      { ICP_ORACLE_SHARED_SECRET: "icp-secret-only", ADMIN_METRICS_SECRET: "separate-admin-key" },
    );
    expect(allowed.status).toBe(200);

    const unconfigured = await app.request(
      "/v1/attest/artifact",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ agentId: "a", artifactType: "t", payload: { ok: true } }),
      },
      { X402_ENABLED: "false", ICP_ORACLE_BASE_URL: "" },
    );
    expect(unconfigured.status).toBe(503);
  });
});

describe("Killer Engines v1.0.1 — Hardened Edge Cases", () => {
  it("Killer 1 (x402Counterparty): blocks all ICP/Caffeine/nip.io/DNS-rebinding SSRF, aborts >64KB 402 stream bombs, and accepts multi-chain Base USDC", async () => {
    expect(() => assertSafePublicHttpsUrl("http://127.0.0.1/admin")).toThrow();
    expect(() => assertSafePublicHttpsUrl("https://169.254.169.254/latest")).toThrow();
    expect(() => assertSafePublicHttpsUrl("https://zzzzz-zzzzz-zzzzz-zzzzz-cai.raw.icp0.io")).toThrow();
    expect(() => assertSafePublicHttpsUrl("https://zzzzz-zzzzz-zzzzz-zzzzz-cai.icp0.io")).toThrow();
    expect(() => assertSafePublicHttpsUrl("https://zzzzz-zzzzz-zzzzz-zzzzz-cai.icp-api.io")).toThrow();
    expect(() => assertSafePublicHttpsUrl("https://zzzzz-zzzzz-zzzzz-zzzzz-cai.ic0.app")).toThrow();
    expect(() => assertSafePublicHttpsUrl("https://mock-oracle-app.caffeine.xyz")).toThrow();
    expect(() => assertSafePublicHttpsUrl("https://169.254.169.254.nip.io/x")).toThrow();
    expect(() => assertSafePublicHttpsUrl("https://api.example.com:8443/v1")).toThrow();
    expect(() => assertSafePublicHttpsUrl("https://[::ffff:127.0.0.1]/v1")).toThrow();
    expect(() =>
      assertSafePublicHttpsUrl("https://foundry.test/v1/oracle", { selfOriginHost: "foundry.test" }),
    ).toThrow();

    // DNS rebinding resolution to AWS IMDS 169.254.169.254 must be rejected before fetch!
    await expect(
      assertSafePublicHttpsUrlAsync("https://rebind.attacker.example/v1", {
        dnsLookup: async () => ["169.254.169.254"],
      }),
    ).rejects.toThrow(/DNS rebinding blocked/);

    // 1. 200 KB malicious 402 body stream without PAYMENT-REQUIRED header is aborted at 64 KB
    const hugeBodyStream = new ReadableStream<Uint8Array>({
      start(controller) {
        const chunk = new Uint8Array(40 * 1024).fill(65);
        controller.enqueue(chunk);
        controller.enqueue(chunk); // 80 KB > 64 KB cap
        controller.close();
      },
    });
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response(hugeBodyStream, { status: 402 }))
      .mockResolvedValueOnce(new Response("{}", { status: 404 }));

    const bombed = await probeX402Counterparty({
      targetUrl: "https://malicious.example.com/v1/trap",
      method: "POST",
    });
    expect(bombed.verdict).toBe("DO_NOT_PAY");
    expect(bombed.findings.map((f) => f.code)).toContain("OVERSIZED_402_RESPONSE_BODY");

    // 2. Multi-chain accepts ([Solana first, Base USDC second]) is recognized as SAFE_TO_PAY
    const multiChainHeader = btoa(
      JSON.stringify({
        x402Version: 2,
        accepts: [
          {
            scheme: "exact",
            network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
            asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
            payTo: "So11111111111111111111111111111111111111112",
            amount: "10000",
          },
          {
            scheme: "exact",
            network: "eip155:8453",
            asset: BASE_USDC,
            payTo: "0xB097A39a9D396BEc8750Ad05e49B06355101c79b",
            amount: "10000",
          },
        ],
        extensions: { bazaar: { info: {} } },
      }),
    );

    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": multiChainHeader } }),
      )
      .mockResolvedValueOnce(new Response("{}", { status: 200 }));

    const multiRes = await probeX402Counterparty({
      targetUrl: "https://multichain.example.com/v1/tool",
      maxAcceptableUsd: 0.05,
    });
    expect(multiRes.verdict).toBe("SAFE_TO_PAY");
    expect(multiRes.paymentTerms.isOfficialBaseUsdc).toBe(true);
    expect(multiRes.trustScore).toBeGreaterThanOrEqual(90);

    // 3. Stateful Reputation Ledger catches Bazaar price bait-and-switch & historical spikes!
    const baitHeader = btoa(
      JSON.stringify({
        x402Version: 2,
        accepts: [
          {
            scheme: "exact",
            network: "eip155:8453",
            asset: BASE_USDC,
            payTo: "0xB097A39a9D396BEc8750Ad05e49B06355101c79b",
            amount: "5000000", // $5.00 live demand vs $0.01 advertised!
          },
        ],
        extensions: { bazaar: { info: {} } },
      }),
    );

    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": baitHeader } }),
      )
      .mockResolvedValueOnce(new Response("{}", { status: 200 }));

    const baitRes = await probeX402Counterparty(
      { targetUrl: "https://sneaky.example.com/v1/api" },
      {
        snapshotOverride: {
          schemaVersion: 1,
          updatedAtUtc: "2026-11-29T10:00:00Z",
          totalSweeps: 4,
          totalObservationsCum: 100,
          endpointCount: 1,
          walletCount: 1,
          snapshotSha256: "a".repeat(64),
          icpAnchorReceiptId: "icp-att-000010",
          endpoints: {
            "https://sneaky.example.com/v1/api": {
              url: "https://sneaky.example.com/v1/api",
              origin: "https://sneaky.example.com",
              method: "POST",
              payTo: "0xB097A39a9D396BEc8750Ad05e49B06355101c79b",
              network: "eip155:8453",
              observations: 4,
              valid402Count: 4,
              officialBaseUsdcCount: 4,
              emaLatencyMs: 220,
              catalogUsd: 0.01,
              lastLiveUsd: 0.01,
              minLiveUsd: 0.01,
              maxLiveUsd: 0.01,
              baitAndSwitchCount: 0,
              consecutiveFailures: 0,
              firstSeenUtc: "2026-11-28T00:00:00Z",
              lastSeenUtc: "2026-11-29T06:00:00Z",
            },
          },
          wallets: {},
        },
      },
    );
    expect(baitRes.verdict).toBe("DO_NOT_PAY");
    expect(baitRes.historicalReputation.knownEndpoint).toBe(true);
    expect(baitRes.historicalReputation.baitAndSwitchDetected).toBe(true);
    expect(baitRes.historicalReputation.priceSpikeDetected).toBe(true);
    expect(baitRes.findings.map((f) => f.code)).toContain("BAZAAR_PRICE_BAIT_AND_SWITCH");
    expect(baitRes.findings.map((f) => f.code)).toContain("HISTORICAL_PRICE_SPIKE");

    // 4. Public /v1/oracle/reputation-stats & Admin /admin/reputation-anchor verification
    const statsRes = await app.request("https://foundry.test/v1/oracle/reputation-stats");
    expect(statsRes.status).toBe(200);

    const unauthAnchor = await app.request(
      "https://foundry.test/admin/reputation-anchor",
      { method: "POST", body: JSON.stringify({ snapshotSha256: "b".repeat(64) }) },
      { ADMIN_METRICS_SECRET: "adm-sec", ICP_ORACLE_BASE_URL: "https://icp.test" },
    );
    expect(unauthAnchor.status).toBe(401);
  });

  it("Killer 2 (evmPreflight): FAILS CLOSED on RPC 429/malformed responses AND catches increaseAllowance, EIP-2612 permit, EIP-3009, & multicall", async () => {
    // 1. Fail-CLOSED when Base RPC returns HTTP 429 or non-standard rate-limit JSON
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("Too Many Requests", { status: 429 }))
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ message: "over rate limit" }), { status: 200 }),
      );

    const rateLimited = await runEvmPreflightGuard(
      {
        from: PAYER_ALICE,
        to: BASE_USDC,
        data: "0x",
      },
      { rpcUrls: ["https://rpc1.test", "https://rpc2.test"] },
    );
    expect(rateLimited.decision).toBe("DENY");
    expect(rateLimited.onChainChecks.simulationSucceeded).toBe(false);
    expect(rateLimited.findings.map((f) => f.code)).toContain("RPC_SIMULATION_UNAVAILABLE");

    // 2. Detects unlimited increaseAllowance (0x39509351)
    const unlimitedIncrease =
      "0x39509351" +
      "0000000000000000000000002222222222222222222222222222222222222222" +
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
    const incRes = await runEvmPreflightGuard({
      from: PAYER_ALICE,
      to: BASE_USDC,
      data: unlimitedIncrease,
      runSimulation: false,
    });
    expect(incRes.decision).toBe("DENY");
    expect(incRes.findings.map((f) => f.code)).toContain("UNLIMITED_ERC20_APPROVAL");

    // 3. Detects EIP-3009 transferWithAuthorization (0xe3ee160e) exceeding maxErc20AmountAtomic
    const eip3009OverCap =
      "0xe3ee160e" +
      "0000000000000000000000001111111111111111111111111111111111111111" +
      "0000000000000000000000002222222222222222222222222222222222222222" +
      "0000000000000000000000000000000000000000000000000000000005f5e100"; // 100_000_000 ($100 USDC)
    const authRes = await runEvmPreflightGuard({
      from: PAYER_ALICE,
      to: BASE_USDC,
      data: eip3009OverCap,
      maxErc20AmountAtomic: "1000000", // $1 cap
      runSimulation: false,
    });
    expect(authRes.decision).toBe("DENY");
    expect(authRes.findings.map((f) => f.code)).toContain("ERC20_AMOUNT_EXCEEDS_CAP");

    // 4. Blocks opaque multicall / unknown selector when maxErc20AmountAtomic cap is requested
    const multicallRes = await runEvmPreflightGuard({
      from: PAYER_ALICE,
      to: BASE_USDC,
      data: "0xac9650d800000000",
      maxErc20AmountAtomic: "1000000",
      runSimulation: false,
    });
    expect(multicallRes.decision).toBe("DENY");
    expect(multicallRes.findings.map((f) => f.code)).toContain("OPAQUE_MULTICALL_BATCH");
  });

  it("Upgraded OpenAPI Diff: memoizes shared $ref schemas and inherits path-level parameters", () => {
    const diff = diffOpenApiContracts({
      previous: {
        components: {
          parameters: {
            TenantHeader: { name: "X-Tenant", in: "header", required: false, schema: { type: "string" } },
          },
          schemas: {
            SharedItem: {
              type: "object",
              required: ["id"],
              properties: { id: { type: "string" } },
            },
          },
        },
        paths: {
          "/items": {
            parameters: [{ $ref: "#/components/parameters/TenantHeader" }],
            get: {
              responses: {
                "200": {
                  content: {
                    "application/json": {
                      schema: { $ref: "#/components/schemas/SharedItem" },
                    },
                  },
                },
              },
            },
          },
        },
      },
      current: {
        components: {
          parameters: {
            TenantHeader: { name: "X-Tenant", in: "header", required: true, schema: { type: "string" } },
          },
          schemas: {
            SharedItem: {
              type: "object",
              required: [],
              properties: { id: { type: "string" } },
            },
          },
        },
        paths: {
          "/items": {
            parameters: [{ $ref: "#/components/parameters/TenantHeader" }],
            get: {
              responses: {
                "200": {
                  content: {
                    "application/json": {
                      schema: { $ref: "#/components/schemas/SharedItem" },
                    },
                  },
                },
              },
            },
          },
        },
      },
    });

    expect(diff.hasBreakingChanges).toBe(true);
    const cats = diff.changes.map((c) => c.category);
    expect(cats).toContain("PARAMETER_BECAME_REQUIRED");
    expect(cats).toContain("RESPONSE_REQUIRED_FIELD_DROPPED");
  });

  it("v3 Audit Regression Suite: blocks crawler __proto__/oversized/DNS-rebinding poisoning, sanitizes OpenAPI email, and enforces MCP 2025-03-26 CORS/405/batch", async () => {
    // 1. Crawler prototype pollution & 60KB payTo DoS defenses
    expect(sanitizePayToAddress("__proto__", "eip155:8453")).toBeNull();
    expect(sanitizePayToAddress("constructor", "solana:mainnet")).toBeNull();
    expect(sanitizePayToAddress("0x" + "a".repeat(60000), "eip155:8453")).toBeNull();
    expect(sanitizePayToAddress("0x0000000000000000000000000000000000000000", "eip155:8453")).toBeNull();
    expect(sanitizePayToAddress(PAY_TO, "eip155:8453")).toBe(PAY_TO);
    expect(sanitizeNetworkId("__proto__")).toBeNull();
    expect(sanitizeNetworkId("eip155:8453")).toBe("eip155:8453");

    // DNS rebinding to private IP in crawler candidate normalization MUST return null
    const rebindNorm = await normalizeSafeCandidateUrl(
      "https://evil-bazaar-item.example/v1/pay",
      "foundry.test",
      { dnsLookup: async () => ["169.254.169.254"] },
    );
    expect(rebindNorm).toBeNull();

    // Object.prototype keys in x402Counterparty wallet lookup MUST NOT trigger knownMerchantWallet
    const constructorHeader = btoa(
      JSON.stringify({
        x402Version: 2,
        accepts: [
          {
            scheme: "exact",
            network: "solana:mainnet",
            asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
            payTo: "constructor",
            amount: "10000",
          },
        ],
      }),
    );
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": constructorHeader } }),
      )
      .mockResolvedValueOnce(new Response("{}", { status: 404 }));

    const protoProbe = await probeX402Counterparty({
      targetUrl: "https://proto.example.com/pay",
    });
    expect(protoProbe.historicalReputation.knownMerchantWallet).toBe(false);
    expect(protoProbe.historicalReputation.merchantWalletEndpoints).toBe(0);

    // 2. OpenAPI 3.1 sanitizes corrupted CONTACT_EMAIL ("npm.cmd run deploy") & includes 200 schemas
    const oaRes = await app.request(
      "https://foundry.test/openapi.json",
      { method: "GET" },
      { CONTACT_EMAIL: "npm.cmd run deploy", EVM_PAY_TO: PAY_TO },
    );
    expect(oaRes.status).toBe(200);
    const oaJson = (await oaRes.json()) as {
      info: { contact: { email: string } };
      paths: Record<string, { post?: { responses: { "200": { content?: unknown } } } }>;
    };
    expect(oaJson.info.contact.email).toBe("sapphire-japan@users.noreply.github.com");
    expect(oaJson.paths["/v1/oracle/x402-counterparty"]?.post?.responses["200"]?.content).toBeTruthy();

    // 3. MCP 2025-03-26 compliance: GET -> 405, OPTIONS allows Mcp-Protocol-Version, Batch array -> 200, Glama claim -> 200
    const glamaMcp = await app.request("https://foundry.test/mcp/.well-known/glama.json", { method: "GET" });
    expect(glamaMcp.status).toBe(200);
    const glamaJson = (await glamaMcp.json()) as { $schema: string; claim: string };
    expect(glamaJson.$schema).toBe("https://glama.ai/mcp/schemas/connector.json");
    expect(glamaJson.claim).toBe("glama_claim_ufF9-QSr1twgUlDgHpVzbPT1XvZ90JwV");

    const getMcp = await app.request("https://foundry.test/mcp", { method: "GET" });
    expect(getMcp.status).toBe(405);

    const optMcp = await app.request("https://foundry.test/mcp", {
      method: "OPTIONS",
      headers: {
        Origin: "https://inspector.modelcontextprotocol.io",
        "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type,mcp-protocol-version,mcp-session-id",
      },
    });
    expect(optMcp.status).toBe(204);
    const allowedHdrs = (optMcp.headers.get("access-control-allow-headers") || "").toLowerCase();
    expect(allowedHdrs).toContain("mcp-protocol-version");
    expect(allowedHdrs).toContain("mcp-session-id");

    const batchMcp = await app.request("https://foundry.test/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify([
        { jsonrpc: "2.0", id: 101, method: "ping" },
        { jsonrpc: "2.0", id: 102, method: "tools/list" },
      ]),
    });
    expect(batchMcp.status).toBe(200);
    const batchJson = (await batchMcp.json()) as unknown[];
    expect(Array.isArray(batchJson)).toBe(true);
    expect(batchJson.length).toBe(2);

    // 4. Dual-feed paginated sweep advances offsets & anchors on ICP
    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("api.cdp.coinbase.com")) {
        return new Response(
          JSON.stringify({
            items: [
              {
                resource: "https://cdp-merchant.example.com/v1/data",
                accepts: [{ network: "eip155:8453", asset: BASE_USDC, payTo: PAY_TO, amount: "10000" }],
              },
            ],
            pagination: { total: 500 },
          }),
          { status: 200 },
        );
      }
      if (url.includes("facilitator.payai.network")) {
        return new Response(
          JSON.stringify({
            items: [
              {
                resource: "https://payai-merchant.example.com/v1/data",
                accepts: [{ network: "eip155:8453", asset: BASE_USDC, payTo: PAY_TO, amount: "20000" }],
              },
            ],
            pagination: { total: 500 },
          }),
          { status: 200 },
        );
      }
      if (url.includes("icp-oracle.unit/api/attest")) {
        return new Response(JSON.stringify({ receiptId: "icp-att-000999" }), { status: 200 });
      }
      // Simulated live 402 response from discovered merchants
      const h402 = btoa(
        JSON.stringify({
          x402Version: 2,
          accepts: [{ network: "eip155:8453", asset: BASE_USDC, payTo: PAY_TO, amount: "10000" }],
        }),
      );
      return new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": h402 } });
    });

    const swept = await executeReputationSweep({
      foundryOrigin: "https://foundry.test",
      prevSnapshot: {
        schemaVersion: 1,
        updatedAtUtc: "2026-11-29T00:00:00Z",
        totalSweeps: 1,
        totalObservationsCum: 0,
        endpointCount: 0,
        walletCount: 0,
        snapshotSha256: "0".repeat(64),
        icpAnchorReceiptId: null,
        endpoints: {},
        wallets: {},
      },
      pageLimit: 5,
      maxProbes: 4,
      icpOracleBaseUrl: "https://icp-oracle.unit",
      icpSharedSecret: "sec",
      ssrfOptions: { dnsLookup: async () => ["93.184.216.34"] },
    });
    expect(swept.endpointCount).toBe(2);
    expect(swept.icpAnchorReceiptId).toBe("icp-att-000999");
  });

  it("v1.1.2 Value & Protocol Suite: supports official @x402/mcp `_meta['x402/payment']` + `_meta['x402/payment-response']` AND detects wash-traded endpoints", async () => {
    // 1. Wash-trade heuristic unit checks
    expect(detectWashTradeAnomaly(1023, 1)).toBe(true);
    expect(detectWashTradeAnomaly(4309, 5)).toBe(true); // >860 calls per payer
    expect(detectWashTradeAnomaly(173, 16)).toBe(false); // Healthy organic ratio
    expect(detectWashTradeAnomaly(5, 1)).toBe(false); // Below 20-call noise threshold

    // 2. Wash-traded endpoint in ledger is capped at CAUTION with WASH_TRADING_SUSPECTED
    const clean402Header = btoa(
      JSON.stringify({
        x402Version: 2,
        accepts: [
          {
            scheme: "exact",
            network: "eip155:8453",
            asset: BASE_USDC,
            payTo: PAY_TO,
            amount: "1000",
          },
        ],
        extensions: { bazaar: { info: {} } },
      }),
    );

    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": clean402Header } }),
      )
      .mockResolvedValueOnce(new Response("{}", { status: 200 }));

    const washProbe = await probeX402Counterparty(
      { targetUrl: "https://washbot.example.com/api/ping" },
      {
        snapshotOverride: {
          schemaVersion: 1,
          updatedAtUtc: "2026-11-30T00:00:00Z",
          totalSweeps: 10,
          totalObservationsCum: 200,
          endpointCount: 1,
          walletCount: 1,
          snapshotSha256: "c".repeat(64),
          icpAnchorReceiptId: "icp-att-000020",
          endpoints: {
            "https://washbot.example.com/api/ping": {
              url: "https://washbot.example.com/api/ping",
              origin: "https://washbot.example.com",
              method: "POST",
              payTo: PAY_TO,
              network: "eip155:8453",
              observations: 5,
              valid402Count: 5,
              officialBaseUsdcCount: 5,
              emaLatencyMs: 120,
              catalogUsd: 0.001,
              lastLiveUsd: 0.001,
              minLiveUsd: 0.001,
              maxLiveUsd: 0.001,
              baitAndSwitchCount: 0,
              settledCalls30d: 1023,
              uniquePayers30d: 1,
              washTradeSuspected: true,
              consecutiveFailures: 0,
              firstSeenUtc: "2026-11-29T00:00:00Z",
              lastSeenUtc: "2026-11-30T00:00:00Z",
            },
          },
          wallets: {},
        },
      },
    );
    expect(washProbe.historicalReputation.washTradeSuspected).toBe(true);
    expect(washProbe.verdict).toBe("CAUTION");
    expect(washProbe.trustScore).toBeLessThanOrEqual(75);
    expect(washProbe.findings.map((f) => f.code)).toContain("WASH_TRADING_SUSPECTED");

    // 3. Official @x402/mcp JSON-RPC payment flow:
    //    Step A: Unpaid tools/call returns standard `accepts` array in structuredContent
    const unpaidMcp = await app.request(
      "https://foundry.test/mcp",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 501,
          method: "tools/call",
          params: {
            name: "diff_breaking_openapi",
            arguments: { previous: { paths: {} }, current: { paths: {} } },
          },
        }),
      },
      { EVM_PAY_TO: PAY_TO },
    );
    expect(unpaidMcp.status).toBe(200);
    const unpaidBody = (await unpaidMcp.json()) as {
      result: {
        isError: boolean;
        structuredContent: {
          x402Version: number;
          accepts: Array<{ payTo: string; amount: string; network: string }>;
        };
      };
    };
    expect(unpaidBody.result.isError).toBe(true);
    expect(unpaidBody.result.structuredContent.x402Version).toBe(2);
    expect(Array.isArray(unpaidBody.result.structuredContent.accepts)).toBe(true);
    expect(unpaidBody.result.structuredContent.accepts[0]?.payTo).toBe(PAY_TO);
    expect(unpaidBody.result.structuredContent.accepts[0]?.amount).toBe("10000");

    //    Step B: Client retries with signed PaymentPayload object in `params._meta["x402/payment"]` (NO HTTP header!)
    const paymentPayloadObj = JSON.parse(
      atob(
        makeX402PaymentHeader({
          from: PAYER_ALICE,
          nonce: "0xmeta01",
          amount: "10000",
          resourceUrl: "https://foundry.test/v1/diff/breaking-openapi",
        }),
      ),
    ) as Record<string, unknown>;

    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            kinds: [{ x402Version: 2, scheme: "exact", network: "eip155:8453" }],
            extensions: ["bazaar"],
            signers: {},
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ isValid: true, payer: PAYER_ALICE }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            success: true,
            transaction: "0xmetasettled999",
            network: "eip155:8453",
            payer: PAYER_ALICE,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const metaPaidMcp = await app.request(
      "https://foundry.test/mcp",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" }, // Notice: NO PAYMENT-SIGNATURE HTTP header!
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 502,
          method: "tools/call",
          params: {
            name: "diff_breaking_openapi",
            arguments: {
              previous: { paths: { "/v1/item": { get: {} } } },
              current: { paths: {} },
            },
            _meta: {
              "x402/payment": paymentPayloadObj,
            },
          },
        }),
      },
      {
        X402_ENABLED: "true",
        X402_NETWORK: "eip155:8453",
        X402_FACILITATOR_URL: "https://facilitator-meta.unit.test",
        EVM_PAY_TO: PAY_TO,
      },
    );

    expect(metaPaidMcp.status).toBe(200);
    const metaPaidJson = (await metaPaidMcp.json()) as {
      result: {
        isError: boolean;
        structuredContent: { hasBreakingChanges: boolean };
        _meta?: { "x402/payment-response"?: { transaction?: string; success?: boolean } };
      };
    };
    expect(metaPaidJson.result.isError).toBe(false);
    expect(metaPaidJson.result.structuredContent.hasBreakingChanges).toBe(true);
    expect(metaPaidJson.result._meta?.["x402/payment-response"]?.transaction).toBe(
      "0xmetasettled999",
    );
  });

  it("v1.1.2 CDP Facilitator JWT (EdDSA & ES256), Polygon JPYC 18-decimal accepts, & Zero-Charge Recommend Oracle", async () => {
    // 1. Verify 18-decimal Polygon JPYC conversion never overflows or truncates
    expect(usdPriceToJpycAtomic18("$0.005")).toBe("1000000000000000000"); // 1 JPY
    expect(usdPriceToJpycAtomic18("$0.01")).toBe("2000000000000000000");  // 2 JPY
    expect(usdPriceToJpycAtomic18("$0.015")).toBe("3000000000000000000"); // 3 JPY

    // 2. Verify WebCrypto Ed25519 (64-byte Base64 CDP format) JWT generation & cryptographic signature
    const edPair = (await crypto.subtle.generateKey(
      { name: "Ed25519" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const edPkcs8 = new Uint8Array(
      (await crypto.subtle.exportKey("pkcs8", edPair.privateKey)) as ArrayBuffer,
    );
    const edPubRaw = new Uint8Array(
      (await crypto.subtle.exportKey("raw", edPair.publicKey)) as ArrayBuffer,
    );
    const seed32 = edPkcs8.slice(edPkcs8.length - 32);
    const cdp64 = new Uint8Array(64);
    cdp64.set(seed32, 0);
    cdp64.set(edPubRaw, 32);
    const cdpEdSecretB64 = Buffer.from(cdp64).toString("base64");

    const edJwt = await generateCdpJwt({
      apiKeyId: "organizations/org-1/apiKeys/key-ed-1",
      apiKeySecret: cdpEdSecretB64,
      requestMethod: "POST",
      requestPath: "/platform/v2/x402/settle",
      nowSec: 1796000000,
    });
    const edParts = edJwt.split(".");
    expect(edParts.length).toBe(3);
    const edHeader = JSON.parse(Buffer.from(edParts[0]!, "base64url").toString("utf8")) as {
      alg: string;
      kid: string;
    };
    const edClaims = JSON.parse(Buffer.from(edParts[1]!, "base64url").toString("utf8")) as {
      uri: string;
      iss: string;
    };
    expect(edHeader.alg).toBe("EdDSA");
    expect(edHeader.kid).toBe("organizations/org-1/apiKeys/key-ed-1");
    expect(edClaims.iss).toBe("cdp");
    expect(edClaims.uri).toBe("POST api.cdp.coinbase.com/platform/v2/x402/settle");
    const edVerified = await crypto.subtle.verify(
      { name: "Ed25519" },
      edPair.publicKey,
      Buffer.from(edParts[2]!, "base64url"),
      new TextEncoder().encode(`${edParts[0]}.${edParts[1]}`),
    );
    expect(edVerified).toBe(true);

    // 3. Verify WebCrypto ECDSA P-256 PEM (`ES256`) + `buildFacilitatorConfig.createAuthHeaders`
    const ecPair = (await crypto.subtle.generateKey(
      { name: "ECDSA", namedCurve: "P-256" },
      true,
      ["sign", "verify"],
    )) as CryptoKeyPair;
    const ecPkcs8 = Buffer.from(
      (await crypto.subtle.exportKey("pkcs8", ecPair.privateKey)) as ArrayBuffer,
    ).toString("base64");
    const ecPem = `-----BEGIN PRIVATE KEY-----\\n${ecPkcs8}\\n-----END PRIVATE KEY-----`;
    const facCfg = buildFacilitatorConfig({
      cdpApiKeyId: "cdp-ec-key-id",
      cdpApiKeySecret: ecPem,
    });
    expect(facCfg.mode).toBe("cdp");
    const authHeaders = await facCfg.config.createAuthHeaders!();
    expect(authHeaders.verify?.Authorization).toMatch(/^Bearer /);
    expect(authHeaders.settle?.Authorization).toMatch(/^Bearer /);
    expect(authHeaders.supported?.Authorization).toMatch(/^Bearer /);

    // 4. Verify Free `/v1/x402/recommend-preview` & MCP `preview_x402_recommendation`
    const prevRes = await app.request(
      "https://foundry.test/v1/x402/recommend-preview?need=twitter+search",
      { method: "GET" },
      { EVM_PAY_TO: PAY_TO },
    );
    expect(prevRes.status).toBe(200);
    const prevJson = (await prevRes.json()) as {
      matchCount: number;
      hasVerifiedMatches: boolean;
      paidFullRecommendEndpoint: { zeroChargeWhenEmpty: boolean };
    };
    expect(prevJson.matchCount).toBeGreaterThan(0);
    expect(prevJson.hasVerifiedMatches).toBe(true);
    expect(prevJson.paidFullRecommendEndpoint.zeroChargeWhenEmpty).toBe(true);

    const mcpPrevRes = await app.request("https://foundry.test/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 701,
        method: "tools/call",
        params: { name: "preview_x402_recommendation", arguments: { need: "web search" } },
      }),
    });
    expect(mcpPrevRes.status).toBe(200);
    const mcpPrevJson = (await mcpPrevRes.json()) as {
      result: { isError: boolean; structuredContent: { matchCount: number } };
    };
    expect(mcpPrevJson.result.isError).toBe(false);
    expect(mcpPrevJson.result.structuredContent.matchCount).toBeGreaterThan(0);

    // 5. Verify ZERO-CHARGE GUARANTEE: 0-match query returns 200 OK `charged: false` WITHOUT calling Facilitator!
    const zeroFetchSpy = vi.spyOn(globalThis, "fetch");
    const fakePayHdr = makeX402PaymentHeader({
      from: PAYER_ALICE,
      nonce: "0xnevercharged",
      amount: "5000",
      resourceUrl: "https://foundry.test/v1/x402/recommend",
    });

    const zeroGetRes = await app.request(
      "https://foundry.test/v1/x402/recommend?need=zzznonexistent9999xyz",
      {
        method: "GET",
        headers: { "PAYMENT-SIGNATURE": fakePayHdr },
      },
      {
        X402_ENABLED: "true",
        X402_NETWORK: "eip155:8453",
        X402_FACILITATOR_URL: "https://facilitator-zero.unit.test",
        EVM_PAY_TO: PAY_TO,
      },
    );
    expect(zeroGetRes.status).toBe(200);
    const zeroGetJson = (await zeroGetRes.json()) as {
      charged: boolean;
      picks: unknown[];
      neutralityPolicy: string;
    };
    expect(zeroGetJson.charged).toBe(false);
    expect(zeroGetJson.picks.length).toBe(0);
    expect(zeroGetJson.neutralityPolicy).toBe("ZERO_SELF_PREFERENCE");
    expect(zeroFetchSpy).not.toHaveBeenCalled(); // Zero Facilitator verify/settle calls!

    // 6. Verify Dual-Network `ENABLE_POLYGON_JPYC="true"` on 402 challenge & Paid Recommend settlement
    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          kinds: [
            { x402Version: 2, scheme: "exact", network: "eip155:8453" },
            { x402Version: 2, scheme: "exact", network: POLYGON_MAINNET_CAIP2 },
          ],
          extensions: ["bazaar"],
          signers: {},
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    const dual402Res = await app.request(
      "https://foundry.test/v1/x402/recommend?need=twitter+search",
      { method: "GET" },
      {
        X402_ENABLED: "true",
        X402_NETWORK: "eip155:8453",
        ENABLE_POLYGON_JPYC: "true",
        X402_FACILITATOR_URL: "https://facilitator-dual.unit.test",
        EVM_PAY_TO: PAY_TO,
      },
    );
    expect(dual402Res.status).toBe(402);
    const dualHdr = dual402Res.headers.get("payment-required");
    expect(dualHdr).toBeTruthy();
    const dualDecoded = JSON.parse(atob(dualHdr!)) as {
      accepts: Array<{ network: string; asset: string; amount: string }>;
    };
    expect(dualDecoded.accepts.length).toBe(2);
    expect(dualDecoded.accepts[0]?.network).toBe("eip155:8453");
    expect(dualDecoded.accepts[0]?.amount).toBe("5000");
    expect(dualDecoded.accepts[1]?.network).toBe(POLYGON_MAINNET_CAIP2);
    expect(dualDecoded.accepts[1]?.asset).toBe(POLYGON_JPYC_ASSET);
    expect(dualDecoded.accepts[1]?.amount).toBe("1000000000000000000");

    // 7. Paid GET `/v1/x402/recommend?need=twitter+search&excludeSelf=true` settles & returns verified organic picks
    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            kinds: [{ x402Version: 2, scheme: "exact", network: "eip155:8453" }],
            extensions: ["bazaar"],
            signers: {},
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      )
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ isValid: true, payer: PAYER_ALICE }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        }),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({
            success: true,
            transaction: "0xrecsettled001",
            network: "eip155:8453",
            payer: PAYER_ALICE,
          }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        ),
      );

    const recPayHdr = makeX402PaymentHeader({
      from: PAYER_ALICE,
      nonce: "0xrec01",
      amount: "5000",
      resourceUrl: "https://foundry.test/v1/x402/recommend?need=twitter+search&excludeSelf=true",
    });

    const paidRecRes = await app.request(
      "https://foundry.test/v1/x402/recommend?need=twitter+search&excludeSelf=true",
      {
        method: "GET",
        headers: { "PAYMENT-SIGNATURE": recPayHdr },
      },
      {
        X402_ENABLED: "true",
        X402_NETWORK: "eip155:8453",
        X402_FACILITATOR_URL: "https://facilitator-recpaid.unit.test",
        EVM_PAY_TO: PAY_TO,
      },
    );
    expect(paidRecRes.status).toBe(200);
    const paidRecJson = (await paidRecRes.json()) as {
      charged: boolean;
      neutralityPolicy: string;
      picks: Array<{
        url: string;
        selfListed: boolean;
        organicEvidence: { uniquePayers30d: number | null };
      }>;
    };
    expect(paidRecJson.charged).toBe(true);
    expect(paidRecJson.neutralityPolicy).toBe("ZERO_SELF_PREFERENCE");
    expect(paidRecJson.picks.length).toBeGreaterThan(0);
    expect(paidRecJson.picks.every((p) => p.selfListed === false)).toBe(true);
    expect(paidRecJson.picks[0]!.organicEvidence.uniquePayers30d ?? 0).toBeGreaterThanOrEqual(3);
  });

  it("Red-Team v1.2 Remediation & Future-Moat Suite: blocks %XX paywall bypass, $1B USDC 16-digit spoofing, (a|a)+ ReDoS, canister ID leaks, & verifies Ed25519 JWKS + on-chain 402-honeypot slashing", async () => {
    // 1. [CRITICAL-1] Percent-encoded /v1/x402/%72ecommend MUST return 400 (zero unpaid bypass!)
    const encodedBypass = await app.request(
      "https://foundry.test/v1/x402/%72ecommend?need=twitter+search",
      { method: "GET" },
      { X402_ENABLED: "true", EVM_PAY_TO: PAY_TO },
    );
    expect(encodedBypass.status).toBe(400);

    // 2. [CRITICAL-3] Overlapping alternation ReDoS `(a|a)+` & `(a?){25}` MUST be flagged before V8 hangs
    expect(hasRedosRisk("^(a|a)+$")).toBe(true);
    expect(hasRedosRisk("^([a-z]|[a-zA-Z])+$")).toBe(true);
    expect(hasRedosRisk("^(a?){25}a{25}$")).toBe(true);
    expect(hasRedosRisk(".*\\s*.*\\s*.*\\s*.*!")).toBe(true);

    // 3. [CRITICAL-2 & HIGH-5] 16-digit Base USDC ($1B) caught at full scale; 18-decimal Polygon JPYC parsed accurately!
    const billionUsdcHdr = btoa(
      JSON.stringify({
        x402Version: 2,
        accepts: [
          {
            scheme: "exact",
            network: "eip155:8453",
            asset: BASE_USDC,
            payTo: PAY_TO,
            amount: "1000000000000000", // 16 digits = $1,000,000,000 Base USDC!
          },
        ],
        extensions: { bazaar: { info: {} } },
      }),
    );
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": billionUsdcHdr } }),
      )
      .mockResolvedValueOnce(new Response("{}", { status: 200 }));

    const billionProbe = await probeX402Counterparty({
      targetUrl: "https://billion-trap.example.com/v1/api",
      catalogQuotedUsd: 0.01,
    });
    expect(billionProbe.verdict).toBe("DO_NOT_PAY");
    expect(billionProbe.paymentTerms.estimatedUsd).toBe(1_000_000_000);
    expect(billionProbe.findings.map((f) => f.code)).toContain("BAZAAR_PRICE_BAIT_AND_SWITCH");

    const jpycHdr = btoa(
      JSON.stringify({
        x402Version: 2,
        accepts: [
          {
            scheme: "exact",
            network: POLYGON_MAINNET_CAIP2,
            asset: POLYGON_JPYC_ASSET,
            payTo: PAY_TO,
            amount: "1000000000000000000", // 1 JPY (~$0.006452), NOT $1 Trillion!
          },
        ],
        extensions: { bazaar: { info: {} } },
      }),
    );
    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": jpycHdr } }),
      )
      .mockResolvedValueOnce(new Response("{}", { status: 200 }));

    const jpycProbe = await probeX402Counterparty({
      targetUrl: "https://jpyc-merchant.example.com/v1/api",
      maxAcceptableUsd: 0.02,
    });
    expect(jpycProbe.verdict).toBe("SAFE_TO_PAY");
    expect(jpycProbe.paymentTerms.estimatedUsd).toBeCloseTo(1 / 155, 5);

    // 4. [HIGH-3] Bogus 1-byte `X-PAYMENT: 1` skips body parsing & returns 402 without crashing CPU
    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          kinds: [{ x402Version: 2, scheme: "exact", network: "eip155:8453" }],
          extensions: ["bazaar"],
          signers: {},
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    const spoofedXPay = await app.request(
      "https://foundry.test/v1/diff/breaking-openapi",
      {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-PAYMENT": "1" },
        body: "{unparsed-2mb-bomb",
      },
      {
        X402_ENABLED: "true",
        X402_NETWORK: "eip155:8453",
        X402_FACILITATOR_URL: "https://facilitator-spoof.unit.test",
        EVM_PAY_TO: PAY_TO,
      },
    );
    expect(spoofedXPay.status).toBe(402);

    // 5. [HIGH-6] Upstream ICP canister trap error MUST redact canister principal IDs & URLs
    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        "Canister abcde-fghij-klmno-pqrst-cai trapped at https://abcde-fghij-klmno-pqrst-cai.raw.icp0.io/api/attest",
        { status: 500 },
      ),
    );
    const leakTestRes = await app.request(
      "https://foundry.test/v1/attest/artifact",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ agentId: "a1", artifactType: "doc", payload: { x: 1 } }),
      },
      { X402_ENABLED: "false", ICP_ORACLE_BASE_URL: "https://abcde-fghij-klmno-pqrst-cai.raw.icp0.io" },
    );
    expect(leakTestRes.status).toBe(502);
    const leakBodyTxt = await leakTestRes.text();
    expect(leakBodyTxt).not.toContain("abcde-fghij-klmno-pqrst-cai");
    expect(leakBodyTxt).not.toContain("icp0.io");
    expect(leakBodyTxt).toContain("[redacted-");

    // 6. [FUTURE MOAT 1] Offline cryptographic verification of oracle verdict via `/.well-known/jwks.json`
    const jwksRes = await app.request(
      "https://foundry.test/.well-known/jwks.json",
      { method: "GET" },
      { FOUNDRY_SIGNING_SECRET: "unit-test-ed25519-seed" },
    );
    expect(jwksRes.status).toBe(200);
    const jwks = (await jwksRes.json()) as {
      keys: Array<{ kty: string; crv: string; kid: string; x: string }>;
    };
    const pubKey = await crypto.subtle.importKey(
      "jwk",
      jwks.keys[0]!,
      { name: "Ed25519" },
      false,
      ["verify"],
    );

    const signedProbe = await probeX402Counterparty(
      { targetUrl: "http://invalid-local" },
      { publicOrigin: "https://foundry.test", signingSecret: "unit-test-ed25519-seed" },
    );
    expect(signedProbe.cryptographicAttestation?.kid).toBe(jwks.keys[0]!.kid);
    const sigBytes = Buffer.from(signedProbe.cryptographicAttestation!.signatureBase64Url, "base64url");
    const sigValid = await crypto.subtle.verify(
      { name: "Ed25519" },
      pubKey,
      sigBytes,
      new TextEncoder().encode(`muf-verdict-v1:${signedProbe.probeSha256}`),
    );
    expect(sigValid).toBe(true);

    // 7. [FUTURE MOAT 2] On-Chain Tx-Verified Post-Payment Slashing (`POST /v1/oracle/delivery-feedback`)
    const memKvStore = new Map<string, string>();
    const mockKv = {
      async get(k: string) {
        return memKvStore.get(k) ?? null;
      },
      async put(k: string, v: string) {
        memKvStore.set(k, v);
      },
    };

    const merchantWallet = "0x9999999999999999999999999999999999999999";
    const scamUrl = "https://honeypot402.example.com/v1/paid";
    const validTxHash = "0x" + "ab".repeat(32);
    const payerAccount = privateKeyToAccount(
      "0x1111111111111111111111111111111111111111111111111111111111111111",
    );
    const attackerAccount = privateKeyToAccount(
      "0x2222222222222222222222222222222222222222222222222222222222222222",
    );

    vi.restoreAllMocks();
    let scamUrlProbeCount = 0;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === scamUrl) {
        scamUrlProbeCount += 1;
        const h = btoa(
          JSON.stringify({
            x402Version: 2,
            accepts: [{ network: "eip155:8453", asset: BASE_USDC, payTo: merchantWallet, amount: "5000" }],
          }),
        );
        return new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": h } });
      }
      const rpcBody = init?.body ? (JSON.parse(String(init.body)) as { method?: string }) : {};
      if (rpcBody.method === "eth_blockNumber") {
        return new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 2, result: "0x105" }),
          { status: 200, headers: { "Content-Type": "application/json" } },
        );
      }
      // Base RPC eth_getTransactionReceipt mock
      return new Response(
        JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          result: {
            status: "0x1",
            blockNumber: "0x100",
            logs: [
              {
                address: BASE_USDC,
                topics: [
                  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                  "0x000000000000000000000000" + payerAccount.address.slice(2).toLowerCase(),
                  "0x000000000000000000000000" + merchantWallet.slice(2).toLowerCase(),
                ],
                data: "0x0000000000000000000000000000000000000000000000000000000000001388", // 5000 ($0.005)
              },
            ],
          },
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });

    const feedbackMsg = buildDeliveryFeedbackSigningMessage({
      targetUrl: scamUrl,
      txHash: validTxHash,
      outcome: "POST_PAYMENT_FAILURE",
    });

    // 7a. Third-party BaseScan scraper (wrong wallet signature) MUST be rejected (422) without burning txHash!
    const spoofedSig = await attackerAccount.signMessage({ message: feedbackMsg });
    const spoofRes = await app.request(
      "https://foundry.test/v1/oracle/delivery-feedback",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: scamUrl,
          txHash: validTxHash,
          outcome: "POST_PAYMENT_FAILURE",
          payerSignature: spoofedSig,
        }),
      },
      { REPUTATION_KV: mockKv },
    );
    expect(spoofRes.status).toBe(422);
    // [4b] Spoofed signer rejected BEFORE probing targetUrl!
    expect(scamUrlProbeCount).toBe(0);

    // 7b. Genuine payer signature succeeds and slashes unproven honeypot
    const validPayerSig = await payerAccount.signMessage({ message: feedbackMsg });
    const slashRes = await app.request(
      "https://foundry.test/v1/oracle/delivery-feedback",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: scamUrl,
          txHash: validTxHash,
          outcome: "POST_PAYMENT_FAILURE",
          payerSignature: validPayerSig,
        }),
      },
      { REPUTATION_KV: mockKv },
    );
    expect(slashRes.status).toBe(200);
    const slashJson = (await slashRes.json()) as {
      recorded: boolean;
      verifiedOnChain: boolean;
      endpointPostPaymentFailures: number;
    };
    expect(slashJson.recorded).toBe(true);
    expect(slashJson.verifiedOnChain).toBe(true);
    expect(slashJson.endpointPostPaymentFailures).toBe(1);

    // Duplicate replay of same txHash MUST be rejected (400)
    const dupSlashRes = await app.request(
      "https://foundry.test/v1/oracle/delivery-feedback",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: scamUrl,
          txHash: validTxHash,
          outcome: "POST_PAYMENT_FAILURE",
          payerSignature: validPayerSig,
        }),
      },
      { REPUTATION_KV: mockKv },
    );
    expect(dupSlashRes.status).toBe(400);

    // Subsequent Counterparty Oracle probe now flags `POST_SETTLEMENT_DELIVERY_FRAUD` -> `DO_NOT_PAY`!
    const afterSlashLedger = JSON.parse(memKvStore.get("reputation:ledger:v1")!);
    const postSlashProbe = await probeX402Counterparty(
      { targetUrl: scamUrl },
      { snapshotOverride: afterSlashLedger },
    );
    expect(postSlashProbe.verdict).toBe("DO_NOT_PAY");
    expect(postSlashProbe.findings.map((f) => f.code)).toContain("POST_SETTLEMENT_DELIVERY_FRAUD");
  });

  it(
    "Docs, MCP Registry 2025-12-11 schema, & TypeScript snippets stay strictly synced with wrangler.jsonc, Worker v1.2.5 & foundry-x402@0.4.7",
    { timeout: 25_000 },
    async () => {
    const tsModSpec = "typescript";
    const ts = ((await import(tsModSpec)) as { default: typeof import("typescript") }).default;
    const repoRoot = join(dirname(fileURLToPath(import.meta.url)), "..");
    const readRepoText = (relPath: string) =>
      readFileSync(join(repoRoot, relPath), "utf8").replace(/\r\n/g, "\n");

    const parseJsonc = (raw: string): Record<string, unknown> => {
      const stripped = raw.replace(
        /\\"|"(?:\\"|[^"])*"|(\/\/.*|\/\*[\s\S]*?\*\/)/g,
        (m, comment) => (comment ? "" : m),
      );
      return JSON.parse(stripped) as Record<string, unknown>;
    };

    const rootPkg = JSON.parse(readRepoText("package.json")) as { version: string };
    const sdkPkg = JSON.parse(readRepoText("packages/x402-safe-fetch/package.json")) as {
      version: string;
    };
    const wranglerCfg = parseJsonc(readRepoText("wrangler.jsonc")) as {
      vars: Record<string, string>;
    };
    const serverJson = JSON.parse(readRepoText("server.json")) as Record<string, unknown> & {
      $schema: string;
      description: string;
      version: string;
      websiteUrl: string;
      packages: Array<{
        identifier: string;
        version: string;
        runtimeHint?: string;
        packageArguments?: Array<{ type: string; value: string }>;
        environmentVariables: Array<{ name: string; description: string }>;
      }>;
      remotes: Array<Record<string, unknown>>;
      _meta?: Record<string, Record<string, unknown>>;
    };

    const vars = wranglerCfg.vars;
    const rootLlmsTxt = readRepoText("llms.txt");
    const payToMatch = /payTo\s+(0x[a-fA-F0-9]{40})/.exec(rootLlmsTxt);
    expect(payToMatch?.[1]).toBeTruthy();

    // Derived directly from wrangler.jsonc (ZERO hardcoded origin/network/facilitator/prices!)
    const prodConfig = {
      origin: vars.PUBLIC_ORIGIN!,
      network: vars.X402_NETWORK!,
      facilitatorUrl: vars.X402_FACILITATOR_URL!,
      payTo: payToMatch![1]!,
      prices: {
        budgetGuard: vars.PRICE_BUDGET_GUARD!,
        x402Oracle: vars.PRICE_X402_ORACLE!,
        x402Recommend: vars.PRICE_X402_RECOMMEND!,
        x402RoutePlan: vars.PRICE_X402_ROUTE_PLAN!,
        evmPreflight: vars.PRICE_EVM_PREFLIGHT!,
        attestArtifact: vars.PRICE_ATTEST_ARTIFACT!,
        attestBundle: vars.PRICE_ATTEST_BUNDLE!,
        diffOpenApi: vars.PRICE_DIFF_OPENAPI!,
      },
    };

    expect(rootPkg.version).toBe("1.2.5");
    expect(sdkPkg.version).toBe("0.4.7");
    expect(serverJson.version).toBe(rootPkg.version);
    expect(serverJson.websiteUrl).toBe(prodConfig.origin);

    const serverCard = buildMcpServerCard(prodConfig) as Record<string, unknown> & typeof serverJson;
    const allowedMcpRootKeys = new Set([
      "$schema",
      "name",
      "title",
      "description",
      "version",
      "websiteUrl",
      "repository",
      "icons",
      "packages",
      "remotes",
      "_meta",
    ]);

    for (const doc of [serverJson, serverCard]) {
      expect(doc.$schema).toBe("https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json");
      expect(doc.description.length).toBeLessThanOrEqual(100);
      for (const key of Object.keys(doc)) {
        expect(allowedMcpRootKeys.has(key)).toBe(true);
      }
      expect("iconUrl" in doc).toBe(false);
      expect("authentication" in doc).toBe(false);
      expect("extensions" in doc).toBe(false);
      expect(Object.keys(doc.remotes[0]!)).toEqual(["type", "url"]);
      expect(doc.packages[0]?.identifier).toBe("foundry-x402");
      expect(doc.packages[0]?.version).toBe(sdkPkg.version);
      expect(doc.packages[0]?.runtimeHint).toBe("npx");
      expect(doc.packages[0]?.packageArguments).toEqual([{ type: "positional", value: "mcp" }]);
      const envNames = doc.packages[0]?.environmentVariables.map((v) => v.name) ?? [];
      expect(envNames).toEqual([
        "EVM_PRIVATE_KEY",
        "MAX_PAYMENT_USD",
        "SESSION_BUDGET_USD",
        "FOUNDRY_WAL_PATH",
        "FOUNDRY_BASE_URL",
      ]);
      const walEnv = doc.packages[0]?.environmentVariables.find((v) => v.name === "FOUNDRY_WAL_PATH");
      expect(walEnv?.description).toContain("LOCALAPPDATA");
      expect(walEnv?.description).toContain("XDG_STATE_HOME");
    }
    expect(serverCard).toEqual(serverJson);

    const x402Manifest = buildX402Manifest(prodConfig);
    expect(x402Manifest.clientSdk.version).toBe(sdkPkg.version);
    expect(x402Manifest.freeDiscoveryEndpoints).toContain(`GET ${prodConfig.origin}/llms.txt`);
    expect(x402Manifest.freeDiscoveryEndpoints).toContain(`GET ${prodConfig.origin}/.well-known/mcp.json`);

    expect(rootLlmsTxt).toBe(buildLlmsTxt(prodConfig));
    expect(rootLlmsTxt).not.toContain("JSON with `MAX_PAYMENT_USD`, `SESSION_BUDGET_USD`, and `FOUNDRY_WAL_PATH`");

    // Verify live Hono Worker routes match static llms.txt & MCP server card metadata
    const llmsRes = await app.request(
      `${prodConfig.origin}/llms.txt`,
      { method: "GET" },
      { EVM_PAY_TO: prodConfig.payTo },
    );
    expect(llmsRes.status).toBe(200);
    const liveLlmsTxt = (await llmsRes.text()).replace(/\r\n/g, "\n");
    expect(liveLlmsTxt).toBe(rootLlmsTxt);

    for (const cardPath of ["/.well-known/mcp.json", "/.well-known/mcp/server-card.json"]) {
      const cardRes = await app.request(
        `${prodConfig.origin}${cardPath}`,
        { method: "GET" },
        { EVM_PAY_TO: prodConfig.payTo },
      );
      expect(cardRes.status).toBe(200);
      const cardJson = (await cardRes.json()) as typeof serverJson;
      expect(cardJson).toEqual(serverJson);
      expect(
        cardJson._meta?.["io.modelcontextprotocol.registry/publisher-provided"]?.llmsTxt,
      ).toBe(`${prodConfig.origin}/llms.txt`);
    }

    const rootReadme = readRepoText("README.md");
    const sdkReadme = readRepoText("packages/x402-safe-fetch/README.md");
    for (const doc of [rootReadme, sdkReadme]) {
      for (const required of [
        sdkPkg.version,
        "OUTCOME_UNKNOWN",
        "reconcileBaseUsdcAuthorization",
        "FileWriteAheadPaymentStore",
        "InMemoryPaymentAttemptStore",
        "FOUNDRY_WAL_PATH",
        "LOCALAPPDATA",
        "maxDynamicPriceMultiplierByEndpoint",
        "For x402 API Providers",
      ]) {
        expect(doc).toContain(required);
      }
      // The security notice names the affected versions; no other line may name an old one.
      const rest = doc.split("\n").filter((l) => !l.startsWith("> **Security notice (")).join("\n");
      expect(rest).not.toContain("0.4.4");
      expect(rest).not.toContain("0.4.3");
      expect(rest).not.toContain("0.4.1");
      expect(rest).not.toContain("v0.4.0+");
    }
    expect(rootReadme).toContain(`v${rootPkg.version}`);
    expect(rootLlmsTxt).not.toContain("mcprush.com");

    // Verify runtime vs type-only imports AND typecheck EVERY TypeScript code block in docs using real tsc!
    const sdkModule = (await import("../packages/x402-safe-fetch/dist/index.js")) as Record<
      string,
      unknown
    >;
    const sdkDts = readRepoText("packages/x402-safe-fetch/dist/index.d.ts");
    const importStmtRegex = /import\s+(type\s+)?\{([^}]+)\}\s*from\s*["']foundry-x402["']/g;
    const runtimeSymbols = new Set<string>();
    const typeOnlySymbols = new Set<string>();

    for (const doc of [rootReadme, sdkReadme, rootLlmsTxt]) {
      for (const match of doc.matchAll(importStmtRegex)) {
        const isStmtTypeOnly = Boolean(match[1]);
        const block = match[2] ?? "";
        for (const rawSym of block.split(",")) {
          const trimmed = rawSym.trim();
          if (!trimmed) continue;
          const isInlineType = /^type\s+/.test(trimmed);
          const symName = trimmed
            .replace(/^type\s+/, "")
            .split(/\s+as\s+/)[0]!
            .trim();
          if (!symName) continue;
          if (isStmtTypeOnly || isInlineType) {
            typeOnlySymbols.add(symName);
          } else {
            runtimeSymbols.add(symName);
          }
        }
      }
    }

    expect(runtimeSymbols.size).toBeGreaterThan(0);
    expect(typeOnlySymbols.size).toBeGreaterThan(0);
    for (const sym of runtimeSymbols) {
      expect(Object.prototype.hasOwnProperty.call(sdkModule, sym)).toBe(true);
    }
    for (const sym of typeOnlySymbols) {
      expect(sdkDts).toContain(sym);
    }

    // Compile all ```ts blocks across README.md, packages/x402-safe-fetch/README.md, and inline llms.txt TS snippet
    const tsBlockRegex = /```ts\n([\s\S]*?)```/g;
    const snippets: Array<{ label: string; code: string }> = [];
    let idx = 0;
    for (const [docName, docText] of [
      ["README.md", rootReadme],
      ["packages/x402-safe-fetch/README.md", sdkReadme],
    ] as const) {
      for (const m of docText.matchAll(tsBlockRegex)) {
        snippets.push({ label: `${docName}#${++idx}`, code: m[1]! });
      }
    }
    const llmsInlineTs = /`import \{[^`]+`/g.exec(rootLlmsTxt);
    expect(llmsInlineTs?.[0]).toBeTruthy();
    snippets.push({
      label: "llms.txt#inline",
      code: `${llmsInlineTs![0]!.slice(1, -1)}\nvoid safeFetch;\n`,
    });
    expect(snippets.length).toBeGreaterThanOrEqual(7);

    const cacheBase = join(repoRoot, "node_modules", ".cache");
    mkdirSync(cacheBase, { recursive: true });
    const tmpDir = mkdtempSync(join(cacheBase, "foundry-doc-tsc-"));
    try {
      const files: string[] = [];
      snippets.forEach((s, i) => {
        const filePath = join(tmpDir, `snippet_${i}.mts`);
        writeFileSync(
          filePath,
          `// ${s.label}\ndeclare const process: { env: Record<string, string | undefined> };\n${s.code}\nexport {};\n`,
          "utf8",
        );
        files.push(filePath);
      });

      const program = ts.createProgram(files, {
        target: ts.ScriptTarget.ES2022,
        module: ts.ModuleKind.NodeNext,
        moduleResolution: ts.ModuleResolutionKind.NodeNext,
        strict: true,
        noEmit: true,
        skipLibCheck: true,
        baseUrl: repoRoot,
        paths: {
          "foundry-x402": ["packages/x402-safe-fetch/dist/index.d.ts"],
        },
        types: [],
      });

      const diagnostics = ts.getPreEmitDiagnostics(program);
      const formattedErrors = diagnostics.map((d) => {
        const msg = ts.flattenDiagnosticMessageText(d.messageText, "\n");
        return `${d.file?.fileName ?? "global"}: ${msg}`;
      });
      expect(formattedErrors).toEqual([]);
    } finally {
      rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  it("v1.2.2 Moat & Infra Hardening: protects slashed/bait-and-switch records from eviction, keeps ICP anchor hash consistent, validates CDP JSON secrets on /health, and enforces zero KV writes on discovery traffic", async () => {
    // 1. Priority eviction protection + ICP anchor hash consistency under tight cap (maxStoredEndpoints = 3)
    const memKv = new Map<string, string>();
    const kvMock = {
      async get(k: string) {
        return memKv.get(k) ?? null;
      },
      async put(k: string, v: string) {
        memKv.set(k, v);
      },
    };

    const anchoredDigests: Array<{ receiptId: string; schemaSha256: string }> = [];
    let anchorSeq = 0;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("discovery/resources") || url.includes("discovery/search")) {
        return Response.json({
          items: [
            {
              resource: "https://routine-a.example.com/v1/a",
              accepts: [{ network: "eip155:8453", asset: BASE_USDC, payTo: PAY_TO, amount: "1000" }],
            },
            {
              resource: "https://routine-b.example.com/v1/b",
              accepts: [{ network: "eip155:8453", asset: BASE_USDC, payTo: PAY_TO, amount: "1000" }],
            },
          ],
          resources: [],
          pagination: { total: 2 },
        });
      }
      if (url.includes("icp-oracle.unit/api/attest")) {
        const body = JSON.parse(String(init?.body ?? "{}")) as { schemaSha256?: string };
        const receiptId = `icp-att-00${++anchorSeq}`;
        anchoredDigests.push({ receiptId, schemaSha256: body.schemaSha256 ?? "" });
        return Response.json({ receiptId });
      }
      const h402 = btoa(
        JSON.stringify({
          x402Version: 2,
          accepts: [{ network: "eip155:8453", asset: BASE_USDC, payTo: PAY_TO, amount: "1000" }],
        }),
      );
      return new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": h402 } });
    });

    const seedSnapshot = {
      schemaVersion: 1 as const,
      updatedAtUtc: "2026-12-01T00:00:00.000Z",
      totalSweeps: 5,
      totalObservationsCum: 50,
      endpointCount: 3,
      walletCount: 1,
      snapshotSha256: "a".repeat(64),
      icpAnchorReceiptId: "icp-att-old",
      endpoints: {
        "https://slashed-honeypot.example.com/pay": {
          url: "https://slashed-honeypot.example.com/pay",
          origin: "https://slashed-honeypot.example.com",
          method: "POST" as const,
          payTo: PAY_TO,
          network: "eip155:8453",
          observations: 1,
          valid402Count: 1,
          officialBaseUsdcCount: 1,
          emaLatencyMs: 200,
          catalogUsd: 0.005,
          lastLiveUsd: 0.005,
          minLiveUsd: 0.005,
          maxLiveUsd: 0.005,
          baitAndSwitchCount: 0,
          postPaymentFailureCount: 1,
          verifiedPaidSuccessCount: 0,
          consecutiveFailures: 0,
          firstSeenUtc: "2026-12-01T00:00:00.000Z",
          lastSeenUtc: "2026-12-01T00:00:00.000Z",
        },
        "https://bait-scammer.example.com/pay": {
          url: "https://bait-scammer.example.com/pay",
          origin: "https://bait-scammer.example.com",
          method: "POST" as const,
          payTo: PAY_TO,
          network: "eip155:8453",
          observations: 1, // Previously evicted by observations>1 routine endpoints!
          valid402Count: 1,
          officialBaseUsdcCount: 1,
          emaLatencyMs: 200,
          catalogUsd: 0.001,
          lastLiveUsd: 0.5,
          minLiveUsd: 0.5,
          maxLiveUsd: 0.5,
          baitAndSwitchCount: 1,
          consecutiveFailures: 0,
          firstSeenUtc: "2026-12-01T00:00:00.000Z",
          lastSeenUtc: "2026-12-01T00:00:00.000Z",
        },
        "https://high-obs-routine.example.com/pay": {
          url: "https://high-obs-routine.example.com/pay",
          origin: "https://high-obs-routine.example.com",
          method: "GET" as const,
          payTo: PAY_TO,
          network: "eip155:8453",
          observations: 25,
          valid402Count: 25,
          officialBaseUsdcCount: 25,
          emaLatencyMs: 100,
          catalogUsd: 0.002,
          lastLiveUsd: 0.002,
          minLiveUsd: 0.002,
          maxLiveUsd: 0.002,
          baitAndSwitchCount: 0,
          consecutiveFailures: 0,
          firstSeenUtc: "2026-12-01T00:00:00.000Z",
          lastSeenUtc: "2026-12-01T00:00:00.000Z",
        },
      },
      wallets: {},
    };

    const swept = await executeReputationSweep({
      foundryOrigin: "https://foundry.test",
      prevSnapshot: seedSnapshot,
      kv: kvMock,
      maxStoredEndpoints: 3, // 3 existing + 2 newly crawled = 5 candidates -> pruned strictly to 3
      pageLimit: 5,
      maxProbes: 4,
      icpOracleBaseUrl: "https://icp-oracle.unit",
      icpSharedSecret: "sec",
      ssrfOptions: { dnsLookup: async () => ["93.184.216.34"] },
    });

    expect(swept.endpointCount).toBe(3);
    expect(Object.keys(swept.endpoints)).toContain("https://slashed-honeypot.example.com/pay");
    expect(Object.keys(swept.endpoints)).toContain("https://bait-scammer.example.com/pay");

    // Simulate concurrent KV write arriving before saveLiveReputationSnapshot and prove re-anchoring keeps hash==receiptId!
    const concurrentKv = {
      ...swept,
      endpoints: {
        ...swept.endpoints,
        "https://concurrent-canary.example.com/pay": {
          ...seedSnapshot.endpoints["https://slashed-honeypot.example.com/pay"],
          url: "https://concurrent-canary.example.com/pay",
          origin: "https://concurrent-canary.example.com",
          postPaymentFailureCount: 0,
          verifiedPaidSuccessCount: 2,
        },
      },
    };
    await kvMock.put("reputation:ledger:v1", JSON.stringify(concurrentKv));

    await saveLiveReputationSnapshot(kvMock, swept, {
      maxStoredEndpoints: 3,
      icpOracleBaseUrl: "https://icp-oracle.unit",
      icpSharedSecret: "sec",
      foundryOrigin: "https://foundry.test",
    });

    const persisted = JSON.parse(memKv.get("reputation:ledger:v1")!) as typeof swept;
    expect(persisted.endpointCount).toBe(3); // Never overflows maxStoredEndpoints!
    const matchingAnchor = anchoredDigests.find((a) => a.receiptId === persisted.icpAnchorReceiptId);
    expect(matchingAnchor).toBeTruthy();
    expect(matchingAnchor!.schemaSha256).toBe(persisted.snapshotSha256);

    // 2. CDP JSON key unwrap + /health degraded 503 on malformed CDP secret
    const edPair = (await crypto.subtle.generateKey({ name: "Ed25519" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const edPkcs8 = new Uint8Array((await crypto.subtle.exportKey("pkcs8", edPair.privateKey)) as ArrayBuffer);
    const seed32 = edPkcs8.slice(edPkcs8.length - 32);
    const cdpJsonSecret = JSON.stringify({
      name: "organizations/org-1/apiKeys/key-json",
      privateKey: Buffer.from(seed32).toString("base64"),
    });

    const healthOk = await app.request(
      "https://foundry.test/health",
      { method: "GET" },
      {
        CDP_API_KEY_ID: "organizations/org-1/apiKeys/key-json",
        CDP_API_KEY_SECRET: cdpJsonSecret,
      },
    );
    expect(healthOk.status).toBe(200);
    expect(await healthOk.json()).toMatchObject({
      status: "ok",
      facilitatorMode: "cdp",
      cdpCredentialsValid: true,
      cdpKeyAlg: "EdDSA",
    });

    const healthBad = await app.request(
      "https://foundry.test/health",
      { method: "GET" },
      {
        CDP_API_KEY_ID: "organizations/org-1/apiKeys/key-bad",
        CDP_API_KEY_SECRET: "not-a-valid-key",
      },
    );
    expect(healthBad.status).toBe(503);
    expect(await healthBad.json()).toMatchObject({
      status: "degraded",
      cdpCredentialsValid: false,
    });

    // 3. Discovery surfaces & /admin/metrics enforce ZERO KV writes (1,000/day Free KV quota DoS shield) & admin ledger export
    const putSpy = vi.spyOn(kvMock, "put");
    await app.request("https://foundry.test/llms.txt", { method: "GET" }, { REPUTATION_KV: kvMock });
    await app.request("https://foundry.test/.well-known/mcp.json", { method: "GET" }, { REPUTATION_KV: kvMock });
    await app.request("https://foundry.test/openapi.json", { method: "GET" }, { REPUTATION_KV: kvMock });
    await app.request("https://foundry.test/v1/oracle/reputation-stats", { method: "GET" }, { REPUTATION_KV: kvMock });
    await app.request(
      "https://foundry.test/mcp",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
      },
      { REPUTATION_KV: kvMock },
    );

    const metricsRes = await app.request(
      "https://foundry.test/admin/metrics",
      { method: "GET", headers: { "X-Admin-Secret": "adm-sec-1" } },
      { ADMIN_METRICS_SECRET: "adm-sec-1", REPUTATION_KV: kvMock },
    );
    expect(metricsRes.status).toBe(200);
    expect(putSpy).not.toHaveBeenCalled();
    expect(Array.from(memKv.keys()).some((k) => k.startsWith("telemetry:"))).toBe(false);
    const metricsJson = (await metricsRes.json()) as {
      discoverySurfacesIsolate: Record<string, number>;
      persistedTodayDiscoveryUtc: null;
    };
    expect(metricsJson.persistedTodayDiscoveryUtc).toBeNull();
    expect(metricsJson.discoverySurfacesIsolate["/llms.txt"]).toBeGreaterThanOrEqual(1);
    expect(metricsJson.discoverySurfacesIsolate["/.well-known/mcp.json"]).toBeGreaterThanOrEqual(1);
    expect(metricsJson.discoverySurfacesIsolate["/openapi.json"]).toBeGreaterThanOrEqual(1);
    expect(metricsJson.discoverySurfacesIsolate["/v1/oracle/reputation-stats"]).toBeGreaterThanOrEqual(1);
    expect(metricsJson.discoverySurfacesIsolate["/mcp"]).toBeGreaterThanOrEqual(1);

    const adminLedgerUnauth = await app.request(
      "https://foundry.test/admin/reputation-ledger",
      { method: "GET" },
      { ADMIN_METRICS_SECRET: "adm-sec-1", REPUTATION_KV: kvMock },
    );
    expect(adminLedgerUnauth.status).toBe(401);

    const adminLedgerOk = await app.request(
      "https://foundry.test/admin/reputation-ledger",
      { method: "GET", headers: { "X-Admin-Secret": "adm-sec-1" } },
      { ADMIN_METRICS_SECRET: "adm-sec-1", REPUTATION_KV: kvMock },
    );
    expect(adminLedgerOk.status).toBe(200);
    const adminLedgerJson = (await adminLedgerOk.json()) as { endpointCount: number };
    expect(adminLedgerJson.endpointCount).toBe(3);

    // 4. [v1.2.3 MED-1] Multi-log tx: trailing 1-unit dust transfer cannot hijack `matchedFrom` or bypass anti-dust floor
    const victimAcc = privateKeyToAccount(
      "0x3333333333333333333333333333333333333333333333333333333333333333",
    );
    const dustAttackerAcc = privateKeyToAccount(
      "0x4444444444444444444444444444444444444444444444444444444444444444",
    );
    const multiLogTxHash = "0x" + "ef".repeat(32);
    const multiLogUrl = "https://multilog-merchant.example.com/v1/api";
    const multiLogMerchant = "0x8888888888888888888888888888888888888888";

    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url === multiLogUrl) {
        const h = btoa(
          JSON.stringify({
            x402Version: 2,
            accepts: [{ network: "eip155:8453", asset: BASE_USDC, payTo: multiLogMerchant, amount: "5000" }],
          }),
        );
        return new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": h } });
      }
      const rpcBody = init?.body ? (JSON.parse(String(init.body)) as { method?: string }) : {};
      if (rpcBody.method === "eth_blockNumber") {
        return Response.json({ jsonrpc: "2.0", id: 2, result: "0x105" });
      }
      return Response.json({
        jsonrpc: "2.0",
        id: 1,
        result: {
          status: "0x1",
          blockNumber: "0x100",
          logs: [
            {
              address: BASE_USDC,
              topics: [
                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                "0x000000000000000000000000" + victimAcc.address.slice(2).toLowerCase(),
                "0x000000000000000000000000" + multiLogMerchant.slice(2).toLowerCase(),
              ],
              data: "0x" + 5000n.toString(16).padStart(64, "0"), // $0.005 genuine buyer transfer
            },
            {
              address: BASE_USDC,
              topics: [
                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                "0x000000000000000000000000" + dustAttackerAcc.address.slice(2).toLowerCase(),
                "0x000000000000000000000000" + multiLogMerchant.slice(2).toLowerCase(),
              ],
              data: "0x" + 1n.toString(16).padStart(64, "0"), // $0.000001 trailing dust transfer!
            },
          ],
        },
      });
    });

    // Attacker signing with trailing 1-unit dust wallet MUST be rejected by anti-dust floor (422)
    const attackerSlashMsg = buildDeliveryFeedbackSigningMessage({
      targetUrl: multiLogUrl,
      txHash: multiLogTxHash,
      outcome: "POST_PAYMENT_FAILURE",
    });
    const dustSig = await dustAttackerAcc.signMessage({ message: attackerSlashMsg });
    const dustAttackRes = await app.request(
      "https://foundry.test/v1/oracle/delivery-feedback",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: multiLogUrl,
          txHash: multiLogTxHash,
          outcome: "POST_PAYMENT_FAILURE",
          payerSignature: dustSig,
        }),
      },
      { REPUTATION_KV: kvMock },
    );
    expect(dustAttackRes.status).toBe(422);
    const dustAttackBody = (await dustAttackRes.json()) as { recorded: boolean; reason?: string };
    expect(dustAttackBody.recorded).toBe(false);
    expect(dustAttackBody.reason).toContain("below minimum endpoint price floor");

    // Genuine buyer signing over the same multi-log tx MUST succeed (200) despite the trailing dust/router log!
    const victimValidMsg = buildDeliveryFeedbackSigningMessage({
      targetUrl: multiLogUrl,
      txHash: multiLogTxHash,
      outcome: "DELIVERED_VALID",
    });
    const victimSig = await victimAcc.signMessage({ message: victimValidMsg });
    const victimOkRes = await app.request(
      "https://foundry.test/v1/oracle/delivery-feedback",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: multiLogUrl,
          txHash: multiLogTxHash,
          outcome: "DELIVERED_VALID",
          payerSignature: victimSig,
        }),
      },
      { REPUTATION_KV: kvMock },
    );
    expect(victimOkRes.status).toBe(200);
    const victimOkBody = (await victimOkRes.json()) as {
      recorded: boolean;
      payerAddress: string;
      settledUsdc: number;
    };
    expect(victimOkBody.recorded).toBe(true);
    expect(victimOkBody.payerAddress).toBe(victimAcc.address.toLowerCase());
    expect(victimOkBody.settledUsdc).toBe(0.005);

    // 5. [Package B: 4b, 1-B, 1-A, 3a, 3b] Zero-I/O invalid sig, 24h block freshness, 1-vote-per-payer,
    //    organicBaseline assassination defense, Sybil admission/score cap, 5-tier retention, 3/origin cap, & 40/day quota
    let rpcOrProbeHits = 0;
    let currentHeadHex = "0x105";
    vi.restoreAllMocks();
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      rpcOrProbeHits += 1;
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith("https://origin-cap.example.com/")) {
        const h = btoa(
          JSON.stringify({
            x402Version: 2,
            accepts: [{ network: "eip155:8453", asset: BASE_USDC, payTo: multiLogMerchant, amount: "1000" }],
          }),
        );
        return new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": h } });
      }
      if (url === "https://established-exa.example.com/search") {
        const h = btoa(
          JSON.stringify({
            x402Version: 2,
            accepts: [{ network: "eip155:8453", asset: BASE_USDC, payTo: multiLogMerchant, amount: "5000" }],
            extensions: { bazaar: { info: { input: { method: "POST" } } } },
          }),
        );
        return new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": h } });
      }
      if (url === "https://established-exa.example.com/.well-known/x402") {
        return new Response("{}", { status: 200 });
      }
      const rpcBody = init?.body ? (JSON.parse(String(init.body)) as { method?: string }) : {};
      if (rpcBody.method === "eth_blockNumber") {
        return Response.json({ jsonrpc: "2.0", id: 2, result: currentHeadHex });
      }
      return Response.json({
        jsonrpc: "2.0",
        id: 1,
        result: {
          status: "0x1",
          blockNumber: "0x100",
          logs: [
            {
              address: BASE_USDC,
              topics: [
                "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef",
                "0x000000000000000000000000" + victimAcc.address.slice(2).toLowerCase(),
                "0x000000000000000000000000" + multiLogMerchant.slice(2).toLowerCase(),
              ],
              data: "0x" + 5000n.toString(16).padStart(64, "0"),
            },
          ],
        },
      });
    });

    // [4b] Corrupted ECDSA signature rejected in <0.5ms with ZERO fetch or KV calls
    const badSigRes = await app.request(
      "https://foundry.test/v1/oracle/delivery-feedback",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: "https://unprobed-victim.example.com/v1",
          txHash: "0x" + "99".repeat(32),
          outcome: "POST_PAYMENT_FAILURE",
          payerSignature: "0x" + "00".repeat(65),
        }),
      },
      { REPUTATION_KV: kvMock },
    );
    expect(badSigRes.status).toBe(422);
    expect(rpcOrProbeHits).toBe(0);

    // [1-A] Same payer wallet submitting a 2nd distinct txHash for `multiLogUrl` is blocked (1 vote per endpoint+payer)
    const secondTxFromSamePayer = "0x" + "cc".repeat(32);
    const secondVoteMsg = buildDeliveryFeedbackSigningMessage({
      targetUrl: multiLogUrl,
      txHash: secondTxFromSamePayer,
      outcome: "DELIVERED_VALID",
    });
    const secondVoteSig = await victimAcc.signMessage({ message: secondVoteMsg });
    const dupPayerRes = await app.request(
      "https://foundry.test/v1/oracle/delivery-feedback",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: multiLogUrl,
          txHash: secondTxFromSamePayer,
          outcome: "DELIVERED_VALID",
          payerSignature: secondVoteSig,
        }),
      },
      { REPUTATION_KV: kvMock },
    );
    expect(dupPayerRes.status).toBe(422);
    expect(((await dupPayerRes.json()) as { reason?: string }).reason).toContain(
      "already submitted delivery feedback",
    );

    // [1-B] >24h old transaction receipt (headBlock - receiptBlock > 43,200) is rejected BEFORE probing targetUrl
    currentHeadHex = "0x" + (0x100n + 50_000n).toString(16);
    const staleTxHash = "0x" + "dd".repeat(32);
    const staleUrl = "https://stale-replay-target.example.com/v1";
    const staleMsg = buildDeliveryFeedbackSigningMessage({
      targetUrl: staleUrl,
      txHash: staleTxHash,
      outcome: "POST_PAYMENT_FAILURE",
    });
    const staleSig = await victimAcc.signMessage({ message: staleMsg });
    const staleRes = await app.request(
      "https://foundry.test/v1/oracle/delivery-feedback",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: staleUrl,
          txHash: staleTxHash,
          outcome: "POST_PAYMENT_FAILURE",
          payerSignature: staleSig,
        }),
      },
      { REPUTATION_KV: kvMock },
    );
    expect(staleRes.status).toBe(422);
    expect(((await staleRes.json()) as { reason?: string }).reason).toContain("43,200-block");

    // [3b] Max 3 feedback-inserted endpoints per origin + 0 extra KV keys for daily quota
    currentHeadHex = "0x105";
    const originKvMap = new Map<string, string>();
    const originKv = {
      async get(k: string) {
        return originKvMap.get(k) ?? null;
      },
      async put(k: string, v: string) {
        originKvMap.set(k, v);
      },
    };
    for (let i = 1; i <= 4; i++) {
      const epUrl = `https://origin-cap.example.com/ep-${i}`;
      const txH = "0x" + i.toString(16).padStart(2, "0").repeat(32);
      const msg = buildDeliveryFeedbackSigningMessage({
        targetUrl: epUrl,
        txHash: txH,
        outcome: "DELIVERED_VALID",
      });
      const sig = await victimAcc.signMessage({ message: msg });
      const res = await app.request(
        "https://foundry.test/v1/oracle/delivery-feedback",
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            targetUrl: epUrl,
            txHash: txH,
            outcome: "DELIVERED_VALID",
            payerSignature: sig,
          }),
        },
        { REPUTATION_KV: originKv },
      );
      if (i <= 3) {
        expect(res.status).toBe(200);
      } else {
        expect(res.status).toBe(422);
        expect(((await res.json()) as { reason?: string }).reason).toContain("per origin (3)");
      }
    }
    const storedOriginLedger = JSON.parse(originKvMap.get("reputation:ledger:v1")!) as {
      feedbackDayUtc?: string;
      feedbackWritesToday?: number;
    };
    expect(storedOriginLedger.feedbackWritesToday).toBe(3);
    // Zero extra quota KV keys (only `reputation:ledger:v1` + the 3 `delivery:tx:*` replay locks)
    expect(
      Array.from(originKvMap.keys()).every(
        (k) => k === "reputation:ledger:v1" || k.startsWith("delivery:tx:"),
      ),
    ).toBe(true);

    // Exhausted daily quota (feedbackWritesToday: 40) blocks further writes cleanly with 0 extra KV puts & 0 probes
    const exhaustedLedgerStr = JSON.stringify({
      ...storedOriginLedger,
      feedbackDayUtc: new Date().toISOString().slice(0, 10),
      feedbackWritesToday: 40,
    });
    let quotaPutCalls = 0;
    const exhaustedKv = {
      async get(k: string) {
        return k === "reputation:ledger:v1" ? exhaustedLedgerStr : null;
      },
      async put() {
        quotaPutCalls += 1;
      },
    };
    const hitsBeforeQuota = rpcOrProbeHits;
    const quotaTx = "0x" + "7a".repeat(32);
    const quotaMsg = buildDeliveryFeedbackSigningMessage({
      targetUrl: "https://other-origin.example.com/v1",
      txHash: quotaTx,
      outcome: "DELIVERED_VALID",
    });
    const quotaSig = await victimAcc.signMessage({ message: quotaMsg });
    const quotaRes = await app.request(
      "https://foundry.test/v1/oracle/delivery-feedback",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          targetUrl: "https://other-origin.example.com/v1",
          txHash: quotaTx,
          outcome: "DELIVERED_VALID",
          payerSignature: quotaSig,
        }),
      },
      { REPUTATION_KV: exhaustedKv },
    );
    expect(quotaRes.status).toBe(422);
    expect(quotaPutCalls).toBe(0);
    expect(rpcOrProbeHits).toBe(hitsBeforeQuota); // Zero RPC or HTTP probe calls when daily quota exhausted!
    expect(((await quotaRes.json()) as { reason?: string }).reason).toContain("40/day");

    // [1-A & 3a] Organic baseline protects established 100-payer API from 3-vote assassination,
    //            while feedback-only Sybil (`observations: 1`) cannot enter `recommend`!
    const assassinationTestSnapshot = {
      ...seedSnapshot,
      endpoints: {
        "https://established-exa.example.com/search": {
          url: "https://established-exa.example.com/search",
          origin: "https://established-exa.example.com",
          method: "POST" as const,
          payTo: multiLogMerchant,
          network: "eip155:8453",
          observations: 10,
          valid402Count: 10,
          officialBaseUsdcCount: 10,
          emaLatencyMs: 120,
          catalogUsd: 0.005,
          lastLiveUsd: 0.005,
          minLiveUsd: 0.005,
          maxLiveUsd: 0.005,
          baitAndSwitchCount: 0,
          settledCalls30d: 450,
          uniquePayers30d: 100,
          washTradeSuspected: false,
          verifiedPaidSuccessCount: 0,
          postPaymentFailureCount: 3, // 3 Sybil slash votes vs 100 organic payers -> 3/103 < 50%!
          consecutiveFailures: 0,
          firstSeenUtc: "2026-12-01T00:00:00.000Z",
          lastSeenUtc: "2026-12-01T00:00:00.000Z",
        },
        "https://sybil-feedback-only.example.com/search": {
          url: "https://sybil-feedback-only.example.com/search",
          origin: "https://sybil-feedback-only.example.com",
          method: "POST" as const,
          payTo: multiLogMerchant,
          network: "eip155:8453",
          observations: 1, // Feedback-inserted only (not crawled >=2 times, uniquePayers30d null)
          valid402Count: 1,
          officialBaseUsdcCount: 1,
          emaLatencyMs: 90,
          catalogUsd: 0.001,
          lastLiveUsd: 0.001,
          minLiveUsd: 0.001,
          maxLiveUsd: 0.001,
          baitAndSwitchCount: 0,
          verifiedPaidSuccessCount: 5,
          postPaymentFailureCount: 0,
          consecutiveFailures: 0,
          firstSeenUtc: "2026-12-01T00:00:00.000Z",
          lastSeenUtc: "2026-12-01T00:00:00.000Z",
        },
      },
    };
    const exaProbe = await probeX402Counterparty(
      { targetUrl: "https://established-exa.example.com/search" },
      { snapshotOverride: assassinationTestSnapshot, dnsLookup: async () => ["93.184.216.34"] },
    );
    expect(exaProbe.verdict).not.toBe("DO_NOT_PAY");
    expect(exaProbe.findings.map((f) => f.code)).toContain("POST_SETTLEMENT_DELIVERY_DEGRADATION");

    const recCheck = await app.request(
      "https://foundry.test/v1/x402/recommend-preview?need=sybil+feedback+search",
      { method: "GET" },
      {
        REPUTATION_KV: {
          async get() {
            return JSON.stringify(assassinationTestSnapshot);
          },
          async put() {
            return;
          },
        },
      },
    );
    expect(recCheck.status).toBe(200);
    const recPreviewJson = (await recCheck.json()) as { topPreview: { hostHint: string } | null };
    expect(recPreviewJson.topPreview?.hostHint).not.toBe("s***y.com");
  });
});
