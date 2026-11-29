import { describe, it, expect, vi, afterEach } from "vitest";
import { diffOpenApiContracts } from "../src/engines/openapiDiff.js";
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
    const listJson = (await listRes.json()) as { result: { tools: unknown[] } };
    expect(listJson.result.tools.length).toBe(6);

    // Unpaid MCP tools/call -> strictly blocked with routing metadata
    const unpaidCall = await app.request("https://foundry.test/mcp", {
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
    });
    expect(unpaidCall.status).toBe(200);
    const unpaidJson = (await unpaidCall.json()) as {
      result: { isError: boolean; structuredContent: { paymentRequired: boolean; mcpDirectPaymentSupported: boolean } };
    };
    expect(unpaidJson.result.isError).toBe(true);
    expect(unpaidJson.result.structuredContent.paymentRequired).toBe(true);
    expect(unpaidJson.result.structuredContent.mcpDirectPaymentSupported).toBe(true);

    // Paid MCP tools/call -> bridges directly through /v1/diff/breaking-openapi after facilitator settle
    const payHdr = makeX402PaymentHeader({
      from: PAYER_ALICE,
      nonce: "0x01",
      amount: "20000",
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
      amount: "10000",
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
    expect(() => assertSafePublicHttpsUrl("https://gch3j-siaaa-aaaae-ahhnq-cai.raw.icp0.io")).toThrow();
    expect(() => assertSafePublicHttpsUrl("https://gch3j-siaaa-aaaae-ahhnq-cai.icp0.io")).toThrow();
    expect(() => assertSafePublicHttpsUrl("https://gch3j-siaaa-aaaae-ahhnq-cai.ic0.app")).toThrow();
    expect(() => assertSafePublicHttpsUrl("https://ai-agent-attestation-oracle-d25.caffeine.xyz")).toThrow();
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
});
