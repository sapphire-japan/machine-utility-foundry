import { describe, it, expect, vi, afterEach } from "vitest";
import { diffOpenApiContracts } from "../src/engines/openapiDiff.js";
import { probeX402Counterparty } from "../src/engines/x402Counterparty.js";
import { runEvmPreflightGuard } from "../src/engines/evmPreflight.js";
import { sha256TimingSafeEqual, assertSafePublicHttpsUrl } from "../src/security.js";
import { app } from "../src/index.js";

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Red-Team Audit Fixes (Security & Revenue Integrity)", () => {
  it("CRITICAL-1: blocks free bypass execution on POST /mcp and returns x402 routing instructions", async () => {
    const listRes = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as { result: { tools: unknown[] } };
    expect(listJson.result.tools.length).toBe(6);

    const callRes = await app.request("https://foundry.test/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "oracle_x402_counterparty",
          arguments: { targetUrl: "https://example.com" },
        },
      }),
    });
    expect(callRes.status).toBe(200);
    const callJson = (await callRes.json()) as {
      result: { isError: boolean; structuredContent: { paymentRequired: boolean; endpoint: string } };
    };
    expect(callJson.result.isError).toBe(true);
    expect(callJson.result.structuredContent.paymentRequired).toBe(true);
    expect(callJson.result.structuredContent.endpoint).toBe(
      "https://foundry.test/v1/oracle/x402-counterparty",
    );
  });

  it("CRITICAL-4: isolates budget-guard vaultId strictly by verified x402 payer address", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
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

    const res = await app.request(
      "/v1/state/budget-guard",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Test-Payer": "0xAbCdEf0123456789aBcDeF0123456789AbCdEf01",
        },
        body: JSON.stringify({
          vaultId: "shared-vault",
          agentId: "worker-1",
          nonce: "n-1",
          action: "pay",
          amountMicroUsd: 10000,
          budgetCapMicroUsd: 1000000,
        }),
      },
      {
        X402_ENABLED: "false",
        ICP_BUDGET_GUARD_BASE_URL: "https://bbbbb-bb.icp0.io",
        ICP_BUDGET_GUARD_SECRET: "sec",
      },
    );

    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      decision: string;
      payerNamespace: string;
      onChainProof: Record<string, unknown>;
    };
    expect(json.decision).toBe("ALLOW");
    expect(json.payerNamespace).toBe("0xabcdef0123456789abcdef0123456789abcdef01");
    // Raw canister URL is NOT exposed
    expect(JSON.stringify(json.onChainProof)).not.toContain("icp0.io");

    // Verify outbound payload to ICP used payer-prefixed vaultId
    const sentBody = JSON.parse(String(fetchSpy.mock.calls[0]?.[1]?.body)) as { vaultId: string };
    expect(sentBody.vaultId).toBe("0xabcdef0123456789abcdef0123456789abcdef01:shared-vault");
  });

  it("HIGH-2: blocks chunked payloads exceeding strict stream byte cap even without Content-Length", async () => {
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
    const res = await app.request(req, {}, { X402_ENABLED: "false" });
    expect(res.status).toBe(413);
  });

  it("HIGH-4: isolates ADMIN_METRICS_SECRET from ICP_ORACLE_SHARED_SECRET with SHA-256 constant-time check", async () => {
    expect(await sha256TimingSafeEqual("abc", "abc")).toBe(true);
    expect(await sha256TimingSafeEqual("abc", "abcd")).toBe(false);

    // Passing ICP_ORACLE_SHARED_SECRET must NOT unlock /admin/metrics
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
  });

  it("MEDIUM-1: fails closed with 503 when ICP canister is unconfigured & rejects empty compliance bundle with 400", async () => {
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

    const emptyBundle = await app.request(
      "/v1/attest/bundle",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ agentId: "a", artifactType: "t", payload: { ok: true }, policy: {} }),
      },
      { X402_ENABLED: "false", ICP_ORACLE_BASE_URL: "https://aaaaa-aa.icp0.io" },
    );
    expect(emptyBundle.status).toBe(400);
  });

  it("HIGH-1: hides raw ICP canister URL behind /v1/verify/:receiptId proxy with Cache-Control", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ receiptId: "icp-att-000001", verdict: "PASS" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    const res = await app.request(
      "https://foundry.test/v1/verify/icp-att-000001",
      {},
      { ICP_ORACLE_BASE_URL: "https://aaaaa-aa.icp0.io" },
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toContain("max-age=300");
    const json = (await res.json()) as { found: boolean; record: { receiptId: string } };
    expect(json.found).toBe(true);
    expect(json.record.receiptId).toBe("icp-att-000001");
  });

  it("returns HTTP 402 Payment Required with Bazaar metadata and Cache-Control on static discovery routes", async () => {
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

    const res = await app.request(
      "/v1/oracle/x402-counterparty",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({}),
      },
      {
        X402_ENABLED: "true",
        X402_NETWORK: "eip155:8453",
        X402_FACILITATOR_URL: "https://facilitator.example.test",
        EVM_PAY_TO: "0x1111111111111111111111111111111111111111",
      },
    );
    expect(res.status).toBe(402);
    expect(res.headers.get("payment-required")).toBeTruthy();

    const wk = await app.request("/.well-known/x402");
    expect(wk.status).toBe(200);
    expect(wk.headers.get("cache-control")).toContain("max-age=3600");
  });
});

describe("Killer Engines v1.0 (Local-Irreplaceable)", () => {
  it("Killer 1: probes x402 counterparty, verifies Base USDC, and blocks SSRF targets", async () => {
    expect(() => assertSafePublicHttpsUrl("http://127.0.0.1/admin")).toThrow();
    expect(() => assertSafePublicHttpsUrl("https://169.254.169.254/latest")).toThrow();
    expect(() => assertSafePublicHttpsUrl("https://gch3j-siaaa-aaaae-ahhnq-cai.raw.icp0.io")).toThrow();

    const headerPayload = btoa(
      JSON.stringify({
        x402Version: 2,
        accepts: [
          {
            scheme: "exact",
            network: "eip155:8453",
            asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
            payTo: "0xB097A39a9D396BEc8750Ad05e49B06355101c79b",
            amount: "10000",
          },
        ],
        extensions: { bazaar: { info: {} } },
      }),
    );

    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response("{}", { status: 402, headers: { "PAYMENT-REQUIRED": headerPayload } }),
      )
      .mockResolvedValueOnce(new Response("{}", { status: 200 }));

    const result = await probeX402Counterparty({
      targetUrl: "https://api.example.com/v1/tool",
      maxAcceptableUsd: 0.05,
    });
    expect(result.verdict).toBe("SAFE_TO_PAY");
    expect(result.trustScore).toBeGreaterThanOrEqual(90);
    expect(result.paymentTerms.isOfficialBaseUsdc).toBe(true);
    expect(result.hasWellKnownX402).toBe(true);
  });

  it("Killer 2: blocks unlimited ERC-20 approve, counterfeit USDC, and reverted Base eth_call simulations", async () => {
    // approve(0x222...222, uint256.max)
    const unlimitedApproveData =
      "0x095ea7b3" +
      "0000000000000000000000002222222222222222222222222222222222222222" +
      "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    vi.spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(
        new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "0x60806040" })),
      )
      .mockResolvedValueOnce(
        new Response(
          JSON.stringify({ jsonrpc: "2.0", id: 1, error: { message: "execution reverted: ERC20: transfer exceeds balance" } }),
        ),
      );

    const res = await runEvmPreflightGuard({
      from: "0x1111111111111111111111111111111111111111",
      to: "0x9999999999999999999999999999999999999999", // counterfeit USDC
      data: unlimitedApproveData,
      expectOfficialBaseUsdc: true,
    });

    expect(res.decision).toBe("DENY");
    const codes = res.findings.map((f) => f.code);
    expect(codes).toContain("UNLIMITED_ERC20_APPROVAL");
    expect(codes).toContain("COUNTERFEIT_USDC_CONTRACT");
    expect(codes).toContain("SIMULATION_REVERTED");
  });

  it("Upgraded OpenAPI Diff: resolves local $ref and allOf to catch breaking regressions inside components", () => {
    const diff = diffOpenApiContracts({
      previous: {
        components: {
          schemas: {
            BaseOrder: {
              type: "object",
              required: ["id"],
              properties: { id: { type: "string" } },
            },
            CreateOrder: {
              allOf: [
                { $ref: "#/components/schemas/BaseOrder" },
                {
                  type: "object",
                  properties: { tier: { type: "string", enum: ["free", "pro"] } },
                },
              ],
            },
          },
        },
        paths: {
          "/orders": {
            post: {
              requestBody: {
                content: {
                  "application/json": {
                    schema: { $ref: "#/components/schemas/CreateOrder" },
                  },
                },
              },
            },
          },
        },
      },
      current: {
        components: {
          schemas: {
            BaseOrder: {
              type: "object",
              required: ["id", "tenantId"],
              properties: { id: { type: "integer" }, tenantId: { type: "string" } },
            },
            CreateOrder: {
              allOf: [
                { $ref: "#/components/schemas/BaseOrder" },
                {
                  type: "object",
                  properties: { tier: { type: "string", enum: ["pro"] } },
                },
              ],
            },
          },
        },
        paths: {
          "/orders": {
            post: {
              requestBody: {
                content: {
                  "application/json": {
                    schema: { $ref: "#/components/schemas/CreateOrder" },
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
    expect(cats).toContain("SCHEMA_TYPE_CHANGED");
    expect(cats).toContain("REQUEST_FIELD_BECAME_REQUIRED");
    expect(cats).toContain("ENUM_VALUE_REMOVED");
  });

  it("Compliance Bundle anchors rulesCommitmentSha256 and returns proxied verifyUrl without exposing raw ICP URL", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ receiptId: "icp-att-000101", timestampNs: "1795937100000000000" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    const res = await app.request(
      "https://foundry.test/v1/attest/bundle",
      {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Test-Payer": "0x1111111111111111111111111111111111111111",
        },
        body: JSON.stringify({
          agentId: "treasury-bot",
          artifactType: "payout",
          action: "execute_payout",
          amountUsd: 40,
          payload: { batchId: "b-101" },
          schema: {
            type: "object",
            properties: { batchId: { type: "string" } },
            required: ["batchId"],
          },
          policy: { allowedActions: ["execute_payout"], maxAmountUsd: 100 },
        }),
      },
      {
        X402_ENABLED: "false",
        ICP_ORACLE_BASE_URL: "https://aaaaa-aa.icp0.io",
        ICP_ORACLE_SHARED_SECRET: "icp-sec",
      },
    );

    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      allPassed: boolean;
      rulesCommitmentSha256: string;
      attestation: { onChainProof: { verifyUrl: string } };
    };
    expect(json.allPassed).toBe(true);
    expect(json.rulesCommitmentSha256).toHaveLength(64);
    expect(json.attestation.onChainProof.verifyUrl).toBe(
      "https://foundry.test/v1/verify/icp-att-000101",
    );
    expect(JSON.stringify(json)).not.toContain("icp0.io");

    // Verify rulesCommitmentSha256 was sent to ICP canister as schemaSha256
    const sent = JSON.parse(String(fetchSpy.mock.calls[0]?.[1]?.body)) as { schemaSha256: string };
    expect(sent.schemaSha256).toBe(json.rulesCommitmentSha256);
  });
});
