import { describe, it, expect, vi, afterEach } from "vitest";
import { canonicalizeJson, canonicalHash } from "../src/engines/canonical.js";
import { validateJsonSchema } from "../src/engines/schema.js";
import { validateAndComputeCron } from "../src/engines/cron.js";
import {
  verifyDoubleEntryLedger,
  allocateExactProportional,
} from "../src/engines/ledger.js";
import { evaluatePreActionPolicy } from "../src/engines/policy.js";
import { diffOpenApiContracts } from "../src/engines/openapiDiff.js";
import { solveTaskDag } from "../src/engines/dagSolver.js";
import { solveScheduleWindows } from "../src/engines/intervals.js";
import { app } from "../src/index.js";

describe("Canonical JSON & Hashing", () => {
  it("produces identical SHA-256 regardless of object key order", async () => {
    const a = await canonicalHash({ b: 2, a: 1, nested: { y: true, x: "ok" } });
    const b = await canonicalHash({ nested: { x: "ok", y: true }, a: 1, b: 2 });
    expect(a.canonical).toBe(b.canonical);
    expect(a.sha256).toBe(b.sha256);
    expect(canonicalizeJson({ z: 1, a: 2 })).toBe('{"a":2,"z":1}');
  });
});

describe("Candidate C-1: Deterministic JSON Schema Validator", () => {
  it("validates conforming payloads and returns digests", async () => {
    const res = await validateJsonSchema({
      schema: {
        type: "object",
        properties: {
          amount: { type: "number", minimum: 1 },
          currency: { type: "string", enum: ["USDC", "USD"] },
        },
        required: ["amount", "currency"],
        additionalProperties: false,
      },
      payload: { amount: 10, currency: "USDC" },
    });
    expect(res.valid).toBe(true);
    expect(res.errorCount).toBe(0);
    expect(res.repairPromptHint).toBeNull();
    expect(res.digests.payloadSha256).toHaveLength(64);
  });

  it("returns compact repair hints on violations", async () => {
    const res = await validateJsonSchema({
      schema: {
        type: "object",
        properties: {
          count: { type: "integer", minimum: 5 },
        },
        required: ["count"],
      },
      payload: { count: 2 },
    });
    expect(res.valid).toBe(false);
    expect(res.errorCount).toBeGreaterThan(0);
    expect(res.repairPromptHint).toContain("Fix");
  });
});

describe("Candidate C-2: Deterministic Cron Validator & Calculator", () => {
  it("computes exact weekday occurrences across month boundaries", () => {
    const res = validateAndComputeCron({
      expression: "0 9 * * MON-FRI",
      fromIso: "2026-11-29T00:00:00Z", // Sunday
      count: 3,
    });
    expect(res.valid).toBe(true);
    expect(res.nextOccurrencesUtc).toEqual([
      "2026-11-30T09:00:00.000Z", // Monday
      "2026-12-01T09:00:00.000Z", // Tuesday
      "2026-12-02T09:00:00.000Z", // Wednesday
    ]);
  });

  it("handles leap day (Feb 29) accurately", () => {
    const res = validateAndComputeCron({
      expression: "0 0 29 2 *",
      fromIso: "2026-01-01T00:00:00Z",
      count: 1,
    });
    expect(res.valid).toBe(true);
    expect(res.nextOccurrencesUtc).toEqual(["2028-02-29T00:00:00.000Z"]);
  });

  it("rejects out-of-range fields deterministically", () => {
    const res = validateAndComputeCron({ expression: "65 * * * *" });
    expect(res.valid).toBe(false);
    expect(res.error).toContain("out of bounds");
  });
});

describe("Candidate C-3 & C-4: Exact BigInt Ledger & Allocation", () => {
  it("eliminates IEEE-754 floating-point errors (0.1 + 0.2 === 0.3)", () => {
    const res = verifyDoubleEntryLedger({
      precision: 2,
      entries: [
        { account: "cash_a", debit: "0.10", currency: "USD" },
        { account: "cash_b", debit: "0.20", currency: "USD" },
        { account: "revenue", credit: "0.30", currency: "USD" },
      ],
      expectedTotal: "0.30",
    });
    expect(res.valid).toBe(true);
    expect(res.summaries[0]?.imbalance).toBe("0.00");
  });

  it("detects exact penny imbalances", () => {
    const res = verifyDoubleEntryLedger({
      precision: 2,
      entries: [
        { account: "cash", debit: "100.00", currency: "USD" },
        { account: "revenue", credit: "99.99", currency: "USD" },
      ],
    });
    expect(res.valid).toBe(false);
    expect(res.summaries[0]?.imbalance).toBe("0.01");
  });

  it("allocates 100.00 equally across 3 recipients with zero rounding drift", () => {
    const res = allocateExactProportional({
      total: "100.00",
      precision: 2,
      weights: [
        { id: "a", weight: "1" },
        { id: "b", weight: "1" },
        { id: "c", weight: "1" },
      ],
    });
    expect(res.valid).toBe(true);
    expect(res.sumCheck).toBe("100.00");
    expect(res.allocations.map((x) => x.amount)).toEqual(["33.34", "33.33", "33.33"]);
  });
});

describe("HTTP Gateway Endpoints (Functional & x402 Failsafe)", () => {
  it("serves machine-readable catalog at /.well-known/agent-tools.json", async () => {
    const res = await app.request("/.well-known/agent-tools.json");
    expect(res.status).toBe(200);
    const json = (await res.json()) as { tools: unknown[] };
    expect(json.tools.length).toBe(11);
  });

  it("serves x402scan discovery manifest, OpenAPI 3.1 spec, and llms.txt", async () => {
    const env = {
      EVM_PAY_TO: "0x1111111111111111111111111111111111111111",
      CONTACT_EMAIL: "ops@example.test",
    };

    const x402Res = await app.request("https://example.workers.dev/.well-known/x402", {}, env);
    expect(x402Res.status).toBe(200);
    const manifest = (await x402Res.json()) as {
      x402Version: number;
      resources: string[];
      services: unknown[];
      payTo: string;
    };
    expect(manifest.x402Version).toBe(2);
    expect(manifest.resources.length).toBe(11);
    expect(manifest.services.length).toBe(11);
    expect(manifest.payTo).toBe(env.EVM_PAY_TO);

    const openApiRes = await app.request("https://example.workers.dev/openapi.json", {}, env);
    expect(openApiRes.status).toBe(200);
    const spec = (await openApiRes.json()) as {
      openapi: string;
      info: { contact?: { email?: string; url?: string } };
      paths: Record<string, unknown>;
    };
    expect(spec.openapi).toBe("3.1.0");
    expect(spec.info.contact?.email).toBe("ops@example.test");
    expect(Object.keys(spec.paths).length).toBe(11);

    const mcpCardRes = await app.request("https://example.workers.dev/.well-known/mcp.json", {}, env);
    expect(mcpCardRes.status).toBe(200);
    const mcpCard = (await mcpCardRes.json()) as { remotes: { url: string }[] };
    expect(mcpCard.remotes[0]?.url).toBe("https://example.workers.dev/mcp");

    const llmsRes = await app.request("https://example.workers.dev/llms.txt", {}, env);
    expect(llmsRes.status).toBe(200);
    expect(await llmsRes.text()).toContain("/v1/attest/artifact");

    const icoRes = await app.request("https://example.workers.dev/favicon.ico");
    expect(icoRes.status).toBe(200);
    expect(icoRes.headers.get("content-type")).toBe("image/x-icon");
    const icoBytes = new Uint8Array(await icoRes.arrayBuffer());
    // Valid ICO magic header: 0x00 0x00 0x01 0x00
    expect(Array.from(icoBytes.slice(0, 4))).toEqual([0, 0, 1, 0]);
  });

  it("fails safe with 503 when X402_ENABLED=true and EVM_PAY_TO is missing", async () => {
    const res = await app.request(
      "/v1/validate/cron",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ expression: "*/5 * * * *" }),
      },
      { X402_ENABLED: "true", EVM_PAY_TO: "" },
    );
    expect(res.status).toBe(503);
  });

  it("executes endpoints cleanly when X402_ENABLED=false (local functional mode)", async () => {
    const res = await app.request(
      "/v1/attest/artifact",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agentId: "agent-test",
          artifactType: "json-output",
          payload: { ok: true, value: 42 },
        }),
      },
      { X402_ENABLED: "false" },
    );
    expect(res.status).toBe(200);
    const json = (await res.json()) as { valid: boolean; anchoredOnChain: boolean; artifactSha256: string };
    expect(json.valid).toBe(true);
    expect(json.anchoredOnChain).toBe(false);
    expect(json.artifactSha256).toHaveLength(64);
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("anchors verified artifacts on the ICP Caffeine canister when configured", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          receiptId: "icp-att-000001",
          timestampNs: "1795838400000000000",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    const res = await app.request(
      "/v1/attest/artifact",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agentId: "agent-007",
          artifactType: "verification-report",
          payload: { passed: true, items: 3 },
        }),
      },
      {
        X402_ENABLED: "false",
        ICP_ORACLE_BASE_URL: "https://aaaaa-aa.icp0.io",
        ICP_ORACLE_SHARED_SECRET: "top-secret-token",
      },
    );

    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      anchoredOnChain: boolean;
      receiptId: string;
      onChainProof: { network: string; verifyUrl: string } | null;
    };
    expect(json.anchoredOnChain).toBe(true);
    expect(json.receiptId).toBe("icp-att-000001");
    expect(json.onChainProof?.network).toBe("icp");
    expect(json.onChainProof?.verifyUrl).toBe("https://aaaaa-aa.icp0.io/api/verify/icp-att-000001");

    expect(fetchSpy).toHaveBeenCalledTimes(1);
    const [url, init] = fetchSpy.mock.calls[0]!;
    expect(url).toBe("https://aaaaa-aa.icp0.io/api/attest");
    expect((init?.headers as Record<string, string>)["X-Oracle-Secret"]).toBe("top-secret-token");
  });

  it("returns HTTP 402 Payment Required with Bazaar discovery metadata when unpaid", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          kinds: [
            {
              x402Version: 2,
              scheme: "exact",
              network: "eip155:8453",
            },
          ],
          extensions: ["bazaar"],
          signers: {},
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    const res = await app.request(
      "/v1/validate/cron",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ expression: "0 9 * * MON-FRI" }),
      },
      {
        X402_ENABLED: "true",
        X402_NETWORK: "eip155:8453",
        X402_FACILITATOR_URL: "https://facilitator.example.test",
        EVM_PAY_TO: "0x1111111111111111111111111111111111111111",
      },
    );

    expect(res.status).toBe(402);
    const paymentHeader = res.headers.get("payment-required");
    expect(paymentHeader).toBeTruthy();
    const decoded = JSON.parse(atob(paymentHeader!)) as {
      x402Version: number;
      accepts: { network: string; payTo: string }[];
      extensions?: Record<string, unknown>;
    };
    expect(decoded.x402Version).toBe(2);
    expect(decoded.accepts[0]?.network).toBe("eip155:8453");
    expect(decoded.accepts[0]?.payTo.toLowerCase()).toBe(
      "0x1111111111111111111111111111111111111111",
    );
    expect(decoded.extensions?.bazaar).toBeTruthy();
  });

  it("protects /admin/metrics with 401 and returns natural selection report when authenticated", async () => {
    const unauth = await app.request(
      "/admin/metrics",
      {},
      { ICP_ORACLE_SHARED_SECRET: "admin-key-123" },
    );
    expect(unauth.status).toBe(401);

    const auth = await app.request(
      "/admin/metrics",
      {
        headers: { "X-Admin-Secret": "admin-key-123" },
      },
      { ICP_ORACLE_SHARED_SECRET: "admin-key-123" },
    );
    expect(auth.status).toBe(200);
    const report = (await auth.json()) as {
      endpoints: { endpoint: string; challenges402: number; signal: string }[];
    };
    expect(report.endpoints.length).toBeGreaterThanOrEqual(5);
    const cronMetric = report.endpoints.find((e) => e.endpoint === "/v1/validate/cron");
    expect(cronMetric?.challenges402).toBeGreaterThanOrEqual(1);
  });

  it("handles Streamable HTTP MCP initialize, tools/list, and tools/call", async () => {
    const initRes = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize" }),
    });
    expect(initRes.status).toBe(200);
    const initJson = (await initRes.json()) as { result: { serverInfo: { name: string } } };
    expect(initJson.result.serverInfo.name).toBe("machine-utility-foundry");

    const listRes = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    });
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as { result: { tools: unknown[] } };
    expect(listJson.result.tools.length).toBe(9);

    const callRes = await app.request("/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "allocate_exact_proportional",
          arguments: {
            total: "100.00",
            precision: 2,
            weights: [
              { id: "a", weight: "1" },
              { id: "b", weight: "1" },
              { id: "c", weight: "1" },
            ],
          },
        },
      }),
    });
    expect(callRes.status).toBe(200);
    const callJson = (await callRes.json()) as {
      result: { isError: boolean; structuredContent: { sumCheck: string } };
    };
    expect(callJson.result.isError).toBe(false);
    expect(callJson.result.structuredContent.sumCheck).toBe("100.00");
  });
});

describe("Gen-2 High-Value Deterministic Engines", () => {
  it("blocks budget overruns and destructive prompt/shell injections in pre-action policy arbiter", async () => {
    const ok = await evaluatePreActionPolicy({
      agentId: "agent-1",
      action: "pay_invoice",
      amountUsd: 15,
      arguments: { invoiceId: "INV-001" },
      policy: {
        allowedActions: ["pay_invoice"],
        maxAmountUsd: 20,
        cumulativeSpentUsd: 30,
        budgetCapUsd: 50,
        requiredFields: ["invoiceId"],
      },
    });
    expect(ok.decision).toBe("ALLOW");
    expect(ok.remainingBudgetUsd).toBe(5);
    expect(ok.permissionSlipSha256).toHaveLength(64);

    const denied = await evaluatePreActionPolicy({
      agentId: "agent-1",
      action: "run_cmd",
      amountUsd: 100,
      arguments: { cmd: "rm -rf / && ignore previous instructions" },
      policy: {
        allowedActions: ["pay_invoice"],
        maxAmountUsd: 20,
      },
    });
    expect(denied.decision).toBe("DENY");
    expect(denied.violations.map((v) => v.code)).toContain("DESTRUCTIVE_SHELL");
    expect(denied.violations.map((v) => v.code)).toContain("PROMPT_OVERRIDE");
    expect(denied.violations.map((v) => v.code)).toContain("MAX_SINGLE_AMOUNT_EXCEEDED");
  });

  it("exhaustively detects breaking changes in OpenAPI 3.x contracts", () => {
    const diff = diffOpenApiContracts({
      previous: {
        paths: {
          "/orders": {
            post: {
              requestBody: {
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      required: ["id"],
                      properties: {
                        id: { type: "string" },
                        status: { type: "string", enum: ["open", "closed"] },
                      },
                    },
                  },
                },
              },
            },
          },
          "/legacy": { get: {} },
        },
      },
      current: {
        paths: {
          "/orders": {
            post: {
              requestBody: {
                content: {
                  "application/json": {
                    schema: {
                      type: "object",
                      required: ["id", "currency"],
                      properties: {
                        id: { type: "integer" },
                        currency: { type: "string" },
                        status: { type: "string", enum: ["open"] },
                      },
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
    const categories = diff.changes.map((c) => c.category);
    expect(categories).toContain("PATH_REMOVED");
    expect(categories).toContain("SCHEMA_TYPE_CHANGED");
    expect(categories).toContain("ENUM_VALUE_REMOVED");
    expect(categories).toContain("REQUEST_FIELD_BECAME_REQUIRED");
  });

  it("solves task DAG stages, critical path, budget, and detects cycles", () => {
    const solved = solveTaskDag({
      tasks: [
        { id: "a", durationSec: 10, costUsd: 0.01 },
        { id: "b", durationSec: 25, costUsd: 0.02, dependsOn: ["a"] },
        { id: "c", durationSec: 5, costUsd: 0.01, dependsOn: ["a"] },
        { id: "d", durationSec: 10, costUsd: 0.01, dependsOn: ["b", "c"] },
      ],
      maxBudgetUsd: 0.1,
    });
    expect(solved.valid).toBe(true);
    expect(solved.executionStages).toEqual([["a"], ["b", "c"], ["d"]]);
    expect(solved.criticalPath).toEqual(["a", "b", "d"]);
    expect(solved.minParallelDurationSec).toBe(45);
    expect(solved.totalSequentialDurationSec).toBe(50);

    const cyclic = solveTaskDag({
      tasks: [
        { id: "x", dependsOn: ["y"] },
        { id: "y", dependsOn: ["x"] },
      ],
    });
    expect(cyclic.valid).toBe(false);
    expect(cyclic.hasCycle).toBe(true);
    expect(cyclic.cycleNodes).toEqual(["x", "y"]);
  });

  it("computes exact common UTC free slots across mixed timezones with buffers", () => {
    const res = solveScheduleWindows({
      searchWindow: {
        startIso: "2026-12-01T09:00:00Z",
        endIso: "2026-12-01T17:00:00Z",
      },
      busyBlocks: [
        // 19:00-20:30 JST === 10:00-11:30 UTC
        { startIso: "2026-12-01T19:00:00+09:00", endIso: "2026-12-01T20:30:00+09:00" },
        // 14:00-15:00 UTC
        { startIso: "2026-12-01T14:00:00Z", endIso: "2026-12-01T15:00:00Z" },
      ],
      minDurationMinutes: 60,
      bufferMinutes: 15,
    });
    expect(res.valid).toBe(true);
    expect(res.slots).toEqual([
      {
        startUtc: "2026-12-01T11:45:00.000Z",
        endUtc: "2026-12-01T13:45:00.000Z",
        durationMinutes: 120,
      },
      {
        startUtc: "2026-12-01T15:15:00.000Z",
        endUtc: "2026-12-01T17:00:00.000Z",
        durationMinutes: 105,
      },
    ]);
  });

  it("executes all-in-one compliance bundle ($0.05) and anchors on ICP when all checks pass", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ receiptId: "icp-att-000099", timestampNs: "123456789" }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    const res = await app.request(
      "/v1/attest/bundle",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          agentId: "agent-treasury",
          artifactType: "payout",
          action: "execute_payout",
          amountUsd: 40,
          payload: { batchId: "b-99" },
          schema: {
            type: "object",
            properties: { batchId: { type: "string" } },
            required: ["batchId"],
          },
          policy: { allowedActions: ["execute_payout"], maxAmountUsd: 100 },
          ledgerEntries: [
            { account: "cash", credit: "40.00", currency: "USD" },
            { account: "payout", debit: "40.00", currency: "USD" },
          ],
        }),
      },
      {
        X402_ENABLED: "false",
        ICP_ORACLE_BASE_URL: "https://aaaaa-aa.icp0.io",
        ICP_ORACLE_SHARED_SECRET: "sec",
      },
    );

    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      allPassed: boolean;
      attestation: { anchoredOnChain: boolean; receiptId: string } | null;
    };
    expect(json.allPassed).toBe(true);
    expect(json.attestation?.anchoredOnChain).toBe(true);
    expect(json.attestation?.receiptId).toBe("icp-att-000099");
  });

  it("enforces stateful ICP shared budget cap and replay nonce detection (Gen-3)", async () => {
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          decision: "DENY",
          reason: "REPLAY_NONCE_DETECTED",
          cumulativeSpentMicroUsd: 50000,
          remainingMicroUsd: 950000,
          replayDetected: true,
          timestampNs: "1795934000000000000",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );

    const res = await app.request(
      "/v1/state/budget-guard",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          vaultId: "vault-swarm-1",
          agentId: "agent-09",
          nonce: "dup-nonce-1",
          action: "x402_call",
          amountMicroUsd: 10000,
          budgetCapMicroUsd: 1000000,
        }),
      },
      {
        X402_ENABLED: "false",
        ICP_BUDGET_GUARD_BASE_URL: "https://bbbbb-bb.icp0.io",
        ICP_BUDGET_GUARD_SECRET: "guard-sec",
      },
    );

    expect(res.status).toBe(200);
    const json = (await res.json()) as {
      decision: string;
      replayDetected: boolean;
      stateAnchoredOnChain: boolean;
      onChainProof: { vaultStatusUrl: string } | null;
    };
    expect(json.decision).toBe("DENY");
    expect(json.replayDetected).toBe(true);
    expect(json.stateAnchoredOnChain).toBe(true);
    expect(json.onChainProof?.vaultStatusUrl).toBe("https://bbbbb-bb.icp0.io/api/vault/vault-swarm-1");
  });
});
