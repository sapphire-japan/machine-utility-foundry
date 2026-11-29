import { Hono } from "hono";
import { cors } from "hono/cors";
import { paymentMiddleware, x402ResourceServer } from "@x402/hono";
import { HTTPFacilitatorClient } from "@x402/core/server";
import { ExactEvmScheme } from "@x402/evm/exact/server";
import {
  bazaarResourceServerExtension,
  declareDiscoveryExtension,
} from "@x402/extensions/bazaar";
import type { Network } from "@x402/core/types";
import {
  buildX402Manifest,
  buildOpenApiSpec,
  buildLlmsTxt,
  buildMcpServerCard,
} from "./discovery.js";
import { getFaviconIcoBytes, FAVICON_SVG } from "./favicon.js";
import {
  NaturalSelectionMeter,
  parseUsdPrice,
  constantTimeEqual,
} from "./telemetry.js";
import { handleMcpRequest, type JsonRpcRequest } from "./mcp.js";
import {
  validateJsonSchema,
  type SchemaValidationRequest,
} from "./engines/schema.js";
import {
  validateAndComputeCron,
  type CronValidationRequest,
} from "./engines/cron.js";
import {
  verifyDoubleEntryLedger,
  allocateExactProportional,
  type LedgerVerifyRequest,
  type AllocationRequest,
} from "./engines/ledger.js";
import {
  attestArtifact,
  type AttestArtifactRequest,
} from "./engines/icpBridge.js";
import {
  evaluatePreActionPolicy,
  type PolicyCheckRequest,
} from "./engines/policy.js";
import {
  diffOpenApiContracts,
  type OpenApiDiffRequest,
} from "./engines/openapiDiff.js";
import {
  solveTaskDag,
  type DagSolveRequest,
} from "./engines/dagSolver.js";
import {
  solveScheduleWindows,
  type ScheduleWindowsRequest,
} from "./engines/intervals.js";
import {
  runComplianceAttestBundle,
  type BundleAttestRequest,
} from "./engines/bundleAttest.js";
import {
  enforceStatefulBudgetGuard,
  type BudgetGuardRequest,
} from "./engines/budgetGuard.js";

export interface Bindings {
  EVM_PAY_TO?: string;
  X402_NETWORK?: string;
  X402_FACILITATOR_URL?: string;
  X402_ENABLED?: string;
  PRICE_VALIDATE_SCHEMA?: string;
  PRICE_VALIDATE_CRON?: string;
  PRICE_VALIDATE_LEDGER?: string;
  PRICE_ATTEST_ARTIFACT?: string;
  PRICE_GUARD_POLICY?: string;
  PRICE_DIFF_OPENAPI?: string;
  PRICE_SOLVE_DAG?: string;
  PRICE_SOLVE_SCHEDULE?: string;
  PRICE_ATTEST_BUNDLE?: string;
  PRICE_BUDGET_GUARD?: string;
  ICP_ORACLE_BASE_URL?: string;
  ICP_ORACLE_SHARED_SECRET?: string;
  ICP_BUDGET_GUARD_BASE_URL?: string;
  ICP_BUDGET_GUARD_SECRET?: string;
  CONTACT_EMAIL?: string;
}

const MAX_BODY_BYTES = 512 * 1024; // 512 KB hard cap against payload DoS
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

function isValidEvmAddress(addr?: string): addr is `0x${string}` {
  return (
    typeof addr === "string" &&
    /^0x[a-fA-F0-9]{40}$/.test(addr) &&
    addr.toLowerCase() !== ZERO_ADDRESS
  );
}

function getPrices(env?: Bindings) {
  return {
    schema: env?.PRICE_VALIDATE_SCHEMA || "$0.005",
    cron: env?.PRICE_VALIDATE_CRON || "$0.002",
    ledger: env?.PRICE_VALIDATE_LEDGER || "$0.005",
    attest: env?.PRICE_ATTEST_ARTIFACT || "$0.01",
    guardPolicy: env?.PRICE_GUARD_POLICY || "$0.01",
    diffOpenApi: env?.PRICE_DIFF_OPENAPI || "$0.02",
    solveDag: env?.PRICE_SOLVE_DAG || "$0.02",
    solveSchedule: env?.PRICE_SOLVE_SCHEDULE || "$0.01",
    attestBundle: env?.PRICE_ATTEST_BUNDLE || "$0.05",
    budgetGuard: env?.PRICE_BUDGET_GUARD || "$0.015",
  };
}

function buildApp() {
  const app = new Hono<{ Bindings: Bindings }>();
  const meter = new NaturalSelectionMeter();

  app.use(
    "*",
    cors({
      origin: "*",
      allowMethods: ["GET", "POST", "OPTIONS"],
      allowHeaders: [
        "Content-Type",
        "PAYMENT-SIGNATURE",
        "X-PAYMENT",
        "X-Admin-Secret",
        "Authorization",
      ],
      exposeHeaders: ["PAYMENT-REQUIRED", "PAYMENT-RESPONSE"],
    }),
  );

  // Natural selection metering across all /v1/* endpoints
  app.use("/v1/*", async (c, next) => {
    const startMs = Date.now();
    await next();
    const path = new URL(c.req.url).pathname;
    const p = getPrices(c.env);
    const priceMap: Record<string, string> = {
      "/v1/validate/schema": p.schema,
      "/v1/validate/cron": p.cron,
      "/v1/validate/ledger": p.ledger,
      "/v1/allocate/proportional": p.ledger,
      "/v1/attest/artifact": p.attest,
      "/v1/guard/policy": p.guardPolicy,
      "/v1/diff/breaking-openapi": p.diffOpenApi,
      "/v1/solve/constraints": p.solveDag,
      "/v1/solve/schedule-windows": p.solveSchedule,
      "/v1/attest/bundle": p.attestBundle,
      "/v1/state/budget-guard": p.budgetGuard,
    };
    meter.record({
      endpoint: path,
      status: c.res.status,
      unitPriceUsd: parseUsdPrice(priceMap[path] ?? "$0"),
      latencyMs: Date.now() - startMs,
      userAgent: c.req.header("user-agent"),
      x402Enabled: (c.env?.X402_ENABLED ?? "true").toLowerCase() !== "false",
    });
  });

  // Hard cap on request body size across all POST endpoints
  app.use("/v1/*", async (c, next) => {
    const contentLength = Number(c.req.header("content-length") ?? "0");
    if (contentLength > MAX_BODY_BYTES) {
      return c.json({ error: "Payload too large", maxBytes: MAX_BODY_BYTES }, 413);
    }
    await next();
  });

  // Dynamic x402 payment middleware for all 10 paid routes
  let cachedServerKey = "";
  let cachedMiddleware: ReturnType<typeof paymentMiddleware> | null = null;

  app.use("/v1/*", async (c, next) => {
    const enabled = (c.env?.X402_ENABLED ?? "true").toLowerCase() !== "false";
    if (!enabled) {
      await next();
      return;
    }

    const payTo = c.env?.EVM_PAY_TO;
    if (!isValidEvmAddress(payTo)) {
      return c.json(
        {
          error:
            "Server payment address (EVM_PAY_TO) is not configured with a valid non-zero Base address.",
        },
        503,
      );
    }

    const network = (c.env?.X402_NETWORK || "eip155:8453") as Network;
    const facilitatorUrl =
      c.env?.X402_FACILITATOR_URL || "https://facilitator.payai.network";
    const p = getPrices(c.env);

    const cacheKey = [
      payTo,
      network,
      facilitatorUrl,
      p.schema,
      p.cron,
      p.ledger,
      p.attest,
      p.guardPolicy,
      p.diffOpenApi,
      p.solveDag,
      p.solveSchedule,
      p.attestBundle,
      p.budgetGuard,
    ].join("|");

    if (!cachedMiddleware || cachedServerKey !== cacheKey) {
      const facilitatorClient = new HTTPFacilitatorClient({ url: facilitatorUrl });
      const resourceServer = new x402ResourceServer(facilitatorClient)
        .register(network, new ExactEvmScheme())
        .registerExtension(bazaarResourceServerExtension);

      const routeAccept = (price: string) => ({
        scheme: "exact" as const,
        price,
        network,
        payTo,
      });

      cachedMiddleware = paymentMiddleware(
        {
          "POST /v1/validate/schema": {
            accepts: routeAccept(p.schema),
            description:
              "Deterministic JSON Schema (Draft 4/7/2019-09/2020-12) validator with compact LLM self-repair hints and RFC 8785 SHA-256 digests.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: {
                  draft: "2020-12",
                  schema: { type: "object", properties: { id: { type: "string" } }, required: ["id"] },
                  payload: { id: "abc-123" },
                },
                inputSchema: {
                  type: "object",
                  properties: {
                    schema: { type: "object" },
                    payload: {},
                    draft: { type: "string", enum: ["4", "7", "2019-09", "2020-12"] },
                  },
                  required: ["schema", "payload"],
                },
                output: { example: { valid: true, errorCount: 0, repairPromptHint: null } },
              }),
            },
          },
          "POST /v1/validate/cron": {
            accepts: routeAccept(p.cron),
            description:
              "Deterministic 5-field UTC Cron expression validator and exact next-occurrence calculator.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: { expression: "0 9 * * MON-FRI", fromIso: "2026-11-29T00:00:00Z", count: 5 },
                inputSchema: {
                  type: "object",
                  properties: {
                    expression: { type: "string" },
                    fromIso: { type: "string" },
                    count: { type: "integer", minimum: 1, maximum: 50 },
                  },
                  required: ["expression"],
                },
                output: { example: { valid: true, nextOccurrencesUtc: ["2026-11-30T09:00:00.000Z"] } },
              }),
            },
          },
          "POST /v1/validate/ledger": {
            accepts: routeAccept(p.ledger),
            description:
              "Zero floating-point error (BigInt fixed-point) double-entry ledger balance verifier.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: {
                  precision: 2,
                  entries: [
                    { account: "cash", debit: "100.10", currency: "USD" },
                    { account: "revenue", credit: "100.10", currency: "USD" },
                  ],
                },
                inputSchema: {
                  type: "object",
                  properties: {
                    precision: { type: "integer" },
                    entries: { type: "array" },
                    expectedTotal: { type: "string" },
                  },
                  required: ["entries"],
                },
                output: { example: { valid: true, summaries: [{ currency: "USD", imbalance: "0.00", balanced: true }] } },
              }),
            },
          },
          "POST /v1/allocate/proportional": {
            accepts: routeAccept(p.ledger),
            description:
              "Exact BigInt Largest Remainder Method (Hamilton) proportional allocator with zero rounding drift.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: {
                  total: "100.00",
                  precision: 2,
                  weights: [
                    { id: "a", weight: "1" },
                    { id: "b", weight: "1" },
                    { id: "c", weight: "1" },
                  ],
                },
                inputSchema: {
                  type: "object",
                  properties: {
                    total: { type: "string" },
                    precision: { type: "integer" },
                    weights: { type: "array" },
                  },
                  required: ["total", "weights"],
                },
                output: { example: { valid: true, sumCheck: "100.00" } },
              }),
            },
          },
          "POST /v1/attest/artifact": {
            accepts: routeAccept(p.attest),
            description:
              "Deterministic agent artifact verifier & tamper-proof Internet Computer (ICP) on-chain attestation oracle.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: {
                  agentId: "agent-alpha-01",
                  artifactType: "task-result",
                  payload: { status: "completed", score: 100 },
                },
                inputSchema: {
                  type: "object",
                  properties: {
                    agentId: { type: "string" },
                    artifactType: { type: "string" },
                    payload: {},
                    schema: { type: "object" },
                  },
                  required: ["agentId", "artifactType", "payload"],
                },
                output: { example: { valid: true, anchoredOnChain: true, receiptId: "icp-att-000001" } },
              }),
            },
          },
          "POST /v1/guard/policy": {
            accepts: routeAccept(p.guardPolicy),
            description:
              "Deterministic pre-action policy, budget-cap, and prompt-injection guardrail arbiter returning ALLOW/DENY and permission slip hash.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: {
                  agentId: "agent-alpha-01",
                  action: "transfer_usdc",
                  amountUsd: 10,
                  arguments: { recipient: "0x1234" },
                  policy: { allowedActions: ["transfer_usdc"], maxAmountUsd: 25, budgetCapUsd: 100 },
                },
                inputSchema: {
                  type: "object",
                  properties: {
                    agentId: { type: "string" },
                    action: { type: "string" },
                    amountUsd: { type: "number" },
                    arguments: { type: "object" },
                    policy: { type: "object" },
                  },
                  required: ["agentId", "action", "policy"],
                },
                output: { example: { decision: "ALLOW", violations: [], remainingBudgetUsd: 90 } },
              }),
            },
          },
          "POST /v1/diff/breaking-openapi": {
            accepts: routeAccept(p.diffOpenApi),
            description:
              "Exhaustive deterministic OpenAPI 3.x contract diff auditor detecting breaking API regressions.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: { previous: { paths: {} }, current: { paths: {} } },
                inputSchema: {
                  type: "object",
                  properties: {
                    previous: { type: "object" },
                    current: { type: "object" },
                  },
                  required: ["previous", "current"],
                },
                output: { example: { hasBreakingChanges: false, breakingCount: 0, nonBreakingCount: 0 } },
              }),
            },
          },
          "POST /v1/solve/constraints": {
            accepts: routeAccept(p.solveDag),
            description:
              "Deterministic multi-agent task DAG solver computing cycle detection, parallel stages, critical path, and budget check.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: {
                  tasks: [
                    { id: "fetch", durationSec: 10, costUsd: 0.01 },
                    { id: "verify", durationSec: 5, costUsd: 0.005, dependsOn: ["fetch"] },
                  ],
                  maxBudgetUsd: 1.0,
                },
                inputSchema: {
                  type: "object",
                  properties: {
                    tasks: { type: "array" },
                    maxBudgetUsd: { type: "number" },
                  },
                  required: ["tasks"],
                },
                output: { example: { valid: true, executionStages: [["fetch"], ["verify"]], minParallelDurationSec: 15 } },
              }),
            },
          },
          "POST /v1/solve/schedule-windows": {
            accepts: routeAccept(p.solveSchedule),
            description:
              "Deterministic multi-timezone interval set algebra solver finding exact common available UTC slots.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: {
                  searchWindow: { startIso: "2026-12-01T09:00:00Z", endIso: "2026-12-01T17:00:00Z" },
                  busyBlocks: [{ startIso: "2026-12-01T10:00:00Z", endIso: "2026-12-01T11:30:00Z" }],
                  minDurationMinutes: 60,
                  bufferMinutes: 15,
                },
                inputSchema: {
                  type: "object",
                  properties: {
                    searchWindow: { type: "object" },
                    busyBlocks: { type: "array" },
                    minDurationMinutes: { type: "number" },
                    bufferMinutes: { type: "number" },
                  },
                  required: ["searchWindow", "busyBlocks", "minDurationMinutes"],
                },
                output: { example: { valid: true, availableSlotCount: 1 } },
              }),
            },
          },
          "POST /v1/attest/bundle": {
            accepts: routeAccept(p.attestBundle),
            description:
              "All-in-one high-assurance compliance bundle: JSON Schema + Pre-Action Policy + BigInt Ledger Audit + IC Mainnet on-chain attestation proof.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: {
                  agentId: "agent-treasury-01",
                  artifactType: "payout-batch",
                  action: "execute_payout",
                  amountUsd: 50,
                  payload: { batchId: "b-001", approved: true },
                  policy: { allowedActions: ["execute_payout"], maxAmountUsd: 100 },
                },
                inputSchema: {
                  type: "object",
                  properties: {
                    agentId: { type: "string" },
                    artifactType: { type: "string" },
                    payload: {},
                    schema: { type: "object" },
                    policy: { type: "object" },
                    ledgerEntries: { type: "array" },
                  },
                  required: ["agentId", "artifactType", "payload"],
                },
                output: { example: { allPassed: true, attestation: { anchoredOnChain: true } } },
              }),
            },
          },
          "POST /v1/state/budget-guard": {
            accepts: routeAccept(p.budgetGuard),
            description:
              "Stateful multi-agent shared budget cap & nonce replay-protection gate backed by an atomic IC Mainnet canister.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: {
                  vaultId: "swarm-vault-01",
                  agentId: "agent-01",
                  nonce: "tx-0001",
                  action: "x402_call",
                  amountMicroUsd: 10000,
                  budgetCapMicroUsd: 5000000,
                },
                inputSchema: {
                  type: "object",
                  properties: {
                    vaultId: { type: "string" },
                    agentId: { type: "string" },
                    nonce: { type: "string" },
                    action: { type: "string" },
                    amountMicroUsd: { type: "integer" },
                    budgetCapMicroUsd: { type: "integer" },
                    maxSingleMicroUsd: { type: "integer" },
                  },
                  required: ["vaultId", "agentId", "nonce", "action", "amountMicroUsd", "budgetCapMicroUsd"],
                },
                output: { example: { decision: "ALLOW", stateAnchoredOnChain: true, replayDetected: false } },
              }),
            },
          },
        },
        resourceServer,
      );
      cachedServerKey = cacheKey;
    }

    return cachedMiddleware(c, next);
  });

  const getDiscoveryConfig = (c: { req: { url: string }; env?: Bindings }) => ({
    origin: new URL(c.req.url).origin,
    network: c.env?.X402_NETWORK || "eip155:8453",
    facilitatorUrl: c.env?.X402_FACILITATOR_URL || "https://facilitator.payai.network",
    payTo: c.env?.EVM_PAY_TO || ZERO_ADDRESS,
    prices: getPrices(c.env),
    icpOracleAnchored: Boolean(c.env?.ICP_ORACLE_BASE_URL),
    contactEmail: c.env?.CONTACT_EMAIL?.trim() || undefined,
  });

  app.get("/favicon.ico", () => {
    const bytes = getFaviconIcoBytes();
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    return new Response(copy, {
      status: 200,
      headers: {
        "Content-Type": "image/x-icon",
        "Cache-Control": "public, max-age=86400",
      },
    });
  });

  app.get("/favicon.svg", () => {
    return new Response(FAVICON_SVG, {
      status: 200,
      headers: {
        "Content-Type": "image/svg+xml; charset=utf-8",
        "Cache-Control": "public, max-age=86400",
      },
    });
  });

  app.get("/.well-known/x402", (c) => c.json(buildX402Manifest(getDiscoveryConfig(c))));
  app.get("/.well-known/x402.json", (c) => c.json(buildX402Manifest(getDiscoveryConfig(c))));
  app.get("/.well-known/mcp.json", (c) => c.json(buildMcpServerCard(getDiscoveryConfig(c))));
  app.get("/.well-known/mcp/server-card.json", (c) =>
    c.json(buildMcpServerCard(getDiscoveryConfig(c))),
  );
  app.get("/openapi.json", (c) => c.json(buildOpenApiSpec(getDiscoveryConfig(c))));
  app.get("/llms.txt", (c) => c.text(buildLlmsTxt(getDiscoveryConfig(c))));

  // Streamable HTTP Remote MCP endpoint (JSON-RPC 2.0)
  app.post("/mcp", async (c) => {
    const contentLength = Number(c.req.header("content-length") ?? "0");
    if (contentLength > MAX_BODY_BYTES) {
      return c.json({ error: "Payload too large", maxBytes: MAX_BODY_BYTES }, 413);
    }
    const startMs = Date.now();
    const body = await c.req.json<JsonRpcRequest>().catch(() => null);
    if (!body) {
      return c.json(
        { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
        400,
      );
    }
    const origin = new URL(c.req.url).origin;
    const outcome = await handleMcpRequest(body, origin);

    if (outcome.toolName) {
      meter.record({
        endpoint: `/mcp:${outcome.toolName}`,
        status: outcome.status,
        unitPriceUsd: 0,
        latencyMs: Date.now() - startMs,
        userAgent: c.req.header("user-agent"),
        x402Enabled: false,
      });
    }

    if (outcome.body === null) {
      return c.body(null, 202);
    }
    return c.json(outcome.body, outcome.status as 200 | 400);
  });

  // Machine-readable discovery root
  app.get("/", (c) => {
    const p = getPrices(c.env);
    return c.json({
      service: "machine-utility-foundry",
      version: "0.3.0",
      protocol: "x402",
      network: c.env?.X402_NETWORK || "eip155:8453",
      icpOracleAnchored: Boolean(c.env?.ICP_ORACLE_BASE_URL),
      icpBudgetGuardAnchored: Boolean(c.env?.ICP_BUDGET_GUARD_BASE_URL),
      mcpEndpoint: "/mcp",
      mcpServerCard: "/.well-known/mcp.json",
      x402Manifest: "/.well-known/x402",
      openapi: "/openapi.json",
      llmsTxt: "/llms.txt",
      catalog: "/.well-known/agent-tools.json",
      endpoints: [
        { method: "POST", path: "/v1/validate/schema", price: p.schema },
        { method: "POST", path: "/v1/validate/cron", price: p.cron },
        { method: "POST", path: "/v1/validate/ledger", price: p.ledger },
        { method: "POST", path: "/v1/allocate/proportional", price: p.ledger },
        { method: "POST", path: "/v1/attest/artifact", price: p.attest },
        { method: "POST", path: "/v1/guard/policy", price: p.guardPolicy },
        { method: "POST", path: "/v1/diff/breaking-openapi", price: p.diffOpenApi },
        { method: "POST", path: "/v1/solve/constraints", price: p.solveDag },
        { method: "POST", path: "/v1/solve/schedule-windows", price: p.solveSchedule },
        { method: "POST", path: "/v1/attest/bundle", price: p.attestBundle },
        { method: "POST", path: "/v1/state/budget-guard", price: p.budgetGuard },
      ],
    });
  });

  app.get("/health", (c) =>
    c.json({
      status: "ok",
      version: "0.3.0",
      endpointCount: 11,
      x402Enabled: (c.env?.X402_ENABLED ?? "true").toLowerCase() !== "false",
      icpOracleConfigured: Boolean(c.env?.ICP_ORACLE_BASE_URL),
      icpBudgetGuardConfigured: Boolean(c.env?.ICP_BUDGET_GUARD_BASE_URL),
    }),
  );

  // Owner-only natural selection telemetry summary
  app.get("/admin/metrics", (c) => {
    const expected = c.env?.ICP_ORACLE_SHARED_SECRET?.trim();
    if (!expected) {
      return c.json({ error: "Admin secret not configured" }, 503);
    }
    const headerSecret = c.req.header("x-admin-secret")?.trim();
    const bearer = c.req.header("authorization")?.replace(/^Bearer\s+/i, "").trim();
    const supplied = headerSecret || bearer || "";
    if (!supplied || !constantTimeEqual(supplied, expected)) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    return c.json(meter.getReport());
  });

  app.get("/.well-known/agent-tools.json", (c) => {
    const p = getPrices(c.env);
    return c.json({
      schemaVersion: "1.1",
      provider: "machine-utility-foundry",
      paymentProtocol: "x402",
      network: c.env?.X402_NETWORK || "eip155:8453",
      tools: [
        { id: "validate_json_schema", method: "POST", path: "/v1/validate/schema", deterministic: true, llmFree: true, price: p.schema },
        { id: "validate_cron_utc", method: "POST", path: "/v1/validate/cron", deterministic: true, llmFree: true, price: p.cron },
        { id: "verify_double_entry_ledger", method: "POST", path: "/v1/validate/ledger", deterministic: true, llmFree: true, price: p.ledger },
        { id: "allocate_exact_proportional", method: "POST", path: "/v1/allocate/proportional", deterministic: true, llmFree: true, price: p.ledger },
        { id: "attest_artifact_onchain_icp", method: "POST", path: "/v1/attest/artifact", deterministic: true, llmFree: true, onChainNetwork: "icp", price: p.attest },
        { id: "guard_pre_action_policy", method: "POST", path: "/v1/guard/policy", deterministic: true, llmFree: true, price: p.guardPolicy },
        { id: "diff_breaking_openapi", method: "POST", path: "/v1/diff/breaking-openapi", deterministic: true, llmFree: true, price: p.diffOpenApi },
        { id: "solve_task_dag", method: "POST", path: "/v1/solve/constraints", deterministic: true, llmFree: true, price: p.solveDag },
        { id: "solve_schedule_windows", method: "POST", path: "/v1/solve/schedule-windows", deterministic: true, llmFree: true, price: p.solveSchedule },
        { id: "attest_compliance_bundle_icp", method: "POST", path: "/v1/attest/bundle", deterministic: true, llmFree: true, onChainNetwork: "icp", price: p.attestBundle },
        { id: "stateful_budget_guard_icp", method: "POST", path: "/v1/state/budget-guard", deterministic: true, llmFree: true, stateful: true, onChainNetwork: "icp", price: p.budgetGuard },
      ],
    });
  });

  // --- Gen-1 Routes ---
  app.post("/v1/validate/schema", async (c) => {
    const body = await c.req.json<SchemaValidationRequest>().catch(() => null);
    if (!body || typeof body.schema !== "object" || body.schema === null || !("payload" in body)) {
      return c.json({ error: "Request body must include 'schema' (object) and 'payload'." }, 400);
    }
    return c.json(await validateJsonSchema(body));
  });

  app.post("/v1/validate/cron", async (c) => {
    const body = await c.req.json<CronValidationRequest>().catch(() => null);
    if (!body || typeof body.expression !== "string") {
      return c.json({ error: "Request body must include 'expression' (string)." }, 400);
    }
    const result = validateAndComputeCron(body);
    return c.json(result, result.valid ? 200 : 422);
  });

  app.post("/v1/validate/ledger", async (c) => {
    const body = await c.req.json<LedgerVerifyRequest>().catch(() => null);
    if (!body || !Array.isArray(body.entries)) {
      return c.json({ error: "Request body must include 'entries' (array)." }, 400);
    }
    return c.json(verifyDoubleEntryLedger(body));
  });

  app.post("/v1/allocate/proportional", async (c) => {
    const body = await c.req.json<AllocationRequest>().catch(() => null);
    if (!body || typeof body.total !== "string" || !Array.isArray(body.weights)) {
      return c.json({ error: "Request body must include 'total' (string) and 'weights' (array)." }, 400);
    }
    const result = allocateExactProportional(body);
    return c.json(result, result.valid ? 200 : 422);
  });

  app.post("/v1/attest/artifact", async (c) => {
    const body = await c.req.json<AttestArtifactRequest>().catch(() => null);
    if (!body || typeof body.agentId !== "string" || typeof body.artifactType !== "string" || !("payload" in body)) {
      return c.json({ error: "Request body must include 'agentId', 'artifactType', and 'payload'." }, 400);
    }
    try {
      return c.json(
        await attestArtifact(body, {
          icpOracleBaseUrl: c.env?.ICP_ORACLE_BASE_URL,
          icpSharedSecret: c.env?.ICP_ORACLE_SHARED_SECRET,
        }),
      );
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "Attestation error" }, 502);
    }
  });

  // --- Gen-2 High-Value Routes ---
  app.post("/v1/guard/policy", async (c) => {
    const body = await c.req.json<PolicyCheckRequest>().catch(() => null);
    if (!body || typeof body.agentId !== "string" || typeof body.action !== "string" || typeof body.policy !== "object") {
      return c.json({ error: "Request body must include 'agentId', 'action', and 'policy'." }, 400);
    }
    return c.json(await evaluatePreActionPolicy(body));
  });

  app.post("/v1/diff/breaking-openapi", async (c) => {
    const body = await c.req.json<OpenApiDiffRequest>().catch(() => null);
    if (!body || typeof body.previous !== "object" || typeof body.current !== "object") {
      return c.json({ error: "Request body must include 'previous' and 'current' OpenAPI objects." }, 400);
    }
    return c.json(diffOpenApiContracts(body));
  });

  app.post("/v1/solve/constraints", async (c) => {
    const body = await c.req.json<DagSolveRequest>().catch(() => null);
    if (!body || !Array.isArray(body.tasks)) {
      return c.json({ error: "Request body must include 'tasks' (array)." }, 400);
    }
    const result = solveTaskDag(body);
    return c.json(result, result.hasCycle || result.missingDependencies.length > 0 ? 422 : 200);
  });

  app.post("/v1/solve/schedule-windows", async (c) => {
    const body = await c.req.json<ScheduleWindowsRequest>().catch(() => null);
    if (!body || !body.searchWindow || typeof body.minDurationMinutes !== "number") {
      return c.json({ error: "Request body must include 'searchWindow' and 'minDurationMinutes'." }, 400);
    }
    const result = solveScheduleWindows(body);
    return c.json(result, result.valid ? 200 : 422);
  });

  app.post("/v1/attest/bundle", async (c) => {
    const body = await c.req.json<BundleAttestRequest>().catch(() => null);
    if (!body || typeof body.agentId !== "string" || typeof body.artifactType !== "string" || !("payload" in body)) {
      return c.json({ error: "Request body must include 'agentId', 'artifactType', and 'payload'." }, 400);
    }
    try {
      return c.json(
        await runComplianceAttestBundle(body, {
          icpOracleBaseUrl: c.env?.ICP_ORACLE_BASE_URL,
          icpSharedSecret: c.env?.ICP_ORACLE_SHARED_SECRET,
        }),
      );
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "Bundle attestation error" }, 502);
    }
  });

  // --- Gen-3 Stateful ICP Route ---
  app.post("/v1/state/budget-guard", async (c) => {
    const body = await c.req.json<BudgetGuardRequest>().catch(() => null);
    if (
      !body ||
      typeof body.vaultId !== "string" ||
      typeof body.agentId !== "string" ||
      typeof body.nonce !== "string" ||
      typeof body.action !== "string" ||
      typeof body.amountMicroUsd !== "number" ||
      typeof body.budgetCapMicroUsd !== "number"
    ) {
      return c.json(
        {
          error:
            "Request body must include 'vaultId', 'agentId', 'nonce', 'action', 'amountMicroUsd', and 'budgetCapMicroUsd'.",
        },
        400,
      );
    }
    try {
      return c.json(
        await enforceStatefulBudgetGuard(body, {
          icpBudgetGuardBaseUrl: c.env?.ICP_BUDGET_GUARD_BASE_URL,
          icpBudgetGuardSecret: c.env?.ICP_BUDGET_GUARD_SECRET,
        }),
      );
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "Budget guard error" }, 502);
    }
  });

  return app;
}

export const app = buildApp();
export default app;
