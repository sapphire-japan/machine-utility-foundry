const BASE_USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

export interface DiscoveryConfig {
  origin: string;
  network: string;
  facilitatorUrl: string;
  payTo: string;
  prices: {
    schema: string;
    cron: string;
    ledger: string;
    attest: string;
    guardPolicy: string;
    diffOpenApi: string;
    solveDag: string;
    solveSchedule: string;
    attestBundle: string;
    budgetGuard: string;
  };
  icpOracleAnchored: boolean;
  contactEmail?: string;
}

function stripDollar(price: string): string {
  return price.replace(/^\$/, "").trim();
}

export function buildX402Manifest(cfg: DiscoveryConfig) {
  const services = [
    {
      method: "POST",
      path: "/v1/validate/schema",
      url: `${cfg.origin}/v1/validate/schema`,
      description:
        "Deterministic JSON Schema (Draft 4/7/2019-09/2020-12) validator with compact LLM self-repair hints and RFC 8785 SHA-256 digests.",
      amount: stripDollar(cfg.prices.schema),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/validate/cron",
      url: `${cfg.origin}/v1/validate/cron`,
      description:
        "Deterministic 5-field UTC Cron expression validator and exact next-occurrence calculator (leap years, DOM/DOW OR semantics, aliases).",
      amount: stripDollar(cfg.prices.cron),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/validate/ledger",
      url: `${cfg.origin}/v1/validate/ledger`,
      description:
        "Zero floating-point error (BigInt fixed-point) double-entry ledger balance verifier across multi-currency entries.",
      amount: stripDollar(cfg.prices.ledger),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/allocate/proportional",
      url: `${cfg.origin}/v1/allocate/proportional`,
      description:
        "Exact BigInt Largest Remainder Method (Hamilton) proportional allocation with guaranteed zero rounding drift.",
      amount: stripDollar(cfg.prices.ledger),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/attest/artifact",
      url: `${cfg.origin}/v1/attest/artifact`,
      description:
        "Deterministic agent artifact verifier & tamper-proof Internet Computer (ICP) on-chain attestation oracle returning verifiable receipt proofs.",
      amount: stripDollar(cfg.prices.attest),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/guard/policy",
      url: `${cfg.origin}/v1/guard/policy`,
      description:
        "Deterministic pre-action policy, budget-cap, and prompt-injection guardrail arbiter returning ALLOW/DENY and cryptographic permission slip hash.",
      amount: stripDollar(cfg.prices.guardPolicy),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/diff/breaking-openapi",
      url: `${cfg.origin}/v1/diff/breaking-openapi`,
      description:
        "Exhaustive deterministic OpenAPI 3.x contract diff auditor detecting breaking changes (removed paths/methods, newly required fields, type narrowing, removed enums).",
      amount: stripDollar(cfg.prices.diffOpenApi),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/solve/constraints",
      url: `${cfg.origin}/v1/solve/constraints`,
      description:
        "Deterministic multi-agent task DAG solver computing cycle detection, parallel execution stages, critical path duration, and budget verification.",
      amount: stripDollar(cfg.prices.solveDag),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/solve/schedule-windows",
      url: `${cfg.origin}/v1/solve/schedule-windows`,
      description:
        "Deterministic multi-timezone interval set algebra solver finding exact common available UTC time slots across busy blocks and buffer constraints.",
      amount: stripDollar(cfg.prices.solveSchedule),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/attest/bundle",
      url: `${cfg.origin}/v1/attest/bundle`,
      description:
        "All-in-one high-assurance compliance bundle: atomically runs JSON Schema validation + pre-action policy guardrail + BigInt ledger audit and anchors passing proofs on IC Mainnet.",
      amount: stripDollar(cfg.prices.attestBundle),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/state/budget-guard",
      url: `${cfg.origin}/v1/state/budget-guard`,
      description:
        "Stateful multi-agent shared budget cap & nonce replay-protection gate backed by an atomic tamper-proof Internet Computer (ICP) canister.",
      amount: stripDollar(cfg.prices.budgetGuard),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
  ];

  return {
    version: 1,
    x402Version: 2,
    name: "machine-utility-foundry",
    description:
      "Deterministic, LLM-free verification, policy guardrails, OpenAPI breaking-change auditing, DAG/interval solvers, exact BigInt financial math, and ICP on-chain attestation utilities for autonomous AI agents.",
    network: cfg.network,
    facilitator: cfg.facilitatorUrl,
    payTo: cfg.payTo,
    openapi: `${cfg.origin}/openapi.json`,
    mcp: `${cfg.origin}/mcp`,
    resources: services.map((s) => `${s.method} ${s.path}`),
    services,
  };
}

export function buildOpenApiSpec(cfg: DiscoveryConfig) {
  const paymentExt = (price: string) => ({
    protocol: "x402",
    x402Version: 2,
    scheme: "exact",
    network: cfg.network,
    price,
    asset: BASE_USDC_ASSET,
    payTo: cfg.payTo,
  });

  return {
    openapi: "3.1.0",
    info: {
      title: "Machine Utility Foundry (x402 + MCP + ICP Attestation Oracle)",
      version: "0.2.0",
      description:
        "10 autonomous machine-facing deterministic verification, pre-action policy guardrail, OpenAPI breaking-change diff, DAG/schedule constraint solver, exact BigInt financial math, and IC Mainnet on-chain attestation APIs gated by x402 USDC micropayments on Base.",
      contact: {
        name: "Machine Utility Foundry",
        url: cfg.origin,
        ...(cfg.contactEmail ? { email: cfg.contactEmail } : {}),
      },
    },
    servers: [{ url: cfg.origin }],
    paths: {
      "/v1/validate/schema": {
        post: {
          operationId: "validateJsonSchema",
          summary: "Deterministic JSON Schema validator + LLM repair hints",
          "x-payment-info": paymentExt(cfg.prices.schema),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["schema", "payload"],
                  properties: {
                    schema: { type: "object" },
                    payload: {},
                    draft: { type: "string", enum: ["4", "7", "2019-09", "2020-12"] },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Validation result, repair hints, and SHA-256 digests" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/validate/cron": {
        post: {
          operationId: "validateAndComputeCron",
          summary: "Deterministic 5-field UTC Cron validator & next occurrences",
          "x-payment-info": paymentExt(cfg.prices.cron),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["expression"],
                  properties: {
                    expression: { type: "string" },
                    fromIso: { type: "string", format: "date-time" },
                    count: { type: "integer", minimum: 1, maximum: 50 },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Normalized cron expression and exact UTC occurrences" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/validate/ledger": {
        post: {
          operationId: "verifyDoubleEntryLedger",
          summary: "Exact BigInt double-entry ledger balance verifier",
          "x-payment-info": paymentExt(cfg.prices.ledger),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["entries"],
                  properties: {
                    precision: { type: "integer", minimum: 0, maximum: 18 },
                    expectedTotal: { type: "string" },
                    entries: { type: "array", items: { type: "object" } },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Exact fixed-point per-currency balance verification" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/allocate/proportional": {
        post: {
          operationId: "allocateExactProportional",
          summary: "Exact BigInt Hamilton largest-remainder proportional allocator",
          "x-payment-info": paymentExt(cfg.prices.ledger),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["total", "weights"],
                  properties: {
                    total: { type: "string" },
                    precision: { type: "integer", minimum: 0, maximum: 18 },
                    weights: { type: "array", items: { type: "object" } },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Exact zero-drift proportional allocations" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/attest/artifact": {
        post: {
          operationId: "attestArtifactOnChainIcp",
          summary: "Deterministic artifact verifier + ICP on-chain tamper-proof attestation",
          "x-payment-info": paymentExt(cfg.prices.attest),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["agentId", "artifactType", "payload"],
                  properties: {
                    agentId: { type: "string" },
                    artifactType: { type: "string" },
                    payload: {},
                    schema: { type: "object" },
                    policyVersion: { type: "string" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Verified digest and immutable IC Mainnet receipt proof" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/guard/policy": {
        post: {
          operationId: "evaluatePreActionPolicy",
          summary: "Deterministic pre-action policy, budget & injection guardrail arbiter",
          "x-payment-info": paymentExt(cfg.prices.guardPolicy),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["agentId", "action", "policy"],
                  properties: {
                    agentId: { type: "string" },
                    action: { type: "string" },
                    nonce: { type: "string" },
                    amountUsd: { type: "number" },
                    arguments: { type: "object" },
                    policy: { type: "object" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "ALLOW/DENY decision, violations, remaining budget & permission slip hash" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/diff/breaking-openapi": {
        post: {
          operationId: "diffOpenApiContracts",
          summary: "Deterministic OpenAPI 3.x breaking-change contract diff auditor",
          "x-payment-info": paymentExt(cfg.prices.diffOpenApi),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["previous", "current"],
                  properties: {
                    previous: { type: "object" },
                    current: { type: "object" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Exhaustive breaking and non-breaking contract changes" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/solve/constraints": {
        post: {
          operationId: "solveTaskDag",
          summary: "Deterministic task DAG solver (cycles, parallel stages, critical path, budget)",
          "x-payment-info": paymentExt(cfg.prices.solveDag),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["tasks"],
                  properties: {
                    tasks: { type: "array", items: { type: "object" } },
                    maxBudgetUsd: { type: "number" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Parallel execution stages, critical path, durations, and budget status" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/solve/schedule-windows": {
        post: {
          operationId: "solveScheduleWindows",
          summary: "Deterministic multi-timezone common free-slot interval solver",
          "x-payment-info": paymentExt(cfg.prices.solveSchedule),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["searchWindow", "busyBlocks", "minDurationMinutes"],
                  properties: {
                    searchWindow: { type: "object" },
                    busyBlocks: { type: "array", items: { type: "object" } },
                    minDurationMinutes: { type: "number" },
                    bufferMinutes: { type: "number" },
                    maxResults: { type: "integer" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Exact common available UTC time windows" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/attest/bundle": {
        post: {
          operationId: "runComplianceAttestBundle",
          summary: "All-in-one schema + policy + ledger audit bundle with IC Mainnet on-chain proof",
          "x-payment-info": paymentExt(cfg.prices.attestBundle),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["agentId", "artifactType", "payload"],
                  properties: {
                    agentId: { type: "string" },
                    artifactType: { type: "string" },
                    action: { type: "string" },
                    amountUsd: { type: "number" },
                    payload: {},
                    schema: { type: "object" },
                    policy: { type: "object" },
                    ledgerEntries: { type: "array", items: { type: "object" } },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Consolidated compliance verdict and IC Mainnet on-chain receipt" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/state/budget-guard": {
        post: {
          operationId: "enforceStatefulBudgetGuard",
          summary: "Stateful ICP on-chain shared budget cap & replay-nonce guard for agent swarms",
          "x-payment-info": paymentExt(cfg.prices.budgetGuard),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["vaultId", "agentId", "nonce", "action", "amountMicroUsd", "budgetCapMicroUsd"],
                  properties: {
                    vaultId: { type: "string" },
                    agentId: { type: "string" },
                    nonce: { type: "string" },
                    action: { type: "string" },
                    amountMicroUsd: { type: "integer" },
                    budgetCapMicroUsd: { type: "integer" },
                    maxSingleMicroUsd: { type: "integer" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Atomic ALLOW/DENY decision, remaining budget, replay flag & ICP proof" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
    },
  };
}

export function buildMcpServerCard(cfg: DiscoveryConfig) {
  return {
    $schema: "https://modelcontextprotocol.io/schema/server.json",
    name: "dev.workers.meritoriousmatrix00/machine-utility-foundry",
    title: "Machine Utility Foundry (Deterministic Verifier, Guardrail & ICP Oracle)",
    version: "0.3.0",
    description:
      "Deterministic, LLM-free verification, pre-action policy & injection guardrails, OpenAPI breaking-change auditing, DAG/schedule constraint solvers, exact BigInt financial math, and IC Mainnet on-chain attestation/budget guardrails.",
    websiteUrl: cfg.origin,
    iconUrl: `${cfg.origin}/favicon.ico`,
    authentication: { required: false },
    remotes: [
      {
        transport: "http",
        type: "streamable-http",
        url: `${cfg.origin}/mcp`,
      },
    ],
    extensions: {
      x402Manifest: `${cfg.origin}/.well-known/x402`,
      openapi: `${cfg.origin}/openapi.json`,
    },
  };
}

export function buildLlmsTxt(cfg: DiscoveryConfig): string {
  return [
    "# Machine Utility Foundry (v0.2 - Gen 1 + Gen 2)",
    "",
    "> 10 deterministic, LLM-free verification, pre-action policy guardrail, OpenAPI breaking-change diff, DAG/schedule constraint solver, exact BigInt financial math, and IC Mainnet on-chain attestation utilities for autonomous AI agents.",
    "",
    `- Payment Protocol: x402 v2 (exact USDC on ${cfg.network})`,
    `- Remote MCP Endpoint: POST ${cfg.origin}/mcp`,
    `- OpenAPI Spec: ${cfg.origin}/openapi.json`,
    `- x402 Manifest: ${cfg.origin}/.well-known/x402`,
    `- Public ICP Verifier: https://ai-agent-attestation-oracle-d25.caffeine.xyz/`,
    "",
    "## Paid Endpoints (HTTP 402)",
    `- POST ${cfg.origin}/v1/validate/schema (${cfg.prices.schema}) - JSON Schema validator + compact repair hints`,
    `- POST ${cfg.origin}/v1/validate/cron (${cfg.prices.cron}) - 5-field UTC Cron validator & next occurrences`,
    `- POST ${cfg.origin}/v1/validate/ledger (${cfg.prices.ledger}) - Exact BigInt double-entry ledger balance verifier`,
    `- POST ${cfg.origin}/v1/allocate/proportional (${cfg.prices.ledger}) - Exact BigInt Hamilton proportional allocator`,
    `- POST ${cfg.origin}/v1/attest/artifact (${cfg.prices.attest}) - Artifact verifier + tamper-proof ICP on-chain attestation`,
    `- POST ${cfg.origin}/v1/guard/policy (${cfg.prices.guardPolicy}) - Pre-action policy, budget & injection guardrail arbiter`,
    `- POST ${cfg.origin}/v1/diff/breaking-openapi (${cfg.prices.diffOpenApi}) - Exhaustive OpenAPI 3.x breaking-change contract auditor`,
    `- POST ${cfg.origin}/v1/solve/constraints (${cfg.prices.solveDag}) - Task DAG solver (cycles, parallel stages, critical path, budget)`,
    `- POST ${cfg.origin}/v1/solve/schedule-windows (${cfg.prices.solveSchedule}) - Multi-timezone common free-slot interval solver`,
    `- POST ${cfg.origin}/v1/attest/bundle (${cfg.prices.attestBundle}) - All-in-one schema + policy + ledger audit + ICP on-chain proof`,
    "",
  ].join("\n");
}
