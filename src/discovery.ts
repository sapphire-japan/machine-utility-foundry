const BASE_USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";

export interface DiscoveryConfig {
  origin: string;
  network: string;
  facilitatorUrl: string;
  payTo: string;
  prices: {
    budgetGuard: string;
    x402Oracle: string;
    evmPreflight: string;
    attestArtifact: string;
    attestBundle: string;
    diffOpenApi: string;
  };
  contactEmail?: string;
}

function stripDollar(price: string): string {
  return price.replace(/^\$/, "").trim();
}

export function buildX402Manifest(cfg: DiscoveryConfig) {
  const services = [
    {
      method: "POST",
      path: "/v1/state/budget-guard",
      url: `${cfg.origin}/v1/state/budget-guard`,
      description:
        "Payer-isolated stateful shared budget cap & atomic nonce replay-protection gate backed by Internet Computer (ICP).",
      amount: stripDollar(cfg.prices.budgetGuard),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/oracle/x402-counterparty",
      url: `${cfg.origin}/v1/oracle/x402-counterparty`,
      description:
        "Live x402 counterparty trust & liveness oracle: probes unknown paid endpoints for 402 compliance, official Base USDC asset, Bazaar schema, and latency.",
      amount: stripDollar(cfg.prices.x402Oracle),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/guard/evm-preflight",
      url: `${cfg.origin}/v1/guard/evm-preflight`,
      description:
        "Base Mainnet EVM transaction preflight safety gate: live eth_call simulation, eth_getCode check, and deterministic detection of unlimited approvals, Permit2 traps, and counterfeit USDC.",
      amount: stripDollar(cfg.prices.evmPreflight),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/attest/artifact",
      url: `${cfg.origin}/v1/attest/artifact`,
      description:
        "Payer-bound deterministic artifact verifier & tamper-proof IC Mainnet attestation oracle with public verification proxy.",
      amount: stripDollar(cfg.prices.attestArtifact),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/attest/bundle",
      url: `${cfg.origin}/v1/attest/bundle`,
      description:
        "High-assurance compliance bundle: atomically verifies JSON Schema + Pre-Action Policy + BigInt Ledger and anchors rulesCommitmentSha256 on IC Mainnet.",
      amount: stripDollar(cfg.prices.attestBundle),
      currency: "USD",
      asset: BASE_USDC_ASSET,
      extensions: { bazaar: { discoverable: true } },
    },
    {
      method: "POST",
      path: "/v1/diff/breaking-openapi",
      url: `${cfg.origin}/v1/diff/breaking-openapi`,
      description:
        "Exhaustive deterministic OpenAPI 3.x breaking-change contract auditor with full local $ref and allOf expansion (up to 2 MB specs).",
      amount: stripDollar(cfg.prices.diffOpenApi),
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
      "6 non-locally-replaceable x402 services for autonomous AI agents: ICP payer-isolated shared budget guard, live x402 counterparty trust oracle, Base Mainnet EVM preflight safety gate, tamper-proof IC Mainnet attestations, and $ref-resolving OpenAPI breaking-change auditing.",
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
      title: "Machine Utility Foundry v1.0.1 (x402 + ICP Stateful & Trust Oracles)",
      version: "1.0.1",
      description:
        "6 hardened, pre-settled x402 services built exclusively for autonomous AI agents on Base Mainnet USDC and Internet Computer (ICP): payer-isolated shared budget guard, live x402 counterparty trust oracle, Base EVM preflight simulator, tamper-proof attestations, compliance bundle, and $ref-resolving OpenAPI diff auditor.",
      contact: {
        name: "Machine Utility Foundry",
        url: cfg.origin,
        ...(cfg.contactEmail ? { email: cfg.contactEmail } : {}),
      },
    },
    servers: [{ url: cfg.origin }],
    paths: {
      "/v1/state/budget-guard": {
        post: {
          operationId: "enforceStatefulBudgetGuard",
          summary: "Payer-isolated ICP shared budget cap & atomic replay-nonce guard",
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
            "200": { description: "Atomic payer-isolated ALLOW/DENY verdict & ICP proof" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/oracle/x402-counterparty": {
        post: {
          operationId: "probeX402Counterparty",
          summary: "Live x402 counterparty trust, liveness & USDC contract verification oracle",
          "x-payment-info": paymentExt(cfg.prices.x402Oracle),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["targetUrl"],
                  properties: {
                    targetUrl: { type: "string", format: "uri" },
                    method: { type: "string", enum: ["GET", "POST"] },
                    maxAcceptableUsd: { type: "number" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "Deterministic 0-100 trust score, SAFE_TO_PAY/CAUTION/DO_NOT_PAY verdict, and findings" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/guard/evm-preflight": {
        post: {
          operationId: "runEvmPreflightGuard",
          summary: "Base Mainnet EVM transaction preflight simulator & approval/counterfeit guard",
          "x-payment-info": paymentExt(cfg.prices.evmPreflight),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["from", "to"],
                  properties: {
                    from: { type: "string" },
                    to: { type: "string" },
                    data: { type: "string" },
                    valueWei: { type: "string" },
                    expectOfficialBaseUsdc: { type: "boolean" },
                    maxErc20AmountAtomic: { type: "string" },
                  },
                },
              },
            },
          },
          responses: {
            "200": { description: "ALLOW/DENY verdict, ABI decode, live eth_call simulation & risk findings" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/attest/artifact": {
        post: {
          operationId: "attestArtifactOnChainIcp",
          summary: "Payer-bound deterministic artifact verifier & IC Mainnet attestation oracle",
          "x-payment-info": paymentExt(cfg.prices.attestArtifact),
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
            "200": { description: "Payer-bound verified digest and proxied ICP attestation proof" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/attest/bundle": {
        post: {
          operationId: "runComplianceAttestBundle",
          summary: "All-in-one schema + policy + ledger compliance bundle anchored on IC Mainnet",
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
            "200": { description: "Rules commitment hash, check results, and proxied IC Mainnet receipt" },
            "402": { description: "Payment Required (x402 USDC on Base)" },
          },
        },
      },
      "/v1/diff/breaking-openapi": {
        post: {
          operationId: "diffOpenApiContracts",
          summary: "OpenAPI 3.x breaking-change contract diff auditor with full $ref & allOf resolution",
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
    },
  };
}

export function buildMcpServerCard(cfg: DiscoveryConfig) {
  return {
    $schema: "https://modelcontextprotocol.io/schema/server.json",
    name: "dev.workers.meritoriousmatrix00/machine-utility-foundry",
    title: "Machine Utility Foundry v1.0.1 (x402 + ICP Trust & Stateful Oracles)",
    version: "1.0.1",
    description:
      "6 pre-settled x402 services for autonomous AI agents: ICP payer-isolated shared budget guard, live x402 counterparty trust oracle, Base EVM preflight safety gate, IC Mainnet attestations, compliance bundle, and $ref-resolving OpenAPI diff auditor.",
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
    "# Machine Utility Foundry (v1.0.1)",
    "",
    "> 6 hardened, pre-settled, fail-closed x402 utilities for autonomous AI agents on Base Mainnet USDC and Internet Computer (ICP).",
    "",
    `- Payment Protocol: x402 v2 (exact USDC on ${cfg.network}, pre-settled before execution)`,
    `- OpenAPI Spec: ${cfg.origin}/openapi.json`,
    `- x402 Manifest: ${cfg.origin}/.well-known/x402`,
    `- MCP Hub & Paid Bridge: POST ${cfg.origin}/mcp (catalog + direct PAYMENT-SIGNATURE execution bridge)`,
    `- Live Reputation Ledger Stats: GET ${cfg.origin}/v1/oracle/reputation-stats`,
    `- Public Receipt Verifier Proxy: GET ${cfg.origin}/v1/verify/{receiptId}`,
    "",
    "## Paid Endpoints (HTTP 402 -> 200 OK)",
    `- POST ${cfg.origin}/v1/state/budget-guard (${cfg.prices.budgetGuard}) - Payer-isolated ICP shared budget cap & atomic nonce replay guard`,
    `- POST ${cfg.origin}/v1/oracle/x402-counterparty (${cfg.prices.x402Oracle}) - Live x402 counterparty liveness, USDC contract & trust score oracle`,
    `- POST ${cfg.origin}/v1/guard/evm-preflight (${cfg.prices.evmPreflight}) - Base Mainnet eth_call simulator & unlimited approve/counterfeit USDC guard`,
    `- POST ${cfg.origin}/v1/attest/artifact (${cfg.prices.attestArtifact}) - Payer-bound deterministic artifact verifier + IC Mainnet proof`,
    `- POST ${cfg.origin}/v1/attest/bundle (${cfg.prices.attestBundle}) - Atomic schema + policy + ledger compliance bundle + IC Mainnet proof`,
    `- POST ${cfg.origin}/v1/diff/breaking-openapi (${cfg.prices.diffOpenApi}) - OpenAPI 3.x breaking-change auditor ($ref & allOf, up to 2 MB)`,
    "",
  ].join("\n");
}
