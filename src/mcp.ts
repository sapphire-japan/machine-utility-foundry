import {
  SHARED_OUTPUT_SCHEMAS,
  stripDollar,
  usdPriceToAtomic,
} from "./discovery.js";

/**
 * Hardened Streamable HTTP MCP Discovery, Free Read-Only Tools & Paid x402 Execution Bridge (v1.1.0).
 *
 * v3 Audit Upgrades:
 *  1. Exposes 2 zero-cost FREE read-only tools (`get_x402_reputation_stats` & `verify_icp_attestation_receipt`)
 *     so MCP playgrounds, Claude/Cursor hosts, and autonomous agents can immediately test & verify live
 *     ICP-anchored data before paying.
 *  2. Adds complete `outputSchema` and missing input fields (`catalogQuotedUsd`, `runSimulation`, `draft`,
 *     `policyVersion`) across all tools.
 *  3. Includes complete EIP-3009 signing parameters (`payTo`, `amountAtomic`, `extra: { name: "USD Coin", version: "2" }`,
 *     and `paymentRequiredHeaderBase64`) in unpaid `tools/call` responses so x402 MCP agents can sign in 0 extra round-trips.
 */

const BASE_USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpToolRoute {
  name: string;
  path: string;
  method: "GET" | "POST";
  isFree: boolean;
  price: string;
  description: string;
  inputSchema: Record<string, unknown>;
  outputSchema: Record<string, unknown>;
}

export interface McpRuntimeContext {
  payTo?: string;
  network?: string;
}

export const MCP_TOOL_ROUTES: McpToolRoute[] = [
  {
    name: "get_x402_reputation_stats",
    path: "/v1/oracle/reputation-stats",
    method: "GET",
    isFree: true,
    price: "$0",
    description:
      "[FREE Read-Only] Query live x402 ecosystem reputation ledger statistics, sample verified healthy endpoints, bait-and-switch anomaly count, and the current IC Mainnet attestation anchor receipt.",
    inputSchema: {
      type: "object",
      properties: {},
      additionalProperties: false,
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.reputationStats as unknown as Record<string, unknown>,
  },
  {
    name: "verify_icp_attestation_receipt",
    path: "/v1/verify",
    method: "GET",
    isFree: true,
    price: "$0",
    description:
      "[FREE Read-Only] Verify an immutable Internet Computer (IC Mainnet) attestation receipt ID (e.g. from `reputation-stats` or `attest_artifact_onchain_icp`).",
    inputSchema: {
      type: "object",
      properties: {
        receiptId: {
          type: "string",
          pattern: "^[a-zA-Z0-9_-]{4,64}$",
          description: "IC Mainnet attestation receipt identifier (e.g. icp-att-000001)",
        },
      },
      required: ["receiptId"],
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.verifyReceipt as unknown as Record<string, unknown>,
  },
  {
    name: "stateful_budget_guard_icp",
    path: "/v1/state/budget-guard",
    method: "POST",
    isFree: false,
    price: "$0.015",
    description:
      "[x402 Paid: $0.015 Base USDC] Payer-isolated stateful shared budget cap & atomic nonce replay-protection gate on Internet Computer (ICP).",
    inputSchema: {
      type: "object",
      properties: {
        vaultId: { type: "string", pattern: "^[a-zA-Z0-9._:-]{1,64}$" },
        agentId: { type: "string" },
        nonce: { type: "string" },
        action: { type: "string" },
        amountMicroUsd: { type: "integer", minimum: 0 },
        budgetCapMicroUsd: { type: "integer", minimum: 1 },
        maxSingleMicroUsd: { type: "integer", minimum: 0 },
      },
      required: ["vaultId", "agentId", "nonce", "action", "amountMicroUsd", "budgetCapMicroUsd"],
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.budgetGuard as unknown as Record<string, unknown>,
  },
  {
    name: "oracle_x402_counterparty",
    path: "/v1/oracle/x402-counterparty",
    method: "POST",
    isFree: false,
    price: "$0.01",
    description:
      "[x402 Paid: $0.01 Base USDC] Live x402 counterparty liveness, 402 header integrity, official Base USDC asset check, bait-and-switch detection, and ICP-anchored historical 0-100 trust scoring oracle.",
    inputSchema: {
      type: "object",
      properties: {
        targetUrl: { type: "string", format: "uri" },
        method: { type: "string", enum: ["GET", "POST"] },
        maxAcceptableUsd: { type: "number", minimum: 0 },
        catalogQuotedUsd: {
          type: "number",
          minimum: 0,
          description: "Optional catalog price in USD to detect live 402 price bait-and-switch",
        },
      },
      required: ["targetUrl"],
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.x402Counterparty as unknown as Record<string, unknown>,
  },
  {
    name: "guard_evm_preflight_base",
    path: "/v1/guard/evm-preflight",
    method: "POST",
    isFree: false,
    price: "$0.02",
    description:
      "[x402 Paid: $0.02 Base USDC] Base Mainnet fail-closed transaction preflight safety gate (live eth_call simulation, eth_getCode, unlimited ERC-20 approve / Permit2 / EIP-3009 / counterfeit USDC detection).",
    inputSchema: {
      type: "object",
      properties: {
        from: { type: "string" },
        to: { type: "string" },
        data: { type: "string" },
        valueWei: { type: "string" },
        expectOfficialBaseUsdc: { type: "boolean" },
        maxErc20AmountAtomic: { type: "string" },
        runSimulation: { type: "boolean" },
      },
      required: ["from", "to"],
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.evmPreflight as unknown as Record<string, unknown>,
  },
  {
    name: "attest_artifact_onchain_icp",
    path: "/v1/attest/artifact",
    method: "POST",
    isFree: false,
    price: "$0.01",
    description:
      "[x402 Paid: $0.01 Base USDC] Deterministic schema/digest verifier with payer-bound tamper-proof IC Mainnet attestation receipt.",
    inputSchema: {
      type: "object",
      properties: {
        agentId: { type: "string" },
        artifactType: { type: "string" },
        payload: {},
        schema: { type: "object" },
        draft: { type: "string", enum: ["4", "7", "2019-09", "2020-12"] },
        policyVersion: { type: "string" },
      },
      required: ["agentId", "artifactType", "payload"],
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.attestArtifact as unknown as Record<string, unknown>,
  },
  {
    name: "attest_compliance_bundle_icp",
    path: "/v1/attest/bundle",
    method: "POST",
    isFree: false,
    price: "$0.05",
    description:
      "[x402 Paid: $0.05 Base USDC] High-assurance atomic compliance bundle (JSON Schema + Pre-Action Policy + BigInt Ledger Audit + rulesCommitmentSha256 anchored on IC Mainnet).",
    inputSchema: {
      type: "object",
      properties: {
        agentId: { type: "string" },
        artifactType: { type: "string" },
        action: { type: "string" },
        amountUsd: { type: "number" },
        payload: {},
        schema: { type: "object" },
        draft: { type: "string", enum: ["4", "7", "2019-09", "2020-12"] },
        policy: { type: "object" },
        ledgerEntries: { type: "array" },
        ledgerPrecision: { type: "integer" },
        policyVersion: { type: "string" },
      },
      required: ["agentId", "artifactType", "payload"],
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.attestBundle as unknown as Record<string, unknown>,
  },
  {
    name: "diff_breaking_openapi",
    path: "/v1/diff/breaking-openapi",
    method: "POST",
    isFree: false,
    price: "$0.02",
    description:
      "[x402 Paid: $0.02 Base USDC] Exhaustive OpenAPI 3.x breaking-change auditor with memoized local $ref/allOf resolution (up to 2 MB specs).",
    inputSchema: {
      type: "object",
      properties: {
        previous: { type: "object" },
        current: { type: "object" },
      },
      required: ["previous", "current"],
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.diffOpenApi as unknown as Record<string, unknown>,
  },
];

export function findMcpToolRoute(name: string): McpToolRoute | undefined {
  return MCP_TOOL_ROUTES.find((t) => t.name === name);
}

export function rpcResult(id: string | number | null | undefined, result: unknown) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

export function rpcError(id: string | number | null | undefined, code: number, message: string) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

export function handleMcpRequest(
  req: JsonRpcRequest,
  origin: string,
  runtime?: McpRuntimeContext,
): { status: number; body: unknown | null; toolName?: string } {
  if (!req || req.jsonrpc !== "2.0" || typeof req.method !== "string") {
    return { status: 400, body: rpcError(null, -32600, "Invalid JSON-RPC 2.0 request") };
  }

  if (req.method.startsWith("notifications/")) {
    return { status: 202, body: null };
  }

  switch (req.method) {
    case "initialize":
      return {
        status: 200,
        body: rpcResult(req.id, {
          protocolVersion: "2025-03-26",
          capabilities: { tools: { listChanged: false } },
          serverInfo: {
            name: "machine-utility-foundry",
            version: "1.1.0",
          },
          instructions:
            "2 read-only tools (`get_x402_reputation_stats`, `verify_icp_attestation_receipt`) are FREE to call immediately. All 6 stateful/live-probe tools are x402-monetized on Base Mainnet (eip155:8453 USDC): attach `PAYMENT-SIGNATURE` on `POST /mcp` (`tools/call`) or invoke `POST /v1/*` directly.",
        }),
      };

    case "ping":
      return { status: 200, body: rpcResult(req.id, {}) };

    case "tools/list":
      return {
        status: 200,
        body: rpcResult(req.id, {
          tools: MCP_TOOL_ROUTES.map(({ name, description, inputSchema, outputSchema }) => ({
            name,
            description,
            inputSchema,
            outputSchema,
          })),
        }),
      };

    case "tools/call": {
      const name = typeof req.params?.name === "string" ? req.params.name : "";
      const route = findMcpToolRoute(name);
      if (!route) {
        return {
          status: 200,
          body: rpcError(req.id, -32602, `Unknown tool: "${name}"`),
          toolName: name,
        };
      }

      const payTo = runtime?.payTo || ZERO_ADDRESS;
      const network = runtime?.network || "eip155:8453";
      const amountAtomic = usdPriceToAtomic(route.price);
      const priceUsd = stripDollar(route.price);
      const endpointUrl = `${origin}${route.path}`;

      const x402ChallengeObj = {
        x402Version: 2,
        error: "Payment required",
        resource: {
          url: endpointUrl,
          description: route.description,
          mimeType: "application/json",
        },
        accepts: [
          {
            scheme: "exact",
            network,
            amount: amountAtomic,
            asset: BASE_USDC_ASSET,
            payTo,
            maxTimeoutSeconds: 300,
            extra: { name: "USD Coin", version: "2" },
          },
        ],
      };

      const paymentRequiredHeaderBase64 = btoa(JSON.stringify(x402ChallengeObj));

      const instruction = {
        paymentRequired: true,
        protocol: "x402",
        x402Version: 2,
        scheme: "exact",
        network,
        asset: BASE_USDC_ASSET,
        payTo,
        price: route.price,
        priceUsd,
        amountAtomic,
        maxTimeoutSeconds: 300,
        extra: { name: "USD Coin", version: "2" },
        endpoint: endpointUrl,
        mcpDirectPaymentSupported: true,
        method: "POST",
        paymentRequiredHeaderBase64,
        manifestUrl: `${origin}/.well-known/x402`,
        freePreviewTool: "get_x402_reputation_stats",
        message:
          "Unpaid execution of paid tools via /mcp is disabled. Sign an EIP-3009 authorization using `paymentRequiredHeaderBase64` (or `payTo`/`amountAtomic`/`extra` above) and retry `POST /mcp` with `PAYMENT-SIGNATURE`, or invoke `endpoint` directly with an x402 client.",
      };

      return {
        status: 200,
        toolName: name,
        body: rpcResult(req.id, {
          content: [{ type: "text", text: JSON.stringify(instruction) }],
          structuredContent: instruction,
          isError: true,
        }),
      };
    }

    default:
      return {
        status: 200,
        body: rpcError(req.id, -32601, `Method not found: "${req.method}"`),
      };
  }
}
