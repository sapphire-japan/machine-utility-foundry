/**
 * Hardened Streamable HTTP MCP Discovery & Routing Hub (v1.0).
 *
 * Audit fix (CRITICAL-1):
 *  - Completely removes free bypass execution of paid engines.
 *  - `initialize`, `ping`, and `tools/list` expose full machine-readable schemas
 *    for all 6 non-locally-replaceable x402 tools.
 *  - `tools/call` returns structured x402 payment routing instructions (exact URL,
 *    network, USDC price, and curl/x402-fetch invocation spec) so autonomous
 *    agents seamlessly pay via HTTP 402 without any free cannibalization or
 *    unauthenticated CPU exhaustion.
 */

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

interface McpToolRoute {
  name: string;
  path: string;
  price: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

const MCP_TOOL_ROUTES: McpToolRoute[] = [
  {
    name: "stateful_budget_guard_icp",
    path: "/v1/state/budget-guard",
    price: "$0.015",
    description:
      "[x402 Paid: $0.015 Base USDC] Payer-isolated stateful shared budget cap & atomic nonce replay-protection gate on Internet Computer (ICP).",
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
  },
  {
    name: "oracle_x402_counterparty",
    path: "/v1/oracle/x402-counterparty",
    price: "$0.01",
    description:
      "[x402 Paid: $0.01 Base USDC] Live x402 counterparty liveness, 402 header integrity, official Base USDC asset check, and 0-100 trust scoring oracle.",
    inputSchema: {
      type: "object",
      properties: {
        targetUrl: { type: "string" },
        method: { type: "string", enum: ["GET", "POST"] },
        maxAcceptableUsd: { type: "number" },
      },
      required: ["targetUrl"],
    },
  },
  {
    name: "guard_evm_preflight_base",
    path: "/v1/guard/evm-preflight",
    price: "$0.02",
    description:
      "[x402 Paid: $0.02 Base USDC] Base Mainnet transaction preflight safety gate (live eth_call simulation, eth_getCode, unlimited ERC-20 approve / setApprovalForAll / counterfeit USDC detection).",
    inputSchema: {
      type: "object",
      properties: {
        from: { type: "string" },
        to: { type: "string" },
        data: { type: "string" },
        valueWei: { type: "string" },
        expectOfficialBaseUsdc: { type: "boolean" },
        maxErc20AmountAtomic: { type: "string" },
      },
      required: ["from", "to"],
    },
  },
  {
    name: "attest_artifact_onchain_icp",
    path: "/v1/attest/artifact",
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
      },
      required: ["agentId", "artifactType", "payload"],
    },
  },
  {
    name: "attest_compliance_bundle_icp",
    path: "/v1/attest/bundle",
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
        policy: { type: "object" },
        ledgerEntries: { type: "array" },
      },
      required: ["agentId", "artifactType", "payload"],
    },
  },
  {
    name: "diff_breaking_openapi",
    path: "/v1/diff/breaking-openapi",
    price: "$0.02",
    description:
      "[x402 Paid: $0.02 Base USDC] Exhaustive OpenAPI 3.x breaking-change auditor with full local $ref/allOf resolution (up to 2 MB specs).",
    inputSchema: {
      type: "object",
      properties: {
        previous: { type: "object" },
        current: { type: "object" },
      },
      required: ["previous", "current"],
    },
  },
];

function rpcResult(id: string | number | null | undefined, result: unknown) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function rpcError(id: string | number | null | undefined, code: number, message: string) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

export function handleMcpRequest(
  req: JsonRpcRequest,
  origin: string,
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
            version: "1.0.0",
          },
          instructions:
            "All 6 production tools are x402-monetized on Base Mainnet (eip155:8453 USDC) with pre-settlement guarantees. Use `tools/list` to inspect schemas and invoke the corresponding POST /v1/* endpoint with an x402-capable client.",
        }),
      };

    case "ping":
      return { status: 200, body: rpcResult(req.id, {}) };

    case "tools/list":
      return {
        status: 200,
        body: rpcResult(req.id, {
          tools: MCP_TOOL_ROUTES.map(({ name, description, inputSchema }) => ({
            name,
            description,
            inputSchema,
          })),
        }),
      };

    case "tools/call": {
      const name = typeof req.params?.name === "string" ? req.params.name : "";
      const route = MCP_TOOL_ROUTES.find((t) => t.name === name);
      if (!route) {
        return {
          status: 200,
          body: rpcError(req.id, -32602, `Unknown tool: "${name}"`),
          toolName: name,
        };
      }

      const instruction = {
        paymentRequired: true,
        protocol: "x402",
        x402Version: 2,
        network: "eip155:8453",
        asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        price: route.price,
        endpoint: `${origin}${route.path}`,
        method: "POST",
        manifestUrl: `${origin}/.well-known/x402`,
        message:
          "Direct free execution via /mcp is disabled. Invoke the x402 endpoint above with an x402 payment client (e.g. @x402/fetch or AgentCash) to settle USDC on Base Mainnet.",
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
