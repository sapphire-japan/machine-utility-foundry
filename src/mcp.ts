import {
  SHARED_OUTPUT_SCHEMAS,
  stripDollar,
  usdPriceToAtomic,
} from "./discovery.js";
import {
  POLYGON_JPYC_ASSET,
  POLYGON_MAINNET_CAIP2,
  usdPriceToJpycAtomic18,
} from "./cdpFacilitator.js";
import { encodeUtf8Base64 } from "./security.js";

/**
 * Hardened Streamable HTTP MCP Discovery, Free Read-Only Tools & Paid x402 Execution Bridge (v1.1.1).
 *
 * TDQS Grade-A Optimization:
 *  - Every input property includes explicit types, constraints, and rich descriptions.
 *  - Strict `additionalProperties: false` on all tool input schemas.
 *  - MCP 2025-03-26 `annotations` (`title`, `readOnlyHint`, `destructiveHint`, `idempotentHint`, `openWorldHint`)
 *    declared on all 8 tools for maximum directory search ranking & agent disambiguation.
 */

const BASE_USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface McpToolAnnotations {
  title: string;
  readOnlyHint: boolean;
  destructiveHint: boolean;
  idempotentHint: boolean;
  openWorldHint: boolean;
}

export interface McpToolRoute {
  name: string;
  path: string;
  method: "GET" | "POST";
  isFree: boolean;
  price: string;
  description: string;
  annotations: McpToolAnnotations;
  inputSchema: Record<string, unknown>;
  outputSchema: Record<string, unknown>;
}

export interface McpRuntimeContext {
  payTo?: string;
  network?: string;
  enablePolygonJpyc?: boolean;
  jpycPayTo?: string;
  prices?: Partial<Record<string, string>>;
}

export const MCP_TOOL_ROUTES: McpToolRoute[] = [
  {
    name: "get_x402_reputation_stats",
    path: "/v1/oracle/reputation-stats",
    method: "GET",
    isFree: true,
    price: "$0",
    description:
      "[FREE Read-Only] Retrieve live x402 ecosystem reputation ledger statistics, sample verified healthy endpoints, bait-and-switch anomaly count, and the current IC Mainnet attestation anchor receipt.",
    annotations: {
      title: "Get x402 Reputation Ledger Stats (Free)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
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
      "[FREE Read-Only] Verify an immutable Internet Computer (IC Mainnet) attestation receipt ID returned by `get_x402_reputation_stats`, `attest_artifact_onchain_icp`, or `attest_compliance_bundle_icp`.",
    annotations: {
      title: "Verify ICP On-Chain Attestation Receipt (Free)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        receiptId: {
          type: "string",
          pattern: "^[a-zA-Z0-9_-]{4,64}$",
          description: "IC Mainnet attestation receipt identifier to verify (e.g. icp-att-000002).",
        },
      },
      required: ["receiptId"],
      additionalProperties: false,
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.verifyReceipt as unknown as Record<string, unknown>,
  },
  {
    name: "preview_x402_recommendation",
    path: "/v1/x402/recommend-preview",
    method: "GET",
    isFree: true,
    price: "$0",
    description:
      "[FREE Read-Only] Preview how many wash-filtered, bait-and-switch-clean x402 APIs match your task need, along with price range and top provider hint before paying.",
    annotations: {
      title: "Preview Verified x402 API Recommendations (Free)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        need: {
          type: "string",
          minLength: 2,
          maxLength: 300,
          description: "Plain-language task description (e.g. 'search recent tweets', 'exa web search', 'residential proxy').",
        },
      },
      required: ["need"],
      additionalProperties: false,
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.recommendPreview as unknown as Record<string, unknown>,
  },
  {
    name: "report_x402_delivery_outcome",
    path: "/v1/oracle/delivery-feedback",
    method: "POST",
    isFree: true,
    price: "$0",
    description:
      "[FREE — On-Chain Base USDC Tx Verified] Submit a settled Base Mainnet `txHash` to slash a 402-honeypot endpoint that failed after payment (`POST_PAYMENT_FAILURE`) or confirm valid delivery (`DELIVERED_VALID`). Anti-Sybil gated via live `eth_getTransactionReceipt`.",
    annotations: {
      title: "Report On-Chain Verified x402 Post-Payment Delivery or Fraud (Free)",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        targetUrl: {
          type: "string",
          format: "uri",
          maxLength: 512,
          description: "Public https:// URL of the paid x402 endpoint that settled your payment.",
        },
        txHash: {
          type: "string",
          pattern: "^0x[a-fA-F0-9]{64}$",
          description: "66-char 0x-prefixed Base Mainnet settlement transaction hash from `PAYMENT-RESPONSE`.",
        },
        outcome: {
          type: "string",
          enum: ["DELIVERED_VALID", "POST_PAYMENT_FAILURE"],
          description: "Whether the endpoint delivered valid data after settlement or failed/rugged post-payment.",
        },
        payerSignature: {
          type: "string",
          pattern: "^0x[a-fA-F0-9]{130}$",
          description:
            "65-byte EIP-191 personal_sign hex signature from the paying wallet over `muf-delivery-feedback-v1\\ntargetUrl:<normalizedUrl>\\ntxHash:<lowercaseTxHash>\\noutcome:<outcome>`.",
        },
      },
      required: ["targetUrl", "txHash", "outcome", "payerSignature"],
      additionalProperties: false,
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.deliveryFeedback as unknown as Record<string, unknown>,
  },
  {
    name: "recommend_x402_api",
    path: "/v1/x402/recommend",
    method: "POST",
    isFree: false,
    price: "$0.005",
    description:
      "[x402 Paid: $0.005 Base USDC -- FREE if 0 matches] Recommend up to 5 verified, wash-trade-filtered, bait-and-switch-clean x402 APIs for any task need with organic payer counts, URLs, prices, and ICP proof. Zero self-preference.",
    annotations: {
      title: "Recommend Verified x402 APIs for Task (Zero Charge if Empty)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        need: {
          type: "string",
          minLength: 2,
          maxLength: 300,
          description: "Plain-language capability or data need (e.g. 'twitter search', 'web page to markdown', 'token price').",
        },
        maxPriceUsd: {
          type: "number",
          minimum: 0,
          description: "Optional maximum per-call USD price filter for recommended endpoints.",
        },
        network: {
          type: "string",
          description: "Optional CAIP-2 payment network filter (e.g. 'eip155:8453').",
        },
        method: {
          type: "string",
          enum: ["GET", "POST"],
          description: "Optional HTTP method filter.",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 5,
          description: "Maximum number of ranked picks to return (1..5, default 5).",
        },
        excludeSelf: {
          type: "boolean",
          description: "When true, excludes any endpoint operated by Machine Utility Foundry (default false; selfListed is always disclosed).",
        },
      },
      required: ["need"],
      additionalProperties: false,
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.x402Recommend as unknown as Record<string, unknown>,
  },
  {
    name: "plan_safe_x402_failover_route",
    path: "/v1/x402/route-plan",
    method: "POST",
    isFree: false,
    price: "$0.015",
    description:
      "[x402 Paid: $0.015 Base USDC -- FREE if 0 matches] Parallel-quarantined x402 failover route planner: ranks top wash-filtered candidates for `need`, live-probes all candidates in parallel to eliminate dead/bait-and-switch endpoints, and returns an Ed25519-signed primary + fallback execution ticket.",
    annotations: {
      title: "Plan Parallel-Quarantined x402 Failover Route (Zero Charge if Empty)",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        need: {
          type: "string",
          minLength: 2,
          maxLength: 300,
          description: "Plain-language capability or data need (e.g. 'weather forecast', 'crypto yields', 'erc20 balance').",
        },
        maxPriceUsd: {
          type: "number",
          minimum: 0,
          description: "Optional maximum per-call USD price cap enforced against live 402 challenges.",
        },
        maxRoutes: {
          type: "integer",
          minimum: 1,
          maximum: 3,
          description: "Maximum number of live-verified failover routes to return (1..3, default 3).",
        },
        method: {
          type: "string",
          enum: ["GET", "POST"],
          description: "Optional HTTP method filter.",
        },
        excludeSelf: {
          type: "boolean",
          description: "Exclude any endpoint operated by Machine Utility Foundry (default false).",
        },
        allowCautionFallback: {
          type: "boolean",
          description: "Include CAUTION endpoints as lower-priority fallbacks behind SAFE_TO_PAY (default true; DO_NOT_PAY is strictly excluded).",
        },
        requireOfficialBaseUsdc: {
          type: "boolean",
          description: "Require live 402 challenges to settle in official Base Mainnet USDC (default true).",
        },
      },
      required: ["need"],
      additionalProperties: false,
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.x402RoutePlan as unknown as Record<string, unknown>,
  },
  {
    name: "stateful_budget_guard_icp",
    path: "/v1/state/budget-guard",
    method: "POST",
    isFree: false,
    price: "$0.005",
    description:
      "[x402 Paid: $0.005 Base USDC] Enforce payer-isolated stateful shared spending caps and atomic nonce replay protection across multi-agent swarms on Internet Computer (ICP).",
    annotations: {
      title: "Stateful Multi-Agent Budget & Nonce Guard (ICP)",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        vaultId: {
          type: "string",
          pattern: "^[a-zA-Z0-9._:-]{1,64}$",
          description: "Logical budget vault identifier isolated under the verified x402 payer address (1..64 chars).",
        },
        agentId: {
          type: "string",
          maxLength: 128,
          description: "Identifier of the autonomous agent worker requesting spend approval.",
        },
        nonce: {
          type: "string",
          maxLength: 128,
          description: "Unique idempotency/replay-protection nonce for this spend attempt (7-day on-chain TTL).",
        },
        action: {
          type: "string",
          maxLength: 128,
          description: "Short action label describing the intended expenditure (e.g. x402_api_call).",
        },
        amountMicroUsd: {
          type: "integer",
          minimum: 0,
          description: "Requested spend amount in micro-USD (1 USD = 1,000,000 micro-USD).",
        },
        budgetCapMicroUsd: {
          type: "integer",
          minimum: 1,
          description: "Maximum cumulative spending cap for this vault in micro-USD.",
        },
        maxSingleMicroUsd: {
          type: "integer",
          minimum: 0,
          description: "Optional per-transaction spending ceiling in micro-USD.",
        },
      },
      required: ["vaultId", "agentId", "nonce", "action", "amountMicroUsd", "budgetCapMicroUsd"],
      additionalProperties: false,
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.budgetGuard as unknown as Record<string, unknown>,
  },
  {
    name: "oracle_x402_counterparty",
    path: "/v1/oracle/x402-counterparty",
    method: "POST",
    isFree: false,
    price: "$0.005",
    description:
      "[x402 Paid: $0.005 Base USDC] Probe an unknown x402 endpoint for live HTTP 402 compliance, official Base USDC asset verification, price bait-and-switch anomalies, wash-trade detection, and ICP-anchored historical 0-100 trust score.",
    annotations: {
      title: "x402 Counterparty Trust & Reputation Oracle",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        targetUrl: {
          type: "string",
          format: "uri",
          maxLength: 2048,
          description: "Public https:// URL of the external x402 paid endpoint to inspect before paying.",
        },
        method: {
          type: "string",
          enum: ["GET", "POST"],
          description: "HTTP method used by the target x402 endpoint (auto-detected if omitted).",
        },
        maxAcceptableUsd: {
          type: "number",
          minimum: 0,
          description: "Optional maximum price in USD your agent is willing to pay; triggers DO_NOT_PAY if exceeded.",
        },
        catalogQuotedUsd: {
          type: "number",
          minimum: 0,
          description: "Optional advertised catalog price in USD to cross-check against live 402 bait-and-switch inflation.",
        },
      },
      required: ["targetUrl"],
      additionalProperties: false,
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.x402Counterparty as unknown as Record<string, unknown>,
  },
  {
    name: "guard_evm_preflight_base",
    path: "/v1/guard/evm-preflight",
    method: "POST",
    isFree: false,
    price: "$0.01",
    description:
      "[x402 Paid: $0.01 Base USDC] Simulate a Base Mainnet EVM transaction via fail-closed eth_call and eth_getCode to block unlimited ERC-20 approvals, Permit2/EIP-3009 signature drains, and counterfeit USDC contracts.",
    annotations: {
      title: "Base Mainnet EVM Transaction Preflight Safety Gate",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        from: {
          type: "string",
          pattern: "^0x[a-fA-F0-9]{40}$",
          description: "Sender 0x EVM wallet address on Base Mainnet (eip155:8453).",
        },
        to: {
          type: "string",
          pattern: "^0x[a-fA-F0-9]{40}$",
          description: "Target contract or recipient 0x EVM address on Base Mainnet.",
        },
        data: {
          type: "string",
          description: "0x-prefixed even-length hex calldata to decode and simulate (default '0x').",
        },
        valueWei: {
          type: "string",
          description: "Native ETH value in decimal wei string (default '0').",
        },
        expectOfficialBaseUsdc: {
          type: "boolean",
          description: "When true, denies execution unless `to` matches official Base USDC (0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913).",
        },
        maxErc20AmountAtomic: {
          type: "string",
          description: "Optional non-negative integer string capping maximum allowed ERC-20 token transfer/approval in atomic units.",
        },
        runSimulation: {
          type: "boolean",
          description: "Whether to execute live Base Mainnet eth_getCode and eth_call RPC simulation (default true).",
        },
      },
      required: ["from", "to"],
      additionalProperties: false,
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.evmPreflight as unknown as Record<string, unknown>,
  },
  {
    name: "attest_artifact_onchain_icp",
    path: "/v1/attest/artifact",
    method: "POST",
    isFree: false,
    price: "$0.005",
    description:
      "[x402 Paid: $0.005 Base USDC] Deterministically validate an agent output artifact against an optional JSON Schema and anchor a tamper-proof payer-bound SHA-256 receipt on IC Mainnet.",
    annotations: {
      title: "Deterministic Artifact Verifier & ICP Attestation",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        agentId: {
          type: "string",
          maxLength: 128,
          description: "Identifier of the agent producing the artifact.",
        },
        artifactType: {
          type: "string",
          maxLength: 128,
          description: "Category label of the attested artifact (e.g. task-result, audit-report).",
        },
        payload: {
          type: ["object", "array", "string", "number", "boolean"],
          description: "JSON value produced by the agent to canonically hash, validate, and anchor on IC Mainnet.",
        },
        schema: {
          type: "object",
          description: "Optional JSON Schema object (ReDoS-checked, no remote $ref) to validate `payload` before anchoring.",
        },
        draft: {
          type: "string",
          enum: ["4", "7", "2019-09", "2020-12"],
          description: "JSON Schema draft version when `schema` is supplied (default '2020-12').",
        },
        policyVersion: {
          type: "string",
          maxLength: 64,
          description: "Optional policy version tag recorded alongside the IC Mainnet receipt.",
        },
      },
      required: ["agentId", "artifactType", "payload"],
      additionalProperties: false,
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.attestArtifact as unknown as Record<string, unknown>,
  },
  {
    name: "attest_compliance_bundle_icp",
    path: "/v1/attest/bundle",
    method: "POST",
    isFree: false,
    price: "$0.015",
    description:
      "[x402 Paid: $0.015 Base USDC] Run an all-in-one high-assurance audit (JSON Schema + Pre-Action Policy + BigInt Double-Entry Ledger) and anchor the combined `rulesCommitmentSha256` receipt on IC Mainnet.",
    annotations: {
      title: "Atomic Compliance Bundle & ICP Attestation",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        agentId: {
          type: "string",
          maxLength: 128,
          description: "Identifier of the autonomous agent undergoing compliance verification.",
        },
        artifactType: {
          type: "string",
          maxLength: 128,
          description: "Artifact category label (e.g. payout-batch, treasury-settlement).",
        },
        action: {
          type: "string",
          maxLength: 128,
          description: "Action name evaluated against `policy.allowedActions` / `policy.blockedActions`.",
        },
        amountUsd: {
          type: "number",
          minimum: 0,
          description: "Transaction USD amount checked against `policy.maxAmountUsd`.",
        },
        payload: {
          type: ["object", "array", "string", "number", "boolean"],
          description: "Primary JSON artifact payload to validate and canonically hash.",
        },
        schema: {
          type: "object",
          description: "Optional JSON Schema object for deterministic structural validation.",
        },
        draft: {
          type: "string",
          enum: ["4", "7", "2019-09", "2020-12"],
          description: "JSON Schema draft version (default '2020-12').",
        },
        policy: {
          type: "object",
          description: "Optional pre-action policy rule set (allowedActions, blockedActions, maxAmountUsd, blockPromptInjection).",
        },
        ledgerEntries: {
          type: "array",
          items: { type: "object" },
          description: "Optional double-entry accounting lines audited with exact BigInt balance invariants.",
        },
        ledgerPrecision: {
          type: "integer",
          minimum: 0,
          maximum: 18,
          description: "Decimal precision for BigInt ledger verification (default 6).",
        },
        policyVersion: {
          type: "string",
          maxLength: 64,
          description: "Optional compliance policy version identifier.",
        },
      },
      required: ["agentId", "artifactType", "payload"],
      additionalProperties: false,
    },
    outputSchema: SHARED_OUTPUT_SCHEMAS.attestBundle as unknown as Record<string, unknown>,
  },
  {
    name: "diff_breaking_openapi",
    path: "/v1/diff/breaking-openapi",
    method: "POST",
    isFree: false,
    price: "$0.01",
    description:
      "[x402 Paid: $0.01 Base USDC] Audit two OpenAPI 3.x specifications (up to 2 MB) with memoized local $ref and allOf resolution to detect breaking endpoint, parameter, request, and response contract changes.",
    annotations: {
      title: "OpenAPI 3.x Breaking-Change Contract Auditor",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        previous: {
          type: "object",
          description: "Baseline OpenAPI 3.x specification JSON object (before change).",
        },
        current: {
          type: "object",
          description: "Candidate OpenAPI 3.x specification JSON object (after change).",
        },
      },
      required: ["previous", "current"],
      additionalProperties: false,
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
            version: "1.2.2",
          },
          instructions:
            "4 tools (`get_x402_reputation_stats`, `preview_x402_recommendation`, `verify_icp_attestation_receipt`, `report_x402_delivery_outcome`) are FREE to call immediately. All 8 stateful/oracle tools are x402-monetized on Base Mainnet (eip155:8453 USDC): send standard `@x402/mcp` payment in `params._meta[\"x402/payment\"]`, attach `PAYMENT-SIGNATURE` HTTP header on `POST /mcp`, or invoke `/v1/*` directly. All oracle verdicts include offline-verifiable Ed25519 signatures (`/.well-known/jwks.json`).",
        }),
      };

    case "ping":
      return { status: 200, body: rpcResult(req.id, {}) };

    case "tools/list":
      return {
        status: 200,
        body: rpcResult(req.id, {
          tools: MCP_TOOL_ROUTES.map(({ name, description, annotations, inputSchema, outputSchema }) => ({
            name,
            description,
            annotations,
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
      const effectivePrice = runtime?.prices?.[route.path] || route.price;
      const amountAtomic = usdPriceToAtomic(effectivePrice);
      const priceUsd = stripDollar(effectivePrice);
      const endpointUrl = `${origin}${route.path}`;

      const acceptOption = {
        scheme: "exact" as const,
        network,
        amount: amountAtomic,
        asset: BASE_USDC_ASSET,
        payTo,
        maxTimeoutSeconds: 300,
        extra: { name: "USD Coin", version: "2" },
      };

      const acceptOptions: Array<Record<string, unknown>> = [acceptOption];
      if (runtime?.enablePolygonJpyc) {
        acceptOptions.push({
          scheme: "exact",
          network: POLYGON_MAINNET_CAIP2,
          amount: usdPriceToJpycAtomic18(effectivePrice),
          asset: POLYGON_JPYC_ASSET,
          payTo: runtime.jpycPayTo || payTo,
          maxTimeoutSeconds: 300,
          extra: {
            assetTransferMethod: "eip3009",
            name: "JPY Coin",
            version: "1",
          },
        });
      }

      const resourceInfo = {
        url: endpointUrl,
        description: route.description,
        mimeType: "application/json",
      };

      const x402ChallengeObj = {
        x402Version: 2,
        error: "Payment required to access this tool",
        resource: resourceInfo,
        accepts: acceptOptions,
      };

      const paymentRequiredHeaderBase64 = encodeUtf8Base64(JSON.stringify(x402ChallengeObj));

      // Conforms natively to official `@x402/mcp` PaymentRequired structuredContent spec
      // (`x402Version`, `error`, `resource`, `accepts`) while retaining convenience fields.
      const instruction = {
        x402Version: 2,
        error: "Payment required to access this tool",
        resource: resourceInfo,
        accepts: acceptOptions,
        paymentRequired: true,
        protocol: "x402",
        scheme: "exact",
        network,
        asset: BASE_USDC_ASSET,
        payTo,
        price: effectivePrice,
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
        localAutoPayMcpBridge: {
          npmPackage: "foundry-x402",
          setupCommand: "npx -y foundry-x402 new-wallet",
          mcpCommand: "npx",
          mcpArgs: ["-y", "foundry-x402", "mcp"],
        },
        message:
          "Unpaid execution of paid tools via /mcp is disabled. For Claude Desktop / Cursor / Windsurf auto-payment, run `npx -y foundry-x402 new-wallet` and configure `npx -y foundry-x402 mcp` locally, or retry `tools/call` with signed payload in `params._meta[\"x402/payment\"]` / `PAYMENT-SIGNATURE` header.",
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
