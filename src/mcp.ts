import { validateJsonSchema, type SchemaValidationRequest } from "./engines/schema.js";
import { validateAndComputeCron, type CronValidationRequest } from "./engines/cron.js";
import {
  verifyDoubleEntryLedger,
  allocateExactProportional,
  type LedgerVerifyRequest,
  type AllocationRequest,
} from "./engines/ledger.js";
import { attestArtifact, type AttestArtifactRequest } from "./engines/icpBridge.js";
import { evaluatePreActionPolicy, type PolicyCheckRequest } from "./engines/policy.js";
import { diffOpenApiContracts, type OpenApiDiffRequest } from "./engines/openapiDiff.js";
import { solveTaskDag, type DagSolveRequest } from "./engines/dagSolver.js";
import { solveScheduleWindows, type ScheduleWindowsRequest } from "./engines/intervals.js";

/**
 * Lightweight, zero-dependency Streamable HTTP MCP (JSON-RPC 2.0) server (v0.2).
 * Exposes all 9 deterministic LLM-free tools directly to MCP clients and
 * directs high-assurance ICP on-chain anchoring to the x402 paid routes.
 */

export interface JsonRpcRequest {
  jsonrpc: "2.0";
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

const MCP_TOOLS = [
  {
    name: "validate_json_schema",
    description:
      "Deterministic JSON Schema (Draft 4/7/2019-09/2020-12) validator returning compact LLM self-repair hints and RFC 8785 SHA-256 digests.",
    inputSchema: {
      type: "object",
      properties: {
        schema: { type: "object" },
        payload: {},
        draft: { type: "string", enum: ["4", "7", "2019-09", "2020-12"] },
      },
      required: ["schema", "payload"],
    },
  },
  {
    name: "validate_cron_utc",
    description:
      "Deterministic 5-field UTC Cron expression validator and exact next-occurrence calculator (leap years, DOM/DOW OR semantics, aliases).",
    inputSchema: {
      type: "object",
      properties: {
        expression: { type: "string" },
        fromIso: { type: "string" },
        count: { type: "integer", minimum: 1, maximum: 50 },
      },
      required: ["expression"],
    },
  },
  {
    name: "verify_double_entry_ledger",
    description:
      "Zero floating-point error (BigInt fixed-point) double-entry ledger balance verifier across multi-currency entries.",
    inputSchema: {
      type: "object",
      properties: {
        precision: { type: "integer", minimum: 0, maximum: 18 },
        expectedTotal: { type: "string" },
        entries: { type: "array", items: { type: "object" } },
      },
      required: ["entries"],
    },
  },
  {
    name: "allocate_exact_proportional",
    description:
      "Exact BigInt Largest Remainder Method (Hamilton) proportional allocation guaranteeing zero rounding drift.",
    inputSchema: {
      type: "object",
      properties: {
        total: { type: "string" },
        precision: { type: "integer", minimum: 0, maximum: 18 },
        weights: { type: "array", items: { type: "object" } },
      },
      required: ["total", "weights"],
    },
  },
  {
    name: "guard_pre_action_policy",
    description:
      "Deterministic pre-action policy, budget-cap, and prompt-injection/destructive-command guardrail arbiter returning ALLOW/DENY and permission slip SHA-256.",
    inputSchema: {
      type: "object",
      properties: {
        agentId: { type: "string" },
        action: { type: "string" },
        nonce: { type: "string" },
        amountUsd: { type: "number" },
        arguments: { type: "object" },
        policy: { type: "object" },
      },
      required: ["agentId", "action", "policy"],
    },
  },
  {
    name: "diff_breaking_openapi",
    description:
      "Exhaustive deterministic OpenAPI 3.x contract diff auditor detecting breaking changes (removed paths/methods, newly required fields, type narrowing, removed enum values).",
    inputSchema: {
      type: "object",
      properties: {
        previous: { type: "object" },
        current: { type: "object" },
      },
      required: ["previous", "current"],
    },
  },
  {
    name: "solve_task_dag",
    description:
      "Deterministic multi-agent task DAG solver computing cycle detection, parallel execution stages, critical path duration, and budget verification.",
    inputSchema: {
      type: "object",
      properties: {
        tasks: { type: "array", items: { type: "object" } },
        maxBudgetUsd: { type: "number" },
      },
      required: ["tasks"],
    },
  },
  {
    name: "solve_schedule_windows",
    description:
      "Deterministic multi-timezone interval set algebra solver finding exact common available UTC time windows across busy blocks and buffer minutes.",
    inputSchema: {
      type: "object",
      properties: {
        searchWindow: { type: "object" },
        busyBlocks: { type: "array", items: { type: "object" } },
        minDurationMinutes: { type: "number" },
        bufferMinutes: { type: "number" },
        maxResults: { type: "integer" },
      },
      required: ["searchWindow", "busyBlocks", "minDurationMinutes"],
    },
  },
  {
    name: "verify_artifact_digest",
    description:
      "Deterministic artifact schema verification & RFC 8785 canonical SHA-256 digest. For tamper-proof IC Mainnet on-chain anchoring, call x402 POST /v1/attest/artifact ($0.01) or POST /v1/attest/bundle ($0.05).",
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
];

function rpcResult(id: string | number | null | undefined, result: unknown) {
  return { jsonrpc: "2.0", id: id ?? null, result };
}

function rpcError(
  id: string | number | null | undefined,
  code: number,
  message: string,
) {
  return { jsonrpc: "2.0", id: id ?? null, error: { code, message } };
}

export async function handleMcpRequest(
  req: JsonRpcRequest,
  origin: string,
): Promise<{ status: number; body: unknown | null; toolName?: string }> {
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
            version: "0.2.0",
          },
          instructions:
            "9 deterministic, LLM-free verification, guardrail, diff & solver tools. For tamper-proof IC Mainnet on-chain attestation receipts and high-assurance compliance bundles, use x402 paid endpoints at " +
            `${origin}/.well-known/x402`,
        }),
      };

    case "ping":
      return { status: 200, body: rpcResult(req.id, {}) };

    case "tools/list":
      return { status: 200, body: rpcResult(req.id, { tools: MCP_TOOLS }) };

    case "tools/call": {
      const name = typeof req.params?.name === "string" ? req.params.name : "";
      const args = (req.params?.arguments ?? {}) as Record<string, unknown>;

      try {
        let data: unknown;
        switch (name) {
          case "validate_json_schema":
            data = await validateJsonSchema(args as unknown as SchemaValidationRequest);
            break;
          case "validate_cron_utc":
            data = validateAndComputeCron(args as unknown as CronValidationRequest);
            break;
          case "verify_double_entry_ledger":
            data = verifyDoubleEntryLedger(args as unknown as LedgerVerifyRequest);
            break;
          case "allocate_exact_proportional":
            data = allocateExactProportional(args as unknown as AllocationRequest);
            break;
          case "guard_pre_action_policy":
            data = await evaluatePreActionPolicy(args as unknown as PolicyCheckRequest);
            break;
          case "diff_breaking_openapi":
            data = diffOpenApiContracts(args as unknown as OpenApiDiffRequest);
            break;
          case "solve_task_dag":
            data = solveTaskDag(args as unknown as DagSolveRequest);
            break;
          case "solve_schedule_windows":
            data = solveScheduleWindows(args as unknown as ScheduleWindowsRequest);
            break;
          case "verify_artifact_digest":
            data = {
              ...(await attestArtifact(args as unknown as AttestArtifactRequest, {})),
              upgradeForOnChainProof: {
                singleAttestEndpoint: `${origin}/v1/attest/artifact`,
                complianceBundleEndpoint: `${origin}/v1/attest/bundle`,
                protocol: "x402",
                network: "eip155:8453",
              },
            };
            break;
          default:
            return {
              status: 200,
              body: rpcError(req.id, -32602, `Unknown tool: "${name}"`),
              toolName: name,
            };
        }

        return {
          status: 200,
          toolName: name,
          body: rpcResult(req.id, {
            content: [{ type: "text", text: JSON.stringify(data) }],
            structuredContent: data,
            isError: false,
          }),
        };
      } catch (err) {
        return {
          status: 200,
          toolName: name,
          body: rpcResult(req.id, {
            content: [
              {
                type: "text",
                text: err instanceof Error ? err.message : "Tool execution failed",
              },
            ],
            isError: true,
          }),
        };
      }
    }

    default:
      return {
        status: 200,
        body: rpcError(req.id, -32601, `Method not found: "${req.method}"`),
      };
  }
}
