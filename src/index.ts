import { Hono } from "hono";
import { cors } from "hono/cors";
import { HTTPFacilitatorClient, x402ResourceServer } from "@x402/core/server";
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
import { StructuredTelemetryLogger, parseUsdPrice } from "./telemetry.js";
import {
  handleMcpRequest,
  findMcpToolRoute,
  rpcResult,
  rpcError,
  type JsonRpcRequest,
} from "./mcp.js";
import {
  readBoundedJson,
  PayloadLimitError,
  PayloadParseError,
  assertSafeJsonSchema,
  sha256TimingSafeEqual,
} from "./security.js";
import {
  createPreSettlementX402Middleware,
  normalizeEvmPayerAddress,
} from "./x402Gate.js";
import { canonicalHash } from "./engines/canonical.js";
import {
  enforceStatefulBudgetGuard,
  type BudgetGuardRequest,
} from "./engines/budgetGuard.js";
import {
  probeX402Counterparty,
  type CounterpartyProbeRequest,
} from "./engines/x402Counterparty.js";
import { REPUTATION_SNAPSHOT } from "./data/reputationSnapshot.js";
import {
  runEvmPreflightGuard,
  type EvmPreflightRequest,
} from "./engines/evmPreflight.js";
import {
  attestArtifact,
  type AttestArtifactRequest,
} from "./engines/icpBridge.js";
import {
  runComplianceAttestBundle,
  type BundleAttestRequest,
} from "./engines/bundleAttest.js";
import {
  diffOpenApiContracts,
  type OpenApiDiffRequest,
} from "./engines/openapiDiff.js";

export interface Bindings {
  EVM_PAY_TO?: string;
  X402_NETWORK?: string;
  X402_FACILITATOR_URL?: string;
  X402_ENABLED?: string;
  PRICE_BUDGET_GUARD?: string;
  PRICE_X402_ORACLE?: string;
  PRICE_EVM_PREFLIGHT?: string;
  PRICE_ATTEST_ARTIFACT?: string;
  PRICE_ATTEST_BUNDLE?: string;
  PRICE_DIFF_OPENAPI?: string;
  ICP_ORACLE_BASE_URL?: string;
  ICP_ORACLE_SHARED_SECRET?: string;
  ICP_BUDGET_GUARD_BASE_URL?: string;
  ICP_BUDGET_GUARD_SECRET?: string;
  ADMIN_METRICS_SECRET?: string;
  CONTACT_EMAIL?: string;
}

type Variables = {
  parsedBody?: unknown;
  bodySha256?: string;
  x402Payer?: string;
  x402Settled?: boolean;
};

const DEFAULT_MAX_BODY_BYTES = 512 * 1024; // 512 KB
const OPENAPI_MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB for real-world OpenAPI specs
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const PUBLIC_CACHE = "public, max-age=3600";
const VAULT_ID_RE = /^[a-zA-Z0-9._:-]{1,64}$/;

function isValidEvmAddress(addr?: string): addr is `0x${string}` {
  return normalizeEvmPayerAddress(addr) !== null;
}

function getPrices(env?: Bindings) {
  return {
    budgetGuard: env?.PRICE_BUDGET_GUARD || "$0.015",
    x402Oracle: env?.PRICE_X402_ORACLE || "$0.01",
    evmPreflight: env?.PRICE_EVM_PREFLIGHT || "$0.02",
    attestArtifact: env?.PRICE_ATTEST_ARTIFACT || "$0.01",
    attestBundle: env?.PRICE_ATTEST_BUNDLE || "$0.05",
    diffOpenApi: env?.PRICE_DIFF_OPENAPI || "$0.02",
  };
}

function getRecoverySecret(env?: Bindings): string | undefined {
  return (
    env?.ADMIN_METRICS_SECRET?.trim() ||
    env?.ICP_BUDGET_GUARD_SECRET?.trim() ||
    env?.ICP_ORACLE_SHARED_SECRET?.trim() ||
    undefined
  );
}

/**
 * Validates required payload fields, length bounds, ReDoS safety, and backend
 * readiness BEFORE x402 payment settlement so clients are never charged for
 * malformed inputs, ReDoS schemas, vaultId collisions, or missing ICP config.
 */
function preValidatePaidRequest(
  path: string,
  body: Record<string, unknown>,
  env?: Bindings,
): { status: 400 | 503; error: string } | null {
  switch (path) {
    case "/v1/state/budget-guard": {
      if (!env?.ICP_BUDGET_GUARD_BASE_URL?.trim()) {
        return { status: 503, error: "Stateful ICP budget guard canister is not configured" };
      }
      if (
        typeof body.vaultId !== "string" ||
        !VAULT_ID_RE.test(body.vaultId) ||
        typeof body.agentId !== "string" ||
        !body.agentId.trim() ||
        body.agentId.length > 128 ||
        typeof body.nonce !== "string" ||
        !body.nonce.trim() ||
        body.nonce.length > 128 ||
        typeof body.action !== "string" ||
        !body.action.trim() ||
        body.action.length > 128 ||
        typeof body.amountMicroUsd !== "number" ||
        !Number.isFinite(body.amountMicroUsd) ||
        typeof body.budgetCapMicroUsd !== "number" ||
        !Number.isFinite(body.budgetCapMicroUsd)
      ) {
        return {
          status: 400,
          error:
            "Invalid fields: vaultId must match [a-zA-Z0-9._:-]{1,64}; agentId, nonce, action must be 1..128 chars; amountMicroUsd and budgetCapMicroUsd must be finite numbers.",
        };
      }
      return null;
    }
    case "/v1/oracle/x402-counterparty": {
      if (typeof body.targetUrl !== "string" || !body.targetUrl.trim() || body.targetUrl.length > 2048) {
        return { status: 400, error: "Required field: targetUrl (https:// string, max 2048 chars)." };
      }
      return null;
    }
    case "/v1/guard/evm-preflight": {
      if (typeof body.from !== "string" || typeof body.to !== "string") {
        return { status: 400, error: "Required fields: from, to (0x EVM address strings)." };
      }
      return null;
    }
    case "/v1/attest/artifact": {
      if (!env?.ICP_ORACLE_BASE_URL?.trim()) {
        return { status: 503, error: "ICP attestation oracle canister is not configured" };
      }
      if (
        typeof body.agentId !== "string" ||
        !body.agentId.trim() ||
        typeof body.artifactType !== "string" ||
        !body.artifactType.trim() ||
        !("payload" in body)
      ) {
        return { status: 400, error: "Required fields: agentId, artifactType, payload." };
      }
      if (body.schema !== undefined) {
        if (typeof body.schema !== "object" || body.schema === null || Array.isArray(body.schema)) {
          return { status: 400, error: "'schema' must be a JSON Schema object." };
        }
        try {
          assertSafeJsonSchema(body.schema);
        } catch (err) {
          return { status: 400, error: err instanceof Error ? err.message : "Unsafe JSON Schema" };
        }
      }
      return null;
    }
    case "/v1/attest/bundle": {
      if (!env?.ICP_ORACLE_BASE_URL?.trim()) {
        return { status: 503, error: "ICP attestation oracle canister is not configured" };
      }
      if (
        typeof body.agentId !== "string" ||
        !body.agentId.trim() ||
        typeof body.artifactType !== "string" ||
        !body.artifactType.trim() ||
        !("payload" in body)
      ) {
        return { status: 400, error: "Required fields: agentId, artifactType, payload." };
      }
      const hasSchema = Boolean(
        body.schema && typeof body.schema === "object" && !Array.isArray(body.schema),
      );
      const hasPolicy = Boolean(
        body.policy &&
          typeof body.policy === "object" &&
          !Array.isArray(body.policy) &&
          Object.keys(body.policy as Record<string, unknown>).length > 0,
      );
      const hasLedger = Array.isArray(body.ledgerEntries) && body.ledgerEntries.length > 0;
      if (!hasSchema && !hasPolicy && !hasLedger) {
        return {
          status: 400,
          error:
            "Bundle requires at least one non-empty check: 'schema', 'policy', or 'ledgerEntries'.",
        };
      }
      if (hasSchema) {
        try {
          assertSafeJsonSchema(body.schema);
        } catch (err) {
          return { status: 400, error: err instanceof Error ? err.message : "Unsafe JSON Schema" };
        }
      }
      return null;
    }
    case "/v1/diff/breaking-openapi": {
      if (
        typeof body.previous !== "object" ||
        body.previous === null ||
        Array.isArray(body.previous) ||
        typeof body.current !== "object" ||
        body.current === null ||
        Array.isArray(body.current)
      ) {
        return { status: 400, error: "Required fields: previous, current (OpenAPI objects)." };
      }
      return null;
    }
    default:
      return null;
  }
}

function buildApp() {
  const app = new Hono<{ Bindings: Bindings; Variables: Variables }>();
  const telemetry = new StructuredTelemetryLogger();

  app.use(
    "*",
    cors({
      origin: "*",
      allowMethods: ["GET", "POST", "OPTIONS"],
      allowHeaders: [
        "Content-Type",
        "PAYMENT-SIGNATURE",
        "X-PAYMENT",
        "X-Settlement-Recovery-Token",
        "X-Admin-Secret",
        "Authorization",
      ],
      exposeHeaders: [
        "PAYMENT-REQUIRED",
        "PAYMENT-RESPONSE",
        "X-Settlement-Recovery-Token",
      ],
    }),
  );

  // Structured observability logging across all /v1/* routes
  app.use("/v1/*", async (c, next) => {
    const startMs = Date.now();
    await next();
    if (c.req.method !== "POST") return;
    const path = new URL(c.req.url).pathname;
    const p = getPrices(c.env);
    const priceMap: Record<string, string> = {
      "/v1/state/budget-guard": p.budgetGuard,
      "/v1/oracle/x402-counterparty": p.x402Oracle,
      "/v1/guard/evm-preflight": p.evmPreflight,
      "/v1/attest/artifact": p.attestArtifact,
      "/v1/attest/bundle": p.attestBundle,
      "/v1/diff/breaking-openapi": p.diffOpenApi,
    };
    telemetry.record({
      endpoint: path,
      status: c.res.status,
      unitPriceUsd: parseUsdPrice(priceMap[path] ?? "$0"),
      latencyMs: Date.now() - startMs,
      userAgent: c.req.header("user-agent"),
      x402Enabled: (c.env?.X402_ENABLED ?? "true").toLowerCase() !== "false",
      payer: c.get("x402Payer") ?? null,
    });
  });

  // Zero-Parse Unpaid Protection + Pre-Payment Structural Validation:
  // If x402 is enabled and the caller did NOT attach a payment or recovery header,
  // skip reading/parsing the body stream completely so 2MB unpaid spam costs 0 CPU/RAM!
  app.use("/v1/*", async (c, next) => {
    if (c.req.method !== "POST") {
      await next();
      return;
    }

    const x402Enabled = (c.env?.X402_ENABLED ?? "true").toLowerCase() !== "false";
    const hasPaymentAttempt = Boolean(
      c.req.header("payment-signature") ||
        c.req.header("x-payment") ||
        c.req.header("x-settlement-recovery-token"),
    );

    if (x402Enabled && !hasPaymentAttempt) {
      // Drain/cancel unread stream and let x402Gate immediately issue HTTP 402
      await c.req.raw.body?.cancel().catch(() => {});
      await next();
      return;
    }

    const path = new URL(c.req.url).pathname;
    const isOpenApiRoute = path === "/v1/diff/breaking-openapi";
    const maxBytes = isOpenApiRoute ? OPENAPI_MAX_BODY_BYTES : DEFAULT_MAX_BODY_BYTES;
    const bounds = isOpenApiRoute
      ? { maxDepth: 64, maxKeys: 10000, maxArrayLen: 10000 }
      : { maxDepth: 24, maxKeys: 2000, maxArrayLen: 5000 };

    let parsed: unknown;
    try {
      parsed = await readBoundedJson(c.req.raw, maxBytes, bounds);
    } catch (err) {
      if (err instanceof PayloadLimitError) {
        return c.json({ error: err.message, maxBytes }, 413);
      }
      if (err instanceof PayloadParseError) {
        return c.json({ error: err.message }, 400);
      }
      return c.json({ error: "Invalid request body" }, 400);
    }

    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return c.json({ error: "JSON body must be an object" }, 400);
    }

    const preErr = preValidatePaidRequest(path, parsed as Record<string, unknown>, c.env);
    if (preErr) {
      return c.json({ error: preErr.error }, preErr.status);
    }

    const { sha256 } = await canonicalHash(parsed);
    c.set("parsedBody", parsed);
    c.set("bodySha256", sha256);

    await next();
  });

  // Hardened Pre-Settlement x402 Gate (Settle BEFORE Side-Effect + Payer Binding + Recovery)
  let cachedGateKey = "";
  let cachedGate: ReturnType<typeof createPreSettlementX402Middleware> | null = null;

  app.use("/v1/*", async (c, next) => {
    if (c.req.method !== "POST") {
      await next();
      return;
    }

    const enabled = (c.env?.X402_ENABLED ?? "true").toLowerCase() !== "false";
    if (!enabled) {
      const testPayer = normalizeEvmPayerAddress(c.req.header("x-test-payer"));
      if (testPayer) {
        c.set("x402Payer", testPayer);
      }
      await next();
      return;
    }

    const payTo = c.env?.EVM_PAY_TO;
    if (!isValidEvmAddress(payTo)) {
      return c.json(
        { error: "Server payment address (EVM_PAY_TO) is not configured." },
        503,
      );
    }

    const network = (c.env?.X402_NETWORK || "eip155:8453") as Network;
    const facilitatorUrl =
      c.env?.X402_FACILITATOR_URL || "https://facilitator.payai.network";
    const p = getPrices(c.env);

    const gateKey = [
      payTo,
      network,
      facilitatorUrl,
      p.budgetGuard,
      p.x402Oracle,
      p.evmPreflight,
      p.attestArtifact,
      p.attestBundle,
      p.diffOpenApi,
    ].join("|");

    if (!cachedGate || cachedGateKey !== gateKey) {
      const facilitatorClient = new HTTPFacilitatorClient({ url: facilitatorUrl });
      const resourceServer = new x402ResourceServer(facilitatorClient)
        .register(network, new ExactEvmScheme())
        .registerExtension(bazaarResourceServerExtension);

      const accept = (price: string) => ({
        scheme: "exact" as const,
        price,
        network,
        payTo,
      });

      cachedGate = createPreSettlementX402Middleware(
        {
          "POST /v1/state/budget-guard": {
            accepts: accept(p.budgetGuard),
            description:
              "Payer-isolated stateful shared budget cap & atomic nonce replay-protection gate on Internet Computer (ICP).",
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
          "POST /v1/oracle/x402-counterparty": {
            accepts: accept(p.x402Oracle),
            description:
              "Live x402 counterparty trust & liveness oracle checking 402 headers, official Base USDC contract, Bazaar schema, and latency.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: { targetUrl: "https://example.com/v1/paid-endpoint", method: "POST", maxAcceptableUsd: 0.1 },
                inputSchema: {
                  type: "object",
                  properties: {
                    targetUrl: { type: "string" },
                    method: { type: "string", enum: ["GET", "POST"] },
                    maxAcceptableUsd: { type: "number" },
                  },
                  required: ["targetUrl"],
                },
                output: { example: { verdict: "SAFE_TO_PAY", trustScore: 95 } },
              }),
            },
          },
          "POST /v1/guard/evm-preflight": {
            accepts: accept(p.evmPreflight),
            description:
              "Fail-closed Base Mainnet EVM transaction preflight safety gate (live eth_call simulation, eth_getCode, unlimited approval, Permit2/EIP-3009 & counterfeit USDC detection).",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: {
                  from: "0x1111111111111111111111111111111111111111",
                  to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
                  data: "0x",
                  expectOfficialBaseUsdc: true,
                },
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
                output: { example: { decision: "ALLOW", findings: [] } },
              }),
            },
          },
          "POST /v1/attest/artifact": {
            accepts: accept(p.attestArtifact),
            description:
              "Payer-bound deterministic artifact verifier & tamper-proof IC Mainnet attestation oracle.",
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
          "POST /v1/attest/bundle": {
            accepts: accept(p.attestBundle),
            description:
              "High-assurance compliance bundle: JSON Schema + Pre-Action Policy + BigInt Ledger Audit + rulesCommitmentSha256 anchored on IC Mainnet.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: {
                  agentId: "agent-treasury-01",
                  artifactType: "payout-batch",
                  action: "execute_payout",
                  amountUsd: 50,
                  payload: { batchId: "b-001" },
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
          "POST /v1/diff/breaking-openapi": {
            accepts: accept(p.diffOpenApi),
            description:
              "Exhaustive deterministic OpenAPI 3.x breaking-change auditor with memoized $ref and allOf resolution (up to 2 MB specs).",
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
                output: { example: { hasBreakingChanges: false, breakingCount: 0 } },
              }),
            },
          },
        },
        resourceServer,
        {
          getRecoverySecret: (ctx) => getRecoverySecret(ctx.env as Bindings | undefined),
          requireVerifiedPayerPaths: ["/v1/state/budget-guard"],
        },
      );
      cachedGateKey = gateKey;
    }

    return cachedGate(c, next);
  });

  // --- Cached Public Discovery & Static Assets ---
  const getDiscoveryConfig = (c: { req: { url: string }; env?: Bindings }) => ({
    origin: new URL(c.req.url).origin,
    network: c.env?.X402_NETWORK || "eip155:8453",
    facilitatorUrl: c.env?.X402_FACILITATOR_URL || "https://facilitator.payai.network",
    payTo: c.env?.EVM_PAY_TO || ZERO_ADDRESS,
    prices: getPrices(c.env),
    contactEmail: c.env?.CONTACT_EMAIL?.trim() || undefined,
  });

  app.get("/favicon.ico", () => {
    const bytes = getFaviconIcoBytes();
    const copy = new Uint8Array(bytes.byteLength);
    copy.set(bytes);
    return new Response(copy, {
      status: 200,
      headers: { "Content-Type": "image/x-icon", "Cache-Control": "public, max-age=86400" },
    });
  });

  app.get("/favicon.svg", () => {
    return new Response(FAVICON_SVG, {
      status: 200,
      headers: { "Content-Type": "image/svg+xml; charset=utf-8", "Cache-Control": "public, max-age=86400" },
    });
  });

  app.get("/.well-known/x402", (c) => {
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json(buildX402Manifest(getDiscoveryConfig(c)));
  });
  app.get("/.well-known/x402.json", (c) => {
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json(buildX402Manifest(getDiscoveryConfig(c)));
  });
  app.get("/.well-known/mcp.json", (c) => {
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json(buildMcpServerCard(getDiscoveryConfig(c)));
  });
  app.get("/.well-known/mcp/server-card.json", (c) => {
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json(buildMcpServerCard(getDiscoveryConfig(c)));
  });
  app.get("/openapi.json", (c) => {
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json(buildOpenApiSpec(getDiscoveryConfig(c)));
  });
  app.get("/llms.txt", (c) => {
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.text(buildLlmsTxt(getDiscoveryConfig(c)));
  });

  // Hardened Remote MCP Hub + Paid x402 Bridge (NO free bypass execution)
  app.post("/mcp", async (c) => {
    const hasPaymentHeader = Boolean(
      c.req.header("payment-signature") ||
        c.req.header("x-payment") ||
        c.req.header("x-settlement-recovery-token"),
    );
    const maxMcpBytes = hasPaymentHeader ? OPENAPI_MAX_BODY_BYTES : 64 * 1024;
    const mcpBounds = hasPaymentHeader
      ? { maxDepth: 64, maxKeys: 10000, maxArrayLen: 10000 }
      : { maxDepth: 12, maxKeys: 500, maxArrayLen: 500 };

    let body: JsonRpcRequest;
    try {
      body = await readBoundedJson<JsonRpcRequest>(c.req.raw, maxMcpBytes, mcpBounds);
    } catch (err) {
      if (err instanceof PayloadLimitError) {
        return c.json({ error: err.message }, 413);
      }
      return c.json(
        { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
        400,
      );
    }

    const origin = new URL(c.req.url).origin;

    // If caller supplied an x402 payment/recovery header on `tools/call`, bridge directly
    // through the hardened pre-settled `/v1/*` route so paid MCP calls execute seamlessly!
    if (body?.jsonrpc === "2.0" && body.method === "tools/call" && hasPaymentHeader) {
      const toolName = typeof body.params?.name === "string" ? body.params.name : "";
      const route = findMcpToolRoute(toolName);
      if (!route) {
        return c.json(rpcError(body.id, -32602, `Unknown tool: "${toolName}"`), 200);
      }
      const forwardHeaders = new Headers({ "Content-Type": "application/json" });
      for (const h of ["payment-signature", "x-payment", "x-settlement-recovery-token", "user-agent"]) {
        const val = c.req.header(h);
        if (val) forwardHeaders.set(h, val);
      }
      const subRes = await app.request(
        `${origin}${route.path}`,
        {
          method: "POST",
          headers: forwardHeaders,
          body: JSON.stringify(body.params?.arguments ?? {}),
        },
        c.env,
      );

      for (const expose of ["PAYMENT-REQUIRED", "PAYMENT-RESPONSE", "X-Settlement-Recovery-Token"]) {
        const hv = subRes.headers.get(expose);
        if (hv) c.header(expose, hv);
      }

      const subPayload = (await subRes
        .json()
        .catch(() => ({ error: "Upstream parse error" }))) as Record<string, unknown>;
      if (subRes.status === 200) {
        return c.json(
          rpcResult(body.id, {
            content: [{ type: "text", text: JSON.stringify(subPayload) }],
            structuredContent: subPayload,
            isError: false,
          }),
          200,
        );
      }
      return c.json(
        rpcResult(body.id, {
          content: [{ type: "text", text: JSON.stringify(subPayload) }],
          structuredContent: { httpStatus: subRes.status, ...subPayload },
          isError: true,
        }),
        subRes.status === 402 ? 402 : 200,
      );
    }

    const outcome = handleMcpRequest(body, origin);
    if (outcome.body === null) {
      return c.body(null, 202);
    }
    return c.json(outcome.body, outcome.status as 200 | 400);
  });

  app.get("/", (c) => {
    const p = getPrices(c.env);
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json({
      service: "machine-utility-foundry",
      version: "1.0.1",
      protocol: "x402",
      preSettled: true,
      network: c.env?.X402_NETWORK || "eip155:8453",
      mcpEndpoint: "/mcp",
      mcpServerCard: "/.well-known/mcp.json",
      x402Manifest: "/.well-known/x402",
      openapi: "/openapi.json",
      llmsTxt: "/llms.txt",
      verifyProxy: "/v1/verify/{receiptId}",
      endpoints: [
        { method: "POST", path: "/v1/state/budget-guard", price: p.budgetGuard },
        { method: "POST", path: "/v1/oracle/x402-counterparty", price: p.x402Oracle },
        { method: "POST", path: "/v1/guard/evm-preflight", price: p.evmPreflight },
        { method: "POST", path: "/v1/attest/artifact", price: p.attestArtifact },
        { method: "POST", path: "/v1/attest/bundle", price: p.attestBundle },
        { method: "POST", path: "/v1/diff/breaking-openapi", price: p.diffOpenApi },
      ],
    });
  });

  app.get("/health", (c) =>
    c.json({
      status: "ok",
      version: "1.0.1",
      endpointCount: 6,
      preSettled: true,
      x402Enabled: (c.env?.X402_ENABLED ?? "true").toLowerCase() !== "false",
      icpOracleConfigured: Boolean(c.env?.ICP_ORACLE_BASE_URL),
      icpBudgetGuardConfigured: Boolean(c.env?.ICP_BUDGET_GUARD_BASE_URL),
    }),
  );

  // Isolated Admin Diagnostics
  app.get("/admin/metrics", async (c) => {
    const expected = c.env?.ADMIN_METRICS_SECRET?.trim();
    if (!expected) {
      return c.json({ error: "ADMIN_METRICS_SECRET is not configured" }, 503);
    }
    const headerSecret = c.req.header("x-admin-secret")?.trim();
    const bearer = c.req.header("authorization")?.replace(/^Bearer\s+/i, "").trim();
    const supplied = headerSecret || bearer || "";
    if (!supplied || !(await sha256TimingSafeEqual(supplied, expected))) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    return c.json(telemetry.getIsolateDiagnosticSummary());
  });

  // Admin-authenticated ICP Reputation Snapshot Anchor (used by 6h autonomous crawler)
  app.post("/admin/reputation-anchor", async (c) => {
    const expected = c.env?.ADMIN_METRICS_SECRET?.trim();
    if (!expected) {
      return c.json({ error: "ADMIN_METRICS_SECRET is not configured" }, 503);
    }
    const headerSecret = c.req.header("x-admin-secret")?.trim();
    const bearer = c.req.header("authorization")?.replace(/^Bearer\s+/i, "").trim();
    const supplied = headerSecret || bearer || "";
    if (!supplied || !(await sha256TimingSafeEqual(supplied, expected))) {
      return c.json({ error: "Unauthorized" }, 401);
    }
    if (!c.env?.ICP_ORACLE_BASE_URL?.trim()) {
      return c.json({ error: "ICP_ORACLE_BASE_URL is not configured" }, 503);
    }

    let body: {
      snapshotSha256?: string;
      endpointCount?: number;
      walletCount?: number;
      totalObservationsCum?: number;
      updatedAtUtc?: string;
    };
    try {
      body = await readBoundedJson(c.req.raw, 16 * 1024, 6);
    } catch {
      return c.json({ error: "Invalid JSON body" }, 400);
    }

    if (
      !body ||
      typeof body.snapshotSha256 !== "string" ||
      !/^[a-f0-9]{64}$/.test(body.snapshotSha256)
    ) {
      return c.json({ error: "Valid 64-hex snapshotSha256 is required" }, 400);
    }

    const origin = new URL(c.req.url).origin;
    try {
      const receipt = await attestArtifact(
        {
          agentId: "foundry-reputation-crawler",
          artifactType: "x402-reputation-ledger-v1",
          payload: {
            snapshotSha256: body.snapshotSha256,
            endpointCount: Number(body.endpointCount ?? 0),
            walletCount: Number(body.walletCount ?? 0),
            totalObservationsCum: Number(body.totalObservationsCum ?? 0),
            updatedAtUtc: String(body.updatedAtUtc ?? new Date().toISOString()),
          },
          policyVersion: "reputation-v1",
        },
        {
          icpOracleBaseUrl: c.env.ICP_ORACLE_BASE_URL,
          icpSharedSecret: c.env.ICP_ORACLE_SHARED_SECRET,
          publicOrigin: origin,
          schemaSha256Override: body.snapshotSha256,
        },
      );
      return c.json(receipt, 200);
    } catch (err) {
      return c.json(
        { error: err instanceof Error ? err.message : "ICP anchor failed" },
        502,
      );
    }
  });

  // Public Cached Reputation Ledger Summary (discovery magnet -> funnels to paid $0.01 oracle)
  app.get("/v1/oracle/reputation-stats", (c) => {
    const origin = new URL(c.req.url).origin;
    c.header("Cache-Control", "public, max-age=1800");
    return c.json({
      service: "machine-utility-foundry-reputation-ledger",
      schemaVersion: REPUTATION_SNAPSHOT.schemaVersion,
      updatedAtUtc: REPUTATION_SNAPSHOT.updatedAtUtc,
      totalSweeps: REPUTATION_SNAPSHOT.totalSweeps,
      totalObservationsCum: REPUTATION_SNAPSHOT.totalObservationsCum,
      trackedEndpoints: REPUTATION_SNAPSHOT.endpointCount,
      trackedMerchantWallets: REPUTATION_SNAPSHOT.walletCount,
      snapshotSha256: REPUTATION_SNAPSHOT.snapshotSha256,
      icpAnchorReceiptId: REPUTATION_SNAPSHOT.icpAnchorReceiptId,
      icpVerifyUrl: REPUTATION_SNAPSHOT.icpAnchorReceiptId
        ? `${origin}/v1/verify/${encodeURIComponent(REPUTATION_SNAPSHOT.icpAnchorReceiptId)}`
        : null,
      paidQueryEndpoint: {
        method: "POST",
        url: `${origin}/v1/oracle/x402-counterparty`,
        price: getPrices(c.env).x402Oracle,
        network: c.env?.X402_NETWORK || "eip155:8453",
      },
    });
  });

  // Public Cached ICP Receipt Verification Proxy
  app.get("/v1/verify/:receiptId", async (c) => {
    const receiptId = c.req.param("receiptId");
    if (!/^[a-zA-Z0-9_-]{4,64}$/.test(receiptId)) {
      return c.json({ error: "Invalid receiptId format" }, 400);
    }
    const baseUrl = c.env?.ICP_ORACLE_BASE_URL?.trim().replace(/\/+$/, "");
    if (!baseUrl) {
      return c.json({ error: "Verification oracle not configured" }, 503);
    }
    const upstream = await fetch(`${baseUrl}/api/verify/${encodeURIComponent(receiptId)}`);
    if (upstream.status === 404) {
      return c.json({ found: false, receiptId }, 404);
    }
    if (!upstream.ok) {
      return c.json({ error: "Upstream verification error" }, 502);
    }
    const data = await upstream.json();
    c.header("Cache-Control", "public, max-age=300");
    return c.json({ found: true, network: "icp", immutable: true, record: data });
  });

  // =========================================================================
  // 6 Production Paid Routes (ALL return 200 OK for deterministic verdicts)
  // =========================================================================

  // 1. Stateful ICP Shared Budget & Atomic Replay-Nonce Guard ($0.015)
  app.post("/v1/state/budget-guard", async (c) => {
    const body = c.get("parsedBody") as BudgetGuardRequest;
    const payer = normalizeEvmPayerAddress(c.get("x402Payer"));
    if (!payer) {
      // Fail closed: NEVER fall back to a shared 0x0000...0000 namespace
      return c.json(
        { error: "Verified non-zero x402 payer address is required for vault isolation" },
        401,
      );
    }
    try {
      const res = await enforceStatefulBudgetGuard(body, {
        icpBudgetGuardBaseUrl: c.env.ICP_BUDGET_GUARD_BASE_URL!,
        icpBudgetGuardSecret: c.env.ICP_BUDGET_GUARD_SECRET,
        payerAddress: payer,
      });
      return c.json(res, 200);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "Budget guard error" }, 502);
    }
  });

  // 2. Stateful x402 Counterparty Trust & Reputation Oracle ($0.01)
  app.post("/v1/oracle/x402-counterparty", async (c) => {
    const body = c.get("parsedBody") as CounterpartyProbeRequest;
    const reqUrl = new URL(c.req.url);
    const res = await probeX402Counterparty(body, {
      selfOriginHost: reqUrl.hostname,
      publicOrigin: reqUrl.origin,
    });
    return c.json(res, 200);
  });

  // 3. Base Mainnet EVM Transaction Preflight Safety Gate ($0.02)
  app.post("/v1/guard/evm-preflight", async (c) => {
    const body = c.get("parsedBody") as EvmPreflightRequest;
    const res = await runEvmPreflightGuard(body);
    return c.json(res, 200);
  });

  // 4. Payer-Bound Deterministic Artifact Verifier + IC Mainnet Attestation ($0.01)
  app.post("/v1/attest/artifact", async (c) => {
    const body = c.get("parsedBody") as AttestArtifactRequest;
    const origin = new URL(c.req.url).origin;
    try {
      const receipt = await attestArtifact(body, {
        icpOracleBaseUrl: c.env.ICP_ORACLE_BASE_URL!,
        icpSharedSecret: c.env.ICP_ORACLE_SHARED_SECRET,
        publicOrigin: origin,
        payerAddress: c.get("x402Payer") ?? null,
      });
      return c.json(receipt, 200);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "Attestation error" }, 502);
    }
  });

  // 5. High-Assurance Compliance Bundle + IC Mainnet Attestation ($0.05)
  app.post("/v1/attest/bundle", async (c) => {
    const body = c.get("parsedBody") as BundleAttestRequest;
    const origin = new URL(c.req.url).origin;
    try {
      const res = await runComplianceAttestBundle(body, {
        icpOracleBaseUrl: c.env.ICP_ORACLE_BASE_URL!,
        icpSharedSecret: c.env.ICP_ORACLE_SHARED_SECRET,
        publicOrigin: origin,
        payerAddress: c.get("x402Payer") ?? null,
      });
      return c.json(res, 200);
    } catch (err) {
      return c.json({ error: err instanceof Error ? err.message : "Bundle attestation error" }, 502);
    }
  });

  // 6. Exhaustive Memoized $ref-Resolving OpenAPI 3.x Breaking-Change Auditor ($0.02, up to 2 MB)
  app.post("/v1/diff/breaking-openapi", (c) => {
    const body = c.get("parsedBody") as OpenApiDiffRequest;
    return c.json(diffOpenApiContracts(body), 200);
  });

  return app;
}

export const app = buildApp();
export default app;
