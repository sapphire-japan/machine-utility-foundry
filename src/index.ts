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
  sanitizeContactEmail,
  usdPriceToAtomic,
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
  hmacSha256Hex,
  encodeUtf8Base64,
  decodeUtf8Base64,
  getFoundryPublicJwks,
  sanitizeUpstreamErrorMessage,
} from "./security.js";
import {
  createPreSettlementX402Middleware,
  normalizeEvmPayerAddress,
  isPlausibleX402PaymentHeader,
} from "./x402Gate.js";
import { canonicalHash, sha256Hex } from "./engines/canonical.js";
import {
  enforceStatefulBudgetGuard,
  type BudgetGuardRequest,
} from "./engines/budgetGuard.js";
import {
  probeX402Counterparty,
  type CounterpartyProbeRequest,
} from "./engines/x402Counterparty.js";
import {
  executeReputationSweep,
  loadLiveReputationSnapshot,
  saveLiveReputationSnapshot,
  recordVerifiedDeliveryOutcome,
  type DeliveryFeedbackRequest,
  type KvNamespaceLike,
} from "./reputationCrawler.js";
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
import {
  maskProviderHost,
  recommendX402Endpoints,
  previewX402Recommendation,
  type RecommendX402Request,
  type RecommendX402Result,
} from "./engines/x402Recommend.js";
import {
  buildEmptyUnchargedRoutePlan,
  planSafeFailoverRoute,
  precheckRoutePlanCandidates,
  type RoutePlanRequest,
} from "./engines/x402RoutePlan.js";
import {
  buildFacilitatorConfig,
  buildPolygonJpycAcceptOption,
  POLYGON_MAINNET_CAIP2,
  validateCdpCredentials,
} from "./cdpFacilitator.js";

export interface Bindings {
  EVM_PAY_TO?: string;
  JPYC_PAY_TO?: string;
  ENABLE_POLYGON_JPYC?: string;
  CDP_API_KEY_ID?: string;
  CDP_API_KEY_SECRET?: string;
  X402_NETWORK?: string;
  X402_FACILITATOR_URL?: string;
  X402_ENABLED?: string;
  PRICE_BUDGET_GUARD?: string;
  PRICE_X402_ORACLE?: string;
  PRICE_X402_RECOMMEND?: string;
  PRICE_X402_ROUTE_PLAN?: string;
  PRICE_EVM_PREFLIGHT?: string;
  PRICE_ATTEST_ARTIFACT?: string;
  PRICE_ATTEST_BUNDLE?: string;
  PRICE_DIFF_OPENAPI?: string;
  ICP_ORACLE_BASE_URL?: string;
  ICP_ORACLE_SHARED_SECRET?: string;
  ICP_BUDGET_GUARD_BASE_URL?: string;
  ICP_BUDGET_GUARD_SECRET?: string;
  ADMIN_METRICS_SECRET?: string;
  FOUNDRY_SIGNING_SECRET?: string;
  CONTACT_EMAIL?: string;
  PUBLIC_ORIGIN?: string;
  REPUTATION_KV?: KvNamespaceLike;
}

type Variables = {
  parsedBody?: unknown;
  bodySha256?: string;
  x402Payer?: string;
  x402Settled?: boolean;
  precomputedRecommend?: RecommendX402Result;
  precomputedRouteCandidates?: RecommendX402Result;
};

const DEFAULT_PUBLIC_ORIGIN = "https://machine-utility-foundry.meritoriousmatrix00.workers.dev";
const BASE_USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const DEFAULT_MAX_BODY_BYTES = 512 * 1024; // 512 KB
const OPENAPI_MAX_BODY_BYTES = 2 * 1024 * 1024; // 2 MB for real-world OpenAPI specs
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const PUBLIC_CACHE = "public, max-age=3600";
const VAULT_ID_RE = /^[a-zA-Z0-9._:-]{1,64}$/;
const MAX_SAFE_MICRO_USD = 1_000_000_000_000; // $1,000,000.00 ceiling prevents u64 canister overflow

/**
 * Single Source of Truth (SSOT) canonical path resolver matching Hono's decoded `c.req.path`.
 * Eliminates parser differentials between `new URL(c.req.url).pathname` and Hono route matching.
 */
function canonicalRoutePath(c: { req: { path: string } }): string {
  const collapsed = c.req.path.replace(/\/+/g, "/");
  return collapsed.length > 1 ? collapsed.replace(/\/+$/, "") : collapsed;
}

function hasRawPercentEncodedSegment(rawUrl: string): boolean {
  const start = rawUrl.indexOf("/", rawUrl.indexOf("://") + 3);
  if (start === -1) return false;
  const qIdx = rawUrl.indexOf("?", start);
  const hIdx = rawUrl.indexOf("#", start);
  const end =
    qIdx === -1 ? (hIdx === -1 ? rawUrl.length : hIdx) : hIdx === -1 ? qIdx : Math.min(qIdx, hIdx);
  const rawPath = rawUrl.slice(start, end);
  if (rawPath.startsWith("/v1/verify/")) return false;
  return /%[0-9a-fA-F]{2}/.test(rawPath);
}

function hasPlausiblePaymentAttempt(c: { req: { header: (name: string) => string | undefined } }): boolean {
  if (isPlausibleX402PaymentHeader(c.req.header("payment-signature"))) return true;
  if (isPlausibleX402PaymentHeader(c.req.header("x-payment"))) return true;
  const rec = c.req.header("x-settlement-recovery-token")?.trim();
  return Boolean(rec && rec.length >= 40 && rec.length <= 4096 && rec.includes("."));
}

function isValidEvmAddress(addr?: string): addr is `0x${string}` {
  return normalizeEvmPayerAddress(addr) !== null;
}

function getPrices(env?: Bindings) {
  return {
    budgetGuard: env?.PRICE_BUDGET_GUARD || "$0.005",
    x402Oracle: env?.PRICE_X402_ORACLE || "$0.005",
    x402Recommend: env?.PRICE_X402_RECOMMEND || "$0.005",
    x402RoutePlan: env?.PRICE_X402_ROUTE_PLAN || "$0.015",
    evmPreflight: env?.PRICE_EVM_PREFLIGHT || "$0.01",
    attestArtifact: env?.PRICE_ATTEST_ARTIFACT || "$0.005",
    attestBundle: env?.PRICE_ATTEST_BUNDLE || "$0.015",
    diffOpenApi: env?.PRICE_DIFF_OPENAPI || "$0.01",
  };
}

function extractMcpMetaPaymentSignature(params?: Record<string, unknown>): string | null {
  if (!params || typeof params !== "object") return null;
  const meta = params._meta;
  if (!meta || typeof meta !== "object" || Array.isArray(meta)) return null;
  const payment = (meta as Record<string, unknown>)["x402/payment"];
  if (typeof payment === "string") {
    const trimmed = payment.trim();
    if (!trimmed || trimmed.length > 32768) return null;
    return trimmed.startsWith("{") ? encodeUtf8Base64(trimmed) : trimmed;
  }
  if (payment && typeof payment === "object" && !Array.isArray(payment)) {
    const serialized = JSON.stringify(payment);
    if (serialized.length > 32768) return null;
    return encodeUtf8Base64(serialized);
  }
  return null;
}

function decodeBase64JsonObject(raw?: string | null): Record<string, unknown> | null {
  if (!raw || raw.length > 65536) return null;
  try {
    const parsed = JSON.parse(decodeUtf8Base64(raw));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

function getRecoverySecret(env?: Bindings): string | undefined {
  // Strictly isolated & domain-separated from ICP boundary-node shared headers!
  const adm = env?.ADMIN_METRICS_SECRET?.trim();
  return adm ? `muf-x402-recovery-v2:${adm}` : undefined;
}

function getVerdictSigningSecret(env?: Bindings): string | undefined {
  const explicit = env?.FOUNDRY_SIGNING_SECRET?.trim();
  if (explicit) return explicit;
  const adm = env?.ADMIN_METRICS_SECRET?.trim();
  return adm ? `muf-ed25519-domain-v2:${adm}` : undefined;
}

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
        body.amountMicroUsd < 0 ||
        body.amountMicroUsd > MAX_SAFE_MICRO_USD ||
        typeof body.budgetCapMicroUsd !== "number" ||
        !Number.isFinite(body.budgetCapMicroUsd) ||
        body.budgetCapMicroUsd <= 0 ||
        body.budgetCapMicroUsd > MAX_SAFE_MICRO_USD ||
        (body.maxSingleMicroUsd !== undefined &&
          (typeof body.maxSingleMicroUsd !== "number" ||
            !Number.isFinite(body.maxSingleMicroUsd) ||
            body.maxSingleMicroUsd < 0 ||
            body.maxSingleMicroUsd > MAX_SAFE_MICRO_USD))
      ) {
        return {
          status: 400,
          error:
            "Invalid fields: vaultId must match [a-zA-Z0-9._:-]{1,64}; agentId, nonce, action must be 1..128 chars; amountMicroUsd (0..1e12) and budgetCapMicroUsd (1..1e12) must be bounded numbers.",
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
    case "/v1/x402/recommend": {
      if (typeof body.need !== "string" || body.need.trim().length < 2 || body.need.trim().length > 300) {
        return { status: 400, error: "Required field: need (plain-language task string, 2..300 chars)." };
      }
      if (
        body.limit !== undefined &&
        (typeof body.limit !== "number" || !Number.isInteger(body.limit) || body.limit < 1 || body.limit > 5)
      ) {
        return { status: 400, error: "Optional field 'limit' must be an integer between 1 and 5." };
      }
      if (
        body.maxPriceUsd !== undefined &&
        (typeof body.maxPriceUsd !== "number" || !Number.isFinite(body.maxPriceUsd) || body.maxPriceUsd < 0)
      ) {
        return { status: 400, error: "Optional field 'maxPriceUsd' must be a non-negative number." };
      }
      if (body.network !== undefined && (typeof body.network !== "string" || body.network.length > 64)) {
        return { status: 400, error: "Optional field 'network' must be a CAIP-2 string (<=64 chars)." };
      }
      if (body.method !== undefined && body.method !== "GET" && body.method !== "POST") {
        return { status: 400, error: "Optional field 'method' must be 'GET' or 'POST'." };
      }
      if (body.excludeSelf !== undefined && typeof body.excludeSelf !== "boolean") {
        return { status: 400, error: "Optional field 'excludeSelf' must be a boolean." };
      }
      return null;
    }
    case "/v1/x402/route-plan": {
      if (typeof body.need !== "string" || body.need.trim().length < 2 || body.need.trim().length > 300) {
        return { status: 400, error: "Required field: need (plain-language task string, 2..300 chars)." };
      }
      if (
        body.maxRoutes !== undefined &&
        (typeof body.maxRoutes !== "number" || !Number.isInteger(body.maxRoutes) || body.maxRoutes < 1 || body.maxRoutes > 3)
      ) {
        return { status: 400, error: "Optional field 'maxRoutes' must be an integer between 1 and 3." };
      }
      if (
        body.maxPriceUsd !== undefined &&
        (typeof body.maxPriceUsd !== "number" || !Number.isFinite(body.maxPriceUsd) || body.maxPriceUsd < 0)
      ) {
        return { status: 400, error: "Optional field 'maxPriceUsd' must be a non-negative number." };
      }
      if (body.method !== undefined && body.method !== "GET" && body.method !== "POST") {
        return { status: 400, error: "Optional field 'method' must be 'GET' or 'POST'." };
      }
      for (const boolKey of ["excludeSelf", "allowCautionFallback", "requireOfficialBaseUsdc"] as const) {
        if (body[boolKey] !== undefined && typeof body[boolKey] !== "boolean") {
          return { status: 400, error: `Optional field '${boolKey}' must be a boolean.` };
        }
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
        "Accept",
        "Mcp-Protocol-Version",
        "Mcp-Session-Id",
        "Last-Event-ID",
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
        "Mcp-Session-Id",
      ],
    }),
  );

  // Structured observability logging across all /v1/* paid routes
  app.use("/v1/*", async (c, next) => {
    const startMs = Date.now();
    await next();
    const path = canonicalRoutePath(c);
    if (path === "/v1/oracle/delivery-feedback") return;
    if (c.req.method !== "POST" && path !== "/v1/x402/recommend") return;
    const p = getPrices(c.env);
    const priceMap: Record<string, string> = {
      "/v1/state/budget-guard": p.budgetGuard,
      "/v1/oracle/x402-counterparty": p.x402Oracle,
      "/v1/x402/recommend": p.x402Recommend,
      "/v1/x402/route-plan": p.x402RoutePlan,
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

  // SSOT Path Normalization + Pre-Auth Syntactic Payment Check + Pre-Payment Validation
  app.use("/v1/*", async (c, next) => {
    if (hasRawPercentEncodedSegment(c.req.url)) {
      return c.json(
        { error: "Percent-encoded route segments are forbidden on /v1/* endpoints." },
        400,
      );
    }

    const reqUrl = new URL(c.req.url);
    const path = canonicalRoutePath(c);
    if (path === "/v1/oracle/delivery-feedback") {
      await next();
      return;
    }

    const x402Enabled = (c.env?.X402_ENABLED ?? "true").toLowerCase() !== "false";
    const hasPaymentAttempt = hasPlausiblePaymentAttempt(c);
    const hasAnyRawPayHeader = Boolean(
      c.req.header("payment-signature") ||
        c.req.header("x-payment") ||
        c.req.header("x-settlement-recovery-token"),
    );

    // Reject malformed/1-byte spoofed payment headers immediately before reading body or hitting Facilitator!
    if (x402Enabled && hasAnyRawPayHeader && !hasPaymentAttempt) {
      await c.req.raw.body?.cancel().catch(() => {});
      if (c.req.header("x-settlement-recovery-token")) {
        return c.json({ error: "Malformed X-Settlement-Recovery-Token header" }, 401);
      }
      await next();
      return;
    }

    // Special GET handling for /v1/x402/recommend?need=... (Zero-Charge when 0 matches!)
    if (c.req.method === "GET" && path === "/v1/x402/recommend") {
      const rawNeed = c.req.query("need");
      if (rawNeed === undefined || rawNeed === "") {
        if (!x402Enabled || hasPaymentAttempt) {
          return c.json({ error: "Query parameter 'need' (2..300 chars) is required." }, 400);
        }
        await next();
        return;
      }
      const trimmedNeed = rawNeed.trim();
      if (trimmedNeed.length < 2 || trimmedNeed.length > 300) {
        return c.json({ error: "Query parameter 'need' must be between 2 and 300 characters." }, 400);
      }

      const maxPriceStr = c.req.query("maxPriceUsd");
      const maxPriceUsd = maxPriceStr !== undefined ? Number(maxPriceStr) : undefined;
      if (maxPriceStr !== undefined && (!Number.isFinite(maxPriceUsd) || maxPriceUsd! < 0)) {
        return c.json({ error: "Query parameter 'maxPriceUsd' must be a non-negative number." }, 400);
      }
      const limitStr = c.req.query("limit");
      const limit = limitStr !== undefined ? Number(limitStr) : undefined;
      if (limitStr !== undefined && (!Number.isInteger(limit) || limit! < 1 || limit! > 5)) {
        return c.json({ error: "Query parameter 'limit' must be an integer between 1 and 5." }, 400);
      }
      const excludeSelf = c.req.query("excludeSelf") === "true";
      const networkFilter = c.req.query("network")?.trim() || undefined;

      // Defeat unpaid maxPriceUsd/attribute binary-search oracle: only apply attribute filters on paid/test calls!
      const applyFilters = !x402Enabled || hasPaymentAttempt;
      const liveLedger = await loadLiveReputationSnapshot(c.env?.REPUTATION_KV);
      const preEval = await recommendX402Endpoints(
        {
          need: trimmedNeed,
          maxPriceUsd: applyFilters ? maxPriceUsd : undefined,
          network: applyFilters ? networkFilter : undefined,
          limit: applyFilters ? limit : undefined,
          excludeSelf: applyFilters ? excludeSelf : false,
        },
        {
          snapshotOverride: liveLedger,
          publicOrigin: reqUrl.origin,
          foundryPayTo: c.env?.EVM_PAY_TO,
          charged: false,
          signingSecret: getVerdictSigningSecret(c.env),
        },
      );

      if (preEval.picks.length === 0) {
        return c.json(preEval, 200);
      }

      const { sha256 } = await canonicalHash({ need: trimmedNeed, networkFilter, maxPriceUsd, limit });
      c.set("bodySha256", sha256);
      if (applyFilters) {
        c.set("precomputedRecommend", preEval);
      }
      await next();
      return;
    }

    if (c.req.method !== "POST") {
      await next();
      return;
    }

    if (x402Enabled && !hasPaymentAttempt) {
      if (path === "/v1/x402/recommend" || path === "/v1/x402/route-plan") {
        // Bounded 4 KB unpaid zero-match precheck so HTTP POST callers NEVER receive 402 on 0 matches!
        try {
          const tinyBody = await readBoundedJson<Record<string, unknown>>(c.req.raw, 4096, {
            maxDepth: 4,
            maxKeys: 12,
            maxArrayLen: 4,
          });
          const rawNeed = typeof tinyBody?.need === "string" ? tinyBody.need.trim() : "";
          if (rawNeed.length >= 2 && rawNeed.length <= 300) {
            const liveLedger = await loadLiveReputationSnapshot(c.env?.REPUTATION_KV);
            if (path === "/v1/x402/recommend") {
              const preEval = await recommendX402Endpoints(
                { need: rawNeed },
                {
                  snapshotOverride: liveLedger,
                  publicOrigin: reqUrl.origin,
                  foundryPayTo: c.env?.EVM_PAY_TO,
                  charged: false,
                  signingSecret: getVerdictSigningSecret(c.env),
                },
              );
              if (preEval.picks.length === 0) {
                return c.json(preEval, 200);
              }
            } else {
              const preEval = await precheckRoutePlanCandidates(
                { need: rawNeed },
                {
                  snapshotOverride: liveLedger,
                  publicOrigin: reqUrl.origin,
                  foundryPayTo: c.env?.EVM_PAY_TO,
                  signingSecret: getVerdictSigningSecret(c.env),
                },
              );
              if (preEval.picks.length === 0) {
                const emptyPlan = await buildEmptyUnchargedRoutePlan(
                  { need: rawNeed },
                  preEval,
                  {
                    snapshotOverride: liveLedger,
                    publicOrigin: reqUrl.origin,
                    signingSecret: getVerdictSigningSecret(c.env),
                  },
                );
                return c.json(emptyPlan, 200);
              }
            }
          }
        } catch {
          // Malformed/empty probe body -> fall through to standard 402 challenge
        }
        await next();
        return;
      }
      await c.req.raw.body?.cancel().catch(() => {});
      await next();
      return;
    }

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

    // For POST /v1/x402/recommend: run <2ms KV/seed match BEFORE settlement; skip charge if 0 picks!
    if (path === "/v1/x402/recommend") {
      const liveLedger = await loadLiveReputationSnapshot(c.env?.REPUTATION_KV);
      const preEval = await recommendX402Endpoints(parsed as RecommendX402Request, {
        snapshotOverride: liveLedger,
        publicOrigin: reqUrl.origin,
        foundryPayTo: c.env?.EVM_PAY_TO,
        charged: false,
        signingSecret: getVerdictSigningSecret(c.env),
      });
      if (preEval.picks.length === 0) {
        return c.json(preEval, 200);
      }
      c.set("precomputedRecommend", preEval);
    }

    // For POST /v1/x402/route-plan: run <2ms KV/seed match BEFORE settlement; skip $0.015 charge if 0 candidates!
    if (path === "/v1/x402/route-plan") {
      const liveLedger = await loadLiveReputationSnapshot(c.env?.REPUTATION_KV);
      const reqPlan = parsed as RoutePlanRequest;
      const preEval = await precheckRoutePlanCandidates(reqPlan, {
        snapshotOverride: liveLedger,
        publicOrigin: reqUrl.origin,
        foundryPayTo: c.env?.EVM_PAY_TO,
        signingSecret: getVerdictSigningSecret(c.env),
      });
      if (preEval.picks.length === 0) {
        const emptyPlan = await buildEmptyUnchargedRoutePlan(reqPlan, preEval, {
          snapshotOverride: liveLedger,
          publicOrigin: reqUrl.origin,
          signingSecret: getVerdictSigningSecret(c.env),
        });
        return c.json(emptyPlan, 200);
      }
      c.set("precomputedRouteCandidates", preEval);
    }

    const { sha256 } = await canonicalHash(parsed);
    c.set("parsedBody", parsed);
    c.set("bodySha256", sha256);

    await next();
  });

  // Hardened Pre-Settlement x402 Gate (CDP Facilitator Auto-Switch + Optional Polygon JPYC + Recovery)
  let cachedGateKey = "";
  let cachedGate: ReturnType<typeof createPreSettlementX402Middleware> | null = null;

  app.use("/v1/*", async (c, next) => {
    const path = canonicalRoutePath(c);
    if (path === "/v1/oracle/delivery-feedback") {
      await next();
      return;
    }
    if (c.req.method !== "POST" && !(c.req.method === "GET" && path === "/v1/x402/recommend")) {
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
    const enablePolygonJpyc = (c.env?.ENABLE_POLYGON_JPYC ?? "false").toLowerCase() === "true";
    const jpycPayTo = isValidEvmAddress(c.env?.JPYC_PAY_TO) ? c.env!.JPYC_PAY_TO : payTo;
    const facResolved = buildFacilitatorConfig({
      cdpApiKeyId: c.env?.CDP_API_KEY_ID,
      cdpApiKeySecret: c.env?.CDP_API_KEY_SECRET,
      fallbackFacilitatorUrl: c.env?.X402_FACILITATOR_URL,
    });
    const p = getPrices(c.env);

    const cdpSecretTag = c.env?.CDP_API_KEY_SECRET
      ? (await sha256Hex(c.env.CDP_API_KEY_SECRET)).slice(0, 16)
      : "";
    const gateKey = [
      payTo,
      jpycPayTo,
      String(enablePolygonJpyc),
      network,
      facResolved.mode,
      facResolved.url,
      c.env?.CDP_API_KEY_ID ?? "",
      cdpSecretTag,
      p.budgetGuard,
      p.x402Oracle,
      p.x402Recommend,
      p.x402RoutePlan,
      p.evmPreflight,
      p.attestArtifact,
      p.attestBundle,
      p.diffOpenApi,
    ].join("|");

    if (!cachedGate || cachedGateKey !== gateKey) {
      const facilitatorClient = new HTTPFacilitatorClient(facResolved.config);
      const resourceServer = new x402ResourceServer(facilitatorClient)
        .register(network, new ExactEvmScheme())
        .registerExtension(bazaarResourceServerExtension);

      if (enablePolygonJpyc) {
        resourceServer.register(POLYGON_MAINNET_CAIP2 as Network, new ExactEvmScheme());
      }

      const accept = (price: string) =>
        enablePolygonJpyc
          ? [
              { scheme: "exact" as const, price, network, payTo },
              buildPolygonJpycAcceptOption(price, jpycPayTo),
            ]
          : {
              scheme: "exact" as const,
              price,
              network,
              payTo,
            };

      cachedGate = createPreSettlementX402Middleware(
        {
          "GET /v1/x402/recommend": {
            accepts: accept(p.x402Recommend),
            description:
              "Neutral wash-filtered & bait-and-switch-clean x402 API recommendation oracle: describe a task in plain words (`?need=...`) and get up to 5 verified paid APIs with organic payer counts, URLs, prices, and ICP proof. Zero charge if 0 matches.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                input: { need: "twitter search" },
                inputSchema: {
                  type: "object",
                  properties: {
                    need: {
                      type: "string",
                      description: "Plain-language task need (e.g. 'twitter search', 'web scrape markdown', 'token price')",
                    },
                    maxPriceUsd: { type: "number" },
                    network: { type: "string" },
                    limit: { type: "integer" },
                  },
                  required: ["need"],
                },
                output: {
                  example: {
                    need: "twitter search",
                    charged: true,
                    neutralityPolicy: "ZERO_SELF_PREFERENCE",
                    picks: [
                      {
                        rank: 1,
                        url: "https://glim.sh/api/v1/twitter/search",
                        method: "POST",
                        network: "eip155:8453",
                        priceUsd: 0.005,
                        trustScore: 88,
                        selfListed: false,
                      },
                    ],
                  },
                },
              }),
            },
          },
          "POST /v1/x402/recommend": {
            accepts: accept(p.x402Recommend),
            description:
              "Neutral wash-filtered & bait-and-switch-clean x402 API recommendation oracle (JSON POST): returns up to 5 verified paid APIs for any task need with organic payer counts and ICP proof. Zero charge if 0 matches.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: { need: "web search", maxPriceUsd: 0.02, limit: 3 },
                inputSchema: {
                  type: "object",
                  properties: {
                    need: { type: "string" },
                    maxPriceUsd: { type: "number" },
                    network: { type: "string" },
                    method: { type: "string", enum: ["GET", "POST"] },
                    limit: { type: "integer" },
                    excludeSelf: { type: "boolean" },
                  },
                  required: ["need"],
                },
                output: {
                  example: {
                    need: "web search",
                    charged: true,
                    neutralityPolicy: "ZERO_SELF_PREFERENCE",
                    picks: [],
                  },
                },
              }),
            },
          },
          "POST /v1/x402/route-plan": {
            accepts: accept(p.x402RoutePlan),
            description:
              "Parallel-quarantined x402 failover route planner: selects top wash-filtered candidates and live-probes all candidates in parallel to return an Ed25519-signed primary + fallback execution ticket with locked paymentTerms. Zero charge if 0 matches.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: { need: "weather forecast", maxPriceUsd: 0.02, maxRoutes: 3 },
                inputSchema: {
                  type: "object",
                  properties: {
                    need: { type: "string" },
                    maxPriceUsd: { type: "number" },
                    maxRoutes: { type: "integer" },
                    method: { type: "string", enum: ["GET", "POST"] },
                    excludeSelf: { type: "boolean" },
                    allowCautionFallback: { type: "boolean" },
                    requireOfficialBaseUsdc: { type: "boolean" },
                  },
                  required: ["need"],
                },
                output: {
                  example: {
                    need: "weather forecast",
                    charged: true,
                    readyToExecute: true,
                    primaryUrl: "https://x402.tbs-digital.com/weather/current",
                    executableRoutes: [],
                  },
                },
              }),
            },
          },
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
                output: {
                  example: {
                    decision: "ALLOW",
                    stateAnchoredOnChain: true,
                    replayDetected: false,
                    remainingMicroUsd: 4990000,
                  },
                },
              }),
            },
          },
          "POST /v1/oracle/x402-counterparty": {
            accepts: accept(p.x402Oracle),
            description:
              "Live x402 counterparty trust & ICP-anchored historical reputation oracle checking 402 headers, official Base USDC contract, bait-and-switch pricing, and uptime.",
            mimeType: "application/json",
            extensions: {
              ...declareDiscoveryExtension({
                bodyType: "json",
                input: {
                  targetUrl: "https://example.com/v1/paid-endpoint",
                  method: "POST",
                  maxAcceptableUsd: 0.1,
                  catalogQuotedUsd: 0.01,
                },
                inputSchema: {
                  type: "object",
                  properties: {
                    targetUrl: { type: "string" },
                    method: { type: "string", enum: ["GET", "POST"] },
                    maxAcceptableUsd: { type: "number" },
                    catalogQuotedUsd: { type: "number" },
                  },
                  required: ["targetUrl"],
                },
                output: {
                  example: {
                    verdict: "SAFE_TO_PAY",
                    trustScore: 95,
                    paymentTerms: { isOfficialBaseUsdc: true, estimatedUsd: 0.01 },
                    historicalReputation: { knownEndpoint: true, baitAndSwitchDetected: false },
                  },
                },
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
                  runSimulation: true,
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
                    runSimulation: { type: "boolean" },
                  },
                  required: ["from", "to"],
                },
                output: {
                  example: {
                    decision: "ALLOW",
                    onChainChecks: { targetIsContract: true, simulationSucceeded: true },
                    findings: [],
                  },
                },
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
                    draft: { type: "string", enum: ["4", "7", "2019-09", "2020-12"] },
                    policyVersion: { type: "string" },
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
          getRecoveryKv: (ctx) => (ctx.env as Bindings | undefined)?.REPUTATION_KV,
          requireVerifiedPayerPaths: ["/v1/state/budget-guard"],
        },
      );
      cachedGateKey = gateKey;
    }

    return cachedGate(c, next);
  });

  // --- Cached Public Discovery & Static Assets ---
  const getDiscoveryConfig = (c: { req: { url: string }; env?: Bindings }) => {
    const facResolved = buildFacilitatorConfig({
      cdpApiKeyId: c.env?.CDP_API_KEY_ID,
      cdpApiKeySecret: c.env?.CDP_API_KEY_SECRET,
      fallbackFacilitatorUrl: c.env?.X402_FACILITATOR_URL,
    });
    return {
      origin: new URL(c.req.url).origin,
      network: c.env?.X402_NETWORK || "eip155:8453",
      facilitatorUrl: facResolved.url,
      payTo: c.env?.EVM_PAY_TO || ZERO_ADDRESS,
      enablePolygonJpyc: (c.env?.ENABLE_POLYGON_JPYC ?? "false").toLowerCase() === "true",
      jpycPayTo: c.env?.JPYC_PAY_TO || c.env?.EVM_PAY_TO || ZERO_ADDRESS,
      prices: getPrices(c.env),
      contactEmail: sanitizeContactEmail(c.env?.CONTACT_EMAIL),
    };
  };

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

  const trackDiscovery = (
    c: { env?: Bindings; executionCtx?: { waitUntil(promise: Promise<unknown>): void } },
    surface: string,
  ) => {
    telemetry.recordDiscoveryHit(surface, {
      kv: c.env?.REPUTATION_KV,
      waitUntil: (p) => {
        try {
          c.executionCtx?.waitUntil(p);
        } catch {
          // test runtime without ExecutionContext
        }
      },
    });
  };

  app.get("/.well-known/x402", (c) => {
    trackDiscovery(c, "/.well-known/x402");
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json(buildX402Manifest(getDiscoveryConfig(c)));
  });
  app.get("/.well-known/jwks.json", async (c) => {
    const signingSecret = getVerdictSigningSecret(c.env);
    if (!signingSecret) {
      return c.json({ error: "Verdict signing secret is not configured" }, 503);
    }
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json(await getFoundryPublicJwks(signingSecret));
  });
  app.get("/.well-known/x402.json", (c) => {
    trackDiscovery(c, "/.well-known/x402");
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json(buildX402Manifest(getDiscoveryConfig(c)));
  });
  app.get("/.well-known/mcp.json", (c) => {
    trackDiscovery(c, "/.well-known/mcp.json");
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json(buildMcpServerCard(getDiscoveryConfig(c)));
  });
  app.get("/.well-known/mcp/server-card.json", (c) => {
    trackDiscovery(c, "/.well-known/mcp/server-card.json");
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json(buildMcpServerCard(getDiscoveryConfig(c)));
  });
  app.get("/openapi.json", (c) => {
    trackDiscovery(c, "/openapi.json");
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json(buildOpenApiSpec(getDiscoveryConfig(c)));
  });
  app.get("/llms.txt", (c) => {
    trackDiscovery(c, "/llms.txt");
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.text(buildLlmsTxt(getDiscoveryConfig(c)));
  });

  // Public Glama Connector & Domain Ownership Verification Routes (must precede /mcp handler)
  const glamaClaimPayload = {
    $schema: "https://glama.ai/mcp/schemas/connector.json",
    claim: "glama_claim_ufF9-QSr1twgUlDgHpVzbPT1XvZ90JwV",
  };
  app.get("/mcp/.well-known/glama.json", (c) => {
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json(glamaClaimPayload, 200);
  });
  app.get("/.well-known/glama.json", (c) => {
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json(glamaClaimPayload, 200);
  });

  // MCP Streamable HTTP 2025-03-26 compliance: GET/DELETE return 405 Method Not Allowed (not 404!)
  app.on(["GET", "DELETE"], "/mcp", (c) => {
    c.header("Allow", "POST, OPTIONS");
    return c.json(
      rpcError(null, -32600, "SSE GET/DELETE stream not enabled; send JSON-RPC 2.0 requests via POST /mcp"),
      405,
    );
  });

  // Hardened Remote MCP Hub (Free Read-Only Tools + Batch JSON-RPC + @x402/mcp `_meta` & Header Paid Bridge)
  app.post("/mcp", async (c) => {
    trackDiscovery(c, "/mcp");
    const hasPaymentHeader = hasPlausiblePaymentAttempt(c);
    const maxMcpBytes = hasPaymentHeader ? OPENAPI_MAX_BODY_BYTES : DEFAULT_MAX_BODY_BYTES;
    const mcpBounds = { maxDepth: 64, maxKeys: 10000, maxArrayLen: 10000 };

    let rawBody: unknown;
    try {
      rawBody = await readBoundedJson<unknown>(c.req.raw, maxMcpBytes, mcpBounds);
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
    const p = getPrices(c.env);
    const enablePolygonJpyc = (c.env?.ENABLE_POLYGON_JPYC ?? "false").toLowerCase() === "true";
    const mcpRuntime = {
      payTo: c.env?.EVM_PAY_TO || ZERO_ADDRESS,
      network: c.env?.X402_NETWORK || "eip155:8453",
      enablePolygonJpyc,
      jpycPayTo: c.env?.JPYC_PAY_TO || c.env?.EVM_PAY_TO || ZERO_ADDRESS,
      prices: {
        "/v1/state/budget-guard": p.budgetGuard,
        "/v1/oracle/x402-counterparty": p.x402Oracle,
        "/v1/x402/recommend": p.x402Recommend,
        "/v1/x402/route-plan": p.x402RoutePlan,
        "/v1/guard/evm-preflight": p.evmPreflight,
        "/v1/attest/artifact": p.attestArtifact,
        "/v1/attest/bundle": p.attestBundle,
        "/v1/diff/breaking-openapi": p.diffOpenApi,
      },
    };

    const processSingleRpc = async (
      item: JsonRpcRequest,
    ): Promise<{ status: number; body: unknown | null; extraHeaders?: Record<string, string> }> => {
      if (!item || typeof item !== "object" || Array.isArray(item) || item.jsonrpc !== "2.0") {
        return { status: 400, body: rpcError(null, -32600, "Invalid JSON-RPC 2.0 request") };
      }

      if (item.method === "tools/call") {
        const toolName = typeof item.params?.name === "string" ? item.params.name : "";
        const route = findMcpToolRoute(toolName);
        if (!route) {
          return { status: 200, body: rpcError(item.id, -32602, `Unknown tool: "${toolName}"`) };
        }

        // 1. Free Read-Only Discovery/Verification Tools execute immediately with 0 friction!
        if (route.isFree) {
          const args = (item.params?.arguments ?? {}) as Record<string, unknown>;
          let targetPath = route.path;
          if (route.name === "verify_icp_attestation_receipt") {
            const rid = typeof args.receiptId === "string" ? args.receiptId.trim() : "";
            if (!/^[a-zA-Z0-9_-]{4,64}$/.test(rid)) {
              return {
                status: 200,
                body: rpcResult(item.id, {
                  content: [{ type: "text", text: JSON.stringify({ error: "Invalid receiptId format" }) }],
                  structuredContent: { error: "Invalid receiptId format" },
                  isError: true,
                }),
              };
            }
            targetPath = `/v1/verify/${encodeURIComponent(rid)}`;
          } else if (route.name === "preview_x402_recommendation") {
            const need = typeof args.need === "string" ? args.need.trim() : "";
            if (need.length < 2 || need.length > 300) {
              return {
                status: 200,
                body: rpcResult(item.id, {
                  content: [{ type: "text", text: JSON.stringify({ error: "Field 'need' (2..300 chars) is required" }) }],
                  structuredContent: { error: "Field 'need' (2..300 chars) is required" },
                  isError: true,
                }),
              };
            }
            targetPath = `/v1/x402/recommend-preview?need=${encodeURIComponent(need)}`;
          } else if (route.name === "report_x402_delivery_outcome") {
            const fbRes = await app.request(
              `${origin}/v1/oracle/delivery-feedback`,
              {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(args),
              },
              c.env,
            );
            const fbPayload = (await fbRes
              .json()
              .catch(() => ({ error: "Feedback parse error" }))) as Record<string, unknown>;
            return {
              status: 200,
              body: rpcResult(item.id, {
                content: [{ type: "text", text: JSON.stringify(fbPayload) }],
                structuredContent: fbPayload,
                isError: fbRes.status >= 400,
              }),
            };
          }

          const freeRes = await app.request(`${origin}${targetPath}`, { method: "GET" }, c.env);
          const freePayload = (await freeRes
            .json()
            .catch(() => ({ error: "Read error" }))) as Record<string, unknown>;
          return {
            status: 200,
            body: rpcResult(item.id, {
              content: [{ type: "text", text: JSON.stringify(freePayload) }],
              structuredContent: freePayload,
              isError: freeRes.status >= 400 && freeRes.status !== 404,
            }),
          };
        }

        // Zero-Charge Guarantee on unpaid MCP `recommend_x402_api` when 0 verified endpoints match!
        const metaPaySig = extractMcpMetaPaymentSignature(item.params);
        if (route.name === "recommend_x402_api") {
          const args = (item.params?.arguments ?? {}) as Record<string, unknown>;
          const needStr = typeof args.need === "string" ? args.need.trim() : "";
          const preErr = preValidatePaidRequest("/v1/x402/recommend", args, c.env);
          if (!preErr && needStr.length >= 2 && needStr.length <= 300) {
            const applyPaidFilters = Boolean(hasPaymentHeader || isPlausibleX402PaymentHeader(metaPaySig));
            const liveLedger = await loadLiveReputationSnapshot(c.env?.REPUTATION_KV);
            const preEval = await recommendX402Endpoints(
              applyPaidFilters ? (args as unknown as RecommendX402Request) : { need: needStr },
              {
                snapshotOverride: liveLedger,
                publicOrigin: origin,
                foundryPayTo: c.env?.EVM_PAY_TO,
                charged: false,
                signingSecret: getVerdictSigningSecret(c.env),
              },
            );
            if (preEval.picks.length === 0) {
              return {
                status: 200,
                body: rpcResult(item.id, {
                  content: [{ type: "text", text: JSON.stringify(preEval) }],
                  structuredContent: preEval,
                  isError: false,
                }),
              };
            }
          }
        } else if (route.name === "plan_safe_x402_failover_route") {
          const args = (item.params?.arguments ?? {}) as Record<string, unknown>;
          const needStr = typeof args.need === "string" ? args.need.trim() : "";
          const preErr = preValidatePaidRequest("/v1/x402/route-plan", args, c.env);
          if (!preErr && needStr.length >= 2 && needStr.length <= 300) {
            const applyPaidFilters = Boolean(hasPaymentHeader || isPlausibleX402PaymentHeader(metaPaySig));
            const liveLedger = await loadLiveReputationSnapshot(c.env?.REPUTATION_KV);
            const planReq = applyPaidFilters ? (args as unknown as RoutePlanRequest) : { need: needStr };
            const preEval = await precheckRoutePlanCandidates(planReq, {
              snapshotOverride: liveLedger,
              publicOrigin: origin,
              foundryPayTo: c.env?.EVM_PAY_TO,
              signingSecret: getVerdictSigningSecret(c.env),
            });
            if (preEval.picks.length === 0) {
              const emptyPlan = await buildEmptyUnchargedRoutePlan(planReq, preEval, {
                snapshotOverride: liveLedger,
                publicOrigin: origin,
                signingSecret: getVerdictSigningSecret(c.env),
              });
              return {
                status: 200,
                body: rpcResult(item.id, {
                  content: [{ type: "text", text: JSON.stringify(emptyPlan) }],
                  structuredContent: emptyPlan,
                  isError: false,
                }),
              };
            }
          }
        }

        // 2. Paid x402 Tool WITH standard `_meta["x402/payment"]` OR plausible HTTP payment/recovery header
        if (hasPaymentHeader || isPlausibleX402PaymentHeader(metaPaySig)) {
          const forwardHeaders = new Headers({ "Content-Type": "application/json" });
          const rawPaySigHdr = c.req.header("payment-signature");
          const rawXPayHdr = c.req.header("x-payment");
          const rawRecHdr = c.req.header("x-settlement-recovery-token");
          const ua = c.req.header("user-agent");
          if (ua) forwardHeaders.set("user-agent", ua);
          if (rawRecHdr) forwardHeaders.set("x-settlement-recovery-token", rawRecHdr);

          // Prioritize explicit PAYMENT-SIGNATURE, then `_meta["x402/payment"]` (never suppressed by stray X-PAYMENT!), then valid X-PAYMENT
          if (isPlausibleX402PaymentHeader(rawPaySigHdr)) {
            forwardHeaders.set("PAYMENT-SIGNATURE", rawPaySigHdr!);
          } else if (isPlausibleX402PaymentHeader(metaPaySig)) {
            forwardHeaders.set("PAYMENT-SIGNATURE", metaPaySig!);
          } else if (isPlausibleX402PaymentHeader(rawXPayHdr)) {
            forwardHeaders.set("PAYMENT-SIGNATURE", rawXPayHdr!);
          }

          const subRes = await app.request(
            `${origin}${route.path}`,
            {
              method: "POST",
              headers: forwardHeaders,
              body: JSON.stringify(item.params?.arguments ?? {}),
            },
            c.env,
          );

          const extraHeaders: Record<string, string> = {};
          for (const expose of ["PAYMENT-REQUIRED", "PAYMENT-RESPONSE", "X-Settlement-Recovery-Token"]) {
            const hv = subRes.headers.get(expose);
            if (hv) extraHeaders[expose] = hv;
          }

          const subPayload = (await subRes
            .json()
            .catch(() => ({ error: "Upstream parse error" }))) as Record<string, unknown>;
          if (subRes.status === 200) {
            const settleMeta = decodeBase64JsonObject(subRes.headers.get("PAYMENT-RESPONSE"));
            return {
              status: 200,
              extraHeaders,
              body: rpcResult(item.id, {
                content: [{ type: "text", text: JSON.stringify(subPayload) }],
                structuredContent: subPayload,
                isError: false,
                ...(settleMeta ? { _meta: { "x402/payment-response": settleMeta } } : {}),
              }),
            };
          }

          const challengeMeta =
            subRes.status === 402
              ? decodeBase64JsonObject(subRes.headers.get("PAYMENT-REQUIRED"))
              : null;
          const recoveryTok = extraHeaders["X-Settlement-Recovery-Token"];
          const errStructured = {
            ...(challengeMeta ? challengeMeta : {}),
            httpStatus: subRes.status,
            ...subPayload,
            ...(recoveryTok ? { settlementRecoveryToken: recoveryTok } : {}),
          };

          return {
            status: subRes.status === 402 && hasPaymentHeader ? 402 : 200,
            extraHeaders,
            body: rpcResult(item.id, {
              content: [{ type: "text", text: JSON.stringify(errStructured) }],
              structuredContent: errStructured,
              isError: true,
              ...(recoveryTok
                ? { _meta: { "x402/settlement-recovery-token": recoveryTok } }
                : {}),
            }),
          };
        }
      }

      const outcome = handleMcpRequest(item, origin, mcpRuntime);
      return { status: outcome.status, body: outcome.body };
    };

    // Support JSON-RPC 2.0 Batch Arrays (up to 5 requests; max 1 paid settlement attempt per batch to prevent Facilitator 10x DoS)
    if (Array.isArray(rawBody)) {
      if (rawBody.length === 0 || rawBody.length > 5) {
        return c.json(
          rpcError(null, -32600, "JSON-RPC batch must contain between 1 and 5 requests"),
          400,
        );
      }
      let paidCallsInBatch = 0;
      for (const entry of rawBody) {
        const rpc = entry as JsonRpcRequest;
        if (rpc?.method === "tools/call") {
          const r = findMcpToolRoute(typeof rpc.params?.name === "string" ? rpc.params.name : "");
          if (r && !r.isFree) {
            paidCallsInBatch += 1;
          }
        }
      }
      if (paidCallsInBatch > 1) {
        return c.json(
          rpcError(null, -32600, "At most 1 paid x402 tools/call is permitted per JSON-RPC batch"),
          400,
        );
      }
      const batchResponses: unknown[] = [];
      for (const entry of rawBody) {
        const res = await processSingleRpc(entry as JsonRpcRequest);
        if (res.extraHeaders) {
          for (const [hk, hv] of Object.entries(res.extraHeaders)) {
            c.header(hk, hv);
          }
        }
        if (res.body !== null) {
          batchResponses.push(res.body);
        }
      }
      if (batchResponses.length === 0) {
        return c.body(null, 202);
      }
      return c.json(batchResponses, 200);
    }

    const single = await processSingleRpc(rawBody as JsonRpcRequest);
    if (single.extraHeaders) {
      for (const [hk, hv] of Object.entries(single.extraHeaders)) {
        c.header(hk, hv);
      }
    }
    if (single.body === null) {
      return c.body(null, 202);
    }
    return c.json(single.body, single.status as 200 | 400 | 402);
  });

  app.get("/", (c) => {
    const p = getPrices(c.env);
    c.header("Cache-Control", PUBLIC_CACHE);
    return c.json({
      service: "machine-utility-foundry",
      version: "1.2.3",
      protocol: "x402",
      preSettled: true,
      network: c.env?.X402_NETWORK || "eip155:8453",
      mcpEndpoint: "/mcp",
      mcpServerCard: "/.well-known/mcp.json",
      jwks: "/.well-known/jwks.json",
      x402Manifest: "/.well-known/x402",
      openapi: "/openapi.json",
      llmsTxt: "/llms.txt",
      reputationStats: "/v1/oracle/reputation-stats",
      recommendPreview: "/v1/x402/recommend-preview?need={task}",
      verifyProxy: "/v1/verify/{receiptId}",
      deliveryFeedback: "/v1/oracle/delivery-feedback",
      endpoints: [
        { method: "GET|POST", path: "/v1/x402/recommend", price: p.x402Recommend },
        { method: "POST", path: "/v1/x402/route-plan", price: p.x402RoutePlan },
        { method: "POST", path: "/v1/state/budget-guard", price: p.budgetGuard },
        { method: "POST", path: "/v1/oracle/x402-counterparty", price: p.x402Oracle },
        { method: "POST", path: "/v1/guard/evm-preflight", price: p.evmPreflight },
        { method: "POST", path: "/v1/attest/artifact", price: p.attestArtifact },
        { method: "POST", path: "/v1/attest/bundle", price: p.attestBundle },
        { method: "POST", path: "/v1/diff/breaking-openapi", price: p.diffOpenApi },
      ],
    });
  });

  app.get("/health", async (c) => {
    const facResolved = buildFacilitatorConfig({
      cdpApiKeyId: c.env?.CDP_API_KEY_ID,
      cdpApiKeySecret: c.env?.CDP_API_KEY_SECRET,
      fallbackFacilitatorUrl: c.env?.X402_FACILITATOR_URL,
    });
    const cdpCheck = await validateCdpCredentials({
      cdpApiKeyId: c.env?.CDP_API_KEY_ID,
      cdpApiKeySecret: c.env?.CDP_API_KEY_SECRET,
    });
    const healthy = cdpCheck.valid;
    return c.json(
      {
        status: healthy ? "ok" : "degraded",
        version: "1.2.3",
        endpointCount: 8,
        freeDiscoveryCount: 4,
        preSettled: true,
        facilitatorMode: facResolved.mode,
        ...(cdpCheck.configured
          ? {
              cdpCredentialsValid: cdpCheck.valid,
              ...(cdpCheck.alg ? { cdpKeyAlg: cdpCheck.alg } : {}),
              ...(cdpCheck.error ? { cdpError: cdpCheck.error } : {}),
            }
          : {}),
        polygonJpycEnabled: (c.env?.ENABLE_POLYGON_JPYC ?? "false").toLowerCase() === "true",
        x402Enabled: (c.env?.X402_ENABLED ?? "true").toLowerCase() !== "false",
        icpOracleConfigured: Boolean(c.env?.ICP_ORACLE_BASE_URL),
        icpBudgetGuardConfigured: Boolean(c.env?.ICP_BUDGET_GUARD_BASE_URL),
        reputationKvBound: Boolean(c.env?.REPUTATION_KV),
      },
      healthy ? 200 : 503,
    );
  });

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
    if (c.env?.REPUTATION_KV) {
      await telemetry.flushPendingDiscoveryHits(c.env.REPUTATION_KV);
    }
    const persistedTodayDiscovery = await telemetry.readDailyDiscoverySummary(c.env?.REPUTATION_KV);
    return c.json({
      ...telemetry.getIsolateDiagnosticSummary(),
      persistedTodayDiscoveryUtc: persistedTodayDiscovery,
    });
  });

  // Admin-authenticated Full Live Reputation Ledger Export (powers Active Canary live candidate selection)
  app.get("/admin/reputation-ledger", async (c) => {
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
    const ledger = await loadLiveReputationSnapshot(c.env?.REPUTATION_KV, { bypassCache: true });
    return c.json(ledger, 200);
  });

  // Admin-authenticated Immediate Edge Reputation Sweep + KV Save + IC Mainnet Anchor
  app.post("/admin/reputation-sweep", async (c) => {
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

    const origin = new URL(c.req.url).origin;
    const prev = await loadLiveReputationSnapshot(c.env?.REPUTATION_KV, { bypassCache: true });
    const updated = await executeReputationSweep({
      foundryOrigin: origin,
      prevSnapshot: prev,
      kv: c.env?.REPUTATION_KV,
      pageLimit: 16,
      maxProbes: 14,
      concurrency: 6,
      icpOracleBaseUrl: c.env?.ICP_ORACLE_BASE_URL,
      icpSharedSecret: c.env?.ICP_ORACLE_SHARED_SECRET,
      // Cloudflare Edge fetch() enforces socket-level private-IP blocking natively;
      // skipping redundant DoH lookups keeps subrequests strictly <= 17 (well under CF Free 50 cap).
      ssrfOptions: { dnsLookup: async () => [] },
    });
    await saveLiveReputationSnapshot(c.env?.REPUTATION_KV, updated, {
      icpOracleBaseUrl: c.env?.ICP_ORACLE_BASE_URL,
      icpSharedSecret: c.env?.ICP_ORACLE_SHARED_SECRET,
      foundryOrigin: origin,
    });

    return c.json({
      ok: true,
      totalSweeps: updated.totalSweeps,
      totalObservationsCum: updated.totalObservationsCum,
      endpointCount: updated.endpointCount,
      walletCount: updated.walletCount,
      snapshotSha256: updated.snapshotSha256,
      icpAnchorReceiptId: updated.icpAnchorReceiptId,
      feedCursors: updated.feedCursors,
    });
  });

  // Admin-authenticated ICP Reputation Snapshot Anchor (used by manual CLI seed refreshes)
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
          policyVersion: "reputation-v1.1",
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

  // Public Cached Reputation Ledger Summary (zero KV writes on GET; Cron handles 2h sweeps)
  app.get("/v1/oracle/reputation-stats", async (c) => {
    trackDiscovery(c, "/v1/oracle/reputation-stats");
    const origin = new URL(c.req.url).origin;
    const ledger = await loadLiveReputationSnapshot(c.env?.REPUTATION_KV);
    const epValues = Object.values(ledger.endpoints ?? {});
    const recentBaitAndSwitchCount = epValues.reduce(
      (acc, ep) => acc + (ep.baitAndSwitchCount || 0),
      0,
    );
    const suspectedWashEndpointCount = epValues.filter((ep) => Boolean(ep.washTradeSuspected)).length;
    const seenSampleOrigins = new Set<string>();
    const sampleHealthyEndpoints = epValues
      .filter((ep) => ep.valid402Count > 0 && ep.baitAndSwitchCount === 0)
      .sort((a, b) => b.observations - a.observations || a.emaLatencyMs - b.emaLatencyMs)
      .filter((ep) => {
        if (seenSampleOrigins.has(ep.origin)) return false;
        seenSampleOrigins.add(ep.origin);
        return true;
      })
      .slice(0, 3)
      .map((ep) => {
        let maskedOrigin = "https://***";
        try {
          const u = new URL(ep.origin);
          maskedOrigin = `${u.protocol}//${maskProviderHost(u.hostname)}`;
        } catch {}
        return {
          origin: maskedOrigin,
          method: ep.method,
          observations: ep.observations,
          emaLatencyMs: ep.emaLatencyMs,
          lastLiveUsd: ep.lastLiveUsd,
        };
      });

    const probedUrlDigests = await Promise.all(
      epValues
        .filter((ep) => (ep.verifiedPaidSuccessCount ?? 0) > 0 || (ep.postPaymentFailureCount ?? 0) > 0)
        .map(async (ep) => (await sha256Hex(ep.url)).slice(0, 16)),
    );

    const price = getPrices(c.env).x402Oracle;
    c.header("Cache-Control", "public, max-age=300");
    return c.json({
      service: "machine-utility-foundry-reputation-ledger",
      schemaVersion: ledger.schemaVersion,
      updatedAtUtc: ledger.updatedAtUtc,
      totalSweeps: ledger.totalSweeps,
      totalObservationsCum: ledger.totalObservationsCum,
      trackedEndpoints: ledger.endpointCount,
      trackedMerchantWallets: ledger.walletCount,
      recentBaitAndSwitchCount,
      suspectedWashEndpointCount,
      snapshotSha256: ledger.snapshotSha256,
      icpAnchorReceiptId: ledger.icpAnchorReceiptId,
      icpVerifyUrl: ledger.icpAnchorReceiptId
        ? `${origin}/v1/verify/${encodeURIComponent(ledger.icpAnchorReceiptId)}`
        : null,
      probedUrlDigests,
      sampleHealthyEndpoints,
      paidQueryEndpoint: {
        method: "POST",
        url: `${origin}/v1/oracle/x402-counterparty`,
        price,
        amountAtomic: usdPriceToAtomic(price),
        network: c.env?.X402_NETWORK || "eip155:8453",
        asset: BASE_USDC_ASSET,
        payTo: c.env?.EVM_PAY_TO || ZERO_ADDRESS,
      },
    });
  });

  // Free Public x402 Recommendation Preview (zero friction -> funnels to paid /v1/x402/recommend)
  app.get("/v1/x402/recommend-preview", async (c) => {
    trackDiscovery(c, "/v1/x402/recommend-preview");
    const need = (c.req.query("need") ?? "").trim();
    if (need.length < 2 || need.length > 300) {
      return c.json({ error: "Query parameter 'need' (2..300 chars) is required." }, 400);
    }
    const origin = new URL(c.req.url).origin;
    const liveLedger = await loadLiveReputationSnapshot(c.env?.REPUTATION_KV);
    const preview = previewX402Recommendation(need, {
      snapshotOverride: liveLedger,
      publicOrigin: origin,
      foundryPayTo: c.env?.EVM_PAY_TO,
      price: getPrices(c.env).x402Recommend,
    });
    c.header("Cache-Control", "public, max-age=120");
    return c.json(preview, 200);
  });

  // Public Edge-Cached ICP Receipt Verification Proxy (negative-cached & timeout-bounded to protect canister Cycles)
  app.get("/v1/verify/:receiptId", async (c) => {
    const receiptId = c.req.param("receiptId");
    if (!/^[a-zA-Z0-9_-]{4,64}$/.test(receiptId)) {
      return c.json({ error: "Invalid receiptId format" }, 400);
    }
    const baseUrl = c.env?.ICP_ORACLE_BASE_URL?.trim().replace(/\/+$/, "");
    if (!baseUrl) {
      return c.json({ error: "Verification oracle not configured" }, 503);
    }

    const origin = new URL(c.req.url).origin;
    const cacheKeyReq = new Request(`${origin}/v1/verify/${encodeURIComponent(receiptId)}`, {
      method: "GET",
    });
    const edgeCache = (globalThis as unknown as { caches?: { default?: Cache } }).caches?.default;
    if (edgeCache) {
      const hit = await edgeCache.match(cacheKeyReq).catch(() => undefined);
      if (hit) return hit;
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 3500);
    let upstream: Response;
    try {
      upstream = await fetch(`${baseUrl}/api/verify/${encodeURIComponent(receiptId)}`, {
        signal: controller.signal,
      });
    } catch {
      return c.json({ error: "Upstream verification timeout" }, 502);
    } finally {
      clearTimeout(timer);
    }

    if (upstream.status === 404) {
      const res404 = c.json(
        { found: false, receiptId },
        404,
        { "Cache-Control": "public, max-age=60" },
      );
      if (edgeCache) {
        try {
          c.executionCtx.waitUntil(edgeCache.put(cacheKeyReq, res404.clone()));
        } catch {}
      }
      return res404;
    }
    if (!upstream.ok) {
      await upstream.body?.cancel().catch(() => {});
      return c.json({ error: "Upstream verification error" }, 502);
    }
    const rawRecord = (await upstream.json()) as Record<string, unknown>;
    const safeRecord = { ...rawRecord };
    delete safeRecord.canisterId;
    delete safeRecord.canisterUrl;
    const res200 = c.json(
      { found: true, network: "icp", immutable: true, record: safeRecord },
      200,
      { "Cache-Control": "public, max-age=300" },
    );
    if (edgeCache) {
      try {
        c.executionCtx.waitUntil(edgeCache.put(cacheKeyReq, res200.clone()));
      } catch {}
    }
    return res200;
  });

  // Free On-Chain Verified Post-Settlement Delivery & 402-Honeypot Slashing Endpoint
  app.post("/v1/oracle/delivery-feedback", async (c) => {
    let body: DeliveryFeedbackRequest;
    try {
      body = await readBoundedJson<DeliveryFeedbackRequest>(c.req.raw, 4096, {
        maxDepth: 4,
        maxKeys: 12,
        maxArrayLen: 4,
      });
    } catch (err) {
      if (err instanceof PayloadLimitError) {
        return c.json({ error: err.message }, 413);
      }
      return c.json({ error: "Invalid JSON body" }, 400);
    }
    if (!body || typeof body !== "object" || Array.isArray(body)) {
      return c.json({ error: "JSON body must be an object" }, 400);
    }
    const origin = new URL(c.req.url).origin;
    try {
      const res = await recordVerifiedDeliveryOutcome(body, {
        foundryOrigin: origin,
        kv: c.env?.REPUTATION_KV,
        icpOracleBaseUrl: c.env?.ICP_ORACLE_BASE_URL,
        icpSharedSecret: c.env?.ICP_ORACLE_SHARED_SECRET,
        ssrfOptions: { dnsLookup: async () => [] },
      });
      return c.json(res, res.recorded ? 200 : 422);
    } catch (err) {
      return c.json(
        { error: sanitizeUpstreamErrorMessage(err instanceof Error ? err.message : "Feedback error") },
        400,
      );
    }
  });

  // =========================================================================
  // 6 Production Paid Routes (ALL return 200 OK for deterministic verdicts)
  // =========================================================================

  // 1. Stateful ICP Shared Budget & Atomic Replay-Nonce Guard ($0.015)
  app.post("/v1/state/budget-guard", async (c) => {
    const body = c.get("parsedBody") as BudgetGuardRequest;
    const payer = normalizeEvmPayerAddress(c.get("x402Payer"));
    if (!payer) {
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

  // 2. Stateful x402 Counterparty Trust & Reputation Oracle ($0.005)
  app.post("/v1/oracle/x402-counterparty", async (c) => {
    const body = c.get("parsedBody") as CounterpartyProbeRequest;
    const reqUrl = new URL(c.req.url);
    const liveLedger = await loadLiveReputationSnapshot(c.env?.REPUTATION_KV);
    const res = await probeX402Counterparty(body, {
      selfOriginHost: reqUrl.hostname,
      publicOrigin: reqUrl.origin,
      snapshotOverride: liveLedger,
      signingSecret: getVerdictSigningSecret(c.env),
    });
    return c.json(res, 200);
  });

  // 2b. Neutral Wash-Filtered x402 API Recommendation Oracle ($0.005; $0.00 when 0 matches!)
  const handlePaidRecommend = async (c: {
    req: { url: string; query: (k: string) => string | undefined };
    env: Bindings;
    get: (k: keyof Variables) => unknown;
    json: (data: unknown, status: 200) => Response;
  }) => {
    const precomputed = c.get("precomputedRecommend") as RecommendX402Result | undefined;
    if (precomputed) {
      return c.json({ ...precomputed, charged: Boolean(c.get("x402Settled")) }, 200);
    }
    const reqUrl = new URL(c.req.url);
    const body = (c.get("parsedBody") ?? { need: c.req.query("need") || "" }) as RecommendX402Request;
    const liveLedger = await loadLiveReputationSnapshot(c.env?.REPUTATION_KV);
    const res = await recommendX402Endpoints(body, {
      snapshotOverride: liveLedger,
      publicOrigin: reqUrl.origin,
      foundryPayTo: c.env?.EVM_PAY_TO,
      charged: Boolean(c.get("x402Settled")),
      signingSecret: getVerdictSigningSecret(c.env),
    });
    return c.json(res, 200);
  };
  app.get("/v1/x402/recommend", (c) => handlePaidRecommend(c as never));
  app.post("/v1/x402/recommend", (c) => handlePaidRecommend(c as never));

  // 2c. Parallel-Quarantined x402 Failover Route Planner ($0.015; $0.00 when 0 matches!)
  app.post("/v1/x402/route-plan", async (c) => {
    const reqUrl = new URL(c.req.url);
    const body = c.get("parsedBody") as RoutePlanRequest;
    const liveLedger = await loadLiveReputationSnapshot(c.env?.REPUTATION_KV);
    const res = await planSafeFailoverRoute(body, {
      selfOriginHost: reqUrl.hostname,
      publicOrigin: reqUrl.origin,
      foundryPayTo: c.env?.EVM_PAY_TO,
      snapshotOverride: liveLedger,
      precomputedRecommend: c.get("precomputedRouteCandidates"),
      charged: Boolean(c.get("x402Settled")),
      signingSecret: getVerdictSigningSecret(c.env),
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

export async function runScheduledReputationSweep(env: Bindings): Promise<void> {
  const origin = (env.PUBLIC_ORIGIN || DEFAULT_PUBLIC_ORIGIN).replace(/\/+$/, "");
  const prev = await loadLiveReputationSnapshot(env.REPUTATION_KV, { bypassCache: true });
  const updated = await executeReputationSweep({
    foundryOrigin: origin,
    prevSnapshot: prev,
    kv: env.REPUTATION_KV,
    pageLimit: 16,
    maxProbes: 14,
    concurrency: 6,
    icpOracleBaseUrl: env.ICP_ORACLE_BASE_URL,
    icpSharedSecret: env.ICP_ORACLE_SHARED_SECRET,
    ssrfOptions: { dnsLookup: async () => [] },
  });
  await saveLiveReputationSnapshot(env.REPUTATION_KV, updated, {
    icpOracleBaseUrl: env.ICP_ORACLE_BASE_URL,
    icpSharedSecret: env.ICP_ORACLE_SHARED_SECRET,
    foundryOrigin: origin,
  });
}

export default {
  fetch: app.fetch,
  scheduled(_event: ScheduledEvent, env: Bindings, ctx: ExecutionContext): void {
    ctx.waitUntil(runScheduledReputationSweep(env));
  },
};
