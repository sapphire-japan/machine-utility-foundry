import type { ReputationSnapshot } from "../data/reputationSnapshot.js";
import { REPUTATION_SNAPSHOT } from "../data/reputationSnapshot.js";
import { VERIFIED_CATALOG_SEED } from "../data/verifiedCatalogSeed.js";
import {
  signFoundryVerdictDigest,
  type CryptographicVerdictAttestation,
  type SsrfCheckOptions,
} from "../security.js";
import { canonicalHash } from "./canonical.js";
import {
  probeX402Counterparty,
  type CounterpartyProbeRequest,
  type CounterpartyProbeResult,
} from "./x402Counterparty.js";
import {
  recommendX402Endpoints,
  type RecommendX402Result,
} from "./x402Recommend.js";

const MAX_PARALLEL_PROBES = 4;
const MAX_RETURNED_ROUTES = 3;

export type FailoverRouteRole = "primary" | "fallback_1" | "fallback_2";

export interface RoutePlanRequest {
  need: string;
  maxPriceUsd?: number;
  maxRoutes?: number; // 1..3 (default 3)
  method?: "GET" | "POST";
  excludeSelf?: boolean;
  allowCautionFallback?: boolean; // default true (SAFE_TO_PAY ranked first, DO_NOT_PAY strictly excluded)
  requireOfficialBaseUsdc?: boolean; // default true
}

export interface ExecutableFailoverRoute {
  role: FailoverRouteRole;
  rank: number;
  url: string;
  method: "GET" | "POST";
  verdict: "SAFE_TO_PAY" | "CAUTION";
  trustScore: number;
  liveLatencyMs: number;
  paymentTerms: {
    network: string | null;
    asset: string | null;
    isOfficialBaseUsdc: boolean;
    payTo: string | null;
    amountAtomic: string | null;
    estimatedUsd: number | null;
  };
  selfListed: boolean;
  /** Full signed CounterpartyProbeResult so `foundry-x402` can seed its local verdict cache at $0 extra cost */
  counterpartyProbe: CounterpartyProbeResult;
}

export interface QuarantinedCandidateSummary {
  url: string;
  verdict: "SAFE_TO_PAY" | "CAUTION" | "DO_NOT_PAY";
  httpStatus: number | null;
  reason: string;
}

export interface RoutePlanResult {
  need: string;
  charged: boolean;
  readyToExecute: boolean;
  primaryUrl: string | null;
  executableRoutes: ExecutableFailoverRoute[];
  quarantinedOut: QuarantinedCandidateSummary[];
  totalCatalogCandidatesEvaluated: number;
  liveProbedCount: number;
  neutralityPolicy: "ZERO_SELF_PREFERENCE";
  ledgerProof: {
    updatedAtUtc: string;
    trackedLiveEndpoints: number;
    verifiedCatalogSize: number;
    snapshotSha256: string;
    icpAnchorReceiptId: string | null;
    verifyUrl: string | null;
  };
  routePlanSha256: string;
  cryptographicAttestation?: CryptographicVerdictAttestation;
  plannedAtUtc: string;
}

export interface RoutePlanOptions extends SsrfCheckOptions {
  publicOrigin?: string;
  foundryPayTo?: string;
  snapshotOverride?: ReputationSnapshot;
  precomputedRecommend?: RecommendX402Result;
  charged?: boolean;
  signingSecret?: string;
  probeFn?: (
    req: CounterpartyProbeRequest,
    opts?: SsrfCheckOptions & {
      publicOrigin?: string;
      snapshotOverride?: ReputationSnapshot;
      signingSecret?: string;
    },
  ) => Promise<CounterpartyProbeResult>;
}

function roleForIndex(idx: number): FailoverRouteRole {
  if (idx === 0) return "primary";
  if (idx === 1) return "fallback_1";
  return "fallback_2";
}

/**
 * Fast (<2ms, zero outbound HTTP) pre-settlement check so callers are NEVER charged $0.015
 * when 0 verified catalog/ledger endpoints match `need`, while preventing unpaid HTTP amplification DoS.
 */
export async function precheckRoutePlanCandidates(
  req: RoutePlanRequest,
  options?: Pick<RoutePlanOptions, "publicOrigin" | "foundryPayTo" | "snapshotOverride" | "signingSecret">,
): Promise<RecommendX402Result> {
  return recommendX402Endpoints(
    {
      need: req.need,
      maxPriceUsd: req.maxPriceUsd,
      network: (req.requireOfficialBaseUsdc ?? true) ? "eip155:8453" : undefined,
      method: req.method,
      limit: MAX_PARALLEL_PROBES,
      excludeSelf: req.excludeSelf,
    },
    {
      snapshotOverride: options?.snapshotOverride,
      publicOrigin: options?.publicOrigin,
      foundryPayTo: options?.foundryPayTo,
      charged: false,
      signingSecret: options?.signingSecret,
    },
  );
}

/**
 * Builds an empty uncharged RoutePlanResult when 0 catalog candidates match `need`.
 */
export async function buildEmptyUnchargedRoutePlan(
  req: RoutePlanRequest,
  preEval: RecommendX402Result,
  options?: Pick<RoutePlanOptions, "publicOrigin" | "snapshotOverride" | "signingSecret">,
): Promise<RoutePlanResult> {
  const plannedAtUtc = new Date().toISOString();
  const ledger = options?.snapshotOverride ?? REPUTATION_SNAPSHOT;
  const originBase = (
    options?.publicOrigin || "https://machine-utility-foundry.meritoriousmatrix00.workers.dev"
  ).replace(/\/+$/, "");
  const safeNeed = req.need.trim().slice(0, 300);

  const { sha256: routePlanSha256 } = await canonicalHash({
    need: safeNeed,
    primaryUrl: null,
    executableRoutes: [],
    snapshotSha256: ledger.snapshotSha256,
    plannedAtUtc,
  });

  const cryptographicAttestation = await signFoundryVerdictDigest(
    routePlanSha256,
    originBase,
    options?.signingSecret,
  );

  return {
    need: safeNeed,
    charged: false,
    readyToExecute: false,
    primaryUrl: null,
    executableRoutes: [],
    quarantinedOut: [],
    totalCatalogCandidatesEvaluated: preEval.totalCandidatesEvaluated,
    liveProbedCount: 0,
    neutralityPolicy: "ZERO_SELF_PREFERENCE",
    ledgerProof: {
      updatedAtUtc: ledger.updatedAtUtc,
      trackedLiveEndpoints: ledger.endpointCount,
      verifiedCatalogSize: VERIFIED_CATALOG_SEED.length,
      snapshotSha256: ledger.snapshotSha256,
      icpAnchorReceiptId: ledger.icpAnchorReceiptId,
      verifyUrl: ledger.icpAnchorReceiptId
        ? `${originBase}/v1/verify/${encodeURIComponent(ledger.icpAnchorReceiptId)}`
        : null,
    },
    routePlanSha256,
    cryptographicAttestation,
    plannedAtUtc,
  };
}

/**
 * Paid ($0.015) Parallel-Quarantined Failover Route Planner:
 *  1. Selects up to 4 top wash-filtered candidates for `need`
 *  2. Probes all candidates in parallel (`probeX402Counterparty`) to quarantine dead endpoints,
 *     live price spikes, counterfeit tokens, and split-second 402 regressions
 *  3. Ranks surviving live-verified candidates (`SAFE_TO_PAY` first) into `primary`, `fallback_1`, `fallback_2`
 *  4. Signs canonical `routePlanSha256` with Foundry's Ed25519 key + embeds individual signed probe proofs
 */
export async function planSafeFailoverRoute(
  req: RoutePlanRequest,
  options?: RoutePlanOptions,
): Promise<RoutePlanResult> {
  const plannedAtUtc = new Date().toISOString();
  const ledger = options?.snapshotOverride ?? REPUTATION_SNAPSHOT;
  const originBase = (
    options?.publicOrigin || "https://machine-utility-foundry.meritoriousmatrix00.workers.dev"
  ).replace(/\/+$/, "");
  const safeNeed = (req.need ?? "").trim().slice(0, 300);
  const maxRoutes = Math.max(1, Math.min(MAX_RETURNED_ROUTES, req.maxRoutes ?? MAX_RETURNED_ROUTES));
  const allowCaution = req.allowCautionFallback ?? true;
  const requireOfficialBaseUsdc = req.requireOfficialBaseUsdc ?? true;

  const rec =
    options?.precomputedRecommend ??
    (await precheckRoutePlanCandidates(req, {
      publicOrigin: originBase,
      foundryPayTo: options?.foundryPayTo,
      snapshotOverride: ledger,
      signingSecret: options?.signingSecret,
    }));

  if (rec.picks.length === 0) {
    return buildEmptyUnchargedRoutePlan(req, rec, {
      publicOrigin: originBase,
      snapshotOverride: ledger,
      signingSecret: options?.signingSecret,
    });
  }

  const probeCandidates = rec.picks.slice(0, MAX_PARALLEL_PROBES);
  const probeRunner = options?.probeFn ?? probeX402Counterparty;

  const probeResults = await Promise.all(
    probeCandidates.map(async (pick) => {
      const probe = await probeRunner(
        {
          targetUrl: pick.url,
          method: pick.method,
          maxAcceptableUsd: req.maxPriceUsd,
          catalogQuotedUsd: pick.priceUsd,
        },
        {
          selfOriginHost: options?.selfOriginHost,
          dnsLookup: options?.dnsLookup,
          publicOrigin: originBase,
          snapshotOverride: ledger,
          signingSecret: options?.signingSecret,
        },
      );
      return { pick, probe };
    }),
  );

  const surviving: Array<{
    pick: (typeof probeCandidates)[number];
    probe: CounterpartyProbeResult;
  }> = [];
  const quarantinedOut: QuarantinedCandidateSummary[] = [];

  for (const { pick, probe } of probeResults) {
    if (probe.httpStatus !== 402) {
      quarantinedOut.push({
        url: pick.url,
        verdict: probe.verdict,
        httpStatus: probe.httpStatus,
        reason: `Live probe returned HTTP ${String(probe.httpStatus)} instead of 402 challenge`,
      });
      continue;
    }

    if (probe.verdict === "DO_NOT_PAY") {
      const crit = probe.findings.find((f) => f.severity === "CRITICAL")?.message;
      quarantinedOut.push({
        url: pick.url,
        verdict: "DO_NOT_PAY",
        httpStatus: probe.httpStatus,
        reason: crit || "Quarantined by DO_NOT_PAY counterparty verdict",
      });
      continue;
    }

    if (probe.verdict === "CAUTION" && !allowCaution) {
      quarantinedOut.push({
        url: pick.url,
        verdict: "CAUTION",
        httpStatus: probe.httpStatus,
        reason: "Excluded by allowCautionFallback=false policy",
      });
      continue;
    }

    if (requireOfficialBaseUsdc && !probe.paymentTerms.isOfficialBaseUsdc) {
      quarantinedOut.push({
        url: pick.url,
        verdict: probe.verdict,
        httpStatus: probe.httpStatus,
        reason: "Live 402 challenge did not offer official Base Mainnet USDC",
      });
      continue;
    }

    if (
      req.maxPriceUsd !== undefined &&
      (probe.paymentTerms.estimatedUsd === null ||
        probe.paymentTerms.estimatedUsd > req.maxPriceUsd + 1e-9)
    ) {
      quarantinedOut.push({
        url: pick.url,
        verdict: probe.verdict,
        httpStatus: probe.httpStatus,
        reason: `Live price ($${String(probe.paymentTerms.estimatedUsd)}) exceeded maxPriceUsd ($${req.maxPriceUsd})`,
      });
      continue;
    }

    surviving.push({ pick, probe });
  }

  // Deterministic ranking: SAFE_TO_PAY > CAUTION, then highest live trustScore, then lowest live USD price
  surviving.sort((a, b) => {
    const tierA = a.probe.verdict === "SAFE_TO_PAY" ? 1 : 0;
    const tierB = b.probe.verdict === "SAFE_TO_PAY" ? 1 : 0;
    if (tierA !== tierB) return tierB - tierA;
    if (b.probe.trustScore !== a.probe.trustScore) return b.probe.trustScore - a.probe.trustScore;
    const priceA = a.probe.paymentTerms.estimatedUsd ?? Number.POSITIVE_INFINITY;
    const priceB = b.probe.paymentTerms.estimatedUsd ?? Number.POSITIVE_INFINITY;
    return priceA - priceB;
  });

  const executableRoutes: ExecutableFailoverRoute[] = surviving
    .slice(0, maxRoutes)
    .map(({ pick, probe }, idx) => ({
      role: roleForIndex(idx),
      rank: idx + 1,
      url: probe.targetUrl,
      method: pick.method,
      verdict: probe.verdict as "SAFE_TO_PAY" | "CAUTION",
      trustScore: probe.trustScore,
      liveLatencyMs: probe.latencyMs,
      paymentTerms: {
        network: probe.paymentTerms.network,
        asset: probe.paymentTerms.asset,
        isOfficialBaseUsdc: probe.paymentTerms.isOfficialBaseUsdc,
        payTo: probe.paymentTerms.payTo,
        amountAtomic: probe.paymentTerms.amountAtomic,
        estimatedUsd: probe.paymentTerms.estimatedUsd,
      },
      selfListed: pick.selfListed,
      counterpartyProbe: probe,
    }));

  const primaryUrl = executableRoutes[0]?.url ?? null;

  const { sha256: routePlanSha256 } = await canonicalHash({
    need: safeNeed,
    primaryUrl,
    executableRoutes: executableRoutes.map((r) => ({
      url: r.url,
      role: r.role,
      verdict: r.verdict,
      trustScore: r.trustScore,
      payTo: r.paymentTerms.payTo,
      asset: r.paymentTerms.asset,
      amountAtomic: r.paymentTerms.amountAtomic,
    })),
    snapshotSha256: ledger.snapshotSha256,
    plannedAtUtc,
  });

  const cryptographicAttestation = await signFoundryVerdictDigest(
    routePlanSha256,
    originBase,
    options?.signingSecret,
  );

  return {
    need: safeNeed,
    charged: Boolean(options?.charged),
    readyToExecute: executableRoutes.length > 0,
    primaryUrl,
    executableRoutes,
    quarantinedOut,
    totalCatalogCandidatesEvaluated: rec.totalCandidatesEvaluated,
    liveProbedCount: probeCandidates.length,
    neutralityPolicy: "ZERO_SELF_PREFERENCE",
    ledgerProof: {
      updatedAtUtc: ledger.updatedAtUtc,
      trackedLiveEndpoints: ledger.endpointCount,
      verifiedCatalogSize: VERIFIED_CATALOG_SEED.length,
      snapshotSha256: ledger.snapshotSha256,
      icpAnchorReceiptId: ledger.icpAnchorReceiptId,
      verifyUrl: ledger.icpAnchorReceiptId
        ? `${originBase}/v1/verify/${encodeURIComponent(ledger.icpAnchorReceiptId)}`
        : null,
    },
    routePlanSha256,
    cryptographicAttestation,
    plannedAtUtc,
  };
}
