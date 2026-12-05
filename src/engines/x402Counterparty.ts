import {
  assertSafePublicHttpsUrlAsync,
  readBoundedText,
  PayloadLimitError,
  parseAtomicTokenToUsd,
  recordNonFatalException,
  signFoundryVerdictDigest,
  type CryptographicVerdictAttestation,
  type SsrfCheckOptions,
} from "../security.js";
import { canonicalHash } from "./canonical.js";
import {
  REPUTATION_SNAPSHOT,
  type ReputationSnapshot,
} from "../data/reputationSnapshot.js";

/**
 * Hardened Killer Engine 1 ($0.01): Stateful x402 Counterparty Trust & Reputation Oracle.
 *
 * Combines:
 *  1. Live real-time probe (SSRF/DNS-rebinding safe, 64 KB bounded stream, multi-chain accepts)
 *  2. Accumulated ICP-anchored time-series Reputation Ledger (historical 402 uptime,
 *     EMA latency, Bazaar advertised-vs-live price bait-and-switch detection, historical
 *     price spike anomalies, and merchant `payTo` wallet track record).
 */

const OFFICIAL_BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const OFFICIAL_POLYGON_JPYC = "0xe7c3d8c9a439fede00d2600032d5db0be71c3c29";
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

export interface CounterpartyProbeRequest {
  targetUrl: string;
  method?: "GET" | "POST";
  maxAcceptableUsd?: number;
  catalogQuotedUsd?: number;
}

export interface CounterpartyFinding {
  code: string;
  severity: "CRITICAL" | "WARN" | "INFO";
  message: string;
}

export interface HistoricalReputationSummary {
  knownEndpoint: boolean;
  knownMerchantWallet: boolean;
  endpointObservations: number;
  endpointUptime402Rate: number | null;
  endpointEmaLatencyMs: number | null;
  firstSeenUtc: string | null;
  lastSeenUtc: string | null;
  catalogAdvertisedUsd: number | null;
  historicalMinUsd: number | null;
  historicalMaxUsd: number | null;
  baitAndSwitchDetected: boolean;
  priceSpikeDetected: boolean;
  settledCalls30d: number | null;
  uniquePayers30d: number | null;
  washTradeSuspected: boolean;
  verifiedPaidSuccessCount: number;
  postPaymentFailureCount: number;
  merchantWalletEndpoints: number;
  merchantHealthyRate: number | null;
  ledgerProof: {
    updatedAtUtc: string;
    trackedEndpoints: number;
    trackedWallets: number;
    snapshotSha256: string;
    icpAnchorReceiptId: string | null;
    verifyUrl: string | null;
  };
}

export interface CounterpartyProbeResult {
  verdict: "SAFE_TO_PAY" | "CAUTION" | "DO_NOT_PAY";
  trustScore: number; // 0..100
  targetUrl: string;
  httpStatus: number | null;
  latencyMs: number;
  x402Version: number | null;
  paymentTerms: {
    network: string | null;
    asset: string | null;
    isOfficialBaseUsdc: boolean;
    payTo: string | null;
    amountAtomic: string | null;
    estimatedUsd: number | null;
    hasBazaarSchema: boolean;
  };
  hasWellKnownX402: boolean;
  historicalReputation: HistoricalReputationSummary;
  findings: CounterpartyFinding[];
  probeSha256: string;
  cryptographicAttestation?: CryptographicVerdictAttestation;
  probedAtUtc: string;
}

export interface CounterpartyOracleOptions extends SsrfCheckOptions {
  publicOrigin?: string;
  snapshotOverride?: ReputationSnapshot;
  signingSecret?: string;
}

export function normalizeEndpointLookupKey(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    u.hash = "";
    const cleanPath = u.pathname.replace(/\/+$/, "") || "/";
    return `${u.protocol}//${u.hostname.toLowerCase()}${cleanPath}${u.search}`;
  } catch {
    return rawUrl.trim();
  }
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs = 4000,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal, redirect: "manual" });
  } finally {
    clearTimeout(timer);
  }
}

function selectPreferredAcceptEntry(
  acceptsRaw: unknown[],
): Record<string, unknown> | undefined {
  const entries = acceptsRaw.filter(
    (item): item is Record<string, unknown> =>
      typeof item === "object" && item !== null && !Array.isArray(item),
  );
  if (entries.length === 0) return undefined;

  const baseOfficial = entries.find((e) => {
    const net = typeof e.network === "string" ? e.network.toLowerCase() : "";
    const asset = typeof e.asset === "string" ? e.asset.toLowerCase() : "";
    return (net === "eip155:8453" || net === "base") && asset === OFFICIAL_BASE_USDC;
  });
  if (baseOfficial) return baseOfficial;

  const anyBase = entries.find((e) => {
    const net = typeof e.network === "string" ? e.network.toLowerCase() : "";
    return net === "eip155:8453" || net === "base";
  });
  return anyBase ?? entries[0];
}

function buildEmptyHistorical(
  ledger: ReputationSnapshot,
  publicOrigin?: string,
): HistoricalReputationSummary {
  const originBase = (publicOrigin || "https://machine-utility-foundry.meritoriousmatrix00.workers.dev").replace(/\/+$/, "");
  return {
    knownEndpoint: false,
    knownMerchantWallet: false,
    endpointObservations: 0,
    endpointUptime402Rate: null,
    endpointEmaLatencyMs: null,
    firstSeenUtc: null,
    lastSeenUtc: null,
    catalogAdvertisedUsd: null,
    historicalMinUsd: null,
    historicalMaxUsd: null,
    baitAndSwitchDetected: false,
    priceSpikeDetected: false,
    settledCalls30d: null,
    uniquePayers30d: null,
    washTradeSuspected: false,
    verifiedPaidSuccessCount: 0,
    postPaymentFailureCount: 0,
    merchantWalletEndpoints: 0,
    merchantHealthyRate: null,
    ledgerProof: {
      updatedAtUtc: ledger.updatedAtUtc,
      trackedEndpoints: ledger.endpointCount,
      trackedWallets: ledger.walletCount,
      snapshotSha256: ledger.snapshotSha256,
      icpAnchorReceiptId: ledger.icpAnchorReceiptId,
      verifyUrl: ledger.icpAnchorReceiptId
        ? `${originBase}/v1/verify/${encodeURIComponent(ledger.icpAnchorReceiptId)}`
        : null,
    },
  };
}

export async function probeX402Counterparty(
  req: CounterpartyProbeRequest,
  options?: CounterpartyOracleOptions,
): Promise<CounterpartyProbeResult> {
  const probedAtUtc = new Date().toISOString();
  const findings: CounterpartyFinding[] = [];
  const ledger = options?.snapshotOverride ?? REPUTATION_SNAPSHOT;
  const historical = buildEmptyHistorical(ledger, options?.publicOrigin);

  let parsedUrl: URL;
  try {
    parsedUrl = await assertSafePublicHttpsUrlAsync(req.targetUrl, options);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Invalid target URL";
    findings.push({ code: "SSRF_OR_INVALID_URL", severity: "CRITICAL", message: msg });
    const { sha256 } = await canonicalHash({
      targetUrl: req.targetUrl,
      verdict: "DO_NOT_PAY",
      findings,
    });
    const originBase = (
      options?.publicOrigin || "https://machine-utility-foundry.meritoriousmatrix00.workers.dev"
    ).replace(/\/+$/, "");
    const cryptographicAttestation = await signFoundryVerdictDigest(
      sha256,
      originBase,
      options?.signingSecret,
    );
    return {
      verdict: "DO_NOT_PAY",
      trustScore: 0,
      targetUrl: req.targetUrl,
      httpStatus: null,
      latencyMs: 0,
      x402Version: null,
      paymentTerms: {
        network: null,
        asset: null,
        isOfficialBaseUsdc: false,
        payTo: null,
        amountAtomic: null,
        estimatedUsd: null,
        hasBazaarSchema: false,
      },
      hasWellKnownX402: false,
      historicalReputation: historical,
      findings,
      probeSha256: sha256,
      cryptographicAttestation,
      probedAtUtc,
    };
  }

  // Look up historical endpoint record first so we can auto-select the endpoint's known HTTP method
  const lookupKey = normalizeEndpointLookupKey(parsedUrl.toString());
  const epHistory = Object.hasOwn(ledger.endpoints, lookupKey)
    ? ledger.endpoints[lookupKey]
    : undefined;
  const method: "GET" | "POST" =
    req.method === "GET" || req.method === "POST"
      ? req.method
      : epHistory?.method ?? "POST";

  let score = 0;
  let httpStatus: number | null = null;
  let latencyMs = 0;
  let x402Version: number | null = null;
  let network: string | null = null;
  let asset: string | null = null;
  let isOfficialBaseUsdc = false;
  let payTo: string | null = null;
  let amountAtomic: string | null = null;
  let estimatedUsd: number | null = null;
  let hasBazaarSchema = false;
  let hasWellKnownX402 = false;

  // 1. Live probe target endpoint (if default POST gets 404/405 and caller didn't force POST, auto-try GET!)
  const start = Date.now();
  let targetRes: Response | null = null;
  try {
    targetRes = await fetchWithTimeout(parsedUrl.toString(), {
      method,
      headers: method === "POST" ? { "Content-Type": "application/json" } : {},
      body: method === "POST" ? "{}" : undefined,
    });
    if (
      !req.method &&
      method === "POST" &&
      (targetRes.status === 405 || targetRes.status === 404)
    ) {
      await targetRes.body?.cancel().catch(() => {});
      targetRes = await fetchWithTimeout(parsedUrl.toString(), { method: "GET" }, 3000);
    }
    latencyMs = Date.now() - start;
    httpStatus = targetRes.status;
  } catch {
    latencyMs = Date.now() - start;
    findings.push({
      code: "ENDPOINT_UNREACHABLE",
      severity: "CRITICAL",
      message: "Target endpoint timed out or refused HTTPS connection",
    });
  }

  if (targetRes) {
    if (targetRes.status === 402) {
      score += 30;
    } else if (targetRes.status >= 300 && targetRes.status < 400) {
      findings.push({
        code: "UNEXPECTED_REDIRECT",
        severity: "CRITICAL",
        message: `Endpoint returned redirect (${targetRes.status}) instead of HTTP 402 challenge`,
      });
    } else {
      findings.push({
        code: "NOT_HTTP_402",
        severity: "CRITICAL",
        message: `Expected HTTP 402 challenge, received HTTP ${targetRes.status}`,
      });
    }

    const rawHeader =
      targetRes.headers.get("payment-required") ||
      targetRes.headers.get("PAYMENT-REQUIRED");

    let decoded: Record<string, unknown> | null = null;
    if (rawHeader) {
      await targetRes.body?.cancel().catch(() => {});
      if (rawHeader.length > 65536) {
        findings.push({
          code: "OVERSIZED_PAYMENT_HEADER",
          severity: "CRITICAL",
          message: "PAYMENT-REQUIRED header exceeds 64 KB safety bound",
        });
      } else {
        try {
          const normB64 = rawHeader.trim().replace(/-/g, "+").replace(/_/g, "/");
          decoded = JSON.parse(atob(normB64)) as Record<string, unknown>;
          score += 15;
        } catch {
          findings.push({
            code: "MALFORMED_PAYMENT_HEADER",
            severity: "CRITICAL",
            message: "PAYMENT-REQUIRED header is not valid base64 JSON",
          });
        }
      }
    } else if (targetRes.status === 402) {
      try {
        const txt = await readBoundedText(targetRes, 65536);
        decoded = JSON.parse(txt) as Record<string, unknown>;
        score += 10;
        findings.push({
          code: "LEGACY_V1_BODY_CHALLENGE",
          severity: "WARN",
          message: "Endpoint uses body-based 402 payload instead of x402 v2 PAYMENT-REQUIRED header",
        });
      } catch (err) {
        if (err instanceof PayloadLimitError) {
          findings.push({
            code: "OVERSIZED_402_RESPONSE_BODY",
            severity: "CRITICAL",
            message: "HTTP 402 response body exceeded 64 KB stream limit (aborted)",
          });
        } else {
          findings.push({
            code: "MISSING_PAYMENT_METADATA",
            severity: "CRITICAL",
            message: "HTTP 402 returned without parseable payment metadata",
          });
        }
      }
    } else {
      await targetRes.body?.cancel().catch(() => {});
    }

    if (decoded && typeof decoded === "object") {
      x402Version = typeof decoded.x402Version === "number" ? decoded.x402Version : null;
      const accepts = Array.isArray(decoded.accepts)
        ? selectPreferredAcceptEntry(decoded.accepts)
        : undefined;

      if (accepts) {
        network = typeof accepts.network === "string" ? accepts.network : null;
        asset = typeof accepts.asset === "string" ? accepts.asset : null;
        payTo = typeof accepts.payTo === "string" ? accepts.payTo : null;
        const amt = accepts.amount ?? accepts.maxAmountRequired;
        amountAtomic = typeof amt === "string" || typeof amt === "number" ? String(amt) : null;

        if (payTo && /^0x[a-fA-F0-9]{40}$/.test(payTo) && payTo.toLowerCase() !== ZERO_ADDRESS) {
          score += 15;
        } else if (
          network &&
          !network.startsWith("eip155:") &&
          network !== "base" &&
          payTo &&
          payTo.length >= 20
        ) {
          score += 10;
        } else {
          findings.push({
            code: "INVALID_PAYTO_ADDRESS",
            severity: "CRITICAL",
            message: `Suspicious or invalid payTo address: "${String(payTo)}"`,
          });
        }

        if (network === "eip155:8453" || network === "base") {
          isOfficialBaseUsdc = asset?.toLowerCase() === OFFICIAL_BASE_USDC;
          if (isOfficialBaseUsdc) {
            score += 15;
          } else {
            findings.push({
              code: "UNRECOGNIZED_BASE_ASSET",
              severity: "CRITICAL",
              message: `Asset "${String(asset)}" is NOT official Base USDC (${OFFICIAL_BASE_USDC})`,
            });
          }
        } else if (
          network === "eip155:137" &&
          asset?.toLowerCase() === OFFICIAL_POLYGON_JPYC
        ) {
          score += 15;
          findings.push({
            code: "OFFICIAL_POLYGON_JPYC",
            severity: "INFO",
            message: "Endpoint settles in official 18-decimal Polygon Mainnet JPYC",
          });
        } else if (network) {
          score += 5;
          findings.push({
            code: "NON_BASE_NETWORK",
            severity: "INFO",
            message: `Endpoint settles on network "${network}" (no Base Mainnet option advertised)`,
          });
        }

        if (amountAtomic && /^\d+$/.test(amountAtomic)) {
          estimatedUsd = parseAtomicTokenToUsd(amountAtomic, asset);
          if (
            estimatedUsd !== null &&
            typeof req.maxAcceptableUsd === "number" &&
            estimatedUsd > req.maxAcceptableUsd
          ) {
            findings.push({
              code: "PRICE_EXCEEDS_MAX",
              severity: "CRITICAL",
              message: `Quoted price ($${estimatedUsd}) exceeds maxAcceptableUsd ($${req.maxAcceptableUsd})`,
            });
          } else if (estimatedUsd !== null) {
            score += 5;
          }
        }
      } else {
        findings.push({
          code: "EMPTY_ACCEPTS_ARRAY",
          severity: "CRITICAL",
          message: "402 metadata does not advertise any valid 'accepts' payment option",
        });
      }

      const ext = decoded.extensions as Record<string, unknown> | undefined;
      if (ext && typeof ext.bazaar === "object" && ext.bazaar !== null) {
        hasBazaarSchema = true;
        score += 10;
      } else {
        findings.push({
          code: "NO_BAZAAR_SCHEMA",
          severity: "WARN",
          message: "No Bazaar input/output discovery schema declared in 402 challenge",
        });
      }
    }
  }

  // 2. Check domain-level /.well-known/x402 manifest
  try {
    const wkRes = await fetchWithTimeout(
      `${parsedUrl.origin}/.well-known/x402`,
      { method: "GET" },
      2500,
    );
    await wkRes.body?.cancel().catch(() => {});
    if (wkRes.status === 200) {
      hasWellKnownX402 = true;
      score += 5;
    }
  } catch (err) {
    recordNonFatalException("well_known_x402_probe_failed", err);
  }

  // Latency bonus
  if (httpStatus === 402 && latencyMs >= 0 && latencyMs <= 1500) {
    score += 5;
  } else if (latencyMs > 3000) {
    findings.push({
      code: "HIGH_LATENCY",
      severity: "WARN",
      message: `Slow response latency (${latencyMs}ms)`,
    });
  }

  // 3. Enrich with ICP-Anchored Time-Series Reputation Ledger (Data Moat!)
  if (epHistory) {
    historical.knownEndpoint = true;
    historical.endpointObservations = epHistory.observations;
    historical.endpointUptime402Rate =
      epHistory.observations > 0
        ? Number((epHistory.valid402Count / epHistory.observations).toFixed(4))
        : null;
    historical.endpointEmaLatencyMs = epHistory.emaLatencyMs;
    historical.firstSeenUtc = epHistory.firstSeenUtc;
    historical.lastSeenUtc = epHistory.lastSeenUtc;
    historical.catalogAdvertisedUsd = epHistory.catalogUsd;
    historical.historicalMinUsd = epHistory.minLiveUsd;
    historical.historicalMaxUsd = epHistory.maxLiveUsd;
    historical.settledCalls30d = epHistory.settledCalls30d ?? null;
    historical.uniquePayers30d = epHistory.uniquePayers30d ?? null;
    historical.washTradeSuspected = Boolean(epHistory.washTradeSuspected);
    historical.verifiedPaidSuccessCount = epHistory.verifiedPaidSuccessCount ?? 0;
    historical.postPaymentFailureCount = epHistory.postPaymentFailureCount ?? 0;

    if (historical.postPaymentFailureCount > 0) {
      const established =
        historical.verifiedPaidSuccessCount >= 1 ||
        (!historical.washTradeSuspected &&
          historical.uniquePayers30d !== null &&
          historical.uniquePayers30d >= 10);
      const organicBaseline =
        !historical.washTradeSuspected && historical.uniquePayers30d !== null
          ? historical.uniquePayers30d
          : 0;
      const paidTotal =
        Math.max(historical.verifiedPaidSuccessCount, organicBaseline) +
        historical.postPaymentFailureCount;
      const failRate = historical.postPaymentFailureCount / paidTotal;
      const isHardFraud =
        (!established && historical.postPaymentFailureCount >= 1) ||
        (established && historical.postPaymentFailureCount >= 3 && failRate >= 0.5);

      if (isHardFraud) {
        findings.push({
          code: "POST_SETTLEMENT_DELIVERY_FRAUD",
          severity: "CRITICAL",
          message: `Endpoint has ${historical.postPaymentFailureCount} on-chain payer-verified post-payment delivery failure(s) (${Math.round(failRate * 100)}% failure rate — 402 honeypot risk)`,
        });
      } else {
        score -= 20;
        findings.push({
          code: "POST_SETTLEMENT_DELIVERY_DEGRADATION",
          severity: "WARN",
          message: `Endpoint has ${historical.postPaymentFailureCount} isolated post-payment failure(s) against established usage; monitor delivery schema`,
        });
      }
    } else if (historical.verifiedPaidSuccessCount > 0) {
      score += 5;
    }

    if (historical.washTradeSuspected) {
      score -= 20;
      findings.push({
        code: "WASH_TRADING_SUSPECTED",
        severity: "WARN",
        message: `Suspected wash-traded popularity (${historical.settledCalls30d} calls from only ${historical.uniquePayers30d} unique payer(s) in 30d)`,
      });
    } else if (
      historical.uniquePayers30d !== null &&
      historical.uniquePayers30d >= 5
    ) {
      score += 5;
    }

    if (
      historical.endpointUptime402Rate !== null &&
      epHistory.observations >= 2 &&
      historical.endpointUptime402Rate < 0.5
    ) {
      score -= 15;
      findings.push({
        code: "HISTORICAL_CHRONIC_INSTABILITY",
        severity: "WARN",
        message: `Historical 402 uptime is only ${(historical.endpointUptime402Rate * 100).toFixed(1)}% across ${epHistory.observations} observations`,
      });
    } else if (
      historical.endpointUptime402Rate !== null &&
      historical.endpointUptime402Rate >= 0.95 &&
      epHistory.baitAndSwitchCount === 0
    ) {
      score += 5;
    }

    if (
      estimatedUsd !== null &&
      epHistory.minLiveUsd !== null &&
      epHistory.minLiveUsd > 0 &&
      estimatedUsd > epHistory.minLiveUsd * 3
    ) {
      historical.priceSpikeDetected = true;
      findings.push({
        code: "HISTORICAL_PRICE_SPIKE",
        severity: "CRITICAL",
        message: `Live price ($${estimatedUsd}) spiked >3x above historical baseline ($${epHistory.minLiveUsd})`,
      });
    }
  }

  const refCatalogUsd =
    typeof req.catalogQuotedUsd === "number"
      ? req.catalogQuotedUsd
      : epHistory?.catalogUsd ?? null;

  if (
    estimatedUsd !== null &&
    refCatalogUsd !== null &&
    refCatalogUsd >= 0 &&
    estimatedUsd > refCatalogUsd * 1.05 + 0.000001
  ) {
    historical.baitAndSwitchDetected = true;
    findings.push({
      code: "BAZAAR_PRICE_BAIT_AND_SWITCH",
      severity: "CRITICAL",
      message: `Live 402 challenge demands $${estimatedUsd}, exceeding advertised Bazaar price ($${refCatalogUsd})`,
    });
  } else if (epHistory && epHistory.baitAndSwitchCount > 0) {
    historical.baitAndSwitchDetected = true;
    findings.push({
      code: "PAST_BAIT_AND_SWITCH_RECORDED",
      severity: "CRITICAL",
      message: `Endpoint has ${epHistory.baitAndSwitchCount} recorded price bait-and-switch incident(s) in ledger`,
    });
  }

  const walletKey = (payTo ?? epHistory?.payTo ?? "").toLowerCase();
  const walletHistory =
    walletKey && Object.hasOwn(ledger.wallets, walletKey)
      ? ledger.wallets[walletKey]
      : undefined;
  if (walletHistory) {
    historical.knownMerchantWallet = true;
    historical.merchantWalletEndpoints = walletHistory.endpointCount;
    historical.merchantHealthyRate =
      walletHistory.totalObservations > 0
        ? Number((walletHistory.healthyCount / walletHistory.totalObservations).toFixed(4))
        : null;

    if (walletHistory.baitAndSwitchCount > 0) {
      findings.push({
        code: "MERCHANT_WALLET_TAINTED",
        severity: "CRITICAL",
        message: `Merchant wallet ${walletHistory.payTo} has ${walletHistory.baitAndSwitchCount} bait-and-switch incident(s) across endpoints`,
      });
    } else if (
      historical.merchantHealthyRate !== null &&
      historical.merchantHealthyRate >= 0.9 &&
      walletHistory.totalObservations >= 2
    ) {
      score += 5;
    }
  }

  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  const cappedByWash = historical.washTradeSuspected ? Math.min(score, 75) : score;
  const finalScore = Math.min(100, Math.max(0, hasCritical ? Math.min(cappedByWash, 45) : cappedByWash));
  const verdict: "SAFE_TO_PAY" | "CAUTION" | "DO_NOT_PAY" = hasCritical
    ? "DO_NOT_PAY"
    : finalScore >= 80
      ? "SAFE_TO_PAY"
      : "CAUTION";

  const { sha256: probeSha256 } = await canonicalHash({
    targetUrl: parsedUrl.toString(),
    verdict,
    trustScore: finalScore,
    payTo,
    asset,
    amountAtomic,
    ledgerSnapshotSha256: ledger.snapshotSha256,
    probedAtUtc,
  });

  const originBase = (
    options?.publicOrigin || "https://machine-utility-foundry.meritoriousmatrix00.workers.dev"
  ).replace(/\/+$/, "");
  const cryptographicAttestation = await signFoundryVerdictDigest(
    probeSha256,
    originBase,
    options?.signingSecret,
  );

  return {
    verdict,
    trustScore: finalScore,
    targetUrl: parsedUrl.toString(),
    httpStatus,
    latencyMs,
    x402Version,
    paymentTerms: {
      network,
      asset,
      isOfficialBaseUsdc,
      payTo,
      amountAtomic,
      estimatedUsd,
      hasBazaarSchema,
    },
    hasWellKnownX402,
    historicalReputation: historical,
    findings,
    probeSha256,
    cryptographicAttestation,
    probedAtUtc,
  };
}
