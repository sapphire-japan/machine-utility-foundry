import {
  assertSafePublicHttpsUrlAsync,
  readBoundedText,
  PayloadLimitError,
  type SsrfCheckOptions,
} from "../security.js";
import { canonicalHash } from "./canonical.js";

/**
 * Hardened Killer Engine 1 ($0.01): Live x402 Counterparty Trust & Liveness Oracle.
 *
 * Security fixes from Red-Team v2 Audit:
 *  1. Bounded response stream reader (`readBoundedText` 64 KB cap) defeats 200 MB
 *     malicious HTTP 402 body memory bombs that previously OOM-crashed Worker isolates.
 *  2. Full async SSRF + DNS-rebinding protection (`assertSafePublicHttpsUrlAsync`)
 *     blocking `.icp0.io`, `.ic0.app`, `.caffeine.xyz`, self-origin loops, non-443
 *     ports, wildcard DNS services (`nip.io` etc.), and private A/AAAA resolutions.
 *  3. Multi-chain `accepts[]` scanning: evaluates all entries in `accepts` and selects
 *     official Base Mainnet USDC even when listed after Solana or other networks.
 */

const OFFICIAL_BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

export interface CounterpartyProbeRequest {
  targetUrl: string;
  method?: "GET" | "POST";
  maxAcceptableUsd?: number;
}

export interface CounterpartyFinding {
  code: string;
  severity: "CRITICAL" | "WARN" | "INFO";
  message: string;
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
  findings: CounterpartyFinding[];
  probeSha256: string;
  probedAtUtc: string;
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

  // Prefer official Base Mainnet USDC entry if the endpoint supports multi-chain accepts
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

export async function probeX402Counterparty(
  req: CounterpartyProbeRequest,
  ssrfOptions?: SsrfCheckOptions,
): Promise<CounterpartyProbeResult> {
  const probedAtUtc = new Date().toISOString();
  const findings: CounterpartyFinding[] = [];
  const method = req.method === "GET" ? "GET" : "POST";

  let parsedUrl: URL;
  try {
    parsedUrl = await assertSafePublicHttpsUrlAsync(req.targetUrl, ssrfOptions);
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Invalid target URL";
    findings.push({ code: "SSRF_OR_INVALID_URL", severity: "CRITICAL", message: msg });
    const { sha256 } = await canonicalHash({
      targetUrl: req.targetUrl,
      verdict: "DO_NOT_PAY",
      findings,
    });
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
      findings,
      probeSha256: sha256,
      probedAtUtc,
    };
  }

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

  // 1. Live probe target endpoint
  const start = Date.now();
  let targetRes: Response | null = null;
  try {
    targetRes = await fetchWithTimeout(parsedUrl.toString(), {
      method,
      headers: method === "POST" ? { "Content-Type": "application/json" } : {},
      body: method === "POST" ? "{}" : undefined,
    });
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
      // Drain unread response body cleanly so underlying socket is released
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
      // Bounded stream read (64 KB hard cap) for x402 v1 body challenges — prevents OOM bombs!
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
        } else if (network && !network.startsWith("eip155:") && network !== "base" && payTo && payTo.length >= 20) {
          // Non-EVM address (e.g. Solana base58) when endpoint is purely non-Base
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
        } else if (network) {
          score += 5;
          findings.push({
            code: "NON_BASE_NETWORK",
            severity: "INFO",
            message: `Endpoint settles on network "${network}" (no Base Mainnet option advertised)`,
          });
        }

        if (amountAtomic && /^\d+$/.test(amountAtomic)) {
          estimatedUsd = Number((Number(amountAtomic) / 1_000_000).toFixed(6));
          if (typeof req.maxAcceptableUsd === "number" && estimatedUsd > req.maxAcceptableUsd) {
            findings.push({
              code: "PRICE_EXCEEDS_MAX",
              severity: "CRITICAL",
              message: `Quoted price ($${estimatedUsd}) exceeds maxAcceptableUsd ($${req.maxAcceptableUsd})`,
            });
          } else {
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

  // 2. Check domain-level /.well-known/x402 manifest (cancelling unread body stream)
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
  } catch {
    // Non-fatal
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

  const hasCritical = findings.some((f) => f.severity === "CRITICAL");
  const finalScore = Math.min(100, Math.max(0, hasCritical ? Math.min(score, 45) : score));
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
    probedAtUtc,
  });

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
    findings,
    probeSha256,
    probedAtUtc,
  };
}
