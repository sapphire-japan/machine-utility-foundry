import { VERIFIED_CATALOG_SEED } from "../data/verifiedCatalogSeed.js";
import {
  REPUTATION_SNAPSHOT,
  detectWashTradeAnomaly,
  type ReputationSnapshot,
} from "../data/reputationSnapshot.js";
import { canonicalHash } from "./canonical.js";

/**
 * Hardened Honest x402 API Recommendation Oracle (v1.1.2).
 *
 * Ethical & Safety Invariants:
 *  1. Wash-Trade & Ghost Elimination: Rejects single-payer self-settled ghosts, high-ratio
 *     wash-trading bots, bait-and-switch offenders, and chronically failing endpoints.
 *  2. Strict Neutrality (Zero Self-Preference): Foundry's own endpoints receive zero score
 *     boost; if any self-hosted endpoint matches, `selfListed: true` is transparently declared,
 *     and callers may pass `excludeSelf: true`.
 *  3. Zero-Charge on Empty Results: Deterministic <2ms evaluation runs BEFORE on-chain
 *     settlement so callers are NEVER charged when `picks.length === 0`.
 */

const STOP_WORDS = new Set([
  "a", "an", "and", "api", "app", "by", "call", "data", "endpoint", "find",
  "for", "from", "get", "how", "http", "https", "i", "in", "is", "it", "json",
  "me", "my", "need", "of", "on", "or", "paid", "service", "that", "the",
  "to", "tool", "use", "using", "via", "want", "with", "x402",
]);

const SYNONYM_MAP: Record<string, string[]> = {
  twitter: ["tweet", "tweets", "x", "cashtag", "social"],
  tweet: ["twitter", "tweets", "social"],
  tweets: ["twitter", "tweet", "social"],
  x: ["twitter", "tweet", "tweets"],
  search: ["query", "serp", "exa", "find", "lookup", "web"],
  scrape: ["crawl", "extract", "markdown", "web", "reader", "fetch"],
  crawl: ["scrape", "extract", "markdown"],
  markdown: ["scrape", "extract", "reader", "web"],
  token: ["erc20", "coin", "crypto", "dex", "memecoin", "price", "honeypot"],
  honeypot: ["rug", "rugpull", "scam", "safety", "token"],
  rug: ["honeypot", "rugpull", "scam", "safety"],
  preflight: ["simulate", "simulation", "eth_call", "guard", "transaction"],
  simulate: ["preflight", "simulation", "eth_call", "transaction"],
  email: ["contact", "linkedin", "enrichment", "people", "profile"],
  linkedin: ["people", "profile", "email", "enrichment", "company"],
  proxy: ["residential", "ip", "session", "browser"],
  llm: ["chat", "completions", "inference", "openai", "gpt", "model"],
  chat: ["completions", "llm", "inference"],
  weather: ["forecast", "temperature", "rain", "climate"],
  dns: ["whois", "domain", "rdap", "spf", "dmarc"],
  whois: ["dns", "domain", "rdap"],
  trust: ["reputation", "counterparty", "score", "audit", "verify"],
  reputation: ["trust", "counterparty", "score"],
  openapi: ["swagger", "contract", "breaking", "diff", "schema"],
};

export interface RecommendX402Request {
  need: string;
  maxPriceUsd?: number;
  network?: string;
  method?: "GET" | "POST";
  limit?: number;
  excludeSelf?: boolean;
}

export interface RecommendedEndpointPick {
  rank: number;
  url: string;
  origin: string;
  method: "GET" | "POST";
  network: string;
  payTo: string;
  priceUsd: number;
  description: string;
  trustScore: number;
  relevanceScore: number;
  organicEvidence: {
    settledCalls30d: number | null;
    uniquePayers30d: number | null;
    liveProbed402: boolean;
    uptime402Rate: number | null;
    emaLatencyMs: number | null;
    washTradeFiltered: true;
    baitAndSwitchClean: true;
  };
  selfListed: boolean;
  matchedTerms: string[];
  riskFlags: string[];
}

export interface RecommendX402Result {
  need: string;
  picks: RecommendedEndpointPick[];
  totalCandidatesEvaluated: number;
  charged: boolean;
  neutralityPolicy: "ZERO_SELF_PREFERENCE";
  ledgerProof: {
    updatedAtUtc: string;
    trackedLiveEndpoints: number;
    verifiedCatalogSize: number;
    snapshotSha256: string;
    icpAnchorReceiptId: string | null;
    verifyUrl: string | null;
  };
  recommendationSha256: string;
  evaluatedAtUtc: string;
}

export interface FreeRecommendPreviewResult {
  need: string;
  matchCount: number;
  totalCandidatesEvaluated: number;
  hasVerifiedMatches: boolean;
  priceRangeUsd: { min: number; max: number } | null;
  topPreview: {
    hostHint: string;
    method: "GET" | "POST";
    network: string;
    priceUsd: number;
    trustScore: number;
    uniquePayers30d: number | null;
    selfListed: boolean;
  } | null;
  paidFullRecommendEndpoint: {
    method: "GET | POST";
    url: string;
    price: string;
    zeroChargeWhenEmpty: true;
  };
  icpAnchorReceiptId: string | null;
}

function tokenizeQuery(raw: string): { primary: string[]; expanded: Set<string> } {
  const words = raw
    .toLowerCase()
    .replace(/[^a-z0-9_/-]+/g, " ")
    .split(/\s+/)
    .map((w) => w.trim())
    .filter((w) => w.length >= 2 && !STOP_WORDS.has(w));

  const primary = Array.from(new Set(words)).slice(0, 16);
  const expanded = new Set<string>(primary);
  for (const w of primary) {
    const syns = SYNONYM_MAP[w];
    if (syns) {
      for (const s of syns) expanded.add(s);
    }
  }
  return { primary, expanded };
}

interface UnifiedCandidate {
  url: string;
  origin: string;
  host: string;
  method: "GET" | "POST";
  network: string;
  payTo: string;
  priceUsd: number;
  description: string;
  tags: string[];
  settledCalls30d: number | null;
  uniquePayers30d: number | null;
  liveProbed402: boolean;
  uptime402Rate: number | null;
  emaLatencyMs: number | null;
  baitAndSwitchCount: number;
  consecutiveFailures: number;
  washTradeSuspected: boolean;
  selfListed: boolean;
}

function buildUnifiedCandidatePool(
  ledger: ReputationSnapshot,
  foundryOrigin: string,
  foundryPayTo?: string,
): UnifiedCandidate[] {
  const cleanFoundryHost = (() => {
    try {
      return new URL(foundryOrigin).hostname.toLowerCase();
    } catch {
      return "machine-utility-foundry.meritoriousmatrix00.workers.dev";
    }
  })();
  const cleanFoundryPayTo = (foundryPayTo || "").toLowerCase();

  const pool = new Map<string, UnifiedCandidate>();

  for (const item of VERIFIED_CATALOG_SEED) {
    const selfListed =
      item.host === cleanFoundryHost ||
      (Boolean(cleanFoundryPayTo) && item.payTo.toLowerCase() === cleanFoundryPayTo);

    pool.set(item.url, {
      ...item,
      liveProbed402: false,
      uptime402Rate: null,
      emaLatencyMs: null,
      baitAndSwitchCount: 0,
      consecutiveFailures: 0,
      washTradeSuspected: detectWashTradeAnomaly(item.settledCalls30d, item.uniquePayers30d),
      selfListed,
    });
  }

  // Enrich & merge live 2h Reputation Crawler observations from Cloudflare KV
  for (const [urlKey, ep] of Object.entries(ledger.endpoints ?? {})) {
    if (!ep || typeof ep !== "object" || !ep.payTo) continue;
    const liveUsd = ep.lastLiveUsd ?? ep.catalogUsd;
    if (liveUsd === null || liveUsd <= 0) continue;

    let host = "";
    try {
      host = new URL(ep.url).hostname.toLowerCase();
    } catch {
      continue;
    }

    const existing = pool.get(urlKey);
    const calls30d = ep.settledCalls30d ?? existing?.settledCalls30d ?? null;
    const payers30d = ep.uniquePayers30d ?? existing?.uniquePayers30d ?? null;
    const wash =
      Boolean(ep.washTradeSuspected) ||
      Boolean(existing?.washTradeSuspected) ||
      detectWashTradeAnomaly(calls30d, payers30d);
    const uptime =
      ep.observations > 0 ? Number((ep.valid402Count / ep.observations).toFixed(4)) : null;
    const selfListed =
      host === cleanFoundryHost ||
      (Boolean(cleanFoundryPayTo) && ep.payTo.toLowerCase() === cleanFoundryPayTo);

    if (existing) {
      existing.priceUsd = liveUsd;
      existing.method = ep.method;
      existing.payTo = ep.payTo;
      existing.network = ep.network || existing.network;
      existing.settledCalls30d = calls30d;
      existing.uniquePayers30d = payers30d;
      existing.liveProbed402 = ep.valid402Count > 0;
      existing.uptime402Rate = uptime;
      existing.emaLatencyMs = ep.emaLatencyMs;
      existing.baitAndSwitchCount = ep.baitAndSwitchCount;
      existing.consecutiveFailures = ep.consecutiveFailures;
      existing.washTradeSuspected = wash;
      existing.selfListed = selfListed;
    } else if (ep.valid402Count > 0 && (payers30d === null || payers30d >= 2)) {
      // Newly crawled live endpoint with clean 402 response
      const pathWords = ep.url
        .replace(/^https?:\/\//, "")
        .replace(/[^a-zA-Z0-9]+/g, " ")
        .trim();
      pool.set(urlKey, {
        url: ep.url,
        origin: ep.origin,
        host,
        method: ep.method,
        network: ep.network === "base" ? "eip155:8453" : ep.network || "eip155:8453",
        payTo: ep.payTo,
        priceUsd: liveUsd,
        description: `Live-probed x402 endpoint (${pathWords.slice(0, 120)})`,
        tags: [],
        settledCalls30d: calls30d,
        uniquePayers30d: payers30d,
        liveProbed402: true,
        uptime402Rate: uptime,
        emaLatencyMs: ep.emaLatencyMs,
        baitAndSwitchCount: ep.baitAndSwitchCount,
        consecutiveFailures: ep.consecutiveFailures,
        washTradeSuspected: wash,
        selfListed,
      });
    }
  }

  return Array.from(pool.values());
}

function evaluateAndRankCandidates(
  req: RecommendX402Request,
  ledger: ReputationSnapshot,
  foundryOrigin: string,
  foundryPayTo?: string,
): { picks: RecommendedEndpointPick[]; totalEvaluated: number } {
  const { primary, expanded } = tokenizeQuery(req.need);
  const allCandidates = buildUnifiedCandidatePool(ledger, foundryOrigin, foundryPayTo);
  if (primary.length === 0) {
    return { picks: [], totalEvaluated: allCandidates.length };
  }

  const limit = Math.min(Math.max(Math.trunc(req.limit ?? 5), 1), 5);
  const normNetFilter = req.network?.trim().toLowerCase();

  const scored: Array<{ cand: UnifiedCandidate; rel: number; trust: number; total: number; matched: string[] }> = [];

  for (const cand of allCandidates) {
    // 1. Strict safety & integrity disqualifiers
    if (cand.baitAndSwitchCount > 0) continue;
    if (cand.consecutiveFailures >= 2) continue;
    if (cand.washTradeSuspected) continue;
    if (cand.uptime402Rate !== null && cand.uptime402Rate < 0.5) continue;
    if (req.excludeSelf && cand.selfListed) continue;
    if (typeof req.maxPriceUsd === "number" && cand.priceUsd > req.maxPriceUsd) continue;
    if (req.method && cand.method !== req.method) continue;
    if (normNetFilter && cand.network.toLowerCase() !== normNetFilter) continue;

    // 2. Lexical + Synonym Relevance Scoring (0..60)
    const hayUrl = cand.url.toLowerCase();
    const hayDesc = cand.description.toLowerCase();
    const hayTags = cand.tags.join(" ").toLowerCase();

    let rawRel = 0;
    const matched: string[] = [];

    for (const term of primary) {
      let hit = false;
      if (hayTags.includes(term)) {
        rawRel += 18;
        hit = true;
      }
      if (hayUrl.includes(term)) {
        rawRel += 16;
        hit = true;
      }
      if (hayDesc.includes(term)) {
        rawRel += 12;
        hit = true;
      }
      if (hit) matched.push(term);
    }

    for (const syn of expanded) {
      if (primary.includes(syn)) continue;
      if (hayTags.includes(syn) || hayUrl.includes(syn) || hayDesc.includes(syn)) {
        rawRel += 6;
        if (matched.length < 6) matched.push(syn);
      }
    }

    if (rawRel <= 0) continue;

    // Normalize relevance to 0..60 based on query length
    const maxExpectedRel = Math.max(28, primary.length * 26);
    const relScore = Math.min(60, Math.round((rawRel / maxExpectedRel) * 60));
    // Require meaningful match when multiple primary terms are supplied
    if (primary.length >= 2 && matched.length === 0) continue;

    // 3. Objective Trust & Organic Demand Score (0..40) — ZERO self-preference!
    let trust = 45; // Base score for passing wash, liveness & bait-and-switch filters
    const payers = cand.uniquePayers30d ?? 0;
    if (payers >= 100) trust += 30;
    else if (payers >= 25) trust += 24;
    else if (payers >= 10) trust += 18;
    else if (payers >= 3) trust += 12;

    if (cand.liveProbed402 && (cand.uptime402Rate ?? 1) >= 0.95) {
      trust += 15;
    }
    if (cand.emaLatencyMs !== null && cand.emaLatencyMs <= 600) {
      trust += 5;
    }
    if (cand.priceUsd <= 0.02) {
      trust += 5;
    }

    const trustScore = Math.min(100, trust);
    const total = relScore + Math.round(trustScore * 0.4);

    scored.push({ cand, rel: relScore, trust: trustScore, total, matched });
  }

  scored.sort(
    (a, b) =>
      b.total - a.total ||
      (b.cand.uniquePayers30d ?? 0) - (a.cand.uniquePayers30d ?? 0) ||
      a.cand.priceUsd - b.cand.priceUsd,
  );

  // Deduplicate max 2 picks per host so results aren't monopolized by one provider
  const hostPicked = new Map<string, number>();
  const finalPicks: RecommendedEndpointPick[] = [];

  for (const item of scored) {
    const hc = hostPicked.get(item.cand.host) ?? 0;
    if (hc >= 2) continue;
    hostPicked.set(item.cand.host, hc + 1);

    const riskFlags: string[] = [];
    if (!item.cand.liveProbed402) {
      riskFlags.push("CATALOG_VERIFIED_AWAITING_LIVE_SWEEP");
    }
    if (item.cand.priceUsd > 0.1) {
      riskFlags.push("HIGHER_UNIT_PRICE");
    }
    if (item.cand.selfListed) {
      riskFlags.push("SELF_LISTED_DISCLOSED");
    }

    finalPicks.push({
      rank: finalPicks.length + 1,
      url: item.cand.url,
      origin: item.cand.origin,
      method: item.cand.method,
      network: item.cand.network,
      payTo: item.cand.payTo,
      priceUsd: item.cand.priceUsd,
      description: item.cand.description,
      trustScore: item.trust,
      relevanceScore: item.rel,
      organicEvidence: {
        settledCalls30d: item.cand.settledCalls30d,
        uniquePayers30d: item.cand.uniquePayers30d,
        liveProbed402: item.cand.liveProbed402,
        uptime402Rate: item.cand.uptime402Rate,
        emaLatencyMs: item.cand.emaLatencyMs,
        washTradeFiltered: true,
        baitAndSwitchClean: true,
      },
      selfListed: item.cand.selfListed,
      matchedTerms: item.matched,
      riskFlags,
    });

    if (finalPicks.length >= limit) break;
  }

  return { picks: finalPicks, totalEvaluated: allCandidates.length };
}

export async function recommendX402Endpoints(
  req: RecommendX402Request,
  options?: {
    snapshotOverride?: ReputationSnapshot;
    publicOrigin?: string;
    foundryPayTo?: string;
    charged?: boolean;
  },
): Promise<RecommendX402Result> {
  const evaluatedAtUtc = new Date().toISOString();
  const ledger = options?.snapshotOverride ?? REPUTATION_SNAPSHOT;
  const originBase = (
    options?.publicOrigin || "https://machine-utility-foundry.meritoriousmatrix00.workers.dev"
  ).replace(/\/+$/, "");

  const { picks, totalEvaluated } = evaluateAndRankCandidates(
    req,
    ledger,
    originBase,
    options?.foundryPayTo,
  );
  const charged = Boolean(options?.charged) && picks.length > 0;

  const { sha256: recommendationSha256 } = await canonicalHash({
    need: req.need.trim(),
    picks: picks.map((p) => ({ url: p.url, priceUsd: p.priceUsd, trustScore: p.trustScore })),
    snapshotSha256: ledger.snapshotSha256,
    evaluatedAtUtc,
  });

  return {
    need: req.need.trim(),
    picks,
    totalCandidatesEvaluated: totalEvaluated,
    charged,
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
    recommendationSha256,
    evaluatedAtUtc,
  };
}

export function previewX402Recommendation(
  need: string,
  options?: {
    snapshotOverride?: ReputationSnapshot;
    publicOrigin?: string;
    foundryPayTo?: string;
    price?: string;
  },
): FreeRecommendPreviewResult {
  const ledger = options?.snapshotOverride ?? REPUTATION_SNAPSHOT;
  const originBase = (
    options?.publicOrigin || "https://machine-utility-foundry.meritoriousmatrix00.workers.dev"
  ).replace(/\/+$/, "");

  const { picks, totalEvaluated } = evaluateAndRankCandidates(
    { need, limit: 5 },
    ledger,
    originBase,
    options?.foundryPayTo,
  );

  const prices = picks.map((p) => p.priceUsd);
  const top = picks[0] ?? null;

  return {
    need: need.trim(),
    matchCount: picks.length,
    totalCandidatesEvaluated: totalEvaluated,
    hasVerifiedMatches: picks.length > 0,
    priceRangeUsd:
      prices.length > 0
        ? { min: Math.min(...prices), max: Math.max(...prices) }
        : null,
    topPreview: top
      ? {
          hostHint: new URL(top.url).hostname,
          method: top.method,
          network: top.network,
          priceUsd: top.priceUsd,
          trustScore: top.trustScore,
          uniquePayers30d: top.organicEvidence.uniquePayers30d,
          selfListed: top.selfListed,
        }
      : null,
    paidFullRecommendEndpoint: {
      method: "GET | POST",
      url: `${originBase}/v1/x402/recommend`,
      price: options?.price || "$0.005",
      zeroChargeWhenEmpty: true,
    },
    icpAnchorReceiptId: ledger.icpAnchorReceiptId,
  };
}
