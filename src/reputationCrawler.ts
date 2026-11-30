import {
  assertSafePublicHttpsUrlAsync,
  readBoundedText,
  type SsrfCheckOptions,
} from "./security.js";
import { canonicalHash } from "./engines/canonical.js";
import { attestArtifact } from "./engines/icpBridge.js";
import {
  REPUTATION_SNAPSHOT,
  detectWashTradeAnomaly,
  type EndpointReputationRecord,
  type WalletReputationRecord,
  type ReputationSnapshot,
} from "./data/reputationSnapshot.js";

export { detectWashTradeAnomaly };

/**
 * Hardened Autonomous x402 Ecosystem Reputation Crawler & Edge KV Store (v1.1.0).
 *
 * Remediates all v3 Third-Party Audit CRITICAL/HIGH findings:
 *  1. Uses `assertSafePublicHttpsUrlAsync` (blocks private IPs, DNS rebinding, wildcard DNS,
 *     CGNAT, IPv6 mapped literals, and ICP/Caffeine domains).
 *  2. Enforces strict format & byte-length bounds on `payTo`, `network`, and URL keys, and
 *     eliminates `__proto__` / `constructor` prototype pollution vectors.
 *  3. Paginates cleanly across BOTH Coinbase CDP Bazaar (90k+ items) and PayAI Bazaar (18k+ items)
 *     using persistent `feedCursors` and small bounded pages so streams never truncate JSON.
 *  4. Runs natively on Cloudflare Workers Cron Triggers + `REPUTATION_KV` + live IC Mainnet
 *     anchoring (zero Git repository bloat, zero GitHub Secrets dependency).
 */

const OFFICIAL_BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const POLYGON_JPYC_LOWER = "0xe7c3d8c9a439fede00d2600032d5db0be71c3c29";
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const KV_LEDGER_KEY = "reputation:ledger:v1";

const CDP_FEED_BASE = "https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources";
const CDP_SEARCH_BASE = "https://api.cdp.coinbase.com/platform/v2/x402/discovery/search";
const PAYAI_FEED_BASE = "https://facilitator.payai.network/discovery/resources";
const SEARCH_ROTATION_TERMS = ["api", "search", "crypto", "agent", "data", "trust", "token", "web"];

export function parseAtomicTokenToUsd(rawAmt: unknown, assetAddr: unknown): number | null {
  if (rawAmt === undefined || rawAmt === null) return null;
  const s = String(rawAmt).trim();
  if (!/^\d{1,26}$/.test(s)) return null;
  const assetLower = typeof assetAddr === "string" ? assetAddr.toLowerCase() : "";
  if (assetLower === POLYGON_JPYC_LOWER) {
    // 18-decimal JPYC -> approx USD at 155 JPY/USD (prevents 10^12x 6-decimal miscalculation!)
    const jpy = Number(s) / 1e18;
    return Number.isFinite(jpy) ? Number((jpy / 155).toFixed(6)) : null;
  }
  if (s.length > 15) {
    // Generic 18-decimal ERC-20 safety fallback
    const units18 = Number(s) / 1e18;
    return Number.isFinite(units18) ? Number(units18.toFixed(6)) : null;
  }
  return Number((Number(s) / 1e6).toFixed(6));
}

const MAX_URL_KEY_LENGTH = 512;
const MAX_STORED_ENDPOINTS = 500;
const MAX_STORED_WALLETS = 500;
const MAX_OFFSET_WRAP = 4000;
const FORBIDDEN_OBJECT_KEYS = new Set([
  "__proto__",
  "constructor",
  "prototype",
  "tostring",
  "valueof",
]);

export interface ReputationFeedCursors {
  cdpOffset: number;
  payaiOffset: number;
}

export interface ExtendedReputationSnapshot extends ReputationSnapshot {
  feedCursors?: ReputationFeedCursors;
}

export interface KvNamespaceLike {
  get(key: string, type?: "text"): Promise<string | null>;
  put(key: string, value: string): Promise<void>;
}

export interface ReputationSweepOptions {
  foundryOrigin: string;
  prevSnapshot: ExtendedReputationSnapshot;
  pageLimit?: number;
  maxProbes?: number;
  concurrency?: number;
  allowGetFallback?: boolean;
  icpOracleBaseUrl?: string;
  icpSharedSecret?: string;
  ssrfOptions?: SsrfCheckOptions;
}

let memoryCachedSnapshot: ExtendedReputationSnapshot | null = null;
let memoryCachedAtMs = 0;
const MEMORY_CACHE_TTL_MS = 60_000;

export function isSafeDictionaryKey(key: string): boolean {
  if (!key || key.length > MAX_URL_KEY_LENGTH) return false;
  return !FORBIDDEN_OBJECT_KEYS.has(key.toLowerCase());
}

export function sanitizeNetworkId(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  if (!/^[a-zA-Z0-9:_-]{2,64}$/.test(trimmed)) return null;
  if (!isSafeDictionaryKey(trimmed)) return null;
  return trimmed;
}

export function sanitizePayToAddress(raw: unknown, network: string | null): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim().replace(/^eip155:\d+:/i, "");
  if (!trimmed || trimmed.length > 64 || !isSafeDictionaryKey(trimmed)) return null;

  const isEvmNet = !network || network === "base" || network.toLowerCase().startsWith("eip155:");
  if (isEvmNet || trimmed.startsWith("0x")) {
    if (!/^0x[a-fA-F0-9]{40}$/.test(trimmed)) return null;
    if (trimmed.toLowerCase() === ZERO_ADDRESS) return null;
    return trimmed;
  }

  // Non-EVM (e.g. Solana Base58 address)
  if (/^[1-9A-HJ-NP-Za-km-z]{32,48}$/.test(trimmed)) {
    return trimmed;
  }
  return null;
}

export async function normalizeSafeCandidateUrl(
  rawUrl: string,
  foundryHost: string,
  ssrfOptions?: SsrfCheckOptions,
): Promise<{ key: string; origin: string; host: string } | null> {
  if (typeof rawUrl !== "string" || rawUrl.length > MAX_URL_KEY_LENGTH) {
    return null;
  }
  let parsed: URL;
  try {
    parsed = await assertSafePublicHttpsUrlAsync(rawUrl, {
      ...ssrfOptions,
      selfOriginHost: foundryHost,
    });
  } catch {
    return null;
  }

  parsed.hash = "";
  const host = parsed.hostname.toLowerCase();
  const cleanPath = parsed.pathname.replace(/\/+$/, "") || "/";
  const key = `https://${host}${cleanPath}${parsed.search}`;
  if (!isSafeDictionaryKey(key)) return null;

  return {
    key,
    origin: `https://${host}`,
    host,
  };
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...init, signal: controller.signal, redirect: "manual" });
  } finally {
    clearTimeout(timer);
  }
}

interface CandidateItem {
  key: string;
  origin: string;
  host: string;
  method: "GET" | "POST";
  catalogUsd: number | null;
  catalogPayTo: string | null;
  catalogNetwork: string | null;
  settledCalls30d: number | null;
  uniquePayers30d: number | null;
}

async function fetchCdpSearchItems(query: string, limit: number): Promise<Record<string, unknown>[]> {
  const url = `${CDP_SEARCH_BASE}?query=${encodeURIComponent(query)}&limit=${limit}`;
  try {
    const res = await fetchWithTimeout(url, { method: "GET" }, 4500);
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      return [];
    }
    const text = await readBoundedText(res, 1024 * 1024);
    const parsed = JSON.parse(text) as { resources?: unknown[] };
    return Array.isArray(parsed.resources)
      ? parsed.resources.filter(
          (x): x is Record<string, unknown> =>
            typeof x === "object" && x !== null && !Array.isArray(x),
        )
      : [];
  } catch {
    return [];
  }
}

async function fetchFeedItems(
  baseUrl: string,
  limit: number,
  offset: number,
): Promise<{ items: Record<string, unknown>[]; nextOffset: number }> {
  const url = `${baseUrl}?limit=${limit}&offset=${offset}`;
  try {
    const res = await fetchWithTimeout(url, { method: "GET" }, 5000);
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      return { items: [], nextOffset: 0 };
    }
    // 1.5 MB strict stream cap (accommodates PayAI entries with large embedded schemas)
    const text = await readBoundedText(res, 1536 * 1024);
    const parsed = JSON.parse(text) as {
      items?: unknown[];
      pagination?: { total?: number };
    };
    const rawItems = Array.isArray(parsed.items)
      ? parsed.items.filter(
          (x): x is Record<string, unknown> =>
            typeof x === "object" && x !== null && !Array.isArray(x),
        )
      : [];
    const total = typeof parsed.pagination?.total === "number" ? parsed.pagination.total : 0;
    const advanced = offset + limit;
    const nextOffset =
      rawItems.length < limit || advanced >= MAX_OFFSET_WRAP || (total > 0 && advanced >= total)
        ? 0
        : advanced;
    return { items: rawItems, nextOffset };
  } catch {
    return { items: [], nextOffset: 0 };
  }
}

function extractRawCandidateFields(item: Record<string, unknown>): {
  rawResource: string | null;
  method: "GET" | "POST";
  catalogUsd: number | null;
  catalogNetwork: string | null;
  catalogPayTo: string | null;
  settledCalls30d: number | null;
  uniquePayers30d: number | null;
} {
  const acceptsArr = Array.isArray(item.accepts)
    ? item.accepts.filter(
        (a): a is Record<string, unknown> => typeof a === "object" && a !== null,
      )
    : [];
  const firstAccept = acceptsArr[0];
  const firstExtra =
    firstAccept && typeof firstAccept.extra === "object" && firstAccept.extra !== null
      ? (firstAccept.extra as Record<string, unknown>)
      : undefined;

  const rawResource =
    typeof item.resource === "string"
      ? item.resource
      : typeof (item.resource as { url?: unknown } | undefined)?.url === "string"
        ? String((item.resource as { url: string }).url)
        : typeof firstAccept?.resource === "string"
          ? firstAccept.resource
          : typeof firstExtra?.resource === "string"
            ? firstExtra.resource
            : null;

  const ext = item.extensions as
    | { bazaar?: { info?: { input?: { method?: unknown } } } }
    | undefined;
  const bazaarMethod = ext?.bazaar?.info?.input?.method;
  const method: "GET" | "POST" =
    typeof bazaarMethod === "string" && bazaarMethod.toUpperCase() === "GET" ? "GET" : "POST";

  const baseAccept =
    acceptsArr.find(
      (a) =>
        (a.network === "eip155:8453" || a.network === "base") &&
        String(a.asset || "").toLowerCase() === OFFICIAL_BASE_USDC,
    ) || firstAccept;

  const catalogNetwork = sanitizeNetworkId(baseAccept?.network);
  const catalogPayTo = sanitizePayToAddress(baseAccept?.payTo, catalogNetwork);
  const rawAmt = baseAccept?.amount ?? baseAccept?.maxAmountRequired;
  const catalogUsd = parseAtomicTokenToUsd(rawAmt, baseAccept?.asset);

  const quality =
    typeof item.quality === "object" && item.quality !== null
      ? (item.quality as { l30DaysTotalCalls?: unknown; l30DaysUniquePayers?: unknown })
      : undefined;
  const settledCalls30d =
    typeof quality?.l30DaysTotalCalls === "number" &&
    Number.isInteger(quality.l30DaysTotalCalls) &&
    quality.l30DaysTotalCalls >= 0
      ? quality.l30DaysTotalCalls
      : null;
  const uniquePayers30d =
    typeof quality?.l30DaysUniquePayers === "number" &&
    Number.isInteger(quality.l30DaysUniquePayers) &&
    quality.l30DaysUniquePayers >= 0
      ? quality.l30DaysUniquePayers
      : null;

  return {
    rawResource,
    method,
    catalogUsd,
    catalogNetwork,
    catalogPayTo,
    settledCalls30d,
    uniquePayers30d,
  };
}

async function probeCandidate(
  cand: CandidateItem,
  allowGetFallback: boolean,
): Promise<{
  cand: CandidateItem;
  usedMethod: "GET" | "POST";
  valid402: boolean;
  isOfficialBase: boolean;
  latencyMs: number;
  livePayTo: string | null;
  liveNetwork: string | null;
  liveUsd: number | null;
  baitAndSwitch: boolean;
}> {
  const start = Date.now();
  try {
    let res = await fetchWithTimeout(
      cand.key,
      {
        method: cand.method,
        headers: cand.method === "POST" ? { "Content-Type": "application/json" } : {},
        body: cand.method === "POST" ? "{}" : undefined,
      },
      3200,
    );
    let usedMethod = cand.method;

    if (allowGetFallback && cand.method === "POST" && (res.status === 405 || res.status === 404)) {
      await res.body?.cancel().catch(() => {});
      res = await fetchWithTimeout(cand.key, { method: "GET" }, 2800);
      if (res.status === 402) usedMethod = "GET";
    }

    const latencyMs = Date.now() - start;
    const is402 = res.status === 402;
    let decoded: Record<string, unknown> | null = null;

    const hdr = res.headers.get("payment-required") || res.headers.get("PAYMENT-REQUIRED");
    if (hdr && hdr.length <= 65536) {
      await res.body?.cancel().catch(() => {});
      try {
        const normB64 = hdr.trim().replace(/-/g, "+").replace(/_/g, "/");
        decoded = JSON.parse(atob(normB64)) as Record<string, unknown>;
      } catch {
        decoded = null;
      }
    } else if (is402) {
      try {
        const text = await readBoundedText(res, 65536);
        decoded = JSON.parse(text) as Record<string, unknown>;
      } catch {
        decoded = null;
      }
    } else {
      await res.body?.cancel().catch(() => {});
    }

    const acceptsArr = Array.isArray(decoded?.accepts)
      ? (decoded.accepts as unknown[]).filter(
          (a): a is Record<string, unknown> => typeof a === "object" && a !== null,
        )
      : [];
    const chosen =
      acceptsArr.find(
        (a) =>
          (a.network === "eip155:8453" || a.network === "base") &&
          String(a.asset || "").toLowerCase() === OFFICIAL_BASE_USDC,
      ) || acceptsArr[0];

    const liveNetwork = sanitizeNetworkId(chosen?.network) ?? cand.catalogNetwork;
    const liveAsset = typeof chosen?.asset === "string" ? chosen.asset : null;
    const livePayTo = sanitizePayToAddress(chosen?.payTo, liveNetwork) ?? cand.catalogPayTo;
    const rawAmt = chosen?.amount ?? chosen?.maxAmountRequired;
    const liveUsd = parseAtomicTokenToUsd(rawAmt, liveAsset);

    const isOfficialBase =
      (liveNetwork === "eip155:8453" || liveNetwork === "base") &&
      String(liveAsset || "").toLowerCase() === OFFICIAL_BASE_USDC;

    // Require BOTH HTTP 402 AND a strictly validated payTo address
    const valid402 = is402 && Boolean(chosen && livePayTo);
    const baitAndSwitch =
      valid402 &&
      liveUsd !== null &&
      cand.catalogUsd !== null &&
      liveUsd > cand.catalogUsd * 1.05 + 0.000001;

    return {
      cand,
      usedMethod,
      valid402,
      isOfficialBase,
      latencyMs,
      livePayTo,
      liveNetwork,
      liveUsd,
      baitAndSwitch,
    };
  } catch {
    return {
      cand,
      usedMethod: cand.method,
      valid402: false,
      isOfficialBase: false,
      latencyMs: Date.now() - start,
      livePayTo: cand.catalogPayTo,
      liveNetwork: cand.catalogNetwork,
      liveUsd: null,
      baitAndSwitch: false,
    };
  }
}

async function runBoundedPool<T, R>(
  items: T[],
  concurrency: number,
  workerFn: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = [];
  let cursor = 0;
  const runners = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (cursor < items.length) {
      const item = items[cursor++]!;
      results.push(await workerFn(item));
    }
  });
  await Promise.all(runners);
  return results;
}

export async function executeReputationSweep(
  opts: ReputationSweepOptions,
): Promise<ExtendedReputationSnapshot> {
  const nowUtc = new Date().toISOString();
  const prev = opts.prevSnapshot;
  const pageLimit = Math.min(Math.max(opts.pageLimit ?? 20, 5), 40);
  const maxProbes = Math.min(Math.max(opts.maxProbes ?? 16, 4), 40);
  const concurrency = Math.min(Math.max(opts.concurrency ?? 6, 1), 10);
  const allowGetFallback = opts.allowGetFallback ?? false;
  const foundryHost = new URL(opts.foundryOrigin).hostname.toLowerCase();

  const prevCursors = prev.feedCursors ?? { cdpOffset: 0, payaiOffset: 0 };

  // Fetch paginated slices from BOTH Coinbase CDP Bazaar, PayAI Bazaar, and CDP Quality Search in parallel
  const payaiLimit = Math.min(pageLimit, 8);
  const searchTerm = SEARCH_ROTATION_TERMS[(prev.totalSweeps ?? 0) % SEARCH_ROTATION_TERMS.length]!;
  const [cdpPage, payaiPage, cdpSearchItems] = await Promise.all([
    fetchFeedItems(CDP_FEED_BASE, pageLimit, prevCursors.cdpOffset),
    fetchFeedItems(PAYAI_FEED_BASE, payaiLimit, prevCursors.payaiOffset),
    fetchCdpSearchItems(searchTerm, Math.min(pageLimit, 8)),
  ]);

  // Interleave CDP Search (with 30d settlement quality), CDP Feed, and PayAI items so all ecosystems are represented!
  const interleavedRaw: Record<string, unknown>[] = [];
  const maxLen = Math.max(cdpPage.items.length, payaiPage.items.length, cdpSearchItems.length);
  for (let i = 0; i < maxLen; i++) {
    if (i < cdpSearchItems.length) interleavedRaw.push(cdpSearchItems[i]!);
    if (i < cdpPage.items.length) interleavedRaw.push(cdpPage.items[i]!);
    if (i < payaiPage.items.length) interleavedRaw.push(payaiPage.items[i]!);
  }

  const candidates = new Map<string, CandidateItem>();
  const perHostCount = new Map<string, number>();

  for (const rawItem of interleavedRaw) {
    if (candidates.size >= maxProbes) break;
    const extracted = extractRawCandidateFields(rawItem);
    if (!extracted.rawResource) continue;

    const norm = await normalizeSafeCandidateUrl(
      extracted.rawResource,
      foundryHost,
      opts.ssrfOptions,
    );
    if (!norm || candidates.has(norm.key)) continue;

    const hostCount = perHostCount.get(norm.host) ?? 0;
    if (hostCount >= 2) continue;

    perHostCount.set(norm.host, hostCount + 1);
    candidates.set(norm.key, {
      key: norm.key,
      origin: norm.origin,
      host: norm.host,
      method: extracted.method,
      catalogUsd: extracted.catalogUsd,
      catalogPayTo: extracted.catalogPayTo,
      catalogNetwork: extracted.catalogNetwork,
      settledCalls30d: extracted.settledCalls30d,
      uniquePayers30d: extracted.uniquePayers30d,
    });
  }

  const probeResults = await runBoundedPool(
    Array.from(candidates.values()),
    concurrency,
    (cand) => probeCandidate(cand, allowGetFallback),
  );

  // Use null-prototype map/records to guarantee zero prototype pollution
  const endpointMap = new Map<string, EndpointReputationRecord>();
  for (const [k, v] of Object.entries(prev.endpoints ?? {})) {
    if (isSafeDictionaryKey(k) && v && typeof v === "object") {
      const cleanPayTo = sanitizePayToAddress(v.payTo, v.network);
      endpointMap.set(k, { ...v, payTo: cleanPayTo });
    }
  }

  let newObsCount = 0;
  for (const r of probeResults) {
    newObsCount += 1;
    const existing = endpointMap.get(r.cand.key);
    const prevObs = existing?.observations ?? 0;
    const emaLatencyMs = existing
      ? Math.round(existing.emaLatencyMs * 0.7 + r.latencyMs * 0.3)
      : r.latencyMs;

    const minLiveUsd =
      r.liveUsd !== null
        ? existing?.minLiveUsd !== null && existing?.minLiveUsd !== undefined
          ? Math.min(existing.minLiveUsd, r.liveUsd)
          : r.liveUsd
        : (existing?.minLiveUsd ?? null);

    const maxLiveUsd =
      r.liveUsd !== null
        ? existing?.maxLiveUsd !== null && existing?.maxLiveUsd !== undefined
          ? Math.max(existing.maxLiveUsd, r.liveUsd)
          : r.liveUsd
        : (existing?.maxLiveUsd ?? null);

    const settledCalls30d = r.cand.settledCalls30d ?? existing?.settledCalls30d ?? null;
    const uniquePayers30d = r.cand.uniquePayers30d ?? existing?.uniquePayers30d ?? null;
    const washTradeSuspected = detectWashTradeAnomaly(settledCalls30d, uniquePayers30d);

    endpointMap.set(r.cand.key, {
      url: r.cand.key,
      origin: r.cand.origin,
      method: r.usedMethod,
      payTo: r.livePayTo ?? existing?.payTo ?? null,
      network: r.liveNetwork ?? existing?.network ?? null,
      observations: prevObs + 1,
      valid402Count: (existing?.valid402Count ?? 0) + (r.valid402 ? 1 : 0),
      officialBaseUsdcCount:
        (existing?.officialBaseUsdcCount ?? 0) + (r.isOfficialBase ? 1 : 0),
      emaLatencyMs,
      catalogUsd: r.cand.catalogUsd ?? existing?.catalogUsd ?? null,
      lastLiveUsd: r.liveUsd ?? existing?.lastLiveUsd ?? null,
      minLiveUsd,
      maxLiveUsd,
      baitAndSwitchCount:
        (existing?.baitAndSwitchCount ?? 0) + (r.baitAndSwitch ? 1 : 0),
      settledCalls30d,
      uniquePayers30d,
      washTradeSuspected,
      consecutiveFailures: r.valid402 ? 0 : (existing?.consecutiveFailures ?? 0) + 1,
      firstSeenUtc: existing?.firstSeenUtc ?? nowUtc,
      lastSeenUtc: nowUtc,
    });
  }

  // Prune to MAX_STORED_ENDPOINTS (prioritizing healthy multi-observation records + recent sweeps)
  const sortedEndpoints = Array.from(endpointMap.entries())
    .sort(
      ([, a], [, b]) =>
        b.observations - a.observations || b.lastSeenUtc.localeCompare(a.lastSeenUtc),
    )
    .slice(0, MAX_STORED_ENDPOINTS);

  const boundedEndpoints: Record<string, EndpointReputationRecord> = Object.create(null);
  for (const [k, v] of sortedEndpoints) {
    if (isSafeDictionaryKey(k)) {
      boundedEndpoints[k] = v;
    }
  }

  // Deterministically recompute wallet aggregates
  const walletMap = new Map<string, WalletReputationRecord>();
  for (const ep of Object.values(boundedEndpoints)) {
    const cleanPayTo = sanitizePayToAddress(ep.payTo, ep.network);
    if (!cleanPayTo) continue;
    const wk = cleanPayTo.toLowerCase();
    if (!isSafeDictionaryKey(wk)) continue;

    const cur = walletMap.get(wk) ?? {
      payTo: cleanPayTo,
      endpointCount: 0,
      totalObservations: 0,
      healthyCount: 0,
      baitAndSwitchCount: 0,
      firstSeenUtc: ep.firstSeenUtc,
      lastSeenUtc: ep.lastSeenUtc,
    };
    cur.endpointCount += 1;
    cur.totalObservations += ep.observations;
    cur.healthyCount += ep.valid402Count;
    cur.baitAndSwitchCount += ep.baitAndSwitchCount;
    if (ep.firstSeenUtc < cur.firstSeenUtc) cur.firstSeenUtc = ep.firstSeenUtc;
    if (ep.lastSeenUtc > cur.lastSeenUtc) cur.lastSeenUtc = ep.lastSeenUtc;
    walletMap.set(wk, cur);
  }

  const boundedWallets: Record<string, WalletReputationRecord> = Object.create(null);
  for (const [wk, wv] of Array.from(walletMap.entries()).slice(0, MAX_STORED_WALLETS)) {
    if (isSafeDictionaryKey(wk)) {
      boundedWallets[wk] = wv;
    }
  }

  const feedCursors: ReputationFeedCursors = {
    cdpOffset: cdpPage.nextOffset,
    payaiOffset: payaiPage.nextOffset,
  };

  const endpointCount = Object.keys(boundedEndpoints).length;
  const walletCount = Object.keys(boundedWallets).length;
  const totalSweeps = (prev.totalSweeps ?? 0) + 1;
  const totalObservationsCum = (prev.totalObservationsCum ?? 0) + newObsCount;

  const { sha256: snapshotSha256 } = await canonicalHash({
    schemaVersion: 1,
    updatedAtUtc: nowUtc,
    totalSweeps,
    totalObservationsCum,
    endpointCount,
    walletCount,
    endpoints: boundedEndpoints,
    wallets: boundedWallets,
  });

  let icpAnchorReceiptId = prev.icpAnchorReceiptId ?? null;
  if (opts.icpOracleBaseUrl?.trim()) {
    try {
      const receipt = await attestArtifact(
        {
          agentId: "foundry-edge-reputation-crawler",
          artifactType: "x402-reputation-ledger-v1",
          payload: {
            snapshotSha256,
            endpointCount,
            walletCount,
            totalObservationsCum,
            totalSweeps,
            updatedAtUtc: nowUtc,
          },
          policyVersion: "reputation-v1.1",
        },
        {
          icpOracleBaseUrl: opts.icpOracleBaseUrl,
          icpSharedSecret: opts.icpSharedSecret,
          publicOrigin: opts.foundryOrigin,
          schemaSha256Override: snapshotSha256,
        },
      );
      if (receipt.anchoredOnChain && receipt.receiptId) {
        icpAnchorReceiptId = receipt.receiptId;
      }
    } catch {
      // Preserve previous valid receiptId if transient canister network hiccup occurs
    }
  }

  return {
    schemaVersion: 1,
    updatedAtUtc: nowUtc,
    totalSweeps,
    totalObservationsCum,
    endpointCount,
    walletCount,
    snapshotSha256,
    icpAnchorReceiptId,
    feedCursors,
    endpoints: boundedEndpoints,
    wallets: boundedWallets,
  };
}

export async function loadLiveReputationSnapshot(
  kv?: KvNamespaceLike,
): Promise<ExtendedReputationSnapshot> {
  const now = Date.now();
  if (memoryCachedSnapshot && now - memoryCachedAtMs < MEMORY_CACHE_TTL_MS) {
    return memoryCachedSnapshot;
  }
  if (kv) {
    try {
      const raw = await kv.get(KV_LEDGER_KEY, "text");
      if (raw) {
        const parsed = JSON.parse(raw) as ExtendedReputationSnapshot;
        if (parsed && parsed.schemaVersion === 1 && typeof parsed.endpoints === "object") {
          memoryCachedSnapshot = parsed;
          memoryCachedAtMs = now;
          return parsed;
        }
      }
    } catch {
      // Fall back to static seed snapshot
    }
  }
  return REPUTATION_SNAPSHOT;
}

export async function saveLiveReputationSnapshot(
  kv: KvNamespaceLike | undefined,
  snapshot: ExtendedReputationSnapshot,
): Promise<void> {
  memoryCachedSnapshot = snapshot;
  memoryCachedAtMs = Date.now();
  if (kv) {
    await kv.put(KV_LEDGER_KEY, JSON.stringify(snapshot));
  }
}
