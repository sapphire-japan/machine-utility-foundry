import { recoverMessageAddress } from "viem";
import {
  assertSafePublicHttpsUrlAsync,
  readBoundedText,
  parseAtomicTokenToUsd,
  recordNonFatalException,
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

export { detectWashTradeAnomaly, parseAtomicTokenToUsd };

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
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const KV_LEDGER_KEY = "reputation:ledger:v1";
const TRANSFER_EVENT_TOPIC0 =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const DEFAULT_BASE_RPC_URLS = [
  "https://mainnet.base.org",
  "https://base-rpc.publicnode.com",
];

const CDP_FEED_BASE = "https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources";
const CDP_SEARCH_BASE = "https://api.cdp.coinbase.com/platform/v2/x402/discovery/search";
const PAYAI_FEED_BASE = "https://facilitator.payai.network/discovery/resources";
const SEARCH_ROTATION_TERMS = ["api", "search", "crypto", "agent", "data", "trust", "token", "web"];

const MAX_URL_KEY_LENGTH = 512;
export const MAX_STORED_ENDPOINTS = 2000;
export const MAX_STORED_WALLETS = 1000;
export const MAX_DAILY_FEEDBACK_WRITES = 40;
export const MAX_FEEDBACK_PAYERS_PER_ENDPOINT = 32;
export const MAX_FEEDBACK_ENDPOINTS_PER_ORIGIN = 3;
export const MAX_RECEIPT_AGE_BLOCKS = 43_200n;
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
  feedbackDayUtc?: string;
  feedbackWritesToday?: number;
}

export interface KvNamespaceLike {
  get(key: string, type?: "text"): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

export interface ReputationSweepOptions {
  foundryOrigin: string;
  prevSnapshot: ExtendedReputationSnapshot;
  kv?: KvNamespaceLike;
  maxStoredEndpoints?: number;
  maxStoredWallets?: number;
  pageLimit?: number;
  maxProbes?: number;
  concurrency?: number;
  allowGetFallback?: boolean;
  icpOracleBaseUrl?: string;
  icpSharedSecret?: string;
  ssrfOptions?: SsrfCheckOptions;
}

export function endpointRetentionPriorityTier(ep: EndpointReputationRecord): number {
  if ((ep.postPaymentFailureCount ?? 0) > 0) {
    return 5; // Highest priority: real Base USDC settled & payer-slashed 402 honeypots
  }
  if ((ep.baitAndSwitchCount ?? 0) > 0) {
    return 4; // Price bait-and-switch offenders must never be evicted by positive self-feedback
  }
  if ((ep.verifiedPaidSuccessCount ?? 0) > 0) {
    return 3; // On-chain payer-verified successful deliveries
  }
  if (ep.washTradeSuspected) {
    return 2; // Suspected wash-trading bots
  }
  if ((ep.valid402Count ?? 0) > 0) {
    return 1; // Healthy live 402 endpoints
  }
  return 0;
}

export function compareEndpointRetentionPriority(
  a: EndpointReputationRecord,
  b: EndpointReputationRecord,
): number {
  const tierDiff = endpointRetentionPriorityTier(b) - endpointRetentionPriorityTier(a);
  if (tierDiff !== 0) return tierDiff;
  if ((b.postPaymentFailureCount ?? 0) !== (a.postPaymentFailureCount ?? 0)) {
    return (b.postPaymentFailureCount ?? 0) - (a.postPaymentFailureCount ?? 0);
  }
  if ((b.baitAndSwitchCount ?? 0) !== (a.baitAndSwitchCount ?? 0)) {
    return (b.baitAndSwitchCount ?? 0) - (a.baitAndSwitchCount ?? 0);
  }
  if ((b.verifiedPaidSuccessCount ?? 0) !== (a.verifiedPaidSuccessCount ?? 0)) {
    return (b.verifiedPaidSuccessCount ?? 0) - (a.verifiedPaidSuccessCount ?? 0);
  }
  if (b.observations !== a.observations) return b.observations - a.observations;
  return b.lastSeenUtc.localeCompare(a.lastSeenUtc);
}

function mergeRecentFeedbackPayers(a?: string[], b?: string[]): string[] | undefined {
  if ((!a || a.length === 0) && (!b || b.length === 0)) return undefined;
  const seen = new Set<string>();
  for (const list of [a, b]) {
    if (!Array.isArray(list)) continue;
    for (const raw of list) {
      if (typeof raw === "string" && /^0x[0-9a-fA-F]{40}$/.test(raw)) {
        seen.add(raw.toLowerCase());
      }
    }
  }
  if (seen.size === 0) return undefined;
  const merged = Array.from(seen);
  return merged.length > MAX_FEEDBACK_PAYERS_PER_ENDPOINT
    ? merged.slice(merged.length - MAX_FEEDBACK_PAYERS_PER_ENDPOINT)
    : merged;
}

function mergeFeedbackDailyQuota(
  a: ExtendedReputationSnapshot,
  b?: ExtendedReputationSnapshot,
): { feedbackDayUtc?: string; feedbackWritesToday?: number } {
  const dayA = typeof a.feedbackDayUtc === "string" ? a.feedbackDayUtc : "";
  const dayB = typeof b?.feedbackDayUtc === "string" ? b.feedbackDayUtc : "";
  const countA = typeof a.feedbackWritesToday === "number" ? a.feedbackWritesToday : 0;
  const countB = typeof b?.feedbackWritesToday === "number" ? b.feedbackWritesToday : 0;
  if (!dayA && !dayB) return {};
  if (dayA && (!dayB || dayA > dayB)) {
    return { feedbackDayUtc: dayA, feedbackWritesToday: countA };
  }
  if (dayB && (!dayA || dayB > dayA)) {
    return { feedbackDayUtc: dayB, feedbackWritesToday: countB };
  }
  return { feedbackDayUtc: dayA, feedbackWritesToday: Math.max(countA, countB) };
}

function countFeedbackInsertedForOrigin(
  endpoints: Iterable<EndpointReputationRecord>,
  origin: string,
): number {
  let count = 0;
  for (const ep of endpoints) {
    if (
      ep &&
      ep.origin === origin &&
      (ep.feedbackInserted === true ||
        ((ep.recentFeedbackPayers?.length ?? 0) > 0 && ep.observations <= 1))
    ) {
      count += 1;
    }
  }
  return count;
}

function pruneAndRebuildLedgerAggregates(
  endpointEntries: Iterable<[string, EndpointReputationRecord]>,
  maxEndpoints = MAX_STORED_ENDPOINTS,
  maxWallets = MAX_STORED_WALLETS,
): {
  boundedEndpoints: Record<string, EndpointReputationRecord>;
  boundedWallets: Record<string, WalletReputationRecord>;
  endpointCount: number;
  walletCount: number;
} {
  const sortedEndpoints = Array.from(endpointEntries)
    .filter(([k, v]) => isSafeDictionaryKey(k) && Boolean(v) && typeof v === "object")
    .sort(([, a], [, b]) => compareEndpointRetentionPriority(a, b))
    .slice(0, Math.max(1, maxEndpoints));

  const boundedEndpoints: Record<string, EndpointReputationRecord> = Object.create(null);
  for (const [k, v] of sortedEndpoints) {
    boundedEndpoints[k] = v;
  }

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

  const sortedWallets = Array.from(walletMap.entries())
    .sort(
      ([, a], [, b]) =>
        b.baitAndSwitchCount - a.baitAndSwitchCount ||
        b.totalObservations - a.totalObservations ||
        b.lastSeenUtc.localeCompare(a.lastSeenUtc),
    )
    .slice(0, Math.max(1, maxWallets));

  const boundedWallets: Record<string, WalletReputationRecord> = Object.create(null);
  for (const [wk, wv] of sortedWallets) {
    boundedWallets[wk] = wv;
  }

  return {
    boundedEndpoints,
    boundedWallets,
    endpointCount: Object.keys(boundedEndpoints).length,
    walletCount: Object.keys(boundedWallets).length,
  };
}

let memoryCachedSnapshot: ExtendedReputationSnapshot | null = null;
let memoryCachedKvRef: KvNamespaceLike | undefined = undefined;
let memoryCachedAtMs = 0;
let inflightKvSnapshotLoad: Promise<ExtendedReputationSnapshot> | null = null;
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
  // Reject unresolved Express/OpenAPI route templates (`/:address`, `/{id}`)
  if (/\/:[a-zA-Z_]|\{[a-zA-Z_]/.test(parsed.pathname) || /%7[bBdD]/.test(parsed.pathname)) {
    return null;
  }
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

    const mergedPayers = mergeRecentFeedbackPayers(existing?.recentFeedbackPayers);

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
      verifiedPaidSuccessCount: existing?.verifiedPaidSuccessCount ?? 0,
      postPaymentFailureCount: existing?.postPaymentFailureCount ?? 0,
      ...(mergedPayers ? { recentFeedbackPayers: mergedPayers } : {}),
      consecutiveFailures: r.valid402 ? 0 : (existing?.consecutiveFailures ?? 0) + 1,
      firstSeenUtc: existing?.firstSeenUtc ?? nowUtc,
      lastSeenUtc: nowUtc,
    });
  }

  // Merge any concurrent KV delivery-feedback / scam flags BEFORE pruning & ICP anchoring
  let concurrentMaxObsCum = prev.totalObservationsCum ?? 0;
  let mergedDailyQuota = mergeFeedbackDailyQuota(prev);
  if (opts.kv) {
    try {
      const latestRaw = await opts.kv.get(KV_LEDGER_KEY, "text");
      if (latestRaw) {
        const latest = JSON.parse(latestRaw) as ExtendedReputationSnapshot;
        if (latest && latest.schemaVersion === 1 && latest.endpoints && typeof latest.endpoints === "object") {
          concurrentMaxObsCum = Math.max(concurrentMaxObsCum, latest.totalObservationsCum ?? 0);
          mergedDailyQuota = mergeFeedbackDailyQuota(mergedDailyQuota as ExtendedReputationSnapshot, latest);
          for (const [k, kvEp] of Object.entries(latest.endpoints)) {
            if (!isSafeDictionaryKey(k) || !kvEp) continue;
            const cur = endpointMap.get(k);
            if (!cur) {
              if (endpointRetentionPriorityTier(kvEp) >= 2) {
                endpointMap.set(k, { ...kvEp, payTo: sanitizePayToAddress(kvEp.payTo, kvEp.network) });
              }
            } else {
              cur.verifiedPaidSuccessCount = Math.max(
                cur.verifiedPaidSuccessCount ?? 0,
                kvEp.verifiedPaidSuccessCount ?? 0,
              );
              cur.postPaymentFailureCount = Math.max(
                cur.postPaymentFailureCount ?? 0,
                kvEp.postPaymentFailureCount ?? 0,
              );
              cur.baitAndSwitchCount = Math.max(
                cur.baitAndSwitchCount ?? 0,
                kvEp.baitAndSwitchCount ?? 0,
              );
              cur.washTradeSuspected = Boolean(cur.washTradeSuspected || kvEp.washTradeSuspected);
              const payers = mergeRecentFeedbackPayers(
                cur.recentFeedbackPayers,
                kvEp.recentFeedbackPayers,
              );
              if (payers) cur.recentFeedbackPayers = payers;
            }
          }
        }
      }
    } catch (err) {
      recordNonFatalException("kv_pre_anchor_merge_read_failed", err);
    }
  }

  // Prune to MAX_STORED_ENDPOINTS with strict priority protection for slashed, paid-verified, bait-and-switch & wash records
  const { boundedEndpoints, boundedWallets, endpointCount, walletCount } =
    pruneAndRebuildLedgerAggregates(
      endpointMap.entries(),
      opts.maxStoredEndpoints ?? MAX_STORED_ENDPOINTS,
      opts.maxStoredWallets ?? MAX_STORED_WALLETS,
    );

  const feedCursors: ReputationFeedCursors = {
    cdpOffset: cdpPage.nextOffset,
    payaiOffset: payaiPage.nextOffset,
  };

  const totalSweeps = (prev.totalSweeps ?? 0) + 1;
  const totalObservationsCum = concurrentMaxObsCum + newObsCount;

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
    } catch (err) {
      // Preserve previous valid receiptId if transient canister network hiccup occurs
      recordNonFatalException("icp_anchor_attest_failed", err);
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
    ...mergedDailyQuota,
    endpoints: boundedEndpoints,
    wallets: boundedWallets,
  };
}

export async function loadLiveReputationSnapshot(
  kv?: KvNamespaceLike,
  options?: { bypassCache?: boolean },
): Promise<ExtendedReputationSnapshot> {
  const now = Date.now();
  if (
    !options?.bypassCache &&
    memoryCachedSnapshot &&
    memoryCachedKvRef === kv &&
    now - memoryCachedAtMs < MEMORY_CACHE_TTL_MS
  ) {
    return memoryCachedSnapshot;
  }
  if (kv) {
    const loader = async () => {
      try {
        const raw = await kv.get(KV_LEDGER_KEY, "text");
        if (raw) {
          const parsed = JSON.parse(raw) as ExtendedReputationSnapshot;
          if (parsed && parsed.schemaVersion === 1 && typeof parsed.endpoints === "object") {
            memoryCachedSnapshot = parsed;
            memoryCachedKvRef = kv;
            memoryCachedAtMs = Date.now();
            return parsed;
          }
        }
      } catch (err) {
        recordNonFatalException("kv_snapshot_load_failed", err);
      }
      return REPUTATION_SNAPSHOT;
    };
    if (options?.bypassCache) {
      return loader();
    }
    if (!inflightKvSnapshotLoad) {
      inflightKvSnapshotLoad = loader().finally(() => {
        inflightKvSnapshotLoad = null;
      });
    }
    return inflightKvSnapshotLoad;
  }
  return REPUTATION_SNAPSHOT;
}

export async function saveLiveReputationSnapshot(
  kv: KvNamespaceLike | undefined,
  snapshot: ExtendedReputationSnapshot,
  options?: {
    maxStoredEndpoints?: number;
    maxStoredWallets?: number;
    icpOracleBaseUrl?: string;
    icpSharedSecret?: string;
    foundryOrigin?: string;
  },
): Promise<void> {
  let mergedSnapshot = snapshot;
  if (kv) {
    try {
      const latestRaw = await kv.get(KV_LEDGER_KEY, "text");
      if (latestRaw) {
        const latest = JSON.parse(latestRaw) as ExtendedReputationSnapshot;
        if (latest && latest.schemaVersion === 1 && latest.endpoints && typeof latest.endpoints === "object") {
          const mergedDailyQuota = mergeFeedbackDailyQuota(snapshot, latest);
          const candidateMap = new Map<string, EndpointReputationRecord>();
          for (const [k, v] of Object.entries(snapshot.endpoints ?? {})) {
            if (isSafeDictionaryKey(k) && v) candidateMap.set(k, { ...v });
          }
          let changed = false;
          for (const [k, prevEp] of Object.entries(latest.endpoints)) {
            if (!isSafeDictionaryKey(k) || !prevEp) continue;
            const curEp = candidateMap.get(k);
            const prevSucc = prevEp.verifiedPaidSuccessCount ?? 0;
            const prevFail = prevEp.postPaymentFailureCount ?? 0;
            const prevBait = prevEp.baitAndSwitchCount ?? 0;
            if (!curEp && (prevSucc > 0 || prevFail > 0 || prevBait > 0)) {
              candidateMap.set(k, { ...prevEp });
              changed = true;
            } else if (curEp) {
              const nextSucc = Math.max(curEp.verifiedPaidSuccessCount ?? 0, prevSucc);
              const nextFail = Math.max(curEp.postPaymentFailureCount ?? 0, prevFail);
              const nextBait = Math.max(curEp.baitAndSwitchCount ?? 0, prevBait);
              const nextPayers = mergeRecentFeedbackPayers(
                curEp.recentFeedbackPayers,
                prevEp.recentFeedbackPayers,
              );
              const prevPayersLen = curEp.recentFeedbackPayers?.length ?? 0;
              const nextPayersLen = nextPayers?.length ?? 0;
              if (
                nextSucc !== (curEp.verifiedPaidSuccessCount ?? 0) ||
                nextFail !== (curEp.postPaymentFailureCount ?? 0) ||
                nextBait !== (curEp.baitAndSwitchCount ?? 0) ||
                nextPayersLen !== prevPayersLen
              ) {
                curEp.verifiedPaidSuccessCount = nextSucc;
                curEp.postPaymentFailureCount = nextFail;
                curEp.baitAndSwitchCount = nextBait;
                if (nextPayers) curEp.recentFeedbackPayers = nextPayers;
                changed = true;
              }
            }
          }
          if (changed) {
            const { boundedEndpoints, boundedWallets, endpointCount, walletCount } =
              pruneAndRebuildLedgerAggregates(
                candidateMap.entries(),
                options?.maxStoredEndpoints ?? MAX_STORED_ENDPOINTS,
                options?.maxStoredWallets ?? MAX_STORED_WALLETS,
              );
            const totalObservationsCum = Math.max(
              snapshot.totalObservationsCum,
              latest.totalObservationsCum ?? 0,
            );
            const { sha256: snapshotSha256 } = await canonicalHash({
              schemaVersion: 1,
              updatedAtUtc: snapshot.updatedAtUtc,
              totalSweeps: snapshot.totalSweeps,
              totalObservationsCum,
              endpointCount,
              walletCount,
              endpoints: boundedEndpoints,
              wallets: boundedWallets,
            });

            // Never preserve a stale icpAnchorReceiptId whose schemaSha256 != snapshotSha256!
            let icpAnchorReceiptId: string | null =
              snapshotSha256 === snapshot.snapshotSha256
                ? snapshot.icpAnchorReceiptId
                : snapshotSha256 === latest.snapshotSha256
                  ? (latest.icpAnchorReceiptId ?? null)
                  : null;
            if (!icpAnchorReceiptId && options?.icpOracleBaseUrl?.trim() && options?.foundryOrigin) {
              try {
                const receipt = await attestArtifact(
                  {
                    agentId: "foundry-edge-reputation-merger",
                    artifactType: "x402-reputation-ledger-v1",
                    payload: {
                      snapshotSha256,
                      endpointCount,
                      walletCount,
                      totalObservationsCum,
                      totalSweeps: snapshot.totalSweeps,
                      updatedAtUtc: snapshot.updatedAtUtc,
                    },
                    policyVersion: "reputation-v1.2",
                  },
                  {
                    icpOracleBaseUrl: options.icpOracleBaseUrl,
                    icpSharedSecret: options.icpSharedSecret,
                    publicOrigin: options.foundryOrigin,
                    schemaSha256Override: snapshotSha256,
                  },
                );
                if (receipt.anchoredOnChain && receipt.receiptId) {
                  icpAnchorReceiptId = receipt.receiptId;
                }
              } catch (err) {
                recordNonFatalException("icp_merge_anchor_failed", err);
                icpAnchorReceiptId = null;
              }
            }

            mergedSnapshot = {
              ...snapshot,
              ...mergedDailyQuota,
              totalObservationsCum,
              endpointCount,
              walletCount,
              snapshotSha256,
              icpAnchorReceiptId,
              endpoints: boundedEndpoints,
              wallets: boundedWallets,
            };
          } else if (mergedDailyQuota.feedbackDayUtc) {
            mergedSnapshot = {
              ...snapshot,
              ...mergedDailyQuota,
            };
          }
        }
      }
    } catch (err) {
      recordNonFatalException("kv_snapshot_save_merge_read_failed", err);
    }
    await kv.put(KV_LEDGER_KEY, JSON.stringify(mergedSnapshot));
  }
  memoryCachedSnapshot = mergedSnapshot;
  memoryCachedKvRef = kv;
  memoryCachedAtMs = Date.now();
}

let ledgerWriteMutex: Promise<void> = Promise.resolve();
function withLedgerWriteLock<T>(fn: () => Promise<T>): Promise<T> {
  const run = ledgerWriteMutex.then(fn, fn);
  ledgerWriteMutex = run.then(
    () => undefined,
    () => undefined,
  );
  return run;
}

export function normalizeFeedbackTargetKey(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    u.hash = "";
    const cleanPath = u.pathname.replace(/\/+$/, "") || "/";
    return `${u.protocol}//${u.hostname.toLowerCase()}${cleanPath}${u.search}`;
  } catch {
    return rawUrl.trim();
  }
}

export function buildDeliveryFeedbackSigningMessage(params: {
  targetUrl: string;
  txHash: string;
  outcome: "DELIVERED_VALID" | "POST_PAYMENT_FAILURE";
}): string {
  return [
    "muf-delivery-feedback-v1",
    `targetUrl:${normalizeFeedbackTargetKey(params.targetUrl)}`,
    `txHash:${params.txHash.trim().toLowerCase()}`,
    `outcome:${params.outcome}`,
  ].join("\n");
}

export interface DeliveryFeedbackRequest {
  targetUrl: string;
  txHash: string;
  outcome: "DELIVERED_VALID" | "POST_PAYMENT_FAILURE";
  payerSignature: string;
  httpStatus?: number;
  failureReason?: string;
}

export interface DeliveryFeedbackResult {
  recorded: boolean;
  verifiedOnChain: boolean;
  targetUrl: string;
  txHash: string;
  payerAddress: string | null;
  merchantPayTo: string | null;
  settledUsdc: number | null;
  outcome: "DELIVERED_VALID" | "POST_PAYMENT_FAILURE";
  endpointPostPaymentFailures: number;
  endpointVerifiedDeliveries: number;
  snapshotSha256: string;
  reason?: string;
}

interface EvmTxReceipt {
  status?: string;
  blockNumber?: string;
  logs?: Array<{
    address?: string;
    topics?: string[];
    data?: string;
  }>;
}

async function fetchBaseTxReceiptAndHead(
  txHash: string,
  rpcUrls = DEFAULT_BASE_RPC_URLS,
): Promise<{ receipt: EvmTxReceipt; headBlock: bigint } | null> {
  for (const rpcUrl of rpcUrls) {
    try {
      const [recRes, headRes] = await Promise.all([
        fetchWithTimeout(
          rpcUrl,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              method: "eth_getTransactionReceipt",
              params: [txHash],
            }),
          },
          3500,
        ),
        fetchWithTimeout(
          rpcUrl,
          {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: 2,
              method: "eth_blockNumber",
              params: [],
            }),
          },
          3500,
        ),
      ]);
      if (!recRes.ok || !headRes.ok) {
        await recRes.body?.cancel().catch((err) => {
          recordNonFatalException("rpc_receipt_body_cancel_failed", err);
        });
        await headRes.body?.cancel().catch((err) => {
          recordNonFatalException("rpc_head_body_cancel_failed", err);
        });
        continue;
      }
      const [recJson, headJson] = (await Promise.all([recRes.json(), headRes.json()])) as [
        { error?: unknown; result?: EvmTxReceipt | null },
        { error?: unknown; result?: unknown },
      ];
      if (
        recJson?.error ||
        !recJson?.result ||
        typeof recJson.result !== "object" ||
        headJson?.error ||
        typeof headJson?.result !== "string" ||
        !/^0x[0-9a-fA-F]+$/.test(headJson.result)
      ) {
        continue;
      }
      return {
        receipt: recJson.result,
        headBlock: BigInt(headJson.result),
      };
    } catch (err) {
      recordNonFatalException("rpc_tx_receipt_fetch_failed", err);
      continue;
    }
  }
  return null;
}

/**
 * Cryptographically Gated Post-Settlement Delivery & Slashing Loop:
 *  - Verifies EIP-191 `payerSignature` FIRST (<0.5ms, 0 I/O), then checks KV replay + in-snapshot
 *    daily quota (`<= 40` writes/day, 0 extra KV keys), then verifies `[receipt, eth_blockNumber]`
 *    (`headBlock - receiptBlock <= 43_200n` = ~24h on Base L2) and a real Base USDC `Transfer`
 *    from `recoveredSigner` BEFORE ever calling `probeCandidate`.
 *  - Enforces 1-vote-per-`(endpoint, payerAddress)` (`recentFeedbackPayers`, max 32) and max 3
 *    feedback-inserted endpoints per `origin`.
 */
export async function recordVerifiedDeliveryOutcome(
  req: DeliveryFeedbackRequest,
  opts: {
    foundryOrigin: string;
    kv?: KvNamespaceLike;
    rpcUrls?: string[];
    ssrfOptions?: SsrfCheckOptions;
    icpOracleBaseUrl?: string;
    icpSharedSecret?: string;
    maxStoredEndpoints?: number;
  },
): Promise<DeliveryFeedbackResult> {
  const txHash = (req.txHash ?? "").trim().toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(txHash)) {
    throw new Error("txHash must be a valid 66-character 0x-prefixed Base Mainnet transaction hash");
  }
  if (req.outcome !== "DELIVERED_VALID" && req.outcome !== "POST_PAYMENT_FAILURE") {
    throw new Error("outcome must be 'DELIVERED_VALID' or 'POST_PAYMENT_FAILURE'");
  }
  const payerSignature = (req.payerSignature ?? "").trim();
  if (!/^0x[0-9a-fA-F]{130}$/.test(payerSignature)) {
    throw new Error(
      "payerSignature must be a valid 65-byte (0x + 130 hex) EIP-191 signature from the paying wallet",
    );
  }

  const foundryHost = new URL(opts.foundryOrigin).hostname.toLowerCase();
  const norm = await normalizeSafeCandidateUrl(req.targetUrl, foundryHost, opts.ssrfOptions);
  if (!norm) {
    throw new Error("targetUrl must be a safe public https:// endpoint URL (no templates or private hosts)");
  }

  // [1] Cryptographic Payer Ownership Verification FIRST (<0.5ms, 0 KV/RPC/HTTP I/O)
  const canonicalMessage = buildDeliveryFeedbackSigningMessage({
    targetUrl: norm.key,
    txHash,
    outcome: req.outcome,
  });
  let recoveredSigner = "";
  try {
    recoveredSigner = (
      await recoverMessageAddress({
        message: canonicalMessage,
        signature: payerSignature as `0x${string}`,
      })
    ).toLowerCase();
  } catch (err) {
    recordNonFatalException("feedback_sig_recover_failed", err);
    return {
      recorded: false,
      verifiedOnChain: false,
      targetUrl: norm.key,
      txHash,
      payerAddress: null,
      merchantPayTo: null,
      settledUsdc: null,
      outcome: req.outcome,
      endpointPostPaymentFailures: 0,
      endpointVerifiedDeliveries: 0,
      snapshotSha256: REPUTATION_SNAPSHOT.snapshotSha256,
      reason: "Invalid ECDSA payerSignature",
    };
  }

  // [2] Replay check + in-snapshot daily budget + per-(endpoint, payer) & per-origin caps (0 RPC/probe I/O)
  const txReplayKey = `delivery:tx:${txHash}`;
  if (opts.kv) {
    const seen = await opts.kv.get(txReplayKey, "text").catch((err) => {
      recordNonFatalException("kv_tx_replay_read_failed", err);
      return null;
    });
    if (seen) {
      throw new Error("Transaction hash has already been recorded for delivery reputation");
    }
  }

  const preLedger = await loadLiveReputationSnapshot(opts.kv);
  const preExisting = Object.hasOwn(preLedger.endpoints, norm.key)
    ? preLedger.endpoints[norm.key]
    : undefined;
  const preKnownPayTo = sanitizePayToAddress(preExisting?.payTo, preExisting?.network ?? "eip155:8453");

  const todayUtcPre = new Date().toISOString().slice(0, 10);
  const preWritesToday =
    preLedger.feedbackDayUtc === todayUtcPre ? (preLedger.feedbackWritesToday ?? 0) : 0;
  if (preWritesToday >= MAX_DAILY_FEEDBACK_WRITES) {
    return {
      recorded: false,
      verifiedOnChain: false,
      targetUrl: norm.key,
      txHash,
      payerAddress: recoveredSigner,
      merchantPayTo: preKnownPayTo,
      settledUsdc: null,
      outcome: req.outcome,
      endpointPostPaymentFailures: preExisting?.postPaymentFailureCount ?? 0,
      endpointVerifiedDeliveries: preExisting?.verifiedPaidSuccessCount ?? 0,
      snapshotSha256: preLedger.snapshotSha256,
      reason: `Daily delivery-feedback write budget (${MAX_DAILY_FEEDBACK_WRITES}/day) exhausted; retry after 00:00 UTC`,
    };
  }

  if ((preExisting?.recentFeedbackPayers ?? []).some((p) => p.toLowerCase() === recoveredSigner)) {
    return {
      recorded: false,
      verifiedOnChain: false,
      targetUrl: norm.key,
      txHash,
      payerAddress: recoveredSigner,
      merchantPayTo: preKnownPayTo,
      settledUsdc: null,
      outcome: req.outcome,
      endpointPostPaymentFailures: preExisting?.postPaymentFailureCount ?? 0,
      endpointVerifiedDeliveries: preExisting?.verifiedPaidSuccessCount ?? 0,
      snapshotSha256: preLedger.snapshotSha256,
      reason: "Payer wallet has already submitted delivery feedback for this endpoint",
    };
  }

  if (
    !preExisting &&
    countFeedbackInsertedForOrigin(Object.values(preLedger.endpoints ?? {}), norm.origin) >=
      MAX_FEEDBACK_ENDPOINTS_PER_ORIGIN
  ) {
    return {
      recorded: false,
      verifiedOnChain: false,
      targetUrl: norm.key,
      txHash,
      payerAddress: recoveredSigner,
      merchantPayTo: null,
      settledUsdc: null,
      outcome: req.outcome,
      endpointPostPaymentFailures: 0,
      endpointVerifiedDeliveries: 0,
      snapshotSha256: preLedger.snapshotSha256,
      reason: `Maximum feedback-inserted endpoints per origin (${MAX_FEEDBACK_ENDPOINTS_PER_ORIGIN}) reached`,
    };
  }

  // [3] Verify Base Mainnet [receipt, eth_blockNumber] (~24h block freshness) & Base USDC Transfer from recoveredSigner BEFORE probeCandidate
  const rpcData = await fetchBaseTxReceiptAndHead(txHash, opts.rpcUrls);
  const receipt = rpcData?.receipt ?? null;
  if (!rpcData || !receipt || receipt.status !== "0x1" || !Array.isArray(receipt.logs)) {
    return {
      recorded: false,
      verifiedOnChain: false,
      targetUrl: norm.key,
      txHash,
      payerAddress: null,
      merchantPayTo: preKnownPayTo,
      settledUsdc: null,
      outcome: req.outcome,
      endpointPostPaymentFailures: preExisting?.postPaymentFailureCount ?? 0,
      endpointVerifiedDeliveries: preExisting?.verifiedPaidSuccessCount ?? 0,
      snapshotSha256: preLedger.snapshotSha256,
      reason: "On-chain Base Mainnet transaction receipt not found or reverted",
    };
  }

  if (typeof receipt.blockNumber !== "string" || !/^0x[0-9a-fA-F]+$/.test(receipt.blockNumber)) {
    return {
      recorded: false,
      verifiedOnChain: false,
      targetUrl: norm.key,
      txHash,
      payerAddress: null,
      merchantPayTo: preKnownPayTo,
      settledUsdc: null,
      outcome: req.outcome,
      endpointPostPaymentFailures: preExisting?.postPaymentFailureCount ?? 0,
      endpointVerifiedDeliveries: preExisting?.verifiedPaidSuccessCount ?? 0,
      snapshotSha256: preLedger.snapshotSha256,
      reason: "Transaction receipt missing canonical blockNumber",
    };
  }

  const receiptBlock = BigInt(receipt.blockNumber);
  const { headBlock } = rpcData;
  if (
    (headBlock > receiptBlock && headBlock - receiptBlock > MAX_RECEIPT_AGE_BLOCKS) ||
    receiptBlock > headBlock + 30n
  ) {
    return {
      recorded: false,
      verifiedOnChain: false,
      targetUrl: norm.key,
      txHash,
      payerAddress: null,
      merchantPayTo: preKnownPayTo,
      settledUsdc: null,
      outcome: req.outcome,
      endpointPostPaymentFailures: preExisting?.postPaymentFailureCount ?? 0,
      endpointVerifiedDeliveries: preExisting?.verifiedPaidSuccessCount ?? 0,
      snapshotSha256: preLedger.snapshotSha256,
      reason: "Transaction receipt exceeds 24-hour (43,200-block) freshness window on Base Mainnet",
    };
  }

  interface ParsedUsdcTransfer {
    fromAddr: string;
    toAddr: string;
    val: bigint;
  }
  const validUsdcTransfers: ParsedUsdcTransfer[] = [];
  let sawSelfLoopAddr: string | null = null;
  let signerAnyTransferAtomic = 0n;

  for (const log of receipt.logs) {
    if ((log.address ?? "").toLowerCase() !== OFFICIAL_BASE_USDC) continue;
    const topics = Array.isArray(log.topics) ? log.topics : [];
    if (topics.length < 3 || (topics[0] ?? "").toLowerCase() !== TRANSFER_EVENT_TOPIC0) continue;
    const fromAddr = "0x" + topics[1]!.slice(-40).toLowerCase();
    const toAddr = "0x" + topics[2]!.slice(-40).toLowerCase();
    if (fromAddr === toAddr || fromAddr === ZERO_ADDRESS || toAddr === ZERO_ADDRESS) {
      sawSelfLoopAddr = fromAddr;
      continue;
    }
    const val = log.data && /^0x[0-9a-fA-F]+$/.test(log.data) ? BigInt(log.data) : 0n;
    if (val <= 0n) continue;
    validUsdcTransfers.push({ fromAddr, toAddr, val });
    if (fromAddr === recoveredSigner) {
      signerAnyTransferAtomic += val;
    }
  }

  if (signerAnyTransferAtomic <= 0n) {
    if (sawSelfLoopAddr && validUsdcTransfers.length === 0) {
      return {
        recorded: false,
        verifiedOnChain: false,
        targetUrl: norm.key,
        txHash,
        payerAddress: sawSelfLoopAddr,
        merchantPayTo: preKnownPayTo,
        settledUsdc: 0,
        outcome: req.outcome,
        endpointPostPaymentFailures: preExisting?.postPaymentFailureCount ?? 0,
        endpointVerifiedDeliveries: preExisting?.verifiedPaidSuccessCount ?? 0,
        snapshotSha256: preLedger.snapshotSha256,
        reason: "Self-loop transfer (payer === payTo) rejected by anti-wash policy",
      };
    }
    if (validUsdcTransfers.length > 0) {
      const firstOther = validUsdcTransfers[0]!;
      return {
        recorded: false,
        verifiedOnChain: true,
        targetUrl: norm.key,
        txHash,
        payerAddress: firstOther.fromAddr,
        merchantPayTo: preKnownPayTo,
        settledUsdc: Number((Number(firstOther.val) / 1_000_000).toFixed(6)),
        outcome: req.outcome,
        endpointPostPaymentFailures: preExisting?.postPaymentFailureCount ?? 0,
        endpointVerifiedDeliveries: preExisting?.verifiedPaidSuccessCount ?? 0,
        snapshotSha256: preLedger.snapshotSha256,
        reason: "payerSignature signer does not match on-chain USDC payer address",
      };
    }
    return {
      recorded: false,
      verifiedOnChain: false,
      targetUrl: norm.key,
      txHash,
      payerAddress: null,
      merchantPayTo: preKnownPayTo,
      settledUsdc: null,
      outcome: req.outcome,
      endpointPostPaymentFailures: preExisting?.postPaymentFailureCount ?? 0,
      endpointVerifiedDeliveries: preExisting?.verifiedPaidSuccessCount ?? 0,
      snapshotSha256: preLedger.snapshotSha256,
      reason: "No Base Mainnet USDC Transfer to target endpoint payTo wallet found in transaction",
    };
  }

  if (signerAnyTransferAtomic < 100n) {
    return {
      recorded: false,
      verifiedOnChain: true,
      targetUrl: norm.key,
      txHash,
      payerAddress: recoveredSigner,
      merchantPayTo: preKnownPayTo,
      settledUsdc: Number((Number(signerAnyTransferAtomic) / 1_000_000).toFixed(6)),
      outcome: req.outcome,
      endpointPostPaymentFailures: preExisting?.postPaymentFailureCount ?? 0,
      endpointVerifiedDeliveries: preExisting?.verifiedPaidSuccessCount ?? 0,
      snapshotSha256: preLedger.snapshotSha256,
      reason: `Settled transfer (${signerAnyTransferAtomic.toString()} atomic USDC) is below minimum endpoint price floor (100 atomic USDC)`,
    };
  }

  // [4] Only AFTER cryptographic signer + <24h Base USDC Transfer >= $0.0001 are proven, probe unknown endpoint payTo
  let expectedPayTo = preKnownPayTo;
  let probedLiveUsd: number | null = null;
  if (!expectedPayTo) {
    const probed = await probeCandidate(
      {
        key: norm.key,
        origin: norm.origin,
        host: norm.host,
        method: "POST",
        catalogUsd: null,
        catalogPayTo: null,
        catalogNetwork: "eip155:8453",
        settledCalls30d: null,
        uniquePayers30d: null,
      },
      true,
    );
    expectedPayTo = probed.livePayTo;
    probedLiveUsd = probed.liveUsd;
  }

  if (!expectedPayTo || !/^0x[0-9a-fA-F]{40}$/.test(expectedPayTo)) {
    throw new Error("Could not resolve a valid merchant payTo EVM address for targetUrl");
  }

  const targetPayToLower = expectedPayTo.toLowerCase();
  let signerMatchedAtomic = 0n;
  let otherPayerAddr: string | null = null;
  let otherPayerAtomic = 0n;

  for (const t of validUsdcTransfers) {
    if (t.toAddr !== targetPayToLower) continue;
    if (t.fromAddr === recoveredSigner) {
      signerMatchedAtomic += t.val;
    } else {
      otherPayerAddr = t.fromAddr;
      otherPayerAtomic += t.val;
    }
  }

  if (signerMatchedAtomic <= 0n) {
    if (otherPayerAddr && otherPayerAtomic > 0n) {
      return {
        recorded: false,
        verifiedOnChain: true,
        targetUrl: norm.key,
        txHash,
        payerAddress: otherPayerAddr,
        merchantPayTo: expectedPayTo,
        settledUsdc: Number((Number(otherPayerAtomic) / 1_000_000).toFixed(6)),
        outcome: req.outcome,
        endpointPostPaymentFailures: preExisting?.postPaymentFailureCount ?? 0,
        endpointVerifiedDeliveries: preExisting?.verifiedPaidSuccessCount ?? 0,
        snapshotSha256: preLedger.snapshotSha256,
        reason: "payerSignature signer does not match on-chain USDC payer address",
      };
    }
    return {
      recorded: false,
      verifiedOnChain: false,
      targetUrl: norm.key,
      txHash,
      payerAddress: null,
      merchantPayTo: expectedPayTo,
      settledUsdc: null,
      outcome: req.outcome,
      endpointPostPaymentFailures: preExisting?.postPaymentFailureCount ?? 0,
      endpointVerifiedDeliveries: preExisting?.verifiedPaidSuccessCount ?? 0,
      snapshotSha256: preLedger.snapshotSha256,
      reason: "No Base Mainnet USDC Transfer to target endpoint payTo wallet found in transaction",
    };
  }

  const matchedFrom = recoveredSigner;
  const matchedAtomic = signerMatchedAtomic;

  // Anti-dust floor: reject dust griefing transfers & require >=80% of known endpoint price
  const expectedPriceUsd = preExisting?.lastLiveUsd ?? preExisting?.catalogUsd ?? probedLiveUsd;
  const minQuotedAtomic =
    typeof expectedPriceUsd === "number" && Number.isFinite(expectedPriceUsd) && expectedPriceUsd > 0
      ? (BigInt(Math.round(expectedPriceUsd * 1_000_000)) * 80n) / 100n
      : 0n;
  const requiredMinAtomic = minQuotedAtomic > 100n ? minQuotedAtomic : 100n; // minimum $0.0001 USDC
  if (matchedAtomic < requiredMinAtomic) {
    return {
      recorded: false,
      verifiedOnChain: true,
      targetUrl: norm.key,
      txHash,
      payerAddress: matchedFrom,
      merchantPayTo: expectedPayTo,
      settledUsdc: Number((Number(matchedAtomic) / 1_000_000).toFixed(6)),
      outcome: req.outcome,
      endpointPostPaymentFailures: preExisting?.postPaymentFailureCount ?? 0,
      endpointVerifiedDeliveries: preExisting?.verifiedPaidSuccessCount ?? 0,
      snapshotSha256: preLedger.snapshotSha256,
      reason: `Settled transfer (${matchedAtomic.toString()} atomic USDC) is below minimum endpoint price floor (${requiredMinAtomic.toString()} atomic USDC)`,
    };
  }

  const settledUsdc = Number((Number(matchedAtomic) / 1_000_000).toFixed(6));

  return withLedgerWriteLock(async () => {
    if (opts.kv) {
      const seenRace = await opts.kv.get(txReplayKey, "text").catch((err) => {
        recordNonFatalException("kv_tx_replay_race_read_failed", err);
        return null;
      });
      if (seenRace) {
        throw new Error("Transaction hash has already been recorded for delivery reputation");
      }
    }

    const ledger = await loadLiveReputationSnapshot(opts.kv, { bypassCache: true });
    const nowUtc = new Date().toISOString();
    const todayUtc = nowUtc.slice(0, 10);
    const writesToday =
      ledger.feedbackDayUtc === todayUtc ? (ledger.feedbackWritesToday ?? 0) : 0;
    const existingLocked = Object.hasOwn(ledger.endpoints, norm.key)
      ? ledger.endpoints[norm.key]
      : undefined;

    if (writesToday >= MAX_DAILY_FEEDBACK_WRITES) {
      return {
        recorded: false,
        verifiedOnChain: true,
        targetUrl: norm.key,
        txHash,
        payerAddress: matchedFrom,
        merchantPayTo: expectedPayTo,
        settledUsdc,
        outcome: req.outcome,
        endpointPostPaymentFailures: existingLocked?.postPaymentFailureCount ?? 0,
        endpointVerifiedDeliveries: existingLocked?.verifiedPaidSuccessCount ?? 0,
        snapshotSha256: ledger.snapshotSha256,
        reason: `Daily delivery-feedback write budget (${MAX_DAILY_FEEDBACK_WRITES}/day) exhausted; retry after 00:00 UTC`,
      };
    }

    if (
      (existingLocked?.recentFeedbackPayers ?? []).some(
        (p) => p.toLowerCase() === matchedFrom.toLowerCase(),
      )
    ) {
      return {
        recorded: false,
        verifiedOnChain: true,
        targetUrl: norm.key,
        txHash,
        payerAddress: matchedFrom,
        merchantPayTo: expectedPayTo,
        settledUsdc,
        outcome: req.outcome,
        endpointPostPaymentFailures: existingLocked?.postPaymentFailureCount ?? 0,
        endpointVerifiedDeliveries: existingLocked?.verifiedPaidSuccessCount ?? 0,
        snapshotSha256: ledger.snapshotSha256,
        reason: "Payer wallet has already submitted delivery feedback for this endpoint",
      };
    }

    const candidateMap = new Map<string, EndpointReputationRecord>();
    for (const [k, v] of Object.entries(ledger.endpoints ?? {})) {
      if (isSafeDictionaryKey(k) && v) candidateMap.set(k, { ...v });
    }

    const isNewFeedbackEndpoint = !candidateMap.has(norm.key);
    if (
      isNewFeedbackEndpoint &&
      countFeedbackInsertedForOrigin(candidateMap.values(), norm.origin) >=
        MAX_FEEDBACK_ENDPOINTS_PER_ORIGIN
    ) {
      return {
        recorded: false,
        verifiedOnChain: true,
        targetUrl: norm.key,
        txHash,
        payerAddress: matchedFrom,
        merchantPayTo: expectedPayTo,
        settledUsdc,
        outcome: req.outcome,
        endpointPostPaymentFailures: 0,
        endpointVerifiedDeliveries: 0,
        snapshotSha256: ledger.snapshotSha256,
        reason: `Maximum feedback-inserted endpoints per origin (${MAX_FEEDBACK_ENDPOINTS_PER_ORIGIN}) reached`,
      };
    }

    const cur = candidateMap.get(norm.key) ?? {
      url: norm.key,
      origin: norm.origin,
      method: "POST",
      payTo: expectedPayTo,
      network: "eip155:8453",
      observations: 1,
      valid402Count: 1,
      officialBaseUsdcCount: 1,
      emaLatencyMs: 250,
      catalogUsd: settledUsdc,
      lastLiveUsd: settledUsdc,
      minLiveUsd: settledUsdc,
      maxLiveUsd: settledUsdc,
      baitAndSwitchCount: 0,
      feedbackInserted: true,
      consecutiveFailures: 0,
      firstSeenUtc: nowUtc,
      lastSeenUtc: nowUtc,
    };

    cur.verifiedPaidSuccessCount =
      (cur.verifiedPaidSuccessCount ?? 0) + (req.outcome === "DELIVERED_VALID" ? 1 : 0);
    cur.postPaymentFailureCount =
      (cur.postPaymentFailureCount ?? 0) + (req.outcome === "POST_PAYMENT_FAILURE" ? 1 : 0);
    cur.recentFeedbackPayers = mergeRecentFeedbackPayers(cur.recentFeedbackPayers, [
      matchedFrom.toLowerCase(),
    ]);
    cur.lastSeenUtc = nowUtc;
    candidateMap.set(norm.key, cur);

    const { boundedEndpoints, boundedWallets, endpointCount, walletCount } =
      pruneAndRebuildLedgerAggregates(
        candidateMap.entries(),
        opts.maxStoredEndpoints ?? MAX_STORED_ENDPOINTS,
        MAX_STORED_WALLETS,
      );
    const totalObservationsCum = ledger.totalObservationsCum + 1;
    const { sha256: snapshotSha256 } = await canonicalHash({
      schemaVersion: 1,
      updatedAtUtc: nowUtc,
      totalSweeps: ledger.totalSweeps,
      totalObservationsCum,
      endpointCount,
      walletCount,
      endpoints: boundedEndpoints,
      wallets: boundedWallets,
    });

    // Anchor updated slashing/delivery snapshot on IC Mainnet when configured; otherwise clear stale receiptId
    // so snapshotSha256 never diverges from the on-chain receipt's attested digest.
    let icpAnchorReceiptId: string | null = null;
    if (opts.icpOracleBaseUrl?.trim()) {
      try {
        const receiptAtt = await attestArtifact(
          {
            agentId: "foundry-delivery-feedback-oracle",
            artifactType: "x402-reputation-ledger-v1",
            payload: {
              snapshotSha256,
              endpointCount,
              walletCount,
              totalObservationsCum,
              totalSweeps: ledger.totalSweeps,
              updatedAtUtc: nowUtc,
            },
            policyVersion: "reputation-v1.2",
          },
          {
            icpOracleBaseUrl: opts.icpOracleBaseUrl,
            icpSharedSecret: opts.icpSharedSecret,
            publicOrigin: opts.foundryOrigin,
            schemaSha256Override: snapshotSha256,
          },
        );
        if (receiptAtt.anchoredOnChain && receiptAtt.receiptId) {
          icpAnchorReceiptId = receiptAtt.receiptId;
        }
      } catch (err) {
        recordNonFatalException("icp_feedback_anchor_failed", err);
        icpAnchorReceiptId = null;
      }
    }

    const updated: ExtendedReputationSnapshot = {
      ...ledger,
      updatedAtUtc: nowUtc,
      totalObservationsCum,
      endpointCount,
      walletCount,
      snapshotSha256,
      icpAnchorReceiptId,
      feedbackDayUtc: todayUtc,
      feedbackWritesToday: writesToday + 1,
      endpoints: boundedEndpoints,
      wallets: boundedWallets,
    };

    // Persist 1-txHash=1-report replay lock BEFORE mutating the reputation ledger (fail-closed on transient KV error)
    if (opts.kv) {
      await opts.kv.put(txReplayKey, req.outcome, { expirationTtl: 86400 * 30 });
    }
    await saveLiveReputationSnapshot(opts.kv, updated, {
      maxStoredEndpoints: opts.maxStoredEndpoints,
      icpOracleBaseUrl: opts.icpOracleBaseUrl,
      icpSharedSecret: opts.icpSharedSecret,
      foundryOrigin: opts.foundryOrigin,
    });

    return {
      recorded: true,
      verifiedOnChain: true,
      targetUrl: norm.key,
      txHash,
      payerAddress: matchedFrom,
      merchantPayTo: expectedPayTo,
      settledUsdc,
      outcome: req.outcome,
      endpointPostPaymentFailures: cur.postPaymentFailureCount ?? 0,
      endpointVerifiedDeliveries: cur.verifiedPaidSuccessCount ?? 0,
      snapshotSha256: memoryCachedSnapshot?.snapshotSha256 ?? snapshotSha256,
    };
  });
}
