#!/usr/bin/env node
/**
 * Wave 2 Offensive Engine — Autonomous x402 Ecosystem Reputation Crawler & ICP Anchor.
 *
 * Discovers live x402 endpoints from public Coinbase CDP Bazaar and PayAI Bazaar,
 * politely audits up to `MAX_PROBES_PER_SWEEP` diverse endpoints (bounded 64 KB streams,
 * strict SSRF protection, max 2 per domain per sweep), updates cumulative time-series
 * metrics (402 uptime, EMA latency, official Base USDC rate, advertised-vs-live price
 * bait-and-switch detection), writes `src/data/reputationSnapshot.ts`, and optionally
 * anchors the canonical `snapshotSha256` on IC Mainnet via `POST /admin/reputation-anchor`.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SNAPSHOT_TS_PATH = join(ROOT, "src/data/reputationSnapshot.ts");

const FOUNDRY_BASE_URL = (
  process.env.FOUNDRY_BASE_URL ||
  "https://machine-utility-foundry.meritoriousmatrix00.workers.dev"
).replace(/\/+$/, "");
const ADMIN_SECRET = (process.env.ADMIN_SECRET || "").trim();

const MAX_PROBES_PER_SWEEP = Math.min(
  Math.max(Number(process.env.MAX_PROBES_PER_SWEEP || "40"), 5),
  100,
);
const CONCURRENCY = 6;
const MAX_STORED_ENDPOINTS = 500;
const MAX_STORED_WALLETS = 500;
const OFFICIAL_BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";

const DISCOVERY_FEEDS = [
  "https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources?limit=60",
  "https://facilitator.payai.network/discovery/resources?limit=60",
];

function canonicalize(val) {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return "[" + val.map(canonicalize).join(",") + "]";
  const keys = Object.keys(val).sort();
  return (
    "{" +
    keys
      .filter((k) => val[k] !== undefined)
      .map((k) => `${JSON.stringify(k)}:${canonicalize(val[k])}`)
      .join(",") +
    "}"
  );
}

function sha256Hex(str) {
  return createHash("sha256").update(str, "utf8").digest("hex");
}

function normalizeUrlKey(rawUrl) {
  const u = new URL(rawUrl);
  if (u.protocol !== "https:") throw new Error("HTTPS only");
  if (u.port && u.port !== "443") throw new Error("Standard port 443 only");
  if (u.username || u.password) throw new Error("No credentials");
  const host = u.hostname.toLowerCase();
  if (
    !host.includes(".") ||
    host === "localhost" ||
    /\.(local|internal|localhost|arpa|nip\.io|sslip\.io|xip\.io|icp0\.io|ic0\.app|caffeine\.xyz|caffeine\.ai)$/i.test(
      host,
    ) ||
    /^(127\.|10\.|0\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(host)
  ) {
    throw new Error("Blocked host");
  }
  u.hash = "";
  const cleanPath = u.pathname.replace(/\/+$/, "") || "/";
  return {
    key: `https://${host}${cleanPath}${u.search}`,
    origin: `https://${host}`,
    host,
  };
}

function loadExistingSnapshot() {
  try {
    const raw = readFileSync(SNAPSHOT_TS_PATH, "utf8");
    const marker = "export const REPUTATION_SNAPSHOT: ReputationSnapshot = ";
    const idx = raw.indexOf(marker);
    if (idx === -1) throw new Error("Marker not found");
    const jsonPart = raw
      .slice(idx + marker.length)
      .trim()
      .replace(/;$/, "");
    return JSON.parse(jsonPart);
  } catch {
    return {
      schemaVersion: 1,
      updatedAtUtc: new Date().toISOString(),
      totalSweeps: 0,
      totalObservationsCum: 0,
      endpointCount: 0,
      walletCount: 0,
      snapshotSha256: "0".repeat(64),
      icpAnchorReceiptId: null,
      endpoints: {},
      wallets: {},
    };
  }
}

async function fetchBoundedText(url, init, timeoutMs = 3500, maxBytes = 65536) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, signal: controller.signal, redirect: "manual" });
    const reader = res.body?.getReader();
    const chunks = [];
    let total = 0;
    if (reader) {
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel().catch(() => {});
            break;
          }
          chunks.push(value);
        }
      } finally {
        reader.releaseLock();
      }
    }
    const buf = Buffer.concat(chunks.map((c) => Buffer.from(c)));
    return { status: res.status, headers: res.headers, text: buf.toString("utf8") };
  } finally {
    clearTimeout(timer);
  }
}

async function discoverCandidates() {
  const candidates = new Map();
  const perHostCount = new Map();
  const foundryHost = new URL(FOUNDRY_BASE_URL).hostname.toLowerCase();

  for (const feedUrl of DISCOVERY_FEEDS) {
    try {
      const { status, text } = await fetchBoundedText(feedUrl, { method: "GET" }, 6000, 1024 * 1024);
      if (status !== 200) continue;
      const json = JSON.parse(text);
      const items = Array.isArray(json.items) ? json.items : [];

      for (const item of items) {
        const rawResource =
          item.resource ||
          item.accepts?.[0]?.resource ||
          item.accepts?.[0]?.extra?.resource;
        if (typeof rawResource !== "string") continue;

        let norm;
        try {
          norm = normalizeUrlKey(rawResource);
        } catch {
          continue;
        }
        if (norm.host === foundryHost) continue;
        if (candidates.has(norm.key)) continue;

        const hostSeen = perHostCount.get(norm.host) || 0;
        if (hostSeen >= 2) continue; // Ensure broad ecosystem diversity across domains!

        const bazaarMethod = item.extensions?.bazaar?.info?.input?.method;
        const method =
          typeof bazaarMethod === "string" && bazaarMethod.toUpperCase() === "GET"
            ? "GET"
            : "POST";

        const acceptsArr = Array.isArray(item.accepts) ? item.accepts : [];
        const baseAccept =
          acceptsArr.find(
            (a) =>
              (a?.network === "eip155:8453" || a?.network === "base") &&
              String(a?.asset || "").toLowerCase() === OFFICIAL_BASE_USDC,
          ) || acceptsArr[0];

        const rawAmt = baseAccept?.amount ?? baseAccept?.maxAmountRequired;
        const catalogUsd =
          rawAmt !== undefined && /^\d+$/.test(String(rawAmt))
            ? Number((Number(rawAmt) / 1e6).toFixed(6))
            : null;

        perHostCount.set(norm.host, hostSeen + 1);
        candidates.set(norm.key, {
          key: norm.key,
          origin: norm.origin,
          method,
          catalogUsd,
          catalogPayTo: typeof baseAccept?.payTo === "string" ? baseAccept.payTo : null,
          catalogNetwork: typeof baseAccept?.network === "string" ? baseAccept.network : null,
        });

        if (candidates.size >= MAX_PROBES_PER_SWEEP) break;
      }
    } catch (err) {
      console.warn(`Feed warning (${feedUrl}):`, err.message);
    }
    if (candidates.size >= MAX_PROBES_PER_SWEEP) break;
  }

  return Array.from(candidates.values()).slice(0, MAX_PROBES_PER_SWEEP);
}

async function probeSingleCandidate(cand) {
  const start = Date.now();
  try {
    let resp = await fetchBoundedText(
      cand.key,
      {
        method: cand.method,
        headers: cand.method === "POST" ? { "Content-Type": "application/json" } : {},
        body: cand.method === "POST" ? "{}" : undefined,
      },
      3500,
      65536,
    );
    let usedMethod = cand.method;

    // If POST returned 405/404, try GET once
    if (cand.method === "POST" && (resp.status === 405 || resp.status === 404)) {
      resp = await fetchBoundedText(cand.key, { method: "GET" }, 3000, 65536);
      if (resp.status === 402) usedMethod = "GET";
    }

    const latencyMs = Date.now() - start;
    const is402 = resp.status === 402;
    let decoded = null;

    const hdr = resp.headers.get("payment-required");
    if (hdr && hdr.length <= 65536) {
      try {
        decoded = JSON.parse(Buffer.from(hdr.trim(), "base64").toString("utf8"));
      } catch {
        // ignore
      }
    } else if (is402 && resp.text) {
      try {
        decoded = JSON.parse(resp.text);
      } catch {
        // ignore
      }
    }

    const acceptsArr = Array.isArray(decoded?.accepts) ? decoded.accepts : [];
    const chosen =
      acceptsArr.find(
        (a) =>
          (a?.network === "eip155:8453" || a?.network === "base") &&
          String(a?.asset || "").toLowerCase() === OFFICIAL_BASE_USDC,
      ) || acceptsArr[0];

    const liveNetwork = typeof chosen?.network === "string" ? chosen.network : cand.catalogNetwork;
    const liveAsset = typeof chosen?.asset === "string" ? chosen.asset : null;
    const livePayTo = typeof chosen?.payTo === "string" ? chosen.payTo : cand.catalogPayTo;
    const rawAmt = chosen?.amount ?? chosen?.maxAmountRequired;
    const liveUsd =
      rawAmt !== undefined && /^\d+$/.test(String(rawAmt))
        ? Number((Number(rawAmt) / 1e6).toFixed(6))
        : null;

    const isOfficialBase =
      (liveNetwork === "eip155:8453" || liveNetwork === "base") &&
      String(liveAsset || "").toLowerCase() === OFFICIAL_BASE_USDC;

    const valid402 = is402 && Boolean(chosen && livePayTo);
    const baitAndSwitch =
      valid402 &&
      liveUsd !== null &&
      cand.catalogUsd !== null &&
      liveUsd > cand.catalogUsd * 1.05 + 0.000001;

    return {
      ...cand,
      method: usedMethod,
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
      ...cand,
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

async function runPool(items, concurrency, fn) {
  const results = [];
  let idx = 0;
  const workers = Array.from({ length: Math.min(concurrency, items.length) }, async () => {
    while (idx < items.length) {
      const cur = items[idx++];
      results.push(await fn(cur));
    }
  });
  await Promise.all(workers);
  return results;
}

function renderSnapshotTsFile(snapshot) {
  return `/**
 * Autonomous Self-Growing x402 Counterparty Reputation Ledger Snapshot.
 *
 * Automatically updated every 6 hours by \`scripts/crawl-x402-reputation.mjs\`
 * scanning public Coinbase CDP & PayAI x402 Bazaar feeds, accumulating time-series
 * liveness, latency EMA, official Base USDC compliance, and bait-and-switch price
 * anomalies, with canonical SHA-256 digests anchored on IC Mainnet.
 */

export interface EndpointReputationRecord {
  url: string;
  origin: string;
  method: "GET" | "POST";
  payTo: string | null;
  network: string | null;
  observations: number;
  valid402Count: number;
  officialBaseUsdcCount: number;
  emaLatencyMs: number;
  catalogUsd: number | null;
  lastLiveUsd: number | null;
  minLiveUsd: number | null;
  maxLiveUsd: number | null;
  baitAndSwitchCount: number;
  consecutiveFailures: number;
  firstSeenUtc: string;
  lastSeenUtc: string;
}

export interface WalletReputationRecord {
  payTo: string;
  endpointCount: number;
  totalObservations: number;
  healthyCount: number;
  baitAndSwitchCount: number;
  firstSeenUtc: string;
  lastSeenUtc: string;
}

export interface ReputationSnapshot {
  schemaVersion: 1;
  updatedAtUtc: string;
  totalSweeps: number;
  totalObservationsCum: number;
  endpointCount: number;
  walletCount: number;
  snapshotSha256: string;
  icpAnchorReceiptId: string | null;
  endpoints: Record<string, EndpointReputationRecord>;
  wallets: Record<string, WalletReputationRecord>;
}

export const REPUTATION_SNAPSHOT: ReputationSnapshot = ${JSON.stringify(snapshot, null, 2)};
`;
}

async function main() {
  const nowUtc = new Date().toISOString();
  const prev = loadExistingSnapshot();
  const candidates = await discoverCandidates();
  console.log(`Discovered ${candidates.length} diverse x402 endpoints across Bazaar feeds...`);

  const probeResults = await runPool(candidates, CONCURRENCY, probeSingleCandidate);

  const endpoints = { ...(prev.endpoints || {}) };
  let newObsCount = 0;

  for (const r of probeResults) {
    newObsCount += 1;
    const existing = endpoints[r.key];
    const prevObs = existing?.observations || 0;
    const emaLatencyMs = existing
      ? Math.round(existing.emaLatencyMs * 0.7 + r.latencyMs * 0.3)
      : r.latencyMs;

    const minLiveUsd =
      r.liveUsd !== null
        ? existing?.minLiveUsd !== null && existing?.minLiveUsd !== undefined
          ? Math.min(existing.minLiveUsd, r.liveUsd)
          : r.liveUsd
        : existing?.minLiveUsd ?? null;

    const maxLiveUsd =
      r.liveUsd !== null
        ? existing?.maxLiveUsd !== null && existing?.maxLiveUsd !== undefined
          ? Math.max(existing.maxLiveUsd, r.liveUsd)
          : r.liveUsd
        : existing?.maxLiveUsd ?? null;

    endpoints[r.key] = {
      url: r.key,
      origin: r.origin,
      method: r.method,
      payTo: r.livePayTo ?? existing?.payTo ?? null,
      network: r.liveNetwork ?? existing?.network ?? null,
      observations: prevObs + 1,
      valid402Count: (existing?.valid402Count || 0) + (r.valid402 ? 1 : 0),
      officialBaseUsdcCount:
        (existing?.officialBaseUsdcCount || 0) + (r.isOfficialBase ? 1 : 0),
      emaLatencyMs,
      catalogUsd: r.catalogUsd ?? existing?.catalogUsd ?? null,
      lastLiveUsd: r.liveUsd ?? existing?.lastLiveUsd ?? null,
      minLiveUsd,
      maxLiveUsd,
      baitAndSwitchCount:
        (existing?.baitAndSwitchCount || 0) + (r.baitAndSwitch ? 1 : 0),
      consecutiveFailures: r.valid402 ? 0 : (existing?.consecutiveFailures || 0) + 1,
      firstSeenUtc: existing?.firstSeenUtc || nowUtc,
      lastSeenUtc: nowUtc,
    };
  }

  // Prune to top MAX_STORED_ENDPOINTS by most recently seen + observation count
  const sortedEpEntries = Object.entries(endpoints)
    .sort(([, a], [, b]) => b.lastSeenUtc.localeCompare(a.lastSeenUtc) || b.observations - a.observations)
    .slice(0, MAX_STORED_ENDPOINTS);
  const boundedEndpoints = Object.fromEntries(sortedEpEntries);

  // Recompute wallet aggregates deterministically from boundedEndpoints
  const walletMap = new Map();
  for (const ep of Object.values(boundedEndpoints)) {
    if (!ep.payTo) continue;
    const wk = ep.payTo.toLowerCase();
    const cur = walletMap.get(wk) || {
      payTo: ep.payTo,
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

  const boundedWallets = Object.fromEntries(
    Array.from(walletMap.entries()).slice(0, MAX_STORED_WALLETS),
  );

  const coreData = {
    schemaVersion: 1,
    updatedAtUtc: nowUtc,
    totalSweeps: (prev.totalSweeps || 0) + 1,
    totalObservationsCum: (prev.totalObservationsCum || 0) + newObsCount,
    endpointCount: Object.keys(boundedEndpoints).length,
    walletCount: Object.keys(boundedWallets).length,
    endpoints: boundedEndpoints,
    wallets: boundedWallets,
  };

  const snapshotSha256 = sha256Hex(canonicalize(coreData));
  let icpAnchorReceiptId = prev.icpAnchorReceiptId || null;

  // Optionally anchor canonical snapshotSha256 on live ICP v2 Oracle Canister via Worker admin route
  if (ADMIN_SECRET) {
    try {
      const anchorRes = await fetch(`${FOUNDRY_BASE_URL}/admin/reputation-anchor`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Admin-Secret": ADMIN_SECRET,
        },
        body: JSON.stringify({
          snapshotSha256,
          endpointCount: coreData.endpointCount,
          walletCount: coreData.walletCount,
          totalObservationsCum: coreData.totalObservationsCum,
          updatedAtUtc: nowUtc,
        }),
      });
      if (anchorRes.ok) {
        const anchorJson = await anchorRes.json();
        if (anchorJson?.receiptId) {
          icpAnchorReceiptId = anchorJson.receiptId;
          console.log(`Anchored reputation snapshot on IC Mainnet: ${icpAnchorReceiptId}`);
        }
      } else {
        console.warn(`Admin ICP anchor skipped (HTTP ${anchorRes.status})`);
      }
    } catch (err) {
      console.warn(`Admin ICP anchor warning:`, err.message);
    }
  }

  const finalSnapshot = {
    schemaVersion: 1,
    updatedAtUtc: nowUtc,
    totalSweeps: coreData.totalSweeps,
    totalObservationsCum: coreData.totalObservationsCum,
    endpointCount: coreData.endpointCount,
    walletCount: coreData.walletCount,
    snapshotSha256,
    icpAnchorReceiptId,
    endpoints: boundedEndpoints,
    wallets: boundedWallets,
  };

  writeFileSync(SNAPSHOT_TS_PATH, renderSnapshotTsFile(finalSnapshot), "utf8");
  console.log(
    `Updated reputation ledger: ${finalSnapshot.endpointCount} endpoints, ${finalSnapshot.walletCount} wallets, sha256=${snapshotSha256.slice(0, 16)}...`,
  );
}

main().catch((err) => {
  console.error("Reputation crawl failed:", err);
  process.exit(1);
});
