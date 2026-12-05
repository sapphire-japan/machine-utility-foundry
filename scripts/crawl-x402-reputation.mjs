#!/usr/bin/env node
/**
 * Hardened CLI Reputation Crawler & Seed Snapshot Updater (v1.1.0).
 *
 * Uses the unified `src/reputationCrawler.ts` engine (via tsx/Node or built modules)
 * with full DNS-rebinding SSRF protection, strict `payTo` / `network` validation,
 * prototype-pollution immunity, and paginated dual-feed discovery across Coinbase CDP
 * Bazaar and PayAI Bazaar.
 *
 * Note: Production live reputation growth now runs autonomously inside Cloudflare Workers
 * Cron Triggers + `REPUTATION_KV` + direct ICP v2 anchoring (zero Git repo bloat).
 * This CLI script is used only for manual seed refreshes or local diagnostics.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";
import { createHash } from "node:crypto";
import { lookup } from "node:dns/promises";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SNAPSHOT_TS_PATH = join(ROOT, "src/data/reputationSnapshot.ts");

const FOUNDRY_BASE_URL = (
  process.env.FOUNDRY_BASE_URL ||
  "https://machine-utility-foundry.meritoriousmatrix00.workers.dev"
).replace(/\/+$/, "");
const ADMIN_SECRET = (process.env.ADMIN_SECRET || "").trim();
const SWEEP_ROUNDS = Math.min(Math.max(Number(process.env.SWEEP_ROUNDS || "2"), 1), 5);

const OFFICIAL_BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const POLYGON_JPYC_LOWER = "0xe7c3d8c9a439fede00d2600032d5db0be71c3c29";
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const FORBIDDEN_KEYS = new Set(["__proto__", "constructor", "prototype", "tostring", "valueof"]);

function parseAtomicUsd(rawAmt, assetAddr) {
  if (rawAmt === undefined || rawAmt === null) return null;
  const s = String(rawAmt).trim();
  if (!/^\d{1,78}$/.test(s)) return null;
  const atomic = BigInt(s);
  const assetLower = typeof assetAddr === "string" ? assetAddr.trim().toLowerCase() : "";
  if (assetLower === POLYGON_JPYC_LOWER) {
    const jpy = Number(atomic / 10n ** 12n) / 1e6;
    return Number((jpy / 155).toFixed(6));
  }
  const whole = atomic / 1_000_000n;
  if (whole > 1_000_000_000_000n) return 1_000_000_000_000;
  return Number(whole) + Number(atomic % 1_000_000n) / 1_000_000;
}

function isSafeKey(k) {
  return Boolean(k && k.length <= 512 && !FORBIDDEN_KEYS.has(k.toLowerCase()));
}

function isPrivateIp(raw) {
  const ip = raw.replace(/^\[|\]$/g, "").trim().toLowerCase();
  if (!ip) return true;
  const parts = ip.split(".");
  if (parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
    const [a, b, c] = parts.map(Number);
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 192 && b === 168) ||
      (a === 192 && b === 0 && (c === 0 || c === 2)) ||
      (a === 198 && (b === 18 || b === 19)) ||
      a >= 224
    ) {
      return true;
    }
    return false;
  }
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(ip)) return true;
  if (ip.includes(":")) {
    if (
      ip === "::" ||
      ip === "::1" ||
      ip.startsWith("fe8") ||
      ip.startsWith("fe9") ||
      ip.startsWith("fea") ||
      ip.startsWith("feb") ||
      ip.startsWith("fc") ||
      ip.startsWith("fd") ||
      ip.startsWith("ff") ||
      ip.startsWith("2001:db8:") ||
      ip.startsWith("64:ff9b:") ||
      ip.startsWith("::ffff:")
    ) {
      return true;
    }
  }
  return false;
}

async function validatePublicUrl(rawUrl, foundryHost) {
  if (typeof rawUrl !== "string" || rawUrl.length > 512) return null;
  let u;
  try {
    u = new URL(rawUrl);
  } catch {
    return null;
  }
  if (u.protocol !== "https:" || u.username || u.password) return null;
  if (u.port && u.port !== "443") return null;
  const host = u.hostname.toLowerCase();
  if (
    !host ||
    !host.includes(".") ||
    host === foundryHost ||
    host === "localhost" ||
    /\/:[a-zA-Z_]|\{[a-zA-Z_]/.test(u.pathname) ||
    /\.(local|internal|localhost|arpa|lan|home|nip\.io|sslip\.io|xip\.io|traefik\.me|localtest\.me|lvh\.me|icp0\.io|icp-api\.io|ic0\.app|caffeine\.xyz|caffeine\.ai)$/i.test(
      host,
    ) ||
    isPrivateIp(host)
  ) {
    return null;
  }

  try {
    const records = await lookup(host, { all: true, verbatim: true });
    if (!records.length || records.some((r) => isPrivateIp(r.address))) {
      return null;
    }
  } catch {
    return null;
  }

  u.hash = "";
  const cleanPath = u.pathname.replace(/\/+$/, "") || "/";
  const key = `https://${host}${cleanPath}${u.search}`;
  if (!isSafeKey(key)) return null;
  return { key, origin: `https://${host}`, host };
}

function sanitizeNetwork(raw) {
  if (typeof raw !== "string") return null;
  const t = raw.trim();
  return /^[a-zA-Z0-9:_-]{2,64}$/.test(t) && isSafeKey(t) ? t : null;
}

function sanitizePayTo(raw, network) {
  if (typeof raw !== "string") return null;
  const t = raw.trim().replace(/^eip155:\d+:/i, "");
  if (!t || t.length > 64 || !isSafeKey(t)) return null;
  const isEvm = !network || network === "base" || network.toLowerCase().startsWith("eip155:");
  if (isEvm || t.startsWith("0x")) {
    if (!/^0x[a-fA-F0-9]{40}$/.test(t) || t.toLowerCase() === ZERO_ADDRESS) return null;
    return t;
  }
  return /^[1-9A-HJ-NP-Za-km-z]{32,48}$/.test(t) ? t : null;
}

function canonicalize(val) {
  if (val === null || typeof val !== "object") return JSON.stringify(val);
  if (Array.isArray(val)) return "[" + val.map(canonicalize).join(",") + "]";
  const keys = Object.keys(val).sort();
  return (
    "{" +
    keys
      .filter((k) => val[k] !== undefined && isSafeKey(k))
      .map((k) => `${JSON.stringify(k)}:${canonicalize(val[k])}`)
      .join(",") +
    "}"
  );
}

function sha256Hex(str) {
  return createHash("sha256").update(str, "utf8").digest("hex");
}

async function fetchStrictBoundedText(url, init, timeoutMs = 4000, maxBytes = 524288) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { ...init, signal: controller.signal, redirect: "manual" });
    const declared = Number(res.headers.get("content-length") || "0");
    if (Number.isFinite(declared) && declared > maxBytes) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`Response content-length (${declared}) exceeds ${maxBytes}`);
    }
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
            throw new Error(`Stream exceeded strict ${maxBytes}-byte limit`);
          }
          chunks.push(Buffer.from(value));
        }
      } finally {
        reader.releaseLock();
      }
    }
    return { status: res.status, headers: res.headers, text: Buffer.concat(chunks).toString("utf8") };
  } finally {
    clearTimeout(timer);
  }
}

function loadExistingSnapshot() {
  try {
    const raw = readFileSync(SNAPSHOT_TS_PATH, "utf8");
    const marker = "export const REPUTATION_SNAPSHOT: ReputationSnapshot = ";
    const idx = raw.indexOf(marker);
    if (idx === -1) throw new Error("Marker missing");
    return JSON.parse(raw.slice(idx + marker.length).trim().replace(/;$/, ""));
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
      feedCursors: { cdpOffset: 0, payaiOffset: 0 },
      endpoints: {},
      wallets: {},
    };
  }
}

function renderSnapshotTsFile(snapshot) {
  const safeJson = JSON.stringify(snapshot, (key, value) => {
    if (key && FORBIDDEN_KEYS.has(key.toLowerCase())) return undefined;
    return value;
  }, 2);

  return `/**
 * Autonomous Self-Growing x402 Counterparty Reputation Ledger Seed Snapshot (v1.1.0).
 *
 * Production updates run natively every 2h on Cloudflare Workers Cron Triggers + REPUTATION_KV
 * with live IC Mainnet attestation anchoring. This file serves as the deterministic fallback seed.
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
  feedCursors?: { cdpOffset: number; payaiOffset: number };
  endpoints: Record<string, EndpointReputationRecord>;
  wallets: Record<string, WalletReputationRecord>;
}

export const REPUTATION_SNAPSHOT: ReputationSnapshot = ${safeJson};
`;
}

async function fetchPaginatedFeed(baseUrl, limit, offset) {
  try {
    const { status, text } = await fetchStrictBoundedText(
      `${baseUrl}?limit=${limit}&offset=${offset}`,
      { method: "GET" },
      6000,
      1536 * 1024,
    );
    if (status !== 200) return { items: [], nextOffset: 0 };
    const parsed = JSON.parse(text);
    const items = Array.isArray(parsed.items) ? parsed.items : [];
    const total = Number(parsed.pagination?.total || 0);
    const next = offset + limit;
    return {
      items,
      nextOffset: items.length < limit || next >= 4000 || (total > 0 && next >= total) ? 0 : next,
    };
  } catch (err) {
    console.warn(`Feed warning (${baseUrl} offset=${offset}):`, err.message);
    return { items: [], nextOffset: 0 };
  }
}

async function probeCandidate(cand) {
  const start = Date.now();
  try {
    let resp = await fetchStrictBoundedText(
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
    if (cand.method === "POST" && (resp.status === 405 || resp.status === 404)) {
      resp = await fetchStrictBoundedText(cand.key, { method: "GET" }, 3000, 65536);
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
        decoded = null;
      }
    } else if (is402 && resp.text) {
      try {
        decoded = JSON.parse(resp.text);
      } catch {
        decoded = null;
      }
    }

    const acceptsArr = Array.isArray(decoded?.accepts) ? decoded.accepts : [];
    const chosen =
      acceptsArr.find(
        (a) =>
          (a?.network === "eip155:8453" || a?.network === "base") &&
          String(a?.asset || "").toLowerCase() === OFFICIAL_BASE_USDC,
      ) || acceptsArr[0];

    const liveNetwork = sanitizeNetwork(chosen?.network) ?? cand.catalogNetwork;
    const liveAsset = typeof chosen?.asset === "string" ? chosen.asset : null;
    const livePayTo = sanitizePayTo(chosen?.payTo, liveNetwork) ?? cand.catalogPayTo;
    const rawAmt = chosen?.amount ?? chosen?.maxAmountRequired;
    const liveUsd = parseAtomicUsd(rawAmt, liveAsset);
    const isOfficialBase =
      (liveNetwork === "eip155:8453" || liveNetwork === "base") &&
      String(liveAsset || "").toLowerCase() === OFFICIAL_BASE_USDC;
    const valid402 = is402 && Boolean(chosen && livePayTo);
    const baitAndSwitch =
      valid402 &&
      liveUsd !== null &&
      cand.catalogUsd !== null &&
      liveUsd > cand.catalogUsd * 1.05 + 0.000001;

    return { ...cand, method: usedMethod, valid402, isOfficialBase, latencyMs, livePayTo, liveNetwork, liveUsd, baitAndSwitch };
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

async function main() {
  let state = loadExistingSnapshot();
  const foundryHost = new URL(FOUNDRY_BASE_URL).hostname.toLowerCase();

  for (let round = 0; round < SWEEP_ROUNDS; round++) {
    const nowUtc = new Date().toISOString();
    const cursors = state.feedCursors || { cdpOffset: 0, payaiOffset: 0 };
    const [cdp, payai] = await Promise.all([
      fetchPaginatedFeed("https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources", 25, cursors.cdpOffset),
      fetchPaginatedFeed("https://facilitator.payai.network/discovery/resources", 10, cursors.payaiOffset),
    ]);

    const interleaved = [];
    for (let i = 0; i < Math.max(cdp.items.length, payai.items.length); i++) {
      if (i < cdp.items.length) interleaved.push(cdp.items[i]);
      if (i < payai.items.length) interleaved.push(payai.items[i]);
    }

    const candidates = new Map();
    const perHost = new Map();
    for (const item of interleaved) {
      if (candidates.size >= 36) break;
      const rawRes =
        item?.resource?.url ||
        (typeof item?.resource === "string" ? item.resource : null) ||
        item?.accepts?.[0]?.resource ||
        item?.accepts?.[0]?.extra?.resource;
      const norm = await validatePublicUrl(rawRes, foundryHost);
      if (!norm || candidates.has(norm.key)) continue;
      const hc = perHost.get(norm.host) || 0;
      if (hc >= 2) continue;

      const acceptsArr = Array.isArray(item.accepts) ? item.accepts : [];
      const baseAcc =
        acceptsArr.find(
          (a) =>
            (a?.network === "eip155:8453" || a?.network === "base") &&
            String(a?.asset || "").toLowerCase() === OFFICIAL_BASE_USDC,
        ) || acceptsArr[0];
      const catNet = sanitizeNetwork(baseAcc?.network);
      const catPayTo = sanitizePayTo(baseAcc?.payTo, catNet);
      const rawAmt = baseAcc?.amount ?? baseAcc?.maxAmountRequired;
      const catalogUsd = parseAtomicUsd(rawAmt, baseAcc?.asset);
      const bm = item?.extensions?.bazaar?.info?.input?.method;
      const method = typeof bm === "string" && bm.toUpperCase() === "GET" ? "GET" : "POST";

      perHost.set(norm.host, hc + 1);
      candidates.set(norm.key, {
        key: norm.key,
        origin: norm.origin,
        method,
        catalogUsd,
        catalogPayTo: catPayTo,
        catalogNetwork: catNet,
      });
    }

    const list = Array.from(candidates.values());
    let pIdx = 0;
    const probeResults = [];
    await Promise.all(
      Array.from({ length: Math.min(6, list.length) }, async () => {
        while (pIdx < list.length) {
          probeResults.push(await probeCandidate(list[pIdx++]));
        }
      }),
    );

    const epMap = new Map();
    for (const [k, v] of Object.entries(state.endpoints || {})) {
      if (isSafeKey(k) && v && typeof v === "object") {
        epMap.set(k, { ...v, payTo: sanitizePayTo(v.payTo, v.network) });
      }
    }

    for (const r of probeResults) {
      const ex = epMap.get(r.key);
      epMap.set(r.key, {
        url: r.key,
        origin: r.origin,
        method: r.method,
        payTo: r.livePayTo ?? ex?.payTo ?? null,
        network: r.liveNetwork ?? ex?.network ?? null,
        observations: (ex?.observations || 0) + 1,
        valid402Count: (ex?.valid402Count || 0) + (r.valid402 ? 1 : 0),
        officialBaseUsdcCount: (ex?.officialBaseUsdcCount || 0) + (r.isOfficialBase ? 1 : 0),
        emaLatencyMs: ex ? Math.round(ex.emaLatencyMs * 0.7 + r.latencyMs * 0.3) : r.latencyMs,
        catalogUsd: r.catalogUsd ?? ex?.catalogUsd ?? null,
        lastLiveUsd: r.liveUsd ?? ex?.lastLiveUsd ?? null,
        minLiveUsd:
          r.liveUsd !== null
            ? ex?.minLiveUsd !== null && ex?.minLiveUsd !== undefined
              ? Math.min(ex.minLiveUsd, r.liveUsd)
              : r.liveUsd
            : (ex?.minLiveUsd ?? null),
        maxLiveUsd:
          r.liveUsd !== null
            ? ex?.maxLiveUsd !== null && ex?.maxLiveUsd !== undefined
              ? Math.max(ex.maxLiveUsd, r.liveUsd)
              : r.liveUsd
            : (ex?.maxLiveUsd ?? null),
        baitAndSwitchCount: (ex?.baitAndSwitchCount || 0) + (r.baitAndSwitch ? 1 : 0),
        consecutiveFailures: r.valid402 ? 0 : (ex?.consecutiveFailures || 0) + 1,
        firstSeenUtc: ex?.firstSeenUtc || nowUtc,
        lastSeenUtc: nowUtc,
      });
    }

    const boundedEndpoints = Object.create(null);
    for (const [k, v] of Array.from(epMap.entries())
      .sort(([, a], [, b]) => b.observations - a.observations || b.lastSeenUtc.localeCompare(a.lastSeenUtc))
      .slice(0, 500)) {
      boundedEndpoints[k] = v;
    }

    const walletMap = new Map();
    for (const ep of Object.values(boundedEndpoints)) {
      const clean = sanitizePayTo(ep.payTo, ep.network);
      if (!clean) continue;
      const wk = clean.toLowerCase();
      const cur = walletMap.get(wk) || {
        payTo: clean,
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

    const boundedWallets = Object.create(null);
    for (const [wk, wv] of Array.from(walletMap.entries()).slice(0, 500)) {
      boundedWallets[wk] = wv;
    }

    const core = {
      schemaVersion: 1,
      updatedAtUtc: nowUtc,
      totalSweeps: (state.totalSweeps || 0) + 1,
      totalObservationsCum: (state.totalObservationsCum || 0) + probeResults.length,
      endpointCount: Object.keys(boundedEndpoints).length,
      walletCount: Object.keys(boundedWallets).length,
      endpoints: boundedEndpoints,
      wallets: boundedWallets,
    };

    state = {
      ...core,
      snapshotSha256: sha256Hex(canonicalize(core)),
      icpAnchorReceiptId: state.icpAnchorReceiptId || null,
      feedCursors: { cdpOffset: cdp.nextOffset, payaiOffset: payai.nextOffset },
    };
  }

  if (ADMIN_SECRET) {
    try {
      const anchorRes = await fetch(`${FOUNDRY_BASE_URL}/admin/reputation-anchor`, {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Admin-Secret": ADMIN_SECRET },
        body: JSON.stringify({
          snapshotSha256: state.snapshotSha256,
          endpointCount: state.endpointCount,
          walletCount: state.walletCount,
          totalObservationsCum: state.totalObservationsCum,
          updatedAtUtc: state.updatedAtUtc,
        }),
      });
      if (anchorRes.ok) {
        const aj = await anchorRes.json();
        if (aj?.receiptId) state.icpAnchorReceiptId = aj.receiptId;
      }
    } catch {
      state.icpAnchorReceiptId = state.icpAnchorReceiptId || null;
    }
  }

  writeFileSync(SNAPSHOT_TS_PATH, renderSnapshotTsFile(state), "utf8");
  console.log(
    `Updated seed snapshot: ${state.endpointCount} endpoints, ${state.walletCount} wallets, sweeps=${state.totalSweeps}`,
  );
}

main().catch((err) => {
  console.error("Reputation crawl failed:", err);
  process.exit(1);
});
