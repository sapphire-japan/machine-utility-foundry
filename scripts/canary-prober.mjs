#!/usr/bin/env node
/**
 * Active Micro-Canary Prober ("Mystery Shopper") for x402 Counterparty Reputation.
 *
 * Powered by `packages/x402-safe-fetch` — executes isolated micro-USDC settlements
 * against unverified / high-asymmetry external x402 APIs to uncover 402-honeypots
 * ("valid 402 challenge -> collects USDC -> returns 5xx / empty / disguised error")
 * and automatically slashes or attests them on-chain via `/v1/oracle/delivery-feedback`.
 *
 * Security & Blast-Radius Architecture:
 *   1. Completely isolated from Cloudflare Workers production runtime (never store canary keys in Workers).
 *   2. Default mode is `--dry-run` (`npm run canary:plan`): zero private key, zero spend.
 *   3. Refuses to execute if wallet balance exceeds `MAX_CANARY_WALLET_USD` ($10.00 default),
 *      preventing accidental use of a main treasury key.
 *   4. Enforces strict BigInt micro-USDC per-call (`$0.005`) and per-run (`$0.020`) circuit breakers.
 *   5. Recovers stripped `txHash` directly from Base Mainnet USDC `Transfer` logs if a honeypot
 *      omits `PAYMENT-RESPONSE` headers after settling EIP-3009 on-chain.
 */

import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { lookup } from "node:dns/promises";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { x402Client, x402HTTPClient } from "@x402/core/client";
import { registerExactEvmScheme } from "@x402/evm/exact/client";
import {
  FileWriteAheadPaymentStore,
  OFFICIAL_BASE_USDC,
  X402OutcomeUnknownError,
  createSafeX402Fetch,
  createX402HttpClientAdapter,
  getPaymentAttemptForResponse,
  isValidEvmPayTo,
  parseX402Challenge,
  recoverRecentBaseUsdcTransferTxHash,
  usdToMicroUsdc,
} from "../packages/x402-safe-fetch/dist/index.js";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const SNAPSHOT_TS_PATH = join(ROOT, "src/data/reputationSnapshot.ts");
const CATALOG_TS_PATH = join(ROOT, "src/data/verifiedCatalogSeed.ts");

const FOUNDRY_ORIGIN = (
  process.env.FOUNDRY_BASE_URL ||
  "https://machine-utility-foundry.meritoriousmatrix00.workers.dev"
).replace(/\/+$/, "");

const BASE_RPC_URLS = [
  "https://mainnet.base.org",
  "https://base-rpc.publicnode.com",
];

const CDP_DISCOVERY_FEED = "https://api.cdp.coinbase.com/platform/v2/x402/discovery/resources";
const PAYAI_DISCOVERY_FEED = "https://facilitator.payai.network/discovery/resources";

export function hasUnresolvedPathTemplate(rawUrl) {
  return /\/:[a-zA-Z_]|\{[a-zA-Z_]|%7[bBdD]/.test(String(rawUrl || ""));
}

/**
 * Extracts sample query parameters or JSON body from a Bazaar discovery resource's
 * `extensions.bazaar.info.input` metadata so Canary never burns USDC on bare `{}` / `?` 400 errors.
 */
export function extractBazaarSampleInput(item) {
  if (!item || typeof item !== "object") return null;
  const infoInput = item?.extensions?.bazaar?.info?.input;
  if (!infoInput || typeof infoInput !== "object") return null;

  if (infoInput.queryParams && typeof infoInput.queryParams === "object" && !Array.isArray(infoInput.queryParams)) {
    return { kind: "query", value: infoInput.queryParams };
  }
  if (infoInput.body !== undefined && infoInput.body !== null) {
    return { kind: "body", value: infoInput.body };
  }
  // Direct key-value input object when not wrapped in HTTP transport envelope
  const metaKeys = new Set(["type", "method", "bodyType", "headers", "queryParams", "body"]);
  const directEntries = Object.entries(infoInput).filter(([k, v]) => !metaKeys.has(k) && v !== undefined);
  if (directEntries.length > 0) {
    const obj = Object.fromEntries(directEntries);
    const methodUpper = String(infoInput.method || "").toUpperCase();
    return {
      kind: methodUpper === "GET" ? "query" : "body",
      value: obj,
    };
  }
  return null;
}

export function buildCanaryRequestTarget(baseUrl, method, sampleInput) {
  const u = new URL(baseUrl);
  if (method === "GET") {
    if (sampleInput?.kind === "query" && sampleInput.value && typeof sampleInput.value === "object") {
      for (const [k, v] of Object.entries(sampleInput.value)) {
        if (v !== undefined && v !== null && !u.searchParams.has(k)) {
          u.searchParams.set(k, String(v));
        }
      }
    }
    return { url: u.toString(), body: undefined };
  }
  if (sampleInput?.kind === "body" && sampleInput.value !== undefined) {
    return {
      url: u.toString(),
      body: typeof sampleInput.value === "string" ? sampleInput.value : JSON.stringify(sampleInput.value),
    };
  }
  return { url: u.toString(), body: "{}" };
}

function looksLikeParameterizedGetWithoutQuery(urlStr, description = "") {
  try {
    const u = new URL(urlStr);
    if (u.search && u.search.length > 1) return false;
    const pathLower = u.pathname.toLowerCase();
    const descLower = String(description || "").toLowerCase();
    if (/\/(search|lookup|balance|erc20-balance|live-balance|quote|convert|resolve|whois)$/i.test(pathLower)) {
      return true;
    }
    if (/\bby (city|ticker|address|wallet|symbol|domain|query)\b/.test(descLower)) {
      return true;
    }
    return false;
  } catch {
    return true;
  }
}

function parseCliArgs(argv) {
  const opts = {
    live: false,
    newWallet: false,
    allowHighBalance: false,
    withOracle: false,
    retestSlashed: false,
    limit: 3,
    maxPerCallUsd: 0.005,
    maxTotalRunUsd: 0.02,
    maxWalletBalanceUsd: 10.0,
    targets: [],
  };

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === "--live") opts.live = true;
    else if (arg === "--dry-run" || arg === "--plan") opts.live = false;
    else if (arg === "--new-wallet") opts.newWallet = true;
    else if (arg === "--allow-high-balance") opts.allowHighBalance = true;
    else if (arg === "--with-oracle") opts.withOracle = true;
    else if (arg === "--retest-slashed") opts.retestSlashed = true;
    else if (arg === "--limit" && argv[i + 1]) opts.limit = Math.max(1, Math.min(20, Number(argv[++i])));
    else if (arg === "--max-per-call-usd" && argv[i + 1]) opts.maxPerCallUsd = Number(argv[++i]);
    else if (arg === "--max-run-usd" && argv[i + 1]) opts.maxTotalRunUsd = Number(argv[++i]);
    else if (arg === "--max-wallet-usd" && argv[i + 1]) opts.maxWalletBalanceUsd = Number(argv[++i]);
    else if (arg === "--target" && argv[i + 1]) opts.targets.push(argv[++i]);
  }
  return opts;
}

function isPrivateOrReservedIp(raw) {
  const ip = raw.replace(/^\[|\]$/g, "").trim().toLowerCase();
  if (!ip) return true;
  const parts = ip.split(".");
  if (parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255)) {
    const [a, b] = parts.map(Number);
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    ) {
      return true;
    }
    return false;
  }
  if (ip === "::1" || ip === "::" || ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("fe80")) {
    return true;
  }
  return false;
}

async function assertSafeCanaryUrl(rawUrl, foundryHost) {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== "https:") throw new Error("Only https:// endpoints allowed");
  if (parsed.port && parsed.port !== "443") throw new Error("Non-443 port blocked");
  const host = parsed.hostname.toLowerCase();
  if (host === foundryHost || host === "localhost" || !host.includes(".")) {
    throw new Error(`Disallowed host: ${host}`);
  }
  const records = await lookup(host, { all: true });
  if (!records.length || records.some((r) => isPrivateOrReservedIp(r.address))) {
    throw new Error(`DNS resolved to private/reserved IP for ${host}`);
  }
  return parsed.toString();
}

function extractEmbeddedJson(tsPath, marker) {
  const src = readFileSync(tsPath, "utf8");
  const idx = src.indexOf(marker);
  if (idx === -1) return null;
  const eqIdx = src.indexOf("=", idx + marker.length);
  if (eqIdx === -1) return null;
  const startBrace = src.indexOf("{", eqIdx + 1);
  const startBracket = src.indexOf("[", eqIdx + 1);
  const start =
    startBrace === -1
      ? startBracket
      : startBracket === -1
        ? startBrace
        : Math.min(startBrace, startBracket);
  if (start === -1) return null;
  const trimmed = src.slice(start).trim().replace(/;\s*$/, "");
  return JSON.parse(trimmed);
}

export function loadRankedCandidates(
  opts,
  foundryHost,
  liveProbedDigests = new Set(),
  epochBucket = 0,
  extraLiveSnapshot = null,
  bazaarDiscoveryItems = [],
) {
  if (opts.targets.length > 0) {
    return opts.targets.map((url) => ({
      url,
      method: "GET",
      quotedUsd: opts.maxPerCallUsd,
      sampleInput: null,
      infoGainScore: 1000,
      reason: "explicit-cli-target",
    }));
  }

  const staticSnapshot = extractEmbeddedJson(SNAPSHOT_TS_PATH, "export const REPUTATION_SNAPSHOT");
  const snapshot =
    extraLiveSnapshot && typeof extraLiveSnapshot.endpoints === "object"
      ? extraLiveSnapshot
      : staticSnapshot;
  const catalog = extractEmbeddedJson(CATALOG_TS_PATH, "export const VERIFIED_CATALOG_SEED") || [];

  const sampleInputsByUrl = new Map();
  for (const rawItem of bazaarDiscoveryItems) {
    const resUrl =
      typeof rawItem?.resource === "string"
        ? rawItem.resource
        : typeof rawItem?.resource?.url === "string"
          ? rawItem.resource.url
          : null;
    if (!resUrl) continue;
    const sample = extractBazaarSampleInput(rawItem);
    if (sample) sampleInputsByUrl.set(resUrl, sample);
  }

  const merged = new Map();

  for (const [key, ep] of Object.entries(snapshot?.endpoints ?? {})) {
    if (!ep || typeof ep.url !== "string") continue;
    const price = ep.lastLiveUsd ?? ep.catalogUsd;
    merged.set(key, {
      url: ep.url,
      method: ep.method === "GET" ? "GET" : "POST",
      network: ep.network,
      payTo: ep.payTo,
      description: "",
      sampleInput: sampleInputsByUrl.get(ep.url) || null,
      quotedUsd: typeof price === "number" ? price : null,
      valid402Count: ep.valid402Count ?? 0,
      verifiedPaidSuccessCount: ep.verifiedPaidSuccessCount ?? 0,
      postPaymentFailureCount: ep.postPaymentFailureCount ?? 0,
      washTradeSuspected: Boolean(ep.washTradeSuspected),
      priceVariance:
        typeof ep.minLiveUsd === "number" &&
        typeof ep.maxLiveUsd === "number" &&
        ep.maxLiveUsd > ep.minLiveUsd,
      uniquePayers30d: ep.uniquePayers30d ?? 0,
    });
  }

  for (const item of catalog) {
    if (!item || typeof item.url !== "string") continue;
    const existing = merged.get(item.url);
    if (existing) {
      if (!existing.description && item.description) existing.description = item.description;
      if (!existing.sampleInput && sampleInputsByUrl.has(item.url)) {
        existing.sampleInput = sampleInputsByUrl.get(item.url);
      }
      continue;
    }
    merged.set(item.url, {
      url: item.url,
      method: item.method === "GET" ? "GET" : "POST",
      network: item.network,
      payTo: item.payTo,
      description: item.description || "",
      sampleInput: sampleInputsByUrl.get(item.url) || null,
      quotedUsd: item.priceUsd,
      valid402Count: 1,
      verifiedPaidSuccessCount: 0,
      postPaymentFailureCount: 0,
      washTradeSuspected: false,
      priceVariance: false,
      uniquePayers30d: item.uniquePayers30d ?? 0,
    });
  }

  for (const rawItem of bazaarDiscoveryItems) {
    const resUrl =
      typeof rawItem?.resource === "string"
        ? rawItem.resource
        : typeof rawItem?.resource?.url === "string"
          ? rawItem.resource.url
          : null;
    if (!resUrl || merged.has(resUrl)) continue;
    const acc = Array.isArray(rawItem?.accepts)
      ? rawItem.accepts.find(
          (a) =>
            (a?.network === "eip155:8453" || a?.network === "base") &&
            String(a?.asset || "").toLowerCase() === OFFICIAL_BASE_USDC,
        )
      : null;
    const rawAmt = acc?.amount ?? acc?.maxAmountRequired;
    if (!acc || !rawAmt || !/^\d+$/.test(String(rawAmt))) continue;
    const methodUpper = String(rawItem?.extensions?.bazaar?.info?.input?.method || "POST").toUpperCase();
    merged.set(resUrl, {
      url: resUrl,
      method: methodUpper === "GET" ? "GET" : "POST",
      network: "eip155:8453",
      payTo: acc.payTo || null,
      description: String(acc.description || rawItem?.description || ""),
      sampleInput: extractBazaarSampleInput(rawItem),
      quotedUsd: Number(rawAmt) / 1e6,
      valid402Count: 1,
      verifiedPaidSuccessCount: 0,
      postPaymentFailureCount: 0,
      washTradeSuspected: false,
      priceVariance: false,
      uniquePayers30d: Number(rawItem?.quality?.l30DaysUniquePayers || 0),
    });
  }

  const ranked = [];
  for (const c of merged.values()) {
    try {
      const u = new URL(c.url);
      if (u.protocol !== "https:" || u.hostname.toLowerCase() === foundryHost) continue;
      if (hasUnresolvedPathTemplate(c.url)) continue;
    } catch {
      continue;
    }
    const net = (c.network || "").toLowerCase();
    if (net !== "eip155:8453" && net !== "base") continue;
    if (typeof c.quotedUsd !== "number" || c.quotedUsd <= 0 || c.quotedUsd > opts.maxPerCallUsd) {
      continue;
    }
    if (!opts.retestSlashed && c.postPaymentFailureCount > 0) continue;

    const urlDigest16 = createHash("sha256").update(c.url).digest("hex").slice(0, 16);
    const alreadyProbedInLiveKv = liveProbedDigests.has(urlDigest16);

    // Information-Gain Priority Scoring: maximize asymmetric discovery per micro-cent
    let infoGainScore = 0;
    const reasons = [];
    if (c.verifiedPaidSuccessCount === 0 && !alreadyProbedInLiveKv && c.valid402Count > 0) {
      infoGainScore += 100;
      reasons.push("unverified-paid-delivery");
    } else if (alreadyProbedInLiveKv) {
      reasons.push("recheck-probed");
    }

    if (c.sampleInput) {
      infoGainScore += 40;
      reasons.push("bazaar-sample-input");
    } else if (c.method === "GET" && !looksLikeParameterizedGetWithoutQuery(c.url, c.description)) {
      infoGainScore += 35;
      reasons.push("parameterless-get");
    } else if (c.method === "GET") {
      // Penalize queryless GET endpoints that likely require ?query= / ?address= and return 400 after payment
      infoGainScore -= 50;
      reasons.push("needs-query-risk");
    }

    if (c.washTradeSuspected) {
      infoGainScore += 45;
      reasons.push("wash-suspected");
    }
    if (c.priceVariance) {
      infoGainScore += 30;
      reasons.push("price-variance");
    }
    // Strongly prefer cheaper micro-endpoints ($0.001 > $0.005) for 5x probe density
    infoGainScore += Math.round((opts.maxPerCallUsd - c.quotedUsd) * 6000);
    if (c.uniquePayers30d >= 10) {
      infoGainScore += 15;
      reasons.push(`organic-${c.uniquePayers30d}p`);
    }

    // Epoch-keyed deterministic rotation jitter (0..24 pts) so consecutive 12h runs sweep across the full pool
    const rotHash = createHash("sha256").update(`${epochBucket}:${c.url}`).digest();
    const rotBonus = rotHash[0] % 25;

    ranked.push({
      ...c,
      infoGainScore: infoGainScore + rotBonus,
      reason: reasons.join("+") || "periodic-canary",
    });
  }

  ranked.sort((a, b) => b.infoGainScore - a.infoGainScore);
  return ranked;
}

async function readBaseUsdcBalance(address) {
  const data = "0x70a08231" + address.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  for (const rpc of BASE_RPC_URLS) {
    try {
      const res = await fetch(rpc, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "eth_call",
          params: [{ to: OFFICIAL_BASE_USDC, data }, "latest"],
        }),
        signal: AbortSignal.timeout(4000),
      });
      const json = await res.json();
      if (json.result && json.result !== "0x") {
        return BigInt(json.result);
      }
    } catch {
      // try next RPC
    }
  }
  return 0n;
}

function promptMaskedPrivateKey(promptText) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) {
      reject(new Error("CANARY_PRIVATE_KEY env var not set and no interactive TTY available."));
      return;
    }
    process.stdout.write(promptText);
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding("utf8");
    let input = "";
    const cleanup = () => {
      process.stdin.removeListener("data", onData);
      process.stdin.setRawMode(false);
      process.stdin.pause();
    };
    const onData = (ch) => {
      const code = ch.charCodeAt(0);
      if (code === 13 || code === 10) {
        process.stdout.write("\n");
        cleanup();
        resolve(input.trim());
      } else if (code === 3) {
        process.stdout.write("\nAborted.\n");
        cleanup();
        process.exit(1);
      } else if (code === 8 || code === 127) {
        if (input.length > 0) {
          input = input.slice(0, -1);
          process.stdout.write("\b \b");
        }
      } else if (code >= 32) {
        for (const c of ch) {
          if (c === "\r" || c === "\n") continue;
          input += c;
          process.stdout.write("*");
        }
      }
    };
    process.stdin.on("data", onData);
  });
}

/**
 * Deep post-payment payload inspector to catch "200 OK soft honeypots"
 * (empty bodies, broken JSON, HTML parking pages, or `{ error: "..." }` wrappers).
 */
export async function inspectCanaryDeliveryPayload(res) {
  if (res.status === 402) {
    return { valid: false, reason: "Endpoint returned HTTP 402 again after payment settlement" };
  }
  if (res.status >= 500) {
    return { valid: false, reason: `Endpoint returned upstream server error HTTP ${res.status} after payment` };
  }
  if (res.status >= 400 && res.status < 500) {
    // Generic `{}` canary probe hit an endpoint requiring domain-specific input fields: neither valid nor honeypot
    return {
      valid: false,
      skipReport: true,
      reason: `Skipped feedback on HTTP ${res.status} caller-input validation response`,
    };
  }

  const ct = (res.headers.get("content-type") || "").toLowerCase();
  const rawText = await res.text();
  const trimmed = rawText.trim();

  if (trimmed.length === 0) {
    return { valid: false, reason: "Post-payment response body was empty (0 bytes)" };
  }
  if (ct.includes("text/html") || /^<!doctype html|^<html/i.test(trimmed)) {
    return { valid: false, reason: "Endpoint returned HTML page instead of machine API payload" };
  }
  if (ct.includes("application/json") || trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        const keys = Object.keys(parsed);
        if (keys.length === 0) {
          return { valid: false, reason: "Post-payment JSON object was completely empty ({})" };
        }
        if (
          keys.length <= 2 &&
          ("error" in parsed || "errors" in parsed) &&
          parsed.ok !== true &&
          parsed.success !== true
        ) {
          return {
            valid: false,
            reason: `Disguised 200-OK error payload: ${ String(parsed.error || "error").slice(0, 120) }`,
          };
        }
      }
      return { valid: true };
    } catch {
      return { valid: false, reason: "Response declared JSON but contained malformed JSON syntax" };
    }
  }
  if (trimmed.length < 4) {
    return { valid: false, reason: `Suspiciously truncated response (${trimmed.length} chars)` };
  }
  return { valid: true };
}

async function main() {
  const opts = parseCliArgs(process.argv.slice(2));

  if (opts.newWallet) {
    const pk = generatePrivateKey();
    const acc = privateKeyToAccount(pk);
    console.log("\n==================================================================");
    console.log("  ISOLATED MICRO-CANARY PROBER WALLET (NOT SAVED TO DISK)");
    console.log("==================================================================");
    console.log(`  Canary Address (Base Mainnet) : ${acc.address}`);
    console.log(`  Private Key (store in vault)  : ${pk}`);
    console.log("------------------------------------------------------------------");
    console.log("  BLAST-RADIUS RULES:");
    console.log("  1. Fund ONLY $1.00 - $3.00 Base USDC (0 ETH needed via EIP-3009).");
    console.log("  2. NEVER store this key in Cloudflare Workers production secrets.");
    console.log("  3. Run dry plan first : npm.cmd run canary:plan");
    console.log("  4. Execute live probe : npm.cmd run canary:run");
    console.log("==================================================================\n");
    return;
  }

  const foundryHost = new URL(FOUNDRY_ORIGIN).hostname.toLowerCase();
  const maxPerCallMicro = usdToMicroUsdc(opts.maxPerCallUsd);
  const maxRunMicro = usdToMicroUsdc(opts.maxTotalRunUsd);

  // Discover Foundry's own payTo, live KV ledger (if ADMIN_SECRET set), AND live Bazaar sample-input feeds
  let foundryPayToLower = "";
  let liveKvSnapshot = null;
  let liveBazaarItems = [];
  const liveProbedDigests = new Set();
  const adminSecret = (process.env.ADMIN_SECRET || process.env.ADMIN_METRICS_SECRET || "").trim();
  const epochBucket = Math.floor(Date.now() / (12 * 3600_000));
  const feedOffset = (epochBucket % 20) * 20;

  try {
    const [manifestRes, statsRes, adminLedgerRes, cdpFeedRes, payaiFeedRes] = await Promise.all([
      fetch(`${FOUNDRY_ORIGIN}/.well-known/x402.json`, { signal: AbortSignal.timeout(4000) }).catch(() => null),
      fetch(`${FOUNDRY_ORIGIN}/v1/oracle/reputation-stats`, { signal: AbortSignal.timeout(4000) }).catch(() => null),
      adminSecret
        ? fetch(`${FOUNDRY_ORIGIN}/admin/reputation-ledger`, {
            headers: { "X-Admin-Secret": adminSecret },
            signal: AbortSignal.timeout(4500),
          }).catch(() => null)
        : Promise.resolve(null),
      fetch(`${CDP_DISCOVERY_FEED}?limit=25&offset=${feedOffset}`, { signal: AbortSignal.timeout(4500) }).catch(() => null),
      fetch(`${PAYAI_DISCOVERY_FEED}?limit=15&offset=${feedOffset}`, { signal: AbortSignal.timeout(4500) }).catch(() => null),
    ]);
    if (manifestRes?.ok) {
      const manifest = await manifestRes.json();
      foundryPayToLower = String(manifest.payTo || "").toLowerCase();
    }
    if (statsRes?.ok) {
      const stats = await statsRes.json();
      if (Array.isArray(stats?.probedUrlDigests)) {
        for (const d of stats.probedUrlDigests) {
          if (typeof d === "string") liveProbedDigests.add(d);
        }
      }
    }
    if (adminLedgerRes?.ok) {
      liveKvSnapshot = await adminLedgerRes.json().catch(() => null);
    }
    if (cdpFeedRes?.ok) {
      const j = await cdpFeedRes.json().catch(() => null);
      if (Array.isArray(j?.items)) liveBazaarItems.push(...j.items);
    }
    if (payaiFeedRes?.ok) {
      const j = await payaiFeedRes.json().catch(() => null);
      if (Array.isArray(j?.items)) liveBazaarItems.push(...j.items);
    }
  } catch {
    // continue with host-level guard & static seed fallback
  }

  const rawCandidates = loadRankedCandidates(
    opts,
    foundryHost,
    liveProbedDigests,
    epochBucket,
    liveKvSnapshot,
    liveBazaarItems,
  );
  console.log(
    `\n[Canary Prober] Mode: ${opts.live ? "LIVE MICRO-SETTLEMENT" : "DRY-RUN PLAN"} | Pool: ${rawCandidates.length} candidates (${liveKvSnapshot ? "Live KV" : "Seed+Bazaar"}) | Caps: <=$${opts.maxPerCallUsd}/call, <=$${opts.maxTotalRunUsd}/run\n`,
  );

  // Pre-screen candidates live (free unpaid 402 check) until we fill `opts.limit` within `maxRunMicro`
  const selectedPlan = [];
  let plannedTotalMicro = 0n;

  for (const cand of rawCandidates) {
    if (selectedPlan.length >= opts.limit) break;
    try {
      const builtReq = buildCanaryRequestTarget(cand.url, cand.method, cand.sampleInput);
      const safeUrl = await assertSafeCanaryUrl(builtReq.url, foundryHost);
      const init = {
        method: cand.method,
        headers: cand.method === "POST" ? { "Content-Type": "application/json" } : {},
        body: cand.method === "POST" ? builtReq.body : undefined,
        redirect: "manual",
        signal: AbortSignal.timeout(4000),
      };
      let res = await fetch(safeUrl, init);
      let effectiveMethod = cand.method;
      let effectiveBody = cand.method === "POST" ? builtReq.body : undefined;
      if (cand.method === "POST" && (res.status === 404 || res.status === 405)) {
        await res.body?.cancel().catch(() => {});
        res = await fetch(safeUrl, { method: "GET", redirect: "manual", signal: AbortSignal.timeout(3500) });
        effectiveMethod = "GET";
        effectiveBody = undefined;
      }

      if (res.status !== 402) {
        await res.body?.cancel().catch(() => {});
        continue;
      }

      const parsed = await parseX402Challenge(res);
      await res.body?.cancel().catch(() => {});
      if (!parsed || !parsed.isOfficialBaseUsdc || parsed.amountMicroUsdc === null) continue;
      if (!isValidEvmPayTo(parsed.payTo)) continue;
      if (foundryPayToLower && parsed.payTo.toLowerCase() === foundryPayToLower) continue;
      if (parsed.amountMicroUsdc <= 0n || parsed.amountMicroUsdc > maxPerCallMicro) continue;
      if (plannedTotalMicro + parsed.amountMicroUsdc > maxRunMicro) continue;

      plannedTotalMicro += parsed.amountMicroUsdc;
      selectedPlan.push({
        url: safeUrl,
        method: effectiveMethod,
        body: effectiveBody,
        payTo: parsed.payTo,
        amountMicroUsdc: parsed.amountMicroUsdc,
        usd: Number(parsed.amountMicroUsdc) / 1e6,
        infoGainScore: cand.infoGainScore,
        reason: cand.reason,
      });
    } catch {
      // Unreachable or SSRF-blocked candidate; skip cleanly
    }
  }

  if (selectedPlan.length === 0) {
    console.log("No live Base USDC 402 candidates matched current micro-budget filters.");
    return;
  }

  console.log("Selected Canary Targets:");
  for (const [idx, item] of selectedPlan.entries()) {
    console.log(
      `  [${idx + 1}] ${item.method.padEnd(4)} ${item.url} | $${item.usd.toFixed(4)} USDC | score=${item.infoGainScore} (${item.reason})`,
    );
  }
  console.log(
    `\nPlanned Run Spend: $${(Number(plannedTotalMicro) / 1e6).toFixed(6)} USDC across ${selectedPlan.length} endpoint(s).\n`,
  );

  if (!opts.live) {
    console.log("Dry-run complete (0 USDC spent). Pass `--live` (`npm.cmd run canary:run`) to execute real settlements.\n");
    return;
  }

  let rawKey = (process.env.CANARY_PRIVATE_KEY || "").trim();
  if (!rawKey) {
    rawKey = await promptMaskedPrivateKey("Enter isolated CANARY_PRIVATE_KEY (0x...; masked): ");
  }
  if (!rawKey.startsWith("0x")) rawKey = "0x" + rawKey;
  if (!/^0x[a-fA-F0-9]{64}$/.test(rawKey)) {
    console.error("Invalid private key format (expected 64 hex chars).");
    process.exit(1);
  }

  const account = privateKeyToAccount(rawKey);
  rawKey = ""; // scrub reference

  const walletBalanceMicro = await readBaseUsdcBalance(account.address);
  const maxWalletMicro = usdToMicroUsdc(opts.maxWalletBalanceUsd);

  console.log(`Canary Wallet     : ${account.address}`);
  console.log(`Base USDC Balance : $${(Number(walletBalanceMicro) / 1e6).toFixed(6)} USDC`);

  if (!opts.allowHighBalance && walletBalanceMicro > maxWalletMicro) {
    console.error(
      `\n[SAFETY ABORT] Wallet holds $${(Number(walletBalanceMicro) / 1e6).toFixed(2)} USDC, exceeding isolated canary cap ($${opts.maxWalletBalanceUsd.toFixed(2)}).`,
    );
    console.error("Use a dedicated low-balance canary wallet (`npm.cmd run canary:new-wallet`) to bound blast radius.");
    process.exit(1);
  }

  if (walletBalanceMicro < plannedTotalMicro) {
    console.error(
      `\n[INSUFFICIENT FUNDS] Need $${(Number(plannedTotalMicro) / 1e6).toFixed(6)} USDC, wallet has $${(Number(walletBalanceMicro) / 1e6).toFixed(6)} USDC.`,
    );
    process.exit(1);
  }

  const x402 = new x402Client();
  registerExactEvmScheme(x402, { signer: account });
  const httpClient = new x402HTTPClient(x402);

  const feedbackPromises = [];
  const walRaw = (process.env.FOUNDRY_WAL_PATH || "").trim();
  const canaryWalStore =
    walRaw.toLowerCase() === "off" || walRaw.toLowerCase() === "none"
      ? undefined
      : new FileWriteAheadPaymentStore(walRaw || join(ROOT, ".foundry-x402/canary-wal.jsonl"));

  const safeCanaryFetch = createSafeX402Fetch({
    foundryOrigin: FOUNDRY_ORIGIN,
    attemptStore: canaryWalStore,
    paymentAdapter: createX402HttpClientAdapter(httpClient, {
      signMessage: (message) => account.signMessage({ message }),
    }),
    policy: "canary-observe-only",
    maxAcceptableUsd: opts.maxPerCallUsd,
    // Skip $0.005 oracle call unless --with-oracle is set so $0.001 canary probes stay ultra-lean
    paidProbeThresholdUsd: opts.withOracle ? 0 : 999,
    validateDelivery: (res) => inspectCanaryDeliveryPayload(res),
    resolveMissingTxHash: ({ challenge }) =>
      recoverRecentBaseUsdcTransferTxHash({
        payerAddress: account.address,
        payToAddress: challenge.payTo || "",
        expectedAmountAtomic: challenge.amountAtomic,
        rpcUrls: BASE_RPC_URLS,
      }),
    telemetry: {
      enabled: true,
      reportSuccess: true,
      waitUntil: (p) => feedbackPromises.push(p),
      onFeedbackResult: (fb, err) => {
        if (err) {
          console.log(`      [Telemetry Error] ${err instanceof Error ? err.message : String(err)}`);
        } else if (fb) {
          console.log(
            `      [Foundry Ledger] recorded=${fb.recorded} | outcome=${fb.outcome} | verifiedDeliveries=${fb.endpointVerifiedDeliveries} | failures=${fb.endpointPostPaymentFailures}${fb.reason ? ` (${fb.reason})` : ""}`,
          );
        }
      },
    },
  });

  let cumulativeSpentMicro = 0n;
  for (const target of selectedPlan) {
    if (cumulativeSpentMicro + target.amountMicroUsdc > maxRunMicro) {
      console.log(`[Circuit Breaker] Stopping: cumulative spend cap reached.`);
      break;
    }
    if (target.payTo.toLowerCase() === account.address.toLowerCase()) {
      console.log(`  SKIP ${target.url} (canary wallet === merchant payTo)`);
      continue;
    }

    console.log(`\n-> Probing ${target.method} ${target.url} ($${target.usd.toFixed(4)}) ...`);
    try {
      const res = await safeCanaryFetch(target.url, {
        method: target.method,
        headers: target.method === "POST" ? { "Content-Type": "application/json" } : {},
        body: target.method === "POST" ? (target.body ?? "{}") : undefined,
      });
      const attemptRec = getPaymentAttemptForResponse(res);
      if (attemptRec) {
        cumulativeSpentMicro += target.amountMicroUsdc;
      }
      const check = await inspectCanaryDeliveryPayload(res.clone());
      console.log(
        `   HTTP ${res.status} | Signed=${Boolean(attemptRec)} | PayloadCheck=${check.valid ? "VALID" : `HONEYPOT/BROKEN (${check.reason})`}`,
      );
    } catch (err) {
      if (err instanceof X402OutcomeUnknownError) {
        cumulativeSpentMicro += target.amountMicroUsdc;
      }
      console.log(`   Probe aborted/blocked: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  if (feedbackPromises.length > 0) {
    console.log(`\nAwaiting ${feedbackPromises.length} on-chain feedback attestation(s)...`);
    await Promise.allSettled(feedbackPromises);
  }

  console.log(
    `\nCanary sweep complete. Estimated Max Settled: $${(Number(cumulativeSpentMicro) / 1e6).toFixed(6)} USDC.\n`,
  );
}

// Only execute CLI when invoked directly (allows unit testing `inspectCanaryDeliveryPayload`)
if (process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1]) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
