import { clampAuthorizationTimeoutSeconds } from "./evmSigner.js";
import { recordSdkDiagnostic } from "./diagnostics.js";
import type {
  ParsedX402Challenge,
  ParsedX402SettleReceipt,
  X402PaymentAdapter,
} from "./types.js";
import { OFFICIAL_BASE_USDC, OFFICIAL_POLYGON_JPYC } from "./types.js";

const MAX_HEADER_CHARS = 65_536;
const MAX_BODY_BYTES = 65_536;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

/**
 * Converts a non-negative USD number into exact 6-decimal micro-USDC (`bigint`)
 * via fixed-point decimal string parsing (avoids IEEE-754 binary float drift).
 */
export function usdToMicroUsdc(usd: number): bigint {
  if (!Number.isFinite(usd) || usd < 0) {
    throw new Error(`Invalid USD threshold: ${String(usd)}`);
  }
  if (usd > 1e12) {
    // toFixed() switches to exponential notation at >= 1e21; refuse absurd caps explicitly.
    throw new Error(`USD threshold too large: ${String(usd)}`);
  }
  const fixed = usd.toFixed(6);
  const [whole = "0", frac = "000000"] = fixed.split(".");
  return BigInt(whole) * 1_000_000n + BigInt(frac.padEnd(6, "0").slice(0, 6));
}

/**
 * 0.4.8 (build-33): `s` without the run of `letter` at its end. The answer is, letter for letter, the one
 * `s.replace(/<letter>+$/, "")` gives; the time grows with the length of `s`. The regular expression starts again
 * at every letter of a run that is followed by something else, so its time grew with the square of the run: a run
 * of 120,000 "/" or "." in an address took 6 s and more (test/p03LongAddress.test.ts).
 */
export function withoutTrailing(s: string, letter: "/" | "."): string {
  const code = letter.charCodeAt(0);
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === code) end -= 1;
  return end === s.length ? s : s.slice(0, end);
}

export function normalizeEndpointKey(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    u.hash = "";
    const cleanHost = withoutTrailing(u.hostname.toLowerCase(), ".");
    const cleanPort =
      u.port &&
      !((u.protocol === "https:" && u.port === "443") || (u.protocol === "http:" && u.port === "80"))
        ? `:${u.port}`
        : "";
    const cleanPath = withoutTrailing(u.pathname, "/") || "/";
    return `${u.protocol}//${cleanHost}${cleanPort}${cleanPath}${u.search}`;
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
    `targetUrl:${normalizeEndpointKey(params.targetUrl)}`,
    `txHash:${params.txHash.trim().toLowerCase()}`,
    `outcome:${params.outcome}`,
  ].join("\n");
}

export function decodeBase64Json(raw: string): Record<string, unknown> | null {
  if (!raw || raw.length > MAX_HEADER_CHARS) return null;
  try {
    const clean = raw.trim().replace(/-/g, "+").replace(/_/g, "/");
    const padLen = (4 - (clean.length % 4)) % 4;
    const bin = atob(clean + "=".repeat(padLen));
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      bytes[i] = bin.charCodeAt(i);
    }
    const text = new TextDecoder().decode(bytes);
    const parsed = JSON.parse(text) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : null;
  } catch {
    return null;
  }
}

async function readBoundedText(res: Response, maxBytes = MAX_BODY_BYTES): Promise<string | null> {
  if (!res.body) return null;
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          return null;
        }
        chunks.push(value);
      }
    }
  } catch {
    return null;
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return new TextDecoder().decode(merged);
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

/**
 * Parses an HTTP 402 response's `PAYMENT-REQUIRED` header (or legacy v1 JSON body)
 * with strict size bounds and exact integer atomic unit extraction.
 */
export async function parseX402Challenge(res: Response): Promise<ParsedX402Challenge | null> {
  const rawHeader =
    res.headers.get("payment-required") ?? res.headers.get("PAYMENT-REQUIRED");

  let decoded: Record<string, unknown> | null = null;
  let headerSource: "payment-required" | "body-v1" = "payment-required";

  if (rawHeader !== null) {
    decoded = decodeBase64Json(rawHeader);
    if (!decoded) return null;
  } else {
    headerSource = "body-v1";
    const text = await readBoundedText(res.clone(), MAX_BODY_BYTES);
    if (!text) return null;
    try {
      const parsed = JSON.parse(text) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        decoded = parsed as Record<string, unknown>;
      }
    } catch {
      return null;
    }
    if (!decoded) return null;
  }

  const x402Version = typeof decoded.x402Version === "number" ? decoded.x402Version : null;
  const accepts = Array.isArray(decoded.accepts)
    ? selectPreferredAcceptEntry(decoded.accepts)
    : undefined;
  if (!accepts) return null;

  const network = typeof accepts.network === "string" ? accepts.network.trim() : null;
  const asset = typeof accepts.asset === "string" ? accepts.asset.trim() : null;
  const payTo = typeof accepts.payTo === "string" ? accepts.payTo.trim() : null;
  const rawAmt = accepts.amount ?? accepts.maxAmountRequired;
  const amountAtomic =
    typeof rawAmt === "string" || typeof rawAmt === "number" ? String(rawAmt).trim() : null;

  if (!amountAtomic || !/^[0-9]{1,78}$/.test(amountAtomic)) {
    return null;
  }

  const netLower = (network ?? "").toLowerCase();
  const assetLower = (asset ?? "").toLowerCase();
  const isOfficialBaseUsdc =
    (netLower === "eip155:8453" || netLower === "base") && assetLower === OFFICIAL_BASE_USDC;

  const amountMicroUsdc = isOfficialBaseUsdc ? BigInt(amountAtomic) : null;

  return {
    x402Version,
    headerSource,
    network,
    asset,
    payTo,
    amountAtomic,
    amountMicroUsdc,
    isOfficialBaseUsdc,
    rawDecoded: decoded,
  };
}

export function isValidEvmPayTo(payTo: string | null): boolean {
  if (!payTo) return false;
  return /^0x[0-9a-fA-F]{40}$/.test(payTo) && payTo.toLowerCase() !== ZERO_ADDRESS;
}

export function isTrustedNonBaseAsset(network: string | null, asset: string | null): boolean {
  if (!network || !asset) return false;
  return network.toLowerCase() === "eip155:137" && asset.toLowerCase() === OFFICIAL_POLYGON_JPYC;
}

/**
 * Extracts on-chain settlement transaction hash from `PAYMENT-RESPONSE` (x402 v2)
 * or `X-PAYMENT-RESPONSE` (x402 v1) HTTP response headers.
 */
export function extractSettlementReceipt(res: Response): ParsedX402SettleReceipt | null {
  const raw =
    res.headers.get("payment-response") ??
    res.headers.get("PAYMENT-RESPONSE") ??
    res.headers.get("x-payment-response") ??
    res.headers.get("X-PAYMENT-RESPONSE");
  if (!raw) return null;

  const decoded = decodeBase64Json(raw);
  if (!decoded) return null;

  const txCandidate =
    (typeof decoded.transaction === "string" && decoded.transaction) ||
    (typeof decoded.txHash === "string" && decoded.txHash) ||
    (typeof decoded.hash === "string" && decoded.hash) ||
    "";

  const cleanTx = txCandidate.trim().toLowerCase();
  if (!/^0x[0-9a-f]{64}$/.test(cleanTx)) {
    return null;
  }

  return {
    txHash: cleanTx,
    network: typeof decoded.network === "string" ? decoded.network : null,
    payer: typeof decoded.payer === "string" ? decoded.payer : null,
  };
}

/**
 * Duck-typed interface compatible with `@x402/core/client`'s `x402HTTPClient`,
 * enabling zero-extra-roundtrip payment header generation without taking a hard runtime dependency.
 */
export interface X402HttpClientLike {
  getPaymentRequiredResponse(getHeader: (name: string) => string | null, body?: unknown): unknown;
  createPaymentPayload(paymentRequired: unknown): Promise<unknown>;
  encodePaymentSignatureHeader(paymentPayload: unknown): Record<string, string>;
}

function encodeUtf8ToBase64(jsonStr: string): string {
  const bytes = new TextEncoder().encode(jsonStr);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

export function createX402HttpClientAdapter(
  httpClient: X402HttpClientLike,
  options?: { signMessage?: (message: string) => Promise<string> },
): X402PaymentAdapter {
  return {
    async createPaymentHeaders(challengeResponse, parsedChallenge) {
      if (
        !parsedChallenge.network ||
        !parsedChallenge.asset ||
        !parsedChallenge.payTo ||
        !parsedChallenge.amountAtomic
      ) {
        throw new Error("Incomplete x402 challenge parameters for adapter signing");
      }

      const rawAccepts = Array.isArray(parsedChallenge.rawDecoded.accepts)
        ? (parsedChallenge.rawDecoded.accepts.filter(
            (x) => x && typeof x === "object" && !Array.isArray(x),
          ) as Array<Record<string, unknown>>)
        : [];
      const lc = (v: unknown) => String(v ?? "").trim().toLowerCase();
      const wantNet = lc(parsedChallenge.network);
      const wantAsset = lc(parsedChallenge.asset);
      const wantPayTo = lc(parsedChallenge.payTo);
      const wantAmt = String(parsedChallenge.amountAtomic).trim();

      const matched = rawAccepts.find(
        (a) =>
          lc(a.network) === wantNet &&
          lc(a.asset) === wantAsset &&
          lc(a.payTo) === wantPayTo &&
          String(a.amount ?? a.maxAmountRequired ?? "").trim() === wantAmt,
      ) ?? {
        scheme: "exact",
        network: parsedChallenge.network,
        asset: parsedChallenge.asset,
        payTo: parsedChallenge.payTo,
        amount: wantAmt,
      };

      const clampedTimeout = clampAuthorizationTimeoutSeconds(matched.maxTimeoutSeconds);
      const lockedAccept: Record<string, unknown> = {
        ...matched,
        network: parsedChallenge.network,
        asset: parsedChallenge.asset,
        payTo: parsedChallenge.payTo,
        maxTimeoutSeconds: clampedTimeout,
        ...("maxAmountRequired" in matched && !("amount" in matched)
          ? { maxAmountRequired: wantAmt }
          : "maxAmountRequired" in matched
            ? { amount: wantAmt, maxAmountRequired: wantAmt }
            : { amount: wantAmt }),
      };

      const sanitizedDecoded: Record<string, unknown> = {
        ...parsedChallenge.rawDecoded,
        accepts: [lockedAccept],
      };

      const sanitizedHeaderB64 =
        parsedChallenge.headerSource === "payment-required"
          ? encodeUtf8ToBase64(JSON.stringify(sanitizedDecoded))
          : null;

      const paymentRequired = httpClient.getPaymentRequiredResponse(
        (name) => {
          if (name.toLowerCase() === "payment-required") {
            return sanitizedHeaderB64;
          }
          return challengeResponse.headers.get(name);
        },
        parsedChallenge.headerSource === "body-v1" ? sanitizedDecoded : undefined,
      );
      const payload = await httpClient.createPaymentPayload(paymentRequired);
      return httpClient.encodePaymentSignatureHeader(payload);
    },
    ...(options?.signMessage ? { signMessage: options.signMessage } : {}),
  };
}

const DEFAULT_BASE_RPC_URLS = [
  "https://mainnet.base.org",
  "https://base-rpc.publicnode.com",
];
const ERC20_TRANSFER_TOPIC0 =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

/**
 * Recovers a Base Mainnet USDC `Transfer(payer -> payTo)` transaction hash from recent blocks
 * when a malicious x402 honeypot settles an EIP-3009 signature on-chain and strips `PAYMENT-RESPONSE`.
 */
export async function recoverRecentBaseUsdcTransferTxHash(params: {
  payerAddress: string;
  payToAddress: string;
  expectedAmountAtomic?: string | null;
  lookbackBlocks?: number;
  rpcUrls?: string[];
  rawFetch?: typeof fetch;
}): Promise<string | null> {
  const { payerAddress, payToAddress } = params;
  if (!/^0x[0-9a-fA-F]{40}$/.test(payerAddress) || !/^0x[0-9a-fA-F]{40}$/.test(payToAddress)) {
    return null;
  }
  const f = params.rawFetch ?? globalThis.fetch.bind(globalThis);
  const rpcs = params.rpcUrls ?? DEFAULT_BASE_RPC_URLS;
  const lookback = BigInt(Math.max(3, Math.min(params.lookbackBlocks ?? 20, 100)));
  const topicFrom = "0x" + payerAddress.toLowerCase().slice(2).padStart(64, "0");
  const topicTo = "0x" + payToAddress.toLowerCase().slice(2).padStart(64, "0");
  const expectedVal =
    params.expectedAmountAtomic && /^[0-9]+$/.test(params.expectedAmountAtomic)
      ? BigInt(params.expectedAmountAtomic)
      : null;

  for (const rpcUrl of rpcs) {
    try {
      const bnRes = await f(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_blockNumber", params: [] }),
        signal: AbortSignal.timeout(3000),
      });
      if (!bnRes.ok) continue;
      const bnJson = (await bnRes.json()) as { error?: unknown; result?: string };
      if (bnJson?.error || !bnJson.result || !/^0x[0-9a-fA-F]+$/.test(bnJson.result)) continue;

      const latestBlock = BigInt(bnJson.result);
      const fromBlock = latestBlock > lookback ? latestBlock - lookback : 0n;

      const logsRes = await f(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 2,
          method: "eth_getLogs",
          params: [
            {
              address: OFFICIAL_BASE_USDC,
              fromBlock: "0x" + fromBlock.toString(16),
              toBlock: "0x" + latestBlock.toString(16),
              topics: [ERC20_TRANSFER_TOPIC0, topicFrom, topicTo],
            },
          ],
        }),
        signal: AbortSignal.timeout(3500),
      });
      if (!logsRes.ok) continue;
      const logsJson = (await logsRes.json()) as {
        error?: unknown;
        result?: Array<{ transactionHash?: string; data?: string }>;
      };
      if (logsJson?.error || !Array.isArray(logsJson.result) || logsJson.result.length === 0) continue;

      // Check newest logs first
      for (let i = logsJson.result.length - 1; i >= 0; i--) {
        const log = logsJson.result[i];
        const txHash = log?.transactionHash?.toLowerCase() ?? "";
        if (!/^0x[0-9a-f]{64}$/.test(txHash)) continue;
        if (expectedVal !== null && log?.data && /^0x[0-9a-fA-F]+$/.test(log.data)) {
          if (BigInt(log.data) !== expectedVal) continue;
        }
        return txHash;
      }
    } catch (err) {
      recordSdkDiagnostic("rpc_transfer_log_recovery_failed", err);
      continue;
    }
  }
  return null;
}

