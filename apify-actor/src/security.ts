/**
 * Hardened Security Primitives (v1.0.1 — Red-Team v2 Audit Remediation):
 *  - Stream-measured inbound & outbound readers (defeats chunked & 200MB response bombs)
 *  - Configurable JSON depth / key / array bounds
 *  - JSON Schema ReDoS & remote-$ref sanitizer
 *  - Fixed-length SHA-256 constant-time secret comparison & Web Crypto HMAC-SHA256
 *  - Stateless cross-isolate Settlement Recovery Tokens (HMAC-SHA256)
 *  - Comprehensive SSRF & DNS-rebinding guard (blocks all ICP/Caffeine domains,
 *    self-origin loops, non-443 ports, private IPv4/IPv6/mapped literals, wildcard
 *    DNS services, and private A/AAAA DNS resolutions)
 */

export class PayloadLimitError extends Error {
  readonly status = 413;
  constructor(maxBytes: number) {
    super(`Payload exceeds strict stream limit of ${maxBytes} bytes`);
  }
}

export class PayloadParseError extends Error {
  readonly status = 400;
  constructor(message: string) {
    super(message);
  }
}

export interface JsonBoundsOptions {
  maxDepth?: number;
  maxKeys?: number;
  maxArrayLen?: number;
}

export function assertMaxDepth(
  value: unknown,
  maxDepth = 24,
  current = 0,
  maxKeys = 2000,
  maxArrayLen = 5000,
): void {
  if (current > maxDepth) {
    throw new PayloadParseError(`JSON nesting depth exceeds maximum allowed (${maxDepth})`);
  }
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    if (value.length > maxArrayLen) {
      throw new PayloadParseError(`Array length exceeds maximum allowed (${maxArrayLen})`);
    }
    for (let i = 0; i < value.length; i++) {
      assertMaxDepth(value[i], maxDepth, current + 1, maxKeys, maxArrayLen);
    }
    return;
  }
  const keys = Object.keys(value as Record<string, unknown>);
  if (keys.length > maxKeys) {
    throw new PayloadParseError(`Object key count exceeds maximum allowed (${maxKeys})`);
  }
  for (const k of keys) {
    assertMaxDepth((value as Record<string, unknown>)[k], maxDepth, current + 1, maxKeys, maxArrayLen);
  }
}

/**
 * Reads a ReadableStream up to `maxBytes` strictly before UTF-8 decoding.
 * Immediately cancels the underlying stream if the byte budget is exceeded.
 */
export async function readStreamBoundedBytes(
  stream: ReadableStream<Uint8Array> | null,
  maxBytes: number,
): Promise<Uint8Array> {
  if (!stream) {
    return new Uint8Array(0);
  }
  const reader = stream.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        throw new PayloadLimitError(maxBytes);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    combined.set(c, offset);
    offset += c.byteLength;
  }
  return combined;
}

/**
 * Bounded UTF-8 text reader for untrusted outbound HTTP responses (fixes x402Counterparty OOM).
 */
export async function readBoundedText(
  response: Response,
  maxBytes = 65536,
): Promise<string> {
  const declaredLen = Number(response.headers.get("content-length") ?? "0");
  if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
    await response.body?.cancel().catch(() => {});
    throw new PayloadLimitError(maxBytes);
  }
  const bytes = await readStreamBoundedBytes(response.body, maxBytes);
  return new TextDecoder("utf-8").decode(bytes);
}

export async function readBoundedJson<T = unknown>(
  request: Request,
  maxBytes: number,
  maxDepthOrOpts: number | JsonBoundsOptions = 24,
): Promise<T> {
  const opts: JsonBoundsOptions =
    typeof maxDepthOrOpts === "number" ? { maxDepth: maxDepthOrOpts } : maxDepthOrOpts;
  const maxDepth = opts.maxDepth ?? 24;
  const maxKeys = opts.maxKeys ?? 2000;
  const maxArrayLen = opts.maxArrayLen ?? 5000;

  const declaredLen = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
    await request.body?.cancel().catch(() => {});
    throw new PayloadLimitError(maxBytes);
  }

  if (!request.body) {
    throw new PayloadParseError("Empty request body");
  }

  const bytes = await readStreamBoundedBytes(request.body, maxBytes);
  if (bytes.byteLength === 0) {
    throw new PayloadParseError("Empty request body");
  }

  const text = new TextDecoder("utf-8").decode(bytes);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new PayloadParseError("Malformed JSON body");
  }

  assertMaxDepth(parsed, maxDepth, 0, maxKeys, maxArrayLen);
  return parsed as T;
}

/**
 * Detects catastrophic backtracking (nested quantifiers / excessive length) in
 * user-supplied JSON Schema regex patterns and blocks remote $ref SSRF.
 */
export function hasRedosRisk(pattern: string): boolean {
  if (pattern.length > 128) return true;
  // Reject backreferences (\1..\9) and lookbehind assertions
  if (/\\[1-9]/.test(pattern) || /\(\?<[=!]/.test(pattern)) return true;

  // Track group stack: inner quantifiers AND alternations (blocks `(a|a)+`, `(a?){25}`, `(a+)+`)
  const groupStack: Array<{ quantified: boolean; hasAlt: boolean }> = [];
  let escaped = false;
  let inCharClass = false;
  let unboundedQuantifiers = 0;

  for (let i = 0; i < pattern.length; i++) {
    const ch = pattern[i]!;
    if (escaped) {
      escaped = false;
      continue;
    }
    if (ch === "\\") {
      escaped = true;
      continue;
    }
    if (inCharClass) {
      if (ch === "]") inCharClass = false;
      continue;
    }
    if (ch === "[") {
      inCharClass = true;
      continue;
    }
    if (ch === "(") {
      groupStack.push({ quantified: false, hasAlt: false });
      continue;
    }
    if (ch === "|") {
      if (groupStack.length > 0) {
        groupStack[groupStack.length - 1]!.hasAlt = true;
      }
      continue;
    }
    if (ch === ")") {
      const top = groupStack.pop() ?? { quantified: false, hasAlt: false };
      const next = pattern[i + 1];
      const groupIsRepeated = next === "+" || next === "*" || next === "{";
      const groupIsOptional = next === "?";
      if (groupIsRepeated && (top.quantified || top.hasAlt)) {
        return true;
      }
      if ((groupIsRepeated || groupIsOptional || top.quantified) && groupStack.length > 0) {
        groupStack[groupStack.length - 1]!.quantified = true;
      }
      if (top.hasAlt && groupStack.length > 0) {
        groupStack[groupStack.length - 1]!.hasAlt = true;
      }
      continue;
    }
    if (ch === "+" || ch === "*" || ch === "{" || ch === "?") {
      if (ch === "+" || ch === "*") {
        unboundedQuantifiers += 1;
      } else if (ch === "{") {
        const closeBrace = pattern.indexOf("}", i);
        if (closeBrace > i && pattern.slice(i, closeBrace).includes(",")) {
          unboundedQuantifiers += 1;
        }
      }
      if (unboundedQuantifiers > 4) {
        return true; // Blocks polynomial multi-wildcard ReDoS e.g. `.*\s*.*\s*.*!`
      }
      if (groupStack.length > 0) {
        groupStack[groupStack.length - 1]!.quantified = true;
      }
    }
  }
  return false;
}

export function assertSafeJsonSchema(schema: unknown, depth = 0): void {
  if (depth > 32) {
    throw new PayloadParseError("Schema nesting depth exceeds safety limit (32)");
  }
  if (schema === null || typeof schema !== "object") return;
  if (Array.isArray(schema)) {
    for (const item of schema) assertSafeJsonSchema(item, depth + 1);
    return;
  }

  const obj = schema as Record<string, unknown>;
  if (typeof obj.$ref === "string" && /^https?:\/\//i.test(obj.$ref.trim())) {
    throw new PayloadParseError("Remote HTTP(S) $ref URIs in JSON Schema are forbidden");
  }
  if (typeof obj.pattern === "string") {
    if (hasRedosRisk(obj.pattern)) {
      throw new PayloadParseError("Unsafe or overly complex regex pattern rejected (ReDoS guard)");
    }
    try {
      new RegExp(obj.pattern);
    } catch {
      throw new PayloadParseError("Invalid regular expression in schema 'pattern'");
    }
  }
  if (obj.patternProperties && typeof obj.patternProperties === "object") {
    for (const pat of Object.keys(obj.patternProperties as Record<string, unknown>)) {
      if (hasRedosRisk(pat)) {
        throw new PayloadParseError("Unsafe regex in 'patternProperties' rejected (ReDoS guard)");
      }
      try {
        new RegExp(pat);
      } catch {
        throw new PayloadParseError("Invalid regular expression in 'patternProperties'");
      }
    }
  }

  for (const val of Object.values(obj)) {
    if (val && typeof val === "object") {
      assertSafeJsonSchema(val, depth + 1);
    }
  }
}

/**
 * Constant-time string comparison via fixed 32-byte SHA-256 digests.
 * Eliminates both content timing and length-leakage side channels.
 */
export async function sha256TimingSafeEqual(a: string, b: string): Promise<boolean> {
  const enc = new TextEncoder();
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", enc.encode(a)),
    crypto.subtle.digest("SHA-256", enc.encode(b)),
  ]);
  const ba = new Uint8Array(da);
  const bb = new Uint8Array(db);
  let diff = 0;
  for (let i = 0; i < ba.length; i++) {
    diff |= (ba[i] ?? 0) ^ (bb[i] ?? 0);
  }
  return diff === 0;
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(message));
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function encodeUtf8Base64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

export function decodeUtf8Base64(raw: string): string {
  const clean = raw.trim().replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (clean.length % 4)) % 4;
  const bin = atob(clean + "=".repeat(padLen));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    bytes[i] = bin.charCodeAt(i);
  }
  return new TextDecoder("utf-8").decode(bytes);
}

export interface RecoveryTokenClaims {
  payer: string;
  path: string;
  bodySha256: string;
  txRef: string;
  expMs: number;
}

export async function createSettlementRecoveryToken(
  secret: string,
  claims: RecoveryTokenClaims,
): Promise<string> {
  const payloadJson = JSON.stringify(claims);
  const payloadB64 = encodeUtf8Base64(payloadJson);
  const mac = await hmacSha256Hex(secret, payloadB64);
  return `${payloadB64}.${mac}`;
}

export async function verifySettlementRecoveryToken(
  secret: string,
  token: string,
  expectedPath: string,
  expectedBodySha256: string,
  nowMs = Date.now(),
): Promise<RecoveryTokenClaims | null> {
  const dot = token.indexOf(".");
  if (dot <= 0 || dot === token.length - 1) return null;
  const payloadB64 = token.slice(0, dot);
  const suppliedMac = token.slice(dot + 1);
  const expectedMac = await hmacSha256Hex(secret, payloadB64);
  if (!(await sha256TimingSafeEqual(suppliedMac, expectedMac))) {
    return null;
  }
  try {
    const claims = JSON.parse(decodeUtf8Base64(payloadB64)) as RecoveryTokenClaims;
    if (
      typeof claims.payer !== "string" ||
      typeof claims.path !== "string" ||
      typeof claims.bodySha256 !== "string" ||
      typeof claims.expMs !== "number"
    ) {
      return null;
    }
    if (nowMs > claims.expMs) return null;
    if (claims.path !== expectedPath || claims.bodySha256 !== expectedBodySha256) {
      return null;
    }
    return claims;
  } catch {
    return null;
  }
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

/**
 * Exhaustive IPv4 / IPv6 private, loopback, link-local, CGNAT, multicast,
 * documentation, NAT64, and IPv4-mapped reserved range check.
 */
export function isPrivateOrReservedIp(rawHostOrIp: string): boolean {
  const ip = rawHostOrIp.replace(/^\[|\]$/g, "").trim().toLowerCase();
  if (!ip) return true;

  // Standard dotted IPv4
  const v4 = parseIpv4Octets(ip);
  if (v4) {
    const [a, b, c] = v4;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / AWS IMDS
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true; // IETF / TEST-NET-1
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 198 && (b === 18 || b === 19)) return true; // 198.18.0.0/15 benchmark
    if (a === 198 && b === 51 && c === 100) return true; // TEST-NET-2
    if (a === 203 && b === 0 && c === 113) return true; // TEST-NET-3
    if (a >= 224) return true; // Multicast (224/4) & Reserved/Broadcast (240/4)
    return false;
  }

  // Non-standard numeric/hex IPv4 forms (e.g. 2130706433 or 0x7f000001)
  if (/^(?:0x[0-9a-f]+|\d+)$/i.test(ip)) {
    return true;
  }

  // IPv6 checks
  if (ip.includes(":")) {
    if (ip === "::" || ip === "::1" || ip === "0:0:0:0:0:0:0:1" || ip === "0:0:0:0:0:0:0:0") {
      return true;
    }
    if (ip.startsWith("fe8") || ip.startsWith("fe9") || ip.startsWith("fea") || ip.startsWith("feb")) {
      return true; // fe80::/10 link-local
    }
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true; // fc00::/7 unique local
    if (ip.startsWith("ff")) return true; // ff00::/8 multicast
    if (ip.startsWith("2001:db8:") || ip.startsWith("2001:0db8:")) return true; // documentation
    if (ip.startsWith("64:ff9b:")) return true; // NAT64 translation prefix
    if (ip.startsWith("2002:")) return true; // 6to4 tunneling prefix
    if (ip.startsWith("100::") || ip.startsWith("0100:")) return true; // RFC 6666 discard prefix

    // IPv4-mapped IPv6: ::ffff:a.b.c.d or ::ffff:7f00:1
    const mappedPrefix = "::ffff:";
    if (ip.startsWith(mappedPrefix)) {
      const tail = ip.slice(mappedPrefix.length);
      if (tail.includes(".")) {
        return isPrivateOrReservedIp(tail);
      }
      const hexParts = tail.split(":");
      if (hexParts.length === 2) {
        const hi = Number.parseInt(hexParts[0]!, 16);
        const lo = Number.parseInt(hexParts[1]!, 16);
        if (Number.isFinite(hi) && Number.isFinite(lo)) {
          const reconstructed = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isPrivateOrReservedIp(reconstructed);
        }
      }
      return true;
    }
    return false;
  }

  return false;
}

const BLOCKED_DOMAIN_PATTERNS: RegExp[] = [
  /^localhost$/i,
  /\.local$/i,
  /\.internal$/i,
  /\.localhost$/i,
  /\.arpa$/i,
  /\.lan$/i,
  /\.home$/i,
  // Wildcard DNS rebinding services
  /\.nip\.io$/i,
  /\.sslip\.io$/i,
  /\.xip\.io$/i,
  /\.traefik\.me$/i,
  /\.localtest\.me$/i,
  /\.lvh\.me$/i,
  // Block all Internet Computer & Caffeine gateway domains (prevents probing canisters)
  /(?:^|\.)icp0\.io$/i,
  /(?:^|\.)icp-api\.io$/i,
  /(?:^|\.)ic0\.app$/i,
  /(?:^|\.)caffeine\.xyz$/i,
  /(?:^|\.)caffeine\.ai$/i,
];

/**
 * Scrubs raw ICP canister principal IDs and gateway hostnames from upstream error strings
 * so rotated secret canister URLs can never leak via 502 error messages.
 */
export function sanitizeUpstreamErrorMessage(raw: string, maxLen = 160): string {
  return raw
    .replace(/https?:\/\/[^\s"'<>]+/gi, "[redacted-url]")
    .replace(/\b[a-z0-9]{5}(?:-[a-z0-9]{5}){3,4}-cai\b/gi, "[redacted-canister]")
    .replace(/\b[a-z0-9-]+(?:\.raw)?\.(?:icp0\.io|icp-api\.io|ic0\.app|caffeine\.xyz|caffeine\.ai)\b/gi, "[redacted-host]")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, maxLen);
}

const KNOWN_6_DECIMAL_USD_ASSETS = new Set([
  "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913", // Base Mainnet USDC
  "0x036cbd53842c5426634e7929541ec2318f3dcf7e", // Base Sepolia USDC
  "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48", // Ethereum Mainnet USDC
  "0xdac17f958d2ee523a2206206994597c13d831ec7", // Ethereum Mainnet USDT
  "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359", // Polygon Mainnet USDC
  "0x2791bca1f2de4661ed88a30c99a7a9449aa84174", // Polygon USDC.e
  "0xaf88d065e77c8cc2239327c5edb3a432268e5831", // Arbitrum One USDC
  "0xfd086bc7cd5c481dcc9c85ebe478a1c0b69fcbb9", // Arbitrum USDT0
  "0x0b2c639c533813f4aa9d7837caf62653d097ff85", // Optimism USDC
  "0xb97ef9ef8734c71904d8002f8b6bc66dd9c48a6e", // Avalanche USDC
  "epjfwdd5aufqssqem2qn1xzybapc8g4weggkzwytdt1v", // Solana Mainnet USDC
  "es9vmfrzacermjfrf4h2fyd4kconky11mcce8benwnyb", // Solana Mainnet USDT
]);

const KNOWN_18_DECIMAL_USD_ASSETS = new Set([
  "0x6b175474e89094c44da98b954eedeac495271d0f", // Ethereum DAI
  "0x8f3cf7ad23cd3cadbd9735aff958023239c6a063", // Polygon DAI
  "0xda10009cbd5d07dd0cecc66161fc93d7c9000da1", // Arbitrum/OP DAI
  "0x55d398326f99059ff775485246999027b3197955", // BSC USDT (18d)
  "0x8ac76a51cc950d9822d68b83fe1ad97b32cd580d", // BSC USDC (18d)
  "0xd74f5255d557944cf7dd0e45ff521520002d5748", // Arbitrum Sperax USDs (18d)
  "0xfafddbb3fc7688494971a79cc65dca3ef82079e7", // MegaETH MegaUSD (18d)
  "0xdd468a1ddc392dcdbef6db6e34e89aa338f9f186", // Mezo mUSD (18d)
]);

const POLYGON_JPYC_LOWER = "0xe7c3d8c9a439fede00d2600032d5db0be71c3c29";

function scaleAtomicBigIntToFloat(atomic: bigint, decimals: number): number | null {
  const divisor = 10n ** BigInt(decimals);
  const whole = atomic / divisor;
  if (whole > 1_000_000_000_000n) return 1_000_000_000_000;
  const microFrac = ((atomic % divisor) * 1_000_000n) / divisor;
  return Number(whole) + Number(microFrac) / 1_000_000;
}

/**
 * Single Source of Truth (SSOT) whitelist-based atomic token -> USD converter.
 * Never guesses 18 decimals from string length (defeats 16-digit $1B Base USDC spoofing
 * AND fixes 10^12x miscalculation on Polygon JPYC / 18d stablecoins).
 */
export function parseAtomicTokenToUsd(
  rawAmt: unknown,
  assetAddr: unknown,
  usdJpyRate = 155,
): number | null {
  if (rawAmt === undefined || rawAmt === null) return null;
  const s = String(rawAmt).trim();
  if (!/^\d{1,78}$/.test(s)) return null;
  const atomic = BigInt(s);
  const assetLower = typeof assetAddr === "string" ? assetAddr.trim().toLowerCase() : "";

  if (assetLower === POLYGON_JPYC_LOWER) {
    const jpy = scaleAtomicBigIntToFloat(atomic, 18);
    if (jpy === null || usdJpyRate <= 0) return null;
    return Number((jpy / usdJpyRate).toFixed(6));
  }

  if (KNOWN_18_DECIMAL_USD_ASSETS.has(assetLower)) {
    return scaleAtomicBigIntToFloat(atomic, 18);
  }

  // Known 6-decimal USD stablecoins AND unverified ERC-20s default strictly to 6 decimals
  // so malicious 16+ digit Base USDC demands are ALWAYS caught at full USD magnitude.
  void KNOWN_6_DECIMAL_USD_ASSETS;
  return scaleAtomicBigIntToFloat(atomic, 6);
}

const ED25519_PKCS8_SIGNER_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

interface CachedVerdictSigner {
  privateKey: CryptoKey;
  publicJwk: {
    kty: "OKP";
    crv: "Ed25519";
    use: "sig";
    alg: "EdDSA";
    kid: string;
    x: string;
  };
}

const signerCache = new Map<string, Promise<CachedVerdictSigner>>();

function bytesToBase64Url(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

async function resolveVerdictSigner(secretMaterial: string): Promise<CachedVerdictSigner> {
  const effectiveSeedKey = secretMaterial.trim();
  if (!effectiveSeedKey) {
    throw new Error("Verdict signing secret is not configured");
  }
  let pending = signerCache.get(effectiveSeedKey);
  if (!pending) {
    pending = (async () => {
      const enc = new TextEncoder();
      const hmacKey = await crypto.subtle.importKey(
        "raw",
        enc.encode(effectiveSeedKey),
        { name: "HMAC", hash: "SHA-256" },
        false,
        ["sign"],
      );
      const seed32 = new Uint8Array(
        await crypto.subtle.sign("HMAC", hmacKey, enc.encode("foundry-ed25519-verdict-signer-v1")),
      );
      const pkcs8 = new Uint8Array(ED25519_PKCS8_SIGNER_PREFIX.length + 32);
      pkcs8.set(ED25519_PKCS8_SIGNER_PREFIX, 0);
      pkcs8.set(seed32, ED25519_PKCS8_SIGNER_PREFIX.length);

      const extractablePriv = await crypto.subtle.importKey(
        "pkcs8",
        pkcs8,
        { name: "Ed25519" },
        true,
        ["sign"],
      );
      const exported = (await crypto.subtle.exportKey("jwk", extractablePriv)) as { x?: string };
      const x = exported.x || "";
      const kidDigest = new Uint8Array(
        await crypto.subtle.digest("SHA-256", enc.encode(`foundry-kid:${x}`)),
      );
      const kid =
        "muf-ed25519-" +
        Array.from(kidDigest.subarray(0, 6))
          .map((b) => b.toString(16).padStart(2, "0"))
          .join("");

      const nonExtractablePriv = await crypto.subtle.importKey(
        "pkcs8",
        pkcs8,
        { name: "Ed25519" },
        false,
        ["sign"],
      );

      return {
        privateKey: nonExtractablePriv,
        publicJwk: {
          kty: "OKP" as const,
          crv: "Ed25519" as const,
          use: "sig" as const,
          alg: "EdDSA" as const,
          kid,
          x,
        },
      };
    })();
    signerCache.set(effectiveSeedKey, pending);
  }
  return pending;
}

export interface CryptographicVerdictAttestation {
  alg: "EdDSA";
  kid: string;
  digestSha256: string;
  signatureBase64Url: string;
  jwksUrl: string;
}

/**
 * Signs a canonical SHA-256 verdict digest with Foundry's Ed25519 key so downstream
 * autonomous agents & smart-account hooks can verify oracle verdicts offline via `/.well-known/jwks.json`.
 * Fails safe (returns `undefined`) if no signing secret is configured—never signs with a public fallback key.
 */
export async function signFoundryVerdictDigest(
  digestSha256: string,
  publicOrigin: string,
  secretMaterial?: string,
): Promise<CryptographicVerdictAttestation | undefined> {
  const trimmed = secretMaterial?.trim();
  if (!trimmed) {
    return undefined;
  }
  const signer = await resolveVerdictSigner(trimmed);
  const msg = new TextEncoder().encode(`muf-verdict-v1:${digestSha256}`);
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, signer.privateKey, msg));
  const cleanOrigin = publicOrigin.replace(/\/+$/, "");
  return {
    alg: "EdDSA",
    kid: signer.publicJwk.kid,
    digestSha256,
    signatureBase64Url: bytesToBase64Url(sig),
    jwksUrl: `${cleanOrigin}/.well-known/jwks.json`,
  };
}

export async function getFoundryPublicJwks(secretMaterial?: string) {
  const trimmed = secretMaterial?.trim();
  if (!trimmed) {
    throw new Error("Verdict signing secret is not configured");
  }
  const signer = await resolveVerdictSigner(trimmed);
  return { keys: [signer.publicJwk] };
}

export interface SsrfCheckOptions {
  selfOriginHost?: string;
  dnsLookup?: (hostname: string) => Promise<string[]>;
}

export function assertSafePublicHttpsUrl(
  rawUrl: string,
  options?: SsrfCheckOptions,
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("Invalid URL format");
  }
  if (parsed.protocol !== "https:") {
    throw new Error("Only https:// public URLs are permitted");
  }
  if (parsed.username || parsed.password) {
    throw new Error("Embedded URL credentials are not permitted");
  }
  if (parsed.port !== "" && parsed.port !== "443") {
    throw new Error("Non-standard HTTPS ports are not permitted");
  }

  const host = parsed.hostname.toLowerCase();
  if (!host) {
    throw new Error("Missing hostname");
  }

  if (options?.selfOriginHost && host === options.selfOriginHost.toLowerCase()) {
    throw new Error("Self-referential probing of this service origin is blocked");
  }

  // IPv6 literal e.g. [2606:4700:4700::1111] or [::1]
  if (host.startsWith("[") && host.endsWith("]")) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error(`Target IPv6 literal "${host}" is blocked by SSRF policy`);
    }
    return parsed;
  }

  if (!host.includes(".")) {
    throw new Error("Hostname must be a public FQDN");
  }

  // Check if host is an IPv4 literal (or numeric literal)
  if (/^[0-9.]+$/.test(host) || /^0x[0-9a-f.]+$/i.test(host)) {
    if (!parseIpv4Octets(host) || isPrivateOrReservedIp(host)) {
      throw new Error(`Target IP "${host}" is blocked by SSRF policy`);
    }
    return parsed;
  }

  for (const re of BLOCKED_DOMAIN_PATTERNS) {
    if (re.test(host)) {
      throw new Error(`Target host "${host}" is blocked by SSRF policy`);
    }
  }

  return parsed;
}

async function defaultNodeDnsLookup(hostname: string): Promise<string[]> {
  try {
    const specifier = "node:dns/promises";
    const dnsMod = (await import(specifier)) as {
      lookup?: (
        h: string,
        opts: { all: true; verbatim?: boolean },
      ) => Promise<Array<{ address: string }>>;
    };
    if (typeof dnsMod.lookup !== "function") return [];
    const records = await dnsMod.lookup(hostname, { all: true, verbatim: true });
    return records.map((r) => r.address);
  } catch {
    // In Workers edge sandboxes without raw DNS lookup or offline unit tests,
    // runtime fetch() enforces edge private-IP blocking.
    return [];
  }
}

/**
 * Full async SSRF + DNS Rebinding check: validates URL structure, hostname blocklists,
 * AND verifies that any resolved A/AAAA records are strictly public routable IPs
 * (protects Docker/AWS container runtimes such as Apify Actors against DNS rebinding).
 */
export async function assertSafePublicHttpsUrlAsync(
  rawUrl: string,
  options?: SsrfCheckOptions,
): Promise<URL> {
  const parsed = assertSafePublicHttpsUrl(rawUrl, options);
  const host = parsed.hostname.toLowerCase();

  // Skip DNS resolution if already validated as a literal IP
  if (host.startsWith("[") || parseIpv4Octets(host)) {
    return parsed;
  }

  const resolver = options?.dnsLookup ?? defaultNodeDnsLookup;
  const addresses = await resolver(host);
  for (const addr of addresses) {
    if (isPrivateOrReservedIp(addr)) {
      throw new Error(
        `Target host "${host}" resolved to reserved/private IP "${addr}" (DNS rebinding blocked)`,
      );
    }
  }

  return parsed;
}

const nonFatalDiagCounts = new Map<string, number>();
const MAX_DIAG_KEYS = 64;

/**
 * Classifies an exception into `ErrorName` (or `ErrorName:ERRNO`) without ever inspecting
 * `err.message`, `err.stack`, URLs, paths, or payloads, and increments an isolate-memory counter.
 */
export function recordNonFatalException(event: string, err: unknown): string {
  let exType = "UnknownThrow";
  if (err instanceof Error) {
    const rawName = typeof err.name === "string" ? err.name.trim() : "";
    const safeName = /^[A-Za-z0-9_.:-]{1,64}$/.test(rawName) ? rawName : "Error";
    const rawCode = (err as { code?: unknown }).code;
    exType =
      typeof rawCode === "string" && /^[A-Z0-9_]{2,32}$/.test(rawCode)
        ? `${safeName}:${rawCode}`
        : safeName;
  } else if (err === null) {
    exType = "NullThrow";
  } else {
    exType = typeof err;
  }
  const key = `${event}:${exType}`;
  if (nonFatalDiagCounts.has(key) || nonFatalDiagCounts.size < MAX_DIAG_KEYS) {
    nonFatalDiagCounts.set(key, (nonFatalDiagCounts.get(key) ?? 0) + 1);
  }
  return exType;
}
