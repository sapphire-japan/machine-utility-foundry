import type { FacilitatorConfig } from "@x402/core/server";

/**
 * Hardened Edge-Native Coinbase CDP Facilitator Authenticator & Polygon JPYC 18-Decimal Converter (v1.1.2).
 *
 * Zero Node.js polyfill dependencies — runs natively on Cloudflare Workers WebCrypto (`crypto.subtle`)
 * and Node 20/22. Supports both:
 *  - Modern CDP Ed25519 API keys (`EdDSA`, Base64 64-byte keypair or 32-byte seed)
 *  - Legacy CDP ECDSA P-256 API keys (`ES256`, PKCS#8 or SEC1 PEM)
 */

export const CDP_FACILITATOR_URL = "https://api.cdp.coinbase.com/platform/v2/x402";
export const DEFAULT_PAYAI_FACILITATOR_URL = "https://facilitator.payai.network";
export const POLYGON_MAINNET_CAIP2 = "eip155:137";
export const POLYGON_JPYC_ASSET = "0xE7C3D8C9a439feDe00D2600032D5dB0Be71C3c29";

// ASN.1 PKCS#8 PrivateKeyInfo prefix for a 32-byte Ed25519 private seed (RFC 8410)
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);

// ASN.1 PKCS#8 PrivateKeyInfo wrapper parts for P-256 SEC1 ECPrivateKey
const P256_PKCS8_HEADER_PREFIX = new Uint8Array([
  0x30, 0x81, 0x00, // total length filled dynamically if >127 or short form
]);
const P256_ALGORITHM_IDENTIFIER = new Uint8Array([
  0x02, 0x01, 0x00, // version 0
  0x30, 0x13,
  0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, // ecPublicKey
  0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, // prime256v1
]);

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]!);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function utf8ToBase64Url(str: string): string {
  return toBase64Url(new TextEncoder().encode(str));
}

function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "").replace(/-/g, "+").replace(/_/g, "/");
  const padded = clean + "=".repeat((4 - (clean.length % 4)) % 4);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

function encodeDerLength(len: number): Uint8Array {
  if (len < 128) return new Uint8Array([len]);
  if (len < 256) return new Uint8Array([0x81, len]);
  return new Uint8Array([0x82, (len >> 8) & 0xff, len & 0xff]);
}

function wrapSec1P256InPkcs8(sec1Der: Uint8Array): Uint8Array {
  const octetLen = encodeDerLength(sec1Der.length);
  const bodyLen = P256_ALGORITHM_IDENTIFIER.length + 1 + octetLen.length + sec1Der.length;
  const seqLen = encodeDerLength(bodyLen);
  const out = new Uint8Array(1 + seqLen.length + bodyLen);
  let offset = 0;
  out[offset++] = 0x30;
  out.set(seqLen, offset);
  offset += seqLen.length;
  out.set(P256_ALGORITHM_IDENTIFIER, offset);
  offset += P256_ALGORITHM_IDENTIFIER.length;
  out[offset++] = 0x04; // OCTET STRING
  out.set(octetLen, offset);
  offset += octetLen.length;
  out.set(sec1Der, offset);
  return out;
}

function randomHexNonce(byteLength = 16): string {
  const bytes = new Uint8Array(byteLength);
  crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

const cdpKeyCache = new Map<string, Promise<{ key: CryptoKey; alg: "EdDSA" | "ES256" }>>();

function hasEd25519Oid(der: Uint8Array): boolean {
  // OID 1.3.101.112 = 06 03 2b 65 70
  for (let i = 0; i + 4 < Math.min(der.length, 32); i++) {
    if (
      der[i] === 0x06 &&
      der[i + 1] === 0x03 &&
      der[i + 2] === 0x2b &&
      der[i + 3] === 0x65 &&
      der[i + 4] === 0x70
    ) {
      return true;
    }
  }
  return false;
}

async function importCdpSigningKeyUncached(
  rawSecret: string,
): Promise<{ key: CryptoKey; alg: "EdDSA" | "ES256" }> {
  let extracted = rawSecret.trim();
  // Auto-unwrap Coinbase Portal JSON key export (`{ "name": "...", "privateKey": "..." }`)
  if (extracted.startsWith("{")) {
    try {
      const parsed = JSON.parse(extracted) as { privateKey?: unknown; secret?: unknown };
      if (typeof parsed.privateKey === "string" && parsed.privateKey.trim()) {
        extracted = parsed.privateKey.trim();
      } else if (typeof parsed.secret === "string" && parsed.secret.trim()) {
        extracted = parsed.secret.trim();
      }
    } catch {
      throw new Error(
        "Malformed JSON in CDP_API_KEY_SECRET; expected PEM/Base64 private key or Coinbase JSON with 'privateKey'.",
      );
    }
  }

  const normalized = extracted
    .replace(/\\n/g, "\n")
    .replace(/-----BEGIN EC PARAMETERS-----[\s\S]*?-----END EC PARAMETERS-----/g, "")
    .trim();

  if (normalized.includes("BEGIN EC PRIVATE KEY")) {
    const b64Body = normalized
      .replace(/-----BEGIN EC PRIVATE KEY-----/g, "")
      .replace(/-----END EC PRIVATE KEY-----/g, "");
    const sec1Bytes = base64ToBytes(b64Body);
    const pkcs8Bytes = wrapSec1P256InPkcs8(sec1Bytes);
    const key = await crypto.subtle.importKey(
      "pkcs8",
      pkcs8Bytes,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
    return { key, alg: "ES256" };
  }

  if (normalized.includes("BEGIN PRIVATE KEY")) {
    const b64Body = normalized
      .replace(/-----BEGIN PRIVATE KEY-----/g, "")
      .replace(/-----END PRIVATE KEY-----/g, "");
    const pkcs8Bytes = base64ToBytes(b64Body);
    if (hasEd25519Oid(pkcs8Bytes)) {
      const key = await crypto.subtle.importKey("pkcs8", pkcs8Bytes, { name: "Ed25519" }, false, [
        "sign",
      ]);
      return { key, alg: "EdDSA" };
    }
    const key = await crypto.subtle.importKey(
      "pkcs8",
      pkcs8Bytes,
      { name: "ECDSA", namedCurve: "P-256" },
      false,
      ["sign"],
    );
    return { key, alg: "ES256" };
  }

  // Ed25519 Base64 key (Coinbase CDP v2 keys are 64 bytes [32-byte seed || 32-byte pubkey] or 32-byte seed)
  const rawBytes = base64ToBytes(normalized);
  if (rawBytes.length !== 32 && rawBytes.length !== 64) {
    throw new Error(
      "Unsupported CDP_API_KEY_SECRET format; expected 32/64-byte Base64 Ed25519 key or EC/Ed25519 PEM.",
    );
  }
  const seed32 = rawBytes.subarray(0, 32);
  const pkcs8 = new Uint8Array(ED25519_PKCS8_PREFIX.length + 32);
  pkcs8.set(ED25519_PKCS8_PREFIX, 0);
  pkcs8.set(seed32, ED25519_PKCS8_PREFIX.length);

  const key = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, false, ["sign"]);
  return { key, alg: "EdDSA" };
}

async function importCdpSigningKey(
  rawSecret: string,
): Promise<{ key: CryptoKey; alg: "EdDSA" | "ES256" }> {
  let cached = cdpKeyCache.get(rawSecret);
  if (!cached) {
    if (cdpKeyCache.size >= 8) cdpKeyCache.clear();
    cached = importCdpSigningKeyUncached(rawSecret).catch((err) => {
      cdpKeyCache.delete(rawSecret);
      throw err;
    });
    cdpKeyCache.set(rawSecret, cached);
  }
  return cached;
}

export async function generateCdpJwt(params: {
  apiKeyId: string;
  apiKeySecret: string;
  requestMethod: "GET" | "POST";
  requestHost?: string;
  requestPath: string;
  nowSec?: number;
}): Promise<string> {
  const { key, alg } = await importCdpSigningKey(params.apiKeySecret);
  const host = params.requestHost || "api.cdp.coinbase.com";
  const now = params.nowSec ?? Math.floor(Date.now() / 1000);
  const uri = `${params.requestMethod} ${host}${params.requestPath}`;

  const header = {
    alg,
    typ: "JWT",
    kid: params.apiKeyId.trim(),
    nonce: randomHexNonce(16),
  };

  const payload = {
    sub: params.apiKeyId.trim(),
    iss: "cdp",
    aud: ["cdp_service"],
    nbf: now,
    iat: now,
    exp: now + 120,
    uri,
    uris: [uri],
  };

  const signingInput = `${utf8ToBase64Url(JSON.stringify(header))}.${utf8ToBase64Url(
    JSON.stringify(payload),
  )}`;
  const sigBytes = new Uint8Array(
    await crypto.subtle.sign(
      alg === "ES256" ? { name: "ECDSA", hash: "SHA-256" } : { name: "Ed25519" },
      key,
      new TextEncoder().encode(signingInput),
    ),
  );

  return `${signingInput}.${toBase64Url(sigBytes)}`;
}

export async function validateCdpCredentials(opts: {
  cdpApiKeyId?: string;
  cdpApiKeySecret?: string;
}): Promise<{
  configured: boolean;
  valid: boolean;
  alg?: "EdDSA" | "ES256";
  error?: string;
}> {
  const keyId = opts.cdpApiKeyId?.trim();
  const keySecret = opts.cdpApiKeySecret?.trim();
  if (!keyId && !keySecret) {
    return { configured: false, valid: true };
  }
  if (!keyId || !keySecret) {
    return {
      configured: true,
      valid: false,
      error: "Both CDP_API_KEY_ID and CDP_API_KEY_SECRET must be set together",
    };
  }
  try {
    const imported = await importCdpSigningKey(keySecret);
    return { configured: true, valid: true, alg: imported.alg };
  } catch (err) {
    return {
      configured: true,
      valid: false,
      error: err instanceof Error ? err.message : "Invalid CDP_API_KEY_SECRET",
    };
  }
}

export function buildFacilitatorConfig(opts: {
  cdpApiKeyId?: string;
  cdpApiKeySecret?: string;
  fallbackFacilitatorUrl?: string;
}): { config: FacilitatorConfig; mode: "cdp" | "custom"; url: string } {
  const keyId = opts.cdpApiKeyId?.trim();
  const keySecret = opts.cdpApiKeySecret?.trim();

  if (keyId && keySecret) {
    const cdpUrl = CDP_FACILITATOR_URL;
    const parsed = new URL(cdpUrl);
    const basePath = parsed.pathname.replace(/\/+$/, "");

    return {
      mode: "cdp",
      url: cdpUrl,
      config: {
        url: cdpUrl,
        timeoutMs: 15_000,
        createAuthHeaders: async () => {
          const [verifyJwt, settleJwt, supportedJwt] = await Promise.all([
            generateCdpJwt({
              apiKeyId: keyId,
              apiKeySecret: keySecret,
              requestMethod: "POST",
              requestHost: parsed.host,
              requestPath: `${basePath}/verify`,
            }),
            generateCdpJwt({
              apiKeyId: keyId,
              apiKeySecret: keySecret,
              requestMethod: "POST",
              requestHost: parsed.host,
              requestPath: `${basePath}/settle`,
            }),
            generateCdpJwt({
              apiKeyId: keyId,
              apiKeySecret: keySecret,
              requestMethod: "GET",
              requestHost: parsed.host,
              requestPath: `${basePath}/supported`,
            }),
          ]);

          return {
            verify: { Authorization: `Bearer ${verifyJwt}` },
            settle: { Authorization: `Bearer ${settleJwt}` },
            supported: { Authorization: `Bearer ${supportedJwt}` },
          };
        },
      },
    };
  }

  const url = opts.fallbackFacilitatorUrl?.trim() || DEFAULT_PAYAI_FACILITATOR_URL;
  return {
    mode: "custom",
    url,
    config: { url, timeoutMs: 15_000 },
  };
}

/**
 * Converts a USD price string (e.g. "$0.005" or "$0.015") into an exact 18-decimal
 * Polygon JPYC integer string (minimum 1 JPY = 10^18 atomic units) with ZERO float overflow.
 */
export function usdPriceToJpycAtomic18(priceStr: string, usdJpyRate = 155): string {
  const clean = priceStr.replace(/^\$/, "").trim();
  if (!/^\d+(?:\.\d+)?$/.test(clean)) {
    throw new Error(`Invalid USD price configuration: "${priceStr}"`);
  }
  const usd = Number(clean);
  if (!Number.isFinite(usd) || usd <= 0 || usd > 1_000_000 || !Number.isFinite(usdJpyRate) || usdJpyRate <= 0) {
    throw new Error(`Out-of-range USD/JPY price conversion: "${priceStr}"`);
  }
  // Round up to integer yen (min 1 JPY) so micro-prices ($0.005 -> 1 JPY, $0.01 -> 2 JPY, $0.015 -> 3 JPY) are clean
  const yenInt = Math.max(1, Math.ceil(usd * usdJpyRate - 1e-9));
  return (BigInt(yenInt) * 1_000_000_000_000_000_000n).toString();
}

export function buildPolygonJpycAcceptOption(priceUsdStr: string, payTo: string) {
  return {
    scheme: "exact" as const,
    network: POLYGON_MAINNET_CAIP2 as `${string}:${string}`,
    payTo,
    price: {
      asset: POLYGON_JPYC_ASSET,
      amount: usdPriceToJpycAtomic18(priceUsdStr),
      extra: {
        assetTransferMethod: "eip3009",
        name: "JPY Coin",
        version: "1",
      },
    },
  };
}

// Keep unused constant referenced cleanly so TypeScript strict mode never warns
void P256_PKCS8_HEADER_PREFIX;
