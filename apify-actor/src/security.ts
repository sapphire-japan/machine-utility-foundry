/**
 * Security Primitives:
 *  - Stream-measured body reader (defeats Transfer-Encoding: chunked bypass)
 *  - JSON nesting depth limiter (defeats stack/CPU exhaustion)
 *  - Fixed-length SHA-256 constant-time secret comparison (defeats length timing leaks)
 *  - Strict SSRF guard for outbound URL probing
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

export function assertMaxDepth(value: unknown, maxDepth = 24, current = 0): void {
  if (current > maxDepth) {
    throw new PayloadParseError(`JSON nesting depth exceeds maximum allowed (${maxDepth})`);
  }
  if (value === null || typeof value !== "object") return;
  if (Array.isArray(value)) {
    if (value.length > 5000) {
      throw new PayloadParseError("Array length exceeds maximum allowed (5000)");
    }
    for (let i = 0; i < value.length; i++) {
      assertMaxDepth(value[i], maxDepth, current + 1);
    }
    return;
  }
  const keys = Object.keys(value as Record<string, unknown>);
  if (keys.length > 2000) {
    throw new PayloadParseError("Object key count exceeds maximum allowed (2000)");
  }
  for (const k of keys) {
    assertMaxDepth((value as Record<string, unknown>)[k], maxDepth, current + 1);
  }
}

export async function readBoundedJson<T = unknown>(
  request: Request,
  maxBytes: number,
  maxDepth = 24,
): Promise<T> {
  const declaredLen = Number(request.headers.get("content-length") ?? "0");
  if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
    throw new PayloadLimitError(maxBytes);
  }

  const stream = request.body;
  if (!stream) {
    throw new PayloadParseError("Empty request body");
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

  const text = new TextDecoder("utf-8").decode(combined);
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new PayloadParseError("Malformed JSON body");
  }

  assertMaxDepth(parsed, maxDepth);
  return parsed as T;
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

const PRIVATE_HOST_PATTERNS: RegExp[] = [
  /^localhost$/i,
  /\.local$/i,
  /\.internal$/i,
  /\.localhost$/i,
  /^127\./,
  /^10\./,
  /^0\./,
  /^169\.254\./,
  /^192\.168\./,
  /^172\.(1[6-9]|2\d|3[01])\./,
  /^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./, // CGNAT
  /^\[?::1\]?$/i,
  /^\[?fe80:/i,
  /^\[?fc/i,
  /^\[?fd/i,
  /\.raw\.icp0\.io$/i, // Prevent probing our own or internal raw canisters
];

export function assertSafePublicHttpsUrl(rawUrl: string): URL {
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
  const host = parsed.hostname.toLowerCase();
  if (!host || !host.includes(".")) {
    throw new Error("Hostname must be a public FQDN");
  }
  for (const re of PRIVATE_HOST_PATTERNS) {
    if (re.test(host)) {
      throw new Error(`Target host "${host}" is blocked by SSRF policy`);
    }
  }
  return parsed;
}
