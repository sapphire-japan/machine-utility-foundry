/**
 * Deterministic JSON Canonicalization (RFC 8785-compatible key sorting)
 * and SHA-256 digest generation using Web Crypto API (Cloudflare Workers native).
 */

export function canonicalizeJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalizeJson(item)).join(",") + "]";
  }
  const obj = value as Record<string, unknown>;
  const sortedKeys = Object.keys(obj).sort();
  const entries: string[] = [];
  for (const key of sortedKeys) {
    const val = obj[key];
    if (val !== undefined) {
      entries.push(`${JSON.stringify(key)}:${canonicalizeJson(val)}`);
    }
  }
  return "{" + entries.join(",") + "}";
}

export async function sha256Hex(input: string): Promise<string> {
  const bytes = new TextEncoder().encode(input);
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function canonicalHash(value: unknown): Promise<{
  canonical: string;
  sha256: string;
}> {
  const canonical = canonicalizeJson(value);
  const sha256 = await sha256Hex(canonical);
  return { canonical, sha256 };
}
