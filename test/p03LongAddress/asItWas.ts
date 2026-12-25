/**
 * P0-3, build-34 (relay 50, 1): the functions that hold the five lines build-34 changes, as they were at a92c326
 * (the end of build-33), letter for letter. `export` was put before the four the test reads; nothing else differs.
 * test/p03LongAddressFiveLines.test.ts compares what they give with what the package gives now.
 *
 *   x402Headers.ts    :44-59    normalizeEndpointKey                (the lines :48 and :54)
 *   safeFetch.ts      :176-233  normalizeEndpointPathOnly, extractNormalizedHostname (:189),
 *                               resolveDynamicPriceMultiplier (:221)
 *   mcpStdioBridge.ts :69-213   parseIpv4Octets, isPrivateOrReservedIp, BLOCKED_EXTERNAL_HOST_PATTERNS,
 *                               assertSafeExternalHttpsUrl (:184)
 */

// ---- x402Headers.ts :44-59 ------------------------------------------------------------------------------
export function normalizeEndpointKey(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    u.hash = "";
    const cleanHost = u.hostname.toLowerCase().replace(/\.+$/, "");
    const cleanPort =
      u.port &&
      !((u.protocol === "https:" && u.port === "443") || (u.protocol === "http:" && u.port === "80"))
        ? `:${u.port}`
        : "";
    const cleanPath = u.pathname.replace(/\/+$/, "") || "/";
    return `${u.protocol}//${cleanHost}${cleanPort}${cleanPath}${u.search}`;
  } catch {
    return rawUrl.trim();
  }
}

// ---- safeFetch.ts :176-233 ------------------------------------------------------------------------------
function normalizeEndpointPathOnly(rawUrl: string): string {
  try {
    const u = new URL(normalizeEndpointKey(rawUrl));
    u.search = "";
    u.hash = "";
    return u.toString();
  } catch {
    return normalizeEndpointKey(rawUrl).split("?")[0] ?? rawUrl.trim();
  }
}

export function extractNormalizedHostname(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname.toLowerCase().replace(/\.+$/, "");
  } catch {
    return "";
  }
}

export function resolveDynamicPriceMultiplier(
  targetUrl: string,
  defaultMultiplier: bigint,
  byEndpoint?: Record<string, number>,
): bigint {
  if (!byEndpoint) return defaultMultiplier;
  const normTargetWithQuery = normalizeEndpointKey(targetUrl);
  const normTargetNoQuery = normalizeEndpointPathOnly(targetUrl);
  const targetHost = extractNormalizedHostname(targetUrl);

  let exactQueryVal: number | undefined;
  let pathMatchVal: number | undefined;
  let hostMatchVal: number | undefined;

  for (const [rawKey, rawMult] of Object.entries(byEndpoint)) {
    const keyTrimmed = rawKey.trim();
    if (!keyTrimmed) continue;
    if (keyTrimmed.includes("://")) {
      const normKey = normalizeEndpointKey(keyTrimmed);
      if (normKey === normTargetWithQuery) {
        exactQueryVal = rawMult;
        break;
      }
      if (normKey === normTargetNoQuery) {
        pathMatchVal = rawMult;
      }
    } else if (targetHost && keyTrimmed.toLowerCase().replace(/\.+$/, "") === targetHost) {
      hostMatchVal = rawMult;
    }
  }

  const matchedVal = exactQueryVal ?? pathMatchVal ?? hostMatchVal;
  if (matchedVal === undefined) return defaultMultiplier;
  // Fail closed to 1n on invalid override configuration instead of widening back to defaultMultiplier.
  if (typeof matchedVal !== "number" || !Number.isFinite(matchedVal) || matchedVal <= 0) {
    return 1n;
  }
  return BigInt(Math.max(1, Math.round(matchedVal)));
}

// ---- mcpStdioBridge.ts :69-213 --------------------------------------------------------------------------
function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^[0-9]{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function isPrivateOrReservedIp(rawHostOrIp: string): boolean {
  const ip = rawHostOrIp.replace(/^\[|\]$/g, "").trim().toLowerCase();
  if (!ip) return true;

  const v4 = parseIpv4Octets(ip);
  if (v4) {
    const [a, b, c] = v4;
    if (a === 0) return true;
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
    if (a === 192 && b === 168) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a === 198 && b === 51 && c === 100) return true;
    if (a === 203 && b === 0 && c === 113) return true;
    if (a >= 224) return true;
    return false;
  }

  // Non-standard numeric or hex IPv4 forms (e.g. 2130706433 or 0x7f000001)
  if (/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(ip)) {
    return true;
  }

  if (ip.includes(":")) {
    if (ip === "::" || ip === "::1" || ip === "0:0:0:0:0:0:0:1" || ip === "0:0:0:0:0:0:0:0") {
      return true;
    }
    if (ip.startsWith("fe8") || ip.startsWith("fe9") || ip.startsWith("fea") || ip.startsWith("feb")) {
      return true;
    }
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true;
    if (ip.startsWith("ff")) return true;
    if (ip.startsWith("2001:db8:") || ip.startsWith("2001:0db8:")) return true;
    if (ip.startsWith("64:ff9b:")) return true;
    if (ip.startsWith("2002:")) return true;
    if (ip.startsWith("100::") || ip.startsWith("0100:")) return true;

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

const BLOCKED_EXTERNAL_HOST_PATTERNS: RegExp[] = [
  /^localhost$/i,
  /\.local$/i,
  /\.internal$/i,
  /\.localhost$/i,
  /\.arpa$/i,
  /\.lan$/i,
  /\.home$/i,
  /\.nip\.io$/i,
  /\.sslip\.io$/i,
  /\.xip\.io$/i,
  /\.traefik\.me$/i,
  /\.localtest\.me$/i,
  /\.lvh\.me$/i,
  /(?:^|\.)icp0\.io$/i,
  /(?:^|\.)icp-api\.io$/i,
  /(?:^|\.)ic0\.app$/i,
  /(?:^|\.)caffeine\.xyz$/i,
  /(?:^|\.)caffeine\.ai$/i,
];

export function assertSafeExternalHttpsUrl(rawUrl: string): URL {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new Error("Invalid URL syntax");
  }
  if (u.protocol !== "https:") {
    throw new Error("Only https:// URLs are permitted");
  }
  if (u.username || u.password) {
    throw new Error("Embedded URL credentials are forbidden");
  }
  if (u.port && u.port !== "443") {
    throw new Error("Non-443 HTTPS ports are forbidden");
  }

  const host = u.hostname.trim().toLowerCase().replace(/\.+$/, "");
  if (!host) {
    throw new Error("Missing hostname");
  }

  if (host.startsWith("[") && host.endsWith("]")) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error(`Blocked private or reserved IPv6 literal: ${host}`);
    }
    return u;
  }

  if (!host.includes(".")) {
    throw new Error(`Blocked non-public hostname: ${host}`);
  }

  if (/^[0-9.]+$/.test(host) || /^0x[0-9a-f.]+$/i.test(host)) {
    if (!parseIpv4Octets(host) || isPrivateOrReservedIp(host)) {
      throw new Error(`Blocked private or reserved IP literal: ${host}`);
    }
    return u;
  }

  for (const re of BLOCKED_EXTERNAL_HOST_PATTERNS) {
    if (re.test(host)) {
      throw new Error(`Blocked private or wildcard-rebinding host: ${host}`);
    }
  }
  return u;
}
