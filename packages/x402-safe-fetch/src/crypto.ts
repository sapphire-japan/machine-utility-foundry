import type {
  CounterpartyProbeResult,
  CryptographicVerdictAttestation,
  FetchLike,
  FoundryJwksResponse,
  FoundryPublicJwk,
  RecommendX402Result,
  RoutePlanResult,
} from "./types.js";
import { DEFAULT_FOUNDRY_ORIGIN, LEGACY_FOUNDRY_ORIGINS } from "./types.js";

/**
 * RFC 8785-compatible deterministic JSON key-sorted serialization,
 * bit-for-bit identical to Foundry's server-side `canonicalizeJson`.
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

export function base64UrlToBytes(b64url: string): Uint8Array {
  const clean = b64url.trim().replace(/-/g, "+").replace(/_/g, "/");
  const padLen = (4 - (clean.length % 4)) % 4;
  const padded = clean + "=".repeat(padLen);
  const bin = atob(padded);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export interface JwksVerifierOptions {
  foundryOrigin?: string;
  trustedFoundryOrigins?: string[];
  rawFetch?: FetchLike;
  jwksCacheTtlMs?: number;
  /** Optional static JWKS override for deterministic offline environments/tests */
  staticJwks?: FoundryJwksResponse;
}

interface CachedKeySet {
  fetchedAtMs: number;
  keysByKid: Map<string, CryptoKey>;
}

/**
 * Offline Ed25519 JWKS verifier with automatic key caching & rotation refresh.
 * Uses pure Web Crypto API (`crypto.subtle.verify("Ed25519", ...)`).
 */
export class JwksVerdictVerifier {
  private readonly foundryOrigin: string;
  private readonly allowedJwksUrls: Set<string>;
  private readonly rawFetch: FetchLike;
  private readonly jwksCacheTtlMs: number;
  private readonly staticJwks?: FoundryJwksResponse;
  private staticCache: CachedKeySet | null = null;
  private readonly cacheByUrl = new Map<string, CachedKeySet>();
  private readonly inflightByUrl = new Map<string, Promise<CachedKeySet>>();

  constructor(options?: JwksVerifierOptions) {
    this.foundryOrigin = (options?.foundryOrigin || DEFAULT_FOUNDRY_ORIGIN).replace(/\/+$/, "");
    this.allowedJwksUrls = new Set([
      `${this.foundryOrigin}/.well-known/jwks.json`,
      ...LEGACY_FOUNDRY_ORIGINS.map((o) => `${o.replace(/\/+$/, "")}/.well-known/jwks.json`),
      ...(options?.trustedFoundryOrigins ?? []).map(
        (o) => `${o.replace(/\/+$/, "")}/.well-known/jwks.json`,
      ),
    ]);
    this.rawFetch = options?.rawFetch ?? globalThis.fetch.bind(globalThis);
    this.jwksCacheTtlMs = options?.jwksCacheTtlMs ?? 3_600_000; // 1 hour
    this.staticJwks = options?.staticJwks;
  }

  private async importJwks(jwks: FoundryJwksResponse): Promise<CachedKeySet> {
    const keysByKid = new Map<string, CryptoKey>();
    if (!jwks || !Array.isArray(jwks.keys)) {
      throw new Error("Invalid JWKS document: missing keys array");
    }
    for (const jwk of jwks.keys) {
      if (
        !jwk ||
        jwk.kty !== "OKP" ||
        jwk.crv !== "Ed25519" ||
        typeof jwk.kid !== "string" ||
        !jwk.kid ||
        typeof jwk.x !== "string" ||
        !jwk.x
      ) {
        continue;
      }
      const key = await crypto.subtle.importKey(
        "jwk",
        {
          kty: "OKP",
          crv: "Ed25519",
          x: jwk.x,
          ext: true,
        },
        { name: "Ed25519" },
        false,
        ["verify"],
      );
      keysByKid.set(jwk.kid, key);
    }
    if (keysByKid.size === 0) {
      throw new Error("JWKS document contained zero valid Ed25519 public keys");
    }
    return { fetchedAtMs: Date.now(), keysByKid };
  }

  private async loadKeySet(jwksUrl: string, forceRefresh = false): Promise<CachedKeySet> {
    if (!this.allowedJwksUrls.has(jwksUrl)) {
      throw new Error("Untrusted JWKS URL");
    }
    if (this.staticJwks) {
      if (this.staticCache) return this.staticCache;
      const imported = await this.importJwks(this.staticJwks);
      this.staticCache = imported;
      return imported;
    }
    const now = Date.now();
    const cached = this.cacheByUrl.get(jwksUrl);
    if (!forceRefresh && cached && now - cached.fetchedAtMs < this.jwksCacheTtlMs) {
      return cached;
    }
    let inflight = !forceRefresh ? this.inflightByUrl.get(jwksUrl) : undefined;
    if (!inflight) {
      let fetchTask: Promise<CachedKeySet> | undefined;
      fetchTask = (async () => {
        try {
          // 0.4.8: the keys are taken from the pinned URL itself, never from where a 3xx points. Up to 0.4.7 no
          // redirect mode was named, so fetch followed, and the keys of the host it reached were accepted.
          let res: Response;
          try {
            res = await this.rawFetch(jwksUrl, {
              method: "GET",
              headers: { Accept: "application/json" },
              redirect: "error",
              signal: AbortSignal.timeout(4000),
            });
          } catch (err) {
            // With "error", fetch rejects on a 3xx and does not say that this was why; its own error is the cause.
            throw new Error(
              "Failed to fetch Foundry JWKS: the request failed, or it was answered with a redirect (a redirect is never followed)",
              { cause: err },
            );
          }
          if (res.redirected) {
            // a rawFetch of the caller's own that followed anyway
            throw new Error("Failed to fetch Foundry JWKS: the request was redirected (a redirect is never followed)");
          }
          if (!res.ok) {
            throw new Error(`Failed to fetch Foundry JWKS (${res.status})`);
          }
          const json = (await res.json()) as FoundryJwksResponse;
          const imported = await this.importJwks(json);
          this.cacheByUrl.set(jwksUrl, imported);
          return imported;
        } finally {
          if (fetchTask && this.inflightByUrl.get(jwksUrl) === fetchTask) {
            this.inflightByUrl.delete(jwksUrl);
          }
        }
      })();
      this.inflightByUrl.set(jwksUrl, fetchTask);
      inflight = fetchTask;
    }
    return inflight;
  }

  /**
   * Verifies `CryptographicVerdictAttestation` over `muf-verdict-v1:${expectedDigestSha256}`.
   */
  public async verifyAttestation(
    attestation: CryptographicVerdictAttestation | undefined,
    expectedDigestSha256: string,
  ): Promise<boolean> {
    if (!attestation) return false;
    if (attestation.alg !== "EdDSA") return false;
    if (
      typeof attestation.digestSha256 !== "string" ||
      !/^[0-9a-f]{64}$/.test(attestation.digestSha256) ||
      attestation.digestSha256 !== expectedDigestSha256
    ) {
      return false;
    }
    // Pin jwksUrl to configured Foundry origin (or explicit trusted migration origins)
    if (!this.allowedJwksUrls.has(attestation.jwksUrl)) {
      return false;
    }

    let keySet = await this.loadKeySet(attestation.jwksUrl, false);
    let pubKey = keySet.keysByKid.get(attestation.kid);
    if (!pubKey && !this.staticJwks) {
      // Refresh once in case Foundry rotated its Ed25519 key
      keySet = await this.loadKeySet(attestation.jwksUrl, true);
      pubKey = keySet.keysByKid.get(attestation.kid);
    }
    if (!pubKey) return false;

    let sigBytes: Uint8Array;
    try {
      sigBytes = base64UrlToBytes(attestation.signatureBase64Url);
    } catch {
      return false;
    }
    if (sigBytes.byteLength !== 64) return false;

    const messageBytes = new TextEncoder().encode(`muf-verdict-v1:${expectedDigestSha256}`);
    return crypto.subtle.verify(
      { name: "Ed25519" },
      pubKey,
      sigBytes as Uint8Array<ArrayBuffer>,
      messageBytes as Uint8Array<ArrayBuffer>,
    );
  }

  /**
   * Recomputes `probeSha256` from the verdict fields and verifies Foundry's Ed25519 signature.
   * Defeats both network tampering and local cache mutation of `verdict`, `payTo`, `asset`, or `amountAtomic`.
   */
  public async verifyCounterpartyProbeResult(result: CounterpartyProbeResult): Promise<boolean> {
    if (!result || typeof result.probeSha256 !== "string") return false;

    // Standard probe digest shape in Foundry's `probeX402Counterparty`
    const { sha256: standardSha } = await canonicalHash({
      targetUrl: result.targetUrl,
      verdict: result.verdict,
      trustScore: result.trustScore,
      payTo: result.paymentTerms?.payTo ?? null,
      asset: result.paymentTerms?.asset ?? null,
      amountAtomic: result.paymentTerms?.amountAtomic ?? null,
      ledgerSnapshotSha256: result.historicalReputation?.ledgerProof?.snapshotSha256,
      probedAtUtc: result.probedAtUtc,
    });

    let digestMatches = standardSha === result.probeSha256;

    // Fallback shape when Foundry blocked an invalid/SSRF URL before probing
    if (!digestMatches && result.verdict === "DO_NOT_PAY" && result.httpStatus === null) {
      const { sha256: ssrfSha } = await canonicalHash({
        targetUrl: result.targetUrl,
        verdict: "DO_NOT_PAY",
        findings: result.findings,
      });
      digestMatches = ssrfSha === result.probeSha256;
    }

    if (!digestMatches) return false;
    return this.verifyAttestation(result.cryptographicAttestation, result.probeSha256);
  }

  /**
   * Recomputes `recommendationSha256` and verifies Foundry's Ed25519 signature on `/v1/x402/recommend`.
   */
  public async verifyRecommendationResult(result: RecommendX402Result): Promise<boolean> {
    if (!result || typeof result.recommendationSha256 !== "string") return false;
    const { sha256 } = await canonicalHash({
      need: result.need,
      picks: (result.picks ?? []).map((p) => ({
        url: p.url,
        priceUsd: p.priceUsd,
        trustScore: p.trustScore,
      })),
      snapshotSha256: result.ledgerProof?.snapshotSha256,
      evaluatedAtUtc: result.evaluatedAtUtc,
    });
    if (sha256 !== result.recommendationSha256) return false;
    return this.verifyAttestation(result.cryptographicAttestation, result.recommendationSha256);
  }

  /**
   * Recomputes `routePlanSha256`, verifies Foundry's outer Ed25519 signature on `/v1/x402/route-plan`,
   * AND verifies every embedded `counterpartyProbe` signature inside `executableRoutes`.
   */
  public async verifyRoutePlanResult(result: RoutePlanResult): Promise<boolean> {
    if (!result || typeof result.routePlanSha256 !== "string") return false;
    const routes = Array.isArray(result.executableRoutes) ? result.executableRoutes : [];
    const { sha256 } = await canonicalHash({
      need: result.need,
      primaryUrl: result.primaryUrl ?? null,
      executableRoutes: routes.map((r) => ({
        url: r.url,
        role: r.role,
        verdict: r.verdict,
        trustScore: r.trustScore,
        payTo: r.paymentTerms?.payTo ?? null,
        asset: r.paymentTerms?.asset ?? null,
        amountAtomic: r.paymentTerms?.amountAtomic ?? null,
      })),
      snapshotSha256: result.ledgerProof?.snapshotSha256,
      plannedAtUtc: result.plannedAtUtc,
    });
    if (sha256 !== result.routePlanSha256) return false;
    const outerOk = await this.verifyAttestation(
      result.cryptographicAttestation,
      result.routePlanSha256,
    );
    if (!outerOk) return false;

    for (const route of routes) {
      if (!route.counterpartyProbe) return false;
      const innerOk = await this.verifyCounterpartyProbeResult(route.counterpartyProbe);
      if (!innerOk) return false;
    }
    return true;
  }
}

export type { FoundryPublicJwk };
