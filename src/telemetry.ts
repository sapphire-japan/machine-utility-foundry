/**
 * Structured Telemetry Logger (Cloudflare Workers Observability).
 *
 * Note (Audit fix MEDIUM-2):
 *  In-isolate memory counters are ephemeral across Cloudflare's global V8 isolates
 *  and are therefore treated strictly as diagnostic/local telemetry, NOT authoritative
 *  accounting. Authoritative revenue & natural selection truth is computed directly
 *  from Base Mainnet on-chain USDC Transfer logs in `scripts/foundry-pulse.mjs`
 *  plus persistent Cloudflare Workers Observability structured logs.
 */

export type MeterOutcome =
  | "payment_required"
  | "paid_success"
  | "uncharged_zero_match"
  | "client_error"
  | "server_error";

export interface EndpointCounter {
  endpoint: string;
  unitPriceUsd: number;
  totalRequests: number;
  challenges402: number;
  paidSuccess200: number;
  clientErrors4xx: number;
  serverErrors5xx: number;
  lastCalledAtUtc: string | null;
}

const KNOWN_ENDPOINTS = [
  "/v1/x402/recommend",
  "/v1/x402/route-plan",
  "/v1/state/budget-guard",
  "/v1/oracle/x402-counterparty",
  "/v1/guard/evm-preflight",
  "/v1/attest/artifact",
  "/v1/attest/bundle",
  "/v1/diff/breaking-openapi",
] as const;

const KNOWN_DISCOVERY_SURFACES = [
  "/llms.txt",
  "/.well-known/mcp.json",
  "/.well-known/mcp/server-card.json",
  "/.well-known/x402",
  "/openapi.json",
  "/mcp",
  "/v1/x402/recommend-preview",
  "/v1/oracle/reputation-stats",
] as const;

const DISCOVERY_KV_KEY_PREFIX = "telemetry:discovery:daily:";
const MIN_DISCOVERY_FLUSH_INTERVAL_MS = 60_000;

export interface DiscoveryKvLike {
  get(key: string, type?: "text"): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

export function parseUsdPrice(priceStr: string): number {
  const cleaned = priceStr.replace(/[^0-9.]/g, "");
  const num = Number.parseFloat(cleaned);
  return Number.isFinite(num) ? num : 0;
}

export function classifyOutcome(status: number): MeterOutcome {
  if (status === 402) return "payment_required";
  if (status >= 200 && status < 300) return "paid_success";
  if (status >= 400 && status < 500) return "client_error";
  return "server_error";
}

export class StructuredTelemetryLogger {
  private readonly isolateStartedAtUtc = new Date().toISOString();
  private readonly counters = new Map<string, EndpointCounter>();
  private readonly discoveryHits = new Map<string, number>();
  private readonly pendingDiscoveryDeltas = new Map<string, number>();
  private lastDiscoveryFlushMs = 0;
  private discoveryFlushInFlight = false;

  constructor() {
    for (const ep of KNOWN_ENDPOINTS) {
      this.counters.set(ep, {
        endpoint: ep,
        unitPriceUsd: 0,
        totalRequests: 0,
        challenges402: 0,
        paidSuccess200: 0,
        clientErrors4xx: 0,
        serverErrors5xx: 0,
        lastCalledAtUtc: null,
      });
    }
    for (const s of KNOWN_DISCOVERY_SURFACES) {
      this.discoveryHits.set(s, 0);
    }
  }

  /**
   * Records a hit on a machine-readable discovery surface (`/llms.txt`, `/.well-known/mcp.json`, etc.)
   * and coalesces non-sampled daily totals into `REPUTATION_KV` (immune to `head_sampling_rate: 0.02`).
   */
  recordDiscoveryHit(
    surface: string,
    opts?: {
      kv?: DiscoveryKvLike;
      waitUntil?: (promise: Promise<unknown>) => void;
      forceFlush?: boolean;
    },
  ): void {
    this.discoveryHits.set(surface, (this.discoveryHits.get(surface) ?? 0) + 1);
    this.pendingDiscoveryDeltas.set(surface, (this.pendingDiscoveryDeltas.get(surface) ?? 0) + 1);

    if (!opts?.kv || this.discoveryFlushInFlight) return;
    const nowMs = Date.now();
    if (!opts.forceFlush && nowMs - this.lastDiscoveryFlushMs < MIN_DISCOVERY_FLUSH_INTERVAL_MS) {
      return;
    }
    this.lastDiscoveryFlushMs = nowMs;
    this.discoveryFlushInFlight = true;
    const flushTask = this.flushPendingDiscoveryHits(opts.kv).finally(() => {
      this.discoveryFlushInFlight = false;
    });
    if (opts.waitUntil) {
      try {
        opts.waitUntil(flushTask);
      } catch {
        // test environment without ExecutionContext
      }
    }
  }

  async flushPendingDiscoveryHits(kv: DiscoveryKvLike): Promise<void> {
    if (this.pendingDiscoveryDeltas.size === 0) return;
    const snapshotDeltas = new Map(this.pendingDiscoveryDeltas);
    this.pendingDiscoveryDeltas.clear();

    const dayIso = new Date().toISOString().slice(0, 10);
    const kvKey = `${DISCOVERY_KV_KEY_PREFIX}${dayIso}`;
    try {
      const existingRaw = await kv.get(kvKey, "text");
      const existing =
        existingRaw && existingRaw.startsWith("{")
          ? (JSON.parse(existingRaw) as {
              dayUtc?: string;
              updatedAtUtc?: string;
              surfaces?: Record<string, number>;
            })
          : {};
      const mergedSurfaces: Record<string, number> = { ...(existing.surfaces ?? {}) };
      for (const [surf, delta] of snapshotDeltas.entries()) {
        mergedSurfaces[surf] = (mergedSurfaces[surf] ?? 0) + delta;
      }
      await kv.put(
        kvKey,
        JSON.stringify({
          dayUtc: dayIso,
          updatedAtUtc: new Date().toISOString(),
          surfaces: mergedSurfaces,
        }),
        { expirationTtl: 86400 * 45 },
      );
    } catch {
      // Restore deltas on transient KV failure
      for (const [surf, delta] of snapshotDeltas.entries()) {
        this.pendingDiscoveryDeltas.set(surf, (this.pendingDiscoveryDeltas.get(surf) ?? 0) + delta);
      }
    }
  }

  async readDailyDiscoverySummary(
    kv?: DiscoveryKvLike,
    dayIso = new Date().toISOString().slice(0, 10),
  ): Promise<Record<string, number> | null> {
    if (!kv) return null;
    try {
      const raw = await kv.get(`${DISCOVERY_KV_KEY_PREFIX}${dayIso}`, "text");
      if (!raw) return {};
      const parsed = JSON.parse(raw) as { surfaces?: Record<string, number> };
      return parsed?.surfaces ?? {};
    } catch {
      return null;
    }
  }

  record(params: {
    endpoint: string;
    status: number;
    unitPriceUsd: number;
    latencyMs: number;
    userAgent?: string;
    x402Enabled: boolean;
    payer?: string | null;
  }): void {
    const now = new Date().toISOString();
    const rawOutcome = classifyOutcome(params.status);
    const outcome: MeterOutcome =
      rawOutcome === "paid_success" && params.x402Enabled && !params.payer
        ? "uncharged_zero_match"
        : rawOutcome;

    let bucket = this.counters.get(params.endpoint);
    if (!bucket) {
      bucket = {
        endpoint: params.endpoint,
        unitPriceUsd: params.unitPriceUsd,
        totalRequests: 0,
        challenges402: 0,
        paidSuccess200: 0,
        clientErrors4xx: 0,
        serverErrors5xx: 0,
        lastCalledAtUtc: null,
      };
      this.counters.set(params.endpoint, bucket);
    }

    bucket.unitPriceUsd = params.unitPriceUsd;
    bucket.totalRequests += 1;
    bucket.lastCalledAtUtc = now;
    if (outcome === "payment_required") bucket.challenges402 += 1;
    else if (outcome === "paid_success") bucket.paidSuccess200 += 1;
    else if (outcome === "client_error") bucket.clientErrors4xx += 1;
    else if (outcome === "server_error") bucket.serverErrors5xx += 1;

    // Economic/Log-Quota DoS shield: always emit 100% of verified paid settlements and 5xx errors,
    // while sampling noisy unpaid 402/4xx/zero-match scans at 2% (plus first hit per isolate/endpoint).
    const shouldEmitLog =
      outcome === "paid_success" ||
      outcome === "server_error" ||
      bucket.totalRequests === 1 ||
      bucket.totalRequests % 50 === 0;

    if (shouldEmitLog) {
      console.log(
        JSON.stringify({
          event: "foundry_meter",
          endpoint: params.endpoint,
          status: params.status,
          outcome,
          totalEndpointRequests: bucket.totalRequests,
          priceUsd: params.unitPriceUsd,
          x402Enabled: params.x402Enabled,
          payer: params.payer ?? null,
          latencyMs: params.latencyMs,
          userAgent: (params.userAgent ?? "").slice(0, 120),
          ts: now,
        }),
      );
    }
  }

  getIsolateDiagnosticSummary() {
    return {
      note: "Ephemeral per-isolate diagnostics + non-sampled daily discovery KV counters. Use Base Mainnet on-chain USDC logs (foundry-pulse.mjs) for authoritative external paid traction.",
      isolateStartedAtUtc: this.isolateStartedAtUtc,
      generatedAtUtc: new Date().toISOString(),
      discoverySurfacesIsolate: Object.fromEntries(this.discoveryHits.entries()),
      endpoints: Array.from(this.counters.values()),
    };
  }
}
