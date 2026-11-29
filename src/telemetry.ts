/**
 * Natural Selection Telemetry & Structured Metering Engine.
 *
 * Emits 1-line structured JSON events (`foundry_meter`) consumed automatically
 * by Cloudflare Workers Observability (free tier) and maintains an in-isolate
 * rolling summary exposed via owner-authenticated `GET /admin/metrics`.
 */

export type MeterOutcome =
  | "payment_required"
  | "paid_success"
  | "client_error"
  | "server_error";

export type NaturalSelectionSignal =
  | "SCALE_AND_SPAWN"
  | "OBSERVE_PRICE_OR_SCHEMA"
  | "OBSERVE_OR_PRUNE";

export interface EndpointCounter {
  endpoint: string;
  unitPriceUsd: number;
  totalRequests: number;
  challenges402: number;
  paidSuccess200: number;
  clientErrors4xx: number;
  serverErrors5xx: number;
  estimatedGrossUsd: number;
  lastCalledAtUtc: string | null;
}

export interface NaturalSelectionReport {
  startedAtUtc: string;
  generatedAtUtc: string;
  totalPaidCalls: number;
  totalEstimatedGrossUsd: number;
  endpoints: (EndpointCounter & {
    conversionRate: number;
    signal: NaturalSelectionSignal;
  })[];
}

const KNOWN_ENDPOINTS = [
  "/v1/validate/schema",
  "/v1/validate/cron",
  "/v1/validate/ledger",
  "/v1/allocate/proportional",
  "/v1/attest/artifact",
  "/v1/guard/policy",
  "/v1/diff/breaking-openapi",
  "/v1/solve/constraints",
  "/v1/solve/schedule-windows",
  "/v1/attest/bundle",
  "/v1/state/budget-guard",
] as const;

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

export function constantTimeEqual(a: string, b: string): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
  }
  return diff === 0;
}

export class NaturalSelectionMeter {
  private readonly startedAtUtc = new Date().toISOString();
  private readonly counters = new Map<string, EndpointCounter>();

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
        estimatedGrossUsd: 0,
        lastCalledAtUtc: null,
      });
    }
  }

  record(params: {
    endpoint: string;
    status: number;
    unitPriceUsd: number;
    latencyMs: number;
    userAgent?: string;
    x402Enabled: boolean;
  }): void {
    const now = new Date().toISOString();
    const outcome = classifyOutcome(params.status);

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
        estimatedGrossUsd: 0,
        lastCalledAtUtc: null,
      };
      this.counters.set(params.endpoint, bucket);
    }

    bucket.unitPriceUsd = params.unitPriceUsd;
    bucket.totalRequests += 1;
    bucket.lastCalledAtUtc = now;

    if (outcome === "payment_required") {
      bucket.challenges402 += 1;
    } else if (outcome === "paid_success") {
      bucket.paidSuccess200 += 1;
      if (params.x402Enabled) {
        bucket.estimatedGrossUsd = Number(
          (bucket.estimatedGrossUsd + params.unitPriceUsd).toFixed(6),
        );
      }
    } else if (outcome === "client_error") {
      bucket.clientErrors4xx += 1;
    } else {
      bucket.serverErrors5xx += 1;
    }

    // Structured JSON event for Cloudflare Workers Observability aggregation
    console.log(
      JSON.stringify({
        event: "foundry_meter",
        endpoint: params.endpoint,
        status: params.status,
        outcome,
        priceUsd: params.unitPriceUsd,
        x402Enabled: params.x402Enabled,
        latencyMs: params.latencyMs,
        userAgent: (params.userAgent ?? "").slice(0, 120),
        ts: now,
      }),
    );
  }

  getReport(): NaturalSelectionReport {
    let totalPaidCalls = 0;
    let totalEstimatedGrossUsd = 0;

    const endpoints = Array.from(this.counters.values()).map((c) => {
      totalPaidCalls += c.paidSuccess200;
      totalEstimatedGrossUsd += c.estimatedGrossUsd;

      const demandBase = c.challenges402 + c.paidSuccess200;
      const conversionRate =
        demandBase > 0 ? Number((c.paidSuccess200 / demandBase).toFixed(4)) : 0;

      let signal: NaturalSelectionSignal = "OBSERVE_OR_PRUNE";
      if (c.paidSuccess200 > 0) {
        signal = "SCALE_AND_SPAWN";
      } else if (c.challenges402 > 0) {
        signal = "OBSERVE_PRICE_OR_SCHEMA";
      }

      return {
        ...c,
        conversionRate,
        signal,
      };
    });

    return {
      startedAtUtc: this.startedAtUtc,
      generatedAtUtc: new Date().toISOString(),
      totalPaidCalls,
      totalEstimatedGrossUsd: Number(totalEstimatedGrossUsd.toFixed(6)),
      endpoints,
    };
  }
}
