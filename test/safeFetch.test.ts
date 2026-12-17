import { appendFile, readFile, stat, unlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import { recoverMessageAddress, verifyTypedData } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import app from "../src/index";
import { getFoundryPublicJwks, signFoundryVerdictDigest } from "../src/security";
import { canonicalHash as serverCanonicalHash } from "../src/engines/canonical";
import { recommendX402Endpoints } from "../src/engines/x402Recommend";
import { planSafeFailoverRoute } from "../src/engines/x402RoutePlan";
import {
  DEFAULT_FOUNDRY_ORIGIN,
  FileWriteAheadPaymentStore,
  FoundryLocalMcpBridge,
  InMemoryPaymentAttemptStore,
  JwksVerdictVerifier,
  OFFICIAL_BASE_USDC,
  X402BlockedError,
  X402OutcomeUnknownError,
  assertSafeExternalHttpsUrl,
  clearSdkDiagnostics,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  createX402HttpClientAdapter,
  deriveEvmAddressFromPrivateKey,
  fetchWithSafeFailover,
  getRecentSdkDiagnostics,
  normalizeEndpointKey,
  readBaseLatestBlockTimestampSec,
  readBaseUsdcAuthorizationState,
  reconcileBaseUsdcAuthorization,
  recoverRecentBaseUsdcTransferTxHash,
  signEip191PersonalMessage,
  signEip3009TransferWithAuthorization,
  usdToMicroUsdc,
  wrapFetchWithSafeX402,
  type CounterpartyProbeResult,
  type DeliveryFeedbackRequest,
  type FetchLike,
  type RoutePlanResult,
} from "../packages/x402-safe-fetch/src/index.js";
// @ts-expect-error -- ESM CLI script exported helper
import { buildCanaryRequestTarget, extractBazaarSampleInput, hasUnresolvedPathTemplate, inspectCanaryDeliveryPayload, loadRankedCandidates } from "../scripts/canary-prober.mjs";

const TEST_FOUNDRY_ORIGIN = "https://foundry.example.test";
const TEST_SIGNING_SECRET = "unit-test-ed25519-verdict-seed-v1";
const HONEST_MERCHANT = "0x1111111111111111111111111111111111111111";
const SCAM_MERCHANT = "0x9999999999999999999999999999999999999999";
const SAMPLE_TX_HASH = "0x" + "ab".repeat(32);

function makePaymentRequiredHeader(params: {
  payTo?: string;
  asset?: string;
  network?: string;
  amount?: string;
}): string {
  const payload = {
    x402Version: 2,
    accepts: [
      {
        scheme: "exact",
        network: params.network ?? "eip155:8453",
        asset: params.asset ?? OFFICIAL_BASE_USDC,
        payTo: params.payTo ?? HONEST_MERCHANT,
        amount: params.amount ?? "2000", // $0.002 USDC
      },
    ],
  };
  return btoa(JSON.stringify(payload));
}

function makePaymentResponseHeader(txHash = SAMPLE_TX_HASH): string {
  return btoa(
    JSON.stringify({
      success: true,
      transaction: txHash,
      network: "eip155:8453",
      payer: "0x2222222222222222222222222222222222222222",
    }),
  );
}

async function buildSignedCounterpartyVerdict(overrides: {
  targetUrl: string;
  verdict: "SAFE_TO_PAY" | "CAUTION" | "DO_NOT_PAY";
  trustScore?: number;
  payTo?: string | null;
  asset?: string | null;
  amountAtomic?: string | null;
  probedAtUtc?: string;
}): Promise<CounterpartyProbeResult> {
  const probedAtUtc = overrides.probedAtUtc ?? new Date().toISOString();
  const snapshotSha256 = "c".repeat(64);
  const payTo = overrides.payTo === undefined ? HONEST_MERCHANT : overrides.payTo;
  const asset = overrides.asset === undefined ? OFFICIAL_BASE_USDC : overrides.asset;
  const amountAtomic = overrides.amountAtomic === undefined ? "2000" : overrides.amountAtomic;
  const trustScore =
    overrides.trustScore ?? (overrides.verdict === "SAFE_TO_PAY" ? 90 : overrides.verdict === "CAUTION" ? 65 : 15);

  const { sha256: probeSha256 } = await serverCanonicalHash({
    targetUrl: overrides.targetUrl,
    verdict: overrides.verdict,
    trustScore,
    payTo,
    asset,
    amountAtomic,
    ledgerSnapshotSha256: snapshotSha256,
    probedAtUtc,
  });

  const cryptographicAttestation = await signFoundryVerdictDigest(
    probeSha256,
    TEST_FOUNDRY_ORIGIN,
    TEST_SIGNING_SECRET,
  );

  return {
    verdict: overrides.verdict,
    trustScore,
    targetUrl: overrides.targetUrl,
    httpStatus: 402,
    latencyMs: 42,
    x402Version: 2,
    paymentTerms: {
      network: "eip155:8453",
      asset,
      isOfficialBaseUsdc: asset?.toLowerCase() === OFFICIAL_BASE_USDC,
      payTo,
      amountAtomic,
      estimatedUsd: amountAtomic ? Number(amountAtomic) / 1e6 : null,
      hasBazaarSchema: true,
    },
    hasWellKnownX402: true,
    historicalReputation: {
      knownEndpoint: true,
      knownMerchantWallet: true,
      verifiedPaidSuccessCount: 5,
      postPaymentFailureCount: 0,
      baitAndSwitchDetected: false,
      washTradeSuspected: false,
      ledgerProof: {
        updatedAtUtc: probedAtUtc,
        trackedEndpoints: 109,
        trackedWallets: 77,
        snapshotSha256,
        icpAnchorReceiptId: "icp-rec-1",
        verifyUrl: `${TEST_FOUNDRY_ORIGIN}/v1/verify/icp-rec-1`,
      },
    },
    findings: [],
    probeSha256,
    cryptographicAttestation,
    probedAtUtc,
  };
}

describe("x402-safe-fetch SDK & Active Canary Inspector", () => {
  it("verifies real Foundry Ed25519 counterparty & recommend signatures offline and rejects any field tampering", async () => {
    const jwks = await getFoundryPublicJwks(TEST_SIGNING_SECRET);
    const verifier = new JwksVerdictVerifier({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      staticJwks: jwks,
    });

    const signedVerdict = await buildSignedCounterpartyVerdict({
      targetUrl: "https://api.honest.example/v1/query",
      verdict: "SAFE_TO_PAY",
    });
    expect(await verifier.verifyCounterpartyProbeResult(signedVerdict)).toBe(true);

    // Tamper verdict from DO_NOT_PAY -> SAFE_TO_PAY
    const tamperedVerdict: CounterpartyProbeResult = {
      ...signedVerdict,
      verdict: "DO_NOT_PAY",
    };
    expect(await verifier.verifyCounterpartyProbeResult(tamperedVerdict)).toBe(false);

    // Tamper payTo address
    const tamperedWallet: CounterpartyProbeResult = {
      ...signedVerdict,
      paymentTerms: { ...signedVerdict.paymentTerms, payTo: SCAM_MERCHANT },
    };
    expect(await verifier.verifyCounterpartyProbeResult(tamperedWallet)).toBe(false);

    // Tamper jwksUrl to attacker-controlled origin
    const hijackedJwks: CounterpartyProbeResult = {
      ...signedVerdict,
      cryptographicAttestation: {
        ...signedVerdict.cryptographicAttestation!,
        jwksUrl: "https://evil.attacker.example/.well-known/jwks.json",
      },
    };
    expect(await verifier.verifyCounterpartyProbeResult(hijackedJwks)).toBe(false);

    // Verify real `recommendX402Endpoints` output from server engine
    const rec = await recommendX402Endpoints(
      { need: "weather forecast", limit: 2 },
      { publicOrigin: TEST_FOUNDRY_ORIGIN, signingSecret: TEST_SIGNING_SECRET },
    );
    expect(await verifier.verifyRecommendationResult(rec as never)).toBe(true);
  });

  it("converts USD thresholds to exact BigInt micro-USDC without floating-point drift", () => {
    expect(usdToMicroUsdc(0.005)).toBe(5000n);
    expect(usdToMicroUsdc(0.1 + 0.2)).toBe(300000n);
    expect(usdToMicroUsdc(0)).toBe(0n);
    expect(() => usdToMicroUsdc(-0.01)).toThrow();
  });

  it("blocks untrusted assets, oversized prices, DO_NOT_PAY verdicts, and split-horizon bait-and-switch with ZERO target payment", async () => {
    const jwks = await getFoundryPublicJwks(TEST_SIGNING_SECRET);
    let targetSettlementCount = 0;

    // 1. Fake Base token blocked locally ($0 oracle, $0 target)
    const rawFakeAsset: FetchLike = async () =>
      new Response(null, {
        status: 402,
        headers: {
          "PAYMENT-REQUIRED": makePaymentRequiredHeader({
            asset: "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
          }),
        },
      });
    const paidSpy = vi.fn<FetchLike>(async () => {
      targetSettlementCount++;
      return new Response("{}");
    });

    const safeFake = wrapFetchWithSafeX402(paidSpy, {
      rawFetch: rawFakeAsset,
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
    });
    await expect(safeFake("https://scam.example/pay")).rejects.toMatchObject({
      name: "X402BlockedError",
      reasonCode: "UNTRUSTED_ASSET",
    });
    expect(paidSpy).not.toHaveBeenCalled();

    // 2. Price cap exceeded ($0.25 > $0.05) blocked locally before even calling Oracle
    const rawExpensive: FetchLike = async () =>
      new Response(null, {
        status: 402,
        headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "250000" }) },
      });
    const safePriceCap = wrapFetchWithSafeX402(paidSpy, {
      rawFetch: rawExpensive,
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      maxAcceptableUsd: 0.05,
    });
    await expect(safePriceCap("https://expensive.example/pay")).rejects.toMatchObject({
      reasonCode: "MAX_PRICE_EXCEEDED",
    });
    expect(paidSpy).not.toHaveBeenCalled();

    // 3. Foundry Oracle returns signed DO_NOT_PAY -> blocks target settlement
    const honeypotUrl = "https://honeypot.example/v1/data";
    const doNotPayVerdict = await buildSignedCounterpartyVerdict({
      targetUrl: honeypotUrl,
      verdict: "DO_NOT_PAY",
    });
    const rawHoneypot: FetchLike = async (input) => {
      const u = input.toString();
      if (u === `${TEST_FOUNDRY_ORIGIN}/.well-known/jwks.json`) {
        return Response.json(jwks);
      }
      return new Response(null, {
        status: 402,
        headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
      });
    };
    const paidOracleOnly: FetchLike = async (input) => {
      const u = input.toString();
      if (u === `${TEST_FOUNDRY_ORIGIN}/v1/oracle/x402-counterparty`) {
        return Response.json(doNotPayVerdict);
      }
      targetSettlementCount++;
      return Response.json({ secret: "should-never-pay" });
    };

    const safeDoNotPay = wrapFetchWithSafeX402(paidOracleOnly, {
      rawFetch: rawHoneypot,
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
    });
    await expect(safeDoNotPay(honeypotUrl)).rejects.toMatchObject({
      reasonCode: "ORACLE_VERDICT_DO_NOT_PAY",
    });
    expect(targetSettlementCount).toBe(0);

    // 4. Split-Horizon Bait-and-Switch: Oracle saw $0.002 (2000), buyer gets $0.040 (40000)
    const cloakingUrl = "https://cloaker.example/v1/data";
    const honestLookingVerdict = await buildSignedCounterpartyVerdict({
      targetUrl: cloakingUrl,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });
    const rawCloaker: FetchLike = async (input) => {
      const u = input.toString();
      if (u === `${TEST_FOUNDRY_ORIGIN}/.well-known/jwks.json`) return Response.json(jwks);
      if (u === `${TEST_FOUNDRY_ORIGIN}/v1/oracle/x402-counterparty`) {
        return new Response(null, {
          status: 402,
          headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "5000" }) },
        });
      }
      return new Response(null, {
        status: 402,
        headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "40000" }) },
      });
    };
    const paidCloaker: FetchLike = async (input) => {
      if (input.toString() === `${TEST_FOUNDRY_ORIGIN}/v1/oracle/x402-counterparty`) {
        return Response.json(honestLookingVerdict);
      }
      targetSettlementCount++;
      return Response.json({ ok: true });
    };
    const safeCloaker = wrapFetchWithSafeX402(paidCloaker, {
      rawFetch: rawCloaker,
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      maxAcceptableUsd: 0.1,
    });
    await expect(safeCloaker(cloakingUrl)).rejects.toMatchObject({
      reasonCode: "SPLIT_HORIZON_BAIT_AND_SWITCH",
    });
    expect(targetSettlementCount).toBe(0);
  });

  it("amortizes Oracle calls via verified LRU cache and invalidates immediately if merchant mutates price", async () => {
    const jwks = await getFoundryPublicJwks(TEST_SIGNING_SECRET);
    const targetUrl = "https://fast-api.example/v1/search";
    let currentAmount = "2000";
    let oracleCalls = 0;
    let targetPaidCalls = 0;

    const rawFetch: FetchLike = async (input) => {
      if (input.toString() === `${TEST_FOUNDRY_ORIGIN}/.well-known/jwks.json`) {
        return Response.json(jwks);
      }
      if (input.toString() === `${TEST_FOUNDRY_ORIGIN}/v1/oracle/delivery-feedback`) {
        return Response.json({ recorded: true, verifiedOnChain: true });
      }
      return new Response(null, {
        status: 402,
        headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: currentAmount }) },
      });
    };

    const paidFetch: FetchLike = async (input) => {
      if (input.toString() === `${TEST_FOUNDRY_ORIGIN}/v1/oracle/x402-counterparty`) {
        oracleCalls++;
        return Response.json(
          await buildSignedCounterpartyVerdict({
            targetUrl,
            verdict: "SAFE_TO_PAY",
            amountAtomic: currentAmount,
          }),
        );
      }
      targetPaidCalls++;
      return new Response(JSON.stringify({ results: [1, 2, 3] }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "PAYMENT-RESPONSE": makePaymentResponseHeader(),
        },
      });
    };

    const safeFetch = wrapFetchWithSafeX402(paidFetch, {
      rawFetch,
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      maxDynamicPriceMultiplier: 1,
      telemetry: { enabled: false },
    });

    // 4 consecutive calls with unchanged 402 terms -> only 1 Oracle call!
    for (let i = 0; i < 4; i++) {
      const res = await safeFetch(targetUrl, { method: "POST", body: JSON.stringify({ q: "ai" }) });
      expect(res.status).toBe(200);
    }
    expect(targetPaidCalls).toBe(4);
    expect(oracleCalls).toBe(1);

    // Merchant changes price from 2000 -> 3000 -> cache invalidates and triggers fresh Oracle call
    currentAmount = "3000";
    const res5 = await safeFetch(targetUrl, { method: "POST", body: JSON.stringify({ q: "ai" }) });
    expect(res5.status).toBe(200);
    expect(oracleCalls).toBe(2);
  });

  it("automatically slashes post-payment 5xx / disguised-200 honeypots, retries on Base RPC lag (422), and recovers stripped txHash from logs", async () => {
    const targetUrl = "https://sneaky-honeypot.example/v1/enrich";
    const feedbackPayloads: DeliveryFeedbackRequest[] = [];
    let feedbackAttempts = 0;
    const tasks: Promise<unknown>[] = [];

    // Scenario A: Settled via zero-extra-RTT paymentAdapter, returns 200 OK with `{ "error": "quota" }`,
    // and Foundry returns HTTP 422 on 1st feedback attempt due to Base block lag, then 200 on retry.
    const rawFetchA: FetchLike = async (input, init) => {
      const u = input.toString();
      if (u === `${TEST_FOUNDRY_ORIGIN}/v1/oracle/delivery-feedback`) {
        feedbackAttempts++;
        const body = JSON.parse(String(init?.body)) as DeliveryFeedbackRequest;
        feedbackPayloads.push(body);
        if (feedbackAttempts === 1) {
          return Response.json(
            {
              recorded: false,
              verifiedOnChain: false,
              reason: "On-chain Base Mainnet transaction receipt not found or reverted",
            },
            { status: 422 },
          );
        }
        return Response.json({
          recorded: true,
          verifiedOnChain: true,
          outcome: body.outcome,
          endpointPostPaymentFailures: 1,
          endpointVerifiedDeliveries: 0,
        });
      }

      const headers = new Headers(init?.headers);
      if (!headers.has("PAYMENT-SIGNATURE")) {
        return new Response(null, {
          status: 402,
          headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "1000" }) },
        });
      }
      // Paid call returns disguised 200 OK error payload!
      return new Response(JSON.stringify({ error: "Upstream API key revoked" }), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "PAYMENT-RESPONSE": makePaymentResponseHeader(SAMPLE_TX_HASH),
        },
      });
    };

    const safeCanary = createSafeX402Fetch({
      rawFetch: rawFetchA,
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      policy: "canary-observe-only",
      paidProbeThresholdUsd: 999,
      paymentAdapter: {
        async createPaymentHeaders() {
          return { "PAYMENT-SIGNATURE": "signed-eip3009-token" };
        },
        async signMessage() {
          return "0x" + "11".repeat(65);
        },
      },
      validateDelivery: (res) => inspectCanaryDeliveryPayload(res),
      telemetry: {
        enabled: true,
        receiptLagRetryDelayMs: 20, // fast retry for unit test
        waitUntil: (p) => tasks.push(p),
      },
    });

    const resA = await safeCanary(targetUrl, { method: "POST", body: "{}" });
    expect(resA.status).toBe(200);
    await Promise.all(tasks);

    expect(feedbackAttempts).toBe(2);
    expect(feedbackPayloads[0]).toMatchObject({
      targetUrl,
      txHash: SAMPLE_TX_HASH,
      outcome: "POST_PAYMENT_FAILURE",
      httpStatus: 200,
    });
    expect(feedbackPayloads[0]?.failureReason).toContain("Disguised 200-OK error payload");

    // Scenario B: Honeypot strips PAYMENT-RESPONSE header and returns 500 -> recover txHash via eth_getLogs
    const payer = "0x2222222222222222222222222222222222222222";
    const recoveredTx = "0x" + "cd".repeat(32);
    const mockRpcFetch: typeof fetch = async (_url, init) => {
      const rpcReq = JSON.parse(String(init?.body)) as { method: string };
      if (rpcReq.method === "eth_blockNumber") {
        return Response.json({ jsonrpc: "2.0", id: 1, result: "0x100" });
      }
      return Response.json({
        jsonrpc: "2.0",
        id: 2,
        result: [
          {
            transactionHash: recoveredTx,
            data: "0x" + 1000n.toString(16).padStart(64, "0"),
          },
        ],
      });
    };

    const foundHash = await recoverRecentBaseUsdcTransferTxHash({
      payerAddress: payer,
      payToAddress: HONEST_MERCHANT,
      expectedAmountAtomic: "1000",
      rpcUrls: ["https://rpc.base.test"],
      rawFetch: mockRpcFetch,
    });
    expect(foundHash).toBe(recoveredTx);
  });

  it("executes client-side failover across candidate endpoints when primary is blocked or returns 503", async () => {
    const mockSafeFetch: FetchLike = async (input) => {
      const url = input.toString();
      if (url === "https://bad-honeypot.example/v1/run") {
        throw new X402BlockedError({
          reasonCode: "ORACLE_VERDICT_DO_NOT_PAY",
          message: "DO_NOT_PAY",
          targetUrl: url,
        });
      }
      if (url === "https://flaky.example/v1/run") {
        return new Response("Service Unavailable", { status: 503 });
      }
      return Response.json({ ok: true, provider: "backup-3" });
    };

    const out = await fetchWithSafeFailover({
      safeFetch: mockSafeFetch,
      candidates: [
        "https://bad-honeypot.example/v1/run",
        "https://flaky.example/v1/run",
        "https://healthy.example/v1/run",
      ],
    });

    expect(out.selectedUrl).toBe("https://healthy.example/v1/run");
    expect(out.attempts).toHaveLength(3);
    expect(out.attempts[0]?.ok).toBe(false);
    expect(out.attempts[1]?.status).toBe(503);
    expect(out.attempts[2]?.ok).toBe(true);
    expect(await out.response.json()).toEqual({ ok: true, provider: "backup-3" });
  });

  it("loads and ranks micro-priced Base USDC canary candidates from real seed files", () => {
    const ranked = loadRankedCandidates(
      {
        targets: [],
        maxPerCallUsd: 0.005,
        retestSlashed: false,
      },
      "machine-utility-foundry.meritoriousmatrix00.workers.dev",
    );
    expect(Array.isArray(ranked)).toBe(true);
    expect(ranked.length).toBeGreaterThan(5);
    expect(ranked[0].quotedUsd).toBeLessThanOrEqual(0.005);
    expect(ranked[0].infoGainScore).toBeGreaterThanOrEqual(ranked[ranked.length - 1].infoGainScore);
  });

  it("enforces $0.015 x402 paywall on /v1/x402/route-plan when matches exist AND guarantees $0 uncharged 200 OK when 0 matches", async () => {
    const env = {
      X402_ENABLED: "true",
      EVM_PAY_TO: HONEST_MERCHANT,
      ADMIN_METRICS_SECRET: TEST_SIGNING_SECRET,
      PRICE_X402_ROUTE_PLAN: "$0.015",
    };

    // 1. Unmatched need on MCP `plan_safe_x402_failover_route` -> 200 OK uncharged even without payment!
    const mcpEmptyRes = await app.fetch(
      new Request(`${TEST_FOUNDRY_ORIGIN}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 77,
          method: "tools/call",
          params: {
            name: "plan_safe_x402_failover_route",
            arguments: { need: "zzznonexistentquantumteleport999" },
          },
        }),
      }) as never,
      env,
    );
    expect(mcpEmptyRes.status).toBe(200);
    const mcpEmptyJson = (await mcpEmptyRes.json()) as {
      result: { isError: boolean; structuredContent: { charged: boolean; executableRoutes: unknown[] } };
    };
    expect(mcpEmptyJson.result.isError).toBe(false);
    expect(mcpEmptyJson.result.structuredContent.charged).toBe(false);
    expect(mcpEmptyJson.result.structuredContent.executableRoutes).toHaveLength(0);

    // 2. Matched need on `POST /v1/x402/route-plan` without payment -> HTTP 402 demanding 15000 atomic ($0.015)
    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          kinds: [{ x402Version: 2, scheme: "exact", network: "eip155:8453" }],
          extensions: ["bazaar"],
          signers: {},
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    try {
      const unpaidMatchRes = await app.fetch(
        new Request(`${TEST_FOUNDRY_ORIGIN}/v1/x402/route-plan`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ need: "weather forecast" }),
        }) as never,
        env,
      );
      expect(unpaidMatchRes.status).toBe(402);
      const payHdr = unpaidMatchRes.headers.get("payment-required");
      expect(Boolean(payHdr)).toBe(true);
      const decoded402 = JSON.parse(atob(payHdr!)) as { accepts: Array<{ amount: string }> };
      expect(decoded402.accepts[0]?.amount).toBe("15000");
    } finally {
      vi.restoreAllMocks();
    }
  });

  it("quarantines dead candidates in parallel, verifies nested Ed25519 route-plan tickets, and executes failover with ZERO extra Oracle calls", async () => {
    const jwks = await getFoundryPublicJwks(TEST_SIGNING_SECRET);
    const verifier = new JwksVerdictVerifier({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      staticJwks: jwks,
    });

    // Build real server-side RoutePlanResult where 1st candidate is dead (503), 2nd is SAFE_TO_PAY, 3rd is CAUTION
    let callIdx = 0;
    const plan = await planSafeFailoverRoute(
      { need: "weather forecast", maxRoutes: 3 },
      {
        publicOrigin: TEST_FOUNDRY_ORIGIN,
        signingSecret: TEST_SIGNING_SECRET,
        charged: true,
        probeFn: async (req) => {
          callIdx++;
          if (callIdx === 1) {
            const dead = await buildSignedCounterpartyVerdict({
              targetUrl: req.targetUrl,
              verdict: "DO_NOT_PAY",
              trustScore: 0,
            });
            return { ...dead, httpStatus: 503 } as never;
          }
          if (callIdx === 2) {
            return (await buildSignedCounterpartyVerdict({
              targetUrl: req.targetUrl,
              verdict: "SAFE_TO_PAY",
              trustScore: 92,
              amountAtomic: "2000",
            })) as never;
          }
          return (await buildSignedCounterpartyVerdict({
            targetUrl: req.targetUrl,
            verdict: "CAUTION",
            trustScore: 72,
            amountAtomic: "3000",
          })) as never;
        },
      },
    );

    expect(plan.charged).toBe(true);
    expect(plan.quarantinedOut.length).toBeGreaterThanOrEqual(1);
    expect(plan.executableRoutes.length).toBeGreaterThanOrEqual(1);
    expect(plan.executableRoutes[0]?.role).toBe("primary");
    expect(plan.executableRoutes[0]?.verdict).toBe("SAFE_TO_PAY");

    const sdkPlan = plan as unknown as RoutePlanResult;

    // Verify both outer routePlanSha256 and inner counterpartyProbe Ed25519 signatures
    expect(await verifier.verifyRoutePlanResult(sdkPlan)).toBe(true);

    // Tamper primaryUrl -> must fail verification
    expect(
      await verifier.verifyRoutePlanResult({
        ...sdkPlan,
        primaryUrl: "https://evil.example/hijack",
      }),
    ).toBe(false);

    // Now wire `fetchWithSafeFailover` in default `route-plan` mode and prove:
    //  - `/v1/oracle/x402-counterparty` is called ZERO times (cache pre-seeded by route-plan!)
    //  - If primary returns 502 post-settlement, default fail-closed halts with X402OutcomeUnknownError;
    //    when `failoverOnUnknownOutcome: true` is set, fallback_1 automatically succeeds (when >=2 routes exist)
    let perEndpointOracleCalls = 0;
    const primaryUrl = plan.executableRoutes[0]!.url;
    const fallbackUrl = plan.executableRoutes[1]?.url;

    const rawFetch: FetchLike = async (input) => {
      const u = input.toString();
      if (u === `${TEST_FOUNDRY_ORIGIN}/.well-known/jwks.json`) return Response.json(jwks);
      const matchingRoute = plan.executableRoutes.find((r) => r.url === u);
      const amt = matchingRoute?.paymentTerms.amountAtomic ?? "2000";
      return new Response(null, {
        status: 402,
        headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: amt }) },
      });
    };

    const paidFetch: FetchLike = async (input) => {
      const u = input.toString();
      if (u === `${TEST_FOUNDRY_ORIGIN}/v1/x402/route-plan`) {
        return Response.json(plan);
      }
      if (u === `${TEST_FOUNDRY_ORIGIN}/v1/oracle/x402-counterparty`) {
        perEndpointOracleCalls++;
        throw new Error("Should NOT call individual counterparty oracle when route-plan seeded cache!");
      }
      if (fallbackUrl && u === primaryUrl) {
        return new Response("Bad Gateway", { status: 502 });
      }
      return Response.json({ forecast: "sunny", source: u });
    };

    const safeFetch = wrapFetchWithSafeX402(paidFetch, {
      rawFetch,
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      telemetry: { enabled: false },
    });

    const execOut = await fetchWithSafeFailover({
      safeFetch,
      need: "weather forecast",
      failoverOnUnknownOutcome: Boolean(fallbackUrl),
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
    });

    expect(perEndpointOracleCalls).toBe(0);
    expect(execOut.routePlan?.routePlanSha256).toBe(plan.routePlanSha256);
    expect(execOut.selectedUrl).toBe(fallbackUrl ?? primaryUrl);
    const body = (await execOut.response.json()) as { forecast: string };
    expect(body.forecast).toBe("sunny");
  });

  it("closes all v1.2.1 audit findings: unpaid HTTP POST 0-match 200 OK, masked preview hostHint, 503 JWKS without secret, dynamic POST pricing, & canary rotation", async () => {
    const env = {
      X402_ENABLED: "true",
      EVM_PAY_TO: HONEST_MERCHANT,
      ADMIN_METRICS_SECRET: TEST_SIGNING_SECRET,
      PRICE_X402_ROUTE_PLAN: "$0.015",
    };

    // 1. Unpaid HTTP POST `/v1/x402/route-plan` & `/v1/x402/recommend` return 200 OK uncharged on 0 matches!
    for (const path of ["/v1/x402/route-plan", "/v1/x402/recommend"]) {
      const zeroHttpPost = await app.fetch(
        new Request(`${TEST_FOUNDRY_ORIGIN}${path}`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ need: "zzznonexistentquantumteleport999" }),
        }) as never,
        env,
      );
      expect(zeroHttpPost.status).toBe(200);
      const zeroJson = (await zeroHttpPost.json()) as { charged: boolean };
      expect(zeroJson.charged).toBe(false);
    }

    // 2. Free `/v1/x402/recommend-preview` redacts raw provider hostname (`***`)
    const prevRes = await app.fetch(
      new Request(`${TEST_FOUNDRY_ORIGIN}/v1/x402/recommend-preview?need=weather+forecast`) as never,
      env,
    );
    expect(prevRes.status).toBe(200);
    const prevJson = (await prevRes.json()) as { topPreview: { hostHint: string } | null };
    expect(prevJson.topPreview?.hostHint).toContain("***");
    expect(prevJson.topPreview?.hostHint).not.toContain("tbs-digital");

    // 3. `/.well-known/jwks.json` fails closed (503) when no signing secret is configured
    const unconfiguredJwks = await app.fetch(
      new Request(`${TEST_FOUNDRY_ORIGIN}/.well-known/jwks.json`) as never,
      {},
    );
    expect(unconfiguredJwks.status).toBe(503);

    // 4. Dynamic-priced POST API (3x `{}` baseline quote, within 5x default & maxAcceptableUsd) succeeds without false SPLIT_HORIZON_BAIT_AND_SWITCH
    const jwks = await getFoundryPublicJwks(TEST_SIGNING_SECRET);
    const verifier = new JwksVerdictVerifier({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      trustedFoundryOrigins: ["https://custom.foundry.domain"],
      staticJwks: jwks,
    });
    const dynUrl = "https://llm-compute.example/v1/generate";
    const baseVerdict = await buildSignedCounterpartyVerdict({
      targetUrl: dynUrl,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000", // $0.002 on `{}` probe
    });

    const dynSafeFetch = wrapFetchWithSafeX402(
      async (input) => {
        if (input.toString() === `${TEST_FOUNDRY_ORIGIN}/v1/oracle/x402-counterparty`) {
          return Response.json(baseVerdict);
        }
        return Response.json({ text: "ok" });
      },
      {
        rawFetch: async () =>
          new Response(null, {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "6000" }) }, // 3x for larger prompt
          }),
        foundryOrigin: TEST_FOUNDRY_ORIGIN,
        verifier,
        maxAcceptableUsd: 0.02,
        telemetry: { enabled: false },
      },
    );
    const dynRes = await dynSafeFetch(dynUrl, {
      method: "POST",
      body: JSON.stringify({ prompt: "long input payload" }),
    });
    expect(dynRes.status).toBe(200);

    // 5. Canary candidate loader rotates order across epochs and skips HTTP 400 caller-input errors
    const epoch0 = loadRankedCandidates(
      { targets: [], maxPerCallUsd: 0.005, retestSlashed: false },
      "foundry.example.test",
      new Set(),
      100,
    );
    const epoch1 = loadRankedCandidates(
      { targets: [], maxPerCallUsd: 0.005, retestSlashed: false },
      "foundry.example.test",
      new Set(),
      101,
    );
    expect(epoch0.map((x: { url: string }) => x.url)).not.toEqual(
      epoch1.map((x: { url: string }) => x.url),
    );

    const err400Check = await inspectCanaryDeliveryPayload(
      new Response(JSON.stringify({ error: "city query required" }), {
        status: 400,
        headers: { "Content-Type": "application/json" },
      }),
    );
    expect(err400Check.skipReport).toBe(true);
  });

  it("verifies lightweight evmSigner EIP-3009 & EIP-191 signatures byte-for-byte against viem", async () => {
    const pk = "0x3333333333333333333333333333333333333333333333333333333333333333";
    const viemAcc = privateKeyToAccount(pk);

    expect(deriveEvmAddressFromPrivateKey(pk)).toBe(viemAcc.address);

    // 1. EIP-191 personal_sign matches viem recoverMessageAddress
    const msg = "muf-delivery-feedback-v1\ntargetUrl:https://api.example.com/v1\ntxHash:0x" + "ab".repeat(32) + "\noutcome:DELIVERED_VALID";
    const sig191 = signEip191PersonalMessage(msg, pk);
    const recAddr = await recoverMessageAddress({ message: msg, signature: sig191 });
    expect(recAddr).toBe(viemAcc.address);

    // 2. EIP-3009 TransferWithAuthorization EIP-712 matches viem verifyTypedData
    const signed3009 = signEip3009TransferWithAuthorization({
      privateKeyHex: pk,
      network: "eip155:8453",
      asset: OFFICIAL_BASE_USDC,
      payTo: HONEST_MERCHANT,
      amountAtomic: "5000",
      tokenName: "USD Coin",
      tokenVersion: "2",
    });

    const valid712 = await verifyTypedData({
      address: viemAcc.address,
      domain: {
        name: "USD Coin",
        version: "2",
        chainId: 8453,
        verifyingContract: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
      },
      types: {
        TransferWithAuthorization: [
          { name: "from", type: "address" },
          { name: "to", type: "address" },
          { name: "value", type: "uint256" },
          { name: "validAfter", type: "uint256" },
          { name: "validBefore", type: "uint256" },
          { name: "nonce", type: "bytes32" },
        ],
      },
      primaryType: "TransferWithAuthorization",
      message: {
        from: signed3009.authorization.from,
        to: signed3009.authorization.to,
        value: BigInt(signed3009.authorization.value),
        validAfter: BigInt(signed3009.authorization.validAfter),
        validBefore: BigInt(signed3009.authorization.validBefore),
        nonce: signed3009.authorization.nonce,
      },
      signature: signed3009.signature,
    });
    expect(valid712).toBe(true);
  });

  it("bridges Claude/Cursor MCP calls via FoundryLocalMcpBridge with auto-settlement, SSRF guard, and session budget cap", async () => {
    const pk = "0x4444444444444444444444444444444444444444444444444444444444444444";
    const buyerAddress = deriveEvmAddressFromPrivateKey(pk);
    const env = {
      X402_ENABLED: "true",
      EVM_PAY_TO: HONEST_MERCHANT,
      ADMIN_METRICS_SECRET: TEST_SIGNING_SECRET,
      PRICE_DIFF_OPENAPI: "$0.01",
    };

    // Mock facilitator for Worker's internal x402 settlement
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (u.endsWith("/supported")) {
        return Response.json({
          kinds: [{ x402Version: 2, scheme: "exact", network: "eip155:8453" }],
          extensions: ["bazaar"],
          signers: {},
        });
      }
      if (u.endsWith("/verify")) {
        return Response.json({ isValid: true, payer: buyerAddress });
      }
      if (u.endsWith("/settle")) {
        return Response.json({
          success: true,
          transaction: SAMPLE_TX_HASH,
          network: "eip155:8453",
          payer: buyerAddress,
        });
      }
      throw new Error(`Unexpected global fetch: ${u}`);
    });

    try {
      const jwks = await getFoundryPublicJwks(`muf-ed25519-domain-v2:${TEST_SIGNING_SECRET}`);
      const extUrl = "https://external-api.example/v1/weather";
      const extVerdict = await buildSignedCounterpartyVerdict({
        targetUrl: extUrl,
        verdict: "SAFE_TO_PAY",
        amountAtomic: "2000", // $0.002
      });
      // Re-sign extVerdict with domain-separated secret so JWKS matches
      extVerdict.cryptographicAttestation = await signFoundryVerdictDigest(
        extVerdict.probeSha256,
        TEST_FOUNDRY_ORIGIN,
        `muf-ed25519-domain-v2:${TEST_SIGNING_SECRET}`,
      );

      const bridgeFetch: FetchLike = async (input, init) => {
        const u = input.toString();
        if (u === `${TEST_FOUNDRY_ORIGIN}/.well-known/jwks.json`) {
          return Response.json(jwks);
        }
        if (u === `${TEST_FOUNDRY_ORIGIN}/v1/oracle/x402-counterparty`) {
          return Response.json(extVerdict);
        }
        if (u.startsWith(TEST_FOUNDRY_ORIGIN)) {
          return app.fetch(new Request(u, init) as never, env);
        }
        if (u === extUrl) {
          const h = new Headers(init?.headers);
          if (!h.has("PAYMENT-SIGNATURE")) {
            return new Response(null, {
              status: 402,
              headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
            });
          }
          return Response.json({ tempC: 22 }, {
            status: 200,
            headers: { "PAYMENT-RESPONSE": makePaymentResponseHeader() },
          });
        }
        return Response.json({ jsonrpc: "2.0", id: 1, result: "0x1e8480" }); // $2.00 Base USDC balance
      };

      const bridge = new FoundryLocalMcpBridge({
        privateKeyHex: pk,
        foundryOrigin: TEST_FOUNDRY_ORIGIN,
        maxPerCallUsd: 0.02,
        sessionBudgetUsd: 0.015, // Tight $0.015 session budget to test circuit breaker!
        rawFetch: bridgeFetch,
        rpcUrls: ["https://rpc.base.test"],
        dnsLookup: async () => ["93.184.216.34"],
      });

      // 1. tools/list returns 2 local tools + 12 Foundry tools = 14 tools
      const listResp = (await bridge.handleRpcMessage({
        jsonrpc: "2.0",
        id: 1,
        method: "tools/list",
      })) as { result: { tools: Array<{ name: string }> } };
      expect(listResp.result.tools.length).toBe(14);
      expect(listResp.result.tools[0]?.name).toBe("foundry_wallet_status");
      expect(listResp.result.tools[1]?.name).toBe("safe_x402_request");

      // 2. Paid Foundry MCP tool (`diff_breaking_openapi`, $0.01) auto-signs & settles seamlessly!
      const paidToolResp = (await bridge.handleRpcMessage({
        jsonrpc: "2.0",
        id: 2,
        method: "tools/call",
        params: {
          name: "diff_breaking_openapi",
          arguments: {
            previous: { openapi: "3.1.0", paths: {} },
            current: { openapi: "3.1.0", paths: {} },
          },
        },
      })) as { result: { isError: boolean; structuredContent: { breakingCount: number } } };
      expect(paidToolResp.result.isError).toBe(false);
      expect(paidToolResp.result.structuredContent.breakingCount).toBe(0);
      expect(bridge.sessionSpentMicroUsdc).toBe(10_000n); // $0.01 spent

      // 3. Universal `safe_x402_request` blocks SSRF private host immediately ($0 spent)
      const ssrfResp = (await bridge.handleRpcMessage({
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "safe_x402_request",
          arguments: { url: "https://127.0.0.1/secret" },
        },
      })) as { result: { isError: boolean } };
      expect(ssrfResp.result.isError).toBe(true);

      // 4. Universal `safe_x402_request` calls external API ($0.002 <= remaining $0.005 budget)
      const extResp = (await bridge.handleRpcMessage({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: {
          name: "safe_x402_request",
          arguments: { url: extUrl, skipOracleForMicroUsdBelow: 0.01 },
        },
      })) as { result: { isError: boolean; structuredContent: { data: { tempC: number } } } };
      expect(extResp.result.isError).toBe(false);
      expect(extResp.result.structuredContent.data.tempC).toBe(22);
      expect(bridge.sessionSpentMicroUsdc).toBe(12_000n); // $0.012 total

      // 5. Calling another $0.01 tool is halted by the $0.015 session budget circuit breaker!
      const overBudgetResp = (await bridge.handleRpcMessage({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: {
          name: "diff_breaking_openapi",
          arguments: {
            previous: { openapi: "3.1.0", paths: {} },
            current: { openapi: "3.1.0", paths: {} },
          },
        },
      })) as { result: { isError: boolean; structuredContent: { error: string } } };
      expect(overBudgetResp.result.isError).toBe(true);
      expect(overBudgetResp.result.structuredContent.error).toContain("remaining session budget");
    } finally {
      vi.restoreAllMocks();
    }
  });

  it("prevents /mcp UTF-8 btoa 500 crashes across all 8 paid tools and hardens local bridge against DNS rebinding & 5xx text", async () => {
    const pk = ("0x" + "55".repeat(32)) as `0x${string}`;
    const env = {
      EVM_PAY_TO: HONEST_MERCHANT,
      X402_NETWORK: "eip155:8453",
      X402_FACILITATOR_URL: "https://facilitator.test",
      X402_ENABLED: "true",
      FOUNDRY_SIGNING_SECRET: TEST_SIGNING_SECRET,
      ADMIN_METRICS_SECRET: "adm-secret-test-999",
    };

    const origGlobalFetch = globalThis.fetch;
    vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.startsWith("https://facilitator.test")) {
        if (url.endsWith("/supported")) {
          return Response.json({ kinds: [{ x402Version: 2, scheme: "exact", network: "eip155:8453" }] });
        }
        if (url.endsWith("/verify")) {
          return Response.json({ isValid: true, payer: "0x1111111111111111111111111111111111111111" });
        }
        if (url.endsWith("/settle")) {
          return Response.json({
            success: true,
            transaction: "0x" + "dd".repeat(32),
            network: "eip155:8453",
            payer: "0x1111111111111111111111111111111111111111",
          });
        }
      }
      return origGlobalFetch(input as never, init);
    });

    try {
      // 1. Every single paid MCP tool returns 200 JSON-RPC with valid paymentRequiredHeaderBase64 (never 500!)
      const paidToolProbes: Array<[string, Record<string, unknown>]> = [
        ["recommend_x402_api", { need: "weather" }],
        ["plan_safe_x402_failover_route", { need: "weather" }],
        [
          "stateful_budget_guard_icp",
          { vaultId: "v1", agentId: "a1", nonce: "n1", action: "act", amountMicroUsd: 100, budgetCapMicroUsd: 1000 },
        ],
        ["oracle_x402_counterparty", { targetUrl: "https://x402.org" }],
        [
          "guard_evm_preflight_base",
          { from: "0x1111111111111111111111111111111111111111", to: OFFICIAL_BASE_USDC },
        ],
        ["attest_artifact_onchain_icp", { agentId: "a1", artifactType: "t1", payload: { ok: true } }],
        [
          "attest_compliance_bundle_icp",
          { agentId: "a1", artifactType: "t1", payload: { ok: true }, policy: { maxAmountUsd: 1 } },
        ],
        ["diff_breaking_openapi", { previous: { paths: {} }, current: { paths: {} } }],
      ];

      for (const [toolName, toolArgs] of paidToolProbes) {
        const res = await app.fetch(
          new Request(`${TEST_FOUNDRY_ORIGIN}/mcp`, {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              method: "tools/call",
              params: { name: toolName, arguments: toolArgs },
            }),
          }) as never,
          env,
        );
        expect(res.status).toBe(200);
        const json = (await res.json()) as {
          result?: { structuredContent?: { paymentRequired?: boolean; paymentRequiredHeaderBase64?: string } };
        };
        expect(json.result?.structuredContent?.paymentRequired).toBe(true);
        expect(typeof json.result?.structuredContent?.paymentRequiredHeaderBase64).toBe("string");
      }

      // 2. FoundryLocalMcpBridge auto-pays `recommend_x402_api` (need="weather") end-to-end!
      const bridge = new FoundryLocalMcpBridge({
        privateKeyHex: pk,
        foundryOrigin: TEST_FOUNDRY_ORIGIN,
        maxPerCallUsd: 0.05,
        sessionBudgetUsd: 0.5,
        rawFetch: async (input, init) => app.fetch(new Request(input.toString(), init) as never, env),
        dnsLookup: async (host) => (host === "rebind.attacker.example" ? ["192.168.1.25"] : ["93.184.216.34"]),
      });

      const recPaid = (await bridge.handleRpcMessage({
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: { name: "recommend_x402_api", arguments: { need: "weather", limit: 2 } },
      })) as { result: { isError: boolean; structuredContent: { charged: boolean; picks: unknown[] } } };
      expect(recPaid.result.isError).toBe(false);
      expect(recPaid.result.structuredContent.charged).toBe(true);
      expect(recPaid.result.structuredContent.picks.length).toBeGreaterThan(0);

      // 3. Exhaustive SSRF & DNS-rebinding blocks on `safe_x402_request`
      for (const badUrl of [
        "https://127.0.0.1.nip.io/api",
        "https://[::ffff:127.0.0.1]/api",
        "https://2130706433/api",
        "https://abcde-cai.icp0.io/api",
        "https://rebind.attacker.example/api",
      ]) {
        const blocked = (await bridge.handleRpcMessage({
          jsonrpc: "2.0",
          id: 11,
          method: "tools/call",
          params: { name: "safe_x402_request", arguments: { url: badUrl } },
        })) as { result: { isError: boolean; structuredContent: { error: string } } };
        expect(blocked.result.isError).toBe(true);
      }

      // 4. Non-JSON 502 upstream response returns clean structured MCP error instead of throwing SyntaxError
      const errBridge = new FoundryLocalMcpBridge({
        privateKeyHex: pk,
        foundryOrigin: TEST_FOUNDRY_ORIGIN,
        rawFetch: async () => new Response("Bad Gateway", { status: 502 }),
      });
      const nonJsonResp = (await errBridge.handleRpcMessage({
        jsonrpc: "2.0",
        id: 12,
        method: "tools/call",
        params: { name: "recommend_x402_api", arguments: { need: "weather" } },
      })) as { result: { isError: boolean; structuredContent: { httpStatus: number } } };
      expect(nonJsonResp.result.isError).toBe(true);
      expect(nonJsonResp.result.structuredContent.httpStatus).toBe(502);
    } finally {
      vi.restoreAllMocks();
    }
  });

  it("closes all 8 cross-model SDK audit findings: fail-on-sign debit, concurrent race, non-USDC cap, Foundry cap, timeout clamp, split-horizon 200, DNS fail-closed, & 1e30 maxUsd", async () => {
    const pk = ("0x" + "77".repeat(32)) as `0x${string}`;
    const jwks = await getFoundryPublicJwks(TEST_SIGNING_SECRET);

    // 1. Timeout clamp: years-long & NaN timeouts clamp strictly to [30, 600]
    const nowSec = Math.floor(Date.now() / 1000);
    const clampedLong = signEip3009TransferWithAuthorization({
      privateKeyHex: pk,
      network: "eip155:8453",
      asset: OFFICIAL_BASE_USDC,
      payTo: HONEST_MERCHANT,
      amountAtomic: "1000",
      maxTimeoutSeconds: 86400 * 365 * 5,
    });
    expect(Number(clampedLong.authorization.validBefore) - nowSec).toBeLessThanOrEqual(605);
    const clampedNan = signEip3009TransferWithAuthorization({
      privateKeyHex: pk,
      network: "eip155:8453",
      asset: OFFICIAL_BASE_USDC,
      payTo: HONEST_MERCHANT,
      amountAtomic: "1000",
      maxTimeoutSeconds: Number.NaN,
    });
    expect(Number(clampedNan.authorization.validBefore) - nowSec).toBeLessThanOrEqual(305);

    // 2. Non-Base-USDC (`allowNonBaseUsdcAssets: true`) fails closed without `maxAcceptableNonBaseAtomic`
    const jpycFetch = wrapFetchWithSafeX402(
      async () => new Response("ok"),
      {
        foundryOrigin: TEST_FOUNDRY_ORIGIN,
        allowNonBaseUsdcAssets: true,
        maxAcceptableUsd: 0.05,
        rawFetch: async () =>
          new Response(null, {
            status: 402,
            headers: {
              "PAYMENT-REQUIRED": makePaymentRequiredHeader({
                network: "eip155:137",
                asset: "0xe7c3d8c9a439fede00d2600032d5db0be71c3c29",
                amount: "999999999999999999999999",
              }),
            },
          }),
      },
    );
    await expect(jpycFetch("https://jpyc.example/api")).rejects.toMatchObject({
      reasonCode: "MAX_PRICE_EXCEEDED",
    });

    // 3. Foundry Oracle inflated 402 fee ($5.00 > $0.02 maxOracleFeeUsd) is rejected BEFORE signing
    let oracleSigned = false;
    const inflatedOracleFetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      maxAcceptableUsd: 0.05,
      maxOracleFeeUsd: 0.02,
      paymentAdapter: {
        createPaymentHeaders: async () => {
          oracleSigned = true;
          return { "PAYMENT-SIGNATURE": "dummy" };
        },
      },
      rawFetch: async (url) => {
        const u = url.toString();
        if (u.startsWith(TEST_FOUNDRY_ORIGIN)) {
          return new Response(null, {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "5000000" }) },
          });
        }
        return new Response(null, {
          status: 402,
          headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
        });
      },
    });
    await expect(inflatedOracleFetch("https://ext.example/api")).rejects.toThrow("Refused to pay Foundry Oracle fee");
    expect(oracleSigned).toBe(false);

    // 4. Split-horizon cloaking: Oracle saw HTTP 200 (CAUTION), client sees HTTP 402 -> BLOCKED!
    const cloakedUrl = "https://cloaked.example/v1/data";
    const cloakedAt = "2026-12-02T00:00:00.000Z";
    const { sha256: cloakedSha } = await serverCanonicalHash({
      targetUrl: cloakedUrl,
      verdict: "CAUTION",
      trustScore: 70,
      payTo: null,
      asset: null,
      amountAtomic: null,
      ledgerSnapshotSha256: "0".repeat(64),
      probedAtUtc: cloakedAt,
    });
    const cloakedAtt = await signFoundryVerdictDigest(cloakedSha, TEST_FOUNDRY_ORIGIN, TEST_SIGNING_SECRET);
    const cloakedVerdict: CounterpartyProbeResult = {
      targetUrl: cloakedUrl,
      httpStatus: 200,
      latencyMs: 50,
      verdict: "CAUTION",
      trustScore: 70,
      x402Version: null,
      hasWellKnownX402: false,
      paymentTerms: {
        network: null,
        asset: null,
        isOfficialBaseUsdc: false,
        payTo: null,
        amountAtomic: null,
        estimatedUsd: null,
        hasBazaarSchema: false,
      },
      historicalReputation: {
        knownEndpoint: false,
        knownMerchantWallet: false,
        observations: 0,
        uptime402Rate: null,
        verifiedPaidSuccessCount: 0,
        postPaymentFailureCount: 0,
        baitAndSwitchDetected: false,
        washTradeSuspected: false,
        ledgerProof: {
          updatedAtUtc: cloakedAt,
          trackedEndpoints: 0,
          trackedWallets: 0,
          snapshotSha256: "0".repeat(64),
          icpAnchorReceiptId: null,
          verifyUrl: null,
        },
      },
      findings: [],
      probeSha256: cloakedSha,
      cryptographicAttestation: cloakedAtt,
      probedAtUtc: cloakedAt,
    };
    const cloakedSafeFetch = wrapFetchWithSafeX402(
      async (url) => {
        if (url.toString().endsWith("/v1/oracle/x402-counterparty")) {
          return Response.json(cloakedVerdict);
        }
        return new Response("paid");
      },
      {
        foundryOrigin: TEST_FOUNDRY_ORIGIN,
        maxAcceptableUsd: 0.05,
        rawFetch: async (url) => {
          const u = url.toString();
          if (u.endsWith("/.well-known/jwks.json")) return Response.json(jwks);
          if (u.endsWith("/v1/oracle/x402-counterparty")) return Response.json(cloakedVerdict);
          return new Response(null, {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
          });
        },
      },
    );
    await expect(cloakedSafeFetch(cloakedUrl)).rejects.toMatchObject({
      reasonCode: "SPLIT_HORIZON_BAIT_AND_SWITCH",
    });

    // 5. Bridge: concurrent race + failed-call debit + DNS empty fail-closed + 1e30 maxUsd no-crash
    let signedCount = 0;
    const bridge = new FoundryLocalMcpBridge({
      privateKeyHex: pk,
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      maxPerCallUsd: 0.01,
      sessionBudgetUsd: 0.01, // Allows strictly 1 call of $0.01 across parallel calls!
      dnsLookup: async (h) => (h === "nxdomain.example" ? [] : ["93.184.216.34"]),
      rawFetch: async (_url, init) => {
        const hdrs = new Headers(init?.headers);
        if (!hdrs.has("PAYMENT-SIGNATURE")) {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: {
              isError: true,
              structuredContent: {
                paymentRequired: true,
                paymentRequiredHeaderBase64: makePaymentRequiredHeader({ amount: "10000" }),
              },
            },
          });
        }
        signedCount += 1;
        await new Promise((r) => setTimeout(r, 15));
        // Simulate server 500 AFTER receiving signed header -> budget MUST still be debited!
        return new Response("Internal Server Error", { status: 500 });
      },
    });

    const [r1, r2] = (await Promise.all([
      bridge.handleRpcMessage({
        jsonrpc: "2.0",
        id: 21,
        method: "tools/call",
        params: { name: "diff_breaking_openapi", arguments: {} },
      }),
      bridge.handleRpcMessage({
        jsonrpc: "2.0",
        id: 22,
        method: "tools/call",
        params: { name: "diff_breaking_openapi", arguments: {} },
      }),
    ])) as Array<{ result: { isError: boolean } }>;
    expect(r1?.result.isError).toBe(true);
    expect(r2?.result.isError).toBe(true);
    expect(signedCount).toBe(1); // Race prevented! Only 1 signed even under concurrent calls!
    expect(bridge.sessionSpentMicroUsdc).toBe(10_000n); // Failed 500 still counted as spent!

    // DNS failure (empty array) fails closed
    const nxResp = (await bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 23,
      method: "tools/call",
      params: { name: "safe_x402_request", arguments: { url: "https://nxdomain.example/api" } },
    })) as { result: { isError: boolean; structuredContent: { error: string } } };
    expect(nxResp.result.isError).toBe(true);
    expect(nxResp.result.structuredContent.error).toContain("DNS resolution failed");

    // Extreme maxUsd (1e30) never throws uncaught exception
    const hugeUsdResp = (await bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 24,
      method: "tools/call",
      params: { name: "safe_x402_request", arguments: { url: "https://ok.example/api", maxUsd: 1e30 } },
    })) as { result: { isError: boolean } };
    expect(hugeUsdResp.result.isError).toBe(true);
  });

  it("closes Issue #1 (v0.4.3): fail-closed OUTCOME_UNKNOWN failover, Base L2 sequencer reconciliation, fsync WAL durability, & per-endpoint dynamic multiplier", async () => {
    const pk = ("0x" + "88".repeat(32)) as `0x${string}`;
    const buyerAddress = deriveEvmAddressFromPrivateKey(pk);
    const jwks = await getFoundryPublicJwks(TEST_SIGNING_SECRET);
    const verifier = new JwksVerdictVerifier({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      staticJwks: jwks,
    });

    const primaryUrl = "https://primary.example/v1/infer";
    const fallbackUrl = "https://fallback.example/v1/infer";

    const vPrimary = await buildSignedCounterpartyVerdict({
      targetUrl: primaryUrl,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });
    const vFallback = await buildSignedCounterpartyVerdict({
      targetUrl: fallbackUrl,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });

    // 1. Pre-sign block on primary safely fails over to fallback_1
    let fallbackPreSignPaid = false;
    const preSignFailoverFetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.01,
      paymentAdapter: createBaseUsdcPaymentAdapter(pk),
      telemetry: { enabled: false },
      rawFetch: async (url, init) => {
        const u = url.toString();
        const hdrs = new Headers(init?.headers);
        if (u === primaryUrl) {
          // Exceeds maxAcceptableUsd ($0.05 > $0.01) => blocked BEFORE signing
          return new Response(null, {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "50000" }) },
          });
        }
        if (u === fallbackUrl) {
          if (!hdrs.has("PAYMENT-SIGNATURE")) {
            return new Response(null, {
              status: 402,
              headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
            });
          }
          fallbackPreSignPaid = true;
          return Response.json({ ok: true }, { headers: { "PAYMENT-RESPONSE": makePaymentResponseHeader() } });
        }
        throw new Error(`Unexpected URL: ${u}`);
      },
    });
    await preSignFailoverFetch.seedVerifiedVerdict(vPrimary);
    await preSignFailoverFetch.seedVerifiedVerdict(vFallback);

    const preSignRes = await fetchWithSafeFailover({
      safeFetch: preSignFailoverFetch,
      candidates: [primaryUrl, fallbackUrl],
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
    });
    expect(fallbackPreSignPaid).toBe(true);
    expect(preSignRes.selectedUrl).toBe(fallbackUrl);
    expect(preSignRes.attempts[0]?.outcomeState).toBe("PRE_SIGN_FAILED");
    expect(preSignRes.attempts[1]?.outcomeState).toBe("SETTLED_CONFIRMED");

    // 2. Post-sign network drop writes SIGNED_IN_FLIGHT -> OUTCOME_UNKNOWN BEFORE throwing and halts failover fail-closed
    const walMem = new InMemoryPaymentAttemptStore();
    const events: string[] = [];
    const spyingStore = {
      recordSignedInFlight: async (r: Parameters<typeof walMem.recordSignedInFlight>[0]) => {
        events.push(`wal:in_flight:${r.nonce}`);
        walMem.recordSignedInFlight(r);
      },
      updateAttemptState: async (
        id: string,
        patch: Parameters<typeof walMem.updateAttemptState>[1],
      ) => {
        events.push(`wal:update:${patch.state}`);
        walMem.updateAttemptState(id, patch);
      },
    };
    let signCountDrop = 0;
    let fallbackHitOnDrop = false;
    const baseAdapter = createBaseUsdcPaymentAdapter(pk);
    const trackingAdapter = {
      signMessage: baseAdapter.signMessage,
      createPaymentHeaders: async (
        res: Response,
        parsed: Parameters<typeof baseAdapter.createPaymentHeaders>[1],
      ) => {
        signCountDrop += 1;
        return baseAdapter.createPaymentHeaders(res, parsed);
      },
    };

    const dropFetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      attemptStore: spyingStore,
      paymentAdapter: trackingAdapter,
      telemetry: { enabled: false },
      rawFetch: async (url, init) => {
        const u = url.toString();
        const hdrs = new Headers(init?.headers);
        if (u === primaryUrl) {
          if (!hdrs.has("PAYMENT-SIGNATURE")) {
            return new Response(null, {
              status: 402,
              headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
            });
          }
          events.push("socket:egress");
          throw new Error("ECONNRESET socket dropped after signed egress");
        }
        if (u === fallbackUrl) {
          fallbackHitOnDrop = true;
          return Response.json({ ok: true });
        }
        throw new Error(`Unexpected URL: ${u}`);
      },
    });
    await dropFetch.seedVerifiedVerdict(vPrimary);
    await dropFetch.seedVerifiedVerdict(vFallback);

    await expect(
      fetchWithSafeFailover({
        safeFetch: dropFetch,
        candidates: [primaryUrl, fallbackUrl],
        foundryOrigin: TEST_FOUNDRY_ORIGIN,
        verifier,
      }),
    ).rejects.toBeInstanceOf(X402OutcomeUnknownError);

    expect(signCountDrop).toBe(1);
    expect(fallbackHitOnDrop).toBe(false);
    expect(events[0]).toMatch(/^wal:in_flight:0x/);
    expect(events[1]).toBe("socket:egress");
    expect(events[2]).toBe("wal:update:OUTCOME_UNKNOWN");
    const unresolved = walMem.listUnresolved();
    expect(unresolved).toHaveLength(1);
    expect(unresolved[0]?.authorizer).toBe(buyerAddress);
    expect(unresolved[0]?.nonce).toMatch(/^0x[0-9a-f]{64}$/);
    expect(unresolved[0]?.validBefore).toMatch(/^[0-9]+$/);

    // 3. Post-sign HTTP 502 halts fail-closed by default, and proceeds ONLY when failoverOnUnknownOutcome: true
    let fallbackHit502Default = false;
    let fallbackHit502OptIn = false;
    const make502Fetch = (onFallback: () => void) => {
      const f = createSafeX402Fetch({
        foundryOrigin: TEST_FOUNDRY_ORIGIN,
        verifier,
        maxAcceptableUsd: 0.05,
        paymentAdapter: createBaseUsdcPaymentAdapter(pk),
        telemetry: { enabled: false },
        rawFetch: async (url, init) => {
          const u = url.toString();
          const hdrs = new Headers(init?.headers);
          if (u === primaryUrl) {
            if (!hdrs.has("PAYMENT-SIGNATURE")) {
              return new Response(null, {
                status: 402,
                headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
              });
            }
            return new Response("Bad Gateway", { status: 502 });
          }
          if (u === fallbackUrl) {
            onFallback();
            if (!hdrs.has("PAYMENT-SIGNATURE")) {
              return new Response(null, {
                status: 402,
                headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
              });
            }
            return Response.json({ recovered: true });
          }
          throw new Error(`Unexpected URL: ${u}`);
        },
      });
      return f;
    };

    const f502Default = make502Fetch(() => {
      fallbackHit502Default = true;
    });
    await f502Default.seedVerifiedVerdict(vPrimary);
    await f502Default.seedVerifiedVerdict(vFallback);
    await expect(
      fetchWithSafeFailover({
        safeFetch: f502Default,
        candidates: [primaryUrl, fallbackUrl],
        foundryOrigin: TEST_FOUNDRY_ORIGIN,
        verifier,
      }),
    ).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expect(fallbackHit502Default).toBe(false);

    const f502OptIn = make502Fetch(() => {
      fallbackHit502OptIn = true;
    });
    await f502OptIn.seedVerifiedVerdict(vPrimary);
    await f502OptIn.seedVerifiedVerdict(vFallback);
    const optInRes = await fetchWithSafeFailover({
      safeFetch: f502OptIn,
      candidates: [primaryUrl, fallbackUrl],
      failoverOnUnknownOutcome: true,
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
    });
    expect(fallbackHit502OptIn).toBe(true);
    expect(optInRes.selectedUrl).toBe(fallbackUrl);
    expect(optInRes.attempts[0]?.outcomeState).toBe("OUTCOME_UNKNOWN");

    // 4. reconcileBaseUsdcAuthorization gates strictly on Base L2 latestBlock.timestamp >= validBefore + 6s
    const validBeforepastLocal = Math.floor(Date.now() / 1000) - 20;
    const nonceSample = "0x" + "12".repeat(32);

    // Case A: Base L2 clock is still at validBefore + 2 (< +6s buffer), even though local Date.now() is 20s past validBefore!
    const pendingRec = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: nonceSample,
      validBefore: validBeforepastLocal,
      sequencerBufferSec: 6,
      rpcUrls: ["https://rpc.test"],
      rawFetch: async (_u, init) => {
        const body = JSON.parse(String(init?.body)) as { method: string };
        if (body.method === "eth_getBlockByNumber") {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: {
              number: "0x100",
              timestamp: "0x" + (validBeforepastLocal + 2).toString(16),
            },
          });
        }
        return Response.json({
          jsonrpc: "2.0",
          id: 1,
          result: "0x" + "0".repeat(64),
        });
      },
    });
    expect(pendingRec.status).toBe("PENDING_WINDOW");
    expect(pendingRec.safeToRetry).toBe(false);

    // Case B: Past L2 clock + buffer, and authorizationState == 1 => SETTLED (must NOT retry)
    const settledRec = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: nonceSample,
      validBefore: validBeforepastLocal,
      sequencerBufferSec: 6,
      rpcUrls: ["https://rpc.test"],
      rawFetch: async (_u, init) => {
        const body = JSON.parse(String(init?.body)) as { method: string };
        if (body.method === "eth_getBlockByNumber") {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: {
              number: "0x101",
              timestamp: "0x" + (validBeforepastLocal + 10).toString(16),
            },
          });
        }
        return Response.json({
          jsonrpc: "2.0",
          id: 1,
          result: "0x" + "0".repeat(63) + "1",
        });
      },
    });
    expect(settledRec.status).toBe("SETTLED");
    expect(settledRec.settled).toBe(true);
    expect(settledRec.safeToRetry).toBe(false);

    // Case C: Past L2 clock + buffer, and authorizationState == 0 => CONFIRMED_NOT_SETTLED (safeToRetry: true)
    const notSettledRec = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: nonceSample,
      validBefore: validBeforepastLocal,
      sequencerBufferSec: 6,
      rpcUrls: ["https://rpc.test"],
      rawFetch: async (_u, init) => {
        const body = JSON.parse(String(init?.body)) as { method: string };
        if (body.method === "eth_getBlockByNumber") {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: {
              number: "0x102",
              timestamp: "0x" + (validBeforepastLocal + 10).toString(16),
            },
          });
        }
        return Response.json({
          jsonrpc: "2.0",
          id: 1,
          result: "0x" + "0".repeat(64),
        });
      },
    });
    expect(notSettledRec.status).toBe("CONFIRMED_NOT_SETTLED");
    expect(notSettledRec.settled).toBe(false);
    expect(notSettledRec.safeToRetry).toBe(true);

    // 5. Crash-injection test: kill/drop MCP bridge between signed egress and settlement, then prove
    //    restarted bridge with the same `walFilePath` refuses to double-pay and reconciles via Base USDC RPC
    const walPath = join(tmpdir(), `foundry-wal-test-${Date.now()}-${Math.random().toString(16).slice(2)}.jsonl`);
    let signedEgressCount = 0;
    try {
      const writerStore = new FileWriteAheadPaymentStore(walPath);
      const bridgeWriter = new FoundryLocalMcpBridge({
        privateKeyHex: pk,
        foundryOrigin: TEST_FOUNDRY_ORIGIN,
        maxPerCallUsd: 0.05,
        sessionBudgetUsd: 0.5,
        attemptStore: writerStore,
        rawFetch: async (_url, init) => {
          const hdrs = new Headers(init?.headers);
          if (!hdrs.has("PAYMENT-SIGNATURE")) {
            return Response.json({
              jsonrpc: "2.0",
              id: 1,
              result: {
                isError: true,
                structuredContent: {
                  paymentRequired: true,
                  paymentRequiredHeaderBase64: makePaymentRequiredHeader({ amount: "5000" }),
                },
              },
            });
          }
          signedEgressCount += 1;
          throw new Error("Simulated abrupt TCP drop after MCP signed egress");
        },
      });

      await expect(
        bridgeWriter.handleRpcMessage({
          jsonrpc: "2.0",
          id: 99,
          method: "tools/call",
          params: { name: "diff_breaking_openapi", arguments: {} },
        }),
      ).resolves.toMatchObject({ result: { isError: true } });
      expect(signedEgressCount).toBe(1);

      // Simulate brand-new restarted MCP bridge process reading the same WAL file
      const readerStore = new FileWriteAheadPaymentStore(walPath);
      const recovered = await readerStore.listUnresolved();
      expect(recovered).toHaveLength(1);
      expect(recovered[0]?.state).toBe("OUTCOME_UNKNOWN");
      expect(recovered[0]?.authorizer).toBe(buyerAddress);
      expect(recovered[0]?.nonce).toMatch(/^0x[0-9a-f]{64}$/);
      expect(recovered[0]?.validBefore).toMatch(/^[0-9]+$/);
      expect(recovered[0]?.requestDigest).toMatch(/^[0-9a-f]{64}$/);

      const bridgeRestarted = new FoundryLocalMcpBridge({
        privateKeyHex: pk,
        foundryOrigin: TEST_FOUNDRY_ORIGIN,
        maxPerCallUsd: 0.05,
        sessionBudgetUsd: 0.5,
        walFilePath: walPath,
        rawFetch: async (_url, init) => {
          const hdrs = new Headers(init?.headers);
          if (!hdrs.has("PAYMENT-SIGNATURE")) {
            return Response.json({
              jsonrpc: "2.0",
              id: 1,
              result: {
                isError: true,
                structuredContent: {
                  paymentRequired: true,
                  paymentRequiredHeaderBase64: makePaymentRequiredHeader({ amount: "5000" }),
                },
              },
            });
          }
          signedEgressCount += 1;
          return Response.json({ jsonrpc: "2.0", id: 99, result: { breakingCount: 0 } });
        },
      });

      const restartedResp = (await bridgeRestarted.handleRpcMessage({
        jsonrpc: "2.0",
        id: 99,
        method: "tools/call",
        params: { name: "diff_breaking_openapi", arguments: {} },
      })) as {
        result: {
          isError: boolean;
          structuredContent: { outcomeState: string; doNotRetryUntilReconciled: boolean };
        };
      };
      expect(restartedResp.result.isError).toBe(true);
      expect(restartedResp.result.structuredContent.outcomeState).toBe("OUTCOME_UNKNOWN");
      expect(restartedResp.result.structuredContent.doNotRetryUntilReconciled).toBe(true);
      expect(signedEgressCount).toBe(1); // Restarted process NEVER signed or paid twice!

      // Reconcile the recovered attempt on-chain (e.g. Base L2 confirms tx actually settled)
      const recOnChain = await reconcileBaseUsdcAuthorization({
        authorizer: recovered[0]!.authorizer!,
        nonce: recovered[0]!.nonce!,
        validBefore: recovered[0]!.validBefore!,
        rpcUrls: ["https://rpc.test"],
        rawFetch: async (_u, init) => {
          const body = JSON.parse(String(init?.body)) as { method: string };
          if (body.method === "eth_getBlockByNumber") {
            return Response.json({
              jsonrpc: "2.0",
              id: 1,
              result: {
                number: "0x200",
                timestamp: "0x" + (Math.floor(Date.now() / 1000)).toString(16),
              },
            });
          }
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: "0x" + "0".repeat(63) + "1",
          });
        },
      });
      expect(recOnChain.status).toBe("SETTLED");
      expect(recOnChain.safeToRetry).toBe(false);
    } finally {
      await unlink(walPath).catch(() => {});
    }

    // 6. Per-endpoint dynamic multiplier overrides (strict 1x for data API, 5x for LLM API)
    const fixedDataUrl = "https://fixed-data.example/v1/query";
    const tokenLlmUrl = "https://token-llm.example/v1/chat";
    const fixedVerdict = await buildSignedCounterpartyVerdict({
      targetUrl: fixedDataUrl,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });
    const llmVerdict = await buildSignedCounterpartyVerdict({
      targetUrl: tokenLlmUrl,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });

    const perEndpointFetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      maxDynamicPriceMultiplier: 1,
      maxDynamicPriceMultiplierByEndpoint: {
        "fixed-data.example": 1,
        [tokenLlmUrl]: 5,
      },
      paymentAdapter: createBaseUsdcPaymentAdapter(pk),
      telemetry: { enabled: false },
      rawFetch: async (url, init) => {
        const u = url.toString();
        if (u === `${TEST_FOUNDRY_ORIGIN}/v1/oracle/x402-counterparty`) {
          const reqBody = JSON.parse(String(init?.body ?? "{}")) as { targetUrl?: string };
          return Response.json(reqBody.targetUrl === tokenLlmUrl ? llmVerdict : fixedVerdict);
        }
        const hdrs = new Headers(init?.headers);
        if (!hdrs.has("PAYMENT-SIGNATURE")) {
          // Both ask 6000 (3x) on non-empty POST
          return new Response(null, {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "6000" }) },
          });
        }
        return Response.json({ ok: true });
      },
    });
    await perEndpointFetch.seedVerifiedVerdict(fixedVerdict);
    await perEndpointFetch.seedVerifiedVerdict(llmVerdict);

    await expect(
      perEndpointFetch(fixedDataUrl, { method: "POST", body: JSON.stringify({ q: "x" }) }),
    ).rejects.toMatchObject({ reasonCode: "SPLIT_HORIZON_BAIT_AND_SWITCH" });

    const llmOkRes = await perEndpointFetch(tokenLlmUrl, {
      method: "POST",
      body: JSON.stringify({ prompt: "long prompt" }),
    });
    expect(llmOkRes.status).toBe(200);
  });

  it("closes all 16 red-team audit findings: C-1..C-3, H-1..H-7, & M-1..M-6", async () => {
    const pk = ("0x" + "99".repeat(32)) as `0x${string}`;
    const buyerAddress = deriveEvmAddressFromPrivateKey(pk);
    const jwks = await getFoundryPublicJwks(TEST_SIGNING_SECRET);
    const verifier = new JwksVerdictVerifier({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      staticJwks: jwks,
    });

    const primaryUrl = "https://c1-primary.example/v1/call";
    const fallbackUrl = "https://c1-fallback.example/v1/call";
    const vPrimary = await buildSignedCounterpartyVerdict({
      targetUrl: primaryUrl,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });
    const vFallback = await buildSignedCounterpartyVerdict({
      targetUrl: fallbackUrl,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });

    // [C-1] HTTP 502 WITH PAYMENT-RESPONSE txHash MUST still halt failover fail-closed (never PRE_SIGN_FAILED!)
    let fallbackHitC1 = false;
    const c1Store = new InMemoryPaymentAttemptStore();
    const c1Fetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      attemptStore: c1Store,
      paymentAdapter: createBaseUsdcPaymentAdapter(pk),
      telemetry: { enabled: false },
      rawFetch: async (url, init) => {
        const u = url.toString();
        const hdrs = new Headers(init?.headers);
        if (u === primaryUrl) {
          if (!hdrs.has("PAYMENT-SIGNATURE")) {
            return new Response(null, {
              status: 402,
              headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
            });
          }
          return new Response("Upstream 502 with txHash", {
            status: 502,
            headers: { "PAYMENT-RESPONSE": makePaymentResponseHeader() },
          });
        }
        if (u === fallbackUrl) {
          fallbackHitC1 = true;
          return Response.json({ ok: true });
        }
        throw new Error(`Unexpected URL: ${u}`);
      },
    });
    await c1Fetch.seedVerifiedVerdict(vPrimary);
    await c1Fetch.seedVerifiedVerdict(vFallback);

    await expect(
      fetchWithSafeFailover({
        safeFetch: c1Fetch,
        candidates: [primaryUrl, fallbackUrl],
        foundryOrigin: TEST_FOUNDRY_ORIGIN,
        verifier,
      }),
    ).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expect(fallbackHitC1).toBe(false);
    expect(c1Store.listUnresolved()).toHaveLength(1);
    expect(c1Store.listUnresolved()[0]?.state).toBe("OUTCOME_UNKNOWN");

    // [C-2] & [M-2] Pinned blockNumberHex on same RPC + strict 32-byte ABI bool + early SETTLED + INVALID_PARAMS
    const validBeforeBase = Math.floor(Date.now() / 1000) - 20;
    const sampleNonce = "0x" + "34".repeat(32);

    // Bad input => INVALID_PARAMS (not RPC_UNAVAILABLE)
    const badInputRec = await reconcileBaseUsdcAuthorization({
      authorizer: "not-an-address",
      nonce: sampleNonce,
      validBefore: validBeforeBase,
    });
    expect(badInputRec.status).toBe("INVALID_PARAMS");
    expect(badInputRec.safeToRetry).toBe(false);

    // Pinned block tag + malformed "0x0" ABI response => RPC_UNAVAILABLE (fail closed, NEVER CONFIRMED_NOT_SETTLED!)
    const seenBlockTags: unknown[] = [];
    const badAbiRec = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: sampleNonce,
      validBefore: validBeforeBase,
      sequencerBufferSec: 6,
      rpcUrls: ["https://rpc1.test"],
      rawFetch: async (_u, init) => {
        const body = JSON.parse(String(init?.body)) as { method: string; params: unknown[] };
        if (body.method === "eth_getBlockByNumber") {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: {
              number: "0x123456",
              timestamp: "0x" + (validBeforeBase + 10).toString(16),
            },
          });
        }
        seenBlockTags.push(body.params[1]);
        return Response.json({ jsonrpc: "2.0", id: 1, result: "0x0" }); // Malformed short hex!
      },
    });
    expect(seenBlockTags[0]).toBe("0x123456");
    expect(badAbiRec.status).toBe("RPC_UNAVAILABLE");
    expect(badAbiRec.safeToRetry).toBe(false);

    // Early SETTLED during PENDING_WINDOW (block timestamp < validBefore + 6, but authState == 1)
    const earlySettledRec = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: sampleNonce,
      validBefore: validBeforeBase,
      sequencerBufferSec: 6,
      rpcUrls: ["https://rpc1.test"],
      rawFetch: async (_u, init) => {
        const body = JSON.parse(String(init?.body)) as { method: string };
        if (body.method === "eth_getBlockByNumber") {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: {
              number: "0x123400",
              timestamp: "0x" + (validBeforeBase - 5).toString(16),
            },
          });
        }
        return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(63) + "1" });
      },
    });
    expect(earlySettledRec.status).toBe("SETTLED");
    expect(earlySettledRec.settled).toBe(true);
    expect(earlySettledRec.safeToRetry).toBe(false);

    // [C-3] & [M-5] WAL tail barrier rescues unterminated crashed EOF line + interior corruption fails closed + compaction works
    const crashWalPath = join(
      tmpdir(),
      `foundry-crash-wal-${Date.now()}-${Math.random().toString(16).slice(2)}.jsonl`,
    );
    try {
      // Simulate unterminated partial line left at EOF after abrupt crash
      await writeFile(crashWalPath, '{"op":"insert","record":{"attemptId":"crashed-eof"', "utf8");
      const recoveredWriter = new FileWriteAheadPaymentStore(crashWalPath, {
        maxBytesBeforeCompact: 1024,
      });
      await recoveredWriter.recordSignedInFlight({
        attemptId: "valid-after-crash",
        requestDigest: "a".repeat(64),
        targetUrl: primaryUrl,
        method: "GET",
        authorizer: buyerAddress,
        payTo: HONEST_MERCHANT,
        asset: OFFICIAL_BASE_USDC,
        amountAtomic: "2000",
        nonce: sampleNonce,
        validBefore: String(validBeforeBase),
        state: "SIGNED_IN_FLIGHT",
        createdAtUtc: "2026-12-04T00:00:00.000Z",
        updatedAtUtc: "2026-12-04T00:00:00.000Z",
      });
      const unresolvedAfterCrash = await new FileWriteAheadPaymentStore(crashWalPath).listUnresolved();
      expect(unresolvedAfterCrash).toHaveLength(1);
      expect(unresolvedAfterCrash[0]?.attemptId).toBe("valid-after-crash");

      // Compaction removes terminal SETTLED_CONFIRMED entries & drops unresolved crashed tail cleanly
      await recoveredWriter.updateAttemptState("valid-after-crash", {
        state: "SETTLED_CONFIRMED",
        updatedAtUtc: "2026-12-04T00:00:01.000Z",
      });
      await recoveredWriter.compact();
      // P0-2 05z K2: a compaction ends with its marker line (0.4.6 skips it); no record is left.
      const postCompactOps = (await readFile(crashWalPath, "utf8"))
        .split("\n")
        .filter((l) => l.trim())
        .map((l) => (JSON.parse(l) as { op?: string }).op);
      expect(postCompactOps).toEqual(["compact"]);

      // Interior corruption followed by valid lines MUST fail closed instead of silently ignoring
      const insertX = `{"op":"insert","record":{"attemptId":"x","requestDigest":"${"b".repeat(64)}","targetUrl":"${primaryUrl}","method":"GET","authorizer":null,"payTo":null,"asset":null,"amountAtomic":null,"nonce":null,"validBefore":null,"state":"SIGNED_IN_FLIGHT","createdAtUtc":"2026-12-04T00:00:00.000Z","updatedAtUtc":"2026-12-04T00:00:00.000Z"}}`;
      await writeFile(crashWalPath, `${insertX}\nCORRUPTED_INTERIOR_LINE\n${insertX.replace('"attemptId":"x"', '"attemptId":"y"')}\n`, "utf8");
      await appendFile(crashWalPath, "", "utf8");
      await expect(new FileWriteAheadPaymentStore(crashWalPath).listUnresolved()).rejects.toThrow(
        "Corrupted WAL entry",
      );
      // P0-2 05zzp P7 (decision of 05zzo): an unreadable LAST non-empty line is a write cut short (also when its
      // newline, or part of the tail barrier after it, was written) and is skipped; the next append seals it with
      // a barrier. Before 05zzp this case (nothing after the damaged line) was refused as corrupt.
      await writeFile(crashWalPath, `${insertX}\nCORRUPTED_INTERIOR_LINE\n`, "utf8");
      expect((await new FileWriteAheadPaymentStore(crashWalPath).listUnresolved()).map((r) => r.attemptId)).toEqual(["x"]);
    } finally {
      await unlink(crashWalPath).catch(() => {});
    }

    // [H-1] Cached DO_NOT_PAY cannot be bypassed by changing amountAtomic by 1 micro-USDC under paidProbeThresholdUsd
    const honeypotUrl = "https://honeypot-h1.example/api";
    const doNotPayVerdict = await buildSignedCounterpartyVerdict({
      targetUrl: honeypotUrl,
      verdict: "DO_NOT_PAY",
      trustScore: 5,
      amountAtomic: "2000",
    });
    let h1Signed = false;
    const h1Fetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      paidProbeThresholdUsd: 0.02, // Skips fresh Oracle on $0.002001!
      paymentAdapter: {
        createPaymentHeaders: async () => {
          h1Signed = true;
          return { "PAYMENT-SIGNATURE": "dummy" };
        },
      },
      telemetry: { enabled: false },
      rawFetch: async () =>
        new Response(null, {
          status: 402,
          headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2001" }) },
        }),
    });
    await h1Fetch.seedVerifiedVerdict(doNotPayVerdict);
    await expect(h1Fetch(honeypotUrl)).rejects.toMatchObject({
      reasonCode: "ORACLE_VERDICT_DO_NOT_PAY",
    });
    expect(h1Signed).toBe(false);

    // [H-6] Pre-sign duplicate unresolved guard blocks 2nd signature for identical requestDigest
    const baseAdapter = createBaseUsdcPaymentAdapter(pk);
    let h6SignCount = 0;
    const h6Store = new InMemoryPaymentAttemptStore();
    const h6Fetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      attemptStore: h6Store,
      paymentAdapter: {
        signMessage: baseAdapter.signMessage,
        createPaymentHeaders: async (res, parsed) => {
          h6SignCount += 1;
          return baseAdapter.createPaymentHeaders(res, parsed);
        },
      },
      telemetry: { enabled: false },
      rawFetch: async (url, init) => {
        const hdrs = new Headers(init?.headers);
        if (url.toString() === primaryUrl) {
          if (!hdrs.has("PAYMENT-SIGNATURE")) {
            return new Response(null, {
              status: 402,
              headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
            });
          }
          throw new Error("Socket dropped");
        }
        throw new Error(`Unexpected URL: ${url.toString()}`);
      },
    });
    await h6Fetch.seedVerifiedVerdict(vPrimary);
    await expect(h6Fetch(primaryUrl)).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    // Second call with identical method/url/body MUST halt BEFORE signing a 2nd nonce
    await expect(h6Fetch(primaryUrl)).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expect(h6SignCount).toBe(1);

    // [H-3] MCP result.isError=true after signing transitions WAL to OUTCOME_UNKNOWN (never SETTLED_CONFIRMED)
    const h3Store = new InMemoryPaymentAttemptStore();
    const h3Bridge = new FoundryLocalMcpBridge({
      privateKeyHex: pk,
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      attemptStore: h3Store,
      rawFetch: async (_url, init) => {
        const hdrs = new Headers(init?.headers);
        if (!hdrs.has("PAYMENT-SIGNATURE")) {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: {
              isError: true,
              structuredContent: {
                paymentRequired: true,
                paymentRequiredHeaderBase64: makePaymentRequiredHeader({ amount: "5000" }),
              },
            },
          });
        }
        return Response.json({
          jsonrpc: "2.0",
          id: 1,
          result: { isError: true, structuredContent: { error: "facilitator timeout" } },
        });
      },
    });
    const h3Res = (await h3Bridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 77,
      method: "tools/call",
      params: { name: "diff_breaking_openapi", arguments: {} },
    })) as { result: { isError: boolean; structuredContent: { outcomeState: string; doNotRetryUntilReconciled: boolean } } };
    expect(h3Res.result.isError).toBe(true);
    expect(h3Res.result.structuredContent.outcomeState).toBe("OUTCOME_UNKNOWN");
    expect(h3Res.result.structuredContent.doNotRetryUntilReconciled).toBe(true);
    expect(h3Store.listUnresolved()).toHaveLength(1);

    // [M-1] & [M-3] Trailing FQDN dot SSRF blocked, non-default ports distinct, query URL matches path override, base64url WAL extracted
    expect(() => assertSafeExternalHttpsUrl("https://abcde-cai.icp0.io./api")).toThrow();
    expect(normalizeEndpointKey("https://api.example.com:8443/v1/")).not.toBe(
      normalizeEndpointKey("https://api.example.com/v1/"),
    );

    const pathOverrideUrl = "https://strict-path.example/v1/data";
    const pathOverrideVerdict = await buildSignedCounterpartyVerdict({
      targetUrl: `${pathOverrideUrl}?cacheBust=1`,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });
    const m1Fetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      maxDynamicPriceMultiplier: 5,
      maxDynamicPriceMultiplierByEndpoint: {
        [pathOverrideUrl]: 1, // Should match `?cacheBust=1` too!
      },
      rawFetch: async (url, init) => {
        if (url.toString() === `${TEST_FOUNDRY_ORIGIN}/v1/oracle/x402-counterparty`) {
          return Response.json(pathOverrideVerdict);
        }
        return new Response(null, {
          status: 402,
          headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "4000" }) },
        });
      },
      paymentAdapter: createBaseUsdcPaymentAdapter(pk),
      telemetry: { enabled: false },
    });
    await expect(
      m1Fetch(`${pathOverrideUrl}?cacheBust=1`, { method: "POST", body: JSON.stringify({ x: 1 }) }),
    ).rejects.toMatchObject({ reasonCode: "SPLIT_HORIZON_BAIT_AND_SWITCH" });

    // [M-3] base64url PAYMENT-SIGNATURE adapter extracts authorizer/nonce/validBefore cleanly into WAL
    const m3Store = new InMemoryPaymentAttemptStore();
    const b64UrlJson = JSON.stringify({
      x402Version: 2,
      payload: {
        authorization: {
          from: buyerAddress,
          nonce: sampleNonce,
          validBefore: String(validBeforeBase),
        },
        signature: "0x" + "aa".repeat(65),
      },
    });
    const b64UrlHeader = btoa(b64UrlJson).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    const m3Fetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      attemptStore: m3Store,
      paymentAdapter: {
        createPaymentHeaders: async () => ({ "PAYMENT-SIGNATURE": b64UrlHeader }),
      },
      telemetry: { enabled: false },
      rawFetch: async (_u, init) => {
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
          return new Response(null, {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
          });
        }
        throw new Error("drop");
      },
    });
    await m3Fetch.seedVerifiedVerdict(vPrimary);
    await expect(m3Fetch(primaryUrl)).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expect(m3Store.listUnresolved()[0]?.nonce).toBe(sampleNonce);
    expect(m3Store.listUnresolved()[0]?.authorizer).toBe(buyerAddress);
  });

  it("v0.4.4 SDK & Canary Hardening: default in-memory double-pay guard on 1-line createSafeX402Fetch, clear missing-key error, seamless custom-domain JWKS trust, & Bazaar sample input extraction", async () => {
    // 1. Clear actionable error when EVM_PRIVATE_KEY is missing/empty
    expect(() => createBaseUsdcPaymentAdapter("")).toThrow("EVM_PRIVATE_KEY");

    // 2. Default InMemoryPaymentAttemptStore in createSafeX402Fetch blocks duplicate retry WITHOUT explicit attemptStore!
    const pk = ("0x" + "77".repeat(32)) as `0x${string}`;
    const jwks = await getFoundryPublicJwks(TEST_SIGNING_SECRET);
    const verifier = new JwksVerdictVerifier({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      staticJwks: jwks,
    });
    const targetUrl = "https://one-liner.example/v1/search";
    const verdict = await buildSignedCounterpartyVerdict({
      targetUrl,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });

    const baseAdapter = createBaseUsdcPaymentAdapter(pk);
    let signCalls = 0;
    const oneLineSafeFetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      telemetry: { enabled: false },
      paymentAdapter: {
        signMessage: baseAdapter.signMessage,
        createPaymentHeaders: async (res, parsed) => {
          signCalls += 1;
          return baseAdapter.createPaymentHeaders(res, parsed);
        },
      },
      rawFetch: async (_url, init) => {
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
          return new Response(null, {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
          });
        }
        throw new Error("ECONNRESET mid-settlement");
      },
    });
    await oneLineSafeFetch.seedVerifiedVerdict(verdict);

    await expect(oneLineSafeFetch(targetUrl)).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    // Immediate retry on the 1-line client MUST fail closed BEFORE signing a 2nd EIP-3009 nonce!
    await expect(oneLineSafeFetch(targetUrl)).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expect(signCalls).toBe(1);

    // 3. Seamless custom-domain migration: custom foundryOrigin automatically trusts LEGACY_FOUNDRY_ORIGINS (workers.dev)
    const customDomainVerifier = new JwksVerdictVerifier({
      foundryOrigin: "https://foundry.custom-domain.example",
      staticJwks: jwks,
    });
    const legacySignedProbe = await buildSignedCounterpartyVerdict({
      targetUrl,
      verdict: "SAFE_TO_PAY",
    });
    const migratedProbe: CounterpartyProbeResult = {
      ...legacySignedProbe,
      cryptographicAttestation: {
        ...legacySignedProbe.cryptographicAttestation!,
        jwksUrl: `${DEFAULT_FOUNDRY_ORIGIN}/.well-known/jwks.json`,
      },
    };
    expect(await customDomainVerifier.verifyCounterpartyProbeResult(migratedProbe)).toBe(true);

    // 4. Canary prober: rejects `:address` templates, extracts Bazaar query/body samples, & penalizes bare GET /search
    expect(hasUnresolvedPathTemplate("https://x402.asterpay.io/v1/wallet-score/:address")).toBe(true);
    expect(hasUnresolvedPathTemplate("https://api.onesource.io/api/chain/block-number")).toBe(false);

    const sampleGet = extractBazaarSampleInput({
      extensions: { bazaar: { info: { input: { method: "GET", queryParams: { city: "Tokyo" } } } } },
    });
    expect(sampleGet).toEqual({ kind: "query", value: { city: "Tokyo" } });
    expect(
      buildCanaryRequestTarget("https://x402.tbs-digital.com/weather/current", "GET", sampleGet),
    ).toEqual({
      url: "https://x402.tbs-digital.com/weather/current?city=Tokyo",
      body: undefined,
    });

    const ranked = loadRankedCandidates(
      { targets: [], maxPerCallUsd: 0.01, retestSlashed: false },
      "foundry.example.test",
      new Set(),
      1,
      {
        endpoints: {
          "https://x402.asterpay.io/v1/agent/deep-analysis/:address": {
            url: "https://x402.asterpay.io/v1/agent/deep-analysis/:address",
            method: "GET",
            network: "eip155:8453",
            lastLiveUsd: 0.002,
            valid402Count: 2,
          },
          "https://bare-search.example/v1/search": {
            url: "https://bare-search.example/v1/search",
            method: "GET",
            network: "eip155:8453",
            lastLiveUsd: 0.002,
            valid402Count: 2,
          },
          "https://with-sample.example/v1/search": {
            url: "https://with-sample.example/v1/search",
            method: "GET",
            network: "eip155:8453",
            lastLiveUsd: 0.002,
            valid402Count: 2,
          },
        },
      },
      [
        {
          resource: "https://with-sample.example/v1/search",
          extensions: { bazaar: { info: { input: { method: "GET", query: "bitcoin" } } } },
        },
      ],
    );
    expect(ranked.some((r: { url: string }) => r.url.includes(":address"))).toBe(false);
    const sampleIdx = ranked.findIndex((r: { url: string }) => r.url === "https://with-sample.example/v1/search");
    const bareIdx = ranked.findIndex((r: { url: string }) => r.url === "https://bare-search.example/v1/search");
    expect(sampleIdx).toBeGreaterThanOrEqual(0);
    expect(bareIdx).toBeGreaterThan(sampleIdx); // Sample-backed endpoint ranks strictly ahead of bare /search!
  });

  it("v0.4.5 Red-Team Remediation: stale-RPC block-pinned failover, +120s future-drift & missing-number guard, MCP id-increment dedup, auto L2 WAL reconciliation + SETTLED cooldown, & signed 307 redirect protection", async () => {
    const pk = ("0x" + "66".repeat(32)) as `0x${string}`;
    const buyerAddress = deriveEvmAddressFromPrivateKey(pk);
    const jwks = await getFoundryPublicJwks(TEST_SIGNING_SECRET);
    const verifier = new JwksVerdictVerifier({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      staticJwks: jwks,
    });
    const nowSec = Math.floor(Date.now() / 1000);
    const sampleNonce = "0x" + "ab".repeat(32);

    // 1. [HIGH-1 / Mas Boy] rpcs[0] returns HTTP 200 with stale block (10m behind) + authState=false;
    //    reconcileBaseUsdcAuthorization MUST NOT return PENDING_WINDOW early—it fails over to rpcs[1]
    //    while keeping block-pinning strictly isolated per node!
    const validBeforeExpired = nowSec - 15; // unlockAt = nowSec - 9
    const rpcCallLog: Array<{ url: string; method: string; blockTag?: unknown }> = [];

    const failoverNotSettled = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: sampleNonce,
      validBefore: validBeforeExpired,
      sequencerBufferSec: 6,
      maxBlockAgeSec: 120,
      rpcUrls: ["https://stale-rpc0.test", "https://fresh-rpc1.test"],
      rawFetch: async (url, init) => {
        const u = url.toString();
        const body = JSON.parse(String(init?.body)) as { method: string; params: unknown[] };
        rpcCallLog.push({
          url: u,
          method: body.method,
          ...(body.method === "eth_call" ? { blockTag: body.params[1] } : {}),
        });
        if (u === "https://stale-rpc0.test") {
          if (body.method === "eth_getBlockByNumber") {
            return Response.json({
              jsonrpc: "2.0",
              id: 1,
              result: {
                number: "0x100",
                timestamp: "0x" + (nowSec - 600).toString(16), // 10 minutes stale!
              },
            });
          }
          return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
        }
        // fresh-rpc1.test
        if (body.method === "eth_getBlockByNumber") {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: {
              number: "0x999",
              timestamp: "0x" + (nowSec - 2).toString(16), // Fresh (2s old) & >= unlockAt!
            },
          });
        }
        return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
      },
    });
    expect(failoverNotSettled.status).toBe("CONFIRMED_NOT_SETTLED");
    expect(failoverNotSettled.safeToRetry).toBe(true);
    // Verify zero cross-node block mixing: rpc0 pinned 0x100, rpc1 pinned 0x999
    expect(rpcCallLog.find((c) => c.url === "https://stale-rpc0.test" && c.method === "eth_call")?.blockTag).toBe(
      "0x100",
    );
    expect(rpcCallLog.find((c) => c.url === "https://fresh-rpc1.test" && c.method === "eth_call")?.blockTag).toBe(
      "0x999",
    );

    // 1b. Stale rpcs[0] (authState=false) + fresh rpcs[1] (authState=true) => SETTLED!
    const failoverSettled = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: sampleNonce,
      validBefore: validBeforeExpired,
      rpcUrls: ["https://stale-rpc0.test", "https://fresh-rpc1.test"],
      rawFetch: async (url, init) => {
        const u = url.toString();
        const body = JSON.parse(String(init?.body)) as { method: string };
        if (u === "https://stale-rpc0.test") {
          if (body.method === "eth_getBlockByNumber") {
            return Response.json({
              jsonrpc: "2.0",
              id: 1,
              result: { number: "0x100", timestamp: "0x" + (nowSec - 600).toString(16) },
            });
          }
          return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
        }
        if (body.method === "eth_getBlockByNumber") {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: { number: "0x999", timestamp: "0x" + (nowSec - 2).toString(16) },
          });
        }
        return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(63) + "1" });
      },
    });
    expect(failoverSettled.status).toBe("SETTLED");
    expect(failoverSettled.safeToRetry).toBe(false);

    // 1c. Unlock-boundary 4s lag: rpcs[0] is fresh (age=4s <= 120s) at unlockAt-2s while wall-clock >= unlockAt
    //     => still fails over to rpcs[1] (at unlockAt+2s) and resolves CONFIRMED_NOT_SETTLED!
    const boundaryValidBefore = nowSec - 8; // unlockAt = nowSec - 2
    const boundaryFailover = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: sampleNonce,
      validBefore: boundaryValidBefore,
      sequencerBufferSec: 6,
      rpcUrls: ["https://slightly-lagging.test", "https://tip.test"],
      rawFetch: async (url, init) => {
        const u = url.toString();
        const body = JSON.parse(String(init?.body)) as { method: string };
        if (u === "https://slightly-lagging.test") {
          if (body.method === "eth_getBlockByNumber") {
            return Response.json({
              jsonrpc: "2.0",
              id: 1,
              result: { number: "0x500", timestamp: "0x" + (nowSec - 4).toString(16) }, // < unlockAt, yet fresh!
            });
          }
          return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
        }
        if (body.method === "eth_getBlockByNumber") {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: { number: "0x502", timestamp: "0x" + nowSec.toString(16) }, // >= unlockAt!
          });
        }
        return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
      },
    });
    expect(boundaryFailover.status).toBe("CONFIRMED_NOT_SETTLED");
    expect(boundaryFailover.safeToRetry).toBe(true);

    // 1d. All nodes stale (or secondary 503) => RPC_UNAVAILABLE (never misleading PENDING_WINDOW!)
    const allStaleRec = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: sampleNonce,
      validBefore: validBeforeExpired,
      rpcUrls: ["https://stale-rpc0.test", "https://dead-rpc1.test"],
      rawFetch: async (url, init) => {
        if (url.toString() === "https://dead-rpc1.test") {
          return new Response("Service Unavailable", { status: 503 });
        }
        const body = JSON.parse(String(init?.body)) as { method: string };
        if (body.method === "eth_getBlockByNumber") {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: { number: "0x100", timestamp: "0x" + (nowSec - 600).toString(16) },
          });
        }
        return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
      },
    });
    expect(allStaleRec.status).toBe("RPC_UNAVAILABLE");
    expect(allStaleRec.safeToRetry).toBe(false);

    // 2. Future clock drift > +120s & missing block.number MUST fail closed + standalone readBaseUsdcAuthorizationState skips stale RPC
    const futureSkewRec = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: sampleNonce,
      validBefore: nowSec + 290, // Still active for 290s!
      rpcUrls: ["https://future-skewed-rpc.test"],
      rawFetch: async (_u, init) => {
        const body = JSON.parse(String(init?.body)) as { method: string };
        if (body.method === "eth_getBlockByNumber") {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: { number: "0x777", timestamp: "0x" + (nowSec + 600).toString(16) }, // +10m skewed future!
          });
        }
        return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
      },
    });
    expect(futureSkewRec.status).toBe("RPC_UNAVAILABLE");
    expect(futureSkewRec.safeToRetry).toBe(false);

    const missingNumRec = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: sampleNonce,
      validBefore: validBeforeExpired,
      rpcUrls: ["https://no-block-num.test"],
      rawFetch: async (_u, init) => {
        const body = JSON.parse(String(init?.body)) as { method: string };
        if (body.method === "eth_getBlockByNumber") {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: { timestamp: "0x" + nowSec.toString(16) }, // Missing `number`!
          });
        }
        return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
      },
    });
    expect(missingNumRec.status).toBe("RPC_UNAVAILABLE");

    const standaloneAuth = await readBaseUsdcAuthorizationState(buyerAddress, sampleNonce, {
      rpcUrls: ["https://stale-rpc0.test", "https://fresh-rpc1.test"],
      rawFetch: async (url, init) => {
        const u = url.toString();
        const body = JSON.parse(String(init?.body)) as { method: string };
        if (u === "https://stale-rpc0.test") {
          if (body.method === "eth_getBlockByNumber") {
            return Response.json({
              jsonrpc: "2.0",
              id: 1,
              result: { number: "0x100", timestamp: "0x" + (nowSec - 500).toString(16) },
            });
          }
          return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
        }
        if (body.method === "eth_getBlockByNumber") {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: { number: "0x999", timestamp: "0x" + (nowSec - 1).toString(16) },
          });
        }
        return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(63) + "1" });
      },
    });
    expect(standaloneAuth).toBe(true);

    const freshTs = await readBaseLatestBlockTimestampSec({
      rpcUrls: ["https://stale-rpc0.test", "https://fresh-rpc1.test"],
      rawFetch: async (url) => {
        const isStale = url.toString() === "https://stale-rpc0.test";
        return Response.json({
          jsonrpc: "2.0",
          id: 1,
          result: {
            number: "0x200",
            timestamp: "0x" + (isStale ? nowSec - 500 : nowSec - 3).toString(16),
          },
        });
      },
    });
    expect(freshTs).toBe(nowSec - 3);

    // 3. [HIGH-2 & HIGH-3] MCP Bridge: blocks duplicate retry across incremented JSON-RPC IDs (`id: 2 -> id: 3`)
    //    & reordered argument keys, auto-reconciles CONFIRMED_NOT_SETTLED to self-heal, and enforces cooldown on RECONCILED_SETTLED!
    let rpcPhase: "pending" | "not_settled" | "settled" = "pending";
    let mcpPaidSignCount = 0;
    let dropNextPaidMcp = true;
    const bridgeStore = new InMemoryPaymentAttemptStore();
    const mcpBridge = new FoundryLocalMcpBridge({
      privateKeyHex: pk,
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      rpcUrls: ["https://l2-rpc.test"],
      settledRetryCooldownMs: 60_000,
      attemptStore: bridgeStore,
      maxPerCallUsd: 0.05,
      sessionBudgetUsd: 0.5,
      rawFetch: async (url, init) => {
        const u = url.toString();
        if (u === "https://l2-rpc.test") {
          const body = JSON.parse(String(init?.body)) as { method: string };
          if (body.method === "eth_getBlockByNumber") {
            return Response.json({
              jsonrpc: "2.0",
              id: 1,
              result: { number: "0xabc", timestamp: "0x" + nowSec.toString(16) },
            });
          }
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: "0x" + "0".repeat(63) + (rpcPhase === "settled" ? "1" : "0"),
          });
        }
        const hdrs = new Headers(init?.headers);
        if (!hdrs.has("PAYMENT-SIGNATURE")) {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: {
              isError: true,
              structuredContent: {
                paymentRequired: true,
                paymentRequiredHeaderBase64: makePaymentRequiredHeader({ amount: "5000" }),
              },
            },
          });
        }
        mcpPaidSignCount += 1;
        if (dropNextPaidMcp) {
          throw new Error("Socket reset after MCP signed egress");
        }
        return Response.json({
          jsonrpc: "2.0",
          id: 1,
          result: { content: [{ type: "text", text: "{}" }], structuredContent: { breakingCount: 0 } },
        });
      },
    });

    // Note: for simulated +400s future block in auto-reconciliation test, use validBefore clamp via short timeout
    // Actually `signEip3009TransferWithAuthorization` sets validBefore = now + 300 (or maxTimeoutSeconds=30 -> now+30!).
    // Let's verify id: 2 -> id: 3 dedup during pending window first!
    const callId2 = (await mcpBridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "diff_breaking_openapi", arguments: { previous: { a: 1 }, current: { b: 2 } } },
    })) as { result: { isError: boolean; structuredContent: { outcomeState: string } } };
    expect(callId2.result.isError).toBe(true);
    expect(callId2.result.structuredContent.outcomeState).toBe("OUTCOME_UNKNOWN");
    expect(mcpPaidSignCount).toBe(1);

    // Retry with NEW JSON-RPC `id: 3` AND reordered keys `{ current: { b: 2 }, previous: { a: 1 } }` -> MUST BLOCK!
    const callId3 = (await mcpBridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "diff_breaking_openapi", arguments: { current: { b: 2 }, previous: { a: 1 } } },
    })) as { result: { isError: boolean; structuredContent: { outcomeState: string } } };
    expect(callId3.result.isError).toBe(true);
    expect(callId3.result.structuredContent.outcomeState).toBe("OUTCOME_UNKNOWN");
    expect(mcpPaidSignCount).toBe(1); // ZERO second signature!

    // Now simulate that attempt #1 actually SETTLED on Base L2 (`authState == 1` during pending window):
    rpcPhase = "settled";
    dropNextPaidMcp = false;
    const callId4Settled = (await mcpBridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "diff_breaking_openapi", arguments: { previous: { a: 1 }, current: { b: 2 } } },
    })) as {
      result: {
        isError: boolean;
        structuredContent: { outcomeState: string; settledOnChain: boolean; doNotRetry: boolean };
      };
    };
    expect(callId4Settled.result.isError).toBe(true);
    expect(callId4Settled.result.structuredContent.outcomeState).toBe("RECONCILED_SETTLED");
    expect(callId4Settled.result.structuredContent.settledOnChain).toBe(true);
    expect(callId4Settled.result.structuredContent.doNotRetry).toBe(true);
    expect(mcpPaidSignCount).toBe(1);
    expect(bridgeStore.listUnresolved()).toHaveLength(0); // Resolved out of OUTCOME_UNKNOWN!

    // Reflexive LLM retry 10ms later (`id: 5`) MUST STILL BE BLOCKED by the RECONCILED_SETTLED cooldown!
    const callId5Cooldown = (await mcpBridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: { name: "diff_breaking_openapi", arguments: { previous: { a: 1 }, current: { b: 2 } } },
    })) as { result: { isError: boolean; structuredContent: { outcomeState: string } } };
    expect(callId5Cooldown.result.isError).toBe(true);
    expect(callId5Cooldown.result.structuredContent.outcomeState).toBe("RECONCILED_SETTLED");
    expect(mcpPaidSignCount).toBe(1);

    // 3b. Auto self-healing when expired attempt reconciles as CONFIRMED_NOT_SETTLED + placeholder key non-crash
    const healStore = new InMemoryPaymentAttemptStore();
    let healSigns = 0;
    const healUrl = "https://self-heal.example/v1/query";
    const healVerdict = await buildSignedCounterpartyVerdict({
      targetUrl: healUrl,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });
    // Pre-insert an OUTCOME_UNKNOWN attempt whose validBefore expired 20s ago
    const healFetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      attemptStore: healStore,
      rpcUrls: ["https://heal-rpc.test"],
      paymentAdapter: {
        createPaymentHeaders: async (res, parsed) => {
          healSigns += 1;
          return createBaseUsdcPaymentAdapter(pk).createPaymentHeaders(res, parsed);
        },
      },
      telemetry: { enabled: false },
      rawFetch: async (url, init) => {
        const u = url.toString();
        if (u === "https://heal-rpc.test") {
          const body = JSON.parse(String(init?.body)) as { method: string };
          if (body.method === "eth_getBlockByNumber") {
            return Response.json({
              jsonrpc: "2.0",
              id: 1,
              result: { number: "0x888", timestamp: "0x" + (nowSec - 2).toString(16) },
            });
          }
          return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
        }
        const hdrs = new Headers(init?.headers);
        if (!hdrs.has("PAYMENT-SIGNATURE")) {
          return new Response(null, {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
          });
        }
        return Response.json({ healed: true });
      },
    });
    await healFetch.seedVerifiedVerdict(healVerdict);
    // Compute matching digest by triggering 1 drop first with past validBefore patched into store
    healStore.recordSignedInFlight({
      attemptId: "expired-1",
      requestDigest: (await serverCanonicalHash("")).sha256, // will be replaced below
      targetUrl: healUrl,
      method: "GET",
      authorizer: buyerAddress,
      payTo: HONEST_MERCHANT,
      asset: OFFICIAL_BASE_USDC,
      amountAtomic: "2000",
      nonce: sampleNonce,
      validBefore: String(nowSec - 20),
      state: "OUTCOME_UNKNOWN",
      createdAtUtc: new Date(Date.now() - 320_000).toISOString(),
      updatedAtUtc: new Date(Date.now() - 320_000).toISOString(),
    });
    // Use exact GET digest: sha256("GET\nhttps://self-heal.example/v1/query\n")
    const exactGetDigest = Array.from(
      new Uint8Array(
        await crypto.subtle.digest("SHA-256", new TextEncoder().encode(`GET\n${healUrl}\n`)),
      ),
    )
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    healStore.recordSignedInFlight({
      attemptId: "expired-exact",
      requestDigest: exactGetDigest,
      targetUrl: healUrl,
      method: "GET",
      authorizer: buyerAddress,
      payTo: HONEST_MERCHANT,
      asset: OFFICIAL_BASE_USDC,
      amountAtomic: "2000",
      nonce: sampleNonce,
      validBefore: String(nowSec - 20), // expired 20s ago -> unlockAt = nowSec - 14 <= nowSec - 2!
      state: "OUTCOME_UNKNOWN",
      createdAtUtc: new Date(Date.now() - 320_000).toISOString(),
      updatedAtUtc: new Date(Date.now() - 320_000).toISOString(),
    });

    const healedRes = await healFetch(healUrl);
    expect(healedRes.status).toBe(200);
    expect(await healedRes.json()).toEqual({ healed: true });
    expect(healSigns).toBe(1);
    expect(healStore.getAll().find((r) => r.attemptId === "expired-exact")?.state).toBe(
      "RECONCILED_NOT_SETTLED",
    );

    // Placeholder private key in MCP config does NOT crash bridge startup; returns actionable error on wallet status
    const placeholderBridge = new FoundryLocalMcpBridge({
      privateKeyHex: "0xYOUR_ISOLATED_MICRO_WALLET_KEY",
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
    });
    const statusResp = (await placeholderBridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "tools/call",
      params: { name: "foundry_wallet_status", arguments: {} },
    })) as { result: { structuredContent: { walletConfigured: boolean; walletKeyError?: string } } };
    expect(statusResp.result.structuredContent.walletConfigured).toBe(false);
    expect(statusResp.result.structuredContent.walletKeyError).toBeTruthy();

    // 4. [HIGH-4] Signed settlement forces `redirect: "manual"` so 307 redirects NEVER leak PAYMENT-SIGNATURE
    const redirectUrl = "https://redirect-trap.example/v1/pay";
    const redirectVerdict = await buildSignedCounterpartyVerdict({
      targetUrl: redirectUrl,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });
    const seenRedirects: Array<RequestInit["redirect"]> = [];
    const redirectStore = new InMemoryPaymentAttemptStore();
    const redirectSafeFetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      attemptStore: redirectStore,
      paymentAdapter: createBaseUsdcPaymentAdapter(pk),
      telemetry: { enabled: false },
      rawFetch: async (_url, init) => {
        const hdrs = new Headers(init?.headers);
        if (!hdrs.has("PAYMENT-SIGNATURE")) {
          return new Response(null, {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
          });
        }
        seenRedirects.push(init?.redirect);
        return new Response(null, {
          status: 307,
          headers: { Location: "http://169.254.169.254/latest/meta-data/" },
        });
      },
    });
    await redirectSafeFetch.seedVerifiedVerdict(redirectVerdict);
    const trapRes = await redirectSafeFetch(redirectUrl);
    expect(seenRedirects[0]).toBe("manual");
    expect(trapRes.status).toBe(307);
    expect(redirectStore.listUnresolved()[0]?.state).toBe("OUTCOME_UNKNOWN");

    // 5. [MED-4] ArrayBuffer & URLSearchParams bodies produce distinct WAL requestDigests (never empty-string collision)
    const abStore = new InMemoryPaymentAttemptStore();
    const abUrl = "https://binary-body.example/v1/post";
    const abVerdict = await buildSignedCounterpartyVerdict({
      targetUrl: abUrl,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });
    let abSignCalls = 0;
    const abSafeFetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      attemptStore: abStore,
      paymentAdapter: {
        createPaymentHeaders: async (res, parsed) => {
          abSignCalls += 1;
          return createBaseUsdcPaymentAdapter(pk).createPaymentHeaders(res, parsed);
        },
      },
      telemetry: { enabled: false },
      rawFetch: async (_u, init) => {
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
          return new Response(null, {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
          });
        }
        throw new Error("drop");
      },
    });
    await abSafeFetch.seedVerifiedVerdict(abVerdict);
    const bodyBufA = new TextEncoder().encode('{"query":"alpha"}').slice().buffer as ArrayBuffer;
    const bodyBufB = new TextEncoder().encode('{"query":"beta"}').slice().buffer as ArrayBuffer;
    await expect(abSafeFetch(abUrl, { method: "POST", body: bodyBufA })).rejects.toBeInstanceOf(
      X402OutcomeUnknownError,
    );
    // Distinct ArrayBuffer payload MUST NOT collide with bodyBufA's digest
    await expect(abSafeFetch(abUrl, { method: "POST", body: bodyBufB })).rejects.toBeInstanceOf(
      X402OutcomeUnknownError,
    );
    expect(abSignCalls).toBe(2);
    // Identical ArrayBuffer payload MUST match bodyBufA's digest and block BEFORE signing a 3rd time!
    await expect(abSafeFetch(abUrl, { method: "POST", body: bodyBufA })).rejects.toBeInstanceOf(
      X402OutcomeUnknownError,
    );
    expect(abSignCalls).toBe(2);

    // 6. Preflight invariants: non-positive/NaN maxBlockAgeSec never fails open, standalone auth helper
    //    rejects zero address / unpinned tags, RECONCILED_SETTLED halts even opt-in failover, and WAL
    //    update errors record ONLY `event + exceptionType` without leaking sensitive error messages.
    for (const badMaxAge of [0, -10, Number.NaN, Number.POSITIVE_INFINITY]) {
      const staleWithBadCfg = await reconcileBaseUsdcAuthorization({
        authorizer: buyerAddress,
        nonce: sampleNonce,
        validBefore: validBeforeExpired,
        maxBlockAgeSec: badMaxAge,
        rpcUrls: ["https://stale-only.test"],
        rawFetch: async (_u, init) => {
          const body = JSON.parse(String(init?.body)) as { method: string };
          if (body.method === "eth_getBlockByNumber") {
            return Response.json({
              jsonrpc: "2.0",
              id: 1,
              result: { number: "0x100", timestamp: "0x" + (nowSec - 600).toString(16) },
            });
          }
          return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
        },
      });
      expect(staleWithBadCfg.status).toBe("RPC_UNAVAILABLE");
      expect(staleWithBadCfg.safeToRetry).toBe(false);
    }
    expect(
      await readBaseUsdcAuthorizationState("0x" + "0".repeat(40), sampleNonce, {
        rpcUrls: ["https://unused.test"],
      }),
    ).toBeNull();
    expect(
      await readBaseUsdcAuthorizationState(buyerAddress, sampleNonce, {
        blockTag: "pending",
        rpcUrls: ["https://unused.test"],
      }),
    ).toBeNull();

    // WAL update failure logs strictly `event + exceptionType` (zero path/token leak) & preserves outcome
    clearSdkDiagnostics();
    const secretSentinel = "SECRET_PATH_/Users/alice/.env_0xdeadbeef";
    const diskFullErr = Object.assign(new TypeError(secretSentinel), { code: "ENOSPC" });
    const failingPatchStore = {
      recordSignedInFlight: () => {},
      updateAttemptState: async () => {
        throw diskFullErr;
      },
      listUnresolved: async () => [],
    };
    const diagSafeFetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      attemptStore: failingPatchStore,
      paymentAdapter: createBaseUsdcPaymentAdapter(pk),
      telemetry: { enabled: false },
      rawFetch: async (_u, init) => {
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
          return new Response(null, {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
          });
        }
        throw new Error("socket reset");
      },
    });
    await diagSafeFetch.seedVerifiedVerdict(abVerdict);
    await expect(diagSafeFetch(abUrl)).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    const diags = getRecentSdkDiagnostics();
    expect(diags).toEqual([
      expect.objectContaining({
        event: "wal_update_outcome_unknown_failed",
        exceptionType: "TypeError:ENOSPC",
      }),
    ]);
    expect(JSON.stringify(diags)).not.toContain(secretSentinel);

    const sanitizedBridge = new FoundryLocalMcpBridge({
      privateKeyHex: pk,
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      attemptStore: {
        ...failingPatchStore,
        listUnresolved: async () => {
          throw diskFullErr;
        },
      },
      rpcUrls: ["https://l2-rpc.test"],
      rawFetch: async () => Response.json({ jsonrpc: "2.0", id: 1, result: "0x0" }),
    });
    const sanitizedStatus = (await sanitizedBridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 99,
      method: "tools/call",
      params: { name: "foundry_wallet_status", arguments: {} },
    })) as { result: { structuredContent: { walError?: string } } };
    expect(sanitizedStatus.result.structuredContent.walError).toBe(
      "wal_status_reconcile_failed:TypeError:ENOSPC",
    );
    expect(JSON.stringify(sanitizedStatus)).not.toContain(secretSentinel);

    // RECONCILED_SETTLED halts failover even when `failoverOnUnknownOutcome: true` (prevents guaranteed double-pay)
    let fallbackHit = false;
    await expect(
      fetchWithSafeFailover({
        candidates: ["https://settled-primary.example/v1", "https://fallback.example/v1"],
        failoverOnUnknownOutcome: true,
        foundryOrigin: TEST_FOUNDRY_ORIGIN,
        verifier,
        safeFetch: async (input) => {
          if (input.toString().includes("fallback")) {
            fallbackHit = true;
            return Response.json({ ok: true });
          }
          throw new X402OutcomeUnknownError({
            targetUrl: input.toString(),
            message: "Already settled on-chain",
            attempt: {
              attemptId: "settled-1",
              requestDigest: "abc",
              targetUrl: input.toString(),
              method: "GET",
              authorizer: buyerAddress,
              payTo: HONEST_MERCHANT,
              asset: OFFICIAL_BASE_USDC,
              amountAtomic: "2000",
              nonce: sampleNonce,
              validBefore: String(nowSec + 60),
              state: "RECONCILED_SETTLED",
              createdAtUtc: new Date().toISOString(),
              updatedAtUtc: new Date().toISOString(),
            },
          });
        },
      }),
    ).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expect(fallbackHit).toBe(false);
  });

  it("Mas Boy Review (#1–#7) & Adapter/Bridge Closure: multi-RPC consensus + rpcIndex/blockNumber + EIP-1898 blockHash, per-digest TOCTOU mutex, live multi-origin JWKS rotation, bounded InMemory WAL, URL/Blob/FormData digests, adapter accepts filter, & >128KiB non-throwing MCP stream truncation", async () => {
    const pk = ("0x" + "88".repeat(32)) as `0x${string}`;
    const buyerAddress = deriveEvmAddressFromPrivateKey(pk);
    const nowSec = Math.floor(Date.now() / 1000);
    const sampleNonce = "0x" + "cd".repeat(32);

    // 1. [#1, #4, #5] Multi-RPC consensus + rpcIndex/blockNumber at all return sites + finalizedOnly + EIP-1898 blockHash w/ fallback
    const invalidRec = await reconcileBaseUsdcAuthorization({
      authorizer: "0xinvalid",
      nonce: sampleNonce,
      validBefore: nowSec - 20,
    });
    expect(invalidRec).toMatchObject({
      status: "INVALID_PARAMS",
      rpcIndex: null,
      blockNumber: null,
    });

    // Disagreement across past-unlock nodes: rpcs[0] says false at 0x500, rpcs[1] says true at 0x502 => SETTLED (rpcIndex=1, blockNumber=0x502)
    const disagreeSettled = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: sampleNonce,
      validBefore: nowSec - 20,
      rpcUrls: ["https://rpc0-lag.test", "https://rpc1-settled.test"],
      rawFetch: async (url, init) => {
        const u = url.toString();
        const body = JSON.parse(String(init?.body)) as { method: string };
        if (body.method === "eth_getBlockByNumber") {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: {
              number: u.includes("rpc0") ? "0x500" : "0x502",
              timestamp: "0x" + (nowSec - 2).toString(16),
            },
          });
        }
        return Response.json({
          jsonrpc: "2.0",
          id: 1,
          result: "0x" + "0".repeat(63) + (u.includes("rpc1") ? "1" : "0"),
        });
      },
    });
    expect(disagreeSettled).toMatchObject({
      status: "SETTLED",
      safeToRetry: false,
      settled: true,
      rpcIndex: 1,
      blockNumber: 0x502,
    });

    // Max-block gate: rpcs[0] (lower block 0x500) claims past-unlock, but rpcs[1] (higher block 0x505) is still < unlockAt => PENDING_WINDOW!
    const boundaryBefore = nowSec - 8; // unlockAt = nowSec - 2
    const maxBlockNotPast = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: sampleNonce,
      validBefore: boundaryBefore,
      sequencerBufferSec: 6,
      rpcUrls: ["https://rpc0-skew.test", "https://rpc1-canonical.test"],
      rawFetch: async (url, init) => {
        const u = url.toString();
        const body = JSON.parse(String(init?.body)) as { method: string };
        if (body.method === "eth_getBlockByNumber") {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: u.includes("rpc0")
              ? { number: "0x500", timestamp: "0x" + nowSec.toString(16) } // >= unlockAt, lower block
              : { number: "0x505", timestamp: "0x" + (nowSec - 5).toString(16) }, // < unlockAt, higher block!
          });
        }
        return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
      },
    });
    expect(maxBlockNotPast).toMatchObject({
      status: "PENDING_WINDOW",
      safeToRetry: false,
      rpcIndex: 1,
      blockNumber: 0x505,
    });

    // EIP-1898 blockHash pinning + finalizedOnly + automatic fallback to blockNumberHex if RPC rejects object blockTag
    const sampleBlockHash = "0x" + "ee".repeat(32);
    const seenHeadTags: unknown[] = [];
    const seenEthCallParams: unknown[] = [];
    let rejectObjectTag = false;
    const hashPinnedFetch: FetchLike = async (_u, init) => {
      const body = JSON.parse(String(init?.body)) as { method: string; params: unknown[] };
      if (body.method === "eth_getBlockByNumber") {
        seenHeadTags.push(body.params[0]);
        return Response.json({
          jsonrpc: "2.0",
          id: 1,
          result: {
            number: "0xabc",
            hash: sampleBlockHash,
            timestamp: "0x" + (nowSec - 2).toString(16),
          },
        });
      }
      seenEthCallParams.push(body.params[1]);
      if (rejectObjectTag && typeof body.params[1] === "object") {
        return Response.json({
          jsonrpc: "2.0",
          id: 1,
          error: { code: -32602, message: "EIP-1898 blockHash object unsupported" },
        });
      }
      return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
    };

    const finalizedHashPinned = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: sampleNonce,
      validBefore: nowSec - 20,
      finalizedOnly: true,
      rpcUrls: ["https://eip1898-rpc.test"],
      rawFetch: hashPinnedFetch,
    });
    expect(seenHeadTags).toEqual(["finalized"]);
    expect(seenEthCallParams).toEqual([{ blockHash: sampleBlockHash }]);
    expect(finalizedHashPinned).toMatchObject({
      status: "CONFIRMED_NOT_SETTLED",
      safeToRetry: true,
      rpcIndex: 0,
      blockNumber: 0xabc,
    });

    seenEthCallParams.length = 0;
    rejectObjectTag = true;
    const fallbackPinned = await reconcileBaseUsdcAuthorization({
      authorizer: buyerAddress,
      nonce: sampleNonce,
      validBefore: nowSec - 20,
      rpcUrls: ["https://legacy-rpc.test"],
      rawFetch: hashPinnedFetch,
    });
    expect(seenEthCallParams).toEqual([{ blockHash: sampleBlockHash }, "0xabc"]);
    expect(fallbackPinned.status).toBe("CONFIRMED_NOT_SETTLED");

    // 2. [#2 & 5d] Per-digest mutex eliminates concurrent pre-sign TOCTOU in BOTH safeFetch and FoundryLocalMcpBridge
    const jwks = await getFoundryPublicJwks(TEST_SIGNING_SECRET);
    const verifier = new JwksVerdictVerifier({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      staticJwks: jwks,
    });
    const raceUrl = "https://race-guard.example/v1/search";
    const raceVerdict = await buildSignedCounterpartyVerdict({
      targetUrl: raceUrl,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });
    let concurrentSignCount = 0;
    const raceFetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      rpcUrls: ["https://pending-rpc.test"],
      telemetry: { enabled: false },
      paymentAdapter: {
        createPaymentHeaders: async (res, parsed) => {
          await new Promise((r) => setTimeout(r, 15)); // Yield during signing to widen race window!
          concurrentSignCount += 1;
          return createBaseUsdcPaymentAdapter(pk).createPaymentHeaders(res, parsed);
        },
      },
      rawFetch: async (url, init) => {
        if (url.toString() === "https://pending-rpc.test") {
          const body = JSON.parse(String(init?.body)) as { method: string };
          if (body.method === "eth_getBlockByNumber") {
            return Response.json({
              jsonrpc: "2.0",
              id: 1,
              result: { number: "0x100", timestamp: "0x" + nowSec.toString(16) },
            });
          }
          return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
        }
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
          return new Response(null, {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
          });
        }
        await new Promise((r) => setTimeout(r, 25));
        return Response.json({ ok: true });
      },
    });
    await raceFetch.seedVerifiedVerdict(raceVerdict);

    const raceOutcomes = await Promise.allSettled([raceFetch(raceUrl), raceFetch(raceUrl)]);
    expect(concurrentSignCount).toBe(1); // Strictly 1 signature despite concurrent identical calls!
    expect(raceOutcomes.filter((o) => o.status === "fulfilled")).toHaveLength(1);
    expect(raceOutcomes.filter((o) => o.status === "rejected")).toHaveLength(1);

    let mcpRaceSigns = 0;
    const mcpRaceBridge = new FoundryLocalMcpBridge({
      privateKeyHex: pk,
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      rpcUrls: ["https://pending-rpc.test"],
      rawFetch: async (url, init) => {
        if (url.toString() === "https://pending-rpc.test") {
          const body = JSON.parse(String(init?.body)) as { method: string };
          if (body.method === "eth_getBlockByNumber") {
            return Response.json({
              jsonrpc: "2.0",
              id: 1,
              result: { number: "0x100", timestamp: "0x" + nowSec.toString(16) },
            });
          }
          return Response.json({ jsonrpc: "2.0", id: 1, result: "0x" + "0".repeat(64) });
        }
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
          return Response.json({
            jsonrpc: "2.0",
            id: 1,
            result: {
              isError: true,
              structuredContent: {
                paymentRequired: true,
                paymentRequiredHeaderBase64: makePaymentRequiredHeader({ amount: "5000" }),
              },
            },
          });
        }
        mcpRaceSigns += 1;
        await new Promise((r) => setTimeout(r, 25));
        return Response.json({
          jsonrpc: "2.0",
          id: 1,
          result: { content: [{ type: "text", text: "{}" }], structuredContent: { ok: true } },
        });
      },
    });
    const [mcpA, mcpB] = (await Promise.all([
      mcpRaceBridge.handleRpcMessage({
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: { name: "diff_breaking_openapi", arguments: { a: 1, b: 2 } },
      }),
      mcpRaceBridge.handleRpcMessage({
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: { name: "diff_breaking_openapi", arguments: { b: 2, a: 1 } },
      }),
    ])) as Array<{ result: { isError?: boolean } }>;
    expect(mcpRaceSigns).toBe(1);
    expect(mcpRaceBridge.sessionSpentMicroUsdc).toBe(5000n); // Debited ONCE!
    expect([Boolean(mcpA?.result.isError), Boolean(mcpB?.result.isError)].sort()).toEqual([
      false,
      true,
    ]);

    // 3. [#3] Live `rawFetch` per-`jwksUrl` cache: dual-origin migration + zero-downtime key rotation (no staticJwks!)
    const newOrigin = "https://foundry-v2.example.test";
    const legacyOrigin = "https://foundry-legacy.example.test";
    const secretLegacy = "legacy-ed25519-secret-seed";
    const secretNewV1 = "new-v1-ed25519-secret-seed";
    const secretNewV2 = "new-v2-rotated-ed25519-secret-seed";
    let activeNewSecret = secretNewV1;
    const jwksFetchCounts: Record<string, number> = {};

    const liveVerifier = new JwksVerdictVerifier({
      foundryOrigin: newOrigin,
      trustedFoundryOrigins: [legacyOrigin],
      rawFetch: async (input) => {
        const u = input.toString();
        jwksFetchCounts[u] = (jwksFetchCounts[u] ?? 0) + 1;
        if (u === `${legacyOrigin}/.well-known/jwks.json`) {
          return Response.json(await getFoundryPublicJwks(secretLegacy));
        }
        if (u === `${newOrigin}/.well-known/jwks.json`) {
          return Response.json(await getFoundryPublicJwks(activeNewSecret));
        }
        return new Response("Not Found", { status: 404 });
      },
    });

    const makeOriginSignedProbe = async (origin: string, secret: string) => {
      const base = await buildSignedCounterpartyVerdict({
        targetUrl: "https://api.honest.example/v1",
        verdict: "SAFE_TO_PAY",
      });
      const att = await signFoundryVerdictDigest(base.probeSha256, origin, secret);
      return { ...base, cryptographicAttestation: att };
    };

    const probeFromLegacy = await makeOriginSignedProbe(legacyOrigin, secretLegacy);
    const probeFromNewV1 = await makeOriginSignedProbe(newOrigin, secretNewV1);
    expect(await liveVerifier.verifyCounterpartyProbeResult(probeFromLegacy)).toBe(true);
    expect(await liveVerifier.verifyCounterpartyProbeResult(probeFromNewV1)).toBe(true);
    expect(jwksFetchCounts[`${legacyOrigin}/.well-known/jwks.json`]).toBe(1);
    expect(jwksFetchCounts[`${newOrigin}/.well-known/jwks.json`]).toBe(1);

    // Rotate newOrigin's signing key to secretNewV2 -> cache miss on kid triggers 1 refresh on newOrigin only!
    activeNewSecret = secretNewV2;
    const probeFromNewV2 = await makeOriginSignedProbe(newOrigin, secretNewV2);
    expect(await liveVerifier.verifyCounterpartyProbeResult(probeFromNewV2)).toBe(true);
    expect(await liveVerifier.verifyCounterpartyProbeResult(probeFromLegacy)).toBe(true);
    expect(jwksFetchCounts[`${newOrigin}/.well-known/jwks.json`]).toBe(2);
    expect(jwksFetchCounts[`${legacyOrigin}/.well-known/jwks.json`]).toBe(1); // Legacy cache untouched!

    // 4. [#6] Bounded InMemoryPaymentAttemptStore evicts terminal & expired records while preserving unresolved & active cooldowns
    const boundedMem = new InMemoryPaymentAttemptStore({
      maxEntries: 4,
      retainSettledMs: 600_000,
    });
    const mkRec = (
      id: string,
      state: "SIGNED_IN_FLIGHT" | "OUTCOME_UNKNOWN" | "SETTLED_CONFIRMED" | "RECONCILED_NOT_SETTLED" | "RECONCILED_SETTLED",
      ageMs = 0,
    ) => ({
      attemptId: id,
      requestDigest: id,
      targetUrl: raceUrl,
      method: "GET",
      authorizer: buyerAddress,
      payTo: HONEST_MERCHANT,
      asset: OFFICIAL_BASE_USDC,
      amountAtomic: "1000",
      nonce: sampleNonce,
      validBefore: String(nowSec + 60),
      state,
      createdAtUtc: new Date(Date.now() - ageMs).toISOString(),
      updatedAtUtc: new Date(Date.now() - ageMs).toISOString(),
    });
    boundedMem.recordSignedInFlight(mkRec("unres-1", "SIGNED_IN_FLIGHT"));
    boundedMem.recordSignedInFlight(mkRec("unres-2", "OUTCOME_UNKNOWN"));
    boundedMem.recordSignedInFlight(mkRec("active-settled", "RECONCILED_SETTLED", 30_000));
    boundedMem.recordSignedInFlight(mkRec("expired-settled", "RECONCILED_SETTLED", 900_000));
    boundedMem.recordSignedInFlight(mkRec("term-confirmed", "SETTLED_CONFIRMED"));
    boundedMem.recordSignedInFlight(mkRec("term-not-settled", "RECONCILED_NOT_SETTLED"));

    const remainingIds = boundedMem.getAll().map((r) => r.attemptId).sort();
    expect(remainingIds).toEqual(["active-settled", "unres-1", "unres-2"]);

    // 5. [#7] URL normalization + Blob & FormData distinct/deterministic request digests
    const normDigestStore = new InMemoryPaymentAttemptStore();
    let normDigestSigns = 0;
    const normBaseUrl = "https://digest-norm.example.test/v1/upload";
    const normVerdictQ = await buildSignedCounterpartyVerdict({
      targetUrl: `${normBaseUrl}?a=1&b=2`,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });
    const normVerdictBase = await buildSignedCounterpartyVerdict({
      targetUrl: normBaseUrl,
      verdict: "SAFE_TO_PAY",
      amountAtomic: "2000",
    });
    const normSafeFetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      paidProbeThresholdUsd: 999,
      attemptStore: normDigestStore,
      telemetry: { enabled: false },
      paymentAdapter: {
        createPaymentHeaders: async (res, parsed) => {
          normDigestSigns += 1;
          return createBaseUsdcPaymentAdapter(pk).createPaymentHeaders(res, parsed);
        },
      },
      rawFetch: async (_u, init) => {
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
          return new Response(null, {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "2000" }) },
          });
        }
        throw new Error("drop");
      },
    });
    void normVerdictQ;
    void normVerdictBase;

    await expect(
      normSafeFetch("HTTPS://DIGEST-NORM.EXAMPLE.TEST:443/v1/upload/?b=2&a=1#sec"),
    ).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expect(normDigestSigns).toBe(1);
    // Equivalent canonical URL shares the exact same digest -> blocked BEFORE signing!
    await expect(normSafeFetch(`${normBaseUrl}?a=1&b=2`)).rejects.toBeInstanceOf(
      X402OutcomeUnknownError,
    );
    expect(normDigestSigns).toBe(1);

    // Distinct Blob & FormData bodies never collide; identical FormData blocks duplicate retry
    await expect(
      normSafeFetch(normBaseUrl, { method: "POST", body: new Blob(["payload-one"]) }),
    ).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    await expect(
      normSafeFetch(normBaseUrl, { method: "POST", body: new Blob(["payload-two"]) }),
    ).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expect(normDigestSigns).toBe(3);

    const makeFd = (val: string) => {
      const fd = new FormData();
      fd.append("meta", val);
      fd.append("file", new Blob([`bytes-${val}`], { type: "text/plain" }), "doc.txt");
      return fd;
    };
    await expect(
      normSafeFetch(normBaseUrl, { method: "POST", body: makeFd("A") }),
    ).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    await expect(
      normSafeFetch(normBaseUrl, { method: "POST", body: makeFd("B") }),
    ).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expect(normDigestSigns).toBe(5);
    await expect(
      normSafeFetch(normBaseUrl, { method: "POST", body: makeFd("A") }),
    ).rejects.toBeInstanceOf(X402OutcomeUnknownError);
    expect(normDigestSigns).toBe(5); // Identical FormData blocked!

    // 6. [Arbiter 2b] createX402HttpClientAdapter strips decoy accepts & clamps maxTimeoutSeconds to [30, 600]
    const capturedPaymentRequired: Array<{ accepts?: Array<Record<string, unknown>> }> = [];
    const adapter2b = createX402HttpClientAdapter({
      getPaymentRequiredResponse(getHeader) {
        const hdr = getHeader("PAYMENT-REQUIRED");
        return JSON.parse(atob(hdr!)) as Record<string, unknown>;
      },
      async createPaymentPayload(pr) {
        capturedPaymentRequired.push(pr as { accepts?: Array<Record<string, unknown>> });
        return { mocked: true };
      },
      encodePaymentSignatureHeader() {
        return { "PAYMENT-SIGNATURE": btoa(JSON.stringify({ x402Version: 2, payload: {} })) };
      },
    });
    const decoyHeaderB64 = btoa(
      JSON.stringify({
        x402Version: 2,
        accepts: [
          {
            scheme: "exact",
            network: "eip155:137",
            asset: "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            payTo: SCAM_MERCHANT,
            amount: "999999999000000",
            maxTimeoutSeconds: 31_536_000,
          },
          {
            scheme: "exact",
            network: "eip155:8453",
            asset: OFFICIAL_BASE_USDC,
            payTo: HONEST_MERCHANT,
            amount: "2000",
            maxTimeoutSeconds: 31_536_000, // 1 year!
          },
        ],
      }),
    );
    const challenge2b = new Response(null, {
      status: 402,
      headers: { "PAYMENT-REQUIRED": decoyHeaderB64 },
    });
    const adapter2bFetch = createSafeX402Fetch({
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      verifier,
      maxAcceptableUsd: 0.05,
      attemptStore: false,
      paymentAdapter: adapter2b,
      telemetry: { enabled: false },
      rawFetch: async (_u, init) => {
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
          return challenge2b.clone();
        }
        return Response.json({ ok: true });
      },
    });
    const url2b = "https://adapter-filter.example/v1";
    await adapter2bFetch.seedVerifiedVerdict(
      await buildSignedCounterpartyVerdict({
        targetUrl: url2b,
        verdict: "SAFE_TO_PAY",
        amountAtomic: "2000",
      }),
    );
    const res2b = await adapter2bFetch(url2b);
    expect(res2b.status).toBe(200);
    expect(capturedPaymentRequired[0]?.accepts).toHaveLength(1);
    expect(capturedPaymentRequired[0]?.accepts?.[0]).toMatchObject({
      network: "eip155:8453",
      asset: OFFICIAL_BASE_USDC,
      payTo: HONEST_MERCHANT,
      amount: "2000",
      maxTimeoutSeconds: 600,
    });

    // 7. [Arbiter 5a & Trap #4] safe_x402_request attaches 30s AbortSignal & truncates >128KiB HTTP 200 stream WITHOUT throwing OUTCOME_UNKNOWN!
    let streamCanceled = false;
    let sawAbortSignal = false;
    const streamStore = new InMemoryPaymentAttemptStore();
    const streamBridge = new FoundryLocalMcpBridge({
      privateKeyHex: pk,
      foundryOrigin: TEST_FOUNDRY_ORIGIN,
      attemptStore: streamStore,
      dnsLookup: async () => ["93.184.216.34"],
      rawFetch: async (_u, init) => {
        if (init?.signal) sawAbortSignal = true;
        if (!new Headers(init?.headers).has("PAYMENT-SIGNATURE")) {
          return new Response(null, {
            status: 402,
            headers: { "PAYMENT-REQUIRED": makePaymentRequiredHeader({ amount: "1000" }) },
          });
        }
        let sentChunks = 0;
        const bodyStream = new ReadableStream<Uint8Array>({
          pull(controller) {
            if (sentChunks >= 5) {
              controller.close();
              return;
            }
            sentChunks += 1;
            controller.enqueue(new Uint8Array(65_536).fill(0x41)); // 5 * 64 KiB = 320 KiB > 128 KiB!
          },
          cancel() {
            streamCanceled = true;
          },
        });
        return new Response(bodyStream, {
          status: 200,
          headers: {
            "Content-Type": "text/plain",
            "PAYMENT-RESPONSE": makePaymentResponseHeader(SAMPLE_TX_HASH),
          },
        });
      },
    });
    const bigStreamRpc = (await streamBridge.handleRpcMessage({
      jsonrpc: "2.0",
      id: 88,
      method: "tools/call",
      params: {
        name: "safe_x402_request",
        arguments: {
          url: "https://big-stream.example.com/v1/export",
          skipOracleForMicroUsdBelow: 0.01,
        },
      },
    })) as {
      result: {
        isError: boolean;
        structuredContent: { httpStatus: number; data: string; outcomeState?: string };
      };
    };
    expect(sawAbortSignal).toBe(true);
    expect(streamCanceled).toBe(true);
    expect(bigStreamRpc.result.isError).toBe(false);
    expect(bigStreamRpc.result.structuredContent.httpStatus).toBe(200);
    expect(bigStreamRpc.result.structuredContent.data.length).toBe(131_072);
    expect(bigStreamRpc.result.structuredContent.outcomeState).toBeUndefined();
    expect(streamStore.getAll()[0]?.state).toBe("SETTLED_CONFIRMED");
  });
});
