import { Actor } from "apify";
import {
  probeX402Counterparty,
  type CounterpartyProbeRequest,
} from "./engines/x402Counterparty.js";
import {
  runEvmPreflightGuard,
  type EvmPreflightRequest,
} from "./engines/evmPreflight.js";
import {
  diffOpenApiContracts,
  type OpenApiDiffRequest,
} from "./engines/openapiDiff.js";
import {
  recommendX402Endpoints,
  type RecommendX402Request,
} from "./engines/x402Recommend.js";

/**
 * Hardened Apify Actor v1.1.2 (Zero-Trust + Strict Fail-Closed Billing Enforcement).
 *
 * v3/v4 Audit Fix:
 *  - Eliminates free-compute cannibalization on Apify Cloud: when `APIFY_IS_AT_HOME === "1"`
 *    and `ALLOW_UNMONETIZED_APIFY !== "true"`, execution is strictly gated on a confirmed
 *    Pay-Per-Event (`charged === true`) billing event. Unmonetized cloud invocations fail
 *    closed immediately (<50ms) and emit structured routing to the live x402 Base USDC gateway.
 */

type Operation =
  | "recommend_x402_api"
  | "x402_counterparty_probe"
  | "evm_preflight_guard"
  | "diff_breaking_openapi";

interface ActorInput {
  operation: Operation;
  params: Record<string, unknown>;
}

interface ChargingManagerCompat {
  getPricingInfo?: () => { isPayPerEvent?: boolean };
}

const X402_GATEWAY = "https://machine-utility-foundry.meritoriousmatrix00.workers.dev";

await Actor.init();

try {
  const input = await Actor.getInput<ActorInput>();
  if (!input || !input.operation || typeof input.params !== "object" || input.params === null || Array.isArray(input.params)) {
    await Actor.fail("Input must include 'operation' and 'params' (JSON object).");
    process.exit(1);
  }

  // Pre-validate required fields BEFORE charging the user's Pay-Per-Event budget!
  const p = input.params;
  if (input.operation === "recommend_x402_api") {
    if (typeof p.need !== "string" || p.need.trim().length < 2 || p.need.trim().length > 300) {
      await Actor.fail("recommend_x402_api requires params.need (string, 2..300 chars) prior to billing.");
      process.exit(1);
    }
  } else if (input.operation === "x402_counterparty_probe") {
    if (typeof p.targetUrl !== "string" || !p.targetUrl.trim()) {
      await Actor.fail("x402_counterparty_probe requires params.targetUrl (https:// string) prior to billing.");
      process.exit(1);
    }
  } else if (input.operation === "evm_preflight_guard") {
    if (typeof p.from !== "string" || typeof p.to !== "string") {
      await Actor.fail("evm_preflight_guard requires params.from and params.to (0x addresses) prior to billing.");
      process.exit(1);
    }
  } else if (input.operation === "diff_breaking_openapi") {
    if (typeof p.previous !== "object" || !p.previous || typeof p.current !== "object" || !p.current) {
      await Actor.fail("diff_breaking_openapi requires params.previous and params.current objects prior to billing.");
      process.exit(1);
    }
  } else {
    await Actor.fail(`Unsupported operation: ${String(input.operation)}`);
    process.exit(1);
  }

  let chargeEvent = "oracle-probe";
  if (input.operation === "evm_preflight_guard" || input.operation === "diff_breaking_openapi") {
    chargeEvent = "preflight-audit";
  }

  const isApifyCloud = process.env.APIFY_IS_AT_HOME === "1";
  const allowUnmonetized = process.env.ALLOW_UNMONETIZED_APIFY === "true";
  const actorCompat = Actor as unknown as {
    getChargingManager?: () => ChargingManagerCompat;
  };
  const chargingMgr =
    typeof actorCompat.getChargingManager === "function"
      ? actorCompat.getChargingManager()
      : null;
  const pricingInfo = chargingMgr?.getPricingInfo?.();
  const isPpeActive = Boolean(pricingInfo && pricingInfo.isPayPerEvent);

  let charged = false;
  if (isPpeActive || (isApifyCloud && !allowUnmonetized)) {
    try {
      const res = await Actor.charge({ eventName: chargeEvent });
      if (
        res &&
        typeof res === "object" &&
        "eventChargeLimitReached" in res &&
        Boolean((res as { eventChargeLimitReached?: boolean }).eventChargeLimitReached)
      ) {
        await Actor.fail("User Pay-Per-Event budget limit reached prior to execution.");
        process.exit(1);
      }
      charged = Boolean(res) && isPpeActive;
    } catch (err) {
      await Actor.fail(
        `Billing charge failed (failing closed): ${err instanceof Error ? err.message : String(err)}`,
      );
      process.exit(1);
    }

    if (!charged) {
      await Actor.pushData({
        operation: input.operation,
        charged: false,
        paymentRequired: true,
        message:
          "Unmonetized execution on Apify Cloud is disabled (fail-closed). Invoke the live x402 v2 Base Mainnet USDC endpoints directly (no account or API key required).",
        x402DirectEndpoints: {
          manifest: `${X402_GATEWAY}/.well-known/x402`,
          openapi: `${X402_GATEWAY}/openapi.json`,
          mcpHub: `${X402_GATEWAY}/mcp`,
          x402CounterpartyOracle: `POST ${X402_GATEWAY}/v1/oracle/x402-counterparty ($0.005 USDC)`,
          evmPreflightGuard: `POST ${X402_GATEWAY}/v1/guard/evm-preflight ($0.01 USDC)`,
          diffBreakingOpenApi: `POST ${X402_GATEWAY}/v1/diff/breaking-openapi ($0.01 USDC)`,
          statefulBudgetGuard: `POST ${X402_GATEWAY}/v1/state/budget-guard ($0.005 USDC)`,
        },
      });
      await Actor.fail(
        `Pay-Per-Event monetization is not active on this Actor; use x402 Base USDC endpoint at ${X402_GATEWAY}/.well-known/x402.`,
      );
      process.exit(1);
    }
  }

  let output: unknown;
  switch (input.operation) {
    case "recommend_x402_api":
      output = await recommendX402Endpoints(input.params as unknown as RecommendX402Request, {
        charged,
      });
      break;
    case "x402_counterparty_probe":
      output = await probeX402Counterparty(input.params as unknown as CounterpartyProbeRequest);
      break;
    case "evm_preflight_guard":
      output = await runEvmPreflightGuard(input.params as unknown as EvmPreflightRequest);
      break;
    case "diff_breaking_openapi":
      output = diffOpenApiContracts(input.params as unknown as OpenApiDiffRequest);
      break;
    default:
      await Actor.fail(`Unsupported operation: ${String(input.operation)}`);
      process.exit(1);
  }

  await Actor.pushData({
    operation: input.operation,
    chargedEvent: chargeEvent,
    charged,
    result: output,
    paidX402UpgradeEndpoints: {
      provider: X402_GATEWAY,
      manifest: `${X402_GATEWAY}/.well-known/x402`,
      jwks: `${X402_GATEWAY}/.well-known/jwks.json`,
      statefulSharedBudgetGuard: `POST ${X402_GATEWAY}/v1/state/budget-guard ($0.005 Base USDC)`,
      icpOnChainAttestation: `POST ${X402_GATEWAY}/v1/attest/artifact ($0.005 Base USDC)`,
      icpComplianceBundle: `POST ${X402_GATEWAY}/v1/attest/bundle ($0.015 Base USDC)`,
    },
    executedAtUtc: new Date().toISOString(),
  });
} finally {
  await Actor.exit();
}
