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

/**
 * Hardened Apify Actor v1.0.1 (Zero-Trust + Strict Billing Enforcement).
 */

type Operation =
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

await Actor.init();

try {
  const input = await Actor.getInput<ActorInput>();
  if (!input || !input.operation || typeof input.params !== "object" || input.params === null) {
    await Actor.fail("Input must include 'operation' and 'params' (object).");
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
      charged = Boolean(res);
      if (isPpeActive && !charged) {
        await Actor.fail(`Pay-Per-Event charge for '${chargeEvent}' was not confirmed.`);
        process.exit(1);
      }
    } catch (err) {
      if (isPpeActive) {
        await Actor.fail(
          `Billing charge failed (failing closed): ${err instanceof Error ? err.message : String(err)}`,
        );
        process.exit(1);
      }
    }
  }

  let output: unknown;
  switch (input.operation) {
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
      provider: "https://machine-utility-foundry.meritoriousmatrix00.workers.dev",
      manifest: "https://machine-utility-foundry.meritoriousmatrix00.workers.dev/.well-known/x402",
      statefulSharedBudgetGuard: "POST https://machine-utility-foundry.meritoriousmatrix00.workers.dev/v1/state/budget-guard ($0.015 Base USDC)",
      icpOnChainAttestation: "POST https://machine-utility-foundry.meritoriousmatrix00.workers.dev/v1/attest/artifact ($0.01 Base USDC)",
      icpComplianceBundle: "POST https://machine-utility-foundry.meritoriousmatrix00.workers.dev/v1/attest/bundle ($0.05 Base USDC)",
    },
    executedAtUtc: new Date().toISOString(),
  });
} finally {
  await Actor.exit();
}
