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
 *
 * Red-Team v2 Audit Fixes:
 *  - No longer silently swallows `Actor.charge()` failures in monetized runs.
 *  - Shares identical hardened `security.ts` (including Node DNS-rebinding IP check),
 *    bounded 64 KB response stream reader, and fail-closed Base EVM preflight guard.
 */

type Operation =
  | "x402_counterparty_probe"
  | "evm_preflight_guard"
  | "diff_breaking_openapi";

interface ActorInput {
  operation: Operation;
  params: Record<string, unknown>;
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

  // Enforce PPE charging BEFORE executing external RPC/HTTP work.
  // Unlike v1.0, errors are NOT silently ignored on Apify Cloud when PPE is active.
  const isApifyCloud = process.env.APIFY_IS_AT_HOME === "1";
  const allowUnmonetized = process.env.ALLOW_UNMONETIZED_APIFY === "true";
  const chargingMgr =
    typeof Actor.getChargingManager === "function" ? Actor.getChargingManager() : null;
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
        res.eventChargeLimitReached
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
    executedAtUtc: new Date().toISOString(),
  });
} finally {
  await Actor.exit();
}
