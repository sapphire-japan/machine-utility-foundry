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
 * Hardened Apify Actor v1.0 (Zero-Trust: NO ICP write secrets stored in external container).
 * Provides 3 non-locally-replaceable live/contract-audit tools for AI agents:
 *  1. x402_counterparty_probe ($0.01) - Live x402 endpoint liveness & USDC contract audit
 *  2. evm_preflight_guard ($0.02)     - Base Mainnet eth_call simulation & approval trap guard
 *  3. diff_breaking_openapi ($0.02)   - $ref & allOf resolving OpenAPI 3.x breaking-change diff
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

  // Charge BEFORE executing external RPC/HTTP work if monetization is enabled
  let charged = false;
  try {
    const res = await Actor.charge({ eventName: chargeEvent });
    if (res && typeof res === "object" && "eventChargeLimitReached" in res && res.eventChargeLimitReached) {
      await Actor.fail("User budget charge limit reached prior to execution.");
      process.exit(0);
    }
    charged = Boolean(res);
  } catch {
    // Unmonetized / free testing phase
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
