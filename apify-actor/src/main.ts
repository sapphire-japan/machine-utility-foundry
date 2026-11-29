import { Actor } from "apify";
import { validateJsonSchema, type SchemaValidationRequest } from "./engines/schema.js";
import { validateAndComputeCron, type CronValidationRequest } from "./engines/cron.js";
import {
  verifyDoubleEntryLedger,
  allocateExactProportional,
  type LedgerVerifyRequest,
  type AllocationRequest,
} from "./engines/ledger.js";
import { attestArtifact, type AttestArtifactRequest } from "./engines/icpBridge.js";
import { evaluatePreActionPolicy, type PolicyCheckRequest } from "./engines/policy.js";
import { diffOpenApiContracts, type OpenApiDiffRequest } from "./engines/openapiDiff.js";
import { solveTaskDag, type DagSolveRequest } from "./engines/dagSolver.js";
import { solveScheduleWindows, type ScheduleWindowsRequest } from "./engines/intervals.js";
import {
  runComplianceAttestBundle,
  type BundleAttestRequest,
} from "./engines/bundleAttest.js";

type Operation =
  | "validate_schema"
  | "validate_cron"
  | "validate_ledger"
  | "allocate_proportional"
  | "attest_artifact"
  | "guard_policy"
  | "diff_breaking_openapi"
  | "solve_task_dag"
  | "solve_schedule_windows"
  | "attest_compliance_bundle";

interface ActorInput {
  operation: Operation;
  params: Record<string, unknown>;
}

async function safeCharge(eventName: string): Promise<boolean> {
  try {
    const result = await Actor.charge({ eventName });
    return Boolean(result);
  } catch {
    return false;
  }
}

await Actor.init();

try {
  const input = await Actor.getInput<ActorInput>();
  if (!input || !input.operation || typeof input.params !== "object" || input.params === null) {
    await Actor.fail("Input must include 'operation' and 'params' (object).");
    process.exit(1);
  }

  const icpConfig = {
    icpOracleBaseUrl: process.env.ICP_ORACLE_BASE_URL,
    icpSharedSecret: process.env.ICP_ORACLE_SHARED_SECRET,
  };

  let output: unknown;
  let chargeEvent = "verification-run";

  switch (input.operation) {
    case "validate_schema":
      output = await validateJsonSchema(input.params as unknown as SchemaValidationRequest);
      break;
    case "validate_cron":
      output = validateAndComputeCron(input.params as unknown as CronValidationRequest);
      break;
    case "validate_ledger":
      output = verifyDoubleEntryLedger(input.params as unknown as LedgerVerifyRequest);
      break;
    case "allocate_proportional":
      output = allocateExactProportional(input.params as unknown as AllocationRequest);
      break;
    case "attest_artifact":
      chargeEvent = "onchain-attestation";
      output = await attestArtifact(input.params as unknown as AttestArtifactRequest, icpConfig);
      break;
    case "guard_policy":
      chargeEvent = "verification-run";
      output = await evaluatePreActionPolicy(input.params as unknown as PolicyCheckRequest);
      break;
    case "diff_breaking_openapi":
      chargeEvent = "solver-run";
      output = diffOpenApiContracts(input.params as unknown as OpenApiDiffRequest);
      break;
    case "solve_task_dag":
      chargeEvent = "solver-run";
      output = solveTaskDag(input.params as unknown as DagSolveRequest);
      break;
    case "solve_schedule_windows":
      chargeEvent = "solver-run";
      output = solveScheduleWindows(input.params as unknown as ScheduleWindowsRequest);
      break;
    case "attest_compliance_bundle":
      chargeEvent = "compliance-bundle";
      output = await runComplianceAttestBundle(
        input.params as unknown as BundleAttestRequest,
        icpConfig,
      );
      break;
    default:
      await Actor.fail(`Unsupported operation: ${String(input.operation)}`);
      process.exit(1);
  }

  await safeCharge(chargeEvent);
  await Actor.pushData({
    operation: input.operation,
    chargedEvent: chargeEvent,
    result: output,
    executedAtUtc: new Date().toISOString(),
  });
} finally {
  await Actor.exit();
}
