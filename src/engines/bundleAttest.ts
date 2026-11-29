import type { Schema } from "@cfworker/json-schema";
import { validateJsonSchema, type SchemaDraft } from "./schema.js";
import { evaluatePreActionPolicy, type PolicyRuleSet } from "./policy.js";
import { verifyDoubleEntryLedger, type LedgerEntry } from "./ledger.js";
import { attestArtifact, type AttestationReceipt } from "./icpBridge.js";

/**
 * Gen-2 Engine 5 (High-Ticket $0.05): All-in-One Deterministic Compliance &
 * ICP On-Chain Attestation Bundle.
 *
 * Atomically executes:
 *  1. JSON Schema validation (optional)
 *  2. Pre-action Policy & Injection Guardrail check (optional)
 *  3. Exact BigInt Double-Entry Ledger check (optional)
 *  4. If ALL enabled checks pass, anchors the canonical bundle digest on
 *     the tamper-proof Internet Computer (ICP) attestation oracle.
 */

export interface BundleAttestRequest {
  agentId: string;
  artifactType: string;
  action?: string;
  amountUsd?: number;
  payload: unknown;
  schema?: Schema;
  draft?: SchemaDraft;
  policy?: PolicyRuleSet;
  ledgerEntries?: LedgerEntry[];
  ledgerPrecision?: number;
  policyVersion?: string;
}

export interface BundleAttestResult {
  allPassed: boolean;
  checks: {
    schema: { ran: boolean; passed: boolean; errorCount: number };
    policy: { ran: boolean; passed: boolean; violationCount: number };
    ledger: { ran: boolean; passed: boolean; errorCount: number };
  };
  details: {
    schemaErrors: unknown[];
    policyViolations: unknown[];
    ledgerErrors: string[];
  };
  attestation: AttestationReceipt | null;
}

export async function runComplianceAttestBundle(
  req: BundleAttestRequest,
  icpConfig: {
    icpOracleBaseUrl?: string;
    icpSharedSecret?: string;
  },
): Promise<BundleAttestResult> {
  let schemaPassed = true;
  let schemaErrors: unknown[] = [];
  const runSchema = Boolean(req.schema);
  if (req.schema) {
    const res = await validateJsonSchema({
      schema: req.schema,
      payload: req.payload,
      draft: req.draft,
    });
    schemaPassed = res.valid;
    schemaErrors = res.errors;
  }

  let policyPassed = true;
  let policyViolations: unknown[] = [];
  const runPolicy = Boolean(req.policy);
  if (req.policy) {
    const res = await evaluatePreActionPolicy({
      agentId: req.agentId,
      action: req.action ?? req.artifactType,
      amountUsd: req.amountUsd,
      arguments:
        typeof req.payload === "object" && req.payload !== null
          ? (req.payload as Record<string, unknown>)
          : { value: req.payload },
      policy: req.policy,
    });
    policyPassed = res.decision === "ALLOW";
    policyViolations = res.violations;
  }

  let ledgerPassed = true;
  let ledgerErrors: string[] = [];
  const runLedger = Array.isArray(req.ledgerEntries) && req.ledgerEntries.length > 0;
  if (runLedger) {
    const res = verifyDoubleEntryLedger({
      entries: req.ledgerEntries!,
      precision: req.ledgerPrecision ?? 2,
    });
    ledgerPassed = res.valid;
    ledgerErrors = res.errors;
  }

  const allPassed = schemaPassed && policyPassed && ledgerPassed;

  let attestation: AttestationReceipt | null = null;
  if (allPassed) {
    attestation = await attestArtifact(
      {
        agentId: req.agentId,
        artifactType: `bundle:${req.artifactType}`,
        payload: {
          payload: req.payload,
          checksPassed: { schema: runSchema, policy: runPolicy, ledger: runLedger },
        },
        policyVersion: req.policyVersion ?? "bundle-v1",
      },
      icpConfig,
    );
  }

  return {
    allPassed,
    checks: {
      schema: { ran: runSchema, passed: schemaPassed, errorCount: schemaErrors.length },
      policy: { ran: runPolicy, passed: policyPassed, violationCount: policyViolations.length },
      ledger: { ran: runLedger, passed: ledgerPassed, errorCount: ledgerErrors.length },
    },
    details: {
      schemaErrors,
      policyViolations,
      ledgerErrors,
    },
    attestation,
  };
}
