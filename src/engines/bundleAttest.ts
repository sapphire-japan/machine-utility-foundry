import type { Schema } from "@cfworker/json-schema";
import { canonicalHash } from "./canonical.js";
import { validateJsonSchema, type SchemaDraft } from "./schema.js";
import { evaluatePreActionPolicy, type PolicyRuleSet } from "./policy.js";
import { verifyDoubleEntryLedger, type LedgerEntry } from "./ledger.js";
import { attestArtifact, type AttestationReceipt } from "./icpBridge.js";

/**
 * Hardened High-Assurance Compliance & ICP On-Chain Attestation Bundle ($0.05).
 *
 * Audit fixes:
 *  - Requires at least one active check (schema, policy, or ledger) so callers
 *    cannot forge empty-policy "allPassed" certificates.
 *  - Computes and anchors `rulesCommitmentSha256` (covering both schema & policy)
 *    directly into the ICP on-chain record for third-party verifiability.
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
  rulesCommitmentSha256: string;
  checks: {
    schema: { ran: boolean; passed: boolean; errorCount: number; schemaSha256: string | null };
    policy: { ran: boolean; passed: boolean; violationCount: number; policySha256: string | null };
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
    icpOracleBaseUrl: string;
    icpSharedSecret?: string;
    publicOrigin: string;
    payerAddress?: string | null;
  },
): Promise<BundleAttestResult> {
  const runSchema = Boolean(req.schema);
  const runPolicy = Boolean(req.policy && Object.keys(req.policy).length > 0);
  const runLedger = Array.isArray(req.ledgerEntries) && req.ledgerEntries.length > 0;

  if (!runSchema && !runPolicy && !runLedger) {
    throw new Error(
      "Bundle requires at least one non-empty verification rule: 'schema', 'policy', or 'ledgerEntries'.",
    );
  }

  let schemaPassed = true;
  let schemaErrors: unknown[] = [];
  let schemaSha256: string | null = null;
  if (runSchema && req.schema) {
    const res = await validateJsonSchema({
      schema: req.schema,
      payload: req.payload,
      draft: req.draft,
    });
    schemaPassed = res.valid;
    schemaErrors = res.errors;
    schemaSha256 = res.digests.schemaSha256;
  }

  let policyPassed = true;
  let policyViolations: unknown[] = [];
  let policySha256: string | null = null;
  if (runPolicy && req.policy) {
    const [{ sha256 }, res] = await Promise.all([
      canonicalHash(req.policy),
      evaluatePreActionPolicy({
        agentId: req.agentId,
        action: req.action ?? req.artifactType,
        amountUsd: req.amountUsd,
        arguments:
          typeof req.payload === "object" && req.payload !== null
            ? (req.payload as Record<string, unknown>)
            : { value: req.payload },
        policy: req.policy,
      }),
    ]);
    policySha256 = sha256;
    policyPassed = res.decision === "ALLOW";
    policyViolations = res.violations;
  }

  let ledgerPassed = true;
  let ledgerErrors: string[] = [];
  if (runLedger) {
    const res = verifyDoubleEntryLedger({
      entries: req.ledgerEntries!,
      precision: req.ledgerPrecision ?? 2,
    });
    ledgerPassed = res.valid;
    ledgerErrors = res.errors;
  }

  const { sha256: rulesCommitmentSha256 } = await canonicalHash({
    schemaSha256,
    policySha256,
    ledgerChecked: runLedger,
  });

  const allPassed = schemaPassed && policyPassed && ledgerPassed;

  let attestation: AttestationReceipt | null = null;
  if (allPassed) {
    attestation = await attestArtifact(
      {
        agentId: req.agentId,
        artifactType: `bundle:${req.artifactType}`,
        payload: {
          payload: req.payload,
          rulesCommitmentSha256,
          checksPassed: { schema: runSchema, policy: runPolicy, ledger: runLedger },
        },
        policyVersion: req.policyVersion ?? "bundle-v2",
      },
      {
        ...icpConfig,
        schemaSha256Override: rulesCommitmentSha256,
      },
    );
  }

  return {
    allPassed,
    rulesCommitmentSha256,
    checks: {
      schema: { ran: runSchema, passed: schemaPassed, errorCount: schemaErrors.length, schemaSha256 },
      policy: { ran: runPolicy, passed: policyPassed, violationCount: policyViolations.length, policySha256 },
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
