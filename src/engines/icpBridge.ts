import { canonicalHash } from "./canonical.js";
import { validateJsonSchema, type SchemaDraft } from "./schema.js";
import type { Schema } from "@cfworker/json-schema";

/**
 * Candidate A: Agent Artifact Verification & On-Chain Attestation Bridge.
 *
 * 1. Deterministically validates an artifact payload (optional JSON Schema) and
 *    computes its RFC 8785 canonical SHA-256 digest.
 * 2. If ICP_ORACLE_BASE_URL is configured (the user's new ICP Caffeine canister),
 *    forwards the verified digest + metadata to the canister's inbound HTTP endpoint
 *    so it is immutably anchored on the Internet Computer and returns an on-chain receipt.
 * 3. If ICP_ORACLE_BASE_URL is not yet configured, returns a deterministic off-chain
 *    preview receipt with `anchoredOnChain: false` so the gateway can be tested cleanly.
 */

export interface AttestArtifactRequest {
  agentId: string;
  artifactType: string;
  payload: unknown;
  schema?: Schema;
  draft?: SchemaDraft;
  policyVersion?: string;
}

export interface AttestationReceipt {
  valid: boolean;
  anchoredOnChain: boolean;
  receiptId: string;
  artifactSha256: string;
  schemaSha256: string | null;
  verifiedAtUtc: string;
  validationErrors: { path: string; keyword: string; message: string }[];
  onChainProof: {
    network: "icp";
    canisterUrl: string;
    verifyUrl: string;
    recordId: string;
    canisterTimestampNs?: string;
  } | null;
}

export async function attestArtifact(
  req: AttestArtifactRequest,
  config: {
    icpOracleBaseUrl?: string;
    icpSharedSecret?: string;
  },
): Promise<AttestationReceipt> {
  const verifiedAtUtc = new Date().toISOString();
  const { sha256: artifactSha256 } = await canonicalHash(req.payload);

  let valid = true;
  let schemaSha256: string | null = null;
  let validationErrors: { path: string; keyword: string; message: string }[] = [];

  if (req.schema) {
    const schemaCheck = await validateJsonSchema({
      schema: req.schema,
      payload: req.payload,
      draft: req.draft,
    });
    valid = schemaCheck.valid;
    schemaSha256 = schemaCheck.digests.schemaSha256;
    validationErrors = schemaCheck.errors.map((e) => ({
      path: e.path,
      keyword: e.keyword,
      message: e.message,
    }));
  }

  const baseUrl = config.icpOracleBaseUrl?.trim().replace(/\/+$/, "");

  // Anchor on ICP Caffeine canister when configured and payload passed validation
  if (baseUrl && valid) {
    const headers: Record<string, string> = {
      "Content-Type": "application/json",
    };
    if (config.icpSharedSecret) {
      headers["X-Oracle-Secret"] = config.icpSharedSecret;
    }

    const canisterRes = await fetch(`${baseUrl}/api/attest`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        agentId: req.agentId,
        artifactType: req.artifactType,
        artifactSha256,
        schemaSha256: schemaSha256 ?? "",
        policyVersion: req.policyVersion ?? "v1",
        verdict: "PASS",
      }),
    });

    if (!canisterRes.ok) {
      const errText = await canisterRes.text().catch(() => "");
      throw new Error(
        `ICP Caffeine canister anchoring failed (${canisterRes.status}): ${errText.slice(0, 200)}`,
      );
    }

    const anchored = (await canisterRes.json()) as {
      receiptId: string;
      timestampNs?: string;
    };

    return {
      valid: true,
      anchoredOnChain: true,
      receiptId: anchored.receiptId,
      artifactSha256,
      schemaSha256,
      verifiedAtUtc,
      validationErrors: [],
      onChainProof: {
        network: "icp",
        canisterUrl: baseUrl,
        verifyUrl: `${baseUrl}/api/verify/${encodeURIComponent(anchored.receiptId)}`,
        recordId: anchored.receiptId,
        canisterTimestampNs: anchored.timestampNs,
      },
    };
  }

  const deterministicReceiptId = `local-${artifactSha256.slice(0, 16)}`;
  return {
    valid,
    anchoredOnChain: false,
    receiptId: deterministicReceiptId,
    artifactSha256,
    schemaSha256,
    verifiedAtUtc,
    validationErrors,
    onChainProof: null,
  };
}
