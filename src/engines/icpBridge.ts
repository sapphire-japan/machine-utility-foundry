import { canonicalHash } from "./canonical.js";
import { validateJsonSchema, type SchemaDraft } from "./schema.js";
import { sanitizeUpstreamErrorMessage } from "../security.js";
import type { Schema } from "@cfworker/json-schema";

/**
 * Hardened Agent Artifact Verifier & ICP On-Chain Attestation Oracle Bridge.
 *
 * Security upgrades from Red-Team Audit:
 *  - Never fakes 200 OK on missing ICP config in production (caller fails closed with 503 before payment).
 *  - Binds verified x402 `payer` address into the anchored artifact provenance.
 *  - Hides raw `raw.icp0.io` canister URL behind Cloudflare cached proxy (`${origin}/v1/verify/:receiptId`).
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
  payerAddress: string | null;
  artifactSha256: string;
  schemaSha256: string | null;
  verifiedAtUtc: string;
  validationErrors: { path: string; keyword: string; message: string }[];
  onChainProof: {
    network: "icp";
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
    publicOrigin: string;
    payerAddress?: string | null;
    schemaSha256Override?: string | null;
  },
): Promise<AttestationReceipt> {
  const verifiedAtUtc = new Date().toISOString();
  const payerAddress = config.payerAddress ?? null;

  let valid = true;
  let schemaSha256: string | null = config.schemaSha256Override ?? null;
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

  // Bind payer provenance into canonical payload hash if payer is present
  const { sha256: artifactSha256 } = await canonicalHash({
    payer: payerAddress,
    payload: req.payload,
  });

  const baseUrl = config.icpOracleBaseUrl?.trim().replace(/\/+$/, "");

  if (baseUrl && valid) {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (config.icpSharedSecret) {
      headers["X-Oracle-Secret"] = config.icpSharedSecret;
    }

    const canisterRes = await fetch(`${baseUrl}/api/attest`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        agentId: payerAddress ? `${payerAddress}:${req.agentId}`.slice(0, 200) : req.agentId.slice(0, 200),
        artifactType: req.artifactType.slice(0, 128),
        artifactSha256,
        schemaSha256: schemaSha256 ?? "",
        policyVersion: (req.policyVersion ?? "v1").slice(0, 64),
        verdict: "PASS",
      }),
    });

    if (!canisterRes.ok) {
      const errText = await canisterRes.text().catch(() => "");
      throw new Error(
        `ICP attestation anchoring failed (${canisterRes.status}): ${sanitizeUpstreamErrorMessage(errText)}`,
      );
    }

    const anchored = (await canisterRes.json()) as {
      receiptId: string;
      timestampNs?: string;
    };

    const origin = config.publicOrigin.replace(/\/+$/, "");
    return {
      valid: true,
      anchoredOnChain: true,
      receiptId: anchored.receiptId,
      payerAddress,
      artifactSha256,
      schemaSha256,
      verifiedAtUtc,
      validationErrors: [],
      onChainProof: {
        network: "icp",
        verifyUrl: `${origin}/v1/verify/${encodeURIComponent(anchored.receiptId)}`,
        recordId: anchored.receiptId,
        canisterTimestampNs: anchored.timestampNs,
      },
    };
  }

  return {
    valid,
    anchoredOnChain: false,
    receiptId: `unanchored-${artifactSha256.slice(0, 16)}`,
    payerAddress,
    artifactSha256,
    schemaSha256,
    verifiedAtUtc,
    validationErrors,
    onChainProof: null,
  };
}
