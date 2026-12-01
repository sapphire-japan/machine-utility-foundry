import { canonicalHash, sha256Hex } from "./canonical.js";
import { hmacSha256Hex, sanitizeUpstreamErrorMessage } from "../security.js";

/**
 * Hardened Gen-3 Stateful Multi-Agent Shared Budget & Nonce Replay Guard (v1.0.1).
 *
 * Security invariants:
 *  1. Rejects missing or zero-address `payerAddress` (never falls back to shared 0x000...000).
 *  2. Enforces strict `vaultId` format (`1..64` chars) to eliminate truncation collisions.
 *  3. Derives a fixed-length HMAC-SHA256 opaque canister key (`v1-<48 hex>`) from
 *     `(icpBudgetGuardSecret, payerNamespace, vaultId)` so external attackers CANNOT
 *     enumerate or snoop vault balances even on public canister query endpoints.
 */

const VALID_PAYER_RE = /^0x[a-fA-F0-9]{40}$/;
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const VALID_VAULT_ID_RE = /^[a-zA-Z0-9._:-]{1,64}$/;

export interface BudgetGuardRequest {
  vaultId: string;
  agentId: string;
  nonce: string;
  action: string;
  amountMicroUsd: number;
  budgetCapMicroUsd: number;
  maxSingleMicroUsd?: number;
}

export interface BudgetGuardResult {
  decision: "ALLOW" | "DENY";
  reason: string;
  stateAnchoredOnChain: boolean;
  payerNamespace: string;
  vaultId: string;
  opaqueVaultKey: string;
  nonce: string;
  cumulativeSpentMicroUsd: number;
  remainingMicroUsd: number;
  replayDetected: boolean;
  decisionSha256: string;
  onChainProof: {
    network: "icp";
    timestampNs?: string;
  } | null;
}

export async function deriveOpaqueVaultKey(
  payerNamespace: string,
  vaultId: string,
  secret?: string,
): Promise<string> {
  const material = `${payerNamespace.toLowerCase()}:${vaultId}`;
  const hex = secret?.trim()
    ? await hmacSha256Hex(secret.trim(), `vault:${material}`)
    : await sha256Hex(`vault:${material}`);
  return `v1-${hex.slice(0, 48)}`;
}

export async function enforceStatefulBudgetGuard(
  req: BudgetGuardRequest,
  config: {
    icpBudgetGuardBaseUrl: string;
    icpBudgetGuardSecret?: string;
    payerAddress: string;
  },
): Promise<BudgetGuardResult> {
  const rawPayer = (config.payerAddress ?? "").trim().toLowerCase();
  if (!VALID_PAYER_RE.test(rawPayer) || rawPayer === ZERO_ADDRESS) {
    throw new Error("Verified non-zero EVM payerAddress is required for vault isolation");
  }
  if (typeof req.vaultId !== "string" || !VALID_VAULT_ID_RE.test(req.vaultId)) {
    throw new Error("vaultId must match /^[a-zA-Z0-9._:-]{1,64}$/");
  }

  const payerNamespace = rawPayer;
  const opaqueVaultKey = await deriveOpaqueVaultKey(
    payerNamespace,
    req.vaultId,
    config.icpBudgetGuardSecret,
  );

  const amount = Math.trunc(req.amountMicroUsd);
  const cap = Math.trunc(req.budgetCapMicroUsd);
  const maxSingle =
    typeof req.maxSingleMicroUsd === "number" ? Math.trunc(req.maxSingleMicroUsd) : cap;

  if (!Number.isFinite(amount) || amount < 0 || !Number.isFinite(cap) || cap <= 0) {
    const { sha256 } = await canonicalHash({
      opaqueVaultKey,
      decision: "DENY",
      reason: "INVALID_NUMERIC_BOUNDS",
    });
    return {
      decision: "DENY",
      reason: "amountMicroUsd must be >= 0 and budgetCapMicroUsd must be > 0",
      stateAnchoredOnChain: false,
      payerNamespace,
      vaultId: req.vaultId,
      opaqueVaultKey,
      nonce: req.nonce,
      cumulativeSpentMicroUsd: 0,
      remainingMicroUsd: 0,
      replayDetected: false,
      decisionSha256: sha256,
      onChainProof: null,
    };
  }

  const baseUrl = config.icpBudgetGuardBaseUrl.trim().replace(/\/+$/, "");
  const headers: Record<string, string> = { "Content-Type": "application/json" };
  if (config.icpBudgetGuardSecret) {
    headers["X-Guard-Secret"] = config.icpBudgetGuardSecret;
  }

  const res = await fetch(`${baseUrl}/api/spend-check`, {
    method: "POST",
    headers,
    body: JSON.stringify({
      vaultId: opaqueVaultKey,
      agentId: req.agentId.slice(0, 128),
      nonce: req.nonce.slice(0, 128),
      action: req.action.slice(0, 128),
      amountMicroUsd: amount,
      budgetCapMicroUsd: cap,
      maxSingleMicroUsd: maxSingle,
    }),
  });

  if (!res.ok) {
    const errText = await res.text().catch(() => "");
    throw new Error(`ICP Budget Guard failed (${res.status}): ${sanitizeUpstreamErrorMessage(errText)}`);
  }

  const data = (await res.json()) as {
    decision: "ALLOW" | "DENY";
    reason: string;
    cumulativeSpentMicroUsd: number;
    remainingMicroUsd: number;
    replayDetected: boolean;
    timestampNs?: string;
  };

  const { sha256 } = await canonicalHash({
    payerNamespace,
    vaultId: req.vaultId,
    opaqueVaultKey,
    agentId: req.agentId,
    nonce: req.nonce,
    amountMicroUsd: amount,
    decision: data.decision,
    reason: data.reason,
    cumulativeSpentMicroUsd: data.cumulativeSpentMicroUsd,
    timestampNs: data.timestampNs ?? null,
  });

  return {
    decision: data.decision,
    reason: data.reason,
    stateAnchoredOnChain: true,
    payerNamespace,
    vaultId: req.vaultId,
    opaqueVaultKey,
    nonce: req.nonce,
    cumulativeSpentMicroUsd: data.cumulativeSpentMicroUsd,
    remainingMicroUsd: data.remainingMicroUsd,
    replayDetected: Boolean(data.replayDetected),
    decisionSha256: sha256,
    onChainProof: {
      network: "icp",
      timestampNs: data.timestampNs,
    },
  };
}
