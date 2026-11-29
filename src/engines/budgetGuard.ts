import { canonicalHash } from "./canonical.js";

/**
 * Hardened Gen-3 Stateful Multi-Agent Shared Budget & Nonce Replay Guard.
 *
 * Security upgrades from Red-Team Audit (CRITICAL-4 & HIGH-1):
 *  - Strictly namespaces every `vaultId` by the cryptographically verified
 *    x402 `payer` wallet address (`${payer}:${vaultId}`), making cross-tenant
 *    vault destruction, squatting, or budget snooping impossible.
 *  - Hides raw ICP canister URL behind Cloudflare Worker origin.
 */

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

export async function enforceStatefulBudgetGuard(
  req: BudgetGuardRequest,
  config: {
    icpBudgetGuardBaseUrl: string;
    icpBudgetGuardSecret?: string;
    payerAddress: string;
  },
): Promise<BudgetGuardResult> {
  const payerNamespace = config.payerAddress.toLowerCase();
  const namespacedVaultId = `${payerNamespace}:${req.vaultId}`.slice(0, 128);
  const amount = Math.trunc(req.amountMicroUsd);
  const cap = Math.trunc(req.budgetCapMicroUsd);
  const maxSingle =
    typeof req.maxSingleMicroUsd === "number" ? Math.trunc(req.maxSingleMicroUsd) : cap;

  if (!Number.isFinite(amount) || amount < 0 || !Number.isFinite(cap) || cap <= 0) {
    const { sha256 } = await canonicalHash({
      namespacedVaultId,
      decision: "DENY",
      reason: "INVALID_NUMERIC_BOUNDS",
    });
    return {
      decision: "DENY",
      reason: "amountMicroUsd must be >= 0 and budgetCapMicroUsd must be > 0",
      stateAnchoredOnChain: false,
      payerNamespace,
      vaultId: req.vaultId,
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
      vaultId: namespacedVaultId,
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
    throw new Error(`ICP Budget Guard failed (${res.status}): ${errText.slice(0, 200)}`);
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
