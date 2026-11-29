import { canonicalHash } from "./canonical.js";

/**
 * Gen-3 Engine: Stateful Multi-Agent Shared Budget & Nonce Replay Guard.
 *
 * Bridges paid x402 calls (`POST /v1/state/budget-guard`) to a dedicated
 * Internet Computer (ICP Caffeine) stateful canister that atomically enforces:
 *   1. Replay protection via immutable seen-nonce registry
 *   2. Shared cumulative budget cap across distributed agent swarms
 *   3. Max per-transaction limit & tamper-proof on-chain audit ledger
 *
 * When ICP_BUDGET_GUARD_BASE_URL is not yet configured, falls back cleanly
 * to stateless pre-validation with `stateAnchoredOnChain: false` so clients
 * and tests receive deterministic output without errors.
 */

export interface BudgetGuardRequest {
  vaultId: string;
  agentId: string;
  nonce: string;
  action: string;
  amountMicroUsd: number; // integer micro-USD (1_000_000 = $1.00)
  budgetCapMicroUsd: number;
  maxSingleMicroUsd?: number;
}

export interface BudgetGuardResult {
  decision: "ALLOW" | "DENY";
  reason: string;
  stateAnchoredOnChain: boolean;
  vaultId: string;
  nonce: string;
  cumulativeSpentMicroUsd: number;
  remainingMicroUsd: number;
  replayDetected: boolean;
  decisionSha256: string;
  onChainProof: {
    network: "icp";
    canisterUrl: string;
    vaultStatusUrl: string;
    timestampNs?: string;
  } | null;
}

export async function enforceStatefulBudgetGuard(
  req: BudgetGuardRequest,
  config: {
    icpBudgetGuardBaseUrl?: string;
    icpBudgetGuardSecret?: string;
  },
): Promise<BudgetGuardResult> {
  const amount = Math.trunc(req.amountMicroUsd);
  const cap = Math.trunc(req.budgetCapMicroUsd);
  const maxSingle =
    typeof req.maxSingleMicroUsd === "number" ? Math.trunc(req.maxSingleMicroUsd) : cap;

  if (!Number.isFinite(amount) || amount < 0 || !Number.isFinite(cap) || cap <= 0) {
    const { sha256 } = await canonicalHash({ req, decision: "DENY", reason: "INVALID_NUMERIC_BOUNDS" });
    return {
      decision: "DENY",
      reason: "amountMicroUsd must be >= 0 and budgetCapMicroUsd must be > 0",
      stateAnchoredOnChain: false,
      vaultId: req.vaultId,
      nonce: req.nonce,
      cumulativeSpentMicroUsd: 0,
      remainingMicroUsd: 0,
      replayDetected: false,
      decisionSha256: sha256,
      onChainProof: null,
    };
  }

  const baseUrl = config.icpBudgetGuardBaseUrl?.trim().replace(/\/+$/, "");

  if (baseUrl) {
    const headers: Record<string, string> = { "Content-Type": "application/json" };
    if (config.icpBudgetGuardSecret) {
      headers["X-Guard-Secret"] = config.icpBudgetGuardSecret;
    }

    const res = await fetch(`${baseUrl}/api/spend-check`, {
      method: "POST",
      headers,
      body: JSON.stringify({
        vaultId: req.vaultId,
        agentId: req.agentId,
        nonce: req.nonce,
        action: req.action,
        amountMicroUsd: amount,
        budgetCapMicroUsd: cap,
        maxSingleMicroUsd: maxSingle,
      }),
    });

    if (!res.ok) {
      const errText = await res.text().catch(() => "");
      throw new Error(`ICP Budget Guard canister failed (${res.status}): ${errText.slice(0, 200)}`);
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
      vaultId: req.vaultId,
      nonce: req.nonce,
      cumulativeSpentMicroUsd: data.cumulativeSpentMicroUsd,
      remainingMicroUsd: data.remainingMicroUsd,
      replayDetected: Boolean(data.replayDetected),
      decisionSha256: sha256,
      onChainProof: {
        network: "icp",
        canisterUrl: baseUrl,
        vaultStatusUrl: `${baseUrl}/api/vault/${encodeURIComponent(req.vaultId)}`,
        timestampNs: data.timestampNs,
      },
    };
  }

  // Stateless fallback before Gen-3 ICP canister URL is attached
  let decision: "ALLOW" | "DENY" = "ALLOW";
  let reason = "OK_STATELESS_PREVIEW";
  if (amount > maxSingle) {
    decision = "DENY";
    reason = "MAX_SINGLE_EXCEEDED";
  } else if (amount > cap) {
    decision = "DENY";
    reason = "BUDGET_CAP_EXCEEDED";
  }

  const cumulativeSpentMicroUsd = decision === "ALLOW" ? amount : 0;
  const remainingMicroUsd = Math.max(0, cap - cumulativeSpentMicroUsd);
  const { sha256 } = await canonicalHash({
    vaultId: req.vaultId,
    nonce: req.nonce,
    decision,
    reason,
    cumulativeSpentMicroUsd,
  });

  return {
    decision,
    reason,
    stateAnchoredOnChain: false,
    vaultId: req.vaultId,
    nonce: req.nonce,
    cumulativeSpentMicroUsd,
    remainingMicroUsd,
    replayDetected: false,
    decisionSha256: sha256,
    onChainProof: null,
  };
}
