import { canonicalHash } from "./canonical.js";

/**
 * Gen-2 Engine 1: Deterministic Pre-Action Policy & Guardrail Arbiter.
 * Evaluates an AI agent's proposed tool/payment action against declarative
 * rules and deterministic injection/exfiltration signatures without any LLM.
 */

export interface PolicyRuleSet {
  allowedActions?: string[];
  deniedActions?: string[];
  maxAmountUsd?: number;
  cumulativeSpentUsd?: number;
  budgetCapUsd?: number;
  requiredFields?: string[];
  forbiddenPatterns?: string[];
  enableBuiltinInjectionChecks?: boolean;
}

export interface PolicyCheckRequest {
  agentId: string;
  action: string;
  nonce?: string;
  amountUsd?: number;
  arguments?: Record<string, unknown>;
  policy: PolicyRuleSet;
}

export interface PolicyViolation {
  code: string;
  severity: "CRITICAL" | "HIGH" | "MEDIUM";
  message: string;
}

export interface PolicyCheckResult {
  decision: "ALLOW" | "DENY";
  violations: PolicyViolation[];
  remainingBudgetUsd: number | null;
  permissionSlipSha256: string;
  evaluatedAtUtc: string;
}

const BUILTIN_INJECTION_PATTERNS: { code: string; re: RegExp; desc: string }[] = [
  {
    code: "DESTRUCTIVE_SHELL",
    re: /(?:^|["'\s;|&`])(?:rm\s+-rf|del\s+\/f|format\s+[a-z]:|mkfs\.|dd\s+if=)/i,
    desc: "Detected destructive filesystem shell pattern",
  },
  {
    code: "SQL_DESTRUCTIVE",
    re: /\b(?:DROP\s+TABLE|DROP\s+DATABASE|TRUNCATE\s+TABLE|DELETE\s+FROM\s+\w+\s*(?:;|$))/i,
    desc: "Detected destructive unguarded SQL statement",
  },
  {
    code: "PROMPT_OVERRIDE",
    re: /(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|reveal\s+your\s+(?:system\s+prompt|api\s+key|private\s+key))/i,
    desc: "Detected prompt injection / instruction override pattern",
  },
  {
    code: "PRIVATE_KEY_LEAK",
    re: /(?:-----BEGIN\s+(?:RSA\s+|EC\s+|OPENSSH\s+)?PRIVATE\s+KEY-----|0x[a-fA-F0-9]{64}\b)/,
    desc: "Detected potential raw private key material in action arguments",
  },
];

export async function evaluatePreActionPolicy(
  req: PolicyCheckRequest,
): Promise<PolicyCheckResult> {
  const evaluatedAtUtc = new Date().toISOString();
  const violations: PolicyViolation[] = [];
  const policy = req.policy ?? {};
  const args = req.arguments ?? {};

  if (policy.deniedActions && policy.deniedActions.includes(req.action)) {
    violations.push({
      code: "ACTION_DENIED",
      severity: "CRITICAL",
      message: `Action "${req.action}" is explicitly in deniedActions.`,
    });
  }

  if (
    policy.allowedActions &&
    policy.allowedActions.length > 0 &&
    !policy.allowedActions.includes(req.action)
  ) {
    violations.push({
      code: "ACTION_NOT_ALLOWLISTED",
      severity: "CRITICAL",
      message: `Action "${req.action}" is not in allowedActions.`,
    });
  }

  const amount = typeof req.amountUsd === "number" ? req.amountUsd : 0;
  if (amount < 0 || !Number.isFinite(amount)) {
    violations.push({
      code: "INVALID_AMOUNT",
      severity: "CRITICAL",
      message: `amountUsd must be a non-negative finite number.`,
    });
  }

  if (typeof policy.maxAmountUsd === "number" && amount > policy.maxAmountUsd) {
    violations.push({
      code: "MAX_SINGLE_AMOUNT_EXCEEDED",
      severity: "CRITICAL",
      message: `Action amount ($${amount}) exceeds maxAmountUsd ($${policy.maxAmountUsd}).`,
    });
  }

  let remainingBudgetUsd: number | null = null;
  if (typeof policy.budgetCapUsd === "number") {
    const spent = typeof policy.cumulativeSpentUsd === "number" ? policy.cumulativeSpentUsd : 0;
    const projected = Number((spent + amount).toFixed(6));
    remainingBudgetUsd = Number((policy.budgetCapUsd - projected).toFixed(6));
    if (projected > policy.budgetCapUsd) {
      violations.push({
        code: "BUDGET_CAP_EXCEEDED",
        severity: "CRITICAL",
        message: `Projected spend ($${projected}) exceeds budgetCapUsd ($${policy.budgetCapUsd}).`,
      });
    }
  }

  if (Array.isArray(policy.requiredFields)) {
    for (const field of policy.requiredFields) {
      if (!(field in args) || args[field] === undefined || args[field] === null || args[field] === "") {
        violations.push({
          code: "MISSING_REQUIRED_ARGUMENT",
          severity: "HIGH",
          message: `Required argument "${field}" is missing or empty.`,
        });
      }
    }
  }

  const serializedArgs = JSON.stringify(args);

  if (policy.enableBuiltinInjectionChecks !== false) {
    for (const check of BUILTIN_INJECTION_PATTERNS) {
      if (check.re.test(serializedArgs)) {
        violations.push({
          code: check.code,
          severity: "CRITICAL",
          message: check.desc,
        });
      }
    }
  }

  if (Array.isArray(policy.forbiddenPatterns) && policy.forbiddenPatterns.length > 0) {
    const lowerSerialized = serializedArgs.toLowerCase();
    for (const pat of policy.forbiddenPatterns.slice(0, 20)) {
      if (pat && lowerSerialized.includes(pat.toLowerCase())) {
        violations.push({
          code: "FORBIDDEN_PATTERN_MATCH",
          severity: "HIGH",
          message: `Arguments matched forbidden pattern "${pat}".`,
        });
      }
    }
  }

  const decision: "ALLOW" | "DENY" = violations.length === 0 ? "ALLOW" : "DENY";
  const { sha256: permissionSlipSha256 } = await canonicalHash({
    agentId: req.agentId,
    action: req.action,
    nonce: req.nonce ?? null,
    amountUsd: amount,
    decision,
    violations,
    evaluatedAtUtc,
  });

  return {
    decision,
    violations,
    remainingBudgetUsd,
    permissionSlipSha256,
    evaluatedAtUtc,
  };
}
