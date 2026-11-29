/**
 * Exact Fixed-Point (BigInt) Ledger Balance & Proportional Allocation Engine.
 * Eliminates IEEE-754 floating-point errors common in LLM-generated financial math.
 */

export interface LedgerEntry {
  account: string;
  debit?: string;
  credit?: string;
  currency?: string;
}

export interface LedgerVerifyRequest {
  precision?: number; // decimal digits, default 2 (e.g., USD cents) or 6 (USDC)
  entries: LedgerEntry[];
  expectedTotal?: string;
}

export interface CurrencySummary {
  currency: string;
  totalDebit: string;
  totalCredit: string;
  imbalance: string; // debit - credit ("0.00" means balanced)
  balanced: boolean;
}

export interface LedgerVerifyResult {
  valid: boolean;
  precision: number;
  summaries: CurrencySummary[];
  errors: string[];
}

export interface AllocationWeight {
  id: string;
  weight: string;
}

export interface AllocationRequest {
  total: string;
  precision?: number;
  weights: AllocationWeight[];
}

export interface AllocationResult {
  valid: boolean;
  precision: number;
  total: string;
  allocations: { id: string; amount: string; remainderApplied: boolean }[];
  sumCheck: string;
  error: string | null;
}

const DECIMAL_RE = /^[+-]?\d+(?:\.\d+)?$/;

export function parseDecimalToScaled(raw: string, precision: number): bigint {
  const s = raw.trim();
  if (!DECIMAL_RE.test(s)) {
    throw new Error(`Invalid decimal string: "${raw}"`);
  }
  const negative = s.startsWith("-");
  const unsigned = s.replace(/^[+-]/, "");
  const [intPart = "0", fracPart = ""] = unsigned.split(".");
  if (fracPart.length > precision) {
    throw new Error(
      `Decimal "${raw}" exceeds allowed precision of ${precision} decimal places`,
    );
  }
  const paddedFrac = fracPart.padEnd(precision, "0");
  const scaled = BigInt(intPart + paddedFrac);
  return negative ? -scaled : scaled;
}

export function formatScaledToDecimal(value: bigint, precision: number): string {
  const negative = value < 0n;
  const abs = negative ? -value : value;
  if (precision === 0) {
    return (negative ? "-" : "") + abs.toString();
  }
  const str = abs.toString().padStart(precision + 1, "0");
  const intPart = str.slice(0, -precision);
  const fracPart = str.slice(-precision);
  return `${negative ? "-" : ""}${intPart}.${fracPart}`;
}

export function verifyDoubleEntryLedger(
  req: LedgerVerifyRequest,
): LedgerVerifyResult {
  const precision = Math.min(Math.max(Math.trunc(req.precision ?? 2), 0), 18);
  const errors: string[] = [];
  const totalsByCurrency = new Map<string, { debit: bigint; credit: bigint }>();

  if (!Array.isArray(req.entries) || req.entries.length === 0) {
    return {
      valid: false,
      precision,
      summaries: [],
      errors: ["entries must be a non-empty array"],
    };
  }

  req.entries.forEach((entry, idx) => {
    const currency = (entry.currency ?? "USD").toUpperCase();
    const bucket = totalsByCurrency.get(currency) ?? { debit: 0n, credit: 0n };

    try {
      const d = entry.debit ? parseDecimalToScaled(entry.debit, precision) : 0n;
      const c = entry.credit ? parseDecimalToScaled(entry.credit, precision) : 0n;
      if (d < 0n || c < 0n) {
        errors.push(`Entry[${idx}] (${entry.account}): debit/credit must be non-negative`);
      }
      if (d > 0n && c > 0n) {
        errors.push(`Entry[${idx}] (${entry.account}): cannot have both non-zero debit and credit`);
      }
      bucket.debit += d;
      bucket.credit += c;
      totalsByCurrency.set(currency, bucket);
    } catch (err) {
      errors.push(
        `Entry[${idx}] (${entry.account}): ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  });

  const summaries: CurrencySummary[] = [];
  for (const [currency, { debit, credit }] of totalsByCurrency.entries()) {
    const imbalance = debit - credit;
    const balanced = imbalance === 0n;
    if (!balanced) {
      errors.push(
        `Currency ${currency} is out of balance by ${formatScaledToDecimal(imbalance, precision)} (debit - credit)`,
      );
    }
    summaries.push({
      currency,
      totalDebit: formatScaledToDecimal(debit, precision),
      totalCredit: formatScaledToDecimal(credit, precision),
      imbalance: formatScaledToDecimal(imbalance, precision),
      balanced,
    });
  }

  if (req.expectedTotal !== undefined && summaries.length === 1) {
    try {
      const expected = parseDecimalToScaled(req.expectedTotal, precision);
      const only = Array.from(totalsByCurrency.values())[0]!;
      if (only.debit !== expected) {
        errors.push(
          `Total debit (${formatScaledToDecimal(only.debit, precision)}) does not match expectedTotal (${req.expectedTotal})`,
        );
      }
    } catch (err) {
      errors.push(
        `expectedTotal error: ${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  return {
    valid: errors.length === 0,
    precision,
    summaries,
    errors,
  };
}

/**
 * Deterministic Largest Remainder Method (Hamilton Method) allocation.
 * Guarantees sum(allocations) === total with zero rounding drift.
 */
export function allocateExactProportional(
  req: AllocationRequest,
): AllocationResult {
  const precision = Math.min(Math.max(Math.trunc(req.precision ?? 2), 0), 18);
  try {
    const totalScaled = parseDecimalToScaled(req.total, precision);
    if (totalScaled < 0n) {
      throw new Error("total must be non-negative");
    }
    if (!Array.isArray(req.weights) || req.weights.length === 0) {
      throw new Error("weights must be a non-empty array");
    }

    // Parse weights with high internal scale (10^9) for exact integer ratios
    const weightPrecision = 9;
    const parsedWeights = req.weights.map((w, idx) => {
      const val = parseDecimalToScaled(w.weight, weightPrecision);
      if (val < 0n) {
        throw new Error(`Weight for "${w.id}" must be non-negative`);
      }
      return { id: w.id, index: idx, weight: val };
    });

    const totalWeight = parsedWeights.reduce((acc, w) => acc + w.weight, 0n);
    if (totalWeight <= 0n) {
      throw new Error("Sum of weights must be strictly positive");
    }

    const baseAllocations = parsedWeights.map((w) => {
      const numerator = totalScaled * w.weight;
      const floor = numerator / totalWeight;
      const remainder = numerator % totalWeight;
      return {
        id: w.id,
        index: w.index,
        floor,
        remainder,
        remainderApplied: false,
      };
    });

    const floorSum = baseAllocations.reduce((acc, a) => acc + a.floor, 0n);
    let unitsLeft = totalScaled - floorSum;

    // Distribute remaining minimal units to highest remainders (tie-break by original index)
    const ranked = [...baseAllocations].sort((a, b) => {
      if (b.remainder > a.remainder) return 1;
      if (b.remainder < a.remainder) return -1;
      return a.index - b.index;
    });

    for (const item of ranked) {
      if (unitsLeft <= 0n) break;
      item.floor += 1n;
      item.remainderApplied = true;
      unitsLeft -= 1n;
    }

    const sumScaled = baseAllocations.reduce((acc, a) => acc + a.floor, 0n);

    return {
      valid: true,
      precision,
      total: formatScaledToDecimal(totalScaled, precision),
      allocations: baseAllocations.map((a) => ({
        id: a.id,
        amount: formatScaledToDecimal(a.floor, precision),
        remainderApplied: a.remainderApplied,
      })),
      sumCheck: formatScaledToDecimal(sumScaled, precision),
      error: null,
    };
  } catch (err) {
    return {
      valid: false,
      precision,
      total: req.total,
      allocations: [],
      sumCheck: "0",
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
