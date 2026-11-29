/**
 * Deterministic 5-field Cron Expression Parser & Next-Occurrence Calculator (UTC).
 * Zero external dependencies, zero floating-point ambiguity.
 * Supports: *, lists (1,2,3), ranges (1-5), steps (star/5, 1-10/2),
 * month names (JAN-DEC), day-of-week names (SUN-SAT), and 7 as Sunday.
 */

const MONTH_MAP: Record<string, number> = {
  JAN: 1, FEB: 2, MAR: 3, APR: 4, MAY: 5, JUN: 6,
  JUL: 7, AUG: 8, SEP: 9, OCT: 10, NOV: 11, DEC: 12,
};

const DOW_MAP: Record<string, number> = {
  SUN: 0, MON: 1, TUE: 2, WED: 3, THU: 4, FRI: 5, SAT: 6,
};

interface ParsedField {
  values: Set<number>;
  isWildcard: boolean;
}

export interface CronValidationRequest {
  expression: string;
  fromIso?: string;
  count?: number;
}

export interface CronValidationResult {
  valid: boolean;
  expression: string;
  normalized: string | null;
  error: string | null;
  fromUtc: string;
  nextOccurrencesUtc: string[];
}

function replaceAliases(token: string, map?: Record<string, number>): string {
  if (!map) return token;
  return token.toUpperCase().replace(/[A-Z]{3}/g, (match) => {
    const mapped = map[match];
    return mapped !== undefined ? String(mapped) : match;
  });
}

function parseField(
  raw: string,
  min: number,
  max: number,
  fieldName: string,
  aliasMap?: Record<string, number>,
  normalizeSevenToZero = false,
): ParsedField {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error(`Empty field for ${fieldName}`);
  }

  const isWildcard = trimmed === "*";
  const values = new Set<number>();
  const parts = trimmed.split(",");

  for (const part of parts) {
    const substituted = replaceAliases(part.trim(), aliasMap);
    const stepSplit = substituted.split("/");
    if (stepSplit.length > 2) {
      throw new Error(`Invalid step syntax "${part}" in ${fieldName}`);
    }

    const base = stepSplit[0] ?? "";
    const stepStr = stepSplit[1];
    let step = 1;
    if (stepStr !== undefined) {
      if (!/^\d+$/.test(stepStr)) {
        throw new Error(`Invalid step value "${stepStr}" in ${fieldName}`);
      }
      step = Number(stepStr);
      if (step <= 0) {
        throw new Error(`Step must be positive in ${fieldName}`);
      }
    }

    let rangeStart: number;
    let rangeEnd: number;

    if (base === "*") {
      rangeStart = min;
      rangeEnd = max;
    } else if (base.includes("-")) {
      const rangeParts = base.split("-");
      if (rangeParts.length !== 2) {
        throw new Error(`Invalid range "${base}" in ${fieldName}`);
      }
      const [sStr, eStr] = rangeParts;
      if (!sStr || !eStr || !/^\d+$/.test(sStr) || !/^\d+$/.test(eStr)) {
        throw new Error(`Non-numeric range "${base}" in ${fieldName}`);
      }
      rangeStart = Number(sStr);
      rangeEnd = Number(eStr);
      if (rangeStart > rangeEnd) {
        throw new Error(`Range start > end in "${base}" for ${fieldName}`);
      }
    } else {
      if (!/^\d+$/.test(base)) {
        throw new Error(`Invalid value "${base}" in ${fieldName}`);
      }
      rangeStart = Number(base);
      rangeEnd = stepStr !== undefined ? max : rangeStart;
    }

    const effectiveMax = normalizeSevenToZero ? 7 : max;
    if (rangeStart < min || rangeEnd > effectiveMax) {
      throw new Error(
        `Value out of bounds [${min}-${effectiveMax}] in "${part}" for ${fieldName}`,
      );
    }

    for (let v = rangeStart; v <= rangeEnd; v += step) {
      values.add(normalizeSevenToZero && v === 7 ? 0 : v);
    }
  }

  if (values.size === 0) {
    throw new Error(`No valid values parsed for ${fieldName}`);
  }

  return { values, isWildcard };
}

export function validateAndComputeCron(
  req: CronValidationRequest,
): CronValidationResult {
  const fromDate = req.fromIso ? new Date(req.fromIso) : new Date();
  if (Number.isNaN(fromDate.getTime())) {
    return {
      valid: false,
      expression: req.expression,
      normalized: null,
      error: `Invalid ISO-8601 timestamp in fromIso: "${req.fromIso}"`,
      fromUtc: new Date().toISOString(),
      nextOccurrencesUtc: [],
    };
  }

  const count = Math.min(Math.max(Math.trunc(req.count ?? 5), 0), 50);
  const fields = req.expression.trim().split(/\s+/);
  if (fields.length !== 5) {
    return {
      valid: false,
      expression: req.expression,
      normalized: null,
      error: `Expected exactly 5 whitespace-separated fields (min hour dom month dow), got ${fields.length}`,
      fromUtc: fromDate.toISOString(),
      nextOccurrencesUtc: [],
    };
  }

  try {
    const minute = parseField(fields[0]!, 0, 59, "minute");
    const hour = parseField(fields[1]!, 0, 23, "hour");
    const dom = parseField(fields[2]!, 1, 31, "day-of-month");
    const month = parseField(fields[3]!, 1, 12, "month", MONTH_MAP);
    const dow = parseField(fields[4]!, 0, 6, "day-of-week", DOW_MAP, true);

    const occurrences: string[] = [];
    // Start at the next whole minute strictly after fromDate
    const cursor = new Date(fromDate.getTime());
    cursor.setUTCSeconds(0, 0);
    cursor.setUTCMinutes(cursor.getUTCMinutes() + 1);

    // Upper bound: search up to 5 years ahead to handle leap-day (Feb 29) schedules
    const maxYear = cursor.getUTCFullYear() + 5;
    let iterations = 0;
    const maxIterations = 60 * 24 * 366 * 5;

    while (occurrences.length < count && cursor.getUTCFullYear() <= maxYear && iterations < maxIterations) {
      iterations++;

      const m = cursor.getUTCMonth() + 1;
      if (!month.values.has(m)) {
        // Jump to 1st day of next month 00:00
        cursor.setUTCMonth(cursor.getUTCMonth() + 1, 1);
        cursor.setUTCHours(0, 0, 0, 0);
        continue;
      }

      const d = cursor.getUTCDate();
      const w = cursor.getUTCDay();
      // Standard Vixie cron semantics: if both DOM and DOW are restricted, match EITHER (OR).
      const dayMatches =
        !dom.isWildcard && !dow.isWildcard
          ? dom.values.has(d) || dow.values.has(w)
          : dom.values.has(d) && dow.values.has(w);

      if (!dayMatches) {
        cursor.setUTCDate(cursor.getUTCDate() + 1);
        cursor.setUTCHours(0, 0, 0, 0);
        continue;
      }

      const h = cursor.getUTCHours();
      if (!hour.values.has(h)) {
        cursor.setUTCHours(h + 1, 0, 0, 0);
        continue;
      }

      const min = cursor.getUTCMinutes();
      if (!minute.values.has(min)) {
        cursor.setUTCMinutes(min + 1, 0, 0);
        continue;
      }

      occurrences.push(cursor.toISOString());
      cursor.setUTCMinutes(min + 1, 0, 0);
    }

    return {
      valid: true,
      expression: req.expression,
      normalized: fields.join(" "),
      error: null,
      fromUtc: fromDate.toISOString(),
      nextOccurrencesUtc: occurrences,
    };
  } catch (err) {
    return {
      valid: false,
      expression: req.expression,
      normalized: null,
      error: err instanceof Error ? err.message : String(err),
      fromUtc: fromDate.toISOString(),
      nextOccurrencesUtc: [],
    };
  }
}
