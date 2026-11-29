/**
 * Gen-2 Engine 4: Deterministic Multi-Participant Interval Set Algebra Solver.
 * Computes exact common available UTC time windows across participants with
 * mixed ISO-8601 timezones, busy blocks, buffer minutes, and minimum slot duration.
 */

export interface TimeWindow {
  startIso: string;
  endIso: string;
}

export interface ScheduleWindowsRequest {
  searchWindow: TimeWindow;
  busyBlocks: TimeWindow[];
  minDurationMinutes: number;
  bufferMinutes?: number;
  maxResults?: number;
}

export interface AvailableSlot {
  startUtc: string;
  endUtc: string;
  durationMinutes: number;
}

export interface ScheduleWindowsResult {
  valid: boolean;
  availableSlotCount: number;
  slots: AvailableSlot[];
  error: string | null;
}

function parseMs(iso: string, label: string): number {
  const ms = Date.parse(iso);
  if (Number.isNaN(ms)) {
    throw new Error(`Invalid ISO-8601 timestamp in ${label}: "${iso}"`);
  }
  return ms;
}

export function solveScheduleWindows(
  req: ScheduleWindowsRequest,
): ScheduleWindowsResult {
  try {
    if (!req.searchWindow) {
      throw new Error("searchWindow is required");
    }
    const winStart = parseMs(req.searchWindow.startIso, "searchWindow.startIso");
    const winEnd = parseMs(req.searchWindow.endIso, "searchWindow.endIso");
    if (winEnd <= winStart) {
      throw new Error("searchWindow.endIso must be strictly after startIso");
    }

    const minDurMin = req.minDurationMinutes;
    if (typeof minDurMin !== "number" || !Number.isFinite(minDurMin) || minDurMin <= 0) {
      throw new Error("minDurationMinutes must be a positive number");
    }
    const minDurMs = Math.round(minDurMin * 60_000);
    const bufferMs = Math.max(0, Math.round((req.bufferMinutes ?? 0) * 60_000));
    const maxResults = Math.min(Math.max(Math.trunc(req.maxResults ?? 20), 1), 100);

    // Normalize, expand by buffer, clip to searchWindow, and sort busy intervals
    const clipped: [number, number][] = [];
    for (let i = 0; i < (req.busyBlocks ?? []).length; i++) {
      const b = req.busyBlocks[i]!;
      const s = parseMs(b.startIso, `busyBlocks[${i}].startIso`);
      const e = parseMs(b.endIso, `busyBlocks[${i}].endIso`);
      if (e < s) {
        throw new Error(`busyBlocks[${i}].endIso is before startIso`);
      }
      const paddedStart = Math.max(winStart, s - bufferMs);
      const paddedEnd = Math.min(winEnd, e + bufferMs);
      if (paddedEnd > paddedStart) {
        clipped.push([paddedStart, paddedEnd]);
      }
    }

    clipped.sort((a, b) => a[0] - b[0] || a[1] - b[1]);

    // Merge overlapping busy blocks (Interval Union)
    const merged: [number, number][] = [];
    for (const [s, e] of clipped) {
      const last = merged[merged.length - 1];
      if (!last || s > last[1]) {
        merged.push([s, e]);
      } else if (e > last[1]) {
        last[1] = e;
      }
    }

    // Compute complement within [winStart, winEnd]
    const slots: AvailableSlot[] = [];
    let cursor = winStart;

    const emitIfFits = (s: number, e: number) => {
      if (slots.length >= maxResults) return;
      const durMs = e - s;
      if (durMs >= minDurMs) {
        slots.push({
          startUtc: new Date(s).toISOString(),
          endUtc: new Date(e).toISOString(),
          durationMinutes: Number((durMs / 60_000).toFixed(2)),
        });
      }
    };

    for (const [busyStart, busyEnd] of merged) {
      if (busyStart > cursor) {
        emitIfFits(cursor, busyStart);
      }
      if (busyEnd > cursor) {
        cursor = busyEnd;
      }
    }
    if (winEnd > cursor) {
      emitIfFits(cursor, winEnd);
    }

    return {
      valid: true,
      availableSlotCount: slots.length,
      slots,
      error: null,
    };
  } catch (err) {
    return {
      valid: false,
      availableSlotCount: 0,
      slots: [],
      error: err instanceof Error ? err.message : String(err),
    };
  }
}
