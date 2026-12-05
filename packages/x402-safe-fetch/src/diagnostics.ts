export interface SdkDiagnosticEvent {
  event: string;
  exceptionType: string;
  timestampUtc: string;
}

const MAX_DIAGNOSTIC_EVENTS = 64;
const recentDiagnostics: SdkDiagnosticEvent[] = [];

/**
 * Extracts ONLY the exception class name (plus a safe uppercase POSIX/system code such as
 * `ENOSPC` or `EACCES` when present). Never reads `err.message`, `err.stack`, file paths,
 * URLs, headers, nonces, or private keys.
 */
export function classifyExceptionType(err: unknown): string {
  if (err instanceof Error) {
    const rawName = typeof err.name === "string" ? err.name.trim() : "";
    const safeName = /^[A-Za-z0-9_.:-]{1,64}$/.test(rawName) ? rawName : "Error";
    const rawCode = (err as { code?: unknown }).code;
    if (typeof rawCode === "string" && /^[A-Z0-9_]{2,32}$/.test(rawCode)) {
      return `${safeName}:${rawCode}`;
    }
    return safeName;
  }
  if (err === null) return "NullThrow";
  return typeof err;
}

export function recordSdkDiagnostic(event: string, err: unknown): SdkDiagnosticEvent {
  const entry: SdkDiagnosticEvent = {
    event,
    exceptionType: classifyExceptionType(err),
    timestampUtc: new Date().toISOString(),
  };
  if (recentDiagnostics.length >= MAX_DIAGNOSTIC_EVENTS) {
    recentDiagnostics.shift();
  }
  recentDiagnostics.push(entry);
  return entry;
}

export function getRecentSdkDiagnostics(): SdkDiagnosticEvent[] {
  return recentDiagnostics.map((d) => ({ ...d }));
}

export function clearSdkDiagnostics(): void {
  recentDiagnostics.length = 0;
}
