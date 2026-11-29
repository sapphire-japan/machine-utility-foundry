/**
 * 32x32 32-bit RGBA PNG-in-ICO geometric emblem for Machine Utility Foundry.
 * Zero external asset dependencies; served directly from Cloudflare Workers edge.
 */

const FAVICON_ICO_BASE64 =
  "AAABAAEAICAAAAEAIADzAAAAFgAAAIlQTkcNChoKAAAADUlIRFIAAAAgAAAAIAgGAAAAc3p69AAAALpJREFUeNrVl7sNgDAMRLMAEqJMyRSsx1gUTMEe1HQgRaIjcBcn8lFcF+U980ns0A0xeIZaPG77iaS6AAouEaHA3RChMCIQHAW/iVACNeCoRBZuBedEXgXYyvtlTrE8ieLqb3iJxKOApXKLBC2Qg6ESjwJWuEUCFkA3R9bRArlNp/VIYSUogS94iQQsgMJZif8IuL8CiY9Q4jdsfhC5H8USl5H7dSzRkLi3ZBJNqURbLjGYSIxmMsNpy1xxY00MZYWkfgAAAABJRU5ErkJggg==";

let cachedIcoBytes: Uint8Array | null = null;

export function getFaviconIcoBytes(): Uint8Array {
  if (!cachedIcoBytes) {
    const binary = atob(FAVICON_ICO_BASE64);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
      bytes[i] = binary.charCodeAt(i);
    }
    cachedIcoBytes = bytes;
  }
  return cachedIcoBytes;
}

export const FAVICON_SVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="64" height="64">
  <circle cx="32" cy="32" r="30" fill="#0d121a" stroke="#22d3ee" stroke-width="3"/>
  <polygon points="32,12 52,32 32,52 12,32" fill="none" stroke="#10b981" stroke-width="3"/>
  <polygon points="32,24 40,32 32,40 24,32" fill="#38bdf8"/>
</svg>`;
