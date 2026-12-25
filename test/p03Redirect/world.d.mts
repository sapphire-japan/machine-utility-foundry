/** The types of world.mjs (plain JavaScript, so that a compiled build can be run in the same world). */
export type RedirectPath = "paymentAdapter" | "paidFetch";
export interface RedirectSeen {
  /** How often the Oracle's fee was paid. */
  oracleFees: number;
  /** "at <where it arrived>, to <whose payTo it authorizes>" for every signed request for an address called. */
  signed: string[];
}
export interface RedirectWorld {
  urls: { old: string; paid: string; alias: string; openRedirect: string; moved: string };
  fetchOf(path: RedirectPath, more?: Record<string, unknown>): (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
  seen(): RedirectSeen;
  reset(): void;
  close(): Promise<unknown>;
}
export function redirectWorld(sdk: unknown): Promise<RedirectWorld>;
export const SCENARIOS: Array<[name: string, what: string, run: (sdk: unknown, w: RedirectWorld, path: RedirectPath) => Promise<RedirectSeen & { outcomes: string[] }>]>;
