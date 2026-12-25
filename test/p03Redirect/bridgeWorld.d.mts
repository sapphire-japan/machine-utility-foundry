/** The types of bridgeWorld.mjs (plain JavaScript, so that a compiled build can be run in the same world). */
export interface BridgeLike {
  handleRpcMessage(msg: { jsonrpc: "2.0"; id: number; method: string; params?: Record<string, unknown> }): Promise<unknown>;
}
export interface BridgeWorld {
  urls: { paid: string; foundry: string };
  /** How Foundry's address answers from now on: null (it is Foundry) or a 3xx status, to the other host. */
  answerWith(status: number | null): void;
  bridge(more?: Record<string, unknown>): BridgeLike;
  fetch(more?: Record<string, unknown>): (input: string | URL | Request, init?: RequestInit) => Promise<Response>;
  localOnly(input: string | URL | Request, init?: RequestInit): Promise<Response>;
  /** The address of the world's chain (JSON-RPC). */
  rpcUrl: string;
  /** The text with the other host and Foundry's host written by name (their ports differ from run to run). */
  named(text: unknown): string;
  seen(): { atOther: string[]; atFoundry: string[]; signed: string[] };
  reset(): void;
  close(): Promise<unknown>;
}
export function bridgeWorld(sdk: unknown): Promise<BridgeWorld>;
/** A tool call's answer as one line: "ok: <its text>" or "error: <what it says>". */
export function toolLine(w: BridgeWorld, bridge: BridgeLike, name: string, args: Record<string, unknown>): Promise<string>;
/** What foundry_wallet_status answers (its structuredContent). */
export function statusOf(bridge: BridgeLike): Promise<Record<string, unknown>>;
export function rpcCall(bridge: BridgeLike, method: string, params?: Record<string, unknown>): Promise<any>;
export const BRIDGE_SCENARIOS: Array<
  [name: "call" | "list" | "feedback", what: string, run: (sdk: unknown, w: BridgeWorld, status: number | null, more?: Record<string, unknown>) => Promise<Record<string, unknown>>]
>;
