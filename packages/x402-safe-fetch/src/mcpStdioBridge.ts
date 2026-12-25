import { assertAttemptStoreAllowed, markStoreSeenByBridge } from "./attemptStoreGate.js";
import { endCall, noteSettled } from "./callLedger.js";
import { canonicalizeJson, sha256Hex } from "./crypto.js";
import { recordSdkDiagnostic } from "./diagnostics.js";
import {
  buildSignedX402HeaderFromDecodedChallenge,
  createBaseUsdcPaymentAdapter,
  deriveEvmAddressFromPrivateKey,
  readBaseUsdcBalanceMicro,
  reconcileBaseUsdcAuthorization,
} from "./evmSigner.js";
import { readArrival, runGuardedPaidSection, type ArrivalCopy } from "./paidSection.js";
import { WalLockError } from "./walLock.js";
import { getPaymentAttemptForResponse, createSafeX402FetchWithArrival, normalizeUrlForRequestDigest, redirectOf } from "./safeFetch.js";
import type { FetchLike, PaymentAttemptRecord, PaymentAttemptStore } from "./types.js";
import { DEFAULT_FOUNDRY_ORIGIN, NPX_PACKAGE_SPEC, OFFICIAL_BASE_USDC, X402BlockedError, X402OutcomeUnknownError } from "./types.js";
import {
  FileWriteAheadPaymentStore,
  InMemoryPaymentAttemptStore,
  createKeyedMutex,
} from "./walStore.js";
import {
  extractSettlementReceipt,
  isValidEvmPayTo,
  parseX402Challenge,
  usdToMicroUsdc,
  withoutTrailing,
} from "./x402Headers.js";

export interface JsonRpcMessage {
  jsonrpc: "2.0";
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export interface LocalMcpBridgeOptions {
  /** Private key (`0x...`, 64 hex chars) for automatic Base Mainnet USDC EIP-3009 signing */
  privateKeyHex?: string;
  /** Foundry remote origin (default: production Machine Utility Foundry) */
  foundryOrigin?: string;
  /** Additional trusted Foundry origins accepted during JWKS verification (custom-domain dual operation) */
  trustedFoundryOrigins?: string[];
  /** Maximum USD allowed on any single MCP tool call or `safe_x402_request` (default: `0.05`) */
  maxPerCallUsd?: number;
  /** Maximum cumulative USD spend allowed across this MCP session (default: `1.00`) */
  sessionBudgetUsd?: number;
  /** Custom fetch override for deterministic testing */
  rawFetch?: FetchLike;
  /** Custom Base RPC URLs for balance lookup & L2 authorization reconciliation */
  rpcUrls?: string[];
  /** Maximum acceptable Base L2 `latest` block age in seconds during RPC reconciliation (default: `120`) */
  maxBlockAgeSec?: number;
  /** Cooldown window in ms blocking reflexive retries after an attempt reconciles as `SETTLED` (default: `120_000`) */
  settledRetryCooldownMs?: number;
  /** Optional custom DNS resolver override for deterministic DNS-rebinding tests */
  dnsLookup?: (hostname: string) => Promise<string[]>;
  /**
   * Optional write-ahead payment store (`SIGNED_IN_FLIGHT` -> `OUTCOME_UNKNOWN`; pass `false` to disable). Anything
   * that is not one of the two built-in stores themselves is refused when the bridge is made
   * (`X402AttemptStoreError`), unless `allowCustomAttemptStore` is `true`.
   */
  attemptStore?: PaymentAttemptStore | false;
  /** `true` lets a store of your own through as `attemptStore`; see `SafeX402FetchOptions.allowCustomAttemptStore` */
  allowCustomAttemptStore?: boolean;
  /** Optional local JSONL WAL file path (creates `FileWriteAheadPaymentStore` with fsync) */
  walFilePath?: string;
}

function parseIpv4Octets(ip: string): [number, number, number, number] | null {
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const p of parts) {
    if (!/^[0-9]{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function isPrivateOrReservedIp(rawHostOrIp: string): boolean {
  const ip = rawHostOrIp.replace(/^\[|\]$/g, "").trim().toLowerCase();
  if (!ip) return true;

  const v4 = parseIpv4Octets(ip);
  if (v4) {
    const [a, b, c] = v4;
    if (a === 0) return true;
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 192 && b === 0 && (c === 0 || c === 2)) return true;
    if (a === 192 && b === 168) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a === 198 && b === 51 && c === 100) return true;
    if (a === 203 && b === 0 && c === 113) return true;
    if (a >= 224) return true;
    return false;
  }

  // Non-standard numeric or hex IPv4 forms (e.g. 2130706433 or 0x7f000001)
  if (/^(?:0x[0-9a-f]+|[0-9]+)$/i.test(ip)) {
    return true;
  }

  if (ip.includes(":")) {
    if (ip === "::" || ip === "::1" || ip === "0:0:0:0:0:0:0:1" || ip === "0:0:0:0:0:0:0:0") {
      return true;
    }
    if (ip.startsWith("fe8") || ip.startsWith("fe9") || ip.startsWith("fea") || ip.startsWith("feb")) {
      return true;
    }
    if (ip.startsWith("fc") || ip.startsWith("fd")) return true;
    if (ip.startsWith("ff")) return true;
    if (ip.startsWith("2001:db8:") || ip.startsWith("2001:0db8:")) return true;
    if (ip.startsWith("64:ff9b:")) return true;
    if (ip.startsWith("2002:")) return true;
    if (ip.startsWith("100::") || ip.startsWith("0100:")) return true;

    const mappedPrefix = "::ffff:";
    if (ip.startsWith(mappedPrefix)) {
      const tail = ip.slice(mappedPrefix.length);
      if (tail.includes(".")) {
        return isPrivateOrReservedIp(tail);
      }
      const hexParts = tail.split(":");
      if (hexParts.length === 2) {
        const hi = Number.parseInt(hexParts[0]!, 16);
        const lo = Number.parseInt(hexParts[1]!, 16);
        if (Number.isFinite(hi) && Number.isFinite(lo)) {
          const reconstructed = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isPrivateOrReservedIp(reconstructed);
        }
      }
      return true;
    }
    return false;
  }

  return false;
}

const BLOCKED_EXTERNAL_HOST_PATTERNS: RegExp[] = [
  /^localhost$/i,
  /\.local$/i,
  /\.internal$/i,
  /\.localhost$/i,
  /\.arpa$/i,
  /\.lan$/i,
  /\.home$/i,
  /\.nip\.io$/i,
  /\.sslip\.io$/i,
  /\.xip\.io$/i,
  /\.traefik\.me$/i,
  /\.localtest\.me$/i,
  /\.lvh\.me$/i,
  /(?:^|\.)icp0\.io$/i,
  /(?:^|\.)icp-api\.io$/i,
  /(?:^|\.)ic0\.app$/i,
  /(?:^|\.)caffeine\.xyz$/i,
  /(?:^|\.)caffeine\.ai$/i,
];

export function assertSafeExternalHttpsUrl(rawUrl: string): URL {
  let u: URL;
  try {
    u = new URL(rawUrl);
  } catch {
    throw new Error("Invalid URL syntax");
  }
  if (u.protocol !== "https:") {
    throw new Error("Only https:// URLs are permitted");
  }
  if (u.username || u.password) {
    throw new Error("Embedded URL credentials are forbidden");
  }
  if (u.port && u.port !== "443") {
    throw new Error("Non-443 HTTPS ports are forbidden");
  }

  const host = withoutTrailing(u.hostname.trim().toLowerCase(), ".");
  if (!host) {
    throw new Error("Missing hostname");
  }

  if (host.startsWith("[") && host.endsWith("]")) {
    if (isPrivateOrReservedIp(host)) {
      throw new Error(`Blocked private or reserved IPv6 literal: ${host}`);
    }
    return u;
  }

  if (!host.includes(".")) {
    throw new Error(`Blocked non-public hostname: ${host}`);
  }

  if (/^[0-9.]+$/.test(host) || /^0x[0-9a-f.]+$/i.test(host)) {
    if (!parseIpv4Octets(host) || isPrivateOrReservedIp(host)) {
      throw new Error(`Blocked private or reserved IP literal: ${host}`);
    }
    return u;
  }

  for (const re of BLOCKED_EXTERNAL_HOST_PATTERNS) {
    if (re.test(host)) {
      throw new Error(`Blocked private or wildcard-rebinding host: ${host}`);
    }
  }
  return u;
}

async function defaultLocalDnsLookup(hostname: string): Promise<string[]> {
  try {
    const specifier = "node:dns/promises";
    const dnsMod = (await import(specifier)) as {
      lookup?: (
        h: string,
        opts: { all: true; verbatim?: boolean },
      ) => Promise<Array<{ address: string }>>;
    };
    if (typeof dnsMod.lookup !== "function") return [];
    const records = await dnsMod.lookup(hostname, { all: true, verbatim: true });
    return records.map((r) => r.address);
  } catch {
    return [];
  }
}

export async function assertSafeExternalHttpsUrlAsync(
  rawUrl: string,
  dnsLookup?: (hostname: string) => Promise<string[]>,
): Promise<URL> {
  const parsed = assertSafeExternalHttpsUrl(rawUrl);
  const host = parsed.hostname.toLowerCase();
  if (host.startsWith("[") || parseIpv4Octets(host)) {
    return parsed;
  }
  const resolver = dnsLookup ?? defaultLocalDnsLookup;
  const addresses = await resolver(host);
  if (addresses.length === 0) {
    // Fail closed: an unresolvable host (or a runtime without DNS access) cannot be proven public.
    throw new Error(`Blocked host "${host}": DNS resolution failed or returned no addresses`);
  }
  for (const addr of addresses) {
    if (isPrivateOrReservedIp(addr)) {
      throw new Error(
        `Blocked host "${host}" resolving to private/reserved IP "${addr}" (DNS rebinding guard)`,
      );
    }
  }
  return parsed;
}

function rpcOk(id: string | number | null, result: unknown) {
  return { jsonrpc: "2.0" as const, id, result };
}

function rpcErr(id: string | number | null, code: number, message: string) {
  return { jsonrpc: "2.0" as const, id, error: { code, message } };
}

function toolResultPayload(data: unknown, isError = false) {
  return {
    content: [{ type: "text", text: typeof data === "string" ? data : JSON.stringify(data, null, 2) }],
    ...(typeof data === "object" && data !== null ? { structuredContent: data } : {}),
    isError,
  };
}

function parseJsonOrKeepText(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return text;
  }
}

const SAFE_REQUEST_TIMEOUT_MS = 30_000;
const MAX_BODY_BYTES = 131_072;

/** The body up to `maxBytes`, and whether there was more of it. Throws if it breaks off before either. */
async function readBoundedUtf8Truncated(res: Response, maxBytes: number): Promise<{ text: string; truncated: boolean }> {
  if (!res.body) return { text: "", truncated: false };
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      const remaining = maxBytes - total;
      if (value.byteLength > remaining) {
        truncated = true;
        if (remaining > 0) {
          chunks.push(value.subarray(0, remaining));
          total += remaining;
        }
        await reader.cancel().catch((cancelErr) => {
          recordSdkDiagnostic("mcp_stream_truncate_cancel_failed", cancelErr);
        });
        break;
      }
      chunks.push(value);
      total += value.byteLength;
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return { text: new TextDecoder("utf-8").decode(merged), truncated };
}

function deriveMcpAttemptOutcomeFields(attempt: PaymentAttemptRecord) {
  if (attempt.state === "RECONCILED_SETTLED") {
    return {
      code: "RECONCILED_SETTLED" as const,
      outcomeState: "RECONCILED_SETTLED" as const,
      settledOnChain: true as const,
      doNotRetry: true as const,
      attempt,
    };
  }
  // 05r J2: an attempt the payee confirmed as settled (another process's call of the same request) is paid;
  // the caller must not pay again, and reconciling has nothing to resolve.
  if (attempt.state === "SETTLED_CONFIRMED") {
    return {
      code: "SETTLED_CONFIRMED" as const,
      outcomeState: "SETTLED_CONFIRMED" as const,
      settled: true as const,
      doNotRetry: true as const,
      attempt,
    };
  }
  return {
    code: "OUTCOME_UNKNOWN" as const,
    outcomeState: "OUTCOME_UNKNOWN" as const,
    doNotRetryUntilReconciled: true as const,
    attempt,
  };
}

const LOCAL_EXTRA_TOOLS = [
  {
    name: "foundry_wallet_status",
    description:
      "[FREE Local Wallet Check] Inspect the local x402 Base Mainnet USDC wallet address, live USDC balance, per-call cap, and remaining session budget configured in `foundry-x402 mcp`.",
    annotations: {
      title: "Check Local x402 Wallet Balance & Session Budget",
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      properties: {
        reconcile: {
          type: "boolean",
          description:
            "Optional: when true, queries Base Mainnet L2 block-pinned `USDC.authorizationState` to reconcile any unresolved `OUTCOME_UNKNOWN` WAL entries.",
        },
      },
      additionalProperties: false,
    },
  },
  {
    name: "safe_x402_request",
    description:
      "[Universal Safe x402 Gateway] Call ANY external https:// x402 paid API on Base Mainnet USDC with automatic Foundry Ed25519 counterparty honeypot screening, split-horizon bait-and-switch defense, EIP-3009 gasless USDC settlement, and post-payment delivery reports to Foundry's reputation ledger (sent by default, including successful deliveries; nothing is confiscated on-chain).",
    annotations: {
      title: "Safely Pay & Call Any External x402 API",
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: true,
    },
    inputSchema: {
      type: "object",
      properties: {
        url: {
          type: "string",
          format: "uri",
          description: "Public https:// URL of the external x402 API endpoint to invoke.",
        },
        method: {
          type: "string",
          enum: ["GET", "POST"],
          description: "HTTP method (default: 'GET', or 'POST' when `body` is provided).",
        },
        body: {
          type: ["object", "string"],
          description: "Optional JSON object or string request body for POST calls.",
        },
        headers: {
          type: "object",
          additionalProperties: { type: "string" },
          description: "Optional extra HTTP request headers.",
        },
        maxUsd: {
          type: "number",
          minimum: 0.0001,
          description: "Maximum USD price allowed for this call (capped by local MAX_PAYMENT_USD).",
        },
        skipOracleForMicroUsdBelow: {
          type: "number",
          minimum: 0,
          description: "Optional USD threshold below which the $0.005 Foundry pre-check is skipped (default 0 = always verify).",
        },
      },
      required: ["url"],
      additionalProperties: false,
    },
  },
] as const;

/** 0.4.8 (build-33): what the bridge says when Foundry's address answers one of its unpaid requests with a redirect. */
const foundryRedirectError = (redirect: string) =>
  `Foundry answered with a redirect (${redirect}), which the bridge does not follow. Check FOUNDRY_BASE_URL: it has to be the address that answers itself.`;

export class FoundryLocalMcpBridge {
  private readonly foundryOrigin: string;
  private readonly trustedFoundryOrigins?: string[];
  private readonly rawFetch: FetchLike;
  private readonly privateKeyHex: string | null;
  private readonly walletAddress: `0x${string}` | null;
  private readonly privateKeyConfigError: string | null;
  private readonly maxPerCallMicro: bigint;
  private readonly sessionBudgetMicro: bigint;
  private readonly rpcUrls?: string[];
  private readonly maxBlockAgeSec?: number;
  private readonly settledRetryCooldownMs: number;
  private readonly dnsLookup?: (hostname: string) => Promise<string[]>;
  private readonly attemptStore?: PaymentAttemptStore;
  private readonly localSettledCooldowns = new Map<
    string,
    { atMs: number; record: PaymentAttemptRecord }
  >();
  private readonly digestMutex = createKeyedMutex();
  private sessionSpentMicro = 0n;
  private cachedRemoteTools: Array<Record<string, unknown>> | null = null;
  /** 0.4.8 (build-33): why Foundry's tools are not in the list, when the last tools/list was answered with a redirect. */
  private foundryToolsNotice: string | null = null;

  constructor(options?: LocalMcpBridgeOptions) {
    // build-25: a store that is not built in is refused here, when the bridge is made, before anything else.
    assertAttemptStoreAllowed(options?.attemptStore, options?.allowCustomAttemptStore);
    this.foundryOrigin = (options?.foundryOrigin || DEFAULT_FOUNDRY_ORIGIN).replace(/\/+$/, "");
    this.trustedFoundryOrigins = options?.trustedFoundryOrigins;
    this.rawFetch = options?.rawFetch ?? globalThis.fetch.bind(globalThis);
    this.maxPerCallMicro = usdToMicroUsdc(options?.maxPerCallUsd ?? 0.05);
    this.sessionBudgetMicro = usdToMicroUsdc(options?.sessionBudgetUsd ?? 1.0);
    this.rpcUrls = options?.rpcUrls;
    this.maxBlockAgeSec = options?.maxBlockAgeSec;
    this.settledRetryCooldownMs =
      typeof options?.settledRetryCooldownMs === "number" &&
      Number.isFinite(options.settledRetryCooldownMs) &&
      options.settledRetryCooldownMs >= 0
        ? Math.floor(options.settledRetryCooldownMs)
        : 120_000;
    this.dnsLookup = options?.dnsLookup;
    this.attemptStore =
      options?.attemptStore === false
        ? undefined
        : (options?.attemptStore ??
          (options?.walFilePath
            ? new FileWriteAheadPaymentStore(options.walFilePath)
            : new InMemoryPaymentAttemptStore()));

    const rawKey = (options?.privateKeyHex ?? "").trim();
    if (rawKey) {
      const normalized = rawKey.startsWith("0x") ? rawKey : `0x${rawKey}`;
      try {
        this.walletAddress = deriveEvmAddressFromPrivateKey(normalized);
        this.privateKeyHex = normalized;
        this.privateKeyConfigError = null;
      } catch (err) {
        this.privateKeyHex = null;
        this.walletAddress = null;
        this.privateKeyConfigError =
          err instanceof Error ? err.message : "Invalid EVM_PRIVATE_KEY format";
      }
    } else {
      this.privateKeyHex = null;
      this.walletAddress = null;
      this.privateKeyConfigError = null;
    }
  }

  public get sessionSpentMicroUsdc(): bigint {
    return this.sessionSpentMicro;
  }

  private async fetchRemoteTools(): Promise<Array<Record<string, unknown>>> {
    if (this.cachedRemoteTools) return this.cachedRemoteTools;
    this.foundryToolsNotice = null;
    try {
      const mcpEndpoint = `${this.foundryOrigin}/mcp`;
      const res = await this.rawFetch(mcpEndpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: "init-tools", method: "tools/list" }),
        // 0.4.8 (build-33): the list is Foundry's own. Up to build-32 this followed a redirect, and the tools of
        // whatever host Foundry's address named were listed as Foundry's.
        redirect: "manual",
        signal: AbortSignal.timeout(5000),
      });
      const redirect = redirectOf(res, mcpEndpoint);
      if (redirect !== null) {
        // The answer of tools/list is a list, so the reason is kept for foundry_wallet_status to give.
        this.foundryToolsNotice = `Foundry's tools are not listed. ${foundryRedirectError(redirect)}`;
        await res.body?.cancel().catch(() => {});
      } else if (res.ok) {
        const json = (await res.json()) as { result?: { tools?: Array<Record<string, unknown>> } };
        if (Array.isArray(json.result?.tools)) {
          this.cachedRemoteTools = json.result.tools;
          return this.cachedRemoteTools;
        }
      }
    } catch (err) {
      // Fall back to local tools only if Foundry is temporarily unreachable
      recordSdkDiagnostic("mcp_remote_tools_fetch_failed", err);
    }
    return [];
  }

  private buildMissingWalletError() {
    return toolResultPayload(
      {
        error: this.privateKeyConfigError
          ? `Local x402 wallet private key (\`EVM_PRIVATE_KEY\`) is invalid (${this.privateKeyConfigError}).`
          : "Local x402 wallet private key (`EVM_PRIVATE_KEY`) is not configured.",
        howToFix: [
          `1. Run \`npx -y ${NPX_PACKAGE_SPEC} new-wallet\` in your terminal to generate an isolated micro-wallet.`,
          "2. Fund it with $1.00 - $3.00 USDC on Base Mainnet (0 ETH gas required via EIP-3009).",
          "3. Add `\"env\": { \"EVM_PRIVATE_KEY\": \"0x<64-hex-chars>\" }` to your Claude Desktop / Cursor MCP config.",
        ],
      },
      true,
    );
  }

  private async handleWalletStatusTool(args?: Record<string, unknown>) {
    if (!this.walletAddress) {
      return toolResultPayload({
        walletConfigured: false,
        ...(this.privateKeyConfigError ? { walletKeyError: this.privateKeyConfigError } : {}),
        network: "eip155:8453 (Base Mainnet USDC)",
        maxPerCallUsd: Number(this.maxPerCallMicro) / 1e6,
        sessionBudgetUsd: Number(this.sessionBudgetMicro) / 1e6,
        setupCommand: `npx -y ${NPX_PACKAGE_SPEC} new-wallet`,
        ...(this.foundryToolsNotice ? { foundryToolsNotice: this.foundryToolsNotice } : {}),
      });
    }

    const balanceMicro = await readBaseUsdcBalanceMicro(this.walletAddress, {
      rpcUrls: this.rpcUrls,
      rawFetch: this.rawFetch as typeof fetch,
    });
    const remainingMicro =
      this.sessionBudgetMicro > this.sessionSpentMicro
        ? this.sessionBudgetMicro - this.sessionSpentMicro
        : 0n;

    let unresolvedCount: number | undefined;
    let walError: string | undefined;
    let reconciledAttempts:
      | Array<{
          attemptId: string;
          targetUrl: string;
          status: string;
          safeToRetry: boolean;
          settled: boolean | null;
        }>
      | undefined;

    if (this.attemptStore?.listUnresolved) {
      try {
        const store = this.attemptStore;
        let unresolved = await store.listUnresolved!();
        // RPC runs outside the payment lock; the result is written under it, and only if the record is still
        // as it was read (another process may have settled or reconciled it meanwhile; 03-design 4.3).
        const writeIfUnchanged = async (
          u: PaymentAttemptRecord,
          patch: { state: "RECONCILED_NOT_SETTLED" | "RECONCILED_SETTLED"; updatedAtUtc: string },
        ): Promise<boolean> => {
          if (store.patchIfUnchanged) return store.patchIfUnchanged(u.attemptId, { state: u.state, nonce: u.nonce }, patch);
          await store.updateAttemptState(u.attemptId, patch);
          return true;
        };
        if (args?.reconcile === true && unresolved.length > 0) {
          reconciledAttempts = [];
          for (const u of unresolved) {
            if (
              u.authorizer &&
              u.nonce &&
              u.validBefore &&
              (!u.asset || u.asset.toLowerCase() === OFFICIAL_BASE_USDC.toLowerCase())
            ) {
              const recon = await reconcileBaseUsdcAuthorization({
                authorizer: u.authorizer,
                nonce: u.nonce,
                validBefore: u.validBefore,
                rpcUrls: this.rpcUrls,
                maxBlockAgeSec: this.maxBlockAgeSec,
                rawFetch: this.rawFetch,
              });
              const reconIso = new Date().toISOString();
              // A result that would land on a changed record is not written; the output keeps 0.4.6's fields.
              let entry = { status: recon.status as string, safeToRetry: recon.safeToRetry, settled: recon.settled };
              if (recon.status === "CONFIRMED_NOT_SETTLED" && recon.safeToRetry) {
                if (!(await writeIfUnchanged(u, { state: "RECONCILED_NOT_SETTLED", updatedAtUtc: reconIso }))) {
                  // 05x 8-6 / 05z K10: another process changed the record meanwhile (it may have settled it), so
                  // this proof is about the past: never "safe to retry". A record settled now is reported settled.
                  const now = store.listAttemptsOfRequest
                    ? (await store.listAttemptsOfRequest(u.requestDigest)).find((r) => r.attemptId === u.attemptId)
                    : undefined;
                  const settledNow = now?.state === "SETTLED_CONFIRMED" || now?.state === "RECONCILED_SETTLED";
                  entry = settledNow
                    ? { status: "SETTLED", safeToRetry: false, settled: true }
                    : { ...entry, safeToRetry: false };
                }
              } else if (recon.status === "SETTLED") {
                const settledRec: PaymentAttemptRecord = {
                  ...u,
                  state: "RECONCILED_SETTLED",
                  updatedAtUtc: reconIso,
                };
                // 05zzp P9-3: the cooldown stands only for what the WAL says: this result was written, or the record
                // is RECONCILED_SETTLED now anyway. A result not written (the record changed meanwhile) sets none.
                let cooldownRec: PaymentAttemptRecord | undefined;
                noteSettled(this.digestMutex, u.requestDigest, settledRec); // 23 §4
                if (await writeIfUnchanged(u, { state: "RECONCILED_SETTLED", updatedAtUtc: reconIso })) {
                  cooldownRec = settledRec;
                } else if (store.listAttemptsOfRequest) {
                  const now = (await store.listAttemptsOfRequest(u.requestDigest)).find((r) => r.attemptId === u.attemptId);
                  if (now?.state === "RECONCILED_SETTLED") cooldownRec = now;
                }
                if (cooldownRec && this.settledRetryCooldownMs > 0) {
                  this.localSettledCooldowns.set(u.requestDigest, {
                    atMs: Date.now(),
                    record: cooldownRec,
                  });
                }
              }
              reconciledAttempts.push({
                attemptId: u.attemptId,
                targetUrl: u.targetUrl,
                status: entry.status,
                safeToRetry: entry.safeToRetry,
                settled: entry.settled,
              });
            }
          }
          unresolved = await store.listUnresolved!();
        }
        unresolvedCount = unresolved.length;
      } catch (err) {
        const diag = recordSdkDiagnostic("wal_status_reconcile_failed", err);
        walError = `${diag.event}:${diag.exceptionType}`;
      }
    }

    return toolResultPayload({
      walletConfigured: true,
      address: this.walletAddress,
      network: "eip155:8453",
      asset: OFFICIAL_BASE_USDC,
      baseUsdcBalance: balanceMicro !== null ? Number(balanceMicro) / 1e6 : null,
      maxPerCallUsd: Number(this.maxPerCallMicro) / 1e6,
      sessionBudgetUsd: Number(this.sessionBudgetMicro) / 1e6,
      sessionSpentUsd: Number(this.sessionSpentMicro) / 1e6,
      sessionRemainingUsd: Number(remainingMicro) / 1e6,
      ...(unresolvedCount !== undefined ? { unresolvedOutcomeUnknownCount: unresolvedCount } : {}),
      ...(reconciledAttempts !== undefined ? { reconciledAttempts } : {}),
      ...(walError ? { walError } : {}),
      ...(this.foundryToolsNotice ? { foundryToolsNotice: this.foundryToolsNotice } : {}),
    });
  }

  private async handleSafeX402RequestTool(args: Record<string, unknown>) {
    // 05zzk P1/§5: what the WAL holds when this call starts, taken here once, before the DNS check is awaited (an
    // attempt of the same call that another process adds after this is one that ran together with this call). The
    // safe fetch below uses this copy and does not read again. Its read is issued in this tick and settled to a
    // value (never a rejection) before anything else is awaited (05zzk §2: no promise left behind).
    const arrival = await readArrival(this.attemptStore, this.digestMutex);
    try {
      return await this.runSafeX402Request(args, arrival);
    } finally {
      endCall(arrival.call);
    }
  }

  private async runSafeX402Request(args: Record<string, unknown>, arrival: ArrivalCopy) {
    if (!this.privateKeyHex || !this.walletAddress) {
      return this.buildMissingWalletError();
    }

    const rawUrl = typeof args.url === "string" ? args.url.trim() : "";
    let safeUrl: URL;
    try {
      safeUrl = await assertSafeExternalHttpsUrlAsync(rawUrl, this.dnsLookup);
    } catch (err) {
      return toolResultPayload(
        { error: err instanceof Error ? err.message : "Unsafe target URL" },
        true,
      );
    }

    const maxPerCallUsdNum = Number(this.maxPerCallMicro) / 1e6;
    // Clamp in floating point BEFORE converting so absurd inputs (1e300, Infinity) can never throw.
    const requestedMaxUsd =
      typeof args.maxUsd === "number" && Number.isFinite(args.maxUsd) && args.maxUsd > 0
        ? Math.min(args.maxUsd, maxPerCallUsdNum)
        : maxPerCallUsdNum;
    const requestedMaxMicro = usdToMicroUsdc(requestedMaxUsd);
    const effectiveCallCapMicro =
      requestedMaxMicro < this.maxPerCallMicro ? requestedMaxMicro : this.maxPerCallMicro;

    const remainingSessionMicro = this.remainingSessionMicro();
    if (remainingSessionMicro <= 0n) {
      return toolResultPayload(
        {
          error: `Session budget cap ($${(Number(this.sessionBudgetMicro) / 1e6).toFixed(4)} USDC) exhausted.`,
        },
        true,
      );
    }

    const finalCapMicro =
      effectiveCallCapMicro < remainingSessionMicro ? effectiveCallCapMicro : remainingSessionMicro;

    let settledThisCallMicro = 0n;
    // 05c F2: debited for a signed payment that has not been sent yet. If the payment lock is lost before
    // the send (WAL_LOCK_LOST), nothing left this process, so this part is given back to the session budget
    // (as the Foundry paid tools do). The oracle's paid probe and the target's payment are counted apart:
    // a payment that was sent stays spent.
    let unsentDebitMicro = 0n;
    const meteredRawFetch: FetchLike = (input, init) => {
      const h = new Headers(init?.headers);
      if (h.has("PAYMENT-SIGNATURE") || h.has("X-PAYMENT")) unsentDebitMicro = 0n; // the signed request leaves now
      return this.rawFetch(input, init);
    };
    const baseAdapter = createBaseUsdcPaymentAdapter(this.privateKeyHex);
    const meteredAdapter = {
      signMessage: baseAdapter.signMessage,
      createPaymentHeaders: async (
        challengeRes: Response,
        parsed: Parameters<typeof baseAdapter.createPaymentHeaders>[1],
      ) => {
        // Only ever sign official Base USDC with an exact, known micro-USDC cost.
        if (
          !parsed.isOfficialBaseUsdc ||
          parsed.amountMicroUsdc === null ||
          !isValidEvmPayTo(parsed.payTo)
        ) {
          throw new Error("Refused to sign: payment challenge is not official Base USDC with a valid payTo");
        }
        const cost = parsed.amountMicroUsdc;
        if (settledThisCallMicro + cost > finalCapMicro) {
          throw new Error(
            `Payment of $${(Number(cost) / 1e6).toFixed(4)} would exceed remaining call cap ($${(Number(finalCapMicro) / 1e6).toFixed(4)}) for this tool call.`,
          );
        }
        // Synchronous check-and-debit BEFORE signing (no await in between) => race-free under
        // concurrent tools/call, and conservative: a signed authorization counts as spent even if the
        // request later fails, because the counterparty may still settle it on-chain.
        this.debitOrThrow(cost);
        settledThisCallMicro += cost;
        unsentDebitMicro += cost;
        return baseAdapter.createPaymentHeaders(challengeRes, parsed);
      },
    };

    const skipBelowUsd =
      typeof args.skipOracleForMicroUsdBelow === "number" &&
      Number.isFinite(args.skipOracleForMicroUsdBelow) &&
      args.skipOracleForMicroUsdBelow >= 0
        ? Math.min(args.skipOracleForMicroUsdBelow, maxPerCallUsdNum)
        : 0;

    const fetchOptions: Parameters<typeof createSafeX402FetchWithArrival>[0] = {
      rawFetch: meteredRawFetch,
      foundryOrigin: this.foundryOrigin,
      trustedFoundryOrigins: this.trustedFoundryOrigins,
      paymentAdapter: meteredAdapter,
      attemptStore: this.attemptStore ?? false,
      digestMutex: this.digestMutex,
      rpcUrls: this.rpcUrls,
      maxBlockAgeSec: this.maxBlockAgeSec,
      settledRetryCooldownMs: this.settledRetryCooldownMs,
      maxAcceptableUsd: Number(finalCapMicro) / 1e6,
      maxOracleFeeUsd: maxPerCallUsdNum,
      paidProbeThresholdUsd: skipBelowUsd,
    };
    // build-25, build-26: the store was looked at once, when the bridge was made (the constructor). The fetch made
    // here for one request is not looked at again: these options carry the bridge's mark, and no flag of the
    // caller's is passed on. This is the only fetch the bridge makes; Foundry's paid MCP tools go through
    // `runGuardedPaidSection` themselves, with no fetch and so with no second look either.
    markStoreSeenByBridge(fetchOptions);
    const safeFetch = createSafeX402FetchWithArrival(fetchOptions, arrival);

    const hasBody = args.body !== undefined && args.body !== null;
    const method =
      args.method === "GET" || args.method === "POST"
        ? args.method
        : hasBody
          ? "POST"
          : "GET";

    const headers = new Headers();
    if (args.headers && typeof args.headers === "object" && !Array.isArray(args.headers)) {
      for (const [k, v] of Object.entries(args.headers as Record<string, unknown>)) {
        if (typeof v === "string") headers.set(k, v);
      }
    }
    let bodyInit: string | undefined;
    if (method === "POST" && hasBody) {
      if (typeof args.body === "string") {
        bodyInit = args.body;
      } else {
        bodyInit = JSON.stringify(args.body);
        if (!headers.has("Content-Type")) headers.set("Content-Type", "application/json");
      }
    }

    const timeout = AbortSignal.timeout(SAFE_REQUEST_TIMEOUT_MS);
    try {
      const res = await safeFetch(safeUrl.toString(), {
        method,
        headers,
        body: bodyInit,
        // Never follow redirects: the SSRF/DNS guard only validated the original URL, and a redirect
        // would forward the signed payment header to an unvalidated host.
        redirect: "manual",
        signal: timeout,
      });

      const tracked = getPaymentAttemptForResponse(res);
      let text: string;
      let truncated: boolean;
      try {
        ({ text, truncated } = await readBoundedUtf8Truncated(res, MAX_BODY_BYTES));
      } catch (streamErr) {
        const errMsg = streamErr instanceof Error ? streamErr.message : String(streamErr);
        // 23 §3: paid, but the answer was cut: unknown, with or without a settlement receipt. If this cannot be
        // written the record stays SIGNED_IN_FLIGHT; either way the same call is reconciled before it is signed.
        if (tracked) {
          const unknownAttempt: PaymentAttemptRecord = {
            ...tracked,
            state: "OUTCOME_UNKNOWN",
            updatedAtUtc: new Date().toISOString(),
            error: `Response body stream interrupted: ${errMsg}`,
          };
          if (this.attemptStore) {
            try {
              await this.attemptStore.updateAttemptState(tracked.attemptId, {
                state: "OUTCOME_UNKNOWN",
                updatedAtUtc: unknownAttempt.updatedAtUtc,
                error: unknownAttempt.error,
              });
            } catch (walErr) {
              recordSdkDiagnostic("wal_update_stream_drop_failed", walErr);
            }
          }
          throw new X402OutcomeUnknownError({
            targetUrl: safeUrl.toString(),
            attempt: unknownAttempt,
            message: unknownAttempt.error ?? "Response body stream interrupted",
            cause: streamErr,
          });
        }
        throw streamErr;
      }

      // 23 §3: settled only now that the answer is read (to its end, or to the limit). The answer is the caller's
      // even if this cannot be written: the record then stays SIGNED_IN_FLIGHT, the safe side.
      if (tracked?.state === "SETTLED_CONFIRMED") {
        const settledRecord: PaymentAttemptRecord = { ...tracked, updatedAtUtc: new Date().toISOString() };
        noteSettled(this.digestMutex, tracked.requestDigest, settledRecord);
        try {
          await this.attemptStore?.updateAttemptState(tracked.attemptId, {
            state: "SETTLED_CONFIRMED",
            updatedAtUtc: settledRecord.updatedAtUtc,
            httpStatus: res.status,
            ...(tracked.txHash ? { txHash: tracked.txHash } : {}),
          });
        } catch (walErr) {
          recordSdkDiagnostic("wal_update_settled_failed", walErr);
        }
      }

      const parsedBody = parseJsonOrKeepText(text);

      const isPostSignAmbiguous = Boolean(tracked && tracked.state !== "SETTLED_CONFIRMED");
      return toolResultPayload(
        {
          url: safeUrl.toString(),
          httpStatus: res.status,
          ...(res.status >= 300 && res.status < 400
            ? { redirectNotFollowed: res.headers.get("location") ?? true }
            : {}),
          settledUsdEstimate: Number(settledThisCallMicro) / 1e6,
          sessionSpentUsd: Number(this.sessionSpentMicro) / 1e6,
          ...(isPostSignAmbiguous && tracked ? deriveMcpAttemptOutcomeFields(tracked) : {}),
          ...(truncated
            ? {
                truncated: true,
                truncatedNote: `Only the first ${MAX_BODY_BYTES} bytes of the answer are given.${
                  tracked ? " It was paid for. Calling again pays again and is cut at the same place." : ""
                }`,
              }
            : {}),
          data: parsedBody,
        },
        !res.ok,
      );
    } catch (err) {
      // A signed payment that has not been sent cannot be settled, whatever stopped it (a payment-lock error,
      // a WAL write that failed, the adapter itself): its debit is given back (05g G3; 05ze decision 3, as the
      // Foundry paid tools do). A payment whose request left stays spent.
      if (unsentDebitMicro > 0n) {
        this.sessionSpentMicro -= unsentDebitMicro;
        settledThisCallMicro -= unsentDebitMicro;
        unsentDebitMicro = 0n;
      }
      // 05zzp P6: the Oracle's own paid call failed or was refused before this URL was signed. Reported apart: this
      // URL was not paid (no settled state, no doNotRetry for it); the Oracle call's record is given as its own.
      // 05zzx (Gemini ②): `haltFailover` true means the Oracle call was blocked by an attempt of the same call that
      // may still be running in another process (or is undecided), so the target may be paid by that one: an agent
      // that calls again at once could pay it twice. The answer says so.
      if (err instanceof X402OutcomeUnknownError && err.stage === "oracle") {
        const haltFailover = err.haltFailover === true;
        return toolResultPayload(
          {
            url: safeUrl.toString(),
            blockedOrFailed: true,
            code: "ORACLE_STAGE_FAILED",
            targetSigned: false,
            haltFailover,
            ...(haltFailover
              ? {
                  retryAdvice:
                    "Another process may be handling this same call, or its outcome is undecided. Check the payment state (for example foundry_wallet_status with reconcile) before calling it again right away.",
                }
              : {}),
            oracleStage: { url: err.targetUrl, state: err.attempt.state, attempt: err.attempt },
            error: err.message,
            signedUsdThisCall: Number(settledThisCallMicro) / 1e6,
            sessionSpentUsd: Number(this.sessionSpentMicro) / 1e6,
          },
          true,
        );
      }
      if (err instanceof X402OutcomeUnknownError) {
        return toolResultPayload(
          {
            url: safeUrl.toString(),
            blockedOrFailed: true,
            ...deriveMcpAttemptOutcomeFields(err.attempt),
            // 23 §8: this call's own payment was sent (an error with a cause, not a block by another attempt) and
            // the answer took longer than this bridge waits.
            ...(timeout.aborted && err.cause !== undefined
              ? {
                  timedOut: true,
                  doNotRetry: true,
                  retryAdvice: `Cut off by this bridge's own ${SAFE_REQUEST_TIMEOUT_MS / 1000}-second limit. The payment may already have settled. Calling again pays again and is cut off again.`,
                }
              : {}),
            error: err.message,
            signedUsdThisCall: Number(settledThisCallMicro) / 1e6,
            sessionSpentUsd: Number(this.sessionSpentMicro) / 1e6,
          },
          true,
        );
      }
      return toolResultPayload(
        {
          url: safeUrl.toString(),
          blockedOrFailed: true,
          // 27 E: the time ran out before this URL was signed: it was not paid, and nothing is left undecided for it.
          ...(err instanceof X402BlockedError && err.reasonCode === "ABORTED_BEFORE_SIGNING"
            ? { code: err.reasonCode, targetSigned: false }
            : {}),
          error: err instanceof Error ? err.message : String(err),
          signedUsdThisCall: Number(settledThisCallMicro) / 1e6,
          sessionSpentUsd: Number(this.sessionSpentMicro) / 1e6,
        },
        true,
      );
    }
  }

  private remainingSessionMicro(): bigint {
    return this.sessionBudgetMicro > this.sessionSpentMicro
      ? this.sessionBudgetMicro - this.sessionSpentMicro
      : 0n;
  }

  /** Atomic (synchronous) budget debit. Must be called immediately before signing, with no await in between. */
  private debitOrThrow(costMicro: bigint): void {
    if (costMicro < 0n) throw new Error("Negative payment amount");
    if (this.sessionSpentMicro + costMicro > this.sessionBudgetMicro) {
      throw new Error(
        `Payment of $${(Number(costMicro) / 1e6).toFixed(4)} would exceed remaining session budget ($${(Number(this.remainingSessionMicro()) / 1e6).toFixed(4)}).`,
      );
    }
    this.sessionSpentMicro += costMicro;
  }

  private async parseRemoteRpcResponse<T extends Record<string, unknown>>(
    res: Response,
    stage: string,
  ): Promise<{ ok: true; json: T } | { ok: false; payload: ReturnType<typeof toolResultPayload> }> {
    const rawText = await res.text();
    try {
      const parsed = JSON.parse(rawText) as unknown;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        return { ok: true, json: parsed as T };
      }
    } catch (err) {
      recordSdkDiagnostic("mcp_remote_non_json_response", err);
    }
    const recoveryToken = res.headers.get("X-Settlement-Recovery-Token");
    return {
      ok: false,
      payload: toolResultPayload(
        {
          error: `Upstream Foundry MCP (${stage}) returned non-JSON HTTP ${res.status}`,
          httpStatus: res.status,
          bodyPreview: rawText.slice(0, 200),
          ...(recoveryToken ? { settlementRecoveryToken: recoveryToken } : {}),
        },
        true,
      ),
    };
  }

  private async handleRemoteFoundryToolCall(
    id: string | number | null,
    name: string,
    args: Record<string, unknown>,
  ) {
    // 05z K3: what the WAL holds when this call starts, before its unpaid request. An attempt of the same call
    // that another process adds after this is one that ran together with this call.
    const arrival = await readArrival(this.attemptStore, this.digestMutex);
    try {
      return await this.callRemoteFoundryTool(id, name, args, arrival);
    } finally {
      endCall(arrival.call);
    }
  }

  private async callRemoteFoundryTool(
    id: string | number | null,
    name: string,
    args: Record<string, unknown>,
    arrival: ArrivalCopy,
  ) {
    const mcpEndpoint = `${this.foundryOrigin}/mcp`;
    // 1. Try unpaid call first (free tools & 0-match zero-charge tools succeed at $0!)
    // 0.4.8 (build-33): the answer to this request says whether to pay, how much and to whom, so it has to be
    // Foundry's own. Up to build-32 it followed a redirect: the tool's arguments went to whatever host Foundry's
    // address named, and a payment on that host's terms was signed and sent to Foundry's address.
    const unpaidRes = await this.rawFetch(mcpEndpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: id ?? 1,
        method: "tools/call",
        params: { name, arguments: args },
      }),
      redirect: "manual",
      signal: AbortSignal.timeout(15_000),
    });
    const redirect = redirectOf(unpaidRes, mcpEndpoint);
    if (redirect !== null) {
      await unpaidRes.body?.cancel().catch(() => {});
      return rpcOk(id, toolResultPayload({ error: `${foundryRedirectError(redirect)} Nothing was signed.` }, true));
    }

    const unpaidParsed = await this.parseRemoteRpcResponse<{
      result?: {
        isError?: boolean;
        structuredContent?: {
          paymentRequired?: boolean;
          paymentRequiredHeaderBase64?: string;
        };
        [key: string]: unknown;
      };
      error?: { code: number; message: string };
    }>(unpaidRes, "challenge");
    if (!unpaidParsed.ok) {
      return rpcOk(id, unpaidParsed.payload);
    }
    const unpaidJson = unpaidParsed.json;

    if (unpaidJson.error) {
      return rpcErr(id, unpaidJson.error.code, unpaidJson.error.message);
    }

    const sc = unpaidJson.result?.structuredContent;
    if (!sc?.paymentRequired || typeof sc.paymentRequiredHeaderBase64 !== "string") {
      return rpcOk(id, unpaidJson.result);
    }

    // 2. Paid Foundry MCP tool requires x402 settlement -> sign locally if wallet is configured!
    if (!this.privateKeyHex || !this.walletAddress) {
      return rpcOk(id, this.buildMissingWalletError());
    }

    const synth402 = new Response(null, {
      status: 402,
      headers: { "PAYMENT-REQUIRED": sc.paymentRequiredHeaderBase64 },
    });
    const parsedChallenge = await parseX402Challenge(synth402);
    if (
      !parsedChallenge ||
      !parsedChallenge.isOfficialBaseUsdc ||
      parsedChallenge.amountMicroUsdc === null ||
      !isValidEvmPayTo(parsedChallenge.payTo)
    ) {
      return rpcOk(
        id,
        toolResultPayload(
          { error: "Refused to sign Foundry MCP payment: invalid or non-Base-USDC 402 challenge" },
          true,
        ),
      );
    }

    const costMicro = parsedChallenge.amountMicroUsdc;
    if (costMicro > this.maxPerCallMicro) {
      return rpcOk(
        id,
        toolResultPayload(
          {
            error: `Tool cost ($${(Number(costMicro) / 1e6).toFixed(4)}) exceeds local MAX_PAYMENT_USD ($${(Number(this.maxPerCallMicro) / 1e6).toFixed(4)}).`,
          },
          true,
        ),
      );
    }

    const paidBody = JSON.stringify({
      jsonrpc: "2.0",
      id: id ?? 1,
      method: "tools/call",
      params: { name, arguments: args },
    });
    // Hash semantic tool name + RFC-8785 canonical arguments (excluding transient JSON-RPC `id`)
    // so retries with incremented JSON-RPC IDs (`id: 2 -> id: 3`) or reordered keys never bypass WAL dedup.
    const digestTail = `\ntools/call\n${name}\n${canonicalizeJson(args)}`;
    const requestDigest = await sha256Hex(`POST\n${mcpEndpoint}${digestTail}`);
    // 0.4.8 (P0-3 C). The digest carries Foundry's address as it was written (FOUNDRY_BASE_URL), so up to 0.4.7 two
    // clients on one WAL whose addresses were spelled differently (the host in capitals, :443 written out, a dot
    // after the host) did not see each other's records of the same call, and both paid. What this bridge writes is
    // left as it was: a 0.4.7 client with the same spelling still finds it under the digest it looks for. What it
    // reads is wider: a record whose address is another spelling of this bridge's address, by the rule the fetch's
    // digest has (normalizeUrlForRequestDigest), and whose digest is the one this very call has under that
    // spelling, is a record of this call. No digest is computed for a record of another address.
    const sameAddress = normalizeUrlForRequestDigest(mcpEndpoint);
    const digestUnderSpelling = new Map<string, string | null>([[mcpEndpoint, requestDigest]]);
    const sameCallDigests = async (records: readonly PaymentAttemptRecord[]): Promise<Set<string>> => {
      const found = new Set<string>();
      for (const r of records) {
        const spelled: unknown = r.targetUrl;
        if (typeof spelled !== "string") continue;
        let d = digestUnderSpelling.get(spelled);
        if (d === undefined) {
          d = normalizeUrlForRequestDigest(spelled) === sameAddress ? await sha256Hex(`POST\n${spelled}${digestTail}`) : null;
          digestUnderSpelling.set(spelled, d);
        }
        if (d !== null) found.add(d);
      }
      return found;
    };

    const privateKeyHex = this.privateKeyHex;
    const blocked = (record: PaymentAttemptRecord, error: string) =>
      ({
        earlyReturn: rpcOk(id, toolResultPayload({ ...deriveMcpAttemptOutcomeFields(record), error }, true)),
      }) as const;
    // Serialized per requestDigest in this process AND, with a file WAL, across every process sharing it
    // (P0-2: the WAL payment lock). Reconciliation RPC runs outside the lock (see paidSection.ts).
    type PreFlightOutcome =
      | { readonly earlyReturn: ReturnType<typeof rpcOk> }
      | {
          readonly earlyReturn: null;
          readonly signed: ReturnType<typeof buildSignedX402HeaderFromDecodedChallenge>;
          readonly attemptId: string;
          readonly attemptRecord: PaymentAttemptRecord;
        };
    const preFlightOutcome = await runGuardedPaidSection<PreFlightOutcome>({
      store: this.attemptStore,
      digestMutex: this.digestMutex,
      requestDigest,
      sameCallDigests,
      arrival,
      settledRetryCooldownMs: this.settledRetryCooldownMs,
      localCooldownGet: async (nowMs) => {
        const memHit = this.localSettledCooldowns.get(requestDigest);
        if (memHit && nowMs - memHit.atMs < this.settledRetryCooldownMs) return memHit.record;
        if (memHit) this.localSettledCooldowns.delete(requestDigest);
        // 0.4.8 (build-33): foundry_wallet_status remembers a payment it found on chain under the digest of the
        // record, which is another digest than this call's when the record's address is spelled another way. Up to
        // build-32 only the call's own digest was looked up, so that memory did not hold this call.
        for (const [digest, hit] of this.localSettledCooldowns) {
          if (nowMs - hit.atMs >= this.settledRetryCooldownMs) continue;
          if ((await sameCallDigests([hit.record])).has(digest)) return hit.record;
        }
        return null;
      },
      localCooldownSet: (record) => {
        if (this.settledRetryCooldownMs > 0) {
          this.localSettledCooldowns.set(requestDigest, { atMs: Date.now(), record });
        }
      },
      reconcile: (dup) => {
        const canReconcileBaseUsdc =
          Boolean(dup.authorizer && dup.nonce && dup.validBefore) &&
          (!dup.asset || dup.asset.toLowerCase() === OFFICIAL_BASE_USDC.toLowerCase());
        if (!canReconcileBaseUsdc) return null;
        return reconcileBaseUsdcAuthorization({
          authorizer: dup.authorizer!,
          nonce: dup.nonce!,
          validBefore: dup.validBefore!,
          rpcUrls: this.rpcUrls,
          maxBlockAgeSec: this.maxBlockAgeSec,
          rawFetch: this.rawFetch,
        });
      },
      onBlocked: (block) => {
        if (block.kind === "cooldown") {
          return blocked(
            block.record,
            `Blocked duplicate paid MCP retry: previous attempt ${block.record.attemptId} (nonce=${String(block.record.nonce ?? "unknown")}) already settled on-chain; automatic retry paused during cooldown to prevent double payment`,
          );
        }
        if (block.kind === "settledTogether") {
          return blocked(
            block.record,
            block.gone
              ? `Blocked duplicate paid MCP retry: attempt ${block.record.attemptId} (nonce=${String(block.record.nonce ?? "unknown")}) of the same call was in flight when this call arrived and is no longer in the WAL; not signed, to prevent double payment`
              : `Blocked duplicate paid MCP retry: attempt ${block.record.attemptId} (nonce=${String(block.record.nonce ?? "unknown")}) of the same call settled (${block.record.state}) while this call was waiting; not signed again to prevent double payment`,
          );
        }
        if (block.kind === "reconciledSettled") {
          return blocked(
            block.record,
            `Blocked duplicate paid MCP retry: previous attempt ${block.dup.attemptId} (nonce=${String(block.dup.nonce)}) settled on-chain (RECONCILED_SETTLED), response was lost`,
          );
        }
        return blocked(
          block.record,
          `Blocked duplicate paid MCP retry: unresolved attempt ${block.record.attemptId} (nonce=${String(block.record.nonce ?? "unknown")}) exists in WAL`,
        );
      },
      signAndRecord: async (lock) => {
        // Re-check budget synchronously after all awaits, sign, and debit with ZERO awaits in between.
        if (this.sessionSpentMicro + costMicro > this.sessionBudgetMicro) {
          return {
            earlyReturn: rpcOk(
              id,
              toolResultPayload(
                {
                  error: `Tool cost ($${(Number(costMicro) / 1e6).toFixed(4)}) exceeds remaining session budget ($${(Number(this.sessionBudgetMicro - this.sessionSpentMicro) / 1e6).toFixed(4)}).`,
                },
                true,
              ),
            ),
          } as const;
        }

        const signed = buildSignedX402HeaderFromDecodedChallenge(
          parsedChallenge.rawDecoded,
          parsedChallenge,
          privateKeyHex,
        );
        this.sessionSpentMicro += costMicro;

        const attemptId = crypto.randomUUID();
        const nowIso = new Date().toISOString();
        const attemptRecord: PaymentAttemptRecord = {
          attemptId,
          requestDigest,
          targetUrl: mcpEndpoint,
          method: "POST",
          authorizer: signed.authorization.from,
          payTo: parsedChallenge.payTo,
          asset: parsedChallenge.asset,
          amountAtomic: parsedChallenge.amountAtomic,
          nonce: signed.authorization.nonce,
          validBefore: signed.authorization.validBefore,
          state: "SIGNED_IN_FLIGHT",
          createdAtUtc: nowIso,
          updatedAtUtc: nowIso,
        };
        try {
          if (this.attemptStore) await this.attemptStore.recordSignedInFlight(attemptRecord);
          // P0-2 (D2): send only if the payment lock is still ours after the record is durable.
          await lock?.assertHeld();
        } catch (walErr) {
          // Nothing touched the socket yet -> safely roll back budget debit before throwing
          this.sessionSpentMicro -= costMicro;
          throw walErr;
        }

        return { earlyReturn: null, signed, attemptId, attemptRecord } as const;
      },
    });

    if (preFlightOutcome.earlyReturn) {
      return preFlightOutcome.earlyReturn;
    }
    const { signed, attemptId, attemptRecord } = preFlightOutcome;

    let paidRes: Response;
    let paidParsed:
      | {
          ok: true;
          json: {
            result?: {
              isError?: boolean;
              structuredContent?: { paymentRequired?: boolean; [key: string]: unknown };
              [key: string]: unknown;
            };
            error?: { code: number; message: string };
          };
        }
      | { ok: false; payload: ReturnType<typeof toolResultPayload> };
    try {
      paidRes = await this.rawFetch(mcpEndpoint, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          [signed.headerName]: signed.headerValue,
        },
        body: paidBody,
        redirect: "manual",
        signal: AbortSignal.timeout(25_000),
      });
      paidParsed = await this.parseRemoteRpcResponse<{
        result?: {
          isError?: boolean;
          structuredContent?: { paymentRequired?: boolean; [key: string]: unknown };
          [key: string]: unknown;
        };
        error?: { code: number; message: string };
      }>(paidRes, "settlement");
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      const unknownRecord: PaymentAttemptRecord = {
        ...attemptRecord,
        state: "OUTCOME_UNKNOWN",
        updatedAtUtc: new Date().toISOString(),
        error: errMsg,
      };
      if (this.attemptStore) {
        try {
          await this.attemptStore.updateAttemptState(attemptId, {
            state: "OUTCOME_UNKNOWN",
            updatedAtUtc: unknownRecord.updatedAtUtc,
            error: errMsg,
          });
        } catch (walErr) {
          recordSdkDiagnostic("wal_update_mcp_drop_failed", walErr);
        }
      }
      throw new X402OutcomeUnknownError({
        targetUrl: mcpEndpoint,
        attempt: unknownRecord,
        message: `Paid Foundry MCP call dropped before confirming outcome: ${errMsg}`,
        cause: err,
      });
    }

    const doneIso = new Date().toISOString();
    const settleReceipt = extractSettlementReceipt(paidRes);
    if (!paidParsed.ok) {
      const unknownRecord: PaymentAttemptRecord = {
        ...attemptRecord,
        state: "OUTCOME_UNKNOWN",
        updatedAtUtc: doneIso,
        httpStatus: paidRes.status,
        ...(settleReceipt?.txHash ? { txHash: settleReceipt.txHash } : {}),
      };
      if (this.attemptStore) {
        try {
          await this.attemptStore.updateAttemptState(attemptId, {
            state: "OUTCOME_UNKNOWN",
            updatedAtUtc: doneIso,
            httpStatus: paidRes.status,
            ...(settleReceipt?.txHash ? { txHash: settleReceipt.txHash } : {}),
          });
        } catch (walErr) {
          recordSdkDiagnostic("wal_update_mcp_non_json_failed", walErr);
        }
      }
      return rpcOk(
        id,
        toolResultPayload(
          {
            ...(paidParsed.payload.structuredContent as Record<string, unknown> | undefined),
            ...deriveMcpAttemptOutcomeFields(unknownRecord),
          },
          true,
        ),
      );
    }

    const paidJson = paidParsed.json;
    const isConfirmedSuccess =
      paidRes.ok &&
      !paidJson.error &&
      paidJson.result?.isError !== true &&
      !paidJson.result?.structuredContent?.paymentRequired;
    const nextState = isConfirmedSuccess ? "SETTLED_CONFIRMED" : "OUTCOME_UNKNOWN";
    const errDetail =
      paidJson.error?.message ??
      (paidJson.result?.isError ? "Remote MCP tool returned isError=true" : undefined) ??
      (!paidRes.ok ? `HTTP ${paidRes.status}` : undefined);

    const finalRecord: PaymentAttemptRecord = {
      ...attemptRecord,
      state: nextState,
      updatedAtUtc: doneIso,
      httpStatus: paidRes.status,
      ...(settleReceipt?.txHash ? { txHash: settleReceipt.txHash } : {}),
      ...(errDetail && nextState === "OUTCOME_UNKNOWN" ? { error: errDetail } : {}),
    };
    if (isConfirmedSuccess) noteSettled(this.digestMutex, requestDigest, finalRecord);
    if (this.attemptStore) {
      try {
        await this.attemptStore.updateAttemptState(attemptId, {
          state: nextState,
          updatedAtUtc: doneIso,
          httpStatus: paidRes.status,
          ...(settleReceipt?.txHash ? { txHash: settleReceipt.txHash } : {}),
          ...(errDetail && nextState === "OUTCOME_UNKNOWN" ? { error: errDetail } : {}),
        });
      } catch (walErr) {
        recordSdkDiagnostic(
          isConfirmedSuccess ? "wal_update_mcp_settled_failed" : "wal_update_mcp_ambiguous_failed",
          walErr,
        );
      }
    }

    if (paidJson.error) {
      return rpcOk(
        id,
        toolResultPayload(
          {
            ...deriveMcpAttemptOutcomeFields(finalRecord),
            error: paidJson.error.message,
            rpcErrorCode: paidJson.error.code,
          },
          true,
        ),
      );
    }
    if (nextState === "OUTCOME_UNKNOWN" && paidJson.result) {
      const existingSc =
        paidJson.result.structuredContent && typeof paidJson.result.structuredContent === "object"
          ? (paidJson.result.structuredContent as Record<string, unknown>)
          : {};
      return rpcOk(id, {
        ...paidJson.result,
        isError: true,
        structuredContent: {
          ...existingSc,
          ...deriveMcpAttemptOutcomeFields(finalRecord),
        },
      });
    }
    return rpcOk(id, paidJson.result);
  }

  public async handleRpcMessage(msg: JsonRpcMessage): Promise<Record<string, unknown> | null> {
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      return rpcErr(null, -32600, "Invalid JSON-RPC 2.0 request");
    }

    // Notifications produce no response over stdio
    if (msg.id === undefined || msg.method.startsWith("notifications/")) {
      return null;
    }

    switch (msg.method) {
      case "initialize": {
        const clientProto =
          typeof msg.params?.protocolVersion === "string"
            ? msg.params.protocolVersion
            : "2024-11-05";
        return rpcOk(msg.id, {
          protocolVersion: clientProto,
          capabilities: { tools: { listChanged: false } },
          serverInfo: {
            name: "foundry-x402-local-bridge",
            version: "0.4.7",
          },
          instructions: this.walletAddress
            ? `Local Base USDC auto-signing wallet active (${this.walletAddress}; cap $${(Number(this.maxPerCallMicro) / 1e6).toFixed(3)}/call, $${(Number(this.sessionBudgetMicro) / 1e6).toFixed(2)}/session). All Foundry tools and universal safe_x402_request settle automatically.`
            : "Running in free read-only mode (EVM_PRIVATE_KEY not set). Free discovery tools work immediately; set EVM_PRIVATE_KEY to unlock paid x402 tools.",
        });
      }

      case "ping":
        return rpcOk(msg.id, {});

      case "tools/list": {
        const remote = await this.fetchRemoteTools();
        return rpcOk(msg.id, {
          tools: [...LOCAL_EXTRA_TOOLS, ...remote],
        });
      }

      case "tools/call": {
        const name = typeof msg.params?.name === "string" ? msg.params.name : "";
        const args =
          msg.params?.arguments && typeof msg.params.arguments === "object"
            ? (msg.params.arguments as Record<string, unknown>)
            : {};

        if (!name) {
          return rpcErr(msg.id, -32602, "Missing tool name");
        }
        if (name === "foundry_wallet_status") {
          return rpcOk(msg.id, await this.handleWalletStatusTool(args));
        }
        if (name === "safe_x402_request") {
          try {
            return rpcOk(msg.id, await this.handleSafeX402RequestTool(args));
          } catch (err) {
            return rpcOk(
              msg.id,
              toolResultPayload(
                { error: err instanceof Error ? err.message : "safe_x402_request failed" },
                true,
              ),
            );
          }
        }
        try {
          return await this.handleRemoteFoundryToolCall(msg.id, name, args);
        } catch (err) {
          if (err instanceof X402OutcomeUnknownError) {
            return rpcOk(
              msg.id,
              toolResultPayload(
                {
                  ...deriveMcpAttemptOutcomeFields(err.attempt),
                  error: err.message,
                },
                true,
              ),
            );
          }
          return rpcOk(
            msg.id,
            toolResultPayload(
              { error: err instanceof Error ? err.message : "Remote MCP bridge request failed" },
              true,
            ),
          );
        }
      }

      default:
        return rpcErr(msg.id, -32601, `Method not found: ${msg.method}`);
    }
  }
}
