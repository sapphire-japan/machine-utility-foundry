import {
  buildSignedX402HeaderFromDecodedChallenge,
  createBaseUsdcPaymentAdapter,
  deriveEvmAddressFromPrivateKey,
  readBaseUsdcBalanceMicro,
} from "./evmSigner.js";
import { createSafeX402Fetch } from "./safeFetch.js";
import type { FetchLike } from "./types.js";
import { DEFAULT_FOUNDRY_ORIGIN, OFFICIAL_BASE_USDC } from "./types.js";
import { isValidEvmPayTo, parseX402Challenge, usdToMicroUsdc } from "./x402Headers.js";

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
  /** Maximum USD allowed on any single MCP tool call or `safe_x402_request` (default: `0.05`) */
  maxPerCallUsd?: number;
  /** Maximum cumulative USD spend allowed across this MCP session (default: `1.00`) */
  sessionBudgetUsd?: number;
  /** Custom fetch override for deterministic testing */
  rawFetch?: FetchLike;
  /** Custom Base RPC URLs for balance lookup */
  rpcUrls?: string[];
}

function isPrivateOrBlockedHost(hostname: string): boolean {
  const h = hostname.trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!h || h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal")) {
    return true;
  }
  if (!h.includes(".") && !h.includes(":")) return true;

  // IPv4 literal check
  const parts = h.split(".");
  if (parts.length === 4 && parts.every((p) => /^[0-9]{1,3}$/.test(p) && Number(p) <= 255)) {
    const [a = 0, b = 0] = parts.map(Number);
    if (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      (a === 100 && b >= 64 && b <= 127) ||
      a >= 224
    ) {
      return true;
    }
  }

  // IPv6 private/loopback check
  if (h === "::1" || h === "::" || h.startsWith("fc") || h.startsWith("fd") || h.startsWith("fe80")) {
    return true;
  }
  return false;
}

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
  if (isPrivateOrBlockedHost(u.hostname)) {
    throw new Error(`Blocked private or non-public host: ${u.hostname}`);
  }
  return u;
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
      properties: {},
      additionalProperties: false,
    },
  },
  {
    name: "safe_x402_request",
    description:
      "[Universal Safe x402 Gateway] Call ANY external https:// x402 paid API on Base Mainnet USDC with automatic Foundry Ed25519 counterparty honeypot screening, split-horizon bait-and-switch defense, EIP-3009 gasless USDC settlement, and automatic on-chain post-payment slashing if the merchant returns 5xx/broken data.",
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

export class FoundryLocalMcpBridge {
  private readonly foundryOrigin: string;
  private readonly rawFetch: FetchLike;
  private readonly privateKeyHex: string | null;
  private readonly walletAddress: `0x${string}` | null;
  private readonly maxPerCallMicro: bigint;
  private readonly sessionBudgetMicro: bigint;
  private readonly rpcUrls?: string[];
  private sessionSpentMicro = 0n;
  private cachedRemoteTools: Array<Record<string, unknown>> | null = null;

  constructor(options?: LocalMcpBridgeOptions) {
    this.foundryOrigin = (options?.foundryOrigin || DEFAULT_FOUNDRY_ORIGIN).replace(/\/+$/, "");
    this.rawFetch = options?.rawFetch ?? globalThis.fetch.bind(globalThis);
    this.maxPerCallMicro = usdToMicroUsdc(options?.maxPerCallUsd ?? 0.05);
    this.sessionBudgetMicro = usdToMicroUsdc(options?.sessionBudgetUsd ?? 1.0);
    this.rpcUrls = options?.rpcUrls;

    const rawKey = (options?.privateKeyHex ?? "").trim();
    if (rawKey) {
      const normalized = rawKey.startsWith("0x") ? rawKey : `0x${rawKey}`;
      this.walletAddress = deriveEvmAddressFromPrivateKey(normalized);
      this.privateKeyHex = normalized;
    } else {
      this.privateKeyHex = null;
      this.walletAddress = null;
    }
  }

  public get sessionSpentMicroUsdc(): bigint {
    return this.sessionSpentMicro;
  }

  private async fetchRemoteTools(): Promise<Array<Record<string, unknown>>> {
    if (this.cachedRemoteTools) return this.cachedRemoteTools;
    try {
      const res = await this.rawFetch(`${this.foundryOrigin}/mcp`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: "init-tools", method: "tools/list" }),
        signal: AbortSignal.timeout(5000),
      });
      if (res.ok) {
        const json = (await res.json()) as { result?: { tools?: Array<Record<string, unknown>> } };
        if (Array.isArray(json.result?.tools)) {
          this.cachedRemoteTools = json.result.tools;
          return this.cachedRemoteTools;
        }
      }
    } catch {
      // Fall back to local tools only if Foundry is temporarily unreachable
    }
    return [];
  }

  private buildMissingWalletError() {
    return toolResultPayload(
      {
        error: "Local x402 wallet private key (`EVM_PRIVATE_KEY`) is not configured.",
        howToFix: [
          "1. Run `npx -y foundry-x402 new-wallet` in your terminal to generate an isolated micro-wallet.",
          "2. Fund it with $1.00 - $3.00 USDC on Base Mainnet (0 ETH gas required via EIP-3009).",
          "3. Add `\"env\": { \"EVM_PRIVATE_KEY\": \"0x...\" }` to your Claude Desktop / Cursor MCP config.",
        ],
      },
      true,
    );
  }

  private async handleWalletStatusTool() {
    if (!this.walletAddress) {
      return toolResultPayload({
        walletConfigured: false,
        network: "eip155:8453 (Base Mainnet USDC)",
        maxPerCallUsd: Number(this.maxPerCallMicro) / 1e6,
        sessionBudgetUsd: Number(this.sessionBudgetMicro) / 1e6,
        setupCommand: "npx -y foundry-x402 new-wallet",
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
    });
  }

  private async handleSafeX402RequestTool(args: Record<string, unknown>) {
    if (!this.privateKeyHex || !this.walletAddress) {
      return this.buildMissingWalletError();
    }

    const rawUrl = typeof args.url === "string" ? args.url.trim() : "";
    let safeUrl: URL;
    try {
      safeUrl = assertSafeExternalHttpsUrl(rawUrl);
    } catch (err) {
      return toolResultPayload(
        { error: err instanceof Error ? err.message : "Unsafe target URL" },
        true,
      );
    }

    const requestedMaxUsd =
      typeof args.maxUsd === "number" && Number.isFinite(args.maxUsd) && args.maxUsd > 0
        ? args.maxUsd
        : Number(this.maxPerCallMicro) / 1e6;
    const requestedMaxMicro = usdToMicroUsdc(requestedMaxUsd);
    const effectiveCallCapMicro =
      requestedMaxMicro < this.maxPerCallMicro ? requestedMaxMicro : this.maxPerCallMicro;

    const remainingSessionMicro =
      this.sessionBudgetMicro > this.sessionSpentMicro
        ? this.sessionBudgetMicro - this.sessionSpentMicro
        : 0n;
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
    const baseAdapter = createBaseUsdcPaymentAdapter(this.privateKeyHex);
    const meteredAdapter = {
      signMessage: baseAdapter.signMessage,
      createPaymentHeaders: async (
        challengeRes: Response,
        parsed: Parameters<typeof baseAdapter.createPaymentHeaders>[1],
      ) => {
        const cost = parsed.amountMicroUsdc ?? 0n;
        if (this.sessionSpentMicro + settledThisCallMicro + cost > this.sessionBudgetMicro) {
          throw new Error(
            `Payment of $${(Number(cost) / 1e6).toFixed(4)} would exceed session budget cap ($${(Number(this.sessionBudgetMicro) / 1e6).toFixed(4)}).`,
          );
        }
        const hdrs = await baseAdapter.createPaymentHeaders(challengeRes, parsed);
        settledThisCallMicro += cost;
        return hdrs;
      },
    };

    const skipBelowUsd =
      typeof args.skipOracleForMicroUsdBelow === "number" && args.skipOracleForMicroUsdBelow >= 0
        ? args.skipOracleForMicroUsdBelow
        : 0;

    const safeFetch = createSafeX402Fetch({
      rawFetch: this.rawFetch,
      foundryOrigin: this.foundryOrigin,
      paymentAdapter: meteredAdapter,
      maxAcceptableUsd: Number(finalCapMicro) / 1e6,
      paidProbeThresholdUsd: skipBelowUsd,
    });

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

    try {
      const res = await safeFetch(safeUrl.toString(), {
        method,
        headers,
        body: bodyInit,
      });
      this.sessionSpentMicro += settledThisCallMicro;

      const text = (await res.text()).slice(0, 131_072);
      let parsedBody: unknown = text;
      try {
        parsedBody = JSON.parse(text);
      } catch {
        // keep text
      }

      return toolResultPayload(
        {
          url: safeUrl.toString(),
          httpStatus: res.status,
          settledUsdEstimate: Number(settledThisCallMicro) / 1e6,
          sessionSpentUsd: Number(this.sessionSpentMicro) / 1e6,
          data: parsedBody,
        },
        !res.ok,
      );
    } catch (err) {
      return toolResultPayload(
        {
          url: safeUrl.toString(),
          blockedOrFailed: true,
          error: err instanceof Error ? err.message : String(err),
        },
        true,
      );
    }
  }

  private async handleRemoteFoundryToolCall(
    id: string | number | null,
    name: string,
    args: Record<string, unknown>,
  ) {
    // 1. Try unpaid call first (free tools & 0-match zero-charge tools succeed at $0!)
    const unpaidRes = await this.rawFetch(`${this.foundryOrigin}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: id ?? 1,
        method: "tools/call",
        params: { name, arguments: args },
      }),
      signal: AbortSignal.timeout(15_000),
    });

    const unpaidJson = (await unpaidRes.json()) as {
      result?: {
        isError?: boolean;
        structuredContent?: {
          paymentRequired?: boolean;
          paymentRequiredHeaderBase64?: string;
        };
        [key: string]: unknown;
      };
      error?: { code: number; message: string };
    };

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
    if (this.sessionSpentMicro + costMicro > this.sessionBudgetMicro) {
      return rpcOk(
        id,
        toolResultPayload(
          {
            error: `Tool cost ($${(Number(costMicro) / 1e6).toFixed(4)}) exceeds remaining session budget ($${(Number(this.sessionBudgetMicro - this.sessionSpentMicro) / 1e6).toFixed(4)}).`,
          },
          true,
        ),
      );
    }

    const signed = buildSignedX402HeaderFromDecodedChallenge(
      parsedChallenge.rawDecoded,
      parsedChallenge,
      this.privateKeyHex,
    );

    const paidRes = await this.rawFetch(`${this.foundryOrigin}/mcp`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        [signed.headerName]: signed.headerValue,
      },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: id ?? 1,
        method: "tools/call",
        params: { name, arguments: args },
      }),
      signal: AbortSignal.timeout(25_000),
    });

    const paidJson = (await paidRes.json()) as {
      result?: { isError?: boolean; [key: string]: unknown };
      error?: { code: number; message: string };
    };

    if (paidJson.error) {
      return rpcErr(id, paidJson.error.code, paidJson.error.message);
    }
    if (paidJson.result && !paidJson.result.isError) {
      this.sessionSpentMicro += costMicro;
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
            version: "0.4.0",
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
          return rpcOk(msg.id, await this.handleWalletStatusTool());
        }
        if (name === "safe_x402_request") {
          return rpcOk(msg.id, await this.handleSafeX402RequestTool(args));
        }
        try {
          return await this.handleRemoteFoundryToolCall(msg.id, name, args);
        } catch (err) {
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
