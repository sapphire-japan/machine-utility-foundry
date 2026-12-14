# `foundry-x402` (`v0.4.6`)

[![Machine Utility Foundry (x402 + ICP Trust & Safety Oracles) MCP on mcprush](https://mcprush.com/badge/machine-utility-foundry-x402-icp-trust-safety-mcp/score.svg)](https://mcprush.com/to/machine-utility-foundry-x402-icp-trust-safety-mcp?ref=badge)

Pre-settlement **x402** safety gate, parallel failover client, crash-safe write-ahead payment log, and **local auto-paying MCP wallet bridge** (for Claude Desktop, Cursor, Windsurf, Cline) with offline Ed25519 verdict verification & automatic on-chain slashing.

> **Security notice (0.4.6).** 0.4.0 through 0.4.5 can sign the same paid call twice; use 0.4.6. In the SDK, 0.4.6 protects only calls made through one reused createSafeX402Fetch instance with a paymentAdapter. Every foundry-x402 mcp server of the same OS user shares one WAL file unless FOUNDRY_WAL_PATH is set, and 0.4.6 does not yet protect processes that share it: keep one process per wallet and per WAL file, and if your app starts a server per window or terminal, use foundry-x402 in only one of them. Follow the upgrade steps in the security advisories (GHSA-xjg9-p6cc-v775, GHSA-c6hv-85jg-gw6g) before your next paid call. Do not downgrade to 0.4.5.

## 1. Claude Desktop / Cursor Auto-Paying MCP Bridge (`v0.4.6`)

Desktop AI apps do not natively sign Base Mainnet USDC (EIP-3009) payments. Generate an isolated micro-wallet in memory (not written to disk), fund it with `$1–$3` Base Mainnet USDC (**0 ETH gas needed**), and paste the printed JSON into `claude_desktop_config.json` or `.cursor/mcp.json`:

```bash
npx -y foundry-x402 new-wallet
```

```json
{
  "mcpServers": {
    "foundry-x402": {
      "command": "npx",
      "args": ["-y", "foundry-x402", "mcp"],
      "env": {
        "EVM_PRIVATE_KEY": "0xYOUR_ISOLATED_MICRO_WALLET_KEY",
        "MAX_PAYMENT_USD": "0.05",
        "SESSION_BUDGET_USD": "1.00"
      }
    }
  }
}
```

Optional environment variables for `mcp` mode:
- `EVM_PRIVATE_KEY` — Isolated low-balance Base Mainnet USDC wallet private key (`0x...`)
- `MAX_PAYMENT_USD` — Max USD allowed per single call (default: `0.05`; raise if calling `$0.15–$1.00` endpoints)
- `SESSION_BUDGET_USD` — Max cumulative USD spend per session (default: `1.00`)
- `FOUNDRY_WAL_PATH` — JSONL pre-send `fsync` WAL path (default resolves via `LOCALAPPDATA` on Windows, `XDG_STATE_HOME` on Linux, or `~/.foundry-x402/wal.jsonl`; set `'off'` or `'none'` to disable)
- `FOUNDRY_BASE_URL` — Custom Machine Utility Foundry origin override (default: `https://machine-utility-foundry.meritoriousmatrix00.workers.dev`)
- `FOUNDRY_TRUSTED_ORIGINS` — Optional comma-separated additional trusted Foundry JWKS origins for custom-domain dual operation

Unlocks **all 12 Machine Utility Foundry MCP tools** plus two local tools:
- `foundry_wallet_status`: Live Base USDC balance, remaining session budget, unresolved WAL count, & optional `{ reconcile: true }` Base L2 reconciliation
- `safe_x402_request`: Universal safe x402 client to call & pay **any external `https://` x402 API** with Foundry honeypot screening, crash-safe WAL, & auto-slashing

## 2. SDK Install (Standalone Setup — No `viem` Required)

```bash
npm install foundry-x402
```

```ts
import { createBaseUsdcPaymentAdapter, createSafeX402Fetch } from "foundry-x402";

const safeFetch = createSafeX402Fetch({
  paymentAdapter: createBaseUsdcPaymentAdapter(process.env.EVM_PRIVATE_KEY!),
  maxAcceptableUsd: 0.05,
});
```

## What It Protects Against

1. **402 Honeypots & Scam Contracts**: Intercepts `HTTP 402` challenges *before* your wallet signs EIP-3009 authorizations. Rejects fake USDC contracts, zero/invalid `payTo` wallets, and price spikes above `maxAcceptableUsd` in `0ms` using exact `BigInt` fixed-point math.
2. **Offline-Verified Ed25519 Trust Verdicts**: Queries [Machine Utility Foundry](https://machine-utility-foundry.meritoriousmatrix00.workers.dev) (`/v1/oracle/x402-counterparty`, `$0.005` on cache miss unless skipped via `paidProbeThresholdUsd`), verifies both the RFC-8785 canonical SHA-256 digest and Ed25519 signature offline against `/.well-known/jwks.json`, and caches verified verdicts locally (10-minute TTL).
3. **Split-Horizon Bait-and-Switch**: Compares the live `402` `payTo`, `asset`, and `amount` served to your agent against Foundry's signed `paymentTerms`, defeating IP-cloaking scammers that serve honest challenges to crawlers and inflated prices to buyers.
4. **Crash & Ambiguous-Settlement Double-Pay Prevention (`v0.4.6`)**: `createSafeX402Fetch` and `FoundryLocalMcpBridge` enable `InMemoryPaymentAttemptStore` by default, force `redirect: "manual"` on signed settlement requests, support `FileWriteAheadPaymentStore` (`fsync` JSONL) across restarts, halt `fetchWithSafeFailover` fail-closed with `X402OutcomeUnknownError` (`OUTCOME_UNKNOWN`) on any post-sign drop or non-2xx response, and automatically reconcile unresolved Base USDC authorizations against fresh block-pinned Base L2 RPCs before retrying (with a `120s` cooldown when `RECONCILED_SETTLED`).
5. **Automatic Post-Payment Slashing**: If an endpoint settles your USDC on Base Mainnet and then returns `5xx`, `402`, or fails your `validateDelivery` check, `foundry-x402` automatically signs an EIP-191 payer proof over the `txHash` from `PAYMENT-RESPONSE` and submits it to Foundry's free `/v1/oracle/delivery-feedback` endpoint to slash the merchant on-chain.

## 3. Crash-Safe Settlement, WAL & Stale-RPC-Resilient L2 Reconciliation (`v0.4.6`)

- **Pre-send `fsync` WAL & default in-memory guard**: `createSafeX402Fetch` and `FoundryLocalMcpBridge` activate `InMemoryPaymentAttemptStore` by default; pass `new FileWriteAheadPaymentStore(path)` in Node/MCP environments to survive process crashes/restarts (enabled automatically by `npx -y foundry-x402 mcp` via `FOUNDRY_WAL_PATH`).
- **Per-endpoint dynamic POST price tolerance**: Configure `maxDynamicPriceMultiplier` (default `5`) and `maxDynamicPriceMultiplierByEndpoint` (matches exact normalized URL first, then lowercase hostname; still bounded by `maxAcceptableUsd`).
- **Fail-closed failover**: `fetchWithSafeFailover` stops immediately when an endpoint drops or returns HTTP non-2xx post-sign (`OUTCOME_UNKNOWN`, even if `PAYMENT-RESPONSE` is present), throwing `X402OutcomeUnknownError` instead of double-paying a fallback provider.
- **Stale-RPC-resilient Base L2 reconciliation**: Both `safeFetch` and `foundry-x402 mcp` automatically reconcile unresolved WAL entries on retry—or call `reconcileBaseUsdcAuthorization({ authorizer, nonce, validBefore, maxBlockAgeSec })` directly—pinning `eth_getBlockByNumber("latest")` and `USDC.authorizationState(authorizer, nonce)` to the exact same hex block on the same RPC node (skipping stale nodes older than `maxBlockAgeSec`, default `120s`, capping future clock drift at `120s`, and enforcing a 6s L2 sequencer buffer). Possible `status` values: `"SETTLED"` | `"PENDING_WINDOW"` | `"CONFIRMED_NOT_SETTLED"` | `"RPC_UNAVAILABLE"` | `"INVALID_PARAMS"`. Retry only when `result.safeToRetry === true` (`"CONFIRMED_NOT_SETTLED"`).

```ts
import {
  FileWriteAheadPaymentStore,
  X402OutcomeUnknownError,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  fetchWithSafeFailover,
  reconcileBaseUsdcAuthorization,
} from "foundry-x402";

const attemptStore = new FileWriteAheadPaymentStore("./.foundry-x402/wal.jsonl");

const safeFetch = createSafeX402Fetch({
  paymentAdapter: createBaseUsdcPaymentAdapter(process.env.EVM_PRIVATE_KEY!),
  maxAcceptableUsd: 0.05,
  maxDynamicPriceMultiplier: 5,
  maxDynamicPriceMultiplierByEndpoint: {
    "https://api.example.com/v1/llm": 10,
    "strict-quote.example.com": 1,
  },
  attemptStore,
});

try {
  const { response, selectedUrl } = await fetchWithSafeFailover({
    safeFetch,
    need: "weather forecast",
    maxPriceUsd: 0.01,
  });
  console.log(selectedUrl, response.status);
} catch (err) {
  if (err instanceof X402OutcomeUnknownError) {
    const { authorizer, nonce, validBefore } = err.attempt;
    if (authorizer && nonce && validBefore) {
      const check = await reconcileBaseUsdcAuthorization({
        authorizer,
        nonce,
        validBefore,
      });
      if (check.safeToRetry) {
        // Status is CONFIRMED_NOT_SETTLED past L2 validBefore + 6s buffer: safe to retry
      }
    }
  }
  throw err;
}
```

For Cloudflare Workers or edge runtimes without local filesystem access, `createSafeX402Fetch` already uses `InMemoryPaymentAttemptStore` out of the box (or pass `new InMemoryPaymentAttemptStore()` explicitly).

## 4. Wrapping an Existing `paidFetch`

> **Note:** used directly like this, wrapFetchWithSafeX402 keeps no attempt record and does not serialize identical calls, so identical calls made at the same time can both be signed. For paid calls, use one reused createSafeX402Fetch instance with a paymentAdapter.

```ts
import { wrapFetchWithSafeX402, type FetchLike } from "foundry-x402";

declare const paidFetch: FetchLike;

const safeFetch = wrapFetchWithSafeX402(paidFetch, {
  maxAcceptableUsd: 0.05,
  policy: "block-do-not-pay", // or "strict-safe-only"
  validateDelivery: async (res) =>
    res.status === 200 && (res.headers.get("content-type")?.includes("application/json") ?? false),
});

const res = await safeFetch("https://example-x402-api.com/v1/search", {
  method: "POST",
  headers: { "Content-Type": "application/json" },
  body: JSON.stringify({ query: "autonomous agents" }),
});
void res;
```

## 5. Zero-Extra-Roundtrip Mode (`@x402/core`)

Pass `createX402HttpClientAdapter(httpClient)` to sign directly from the inspected `402` response without a duplicate unpaid roundtrip:

```ts
import { x402Client, x402HTTPClient } from "@x402/core/client";
import { registerExactEvmScheme } from "@x402/evm/exact/client";
import { createSafeX402Fetch, createX402HttpClientAdapter } from "foundry-x402";

declare const account: Parameters<typeof registerExactEvmScheme>[1]["signer"];

const client = new x402Client();
registerExactEvmScheme(client, { signer: account });

const safeFetch = createSafeX402Fetch({
  paymentAdapter: createX402HttpClientAdapter(new x402HTTPClient(client)),
  maxAcceptableUsd: 0.05,
});
void safeFetch;
```

## 6. Parallel-Quarantined Autonomous Failover

Fetch an Ed25519-signed execution plan (`POST /v1/x402/route-plan`, `$0.015`; `$0` if 0 matches) where Foundry probes top candidates in parallel to quarantine dead/bait-and-switch endpoints upfront, pre-seeding your local verdict cache so `primary` + `fallback` calls incur **$0 extra oracle cost** (and halts fail-closed on `OUTCOME_UNKNOWN`):

```ts
import {
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  fetchWithSafeFailover,
} from "foundry-x402";

const safeFetch = createSafeX402Fetch({
  paymentAdapter: createBaseUsdcPaymentAdapter(process.env.EVM_PRIVATE_KEY!),
  maxAcceptableUsd: 0.02,
});

const { response, selectedUrl, routePlan } = await fetchWithSafeFailover({
  safeFetch,
  need: "weather forecast",
  maxPriceUsd: 0.01,
});
void response;
void selectedUrl;
void routePlan;
```

## 7. For x402 API Providers: Docs Integration Snippets

Drop these into your API documentation so AI assistants (Claude Desktop, Cursor, Windsurf) and TypeScript agents can pay your x402 endpoint with spend caps, honeypot screening, and duplicate-retry protection (requires Base Mainnet `eip155:8453` USDC in the buyer wallet; 0 ETH gas needed):

**Call with Claude Desktop / Cursor (fund `$1–$3` Base USDC & paste printed JSON into MCP config):**
```bash
npx -y foundry-x402 new-wallet
```
> Then ask your AI assistant to call your endpoint via `safe_x402_request` (adjust `MAX_PAYMENT_USD` if your endpoint costs above `$0.05`).

**Call safely from TypeScript / Node:**
```ts
import {
  FileWriteAheadPaymentStore,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
} from "foundry-x402";

const safeFetch = createSafeX402Fetch({
  paymentAdapter: createBaseUsdcPaymentAdapter(process.env.EVM_PRIVATE_KEY!),
  maxAcceptableUsd: 0.10, // Adjust to >= your endpoint's USD price
  paidProbeThresholdUsd: 0.01, // Optional: skip the $0.005 Foundry Oracle fee on sub-cent ($0.001) micro-calls
  attemptStore: new FileWriteAheadPaymentStore("./.foundry-x402/wal.jsonl"), // Optional: durable WAL across restarts
});
void safeFetch;
```

## 8. Machine-Readable Discovery Endpoints

- [`/llms.txt`](https://machine-utility-foundry.meritoriousmatrix00.workers.dev/llms.txt) — LLM-readable integration & endpoint index
- [`/.well-known/mcp.json`](https://machine-utility-foundry.meritoriousmatrix00.workers.dev/.well-known/mcp.json) — MCP Server Card (`2025-12-11` schema)
- [`/.well-known/jwks.json`](https://machine-utility-foundry.meritoriousmatrix00.workers.dev/.well-known/jwks.json) — Ed25519 verdict verification public JWKS
- [`/.well-known/x402`](https://machine-utility-foundry.meritoriousmatrix00.workers.dev/.well-known/x402) — x402 payment & service manifest
