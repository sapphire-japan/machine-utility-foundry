# Machine Utility Foundry (`foundry-x402`)

[![Machine Utility Foundry (x402 + ICP Trust & Safety Oracles) MCP on mcprush](https://mcprush.com/badge/machine-utility-foundry-x402-icp-trust-safety-mcp/score.svg)](https://mcprush.com/to/machine-utility-foundry-x402-icp-trust-safety-mcp?ref=badge)

**Safe Auto-Paying x402 Wallet & Counterparty Trust Oracle for Claude Desktop, Cursor, and Autonomous AI Agents (`Worker v1.2.6` / `foundry-x402@0.4.8`).**

Autonomous agents and desktop AI clients face three blockers when consuming **x402** paid APIs on Base Mainnet (`eip155:8453` USDC):
1. **Desktop MCP clients cannot sign EIP-3009 payments natively.**
2. **External x402 catalogs contain wash-traded bots, price bait-and-switch endpoints, and post-payment `402` honeypots.**
3. **Network drops or client crashes after signing can cause accidental double-payments on retries or fallback routes.**

`foundry-x402@0.4.8` addresses all three, including across processes on one machine that share a WAL file (limits: SDK README, sections 3a and 3b): a local spend-capped Base USDC wallet bridge with pre-send `fsync` WAL & stale-RPC-resilient Base L2 auto-reconciliation + pre-settlement Ed25519 trust screening + post-payment delivery reports recorded in Foundry's reputation ledger (**Cloudflare Edge KV**; Foundry also writes the ledger's snapshot hashes to its own **Internet Computer (ICP)** canister).

> **Security notice (0.4.8).** Use 0.4.8. 0.4.0 through 0.4.6 can sign the same paid call twice when it is made several times at once, also within one process, and 0.4.3 through 0.4.6 can do so when several processes share one WAL file (from 0.4.4, the `foundry-x402 mcp` servers of one OS user share one by default, as long as their settings lead to the same folder). In 0.4.7: on Windows, a process that waits for the payment lock can take it from a holder that is alive; two MCP clients on one WAL whose `FOUNDRY_BASE_URL` is written in two ways (for example capital letters in the host, `:443`, a dot after the host) can each sign the same Foundry tool call; `wrapFetchWithSafeX402` without a `paymentAdapter`, given a `Request` object or `redirect: "follow"`, lets the signed request follow a redirect; a `402` that came back through a redirect is taken for the address that was called; and requests to Foundry that carry no payment follow a redirect (when each happens, and what 0.4.8 does: "What `v0.4.8` changes" in section 3a of the [SDK README](./packages/x402-safe-fetch/README.md)). Stop everything that runs `foundry-x402` before you upgrade (every `foundry-x402 mcp` process and every program that uses the SDK, whether it uses a WAL or not), pin the version in every client config (`npx -y foundry-x402@0.4.8 mcp`), and never run 0.4.8 and an earlier version on the same WAL. In the SDK, calls are protected only with one of the two built-in stores and a `paymentAdapter`, within one reused fetch (made by `createSafeX402Fetch`, or by `wrapFetchWithSafeX402` given the store) or across fetches and processes on one machine that share a `FileWriteAheadPaymentStore` file on that machine's own disk (what is paid at most once, and what is not: section 3b of the SDK README). Any other store is refused when the fetch or the bridge is made, unless you pass `allowCustomAttemptStore: true` and the store has `listUnresolved` and `findRecentReconciledSettled`; it is then not protected. Whichever version you come from, 0.4.7 too, follow "Upgrading" in section 3a of the SDK README before you start any of them again. It sends you to "Steps before your next paid call" in the security advisory GHSA-c6hv-85jg-gw6g (under "Upgrading to 0.4.7"; GHSA-xjg9-p6cc-v775 sends its readers to the same section): read `0.4.8` where that section names `0.4.7`. Do not downgrade.

---

## 1. Quick Start: Claude Desktop / Cursor / Windsurf (Zero-ETH Gasless Auto-Pay)

Generate an isolated Base Mainnet USDC micro-wallet in memory (never written to disk), fund it with `$1–$3` Base USDC (0 ETH gas required — EIP-3009 settlement is gas-sponsored), and paste the printed `mcpServers` JSON into your client config:

```bash
npx -y foundry-x402@0.4.8 new-wallet
```

Gives your AI assistant:
- **`safe_x402_request`** — Safely call & pay **any external `https://` x402 API** with pre-settlement honeypot screening, split-horizon bait-and-switch defense, per-call/session USD caps, automatic pre-send `fsync` WAL (`FOUNDRY_WAL_PATH`), and post-payment delivery reports to Foundry (on by default, including successful deliveries).
- **`foundry_wallet_status`** — Live Base USDC balance, remaining session budget, unresolved WAL count, and optional `{ reconcile: true }` on-chain L2 reconciliation (`$0` free local check).
- **All Foundry Discovery & Failover Oracles** — Automatic `$0` zero-charge empty checks and seamless micro-USDC settlement when verified routes exist.

## 2. Quick Start: TypeScript / Node / Cloudflare Workers SDK (`v0.4.8`)

```bash
npm install foundry-x402
```

```ts
import {
  FileWriteAheadPaymentStore,
  X402OutcomeUnknownError,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  fetchWithSafeFailover,
  reconcileBaseUsdcAuthorization,
} from "foundry-x402";

const safeFetch = createSafeX402Fetch({
  paymentAdapter: createBaseUsdcPaymentAdapter(process.env.EVM_PRIVATE_KEY!),
  maxAcceptableUsd: 0.05,
  maxDynamicPriceMultiplierByEndpoint: { "api.example.com": 2 },
  attemptStore: new FileWriteAheadPaymentStore("./.foundry-x402/wal.jsonl"), // a relative path resolves against the working directory
});

try {
  // 1-call parallel-quarantined failover across live-verified x402 providers:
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
      // Gasless Base L2 block-pinned USDC.authorizationState check before any retry
      const recon = await reconcileBaseUsdcAuthorization({ authorizer, nonce, validBefore });
      console.log(recon.status, recon.safeToRetry);
    }
  }
  throw err;
}
```

### `v0.4.8` Crash-Safe & L2 Guarantees
- **`OUTCOME_UNKNOWN` Fail-Closed Failover & In-Process Dedup**: `fetchWithSafeFailover` throws `X402OutcomeUnknownError` and halts before calling fallback providers when a signed request to a candidate URL is dropped or answered with a non-2xx response (even if `PAYMENT-RESPONSE` is present); this is the default, and with `failoverOnUnknownOutcome: true` the failover goes on to the next URL instead (section 3a of the SDK README); when the Foundry Oracle's own paid check fails, the failover goes on to the next URL, except in the cases that section 3a of the SDK README names, where it stops. `createSafeX402Fetch` and `FoundryLocalMcpBridge` enable `InMemoryPaymentAttemptStore` by default and force `redirect: "manual"` on signed settlement requests. As `attemptStore` they take only the two built-in stores (`InMemoryPaymentAttemptStore`, `FileWriteAheadPaymentStore`): any other store is refused when the fetch or the bridge is made (`X402AttemptStoreError`, `code: "ATTEMPT_STORE_NOT_BUILT_IN"`), unless `allowCustomAttemptStore: true` is passed, and is then outside what sections 3a and 3b of the SDK README promise.
- **Stale-RPC-Resilient Base L2 Block-Pinned Auto-Reconciliation**: `reconcileBaseUsdcAuthorization` pins `eth_getBlockByNumber("latest")` and `USDC.authorizationState` to the same block on the same RPC node (by block hash via EIP-1898, falling back to the block number if the hash call fails or no block hash is returned), accepts at once a node that reports the nonce as used, ignores nodes older than `maxBlockAgeSec` (default `120s`) when the nonce is reported unused, caps future clock drift at `120s`, and fails over across `rpcUrls` before returning `CONFIRMED_NOT_SETTLED` (`safeToRetry: true`). Both `safeFetch` and `foundry-x402 mcp` automatically reconcile unresolved WAL entries written by 0.4.6 or later on retry (with a `120s` cooldown guard when `RECONCILED_SETTLED`).
- **Pre-Send `fsync` WAL**: `FileWriteAheadPaymentStore` (enabled automatically in `foundry-x402 mcp` via `FOUNDRY_WAL_PATH` resolving `LOCALAPPDATA` / `XDG_STATE_HOME` / `~/.foundry-x402/wal.jsonl`, a default shared by the `foundry-x402 mcp` servers of one OS user as long as these lead to the same folder (a Windows app installed as a package can have its own `LOCALAPPDATA`); `'off'` or `'none'` disables) persists `SIGNED_IN_FLIGHT` across process crashes/restarts before outbound socket I/O.
- **Per-Endpoint Dynamic Price Tolerance**: `maxDynamicPriceMultiplierByEndpoint` overrides `maxDynamicPriceMultiplier` (default `5`) for requests other than GET/HEAD that carry a non-empty body other than `{}`, matching the normalized URL with its query first, then without the query, then the lowercase hostname; always capped by `maxAcceptableUsd`.

See [`packages/x402-safe-fetch/README.md`](./packages/x402-safe-fetch/README.md) for `@x402/core` zero-extra-roundtrip adapter options and `InMemoryPaymentAttemptStore` usage.

---

## 3. For x402 API Providers: Copy-Paste Docs Snippets

Give Claude/Cursor users and autonomous TypeScript agents a spend-capped, honeypot-screened client for your x402 API (requires a funded Base Mainnet `eip155:8453` USDC micro-wallet; 0 ETH gas needed via EIP-3009):

**Claude Desktop / Cursor Wallet Setup (fund `$1–$3` Base USDC & paste printed JSON into MCP config):**
```bash
npx -y foundry-x402@0.4.8 new-wallet
```

**TypeScript / Node Safe Client:**
```ts
import {
  FileWriteAheadPaymentStore,
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
} from "foundry-x402";

const safeFetch = createSafeX402Fetch({
  paymentAdapter: createBaseUsdcPaymentAdapter(process.env.EVM_PRIVATE_KEY!),
  maxAcceptableUsd: 0.10, // Set >= your endpoint's max USD price (e.g. 1.00 for $1 endpoints)
  paidProbeThresholdUsd: 0.01, // Optional: skip the $0.005 Foundry Oracle fee on sub-cent ($0.001) micro-calls
  attemptStore: new FileWriteAheadPaymentStore("./.foundry-x402/wal.jsonl"), // Optional: persist duplicate-pay guard across restarts (a relative path resolves against the working directory)
});
```

---

## 4. Core x402 Trust & Routing Oracles (Primary Wedge)

The three trust and routing oracles below include **Ed25519 signatures** (public keys at `/.well-known/jwks.json`) and a **ledger proof**: the reputation-ledger snapshot hash and, when available, the most recent receipt ID from Foundry's own **Internet Computer (ICP)** canister (it can belong to an earlier snapshot):

- `POST /v1/x402/route-plan` (`$0.015` — **`$0.00` if 0 matches**) — Parallel-quarantined x402 failover planner: live-probes top wash-filtered candidates in parallel and returns signed `primary` + `fallback` execution tickets with locked `paymentTerms`.
- `GET|POST /v1/x402/recommend` (`$0.005` — **`$0.00` if 0 matches**) — Neutral (`ZERO_SELF_PREFERENCE`), wash-filtered x402 API recommender with organic 30-day payer counts.
- `POST /v1/oracle/x402-counterparty` (`$0.005`) — Live 402 header, official Base USDC asset, SSRF/DNS-rebinding-safe liveness, bait-and-switch, and historical reputation score (`0–100`).

### Free Public Discovery & Delivery-Report Endpoints (`$0.00`)
- `GET /v1/x402/recommend-preview?need={task}` — Free match count, masked host hint, and price range preview before paying.
- `GET /v1/oracle/reputation-stats` — Live 2-hour autonomous Bazaar crawl stats, wash-trade counts, & the most recent receipt ID from Foundry's own ICP canister.
- `POST /v1/oracle/delivery-feedback` — Free endpoint for EIP-191 payer-signed post-payment delivery reports; accepted reports are verified against the Base Mainnet USDC transaction receipt (subject to per-payer, receipt-age, and daily limits) and recorded in Foundry's reputation ledger.
- [`llms.txt`](./llms.txt) · `GET /llms.txt` — LLM-readable endpoint, SDK `v0.4.8`, and provider snippet index.
- `GET /v1/verify/:receiptId` · `GET /.well-known/jwks.json` · `GET /.well-known/x402` · `GET /.well-known/mcp.json` · `GET /openapi.json` · `POST /mcp`

### Secondary Deterministic Guardrails & Attestation Utilities
- `POST /v1/state/budget-guard` (`$0.005`) — Payer-isolated ICP shared multi-agent budget cap & atomic nonce replay guard.
- `POST /v1/guard/evm-preflight` (`$0.01`) — Fail-closed Base Mainnet `eth_call` simulator & unlimited approve / Permit2 / counterfeit USDC guard.
- `POST /v1/attest/artifact` (`$0.005`) & `POST /v1/attest/bundle` (`$0.015`) — Deterministic JSON Schema / Policy / BigInt Ledger audit, with its digests recorded in Foundry's own Internet Computer (ICP) canister.
- `POST /v1/diff/breaking-openapi` (`$0.01`) — Deterministic `$ref` & `allOf` OpenAPI 3.x breaking-change auditor (up to 2 MB).

---

## 5. Operations & Verification

```powershell
npm.cmd run typecheck        # Sync Apify modules & typecheck Worker + SDK
npm.cmd test                 # Run full unit & Red-Team regression suite
npm.cmd run deploy           # Build SDK & deploy Cloudflare Worker + Cron + KV
npm.cmd run pulse            # Live OpenAPI, full 8-tool MCP, 402 & external Base USDC audit
npm.cmd run bazaar:bootstrap # $0.07 E2E settlement check across all 8 routes
npm.cmd run canary:run       # Execute isolated micro-USDC mystery-shopper sweep
```
