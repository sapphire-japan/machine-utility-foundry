# `foundry-x402` (`v0.4.6`)

[![Machine Utility Foundry (x402 + ICP Trust & Safety Oracles) MCP on mcprush](https://mcprush.com/badge/machine-utility-foundry-x402-icp-trust-safety-mcp/score.svg)](https://mcprush.com/to/machine-utility-foundry-x402-icp-trust-safety-mcp?ref=badge)

Pre-settlement **x402** safety gate, parallel failover client, write-ahead payment log (crash-safe when written to a file, as `foundry-x402 mcp` does by default; `createSafeX402Fetch` keeps it in memory unless you pass a `FileWriteAheadPaymentStore` as `attemptStore`), and **local auto-paying MCP wallet bridge** (for Claude Desktop, Cursor, Windsurf, Cline) with locally verified Ed25519 verdicts and post-payment delivery reports to Foundry's reputation ledger.

> **Security notice (0.4.7).** Use 0.4.7. 0.4.0 through 0.4.5 can sign the same paid call twice, and 0.4.3 through 0.4.6 can do so when several processes share one WAL file (from 0.4.4, every `foundry-x402 mcp` server of the same OS user shares one unless `FOUNDRY_WAL_PATH` is set). Stop every process that uses the WAL before you upgrade, pin the version in every client config (`npx -y foundry-x402@0.4.7 mcp`), and never run 0.4.6 and 0.4.7 on the same WAL. In the SDK, calls are protected only when made through one reused `createSafeX402Fetch` instance with a `paymentAdapter`, or across processes on one machine that share a `FileWriteAheadPaymentStore` file. Follow the upgrade steps in the security advisories (GHSA-xjg9-p6cc-v775, GHSA-c6hv-85jg-gw6g) before your next paid call. Do not downgrade.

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
- `safe_x402_request`: Universal safe x402 client to call & pay **any external `https://` x402 API** with Foundry honeypot screening, crash-safe WAL, & post-payment delivery reports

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
2. **Locally Verified Ed25519 Trust Verdicts**: Queries [Machine Utility Foundry](https://machine-utility-foundry.meritoriousmatrix00.workers.dev) (`/v1/oracle/x402-counterparty`, `$0.005` on cache miss unless skipped via `paidProbeThresholdUsd`), fetches Foundry's public keys from `/.well-known/jwks.json` (cached for one hour; to skip the fetch, pass `verifier: new JwksVerdictVerifier({ staticJwks })`), verifies both the RFC-8785 canonical SHA-256 digest and the Ed25519 signature locally, and caches verified verdicts locally (10-minute TTL). Both caches belong to one `safeFetch` instance; `foundry-x402 mcp` creates a new one for every `safe_x402_request`, so each call asks Foundry for a fresh verdict.
3. **Split-Horizon Bait-and-Switch**: Compares the live `402` `payTo`, `asset`, and `amount` served to your agent against Foundry's signed `paymentTerms`, defeating IP-cloaking scammers that serve honest challenges to crawlers and inflated prices to buyers.
4. **Crash & Ambiguous-Settlement Double-Pay Prevention (`v0.4.6`)**: `createSafeX402Fetch` and `FoundryLocalMcpBridge` enable `InMemoryPaymentAttemptStore` by default, force `redirect: "manual"` on signed settlement requests, support `FileWriteAheadPaymentStore` (`fsync` JSONL) across restarts, halt `fetchWithSafeFailover` fail-closed with `X402OutcomeUnknownError` (`OUTCOME_UNKNOWN`) on any post-sign drop or non-2xx response, and automatically reconcile unresolved Base USDC authorizations against fresh block-pinned Base L2 RPCs before retrying (with a `120s` cooldown when `RECONCILED_SETTLED`).
5. **Post-Payment Delivery Reports (on by default)**: After a paid call to a third-party endpoint whose settlement `txHash` is known, if a message signer is available (`telemetry.signFeedbackMessage`, or the payment adapter's `signMessage`, which `createBaseUsdcPaymentAdapter` and `foundry-x402 mcp` provide), `foundry-x402` signs an EIP-191 payer proof over the target URL, the `txHash`, and the outcome, and sends Foundry's free `/v1/oracle/delivery-feedback` endpoint the target URL, the `txHash`, the outcome, the HTTP status, that signature, and, for failures, a short `failureReason`. The outcome is `POST_PAYMENT_FAILURE` when the endpoint returns `402` or `5xx` or fails your `validateDelivery` check, and `DELIVERED_VALID` when the delivery passes, so successful deliveries are reported too. Without `validateDelivery`, other `4xx` responses are not reported; with it, they go to your validator first, and it can return `{ skipReport: true }` to skip the report. Attempt IDs and nonces are not sent. Foundry verifies the reports it accepts against the Base Mainnet USDC transaction receipt before recording them in its reputation ledger (Cloudflare KV); per-payer, receipt-age, and daily limits mean not every report is recorded. Foundry also writes the ledger's snapshot hashes to its own Internet Computer canister. Nothing is confiscated on-chain. In the SDK, pass `telemetry: { enabled: false }` to stop reports, or `telemetry: { reportSuccess: false }` to report failures only. `foundry-x402 mcp` sends reports with the defaults and has no setting to change them yet.

## 3. Crash-Safe Settlement, WAL & Stale-RPC-Resilient L2 Reconciliation (`v0.4.6`)

- **Pre-send `fsync` WAL & default in-memory guard**: `createSafeX402Fetch` and `FoundryLocalMcpBridge` activate `InMemoryPaymentAttemptStore` by default; pass `new FileWriteAheadPaymentStore(path)` in Node/MCP environments to survive process crashes/restarts (enabled automatically by `npx -y foundry-x402 mcp` via `FOUNDRY_WAL_PATH`).
- **Per-endpoint dynamic price tolerance** (requests other than GET/HEAD that carry a non-empty body other than `{}`): Configure `maxDynamicPriceMultiplier` (default `5`) and `maxDynamicPriceMultiplierByEndpoint` (matches the normalized URL with its query first, then the normalized URL without the query, then the lowercase hostname; still bounded by `maxAcceptableUsd`).
- **Fail-closed failover**: `fetchWithSafeFailover` stops immediately when an endpoint drops or returns HTTP non-2xx post-sign (`OUTCOME_UNKNOWN`, even if `PAYMENT-RESPONSE` is present), throwing `X402OutcomeUnknownError` instead of double-paying a fallback provider. (Since `v0.4.7` an unknown outcome of the Foundry Oracle's own paid check is handled apart: see section 3a.)
- **Stale-RPC-resilient Base L2 reconciliation**: Both `safeFetch` and `foundry-x402 mcp` automatically reconcile unresolved WAL entries on retry—or call `reconcileBaseUsdcAuthorization({ authorizer, nonce, validBefore, maxBlockAgeSec })` directly—pinning `eth_getBlockByNumber("latest")` and `USDC.authorizationState(authorizer, nonce)` to the same block on the same RPC node (by block hash via EIP-1898, falling back to the block number if the hash call fails or no block hash is returned). A node whose block passes timestamp sanity checks and reports the nonce as used is accepted at once; when the nonce is reported unused, nodes whose latest block is older than `maxBlockAgeSec` (default `120s`) are ignored. Future clock drift is capped at `120s`, and a 6s L2 sequencer buffer is enforced. Possible `status` values: `"SETTLED"` | `"PENDING_WINDOW"` | `"CONFIRMED_NOT_SETTLED"` | `"RPC_UNAVAILABLE"` | `"INVALID_PARAMS"`. Retry only when `result.safeToRetry === true` (`"CONFIRMED_NOT_SETTLED"`).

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

## 3a. Several Processes on One WAL (`v0.4.7`, GHSA-c6hv-85jg-gw6g)

Up to `v0.4.6`, two processes that shared one `FileWriteAheadPaymentStore` file (two MCP clients, a CLI next to an MCP bridge, several workers) could each sign the same paid call. `v0.4.7` takes a lock shared between processes around every payment (`<WAL>.lock.d/` next to the WAL), and every call reads what the WAL held when it started, so the same call sent by two processes at once is signed once. When it cannot be sure, it signs nothing and throws a `WalLockError` (failover never goes on after one).

**Upgrading**

- Stop every process that uses the WAL before you upgrade, then start them all on `v0.4.7`. Never run `v0.4.6` and `v0.4.7` on the same WAL at the same time: `v0.4.6` does not take the lock.
- If your MCP client config uses an unpinned `npx -y foundry-x402 mcp`, pin every client config (Claude Desktop, Cursor, scripts) explicitly to `0.4.7` so `npx` does not run a cached older copy: `npx -y foundry-x402@0.4.7 mcp`
- Do not go back to `v0.4.6` on a WAL that `v0.4.7` used: a WAL where a writer died while sealing a cut-short line can hold a line that `v0.4.6` calls damaged.
- Node.js **20.16+ or 22.3+** is recommended (`process.getBuiltinModule`). On older versions a paid call refuses with `WAL_LOCK_BUSY` (it never signs twice) when it starts in the same tick as its store was created, or when it uses one WAL from inside the payment lock of another WAL. Start paid calls after the store is created, or upgrade Node.js.
- A store that wraps `FileWriteAheadPaymentStore` and passes on `withPaymentLock` must pass on `walView` (type `PaymentWalView`) too; without it every paid call refuses with `WAL_STORE_WITHOUT_VIEW` (free calls go on).

**Refusals (`WalLockError.code`; each is thrown before anything is signed, except `WAL_LOCK_LOST`, after which nothing more is written or sent)**

| Code | What happened | What to do |
| --- | --- | --- |
| `WAL_LOCK_BUSY` | Another process held the lock past the wait, or the WAL could not be read when the call started. | If this exact call may also have been sent by another process, check whether it was paid before calling it again; otherwise, try again. If the read failed with `EROFS` or `ENOSPC`, calling again will not help until the disk or the WAL's permissions are fixed. `EACCES` / `EPERM` may pass (on Windows an antivirus or another process can hold the file for a moment); if it keeps failing, check the WAL's permissions. The OS error is in `err.cause` and in the diagnostic `wal_arrival_read_failed`. |
| `WAL_UNREADABLE` | Either a damaged WAL line (`Corrupted WAL entry at line N`), or a failure to read or write the WAL during payment verification (no line number in the message). | With a line number: see "A damaged WAL line" below. When no line number is given, there is no damaged line to remove: inspect `err.cause`, fix the disk or permission error, and if this call may also have been sent elsewhere, check whether it settled before calling again. |
| `WAL_ORPHAN_PAUSE` | The WAL contains a `patch` record whose matching `insert` record is missing (for example, right after a person removed a damaged `insert` line). | Paid calls pause and refuse until `validBefore` + 6 seconds (or 11 minutes from the patch's `updatedAtUtc` when `validBefore` is null or missing) has passed; wait past that window, and do not resend a call whose removed entry already settled. |
| `WAL_LOCK_REENTRANT` | This process started a paid call from inside the payment step of another paid call on the same WAL, or of the same request (for example from a payment adapter). | Do not trigger a paid call on the same WAL, or the same request, from inside a custom store, payment adapter, signer, or fetch hook. |
| `WAL_COMPACTED_WHILE_WAITING` | The WAL was compacted more than once while this call waited, so whether another process paid the same call meanwhile is not known. | Check whether another process already paid this call before calling again, and do not call another endpoint instead. |
| `WAL_LOCK_HOLDER_UNVERIFIABLE` | The lock is held by a process this process cannot check (another machine, container, PID or time namespace, WSL), for example one that died holding it. | See "Lock recovery" below. |
| `WAL_LOCK_LOST` | The lock or the WAL file was taken away while the call held the lock (for example someone removed `<WAL>.lock.d/`, or replaced the WAL file, while a process was running). | Check whether the call was paid (`foundry_wallet_status` with `reconcile: true`) before calling it again. |
| `WAL_LOCK_HARD_LINKED` | The WAL file has more than one hard link (each path would get its own lock). | Use one path, with one link. |
| `WAL_LOCK_RELEASE_STUCK` | This process could not release its lock. | Restart this process. |
| `WAL_LOCK_DIR_UNWRITABLE` | The lock folder cannot be written. | Make the folder next to the WAL writable. |
| `WAL_STORE_WITHOUT_VIEW` | See "Upgrading". | Pass `walView` through the wrapper. |

**Lock recovery** (`WAL_LOCK_HOLDER_UNVERIFIABLE`, or a machine that lost power while holding the lock): a person, never an agent, confirms that every foundry-x402 process that uses this WAL is stopped, on every machine and container that shares it, and then removes the folder `<WAL>.lock.d`. Removing it while a holder is still running makes that holder stop with `WAL_LOCK_LOST`.

**A damaged WAL line** (`WAL_UNREADABLE`, `Corrupted WAL entry at line N`): no paid call is signed until a person removes that line, because it may be the record of a payment that was signed and sent; skipping it could sign the same call again. A person, not an agent, does this. To recover:

1. **A person, not an agent, does this.** Stop every process that uses the WAL. Do not delete or replace the WAL file, and do not point `FOUNDRY_WAL_PATH` to another file (doing so drops other undecided payment records in this WAL). Copy the WAL file as a backup before editing it, then look at line N. If `authorizer`, `nonce`, `validBefore`, or `asset` are missing or unreadable on line N, look later in the WAL for a `patch` line with the same `attemptId` — its `ref` may hold those fields and its `state` may already record the outcome.
2. Check that payment with `reconcileBaseUsdcAuthorization` and the `authorizer`, `nonce` and `validBefore` the record shows. **This check holds only when the line's `asset` is official Base USDC (or absent in an undamaged part of the record).** For any other asset or network — or if damage hides what `asset` was used — it says nothing: treat it as "cannot tell" and go to step 5. (`foundry_wallet_status` cannot read the WAL while the line is there and reports `walError`. Do not rely on a plain USDC `authorizationState` read: a node that is behind can show the authorization unused while it can still settle; `reconcileBaseUsdcAuthorization` reports unused only once a fresh block is past `validBefore` + 6 seconds.)
3. If it settled, do not send that call again: once the line is gone, the WAL no longer shows it as paid. Go to step 6.
4. It is known not to have settled only after its `validBefore` has passed and the chain shows the authorization unused (`CONFIRMED_NOT_SETTLED`); before that (`PENDING_WINDOW`) it can still settle. Because a WAL line has no checksum, `CONFIRMED_NOT_SETTLED` proves only that the `nonce` (and `authorizer`) you typed is unused — a damaged character on disk also queries as unused — so cross-check the wallet's outgoing transfers (step 5) before treating the call as unpaid.
5. If you cannot tell, do not remove the line and do not send that call. Wait until the signature can no longer settle: past `validBefore` (+ 6 seconds), or, if `validBefore` is `null` or unreadable, past the longest validity window your signer issues (up to 10 minutes from when the line was written for the built-in signer; check your custom signer or adapter if used). Then check every outgoing transfer from the wallet address (for the asset and network your setup uses) from the `createdAtUtc` of the readable `insert` line before line N (or from the start, if there is none) up to now, not only up to the next line: the payment can settle minutes after the next line was written. An outgoing transfer that matches no readable WAL record means line N settled (do not send that call again); no unmatched transfer after the expiry window has passed means it did not settle.
6. Once you know, remove only line N, and the WAL is read again. (If a later `patch` line for the same `attemptId` remains in the file, paid calls pause with `WAL_ORPHAN_PAUSE` until `validBefore` + 6 seconds (or 11 minutes from the patch's `updatedAtUtc` when `validBefore` is null or missing) has passed.)

A line cut short by a single crash is not refused: the last line with no newline after it, and a line sealed by `{"op":"tail_barrier"}` (also after a barrier that was itself cut short), are skipped. When a second writer also died while sealing it (only its newline, or part of the barrier, was written), the line is refused like a damaged one.

**`fetchWithSafeFailover`**

- Pass the `safeFetch` that `createSafeX402Fetch` returned, as it is. The failover takes the WAL's arrival copy once, at its start, through that function; a function that wraps it (`(url, init) => safeFetch(url, init)`) gets a copy per candidate instead, and two processes running the failover at once could then both pay the same fallback URL. Put logging or extra headers in `rawFetch` (or in the fetch you pass to `wrapFetchWithSafeX402`), not around `safeFetch`.
- The Foundry Oracle's paid check is a paid call of its own, apart from the target. When it fails, the target URL was **not** signed: `safeFetch` throws `X402OutcomeUnknownError` with `stage: "oracle"`, `probedTargetUrl` (the target) and `targetUrl` (the Oracle); the failover result lists it as `oracleAttempt`; the MCP tool `safe_x402_request` answers `code: "ORACLE_STAGE_FAILED"`, `targetSigned: false`, `haltFailover`, and the Oracle call's record in `oracleStage`.
- **Changed from `v0.4.6`:** when the Oracle's own call fails after its fee was signed (for example a 500), the failover goes on to the next URL (`v0.4.6` stopped). One task can therefore pay two different URLs: process A's Oracle check of URL 1 fails, A pays URL 2; later, once A's Oracle attempt is reconciled as not settled, process B may pay URL 1. Each URL is still paid once per call.
- When the Oracle check was blocked by an attempt of the same call in another process, or by an Oracle attempt of an earlier call that is still undecided, `haltFailover` is `true` and the failover stops at that URL. It keeps stopping there until the undecided attempt is reconciled (`foundry_wallet_status` with `reconcile: true`). `safe_x402_request` then adds `retryAdvice`: check the payment state before calling again right away.
- The Oracle's fee can be paid more than once for one target: once per failover candidate it checks, and again by a call that starts after an earlier Oracle check of the same target settled (the verdict is not shared between processes). The target itself is not paid twice for the same call.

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
