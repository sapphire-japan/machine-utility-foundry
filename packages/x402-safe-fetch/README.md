# `foundry-x402` (`v0.4.7`)

[![Machine Utility Foundry (x402 + ICP Trust & Safety Oracles) MCP on mcprush](https://mcprush.com/badge/machine-utility-foundry-x402-icp-trust-safety-mcp/score.svg)](https://mcprush.com/to/machine-utility-foundry-x402-icp-trust-safety-mcp?ref=badge)

Pre-settlement **x402** safety gate, parallel failover client, write-ahead payment log (crash-safe when written to a file, as `foundry-x402 mcp` does by default; `createSafeX402Fetch` keeps it in memory unless you pass a `FileWriteAheadPaymentStore` as `attemptStore`), and **local auto-paying MCP wallet bridge** (for Claude Desktop, Cursor, Windsurf, Cline) with locally verified Ed25519 verdicts and post-payment delivery reports to Foundry's reputation ledger.

> **Security notice (0.4.7).** Use 0.4.7. 0.4.0 through 0.4.6 can sign the same paid call twice when it is made several times at once, also within one process, and 0.4.3 through 0.4.6 can do so when several processes share one WAL file (from 0.4.4, the `foundry-x402 mcp` servers of one OS user share one by default, as long as their settings lead to the same folder). Stop every process that uses the WAL before you upgrade, pin the version in every client config (`npx -y foundry-x402@0.4.7 mcp`), and never run 0.4.6 and 0.4.7 on the same WAL. In the SDK, calls are protected only with one of the two built-in stores and a `paymentAdapter`, within one reused fetch (made by `createSafeX402Fetch`, or by `wrapFetchWithSafeX402` given the store) or across fetches and processes on one machine that share a `FileWriteAheadPaymentStore` file on that machine's own disk (what is paid at most once, and what is not: section 3b). Any other store is refused when the fetch or the bridge is made, unless you pass `allowCustomAttemptStore: true` and the store has `listUnresolved` and `findRecentReconciledSettled`; it is then not protected. Follow the upgrade steps in the security advisories (GHSA-xjg9-p6cc-v775, GHSA-c6hv-85jg-gw6g) before your next paid call. Do not downgrade.

## 1. Claude Desktop / Cursor Auto-Paying MCP Bridge (`v0.4.7`)

Desktop AI apps do not natively sign Base Mainnet USDC (EIP-3009) payments. Generate an isolated micro-wallet in memory (not written to disk), fund it with `$1–$3` Base Mainnet USDC (**0 ETH gas needed**), and paste the printed JSON into `claude_desktop_config.json` or `.cursor/mcp.json`:

```bash
npx -y foundry-x402 new-wallet
```

```json
{
  "mcpServers": {
    "foundry-x402": {
      "command": "npx",
      "args": ["-y", "foundry-x402@0.4.7", "mcp"],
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
- `FOUNDRY_WAL_PATH` — JSONL pre-send `fsync` WAL path (default resolves via `LOCALAPPDATA` on Windows, `XDG_STATE_HOME` on Linux, or `~/.foundry-x402/wal.jsonl`; set `'off'` or `'none'` to disable). Clients of one OS user share the default file only if it is in the same folder for all of them: another `XDG_STATE_HOME`, a relative path in one of these variables, or a Windows app installed as a package (it can have its own copy of `LOCALAPPDATA`) gives a client a file of its own. If you set it, use the same absolute path in every client: clients with different files do not see each other's payments. A leading `~/` is not expanded, and a relative path starts at the client's working directory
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
4. **Crash & Ambiguous-Settlement Double-Pay Prevention (`v0.4.7`)**: `createSafeX402Fetch` and `FoundryLocalMcpBridge` enable `InMemoryPaymentAttemptStore` by default, force `redirect: "manual"` on signed settlement requests (only an explicit `"error"` is kept), support `FileWriteAheadPaymentStore` (`fsync` JSONL) across restarts, halt `fetchWithSafeFailover` fail-closed with `X402OutcomeUnknownError` (`OUTCOME_UNKNOWN`) on any post-sign drop or non-2xx response, and automatically reconcile unresolved Base USDC authorizations against fresh block-pinned Base L2 RPCs before retrying (with a `120s` cooldown when `RECONCILED_SETTLED`).
5. **Post-Payment Delivery Reports (on by default)**: After a paid call to a third-party endpoint whose settlement `txHash` is known, if a message signer is available (`telemetry.signFeedbackMessage`, or the payment adapter's `signMessage`, which `createBaseUsdcPaymentAdapter` and `foundry-x402 mcp` provide), `foundry-x402` signs an EIP-191 payer proof over the target URL, the `txHash`, and the outcome, and sends Foundry's free `/v1/oracle/delivery-feedback` endpoint the target URL, the `txHash`, the outcome, the HTTP status, that signature, and, for failures, a short `failureReason`. The outcome is `POST_PAYMENT_FAILURE` when the endpoint returns `402` or `5xx` or fails your `validateDelivery` check, and `DELIVERED_VALID` when the delivery passes, so successful deliveries are reported too. Without `validateDelivery`, other `4xx` responses are not reported; with it, they go to your validator first, and it can return `{ skipReport: true }` to skip the report. Attempt IDs and nonces are not sent. Foundry verifies the reports it accepts against the Base Mainnet USDC transaction receipt before recording them in its reputation ledger (Cloudflare KV); per-payer, receipt-age, and daily limits mean not every report is recorded. Foundry also writes the ledger's snapshot hashes to its own Internet Computer canister. Nothing is confiscated on-chain. In the SDK, pass `telemetry: { enabled: false }` to stop reports, or `telemetry: { reportSuccess: false }` to report failures only. `foundry-x402 mcp` sends reports with the defaults and has no setting to change them yet.

## 3. Crash-Safe Settlement, WAL & Stale-RPC-Resilient L2 Reconciliation (`v0.4.7`)

- **Pre-send `fsync` WAL & default in-memory guard**: `createSafeX402Fetch` and `FoundryLocalMcpBridge` activate `InMemoryPaymentAttemptStore` by default; pass `new FileWriteAheadPaymentStore(path)` in Node/MCP environments to survive process crashes/restarts (enabled automatically by `npx -y foundry-x402 mcp` via `FOUNDRY_WAL_PATH`).
- **Per-endpoint dynamic price tolerance** (requests other than GET/HEAD that carry a non-empty body other than `{}`): Configure `maxDynamicPriceMultiplier` (default `5`) and `maxDynamicPriceMultiplierByEndpoint` (matches the normalized URL with its query first, then the normalized URL without the query, then the lowercase hostname; still bounded by `maxAcceptableUsd`).
- **Fail-closed failover**: `fetchWithSafeFailover` stops immediately when an endpoint drops or returns HTTP non-2xx post-sign (`OUTCOME_UNKNOWN`, even if `PAYMENT-RESPONSE` is present), throwing `X402OutcomeUnknownError` instead of double-paying a fallback provider. (Since `v0.4.7` an unknown outcome of the Foundry Oracle's own paid check is handled apart: see section 3a.)
- **Stale-RPC-resilient Base L2 reconciliation**: Both `safeFetch` and `foundry-x402 mcp` automatically reconcile unresolved WAL entries written by 0.4.6 or later on retry—or call `reconcileBaseUsdcAuthorization({ authorizer, nonce, validBefore, maxBlockAgeSec })` directly—pinning `eth_getBlockByNumber("latest")` and `USDC.authorizationState(authorizer, nonce)` to the same block on the same RPC node (by block hash via EIP-1898, falling back to the block number if the hash call fails or no block hash is returned). A node whose block passes timestamp sanity checks and reports the nonce as used is accepted at once; when the nonce is reported unused, nodes whose latest block is older than `maxBlockAgeSec` (default `120s`) are ignored. Future clock drift is capped at `120s`, and a 6s L2 sequencer buffer is enforced. Possible `status` values: `"SETTLED"` | `"PENDING_WINDOW"` | `"CONFIRMED_NOT_SETTLED"` | `"RPC_UNAVAILABLE"` | `"INVALID_PARAMS"`. Retry only when `result.safeToRetry === true` (`"CONFIRMED_NOT_SETTLED"`).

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

Up to `v0.4.6`, two processes that shared one `FileWriteAheadPaymentStore` file (two MCP clients, a CLI next to an MCP bridge, several workers) could each sign the same paid call. `v0.4.7` takes a lock shared between processes around every payment (`<WAL>.lock.d/` next to the WAL), and every call reads what the WAL held when it started, so the same call sent by two processes at once is paid at most once (section 3b says exactly when). When it cannot be sure before signing, it signs nothing and throws a `WalLockError` (failover never goes on after one); the exception is `WAL_LOCK_LOST` (see below), after which you check whether the call was paid before calling it again.

**Upgrading**

- Stop every process that uses the WAL, and update every configuration and install to `v0.4.7`. Before any paid call, follow "Steps before your next paid call" in the security advisory (GHSA-c6hv-85jg-gw6g): they say how long to keep everything closed, and they reopen one client only to reconcile. Never run `v0.4.6` and `v0.4.7` on the same WAL at the same time: `v0.4.6` does not take the lock.
- If your MCP client config uses an unpinned `npx -y foundry-x402 mcp`, pin every client config (Claude Desktop, Cursor, scripts) explicitly to `0.4.7` so `npx` does not run a cached older copy: `npx -y foundry-x402@0.4.7 mcp`
- Do not go back to `v0.4.6` on a WAL that `v0.4.7` used: a WAL where a writer died while sealing a cut-short line can hold a line that `v0.4.6` calls damaged.
- Node.js **20.16+ or 22.3+** is recommended (`process.getBuiltinModule`). On older versions a paid call refuses with `WAL_LOCK_BUSY` (it never signs twice) when it starts in the same tick as its store was created, or when it uses one WAL from inside the payment lock of another WAL. Start paid calls after the store is created, or upgrade Node.js.
- On Node.js 26, use **26.15.1 or later**. Earlier 26.x releases have a critical flaw in `JSON.parse` (CVE-2026-143945) that malformed JSON can trigger, and this package parses answers from payees, RPC nodes and the Foundry Oracle with it, often in the process that holds your wallet key. Node.js 22 and 24 are not affected.
- **Only the two built-in stores are taken as `attemptStore`:** an `InMemoryPaymentAttemptStore` or a `FileWriteAheadPaymentStore`, as this package makes them. Anything else is a store of your own: an object of your own, a subclass, an object around a built-in store, a built-in store with a function replaced or added (directly, or as a `Proxy` shows it), a store made by another copy of this package. A store of your own is refused when the fetch or the bridge is made: `createSafeX402Fetch`, `wrapFetchWithSafeX402` and `new FoundryLocalMcpBridge` throw `X402AttemptStoreError` (`code: "ATTEMPT_STORE_NOT_BUILT_IN"`) before anything is asked, signed or recorded. The store is looked at once, then: a store you change afterwards is not looked at again. **This is a breaking change for custom stores.** To go on using one, pass `allowCustomAttemptStore: true`; the store must have `listUnresolved` and `findRecentReconciledSettled`, or it is refused all the same: with the same error and the same `code`; which function is missing is in the `message` only. (In TypeScript, `PaymentAttemptStore` now requires both.) What section 3b promises is not promised for such a store. If your store is an object around a `FileWriteAheadPaymentStore`, pass `walView` straight through, with no wait before the read (`walView: () => inner.walView()`); even then, nothing is promised for calls that overlap. `attemptStore: false` and passing no store work as before. (`foundry-x402 mcp` on the command line takes no store, only `FOUNDRY_WAL_PATH`.)

**Refusals (`WalLockError.code`; each is thrown before anything is signed, except `WAL_LOCK_LOST`, after which nothing more is written or sent)**

| Code | What happened | What to do |
| --- | --- | --- |
| `WAL_LOCK_BUSY` | Another process held the lock past the wait, or the WAL could not be read when the call started. | If this exact call may also have been sent by another process, check whether it was paid before calling it again; otherwise, try again. If the read failed with `EROFS` or `ENOSPC`, calling again will not help until the disk or the WAL's permissions are fixed. `EACCES` / `EPERM` may pass (on Windows an antivirus or another process can hold the file for a moment); if it keeps failing, check the WAL's permissions. The OS error is in `err.cause` and in the diagnostic `wal_arrival_read_failed`. |
| `WAL_UNREADABLE` | Either a damaged WAL line (`Corrupted WAL entry at line N`), or a failure to read or write the WAL during payment verification (no line number in the message). | With a line number: see "A damaged WAL line" below. When no line number is given, there is no damaged line to remove: inspect `err.cause`, fix the disk or permission error, and if this call may also have been sent elsewhere, treat it as paid: do not send it again. |
| `WAL_ORPHAN_PAUSE` | The WAL contains a `patch` record whose matching `insert` record is missing (for example, right after a person removed a damaged `insert` line). | Paid calls pause and refuse until `validBefore` + 6 seconds (or 11 minutes from the patch's `updatedAtUtc` when `validBefore` is null or missing) has passed; wait past that window, and treat the call of the removed line as paid: do not send it again (see "A damaged WAL line"). |
| `WAL_LOCK_REENTRANT` | This process started a paid call from inside the payment step of another paid call on the same WAL, or of the same request (for example from a payment adapter). | Do not trigger a paid call on the same WAL, or the same request, from inside a custom store, payment adapter, signer, or fetch hook. |
| `WAL_COMPACTED_WHILE_WAITING` | The WAL was compacted more than once while this call waited, so whether another process paid the same call meanwhile is not known. | Check whether another process already paid this call before calling again, and do not call another endpoint instead. |
| `WAL_LOCK_HOLDER_UNVERIFIABLE` | The lock is held by a process this process cannot check (another machine, container, PID or time namespace, WSL), for example one that died holding it. On Windows also: a process with the holder's process ID is running, but the pipe the holder listens on was not found at any moment of the wait (for example the holder died holding the lock and another process got its ID, or a worker thread was terminated while it held the lock; a holder that is alive can look like this too). | See "Lock recovery" below. In the Windows case the refusal usually ends by itself: once the holder releases the lock, or once no process has that ID any more. When it does not (for example because a holder died while it held the lock and this computer's clock was changed by more than 2 seconds after that holder took it), a person follows "Lock recovery". |
| `WAL_LOCK_LOST` | The lock or the WAL file was taken away while the call held the lock (for example someone removed `<WAL>.lock.d/`, or replaced the WAL file, while a process was running). | Check whether the call was paid (`foundry_wallet_status` with `reconcile: true`) before calling it again. |
| `WAL_LOCK_HARD_LINKED` | The WAL file has more than one hard link (each path would get its own lock). | Use one path, with one link. |
| `WAL_LOCK_RELEASE_STUCK` | This process could not release its lock. | Restart this process. |
| `WAL_LOCK_DIR_UNWRITABLE` | The lock folder cannot be written. | Make the folder next to the WAL writable. |
| `WAL_STORE_WITHOUT_VIEW` | A store of your own, let through with `allowCustomAttemptStore: true`, has `withPaymentLock` but no `walView`. The built-in stores never cause this. | Use a built-in store. A store of your own that has `withPaymentLock` needs `walView` too; having it ends this refusal, but does not bring what section 3b promises. |

**Lock recovery** (`WAL_LOCK_HOLDER_UNVERIFIABLE`, or a machine that lost power while holding the lock): a person, never an agent, confirms that every foundry-x402 process that uses this WAL is stopped, also on any other machine or container that was pointed at it (a WAL is for one machine; sharing one between machines or containers is not supported, see section 3b), and then removes the folder `<WAL>.lock.d`. Removing it while a holder is still running makes that holder stop with `WAL_LOCK_LOST`.

**A damaged WAL line** (`WAL_UNREADABLE`, `Corrupted WAL entry at line N`): no paid call is signed until a person removes that line, because it may be the record of a payment that was signed and sent; skipping it could sign the same call again. A person, not an agent, does this. To recover:

1. **A person, not an agent, does this.** Stop every process that uses the WAL, and note the time. Do not delete or replace the WAL file, and do not point `FOUNDRY_WAL_PATH` to another file: that drops other undecided payment records. Copy the WAL file as a backup.
2. **Treat the call on line N, and every other call whose payment outcome was in doubt when the processes stopped, as paid: do not send them again, and do not let an agent retry them.** Write those calls down, and keep to this after the restart: once line N is gone, the WAL no longer shows that payment and will not stop the call. (A damaged line can hide or change the URL, and the WAL does not record MCP tool names, arguments, or request bodies.) Do this even if you find no payment: a missing transfer, or `CONFIRMED_NOT_SETTLED` for values copied from a damaged line, does not prove that it was not paid.
3. Wait at least 11 minutes after the last process stopped, so that the authorization can no longer settle. (The built-in signer's authorizations last at most 10 minutes. Wait longer if your own signer or adapter issues longer ones, or if this machine's clock may be ahead.)
4. Remove only line N, and the WAL is read again. If a later `patch` line for the same `attemptId` remains, paid calls may pause with `WAL_ORPHAN_PAUSE` until `validBefore` + 6 seconds (or 11 minutes from the patch's `updatedAtUtc` when `validBefore` is null or missing).

To learn whether it was paid, you can use `reconcileBaseUsdcAuthorization` with the `authorizer`, `nonce` and `validBefore` the line shows (`foundry_wallet_status` cannot read the WAL while the line is there). `SETTLED` means that it was paid. Any other answer does not mean that it was not.

A line cut short by a single crash is not refused: the last line with no newline after it, and a line sealed by `{"op":"tail_barrier"}` (also after a barrier that was itself cut short), are skipped. When a second writer also died while sealing it (only its newline, or part of the barrier, was written), the line is refused like a damaged one.

**`fetchWithSafeFailover`**

- Pass the `safeFetch` that `createSafeX402Fetch` returned, as it is. The failover takes the WAL's arrival copy once, at its start, through that function; a function that wraps it (`(url, init) => safeFetch(url, init)`) gets a copy per candidate instead, and two processes running the failover at once could then both pay the same fallback URL. Put logging or extra headers in `rawFetch` (or in the fetch you pass to `wrapFetchWithSafeX402`), not around `safeFetch`.
- The Foundry Oracle's paid check is a paid call of its own, apart from the target. When it fails, the target URL was **not** signed: `safeFetch` throws `X402OutcomeUnknownError` with `stage: "oracle"`, `probedTargetUrl` (the target) and `targetUrl` (the Oracle); the failover result lists it as `oracleAttempt`; the MCP tool `safe_x402_request` answers `code: "ORACLE_STAGE_FAILED"`, `targetSigned: false`, `haltFailover`, and the Oracle call's record in `oracleStage`.
- **Changed from `v0.4.6`:** when the Oracle's own call fails after its fee was signed (for example a 500), the failover goes on to the next URL (`v0.4.6` stopped). One task can therefore pay two different URLs: process A's Oracle check of URL 1 fails and A pays URL 2, while process B, whose own Oracle check of URL 1 went through, pays URL 1 (at the same moment, or later). Each URL is still paid at most once for the same call, as section 3b says.
- When the Oracle check was blocked by another Oracle payment for the same URL (also one made for a call with a different body), `haltFailover` is `true` and the failover stops at that URL. This is so when the other payment is still undecided, when it settled while this call was waiting for it, and when it was found settled on Base within the last 120 seconds. While the other payment stays undecided, later calls stop there too, until it is reconciled (`foundry_wallet_status` with `reconcile: true`); once it has settled by its own answer, a call made after that goes on. `safe_x402_request` then adds `retryAdvice`: check the payment state before calling again right away.
- The Oracle's fee can be paid more than once for one target: once per failover candidate it checks, and again by another call that pays it after an earlier Oracle check of the same target settled, also when the two calls run at the same time (the verdict is not shared between processes). The target itself is paid at most once for the same call, as section 3b says. A call that is already to be refused when it starts (section 3b) is refused before the Oracle's fee is paid. A call that comes to be refused later has paid the fee by then: for example when the same call was paid by another process during the Oracle's check, or when the `maxUsd`, the per-call cap or the session budget of `safe_x402_request` covers the target but not the Oracle's fee and the target together.

## 3b. What Is Paid at Most Once, and What Is Not (`v0.4.7`)

"The same call" means the same method, the same normalized URL and the same body text. Headers are not compared. Two JSON bodies with the same keys in another order are two calls, except for Foundry's own paid MCP tools, where the order of the arguments' keys does not matter. To buy the same thing twice at the same time on purpose, add a value to the URL's query (for example `&n=2`); this cannot be done for the URLs that `fetchWithSafeFailover` finds itself from `need`. A different body also makes it another call, but while the first call's Oracle fee is still undecided the second is refused: the Oracle's check is per URL, not per body.

**What `v0.4.7` promises**

With one of the two built-in stores (`FileWriteAheadPaymentStore`, also between processes on one machine that share one WAL file on that machine's own disk; `InMemoryPaymentAttemptStore`, within one reused fetch, made by `createSafeX402Fetch` or by `wrapFetchWithSafeX402` given the store and a `paymentAdapter`, or within one MCP bridge): **a call that starts before an earlier payment of the same call was recorded as settled does not pay the URL a second time.** It is signed again only after Base shows that the earlier authorization ran out unused.

- **When a payment is recorded as settled:** the SDK used directly records it when the headers of a 2xx answer arrive. `safe_x402_request` and Foundry's paid MCP tools record it when they have read the answer: all of it, or as much as the tool can hand over (see the size limit below).
- **A same call that starts after that is a new call, and it is paid.** This is so also in the few milliseconds between that record and the moment the first call returns to its caller, and, with the SDK used directly, while the body of the first answer is still being read.
- **`safe_x402_request` and Foundry's paid MCP tools:** until an earlier payment of the same call is recorded as settled, the call is not signed again without a check. The check looks on Base. If the payment settled, the call is refused, and so is every same call that starts within 120 seconds after that was found; the earlier answer coming in late does not end this wait.
- **Redirects:** a request signed through `paymentAdapter` is never sent on to a redirect target by itself.

**What the promise does not cover**

- **The Oracle's fee.** When calls of the same target overlap, the Foundry Oracle's fee ($0.005) can be paid by each of them (section 3a). The promise above is about the target.
- **A store of your own** (let through with `allowCustomAttemptStore: true`, section 3a). Nothing above is promised for it. In local tests the URL was paid twice for the same call with: a store that had no `listUnresolved` (such a store is now refused when the fetch or the bridge is made); a store whose reads did not yet show a write that had already ended; an object around `FileWriteAheadPaymentStore` whose `walView` waited before it read, also between two processes; and, in the MCP bridge, a store that had no `findRecentReconciledSettled`, so that the 120-second wait was not kept (now refused when the fetch or the bridge is made). The check when the fetch or the bridge is made sees whether these two functions are there, not what they return or when. A store of your own must also keep a `RECONCILED_SETTLED` record's state and time when `SETTLED_CONFIRMED` is written later, as the two built-in stores do; if it does not, the 120-second wait can end early.
- **A record shared between machines or containers.** `v0.4.7` has no built-in store for that. Do not put a `FileWriteAheadPaymentStore` file on a network file system (NFS, SMB and the like) to share it: its lock is made for one machine. To stay within the promise, send the payments through one process, or several that share one WAL file, on one machine; or give each container its own wallet and its own limits, knowing that containers do not see each other's payments, so the same call sent to two of them is paid by both. A store of your own on Redis or a database, let through with the flag, is promised nothing; the ways such a store is known to fail are in the item above. If you need a record shared between machines, tell us in a GitHub issue.
- **No record:** `attemptStore: false`, `wrapFetchWithSafeX402` used without a store, or a fetch that pays on its own, without a `paymentAdapter` (section 4).

**It also depends on**

- with the SDK used directly, payments being signed through a `paymentAdapter` (a store is taken only together with one; a fetch that pays on its own keeps no record, see "No record");
- `retainSettledMs` of `InMemoryPaymentAttemptStore` not being set below 120,000 (the default is 600,000);
- this computer's clock not being set forward: the 120 seconds are measured with it;
- `fetchWithSafeFailover` being given the `safeFetch` that `createSafeX402Fetch` returned, as it is, and not a function around it (section 3a).

**What it does not do**

- **The SDK used directly** records a payment as settled when the headers of a 2xx answer arrive. If the body is cut after that, calling again pays again.
- **A call you cancelled, or whose window you closed,** is not stopped, and calling again later can pay again.
- **A call that starts more than 120 seconds after the payment was found settled** is a new call and pays again, even if you still wait for the first answer.
- **A call that was refused, made again after the first payment has finished,** is a new call and pays again.
- **Different WAL files** (another `FOUNDRY_WAL_PATH`, another OS user, `'off'`, or another machine) do not see each other's payments.
- **An answer longer than 131,072 bytes** is cut by `safe_x402_request` (`truncated: true`). What it can hand over has been handed over, so calling again pays again and is cut at the same place.
- **30 seconds** is the limit of `safe_x402_request` from the first unpaid request to the URL to the end of the answer. The Oracle's check and a look on Base count too, though the limit does not stop them. When it cuts a call whose payment to the URL was already signed, the answer carries `timedOut: true` and `doNotRetry: true`: the payment may have settled, and calling again after the wait pays again and is cut off again.
- **A time limit that runs out, or a `signal` that is aborted, before the URL is signed:** nothing is signed or recorded for the URL; the Oracle's fee may already have been paid. When this is found right before a signature, `safe_x402_request` answers `code: "ABORTED_BEFORE_SIGNING"` and `targetSigned: false`, without the two fields above, and the SDK throws `X402BlockedError` with `reasonCode: "ABORTED_BEFORE_SIGNING"` (when it was the Oracle's fee that was about to be signed, its `targetUrl` and `challenge` are the Oracle's). When the call is cut during a request that carries no payment, it fails with that request's own error and no such code. A signal aborted after that look, while the payment is being signed, no longer has this effect: the payment is signed and recorded. `fetchWithSafeFailover` does not throw this error: given the signal in `requestInit`, it goes on through its candidates, signs none of them once the signal is aborted, and ends with `All N candidate x402 endpoints failed` (the last error is its `cause`); its own `route-plan` and `recommend` calls are not given the signal and are paid as usual.
- **The Oracle's requests** have no time limit of their own, and the 30 seconds do not stop them. While one never ends, its call waits, and that process keeps a small record in memory for every other call that settles meanwhile.
- **Two calls of one URL with different bodies at the same time:** a second call that reaches its Oracle check while the first one's Oracle fee is undecided is refused (as in `v0.4.6`), also when that fee settles a moment later. A call that reaches its Oracle check after the fee settled pays the Oracle's fee again and goes on.
- **The Foundry Oracle, `route-plan` and `recommend`** ($0.005 to $0.015 a call) are recorded at the headers of their answer, as in the SDK. If the body is cut, the next call pays that fee again.
- **`maxPriceUsd` of `fetchWithSafeFailover`** only filters the search by `need`. It does not limit the URLs you pass in `candidates`, and the price a URL then asks for is not compared with it. Set `maxAcceptableUsd` in `createSafeX402Fetch`: it limits every payment in USDC on Base. Payments in another asset, off unless you allow them, are limited by `maxAcceptableNonBaseAtomic`.

## 4. Wrapping an Existing `paidFetch`

> **Note:** used directly like this, wrapFetchWithSafeX402 keeps no attempt record and does not serialize identical calls, so identical calls made at the same time can both be signed. For paid calls, use one reused createSafeX402Fetch instance with a paymentAdapter.

> **Redirects:** `wrapFetchWithSafeX402` asks your `paidFetch` for `redirect: "manual"` (or `"error"` if you asked for it), also when you pass a `Request` object or `redirect: "follow"`. It cannot see inside `paidFetch`: if `paidFetch` does not pass `init.redirect` on to every request it sends, a signed request can follow a redirect to a host that was not checked.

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
