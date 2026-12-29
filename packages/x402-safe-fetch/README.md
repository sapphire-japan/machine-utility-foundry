# `foundry-x402` (`v0.4.8`)

[![Machine Utility Foundry (x402 + ICP Trust & Safety Oracles) MCP on mcprush](https://mcprush.com/badge/machine-utility-foundry-x402-icp-trust-safety-mcp/score.svg)](https://mcprush.com/to/machine-utility-foundry-x402-icp-trust-safety-mcp?ref=badge)

Pre-settlement **x402** safety gate, parallel failover client, write-ahead payment log (crash-safe when written to a file, as `foundry-x402 mcp` does by default; `createSafeX402Fetch` keeps it in memory unless you pass a `FileWriteAheadPaymentStore` as `attemptStore`), and **local auto-paying MCP wallet bridge** (for Claude Desktop, Cursor, Windsurf, Cline) with locally verified Ed25519 verdicts and post-payment delivery reports to Foundry's reputation ledger.

> **Security notice (0.4.8).** Use 0.4.8. 0.4.0 through 0.4.6 can sign the same paid call twice when it is made several times at once, also within one process, and 0.4.3 through 0.4.6 can do so when several processes share one WAL file (from 0.4.4, the `foundry-x402 mcp` servers of one OS user share one by default, as long as their settings lead to the same folder). In 0.4.7: on Windows, a process that waits for the payment lock can take it from a holder that is alive; two MCP clients on one WAL whose `FOUNDRY_BASE_URL` is written in two ways (for example capital letters in the host, `:443`, a dot after the host) can each sign the same Foundry tool call; `wrapFetchWithSafeX402` without a `paymentAdapter`, given a `Request` object or `redirect: "follow"`, lets the signed request follow a redirect; a `402` that came back through a redirect is taken for the address that was called; and requests to Foundry that carry no payment follow a redirect (when each happens, and what 0.4.8 does: "What `v0.4.8` changes" in section 3a). Stop everything that runs `foundry-x402` before you upgrade (every `foundry-x402 mcp` process and every program that uses the SDK, whether it uses a WAL or not), pin the version in every client config (`npx -y foundry-x402@0.4.8 mcp`), and never run 0.4.8 and an earlier version on the same WAL. In the SDK, calls are protected only with one of the two built-in stores and a `paymentAdapter`, within one reused fetch (made by `createSafeX402Fetch`, or by `wrapFetchWithSafeX402` given the store) or across fetches and processes on one machine that share a `FileWriteAheadPaymentStore` file on that machine's own disk (what is paid at most once, and what is not: section 3b). Any other store is refused when the fetch or the bridge is made, unless you pass `allowCustomAttemptStore: true` and the store has `listUnresolved` and `findRecentReconciledSettled`; it is then not protected. Whichever version you come from, 0.4.7 too, follow "Upgrading" in section 3a before you start any of them again. It sends you to "Steps before your next paid call" in the security advisory GHSA-c6hv-85jg-gw6g (under "Upgrading to 0.4.7"; GHSA-xjg9-p6cc-v775 sends its readers to the same section): read `0.4.8` where that section names `0.4.7`. Do not downgrade.

## 1. Claude Desktop / Cursor Auto-Paying MCP Bridge (`v0.4.8`)

Desktop AI apps do not natively sign Base Mainnet USDC (EIP-3009) payments. Generate an isolated micro-wallet in memory (not written to disk), fund it with `$1–$3` Base Mainnet USDC (**0 ETH gas needed**), and paste the printed JSON into `claude_desktop_config.json` or `.cursor/mcp.json`:

```bash
npx -y foundry-x402@0.4.8 new-wallet
```

```json
{
  "mcpServers": {
    "foundry-x402": {
      "command": "npx",
      "args": ["-y", "foundry-x402@0.4.8", "mcp"],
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
4. **Crash & Ambiguous-Settlement Double-Pay Prevention (`v0.4.8`)**: `createSafeX402Fetch` and `FoundryLocalMcpBridge` enable `InMemoryPaymentAttemptStore` by default, force `redirect: "manual"` on signed settlement requests (only an explicit `"error"` is kept), support `FileWriteAheadPaymentStore` (`fsync` JSONL) across restarts, halt `fetchWithSafeFailover` fail-closed with `X402OutcomeUnknownError` (`OUTCOME_UNKNOWN`) when a signed request to a candidate URL is dropped or answered with a non-2xx response (this is the default: with `failoverOnUnknownOutcome: true` the failover goes on to the next URL instead, section 3a; when the Oracle's own paid check fails, the failover goes on to the next URL, except in the cases that section 3a names, where it stops), and automatically reconcile unresolved Base USDC authorizations against fresh block-pinned Base L2 RPCs before retrying (with a `120s` cooldown when `RECONCILED_SETTLED`).
5. **Post-Payment Delivery Reports (on by default)**: After a paid call to a third-party endpoint whose settlement `txHash` is known, if a message signer is available (`telemetry.signFeedbackMessage`, or the payment adapter's `signMessage`, which `createBaseUsdcPaymentAdapter` and `foundry-x402 mcp` provide), `foundry-x402` signs an EIP-191 payer proof over the target URL, the `txHash`, and the outcome, and sends Foundry's free `/v1/oracle/delivery-feedback` endpoint the target URL, the `txHash`, the outcome, the HTTP status, that signature, and, for failures, a short `failureReason`. The outcome is `POST_PAYMENT_FAILURE` when the endpoint returns `402` or `5xx` or fails your `validateDelivery` check, and `DELIVERED_VALID` when the delivery passes, so successful deliveries are reported too. Without `validateDelivery`, other `4xx` responses are not reported; with it, they go to your validator first, and it can return `{ skipReport: true }` to skip the report. Attempt IDs and nonces are not sent. Foundry verifies the reports it accepts against the Base Mainnet USDC transaction receipt before recording them in its reputation ledger (Cloudflare KV); per-payer, receipt-age, and daily limits mean not every report is recorded. Foundry also writes the ledger's snapshot hashes to its own Internet Computer canister. Nothing is confiscated on-chain. In the SDK, pass `telemetry: { enabled: false }` to stop reports, or `telemetry: { reportSuccess: false }` to report failures only. `foundry-x402 mcp` sends reports with the defaults and has no setting to change them yet.

## 3. Crash-Safe Settlement, WAL & Stale-RPC-Resilient L2 Reconciliation (`v0.4.8`)

- **Pre-send `fsync` WAL & default in-memory guard**: `createSafeX402Fetch` and `FoundryLocalMcpBridge` activate `InMemoryPaymentAttemptStore` by default; pass `new FileWriteAheadPaymentStore(path)` in Node/MCP environments to survive process crashes/restarts (enabled automatically by `foundry-x402 mcp` via `FOUNDRY_WAL_PATH`).
- **Per-endpoint dynamic price tolerance** (requests other than GET/HEAD that carry a non-empty body other than `{}`): Configure `maxDynamicPriceMultiplier` (default `5`) and `maxDynamicPriceMultiplierByEndpoint` (matches the normalized URL with its query first, then the normalized URL without the query, then the lowercase hostname; still bounded by `maxAcceptableUsd`).
- **Fail-closed failover**: `fetchWithSafeFailover` stops immediately when an endpoint drops or returns HTTP non-2xx post-sign (`OUTCOME_UNKNOWN`, even if `PAYMENT-RESPONSE` is present), throwing `X402OutcomeUnknownError` instead of double-paying a fallback provider. This is the default: with `failoverOnUnknownOutcome: true` it goes on to the next URL and can pay there too (section 3a). (Since `v0.4.7` an unknown outcome of the Foundry Oracle's own paid check is handled apart: see section 3a.)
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

Up to `v0.4.6`, two processes that shared one `FileWriteAheadPaymentStore` file (two MCP clients, a CLI next to an MCP bridge, several workers) could each sign the same paid call. From `v0.4.7`, every payment is made inside a lock shared between processes (`<WAL>.lock.d/` next to the WAL), and every call reads what the WAL held when it started. In `v0.4.7` the same call sent by two processes at once can still be signed twice: the cases are in the table below. `v0.4.8` pays such a call at most once, under the conditions that section 3b lists. When it cannot be sure before signing, it signs nothing and throws a `WalLockError` (failover never goes on after one); the exception is `WAL_LOCK_LOST` (see below), after which you check whether the call was paid before calling it again.

**What `v0.4.8` changes.** The middle column is what was seen with `v0.4.7` in local runs, unless it says "read", "not measured" or "not known", or names an outside check: the payee, the RPC nodes and Foundry were fakes on `127.0.0.1` or inside the test, and no real funds were used.

| | `v0.4.7`: when, and what happens | `v0.4.8` |
| --- | --- | --- |
| **The lock on Windows** | A process that waits for the lock asks the pipe of the lock's holder (read in the code). When the pipe is not found (`ENOENT`) while a process with the holder's ID is running, the waiter takes the holder for dead and takes the lock, and both are inside it (seen with `ENOENT` injected into the waiter's probe). With both inside, the same call was signed twice: in local runs only with `ENOENT` injected and versions mixed ("Upgrading", below). With `v0.4.7` alone that was not run locally; it was seen in an outside check, in a sandbox where the fifth connection to a pipe ended in `ENOENT` with nothing injected (two signed payments of one call, after the test's own code had held one of three processes at the `rename` that ends its compaction of the WAL). On one Windows PC, with nothing injected, the lock was taken from a holder that was alive and answering in 1 of 150 runs with 16 to 64 waiters at once (the run in which it happened had 64 waiters and 8 other processes keeping the CPU busy), and in 1 of 50 runs with 128 waiters and 16 such processes. Which answer of a probe let the waiter in was not written down in either of them (the 150 runs did not count the probes' answers; in the 50 runs, 69 of 51,583 probes ended in `ENOENT`); that it was `ENOENT` is read from the code, which has no other way to take the lock from a holder whose process is running. The waiters were copies of the lock code inside one process; separate processes were not measured. How often this happens in ordinary use is not known. | The waiter does not take the lock: it is refused with `WAL_LOCK_HOLDER_UNVERIFIABLE` when every probe of its wait ended in `ENOENT`, and with `WAL_LOCK_BUSY` otherwise. (In 50 runs with 128 waiters and 16 processes keeping the CPU busy, 307 probes ended in `ENOENT` and the lock was not taken.) A holder whose process ID is gone is passed over, as before. The change is in the Windows branch of the lock code; the Linux and macOS branches are the same as in `v0.4.7`. More cases are refused than in `v0.4.7`: see `WAL_LOCK_HOLDER_UNVERIFIABLE` in the table of refusals below. |
| **`FOUNDRY_BASE_URL` written in two ways** | Two bridges on one WAL whose `FOUNDRY_BASE_URL` differs in capital letters in the host, in `:443` written out, or in a dot after the host record the same Foundry tool call under two digests. A call whose answer was lost through one bridge is signed again through the other, and the same call through both at once is signed twice. These three are the ways that were run. `v0.4.7` puts the setting into the digest as it is written, less the slashes at its end, so each of the other spellings that section 3b lists as the same URL, except slashes at the end, gives another digest as well (read in the code, not run). | A bridge takes a record written under another spelling of the same URL for a record of the same call, whether `v0.4.8` or `v0.4.7` wrote it. Which spellings `v0.4.8` reads as one URL: section 3b. What is written (digest, record) is what `v0.4.7` wrote. |
| **A signed request without a `paymentAdapter`** | `wrapFetchWithSafeX402(paidFetch)`, given a `Request` object or `redirect: "follow"`, asks `paidFetch` to follow redirects. With Node's `fetch`, when the payee answered the signed request with HTTP 307, the host it pointed to received the `PAYMENT-SIGNATURE` header, and the call ended as HTTP 200. | `paidFetch` is asked for `redirect: "manual"` (`"error"` if you asked for it). The caller gets the payee's 3xx answer itself, not the answer of the host it points to (section 4). |
| **A `402` that came back through a redirect** | The `402` is taken for the address that was called. An address that only redirects to a paid one: each call pays the Oracle's fee and is then refused (`SPLIT_HORIZON_BAIT_AND_SWITCH`); two calls, two fees (seen with a fake Oracle that looks at the address without following its redirect). Where the Oracle is not asked (a price under `paidProbeThresholdUsd`, or an address on Foundry's own origin) and a `paymentAdapter` signs, a payment to the other address's `payTo` is signed and sent to the address that was called, which answers with its redirect again: the call ends as that 3xx answer (in `fetchWithSafeFailover`, as `X402OutcomeUnknownError`), and with `failoverOnUnknownOutcome: true` the failover signs a second payment, for its next candidate. | The call is refused with `PAYMENT_REQUIRED_AFTER_REDIRECT` before the Oracle is asked and before anything is signed, also when the redirect stays on one host. `fetchWithSafeFailover` goes on to its next candidate. |
| **Requests to Foundry that carry no payment** (the bridge's `tools/list` and the first request of a `tools/call`; the SDK's delivery report) | They follow redirects. With a `FOUNDRY_BASE_URL` that answers HTTP 307 or 308: the arguments of a tool call reach the host it points to; that host's tools are listed as Foundry's; a paid tool call signs a payment to that host's `payTo`, sends it to the `FOUNDRY_BASE_URL` address, answers `Upstream Foundry MCP (settlement) returned non-JSON HTTP 307` (`HTTP 308` for a 308) and leaves an undecided record; the payer-signed delivery report reaches that host. With HTTP 301, 302 or 303, that host gets a `GET` without the body instead; the payment is signed and recorded in the same way. | An answer of HTTP 301, 302, 303, 307 or 308 is not followed: nothing reaches the other host, nothing is signed, nothing is recorded. What the tools then answer is under "Upgrading". This is about these three requests: the two requests that `fetchWithSafeFailover` makes to Foundry by itself (`route-plan`, `recommend`) follow a redirect in `v0.4.8` too (section 3b). |
| **The Oracle's public keys** | The request for `/.well-known/jwks.json` follows redirects: a signature made with the keys of the host a 307 points to is accepted as made with the keys of the pinned origin. | The 3xx is not followed, the host it points to is not asked, and that signature is not accepted (`Failed to fetch Foundry JWKS (307)`). |
| **A URL with a long run of `/` or `.`** | The step that cuts `/` from the end of a path and `.` from the end of a host takes time that grows with the square of the length of a run of `/` in the path, or of `.` in the host, that another character follows. A call reaches this step a first time before anything is signed and outside the payment lock (the lock: read in the code); a call that was paid reaches it a second time after the paid answer, when the text of its delivery report is made, again outside the payment lock (the second time: read in the code, not run). A `safe_x402_request` to a URL with 220,000 `/` in a row, followed by `x`, took 111.6 seconds to answer `ABORTED_BEFORE_SIGNING` (the tool's 30-second limit had passed), with nothing signed (one run, with the Oracle skipped). | The time grows with the length, and what the cut gives is the same. A `safe_x402_request` whose message was just under the 4 MiB that the bridge reads was paid in 1,238 to 1,402 ms (three shapes of such a URL, one run each). |

**Upgrading**

- **From `v0.4.0` through `v0.4.7`: the same steps, whichever of these versions you come from.**
  1. **Stop everything, and update.** Stop everything that runs `foundry-x402` (every `foundry-x402 mcp` process and every program that uses the SDK), whatever version it runs and whether it uses a WAL or not, and update every configuration and install to `v0.4.8`. Do not start any of them again yet: an agent calls tools on its own, so a client that is open can send a paid call before you have reconciled.
  2. **Before you start anything again, follow "Steps before your next paid call"** in the security advisory (GHSA-c6hv-85jg-gw6g), also when you come from `v0.4.7`, reading `0.4.8` where it names `0.4.7`. Read 3 and 4 here before you begin: they are part of it. The steps say how long to keep everything closed; then they reopen one client only, to run `foundry_wallet_status` with `reconcile: true` until `unresolvedOutcomeUnknownCount` is 0. For programs that use the SDK, the paragraph "SDK users" there says what to do. Do not start the others yet.
  3. **Write down every answer, and go by what you wrote down.** Each time you ask, write down the `attemptId`, the `targetUrl`, the `status` and the `safeToRetry` of every record in the answer (with the SDK: of every attempt that the store's `listUnresolved` returns, with what `reconcileBaseUsdcAuthorization` answered for it). A record that was `PENDING_WINDOW` can have another `status` in a later answer, and a record that was shown as `SETTLED`, or as `CONFIRMED_NOT_SETTLED` with `safeToRetry: true`, is not listed again (seen after `SETTLED`; read in the code). Whether a call may be sent again is decided by steps 4 and 5 of "What to do" below (under "An undecided record left at such an address"), whatever version wrote the record and whatever address it names. Do not leave that to `v0.4.8`: a count of 0 does not mean that no earlier call was paid (a record shown as `SETTLED` was paid and is no longer counted), the same call that starts more than 120 seconds after a payment was found settled is signed again (section 3b), and a payment in a record that a version before `v0.4.6` wrote may not stop the same call at all (section 3b, "What the promise does not cover"). An answer that a version before `v0.4.6` gave does not show that a call was not paid: those versions took the word of one node for `CONFIRMED_NOT_SETTLED` (read in the code).
  4. **When a payment can be missing from the WAL, look at your wallet as well.** `reconcile: true` does not list such a payment, and `v0.4.8` does not stop the same call (read in the code). This is for you when (a) a version or a setup kept no WAL, for example `v0.4.2` or earlier; the version after it, when `FOUNDRY_WAL_PATH` was not set; the versions after that one up to `v0.4.7`, when `FOUNDRY_WAL_PATH` was `off` or `none`; the SDK without a `FileWriteAheadPaymentStore` (also with `attemptStore: false` or `null`); (b) two or more processes used one WAL, and at least one of them was of the versions after `v0.4.2` up to `v0.4.6`, which take no lock; or (c) two or more processes used one WAL on Windows, and at least one of them was of `v0.4.7`: a `v0.4.7` process can take the payment lock from another that is alive (the table above, "The lock on Windows"), and when that other one was compacting the WAL, the record of what the `v0.4.7` process signed is gone afterwards. With `v0.4.7` alone, a second payment of the same call was seen in this way in an outside check, not in local runs; that the record is gone was read in the code there, and seen in local runs with versions mixed (the next item). Step 6 of "Steps before your next paid call" is for all of these, although it does not name `v0.4.7`, and so are the wait and the look at your wallet in the paragraph "SDK users" there: before you send again a call you are unsure about, look at your wallet's USDC transfers on Base, also when a record was shown as `CONFIRMED_NOT_SETTLED` (the missing payment can be another one of the same call). A missing transfer does not prove that the call was not paid: if you cannot tell, treat it as paid.
  5. **Start the others only when 2 to 4 are done and you have decided on every call in doubt.** If your `FOUNDRY_BASE_URL` answered with a redirect, go through all of "What to do" below for that, from its step 1 on: first correct the address, in every client config that names it. If it did not, go to steps 4 and 5 there: they say which calls are in doubt and how to decide. "Treat it as paid" is a decision too; "ask again" is not one yet. After that, do not let an agent send again a call that 2 to 4, or the steps of "What to do", do not let you send.
- **Never run `v0.4.8` and an earlier version on the same WAL at the same time.** `v0.4.6` and earlier do not take the lock. While one `v0.4.7` process uses the WAL, a `v0.4.8` process on it can sign a second payment of the same call. This was seen on Windows with three `foundry-x402 mcp` processes on one WAL, the second on `v0.4.7` and the others on a build with this version's lock, with `ENOENT` injected into the second one's probe of the holder's pipe: while the first held the lock, stopped inside a compaction of the WAL, the `v0.4.7` process took the lock from it and signed; the compaction then wrote the WAL without that record; and the third process signed the same call again. Two of the three orders of these steps that were run ended this way (one run each); in the third order, the third process was refused. A `v0.4.7` client also does not see a payment that another client recorded under another spelling of `FOUNDRY_BASE_URL`.
- **From `v0.1.0` through `v0.3.0`:** these versions have no bridge and no WAL, and the payment signature is made by your own `paymentAdapter` or `paidFetch` (read in the code), so `v0.4.8` has no record of such a payment and does not stop the same call. Stop every program that uses them too, and update it. Before you start it again, do what the paragraph "SDK users" of the same advisory says for `0.4.2` or earlier, reading `0.4.8` where it names `0.4.7`: wait past the longest authorization window that your signer or adapter may have signed, look at your wallet's USDC transfers on Base for the calls you are unsure about, and treat a call as paid if you cannot tell (that paragraph was read against these versions; no upgrade from them was run).
- If a client config uses an unpinned `npx -y foundry-x402 mcp`, or names an earlier version, pin every client config (Claude Desktop, Cursor, scripts) explicitly to `0.4.8` so `npx` does not run a cached older copy: `npx -y foundry-x402@0.4.8 mcp`. From `v0.4.8`, every `npx` command that the package itself prints names its own version: `--help`, the config that `new-wallet` prints, the error of a payment adapter that was given no key, and `setupCommand` and `howToFix` of a bridge without a key.
- **Changed for `wrapFetchWithSafeX402` without a `paymentAdapter`:** if you passed a `Request` object or `redirect: "follow"`, the package now asks your `paidFetch` for `redirect: "manual"`. When the payee answers the signed request with a 3xx and your `paidFetch` keeps to that mode, you now get that 3xx answer, not the answer of the address it points to. What a `paidFetch` does inside is not seen by the package (section 4).
- **New refusal, `PAYMENT_REQUIRED_AFTER_REDIRECT`** (`X402BlockedError.reasonCode`): a `402` that came back through a redirect is not paid. The call is refused before the Oracle is asked and before anything is signed. Call the address that asks for payment itself. A redirect is seen as far as the answer shows it: the answer is marked `redirected`, or it names an address (`url`) that is not the address that was called. So a `rawFetch` of your own, or a global `fetch` that was replaced, that sends the request to another address and hands back an answer that names that address (a proxy that rewrites the address, for example) gets every `402` refused; what a `rawFetch` of your own can hide is in section 3b. In TypeScript, `X402BlockReasonCode` has one more member: a `switch` that lists every member needs the new case.
- **A `FOUNDRY_BASE_URL` that answers with a redirect.** With HTTP 307 or 308, `v0.4.7` let the host it pointed to answer the tool list and the unpaid request of a tool call. `v0.4.8` does not follow it: a call of a Foundry tool answers `Foundry answered with a redirect (HTTP 307, to <host>), which the bridge does not follow. Check FOUNDRY_BASE_URL: it has to be the address that answers itself. Nothing was signed.`, `tools/list` holds the two local tools only, and `foundry_wallet_status` gives the reason as `foundryToolsNotice` until a later `tools/list` is answered by Foundry itself. When the request for the Oracle's public keys is answered with a redirect, a verdict of the Oracle is not accepted either (`Failed to fetch Foundry JWKS (307)`). Set `FOUNDRY_BASE_URL` to the address that answers itself.
- **An undecided record left at such an address.**
  - **Who this is for.** A paid Foundry tool call that was signed while `FOUNDRY_BASE_URL` answered the signed request with a redirect left an undecided record in the WAL. That happened (a) with `v0.4.7`, when the address answered with a redirect (HTTP 307 or 308, and HTTP 301, 302 or 303 as well: the table above); (b) with the versions after `v0.4.2` up to `v0.4.6`, in the same way (read in the code, not run; the first of these keeps a WAL only when `FOUNDRY_WAL_PATH` is set); and (c) with `v0.4.8` too, when the address answered the unpaid request itself and answered only the signed request with a redirect (seen in local runs; the earlier versions leave the record then as well: read in the code).
  - **What to do.**
    1. Set `FOUNDRY_BASE_URL` to the address that answers itself. When that is not the default address, write it in small letters, without `:443`, and with no dot after the host (section 3b, "`FOUNDRY_BASE_URL` and the Oracle's verdicts").
    2. Know what the bridge does by itself with such a record. **Corrected to the same URL** (the same letters, or another spelling that section 3b lists as the same URL): the same call is refused while that record is undecided, and each time it is sent the bridge asks Base about that record (read in the code). If Base shows that the payment was made, which it can show before the authorization has run out, the call is refused, and so is every same call that starts within 120 seconds after that was found; the same call that starts later is signed again, as a new call (section 3b). That the payment was not made, Base can show only after the authorization has run out (up to 10 minutes) and 6 seconds more have passed by its clock; a same call that is sent after that, and whose check shows it, is signed. What follows the answer of Base: read in the code, not run for a record left after a redirect. A record that a version before `v0.4.5` wrote does not stop the same call, at the same URL either: `v0.4.8` finds the records of a call by a digest, and those versions made the digest from the whole body of the request (read in the code, not run). `reconcile: true` lists such a record as it lists any other (read in the code), so steps 3 to 5 are the same for it. **Corrected to another URL** (`https` for `http`, another host name, another port): that record does not stop the call. The same call at the corrected address is signed (seen with each of the three), also after `foundry_wallet_status` has shown that record as settled (run with another port only). That record's signed request went to the address that was set before; the call at the corrected address does not change that record: an undecided record stays undecided, and a record already shown as settled stays settled (the second: run with another port only).
    3. So, in both cases, before you send that call at the corrected address, run `foundry_wallet_status` with `reconcile: true` through a bridge at the corrected address: it asks Base about that record too and shows it under its old address (`targetUrl`). Write down the `attemptId`, the `targetUrl`, the `status` and the `safeToRetry` of every record in every answer it gives, not only in the first one: a record that was `PENDING_WINDOW` can have another `status` in a later answer. A record is listed only while it is undecided: after it was shown as `SETTLED`, or as `CONFIRMED_NOT_SETTLED` with `safeToRetry: true`, a later `reconcile: true` does not list it again (seen after `SETTLED`; read in the code), so an answer that lists no record does not show that the earlier call was not paid. If you have run `reconcile: true` since the upgrade already ("From `v0.4.0` through `v0.4.7`" above), the answers it gave then count too: a record that was decided then is not listed any more.
    4. **Decide with all the answers you wrote down.** A call is in doubt when it may have been signed and you did not get what it pays for: no answer came, or an error, a redirect or another answer that is not HTTP 2xx. If two or more calls to one address are in doubt, or if two or more records name that address, now or in an earlier answer, step 5 comes before this step. Otherwise go by the latest answer that shows the record. `CONFIRMED_NOT_SETTLED` with `safeToRetry: true` (its authorization ran out unused): send the call; if a payment can be missing from the WAL ("From `v0.4.0` through `v0.4.7`" above, step 4), look at your wallet first, as it says there. `SETTLED`: do not send the call: that payment was made, and the same call, also at a corrected address, would be a second payment. `PENDING_WINDOW`: do not send the call yet: wait until the record's authorization has run out (up to 10 minutes) and 6 seconds more have passed by the clock of Base, and ask again. `CONFIRMED_NOT_SETTLED` with `safeToRetry: false` (another process changed that record during the check: read in the code): do not send the call; ask again, and go by the new answer if it lists that record. Any other `status`: do not send the call; steps 4 and 7 of "Steps before your next paid call" say what to do then. If no answer that you have decides it (the record is not listed any more, and no answer you wrote down shows it as `SETTLED`, or as `CONFIRMED_NOT_SETTLED` with `safeToRetry: true`), do not send the call either: look at your wallet's USDC transfers on Base, and if you cannot tell, treat the call as paid, as step 6 there says of a call you are unsure about.
    5. **Two or more calls in doubt, or two or more records, at one address.** Count the calls in doubt, not only the records that are listed now: a record that was decided in an earlier answer is not listed any more. A call that was sent twice counts as two, but do not count a time when it was refused before it was signed (for example with an error that says `Blocked duplicate`). If that error says that the earlier payment settled, that call was paid: do not send it. No answer tells which record belongs to which call: every paid Foundry tool call is recorded under the same `targetUrl` (`FOUNDRY_BASE_URL` followed by `/mcp`), a call to any other URL is recorded under that URL whatever its body was, and neither the answer nor the record holds the name of the tool, its arguments or the body (read in the code). So, unless you can tell them apart:
       - While any of these records is undecided (its latest answer is neither `SETTLED` nor `CONFIRMED_NOT_SETTLED` with `safeToRetry: true`), send none of these calls. Ask again, as step 4 says for that `status`.
       - Send them only when you have seen `CONFIRMED_NOT_SETTLED` with `safeToRetry: true` for every one of these records, and there are at least as many records as calls (if a payment can be missing from the WAL, look at your wallet first here too).
       - Treat all of these calls as paid, and send none of them, if one of the records is or was shown as `SETTLED` (step 5 of "Steps before your next paid call" says the same), if there are more calls than records in the answers you wrote down, or if you do not know how many calls there were.
  - **What was run, and what was only read.** What is said of such a record above was run with records left after HTTP 307. In local runs with a fake Foundry and a fake chain (six cases, authorizations of 30 seconds), `foundry_wallet_status` with `reconcile: true` showed `SETTLED` where the payment had been made; where it had not, `PENDING_WINDOW` when asked 29 to 30 seconds before the authorization ran out and `CONFIRMED_NOT_SETTLED` when asked 8 to 9 seconds after; after `SETTLED` or `CONFIRMED_NOT_SETTLED` the record was no longer undecided. Between the end of an authorization and 8 seconds after it, nothing was asked (the 6 seconds are read in the code). `v0.4.7` had left the record in two of the six cases (another port). In the other four `v0.4.8` had left it: for these the fake Foundry at the old address answered the unpaid request itself and answered only the signed one with a redirect. The call after a `SETTLED` answer was run with another port only. With the same URL, what was run is the refusal while the record is undecided; what follows the check there was read in the code. The versions before `v0.4.7` were not run.
- Do not go back to `v0.4.7`: it does what the table above says. Do not go back to `v0.4.6` on a WAL that `v0.4.7` or `v0.4.8` used: a WAL where a writer died while sealing a cut-short line can hold a line that `v0.4.6` calls damaged.
- Node.js **20.16+ or 22.3+** is recommended (`process.getBuiltinModule`). On older versions a paid call is refused with `WAL_LOCK_BUSY`, and nothing is signed for it, when it starts in the same tick as its store was created, or when it uses one WAL from inside the payment lock of another WAL. Start paid calls after the store is created, or upgrade Node.js.
- On Node.js 26, use **26.15.1 or later**. Earlier 26.x releases have a critical flaw in `JSON.parse` (CVE-2026-143945) that malformed JSON can trigger, and this package parses answers from payees, RPC nodes and the Foundry Oracle with it, often in the process that holds your wallet key. Node.js 22 and 24 are not affected.
- **Only the two built-in stores are taken as `attemptStore`:** an `InMemoryPaymentAttemptStore` or a `FileWriteAheadPaymentStore`, as this package makes them. Anything else is a store of your own: an object of your own, a subclass, an object around a built-in store, a built-in store with a function replaced or added (directly, or as a `Proxy` shows it), a store made by another copy of this package. A store of your own is refused when the fetch or the bridge is made: `createSafeX402Fetch`, `wrapFetchWithSafeX402` and `new FoundryLocalMcpBridge` throw `X402AttemptStoreError` (`code: "ATTEMPT_STORE_NOT_BUILT_IN"`) before anything is asked, signed or recorded. The store is looked at once, then: a store you change afterwards is not looked at again. **This is a breaking change for custom stores.** To go on using one, pass `allowCustomAttemptStore: true`; the store must have `listUnresolved` and `findRecentReconciledSettled`, or it is refused all the same: with the same error and the same `code`; which function is missing is in the `message` only. (In TypeScript, `PaymentAttemptStore` now requires both.) What section 3b promises is not promised for such a store. If your store is an object around a `FileWriteAheadPaymentStore`, pass `walView` straight through, with no wait before the read (`walView: () => inner.walView()`); even then, nothing is promised for calls that overlap. `attemptStore: false` and passing no store work as before. From `v0.4.8`, `attemptStore: null` is taken as leaving `attemptStore` out, not as `false`: `createSafeX402Fetch` and `new FoundryLocalMcpBridge` then use their default store (`wrapFetchWithSafeX402` has none). So without a `paymentAdapter`, `createSafeX402Fetch` throws `attemptStore requires paymentAdapter` at the call of `createSafeX402Fetch(...)` itself, before any request is sent, as it does when `attemptStore` is left out (with `null`, `v0.4.7` made a fetch that kept no record); write `false` for that fetch. (`foundry-x402 mcp` on the command line takes no store, only `FOUNDRY_WAL_PATH`.)

**Refusals (`WalLockError.code`; each is thrown before anything is signed, except `WAL_LOCK_LOST`, after which nothing more is written or sent)**

| Code | What happened | What to do |
| --- | --- | --- |
| `WAL_LOCK_BUSY` | Another process held the lock past the wait, or the WAL could not be read when the call started. | If this exact call may also have been sent by another process, check whether it was paid before calling it again; otherwise, try again. If the read failed with `EROFS` or `ENOSPC`, calling again will not help until the disk or the WAL's permissions are fixed. `EACCES` / `EPERM` may pass (on Windows an antivirus or another process can hold the file for a moment); if it keeps failing, check the WAL's permissions. The OS error is in `err.cause` and in the diagnostic `wal_arrival_read_failed`. If it does not end although every foundry-x402 process that uses the WAL is stopped, see "Lock recovery" below. |
| `WAL_UNREADABLE` | Either a damaged WAL line (`Corrupted WAL entry at line N`), or a failure to read or write the WAL during payment verification (no line number in the message). | With a line number: see "A damaged WAL line" below. When no line number is given, there is no damaged line to remove: inspect `err.cause`, fix the disk or permission error, and if this call may also have been sent elsewhere, treat it as paid: do not send it again. |
| `WAL_ORPHAN_PAUSE` | The WAL contains a `patch` record whose matching `insert` record is missing (for example, right after a person removed a damaged `insert` line). | Paid calls pause and refuse until `validBefore` + 6 seconds (or 11 minutes from the patch's `updatedAtUtc` when `validBefore` is null or missing) has passed; wait past that window, and treat the call of the removed line as paid: do not send it again (see "A damaged WAL line"). |
| `WAL_LOCK_REENTRANT` | This process started a paid call from inside the payment step of another paid call on the same WAL, or of the same request (for example from a payment adapter). | Do not trigger a paid call on the same WAL, or the same request, from inside a custom store, payment adapter, signer, or fetch hook. |
| `WAL_COMPACTED_WHILE_WAITING` | The WAL was compacted more than once while this call waited, so whether another process paid the same call meanwhile is not known. | Check whether another process already paid this call before calling again, and do not call another endpoint instead. |
| `WAL_LOCK_HOLDER_UNVERIFIABLE` | The lock is held by a process this process cannot check (another machine, container, PID or time namespace, WSL; on Windows also a process of this computer, when the computer's clock was set by more than 2 seconds after that process took the lock), for example one that died holding it. On Windows also, from `v0.4.8`: a process with the process ID of a holder of this lock is running, but the pipe that holder listens on was not found at any moment of the wait. "A holder" is the last one, or the one before it if that one never released the lock. This is so when a holder died holding the lock and another process got its ID (also on the next call after the lock was taken over and released, if another process has that ID by then); when a worker thread was terminated while it held the lock, until its process ends (`v0.4.7` took that lock at once); and a holder that is alive can look like this too. | See "Lock recovery" below. In the Windows case the refusal usually ends by itself: once the holder releases the lock, or once no process has that ID any more. When it does not (for example because a holder died while it held the lock and this computer's clock was changed by more than 2 seconds after that holder took it), a person follows "Lock recovery". |
| `WAL_LOCK_LOST` | The lock or the WAL file was taken away while the call held the lock (for example someone removed `<WAL>.lock.d/`, or replaced the WAL file, while a process was running). | Check whether the call was paid (`foundry_wallet_status` with `reconcile: true`) before calling it again. |
| `WAL_LOCK_HARD_LINKED` | The WAL file has more than one hard link (each path would get its own lock). | Use one path, with one link. |
| `WAL_LOCK_RELEASE_STUCK` | This process could not release its lock. | Restart this process. |
| `WAL_LOCK_DIR_UNWRITABLE` | The lock folder cannot be written. | Make the folder next to the WAL writable. |
| `WAL_STORE_WITHOUT_VIEW` | A store of your own, let through with `allowCustomAttemptStore: true`, has `withPaymentLock` but no `walView`. The built-in stores never cause this. | Use a built-in store. A store of your own that has `withPaymentLock` needs `walView` too; having it ends this refusal, but does not bring what section 3b promises. |

**Lock recovery** (`WAL_LOCK_HOLDER_UNVERIFIABLE`, a `WAL_LOCK_BUSY` that does not end although every foundry-x402 process that uses this WAL is stopped, or a machine that lost power while holding the lock): a person, never an agent, confirms that every foundry-x402 process that uses this WAL is stopped, also on any other machine or container that was pointed at it (a WAL is for one machine; sharing one between machines or containers is not supported, see section 3b), and then removes the folder `<WAL>.lock.d`. Removing it while a holder is still running makes that holder stop with `WAL_LOCK_LOST`.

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
- `failoverOnUnknownOutcome: true` (off by default): after a signed payment whose outcome is unknown at one URL, the failover goes on and pays the next URL, so one task can be paid for twice. It still stops at a URL whose payment is known to have settled. Leave it off for anything you would not buy twice.
- **Changed from `v0.4.6`:** when the Oracle's own call fails after its fee was signed (for example a 500), the failover goes on to the next URL (`v0.4.6` stopped). One task can therefore pay two different URLs: process A's Oracle check of URL 1 fails and A pays URL 2, while process B, whose own Oracle check of URL 1 went through, pays URL 1 (at the same moment, or later). Each URL is still paid at most once for the same call, as section 3b says.
- When the Oracle check was blocked by another Oracle payment for the same URL (also one made for a call with a different body), `haltFailover` is `true` and the failover stops at that URL. This is so when the other payment is still undecided, when it settled while this call was waiting for it, and when it was found settled on Base within the last 120 seconds. While the other payment stays undecided, later calls stop there too, until it is reconciled (`foundry_wallet_status` with `reconcile: true`); once it has settled by its own answer, a call made after that goes on. `safe_x402_request` then adds `retryAdvice`: check the payment state before calling again right away.
- The Oracle's fee can be paid more than once for one target: once per failover candidate it checks, and again by another call that pays it after an earlier Oracle check of the same target settled, also when the two calls run at the same time (the verdict is not shared between processes). The target itself is paid at most once for the same call, as section 3b says. A call that is already to be refused when it starts (section 3b) is refused before the Oracle's fee is paid. A call that comes to be refused later has paid the fee by then: for example when the same call was paid by another process during the Oracle's check, or when the `maxUsd`, the per-call cap or the session budget of `safe_x402_request` covers the target but not the Oracle's fee and the target together.

## 3b. What Is Paid at Most Once, and What Is Not (`v0.4.8`)

"The same call" means the same method, the same normalized URL and the same body text. Headers are not compared. Two JSON bodies with the same keys in another order are two calls, except for Foundry's own paid MCP tools, where the order of the arguments' keys does not matter. To buy the same thing twice at the same time on purpose, add a value to the URL's query (for example `&n=2`); this cannot be done for the URLs that `fetchWithSafeFailover` finds itself from `need`. A different body also makes it another call, but while the first call's Oracle fee is still undecided the second is refused: the Oracle's check is per URL, not per body.

**Which spellings of `FOUNDRY_BASE_URL` are one URL.** For Foundry's own paid MCP tools the URL is `FOUNDRY_BASE_URL` followed by `/mcp`. From `v0.4.8` a client recognizes an earlier payment of the same call under any spelling in the first column. Write it the same way in every client that shares a WAL file.

| The same URL | A different URL (a call through each is paid) |
| --- | --- |
| capital letters in the scheme or the host | capital letters in the path |
| the default port written out (`:443`; `:80` with `http`) | another port; `http` instead of `https` |
| dots after the host | a letter of the path written as `%xx` (`/%62ase` for `/base`, `%7E` for `~`), or the two hex digits of a `%xx` in the other case |
| slashes at the end | `//` inside the path; a line break after a slash at the end |
| a space, a tab or a line break before it; a tab or a line break after it | another name or address for the same server (`localhost` and `127.0.0.1`; an IPv4 address and `[::ffff:…]`) |
| a letter of the host written as `%xx` | |

A space after it is not read as a URL: Foundry's tools answer with an error and nothing is signed.

**`FOUNDRY_BASE_URL` and the Oracle's verdicts.** The check of a verdict does not take the spellings above as one URL. When the Foundry address (`FOUNDRY_BASE_URL` for `foundry-x402 mcp`, `foundryOrigin` for the SDK) is not the default, write it in small letters, without `:443`, and with no dot after the host (a port other than 443 is written). A verdict names the URL of the keys that signed it, and the check takes that URL only when it is, letter for letter, one of these followed by `/.well-known/jwks.json`: the default Foundry URL, `FOUNDRY_BASE_URL`, or an entry of `FOUNDRY_TRUSTED_ORIGINS` (slashes at the end of each are not counted). Written another way, the verdict is refused (`ORACLE_SIGNATURE_INVALID`) after the Oracle's fee for it was paid, and the payment it was asked about is not signed. The refusal is not remembered: the next such call pays the Oracle's fee again (seen with a fake Oracle and `createSafeX402Fetch`: two calls, two fees, for each of the three spellings that were run, which are capital letters in the host, `:443` written out, and a dot after the host; any other spelling that is not, letter for letter, the one the verdict names goes through the same comparison and was not run (read in the code); the bridge hands `FOUNDRY_BASE_URL` to it as `foundryOrigin` (read in the code) and was not run for this).

**What `v0.4.8` promises**

With one of the two built-in stores (`FileWriteAheadPaymentStore`, also between processes on one machine that share one WAL file on that machine's own disk; `InMemoryPaymentAttemptStore`, within one reused fetch, made by `createSafeX402Fetch` or by `wrapFetchWithSafeX402` given the store and a `paymentAdapter`, or within one MCP bridge): **a call that starts before an earlier payment of the same call was recorded as settled does not pay the URL a second time.** It is signed again only after Base shows that the earlier authorization ran out unused.

- **When a payment is recorded as settled:** the SDK used directly records it when the headers of a 2xx answer arrive. `safe_x402_request` and Foundry's paid MCP tools record it when they have read the answer: all of it, or as much as the tool can hand over (see the size limit below).
- **A same call that starts after that is a new call, and it is paid.** This is so also in the few milliseconds between that record and the moment the first call returns to its caller, and, with the SDK used directly, while the body of the first answer is still being read.
- **`safe_x402_request` and Foundry's paid MCP tools:** until an earlier payment of the same call is recorded as settled, the call is not signed again without a check. The check looks on Base. If the payment settled, the call is refused, and so is every same call that starts within 120 seconds after that was found; the earlier answer coming in late does not end this wait.
- **Redirects:** a request signed through `paymentAdapter` is never sent on to a redirect target by itself, and from `v0.4.8` a `paidFetch` given to `wrapFetchWithSafeX402` is asked for the same (what the package cannot see of a `paidFetch`: section 4). A `402` that came back through a redirect is not paid (`PAYMENT_REQUIRED_AFTER_REDIRECT`, section 3a). From `v0.4.8`, four requests of the package's own to Foundry that carry no payment do not follow a redirect either: the bridge's `tools/list`, the first request of its `tools/call`, the delivery report, and the request for the Oracle's public keys.

**What the promise does not cover**

- **The Oracle's fee.** When calls of the same target overlap, the Foundry Oracle's fee ($0.005) can be paid by each of them (section 3a). The promise above is about the target.
- **A store of your own** (let through with `allowCustomAttemptStore: true`, section 3a). Nothing above is promised for it. In local tests the URL was paid twice for the same call with: a store that had no `listUnresolved` (such a store is now refused when the fetch or the bridge is made); a store whose reads did not yet show a write that had already ended; an object around `FileWriteAheadPaymentStore` whose `walView` waited before it read, also between two processes; and, in the MCP bridge, a store that had no `findRecentReconciledSettled`, so that the 120-second wait was not kept (now refused when the fetch or the bridge is made). The check when the fetch or the bridge is made sees whether these two functions are there, not what they return or when. A store of your own must also keep a `RECONCILED_SETTLED` record's state and time when `SETTLED_CONFIRMED` is written later, as the two built-in stores do; if it does not, the 120-second wait can end early.
- **A record shared between machines or containers.** `v0.4.8` has no built-in store for that. Do not put a `FileWriteAheadPaymentStore` file on a network file system (NFS, SMB and the like) to share it: its lock is made for one machine. The lock refuses in many such cases (`WAL_LOCK_HOLDER_UNVERIFIABLE`), but do not rely on it: on Windows, containers made from one image on one host, or virtual machines cloned from one image, can look like one machine to it (not verified: no such setup was run). To stay within the promise, send the payments through one process, or several that share one WAL file, on one machine; or give each container its own wallet and its own limits, knowing that containers do not see each other's payments, so the same call sent to two of them is paid by both. A store of your own on Redis or a database, let through with the flag, is promised nothing; the ways such a store is known to fail are in the item above. If you need a record shared between machines, tell us in a GitHub issue.
- **One `InMemoryPaymentAttemptStore` given to two bridges.** Nothing above is promised for this shape: the promise for that store is within one bridge or one reused fetch. What was run with two bridges on one such store: a call whose answer was lost through one is not signed again through the other, also under another spelling of `FOUNDRY_BASE_URL`, while the store still holds the record (a record of a payment found on chain is kept for `retainSettledMs`, 10 minutes by default). From reading the code, not from a run: the same call can be signed by both bridges when both are called at the same time (each bridge has its own queue), or once the store has dropped that record (a `retainSettledMs` under `settledRetryCooldownMs`, 120 seconds by default, drops it before the wait after such a payment ends).
- **A record that a version before `v0.4.6` wrote.** `v0.4.8` finds the records of a call by a digest, and those versions made it in another way. For Foundry's paid MCP tools, a record written before `v0.4.5` never matches the same call; for any other call, a record written before `v0.4.6` may not match it, depending on how the address was written and on the kind of body. A call whose record does not match is signed as if there were no record (all of this: read in the code, not run). Before your next paid call, do what section 3a, Upgrading, "From `v0.4.0` through `v0.4.7`", says.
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
- **A `rawFetch` of your own that follows redirects itself.** The refusal `PAYMENT_REQUIRED_AFTER_REDIRECT` (section 3a) needs an answer that shows the redirect. An answer with neither `redirected` nor `url` shows nothing: the `402` is taken for the address that was called, as in `v0.4.7`. An answer that names its address (`url`) without being marked `redirected` shows the redirect only when that address is not the address that was called: the `402` is paid when a chain of redirects ends at the address that was called, when the two addresses differ only by a fragment (`#…`), or when `url` is not a whole address (a path alone, for example). With such a fetch, an address called with a user name and password in it is refused although nothing redirected, when `url` leaves them out. How `redirected` and `url` come out on runtimes other than Node.js (browsers, Deno, Bun, Cloudflare Workers, React Native) is not verified.
- **The two requests that `fetchWithSafeFailover` makes to Foundry by itself** when it is given `need` (`POST /v1/x402/route-plan`, `POST /v1/x402/recommend`) go through the `safeFetch` it was given and carry no redirect mode of their own, in `v0.4.8` as in `v0.4.7` (read in the code), so they follow a redirect. When the Foundry address (`foundryOrigin`) answered one of them with HTTP 307 or 308, the request reached the host the redirect pointed to, with the text of `need` in its body; with HTTP 302 (run with `route-plan` only), that host got a `GET` without the body. With `v0.4.8`, which is what was run, no payment header reached that host and nothing was signed: its `402` was refused with `PAYMENT_REQUIRED_AFTER_REDIRECT`, and its `200` that carried no signature was refused too (`signature … verification failed`). `redirect: "manual"` in `requestInit` did not change this (it is given to the candidates only: read in the code); with a `rawFetch` of the caller's own that asks for `redirect: "manual"`, given to `createSafeX402Fetch`, nothing reached that host (`Foundry /v1/x402/route-plan failed with HTTP 307`). Seen in one local run of 15 cases with `v0.4.8`, with a fake Foundry on `127.0.0.1`, a fake other host on `127.0.0.2`, and the same `foundryOrigin` given to `createSafeX402Fetch` and to `fetchWithSafeFailover`; HTTP 301 and 303, and an answer of that host signed with keys of its own, were not run. `v0.4.7` was not run for these two requests: it has no such refusal, so there a payment for the `402` of that host can be signed, as the row "A `402` that came back through a redirect" of the table in section 3a says (read in the code). Set `foundryOrigin` to the address that answers itself.
- **A message of more than 4 MiB to `foundry-x402 mcp`** (one tool call with its arguments) is answered with `Input frame exceeds 4 MiB limit`, and after it the bridge can stop answering: calls that arrive later get no answer. Restart the bridge when that happens. Nothing is signed for such a message, and a paid call whose signed request had been sent before the message came is still answered. `v0.4.7` does the same (each seen in one local run with a fake Foundry).
- **A stream given as the body beside a `Request` object** (`safe(new Request(url, { method: "POST" }), { method: "POST", body: stream, duplex: "half" })`, run with the fetch that `wrapFetchWithSafeX402` returns) is refused by Node.js with a `TypeError` that names `duplex`, before anything is sent, so nothing is signed, as in `v0.4.7`. A stream inside the `Request` object, or beside a URL, is read into bytes and sent.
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

Fetch an Ed25519-signed execution plan (`POST /v1/x402/route-plan`, `$0.015`; `$0` if 0 matches) where Foundry probes top candidates in parallel to quarantine dead/bait-and-switch endpoints upfront, pre-seeding your local verdict cache so `primary` + `fallback` calls incur **$0 extra oracle cost** (and halts fail-closed on `OUTCOME_UNKNOWN`; at a candidate URL, `failoverOnUnknownOutcome: true` makes it go on to the next URL instead: section 3a):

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
npx -y foundry-x402@0.4.8 new-wallet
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
