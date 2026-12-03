# Machine Utility Foundry (`foundry-x402`)

[![Machine Utility Foundry (x402 + ICP Trust & Safety Oracles) MCP on mcprush](https://mcprush.com/badge/machine-utility-foundry-x402-icp-trust-safety-mcp/score.svg)](https://mcprush.com/to/machine-utility-foundry-x402-icp-trust-safety-mcp?ref=badge)

**Safe Auto-Paying x402 Wallet & Counterparty Trust Oracle for Claude Desktop, Cursor, and Autonomous AI Agents.**

Autonomous agents and desktop AI clients face two blockers when consuming **x402** paid APIs on Base Mainnet (`eip155:8453` USDC):
1. **Desktop MCP clients cannot sign EIP-3009 payments natively.**
2. **External x402 catalogs contain wash-traded bots, price bait-and-switch endpoints, and post-payment `402` honeypots.**

`foundry-x402` solves both in one command: a local spend-capped Base USDC wallet bridge + pre-settlement Ed25519 trust screening + automatic on-chain slashing backed by **Internet Computer (ICP)** and **Cloudflare Edge KV**.

---

## 1. Quick Start: Claude Desktop / Cursor / Windsurf (Zero-ETH Gasless Auto-Pay)

Generate an isolated `$1–$3` Base Mainnet USDC micro-wallet (0 ETH gas required — EIP-3009 settlement is gas-sponsored) and print ready-to-paste `mcpServers` JSON:

```bash
npx -y foundry-x402 new-wallet
```

Gives your AI assistant:
- **`safe_x402_request`** — Safely call & pay **any external `https://` x402 API** with pre-settlement honeypot screening, split-horizon bait-and-switch defense, per-call/session USD caps, and automatic post-payment slashing.
- **`foundry_wallet_status`** — Live Base USDC balance and remaining session budget (`$0` free local check).
- **All Foundry Discovery & Failover Oracles** — Automatic `$0` zero-charge empty checks and seamless micro-USDC settlement when verified routes exist.

## 2. Quick Start: TypeScript / Node / Cloudflare Workers SDK

```bash
npm install foundry-x402
```

```ts
import {
  createBaseUsdcPaymentAdapter,
  createSafeX402Fetch,
  fetchWithSafeFailover,
} from "foundry-x402";

const safeFetch = createSafeX402Fetch({
  paymentAdapter: createBaseUsdcPaymentAdapter(process.env.EVM_PRIVATE_KEY!),
  maxAcceptableUsd: 0.05,
});

// 1-call parallel-quarantined failover across live-verified x402 providers:
const { response, selectedUrl } = await fetchWithSafeFailover({
  safeFetch,
  need: "weather forecast",
  maxPriceUsd: 0.01,
});
```

See [`packages/x402-safe-fetch/README.md`](./packages/x402-safe-fetch/README.md) for `@x402/core` zero-extra-roundtrip adapter options.

---

## 3. Core x402 Trust & Routing Oracles (Primary Wedge)

All oracle verdicts include offline-verifiable **Ed25519 signatures** (`/.well-known/jwks.json`) and **IC Mainnet ledger proofs**:

- `POST /v1/x402/route-plan` (`$0.015` — **`$0.00` if 0 matches**) — Parallel-quarantined x402 failover planner: live-probes top wash-filtered candidates in parallel and returns signed `primary` + `fallback` execution tickets with locked `paymentTerms`.
- `GET|POST /v1/x402/recommend` (`$0.005` — **`$0.00` if 0 matches**) — Neutral (`ZERO_SELF_PREFERENCE`), wash-filtered x402 API recommender with organic 30-day payer counts.
- `POST /v1/oracle/x402-counterparty` (`$0.005`) — Live 402 header, official Base USDC asset, SSRF/DNS-rebinding-safe liveness, bait-and-switch, and historical reputation score (`0–100`).

### Free Public Discovery & On-Chain Slashing Endpoints (`$0.00`)
- `GET /v1/x402/recommend-preview?need={task}` — Free match count, masked host hint, and price range preview before paying.
- `GET /v1/oracle/reputation-stats` — Live 2-hour autonomous Bazaar crawl stats, wash-trade counts, & IC Mainnet anchor receipt.
- `POST /v1/oracle/delivery-feedback` — Free EIP-191 payer-signed & Base Mainnet `eth_getTransactionReceipt`-verified post-payment slashing endpoint.
- `GET /v1/verify/:receiptId` · `GET /.well-known/jwks.json` · `GET /.well-known/x402` · `GET /openapi.json` · `POST /mcp`

### Secondary Deterministic Guardrails & Attestation Utilities
- `POST /v1/state/budget-guard` (`$0.005`) — Payer-isolated ICP shared multi-agent budget cap & atomic nonce replay guard.
- `POST /v1/guard/evm-preflight` (`$0.01`) — Fail-closed Base Mainnet `eth_call` simulator & unlimited approve / Permit2 / counterfeit USDC guard.
- `POST /v1/attest/artifact` (`$0.005`) & `POST /v1/attest/bundle` (`$0.015`) — Deterministic JSON Schema / Policy / BigInt Ledger audit anchored on IC Mainnet.
- `POST /v1/diff/breaking-openapi` (`$0.01`) — Deterministic `$ref` & `allOf` OpenAPI 3.x breaking-change auditor (up to 2 MB).

---

## 4. Operations & Verification

```powershell
npm.cmd run typecheck        # Sync Apify modules & typecheck Worker + SDK
npm.cmd test                 # Run full unit & Red-Team regression suite
npm.cmd run deploy           # Build SDK & deploy Cloudflare Worker + Cron + KV
npm.cmd run pulse            # Live OpenAPI, full 8-tool MCP, 402 & Base USDC audit
npm.cmd run bazaar:bootstrap # $0.07 self-settlement to index all 8 routes on Bazaar
npm.cmd run canary:run       # Execute isolated micro-USDC mystery-shopper sweep
```
