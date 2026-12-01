# Machine Utility Foundry (v1.2.0 — Hardened Autonomous Production)

Pre-settled, fail-closed, LLM-free safety gates, Ed25519-signed & ICP-anchored trust oracles, on-chain post-payment slashing, and stateful multi-agent guardrails built exclusively for autonomous AI agents, monetized via **x402 v2** (Base Mainnet USDC `eip155:8453`) and backed by **Internet Computer (ICP)** orthogonal persistence + **Cloudflare Edge KV / Cron**.

## Client Safety SDK & Claude/Cursor Auto-Paying MCP Bridge (`foundry-x402` on npm)

### For Claude Desktop / Cursor / Windsurf Users (Zero-Friction Auto-Pay)
Generate an isolated `$2` Base USDC micro-wallet (0 ETH gas required) and connect all 12 Foundry tools + universal `safe_x402_request` (safely pay & call **any** external x402 API):

```bash
npx -y foundry-x402 new-wallet
```

### For TypeScript / Node / Cloudflare Workers Agents
Wrap any x402-capable `fetch` (or pass a `0x...` key directly via `createBaseUsdcPaymentAdapter`) to automatically block `DO_NOT_PAY` honeypots, verify Ed25519 oracle verdicts offline via `/.well-known/jwks.json`, detect split-horizon bait-and-switch attacks, and submit signed post-payment `txHash` slashing proofs:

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

See [`packages/x402-safe-fetch/README.md`](./packages/x402-safe-fetch/README.md) for zero-extra-roundtrip `@x402/core` adapter and client-side failover usage.

## Production Endpoints

### Free Discovery, JWKS & On-Chain Slashing (Zero Auth / Zero Payment)
- `GET /` — Machine-readable service metadata
- `GET /health` — Health, Facilitator mode (`cdp` / `custom`), Polygon JPYC flag, ICP canister & `REPUTATION_KV` status
- `GET /.well-known/jwks.json` — Public Ed25519 JWKS for offline verification of signed oracle verdicts
- `GET /.well-known/x402` — x402 v2 service manifest (explicit USD & atomic token units + `foundry-x402` SDK pointer)
- `GET /.well-known/mcp.json` — SEP-2127 MCP Server Card
- `GET /openapi.json` — Validated OpenAPI 3.1.0 contract with complete `200` & `402` JSON Schemas
- `GET /llms.txt` — LLM-optimized capability index
- `GET /v1/oracle/reputation-stats` — Live x402 ecosystem reputation ledger stats, wash-trade & bait-and-switch anomaly counts, sample verified endpoints, & IC Mainnet anchor proof
- `GET /v1/x402/recommend-preview?need={task}` — Free availability & price-range preview of verified multi-payer x402 APIs before paying
- `POST /v1/oracle/delivery-feedback` — Free Base Mainnet `eth_getTransactionReceipt`-verified post-payment delivery & 402-honeypot slashing endpoint
- `GET /v1/verify/:receiptId` — Cached ICP on-chain attestation verification proxy

### Streamable HTTP MCP Hub (`2025-03-26` + `@x402/mcp`)
- `POST /mcp` — Exposes **4 free tools** (`get_x402_reputation_stats`, `preview_x402_recommendation`, `verify_icp_attestation_receipt`, `report_x402_delivery_outcome`) + **8 paid x402 tools** with full `outputSchema`, JSON-RPC batch support, browser CORS (`Mcp-Protocol-Version` / `Mcp-Session-Id`), official `@x402/mcp` `params._meta["x402/payment"]` & `_meta["x402/payment-response"]` settlement, and `PAYMENT-SIGNATURE` HTTP header bridging

### Pre-Settled x402 Paid Endpoints (`eip155:8453` Base USDC + optional `eip155:137` Polygon JPYC)
- `GET|POST /v1/x402/recommend` (`$0.005`) — Neutral, wash-filtered x402 API recommendation oracle (`neutralityPolicy: "ZERO_SELF_PREFERENCE"`, **zero charge (`200 OK`, `charged: false`) whenever 0 verified endpoints match**)
- `POST /v1/x402/route-plan` (`$0.015`) — Parallel-quarantined x402 failover route planner returning live-probed `primary` + `fallback` execution ticket with Ed25519 signatures & locked `paymentTerms` (**zero charge whenever 0 verified endpoints match**)
- `POST /v1/state/budget-guard` (`$0.005`) — Payer-isolated HMAC-keyed ICP shared budget cap & atomic nonce replay guard
- `POST /v1/oracle/x402-counterparty` (`$0.005`) — Live x402 counterparty liveness, 402 header, SSRF/DNS-rebinding-safe probe, official Base USDC check, wash-trade detection & ICP-anchored historical reputation score
- `POST /v1/guard/evm-preflight` (`$0.01`) — Fail-closed Base Mainnet `eth_call` simulator & unlimited approve / Permit2 / EIP-3009 / counterfeit USDC guard
- `POST /v1/attest/artifact` (`$0.005`) — Payer-bound deterministic artifact verifier + IC Mainnet attestation proof
- `POST /v1/attest/bundle` (`$0.015`) — Atomic JSON Schema + Pre-Action Policy + BigInt Ledger compliance bundle + `rulesCommitmentSha256` on IC Mainnet
- `POST /v1/diff/breaking-openapi` (`$0.01`) — Memoized `$ref` & `allOf` OpenAPI 3.x breaking-change contract auditor (up to 2 MB)

## Autonomous Edge Reputation Loop
Every 2 hours (`15 */2 * * *`), Cloudflare Workers natively crawls paginated slices of both **Coinbase CDP Bazaar** and **PayAI Bazaar**, updates time-series uptime/latency/bait-and-switch records in `REPUTATION_KV`, and anchors the canonical `snapshotSha256` onto the live IC Mainnet v2 Oracle Canister (zero Git repository bloat).

## Verification & Deployment

```powershell
# Sync Apify Actor modules & typecheck
npm.cmd run typecheck

# Run full unit & v1-v3 red-team regression suite
npm.cmd test

# Deploy Worker + Cron + REPUTATION_KV binding
npm.cmd run deploy

# Live pulse, OpenAPI/MCP compliance & paginated Base Mainnet USDC revenue audit
npm.cmd run pulse

# Isolated Micro-Canary Prober (dry-run target selection & live micro-settlement mystery shopper)
npm.cmd run canary:plan
npm.cmd run canary:new-wallet
npm.cmd run canary:run
```
