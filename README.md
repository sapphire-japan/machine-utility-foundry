# Machine Utility Foundry (v1.0.1 — Hardened Production)

Pre-settled, fail-closed, LLM-free safety gates, trust oracles, and stateful guardrails built exclusively for autonomous AI agents, monetized via **x402 v2** (Base Mainnet USDC `eip155:8453`) and backed by **Internet Computer (ICP)** orthogonal persistence.

## Production Endpoints

- `GET /` — Machine-readable service metadata
- `GET /health` — Health & configuration check
- `GET /.well-known/x402` — x402 v2 service manifest
- `GET /.well-known/mcp.json` — SEP-2127 MCP Server Card
- `POST /mcp` — Streamable HTTP MCP Hub & direct x402 paid execution bridge
- `GET /v1/verify/:receiptId` — Cached ICP on-chain attestation verification proxy
- `POST /v1/state/budget-guard` (`$0.015`) — Payer-isolated HMAC-keyed ICP shared budget cap & atomic nonce replay guard
- `POST /v1/oracle/x402-counterparty` (`$0.01`) — Live x402 counterparty liveness, 402 header, SSRF/DNS-rebinding-safe probe & official Base USDC audit
- `POST /v1/guard/evm-preflight` (`$0.02`) — Fail-closed Base Mainnet `eth_call` simulator & unlimited approve / Permit2 / EIP-3009 / counterfeit USDC guard
- `POST /v1/attest/artifact` (`$0.01`) — Payer-bound deterministic artifact verifier + IC Mainnet attestation proof
- `POST /v1/attest/bundle` (`$0.05`) — Atomic JSON Schema + Pre-Action Policy + BigInt Ledger compliance bundle + `rulesCommitmentSha256` on IC Mainnet
- `POST /v1/diff/breaking-openapi` (`$0.02`) — Memoized `$ref` & `allOf` OpenAPI 3.x breaking-change contract auditor (up to 2 MB)

## Verification & Sync

```powershell
# Sync Apify Actor modules & typecheck both Worker and Apify Actor
npm.cmd run typecheck

# Run full unit & adversarial red-team test suite
npm.cmd test

# Live pulse & paginated Base Mainnet USDC revenue audit
npm.cmd run pulse
```
