# Machine Utility Foundry (Phase 1)

Autonomous, deterministic, LLM-free verification & attestation APIs built for AI agents, monetized via **x402** (HTTP 402 USDC micropayments on Base) and optionally anchored on the **Internet Computer (ICP Caffeine)**.

## Endpoints

- `GET /` — Service metadata (JSON)
- `GET /health` — Health & configuration check
- `GET /.well-known/agent-tools.json` — Machine-readable tool catalog
- `POST /v1/validate/schema` — Deterministic JSON Schema (Draft 4/7/2019-09/2020-12) validator + compact LLM repair hints + SHA-256 digests (`$0.005`)
- `POST /v1/validate/cron` — Deterministic 5-field UTC Cron validator & exact next-occurrence calculator (`$0.002`)
- `POST /v1/validate/ledger` — Exact BigInt double-entry ledger balance verifier (`$0.005`)
- `POST /v1/allocate/proportional` — Exact BigInt Hamilton largest-remainder proportional allocator (`$0.005`)
- `POST /v1/attest/artifact` — Deterministic artifact verification + ICP on-chain attestation oracle (`$0.01`)

## Local Development & Verification

```powershell
# Typecheck
npm.cmd run typecheck

# Unit & HTTP tests
npm.cmd test

# Local dev server (copy .dev.vars.example -> .dev.vars first)
npm.cmd run dev
```

## Production Deploy (Cloudflare Workers Free Tier)

1. Authenticate Wrangler once:
   ```powershell
   npx.cmd wrangler login
   ```
2. Set your **public Base USDC receiving address** (`0x...`, NEVER a private key):
   ```powershell
   npx.cmd wrangler secret put EVM_PAY_TO
   ```
3. (Optional, after Step 2 ICP Caffeine publish) Connect your new Caffeine canister:
   ```powershell
   npx.cmd wrangler secret put ICP_ORACLE_BASE_URL
   npx.cmd wrangler secret put ICP_ORACLE_SHARED_SECRET
   ```
4. Deploy:
   ```powershell
   npm.cmd run deploy
   ```
