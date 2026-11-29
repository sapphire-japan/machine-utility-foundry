# Machine Utility Foundry — Apify Actor (v1.0.1 Hardened)

Zero-LLM deterministic safety, counterparty trust, and contract regression tools for autonomous AI agents (Pay-Per-Event + Apify MCP compatible):

1. `x402_counterparty_probe` (`oracle-probe`): Probes an unknown x402 endpoint with strict SSRF + DNS-rebinding protection and 64 KB bounded stream inspection, verifying live HTTP 402 compliance, multi-chain Base Mainnet USDC contract authenticity, Bazaar schema metadata, and latency.
2. `evm_preflight_guard` (`preflight-audit`): Fail-closed Base Mainnet EVM preflight simulator (`eth_getCode` + `eth_call` with RPC failover) detecting unlimited ERC-20 `approve`/`increaseAllowance`, NFT `setApprovalForAll`, EIP-2612/Permit2 signature delegations, EIP-3009 cap overruns, opaque multicalls, and counterfeit USDC contracts.
3. `diff_breaking_openapi` (`preflight-audit`): Exhaustive memoized `$ref` and `allOf` OpenAPI 3.x breaking-change contract auditor.
