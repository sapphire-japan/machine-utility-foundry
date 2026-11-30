# Machine Utility Foundry — Apify Actor (v1.1.2 Hardened)

Zero-LLM deterministic x402 API discovery, counterparty trust, wash-trade detection, EVM preflight simulation, and contract regression tools for autonomous AI agents (lightweight 128 MB execution, Pay-Per-Event + Apify MCP compatible):

1. `recommend_x402_api` (`oracle-probe`): Neutral, wash-filtered x402 API recommender (`ZERO_SELF_PREFERENCE`) returning up to 5 verified multi-payer organic endpoints matching a plain-language task (`need`), with zero event charge when 0 endpoints match.
2. `x402_counterparty_probe` (`oracle-probe`): Probes an unknown x402 endpoint with strict SSRF + DNS-rebinding protection and 64 KB bounded stream inspection, verifying live HTTP 402 compliance, multi-chain Base Mainnet USDC contract authenticity, Bazaar bait-and-switch pricing, wash-trade popularity anomalies, and latency.
3. `evm_preflight_guard` (`preflight-audit`): Fail-closed Base Mainnet EVM preflight simulator (`eth_getCode` + `eth_call` with RPC failover) detecting unlimited ERC-20 `approve`/`increaseAllowance`, NFT `setApprovalForAll`, EIP-2612/Permit2 signature delegations, EIP-3009 cap overruns, opaque multicalls, and counterfeit USDC contracts.
4. `diff_breaking_openapi` (`preflight-audit`): Exhaustive memoized `$ref` and `allOf` OpenAPI 3.x breaking-change contract auditor.
