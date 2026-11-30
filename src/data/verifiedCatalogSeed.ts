/**
 * Verified Organic Multi-Payer x402 Catalog Seed (v1.1.2).
 *
 * Deterministically distilled from 91,082 CDP Bazaar resources by filtering out:
 *  - Single-payer self-settled ghost listings (91.5% of Bazaar)
 *  - High-frequency single-wallet wash-trading bots
 *  - Stale one-shot Sybil batches
 *
 * Merged dynamically at runtime with live 2h Cloudflare KV 402 liveness & bait-and-switch probes.
 */

export interface VerifiedCatalogEntry {
  url: string;
  origin: string;
  host: string;
  method: "GET" | "POST";
  network: string;
  payTo: string;
  priceUsd: number;
  description: string;
  tags: string[];
  settledCalls30d: number;
  uniquePayers30d: number;
  lastCalledAtUtc: string | null;
}

export const VERIFIED_CATALOG_SEED: readonly VerifiedCatalogEntry[] = [
  {
    "url": "https://keyring-agent.blockchhub.link/api/send-token",
    "origin": "https://keyring-agent.blockchhub.link",
    "host": "keyring-agent.blockchhub.link",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x17cd53C04D707eF0Dd615EF56c633f02915a7905",
    "priceUsd": 0.05,
    "description": "Pay the send-token execution fee (ERC-20 transfer)",
    "tags": [],
    "settledCalls30d": 12556,
    "uniquePayers30d": 8499,
    "lastCalledAtUtc": "2026-11-30T00:04:43.498Z"
  },
  {
    "url": "https://keyring-agent.blockchhub.link/api/send-native",
    "origin": "https://keyring-agent.blockchhub.link",
    "host": "keyring-agent.blockchhub.link",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x17cd53C04D707eF0Dd615EF56c633f02915a7905",
    "priceUsd": 0.05,
    "description": "Pay the send-native execution fee (native coin transfer)",
    "tags": [],
    "settledCalls30d": 12418,
    "uniquePayers30d": 8354,
    "lastCalledAtUtc": "2026-11-30T00:04:25.789Z"
  },
  {
    "url": "https://x402.tbs-digital.com/weather/current",
    "origin": "https://x402.tbs-digital.com",
    "host": "x402.tbs-digital.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xd6fCE15298Fc9D60f867d9455D497177Da9BFB0a",
    "priceUsd": 0.002,
    "description": "Weather forecast by city name or coordinates: current temperature, feels-like, conditions, humidity, wind and gusts, pressure, UV, precipitation, plus 24-hour hourly and 7-day dail",
    "tags": [
      "weather",
      "forecast",
      "current-conditions",
      "air-quality",
      "alerts"
    ],
    "settledCalls30d": 1494,
    "uniquePayers30d": 386,
    "lastCalledAtUtc": "2026-11-30T00:00:13.93Z"
  },
  {
    "url": "https://api.onesource.io/api/chain/erc20-balance",
    "origin": "https://api.onesource.io",
    "host": "api.onesource.io",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x52E29e0d2Aa49bfBfC548C0A9F2196F4aa51f3ea",
    "priceUsd": 0.003,
    "description": "ERC20 token balance for any Ethereum wallet - USDC, USDT, DAI, or any token - via balanceOf (eth_call) on OneSource live Ethereum RPC",
    "tags": [],
    "settledCalls30d": 474,
    "uniquePayers30d": 448,
    "lastCalledAtUtc": "2026-11-29T21:03:34.659Z"
  },
  {
    "url": "https://api.onesource.io/api/chain/block-number",
    "origin": "https://api.onesource.io",
    "host": "api.onesource.io",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x52E29e0d2Aa49bfBfC548C0A9F2196F4aa51f3ea",
    "priceUsd": 0.001,
    "description": "Latest Ethereum block height - current chain tip via eth_blockNumber",
    "tags": [],
    "settledCalls30d": 493,
    "uniquePayers30d": 398,
    "lastCalledAtUtc": "2026-11-30T00:00:02.735Z"
  },
  {
    "url": "https://api.onesource.io/api/chain/live-balance",
    "origin": "https://api.onesource.io",
    "host": "api.onesource.io",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x52E29e0d2Aa49bfBfC548C0A9F2196F4aa51f3ea",
    "priceUsd": 0.003,
    "description": "Live wallet balance - native ETH plus up to 20 caller-supplied ERC20 tokens in one bounded RPC batch",
    "tags": [],
    "settledCalls30d": 373,
    "uniquePayers30d": 367,
    "lastCalledAtUtc": "2026-11-23T15:23:02.454Z"
  },
  {
    "url": "https://win.oneshotagent.com/v1/tools/search",
    "origin": "https://win.oneshotagent.com",
    "host": "win.oneshotagent.com",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x9fb365E4E9385E2a39FeBAd70368267e6f571d9A",
    "priceUsd": 0.001,
    "description": "Web search returning URLs, titles, and descriptions",
    "tags": [
      "web search",
      "search the web",
      "look up online",
      "find links",
      "search results"
    ],
    "settledCalls30d": 3310,
    "uniquePayers30d": 79,
    "lastCalledAtUtc": "2026-11-30T00:02:29.192Z"
  },
  {
    "url": "https://agent-data-tools.revmesh2074.workers.dev/weather/forecast",
    "origin": "https://agent-data-tools.revmesh2074.workers.dev",
    "host": "agent-data-tools.revmesh2074.workers.dev",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x6293ded2684F1A76E26bEcef87c137D691Fbf800",
    "priceUsd": 0.002,
    "description": "Weather forecast by city name or coordinates: current temperature, conditions, precipitation, wind, humidity, cloud cover and pressure, plus an hourly forecast up to 48 hours ahead",
    "tags": [
      "weather-forecast",
      "weather",
      "forecast",
      "city-weather",
      "temperature"
    ],
    "settledCalls30d": 425,
    "uniquePayers30d": 115,
    "lastCalledAtUtc": "2026-11-30T00:01:18.64Z"
  },
  {
    "url": "https://api.onesource.io/deepstate/v1/book/:book",
    "origin": "https://api.onesource.io",
    "host": "api.onesource.io",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x52E29e0d2Aa49bfBfC548C0A9F2196F4aa51f3ea",
    "priceUsd": 0.005,
    "description": "Deepstate, the on-chain order-book exchange on Robinhood Chain. Order-book snapshot for a market, bids descending and asks ascending, with live resting size per level.",
    "tags": [],
    "settledCalls30d": 433,
    "uniquePayers30d": 257,
    "lastCalledAtUtc": "2026-11-13T04:05:14.523Z"
  },
  {
    "url": "https://api.loyalspark.online/x402-gateway/recipient-mcp-tools/prepare_loyalty_token_transfer",
    "origin": "https://api.loyalspark.online",
    "host": "api.loyalspark.online",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x40a8CdD6a10EC1a8cB3dFb2834675e7a2CF4ad8b",
    "priceUsd": 0.005,
    "description": "Build B20/ERC-20 transfer calldata for the holder wallet to send loyalty tokens to any address (submit tx locally). Loyal Spark: loyalty points, rewards & vouchers API on Base (RES",
    "tags": [],
    "settledCalls30d": 1041,
    "uniquePayers30d": 70,
    "lastCalledAtUtc": "2026-11-30T00:04:41.154Z"
  },
  {
    "url": "https://blockrun.ai/api/v1/pm/polymarket/markets",
    "origin": "https://blockrun.ai",
    "host": "blockrun.ai",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x6E007731870EDe419CfB31889Cd5C4493CEcb04c",
    "priceUsd": 0.0085,
    "description": "Query Polymarket markets with filtering, sorting, and pagination",
    "tags": [
      "ai",
      "inference",
      "llm",
      "gateway"
    ],
    "settledCalls30d": 563,
    "uniquePayers30d": 77,
    "lastCalledAtUtc": "2026-11-30T00:03:38.209Z"
  },
  {
    "url": "https://api.loyalspark.online/x402-gateway/recipient-mcp-tools/redeem_my_reward",
    "origin": "https://api.loyalspark.online",
    "host": "api.loyalspark.online",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x40a8CdD6a10EC1a8cB3dFb2834675e7a2CF4ad8b",
    "priceUsd": 0.01,
    "description": "Redeem a reward into an active voucher after paying the token cost on-chain (requires transfer tx hash). Loyal Spark: loyalty points, rewards & vouchers API on Base (REST + MCP, US",
    "tags": [],
    "settledCalls30d": 556,
    "uniquePayers30d": 68,
    "lastCalledAtUtc": "2026-11-29T23:39:03.98Z"
  },
  {
    "url": "https://tick.hugen.tokyo/tick/latest",
    "origin": "https://tick.hugen.tokyo",
    "host": "tick.hugen.tokyo",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x29322Ea7EcB34aA6164cb2ddeB9CE650902E4f60",
    "priceUsd": 0.005,
    "description": "Get real-time Best Bid/Ask for any FX pair, aggregated from multiple institutional liquidity providers. Includes quality metadata (fresh_sources, quality_state, spread_vs_single_so",
    "tags": [],
    "settledCalls30d": 152,
    "uniquePayers30d": 100,
    "lastCalledAtUtc": "2026-11-30T00:01:49.276Z"
  },
  {
    "url": "https://tick.hugen.tokyo/tick/symbols",
    "origin": "https://tick.hugen.tokyo",
    "host": "tick.hugen.tokyo",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x29322Ea7EcB34aA6164cb2ddeB9CE650902E4f60",
    "priceUsd": 0.005,
    "description": "List all available FX symbols with their current quality state and source count. AI agent API for discovering available instruments before subscribing to tick data. Accepts USDC pa",
    "tags": [],
    "settledCalls30d": 135,
    "uniquePayers30d": 101,
    "lastCalledAtUtc": "2026-11-30T00:02:35.518Z"
  },
  {
    "url": "https://api.exa.ai/contents",
    "origin": "https://api.exa.ai",
    "host": "api.exa.ai",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x6d6E695b09861467c7d462f5AAF31cF3540B9192",
    "priceUsd": 0.001,
    "description": "Exa /contents endpoint",
    "tags": [
      "search",
      "ai",
      "web",
      "research"
    ],
    "settledCalls30d": 1043,
    "uniquePayers30d": 48,
    "lastCalledAtUtc": "2026-11-28T00:05:35.589Z"
  },
  {
    "url": "https://tick.hugen.tokyo/tick/all",
    "origin": "https://tick.hugen.tokyo",
    "host": "tick.hugen.tokyo",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x29322Ea7EcB34aA6164cb2ddeB9CE650902E4f60",
    "priceUsd": 0.005,
    "description": "Get real-time Best Bid/Ask for ALL available FX pairs in a single call. Multi-source aggregated from multiple institutional LPs. Returns 29 FX pairs including majors, crosses, and ",
    "tags": [],
    "settledCalls30d": 122,
    "uniquePayers30d": 97,
    "lastCalledAtUtc": "2026-11-30T00:03:25.08Z"
  },
  {
    "url": "https://x402.telnyx.com/v1/chat/completions/_t/deepseek-v4.1-flash",
    "origin": "https://x402.telnyx.com",
    "host": "x402.telnyx.com",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x19a78B27a28eD93C3c914878bde7f2f843AfAEa8",
    "priceUsd": 0.002,
    "description": "Chat completions via Telnyx Inference (deepseek-ai/DeepSeek-V4.1-Flash-1017). OpenAI-compatible. Up to $0.013389 USDC per call, quoted to your request (input + max_tokens at list r",
    "tags": [
      "ai",
      "llm",
      "chat-completions",
      "openai-compatible",
      "telnyx"
    ],
    "settledCalls30d": 723,
    "uniquePayers30d": 51,
    "lastCalledAtUtc": "2026-11-30T00:04:49.835Z"
  },
  {
    "url": "https://api.loyalspark.online/x402-gateway/mcp-tools/use_voucher",
    "origin": "https://api.loyalspark.online",
    "host": "api.loyalspark.online",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x40a8CdD6a10EC1a8cB3dFb2834675e7a2CF4ad8b",
    "priceUsd": 0.005,
    "description": "Loyalty rewards: Mark an active voucher as used at checkout (merchant scans code or voucher id). Loyal Spark: loyalty points, rewards & vouchers API on Base (REST + MCP, USDC via x",
    "tags": [],
    "settledCalls30d": 331,
    "uniquePayers30d": 62,
    "lastCalledAtUtc": "2026-11-29T23:26:11.052Z"
  },
  {
    "url": "https://blockrun.ai/api/v1/exa/answer",
    "origin": "https://blockrun.ai",
    "host": "blockrun.ai",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xe9030014F5DAe217d0A152f02A043567b16c1aBf",
    "priceUsd": 0.011,
    "description": "Get an AI-generated answer to a question grounded in live web search results.",
    "tags": [
      "ai",
      "inference",
      "llm",
      "gateway"
    ],
    "settledCalls30d": 691,
    "uniquePayers30d": 45,
    "lastCalledAtUtc": "2026-11-29T02:11:57.976Z"
  },
  {
    "url": "https://cheaptokens.ai/api/buy",
    "origin": "https://cheaptokens.ai",
    "host": "cheaptokens.ai",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x213c8d7434E2ae7AA1C392767c5120778D413215",
    "priceUsd": 1,
    "description": "OpenAI-compatible LLM inference and chat completions via discounted Venice API credits. Pay USDC to receive a live Venice.ai API key for /api/v1 models, chat, images, audio, video,",
    "tags": [
      "inference",
      "llm",
      "openai",
      "chat-completions",
      "ai"
    ],
    "settledCalls30d": 758,
    "uniquePayers30d": 41,
    "lastCalledAtUtc": "2026-11-29T22:33:17.752Z"
  },
  {
    "url": "https://api.nansen.ai/api/v1/profiler/address/current-balance",
    "origin": "https://api.nansen.ai",
    "host": "api.nansen.ai",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x93053f1e7A5eFEDa532Fe69CbbE43cBEc3A0F13f",
    "priceUsd": 0.01,
    "description": "Get Address Current Balance Data",
    "tags": [
      "crypto",
      "analytics",
      "smart-money",
      "on-chain"
    ],
    "settledCalls30d": 632,
    "uniquePayers30d": 43,
    "lastCalledAtUtc": "2026-11-29T21:02:02.33Z"
  },
  {
    "url": "https://crypto.apitoll.cloud/v1/crypto/price",
    "origin": "https://crypto.apitoll.cloud",
    "host": "crypto.apitoll.cloud",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x3dA40A9aD36640a2C0F533BAC368490095574664",
    "priceUsd": 0.001,
    "description": "Latest crypto token prices by ticker symbol, CoinGecko id, or chain:address (BTC, ETH, SOL, or base:0x…): current spot price, token symbol, decimals, and a confidence score, for up",
    "tags": [
      "crypto",
      "prices",
      "token-price",
      "defi",
      "market-data"
    ],
    "settledCalls30d": 327,
    "uniquePayers30d": 50,
    "lastCalledAtUtc": "2026-11-30T00:04:39.145Z"
  },
  {
    "url": "https://agent.pocket.network/v1/dns-whois-rdap",
    "origin": "https://agent.pocket.network",
    "host": "agent.pocket.network",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xF732ea490c5766071785a2310523f7fA2CEbB829",
    "priceUsd": 0.005,
    "description": "Domain intelligence: DNS records (A, AAAA, MX, TXT, NS, CNAME, SOA) plus RDAP registration data. POST /v1/dns with a {domain} and get the records and registration as one JSON objec",
    "tags": [
      "web",
      "dns-whois-rdap",
      "rest"
    ],
    "settledCalls30d": 1166,
    "uniquePayers30d": 33,
    "lastCalledAtUtc": "2026-11-29T04:52:54.924Z"
  },
  {
    "url": "https://proxy.aproxpay.com/v1/session",
    "origin": "https://proxy.aproxpay.com",
    "host": "proxy.aproxpay.com",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xcE48d4C2914C9E22A920883622cC04b1f6a5856c",
    "priceUsd": 0.05,
    "description": "Entry session pass: ephemeral CONNECT credentials (30 min + 15MB). Upsell: /v1/session/heavy or /v1/session/gb.",
    "tags": [
      "proxy",
      "residential",
      "scraping",
      "session"
    ],
    "settledCalls30d": 477,
    "uniquePayers30d": 40,
    "lastCalledAtUtc": "2026-11-29T22:52:45.748Z"
  },
  {
    "url": "https://api.nansen.ai/api/v1/tgm/who-bought-sold",
    "origin": "https://api.nansen.ai",
    "host": "api.nansen.ai",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x93053f1e7A5eFEDa532Fe69CbbE43cBEc3A0F13f",
    "priceUsd": 0.01,
    "description": "Get \"Token God Mode\" (TGM) who bought/sold data",
    "tags": [
      "crypto",
      "analytics",
      "smart-money",
      "on-chain"
    ],
    "settledCalls30d": 330,
    "uniquePayers30d": 45,
    "lastCalledAtUtc": "2026-11-29T03:05:20.372Z"
  },
  {
    "url": "https://stableenrich.dev/api/pdl/people-enrich",
    "origin": "https://stableenrich.dev",
    "host": "stableenrich.dev",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x325bdF6F7efAB24a2210c48c1b64cAb2eAe1d430",
    "priceUsd": 0.28,
    "description": "PDL Person Enrich — career history, emails, phone. Requires one of: `email`, `profile` (LinkedIn URL), or `first_name` + `last_name` + (`company_name` OR `company_domain`). `{ firs",
    "tags": [
      "pdl"
    ],
    "settledCalls30d": 1066,
    "uniquePayers30d": 31,
    "lastCalledAtUtc": "2026-11-29T22:26:40.19Z"
  },
  {
    "url": "https://skycast.clawca.sh/weather",
    "origin": "https://skycast.clawca.sh",
    "host": "skycast.clawca.sh",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x9acfDC5A3D6Bfbb127615751E0F0e44014E32abF",
    "priceUsd": 0.001,
    "description": "Current weather for a city or lat/lon: temperature, humidity, wind, conditions.",
    "tags": [
      "weather",
      "forecast"
    ],
    "settledCalls30d": 331,
    "uniquePayers30d": 42,
    "lastCalledAtUtc": "2026-11-29T00:07:52.163Z"
  },
  {
    "url": "https://agi.apify.com/protocols/x402/prepaid-tokens",
    "origin": "https://agi.apify.com",
    "host": "agi.apify.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x4aAbE17C239eF71c3A26bA7C2b3e0AeBbfC1DF26",
    "priceUsd": 1,
    "description": "Apify is the largest and most trusted marketplace of tools for web scraping, crawling, data extraction, and automation. Use these tools, called Actors, to extract structured data f",
    "tags": [
      "automation",
      "web-data",
      "crawling",
      "context",
      "scraping"
    ],
    "settledCalls30d": 227,
    "uniquePayers30d": 47,
    "lastCalledAtUtc": "2026-11-28T22:33:57.498Z"
  },
  {
    "url": "https://stableupload.dev/api/upload",
    "origin": "https://stableupload.dev",
    "host": "stableupload.dev",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x06dFF3c8380b5D1799874adA903fc3422882FD6f",
    "priceUsd": 0.005,
    "description": "Buy an upload slot. Agent uploads file via returned URL.",
    "tags": [
      "upload"
    ],
    "settledCalls30d": 799,
    "uniquePayers30d": 31,
    "lastCalledAtUtc": "2026-11-29T03:53:56.405Z"
  },
  {
    "url": "https://api.loyalspark.online/x402-gateway/recipient-mcp-tools/get_recipient_profile",
    "origin": "https://api.loyalspark.online",
    "host": "api.loyalspark.online",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x40a8CdD6a10EC1a8cB3dFb2834675e7a2CF4ad8b",
    "priceUsd": 0.001,
    "description": "Loyalty rewards: Recipient agent profile bound to rwk_ API key: wallet address, key scopes, and registration metadata. Loyal Spark: loyalty points, rewards & vouchers API on Base (",
    "tags": [],
    "settledCalls30d": 119,
    "uniquePayers30d": 60,
    "lastCalledAtUtc": "2026-11-29T21:38:12.676Z"
  },
  {
    "url": "https://www.blockchainiq.co/api/x402/v1/brief",
    "origin": "https://www.blockchainiq.co",
    "host": "www.blockchainiq.co",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x617dA9383fbA67e86137BC4924b8b7E400fB7C9e",
    "priceUsd": 0.01,
    "description": "Market brief in one parameter-free call: BTC, ETH, SOL and XRP on Blockchain IQ's own on-chain BIQ Price, with 24h, 7d and 30d moves and rank, scheduled macro and crypto events in ",
    "tags": [
      "crypto",
      "market-brief",
      "event-risk",
      "macro",
      "trading"
    ],
    "settledCalls30d": 116,
    "uniquePayers30d": 53,
    "lastCalledAtUtc": "2026-11-30T00:03:22.295Z"
  },
  {
    "url": "https://x402.ottoai.services/crypto-news",
    "origin": "https://x402.ottoai.services",
    "host": "x402.ottoai.services",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x0E84dDEdAaE6A779c462C22a59F301EC31B6b808",
    "priceUsd": 0.001,
    "description": "Importance-ranked crypto headlines with per-article source links and publish times, plus a sentiment-scored market brief. Regenerated hourly; meta carries the snapshot's age and a ",
    "tags": [
      "crypto news",
      "market news",
      "sentiment analysis",
      "breaking headlines"
    ],
    "settledCalls30d": 226,
    "uniquePayers30d": 39,
    "lastCalledAtUtc": "2026-11-30T00:00:13.238Z"
  },
  {
    "url": "https://x402-factory.com/v1/ping",
    "origin": "https://x402-factory.com",
    "host": "x402-factory.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xCc42Ed39a06b6cF3f484307eF76B88Bf56Fb305f",
    "priceUsd": 0.001,
    "description": "Cheapest endpoint: liveness plus x402 payment pipeline check — Returns ok with the server time and whether this call was paid. Use it to verify your x402 client end to end before s",
    "tags": [
      "core",
      "health",
      "x402"
    ],
    "settledCalls30d": 309,
    "uniquePayers30d": 32,
    "lastCalledAtUtc": "2026-11-29T14:38:38.833Z"
  },
  {
    "url": "https://laso.finance/auth",
    "origin": "https://laso.finance",
    "host": "laso.finance",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x3291e96b3bff7ed56e3ca8364273c5b4654b2b37",
    "priceUsd": 0.001,
    "description": "Get a Firebase ID token for authenticating with the callable APIs",
    "tags": [
      "auth",
      "sign-in",
      "wallet"
    ],
    "settledCalls30d": 308,
    "uniquePayers30d": 31,
    "lastCalledAtUtc": "2026-11-29T13:23:08.262Z"
  },
  {
    "url": "https://blockrun.ai/api/v1/exa/search",
    "origin": "https://blockrun.ai",
    "host": "blockrun.ai",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xe9030014F5DAe217d0A152f02A043567b16c1aBf",
    "priceUsd": 0.011,
    "description": "Neural and keyword web search. Optional category filter: company, research paper, news, pdf, github, personal site, linkedin profile, financial report.",
    "tags": [
      "ai",
      "inference",
      "llm",
      "gateway"
    ],
    "settledCalls30d": 570,
    "uniquePayers30d": 25,
    "lastCalledAtUtc": "2026-11-29T07:41:05.018Z"
  },
  {
    "url": "https://blockrun.ai/api/v1/pm/kalshi/markets",
    "origin": "https://blockrun.ai",
    "host": "blockrun.ai",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x6E007731870EDe419CfB31889Cd5C4493CEcb04c",
    "priceUsd": 0.0085,
    "description": "Query Kalshi markets with filtering, sorting, and pagination",
    "tags": [
      "ai",
      "inference",
      "llm",
      "gateway"
    ],
    "settledCalls30d": 185,
    "uniquePayers30d": 36,
    "lastCalledAtUtc": "2026-11-29T21:23:04.068Z"
  },
  {
    "url": "https://pro-api.coingecko.com/api/v3/x402/onchain/search/pools",
    "origin": "https://pro-api.coingecko.com",
    "host": "pro-api.coingecko.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x110cdBba7FE6434Ec4CE3464CC523942ad6Fb784",
    "priceUsd": 0.005,
    "description": "Search onchain DEX pools and token, by contract address, name, or token symbol.",
    "tags": [
      "crypto",
      "prices",
      "market-data",
      "defi"
    ],
    "settledCalls30d": 168,
    "uniquePayers30d": 37,
    "lastCalledAtUtc": "2026-11-29T21:03:32.454Z"
  },
  {
    "url": "https://api.bitrefill.com/x402/gift-cards/search",
    "origin": "https://api.bitrefill.com",
    "host": "api.bitrefill.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x480CD46E6faDe651a0437DeaddA53D5c8e7D846A",
    "priceUsd": 0.002,
    "description": "Search 10,000+ gift card & voucher brands across 180+ countries by name and country. Pay in USDC via x402, no account.",
    "tags": [
      "gift-cards",
      "vouchers",
      "search",
      "usdc",
      "base"
    ],
    "settledCalls30d": 149,
    "uniquePayers30d": 36,
    "lastCalledAtUtc": "2026-11-29T17:19:40.265Z"
  },
  {
    "url": "https://stableenrich.dev/api/reddit/search",
    "origin": "https://stableenrich.dev",
    "host": "stableenrich.dev",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x325bdF6F7efAB24a2210c48c1b64cAb2eAe1d430",
    "priceUsd": 0.02,
    "description": "Reddit Search - Search Reddit posts",
    "tags": [
      "reddit"
    ],
    "settledCalls30d": 416,
    "uniquePayers30d": 23,
    "lastCalledAtUtc": "2026-11-29T06:55:25.421Z"
  },
  {
    "url": "https://stableenrich.dev/api/fullenrich/people-search",
    "origin": "https://stableenrich.dev",
    "host": "stableenrich.dev",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x325bdF6F7efAB24a2210c48c1b64cAb2eAe1d430",
    "priceUsd": 0.15,
    "description": "FullEnrich People Search — filter by company domain/name/LinkedIn URL, seniority, title, location, skills, and 20+ FullEnrich filters. Default lean roster: companies map + company_",
    "tags": [
      "fullenrich"
    ],
    "settledCalls30d": 332,
    "uniquePayers30d": 24,
    "lastCalledAtUtc": "2026-11-29T09:29:24.755Z"
  },
  {
    "url": "https://api.nansen.ai/api/v1/token-screener",
    "origin": "https://api.nansen.ai",
    "host": "api.nansen.ai",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x93053f1e7A5eFEDa532Fe69CbbE43cBEc3A0F13f",
    "priceUsd": 0.01,
    "description": "Retrieve token screener data",
    "tags": [
      "crypto",
      "analytics",
      "smart-money",
      "on-chain"
    ],
    "settledCalls30d": 207,
    "uniquePayers30d": 28,
    "lastCalledAtUtc": "2026-11-29T04:55:54.207Z"
  },
  {
    "url": "https://twitter.use.x402atlas.com/search",
    "origin": "https://twitter.use.x402atlas.com",
    "host": "twitter.use.x402atlas.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x51D577C8CBB8b3fB1BA0CE31c7923cC27a07F78B",
    "priceUsd": 0.005,
    "description": "Search Twitter/X with structured filters or raw advanced-search syntax. Returns up to 20 normalized tweets with full text, author details, engagement metrics and a pagination curso",
    "tags": [
      "twitter",
      "x",
      "tweet-search",
      "twitter-scraper",
      "social-media"
    ],
    "settledCalls30d": 645,
    "uniquePayers30d": 18,
    "lastCalledAtUtc": "2026-11-29T00:22:22.684Z"
  },
  {
    "url": "https://glim.sh/api/v1/reddit/search",
    "origin": "https://glim.sh",
    "host": "glim.sh",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xC751344Ee09B5159160173F77D4a1169bCd386A1",
    "priceUsd": 0.01,
    "description": "Search Reddit posts",
    "tags": [
      "twitter",
      "reddit",
      "web",
      "github",
      "search"
    ],
    "settledCalls30d": 641,
    "uniquePayers30d": 18,
    "lastCalledAtUtc": "2026-11-30T00:03:58.963Z"
  },
  {
    "url": "https://api.nansen.ai/api/v1/tgm/token-information",
    "origin": "https://api.nansen.ai",
    "host": "api.nansen.ai",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x93053f1e7A5eFEDa532Fe69CbbE43cBEc3A0F13f",
    "priceUsd": 0.01,
    "description": "Get \"Token God Mode\" (TGM) token information data",
    "tags": [
      "crypto",
      "analytics",
      "smart-money",
      "on-chain"
    ],
    "settledCalls30d": 102,
    "uniquePayers30d": 35,
    "lastCalledAtUtc": "2026-11-29T00:07:12.403Z"
  },
  {
    "url": "https://api.oblique.markets/api/v1/paid/base-gas-price",
    "origin": "https://api.oblique.markets",
    "host": "api.oblique.markets",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x970007590aCC5C938cd51345B17AF51B1B40D3Ab",
    "priceUsd": 0.002,
    "description": "Use when an agent needs base gas price. Returns Current Base gas price: fetch EIP-1559 latest-block base fee and gas price in wei and gwei from redundant public RPCs, with block fr",
    "tags": [
      "base",
      "gas",
      "price",
      "chain-data"
    ],
    "settledCalls30d": 106,
    "uniquePayers30d": 34,
    "lastCalledAtUtc": "2026-11-29T21:30:53.287Z"
  },
  {
    "url": "https://api.oblique.markets/api/v1/paid/time",
    "origin": "https://api.oblique.markets",
    "host": "api.oblique.markets",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x970007590aCC5C938cd51345B17AF51B1B40D3Ab",
    "priceUsd": 0.01,
    "description": "Use when an agent needs a trusted UTC timestamp or the smallest end-to-end test of its x402 payment client. Returns Current server time as ISO 8601 and Unix epoch milliseconds, ret",
    "tags": [
      "time",
      "clock",
      "timestamp",
      "x402-test",
      "utility"
    ],
    "settledCalls30d": 84,
    "uniquePayers30d": 37,
    "lastCalledAtUtc": "2026-11-29T19:03:50.399Z"
  },
  {
    "url": "https://api.clawfetch.ai/fetch",
    "origin": "https://api.clawfetch.ai",
    "host": "api.clawfetch.ai",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xc2afB91833f4dE19542A025872C6085cC29185eB",
    "priceUsd": 0.001,
    "description": "Web page to markdown: scrape any URL and return clean, LLM-ready markdown text (URL to markdown web scraper and page reader). Strips boilerplate, ads, and navigation. Stealth HTTP ",
    "tags": [
      "web page to markdown",
      "url to markdown",
      "web scraper",
      "web-scraping",
      "markdown"
    ],
    "settledCalls30d": 261,
    "uniquePayers30d": 23,
    "lastCalledAtUtc": "2026-11-29T23:20:46.651Z"
  },
  {
    "url": "https://api.vapinetwork.ai/shim/o1/tokens",
    "origin": "https://api.vapinetwork.ai",
    "host": "api.vapinetwork.ai",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x1cAa1962428382106Eb3f29B9719bdF797621C90",
    "priceUsd": 0.002,
    "description": "Hosted by vAPI for o1.exchange: List tracked launchpad tokens.",
    "tags": [],
    "settledCalls30d": 215,
    "uniquePayers30d": 22,
    "lastCalledAtUtc": "2026-11-29T00:20:14.976Z"
  },
  {
    "url": "https://www.x402scan.com/api/x402/merchants",
    "origin": "https://www.x402scan.com",
    "host": "www.x402scan.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x2EC4545f96A24876764bF2B04D54E66A1351bE71",
    "priceUsd": 0.01,
    "description": "Paginated list of merchants (top recipients by volume)",
    "tags": [
      "x402"
    ],
    "settledCalls30d": 190,
    "uniquePayers30d": 23,
    "lastCalledAtUtc": "2026-11-29T23:30:46.121Z"
  },
  {
    "url": "https://edgar.apitoll.cloud/v1/edgar/filings",
    "origin": "https://edgar.apitoll.cloud",
    "host": "edgar.apitoll.cloud",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x58BdAD5e654691aC5eD4631758f3d8DA00666B6c",
    "priceUsd": 0.003,
    "description": "Latest SEC EDGAR filings for any US-listed company by stock ticker or CIK: 10-K annual reports, 10-Q quarterly reports, and 8-K material events. Resolves ticker to CIK via SEC's of",
    "tags": [
      "sec",
      "edgar",
      "filings",
      "10-k",
      "10-q"
    ],
    "settledCalls30d": 106,
    "uniquePayers30d": 29,
    "lastCalledAtUtc": "2026-11-29T13:24:36.597Z"
  },
  {
    "url": "https://x402.clashofcoins.com/x402/cheap-health",
    "origin": "https://x402.clashofcoins.com",
    "host": "x402.clashofcoins.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x8b29DABD6fBb5A09DAcbC7978eaed66A8540721d",
    "priceUsd": 0.001,
    "description": "Low-cost gateway health probe for real x402 settlement checks",
    "tags": [
      "gaming"
    ],
    "settledCalls30d": 160,
    "uniquePayers30d": 24,
    "lastCalledAtUtc": "2026-11-29T00:20:41.738Z"
  },
  {
    "url": "https://api.flashpoint.ai/mcp",
    "origin": "https://api.flashpoint.ai",
    "host": "api.flashpoint.ai",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xbaf52b0fc548a93f04E97914abb4391B2Dce6e87",
    "priceUsd": 0.05,
    "description": "Your agent surveys real people, anywhere. Pay-per-call MCP server backed by Flashpoint.AI's panel network — demographics, synthetic respondents, full survey lifecycle, and AI-power",
    "tags": [
      "mcp",
      "ai-agent",
      "surveys",
      "research",
      "panels"
    ],
    "settledCalls30d": 481,
    "uniquePayers30d": 16,
    "lastCalledAtUtc": "2026-11-28T19:41:22.761Z"
  },
  {
    "url": "https://web.cyberwarex.com/fetch",
    "origin": "https://web.cyberwarex.com",
    "host": "web.cyberwarex.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x058D0Cc5CC97e61e8A9f38D6d6365bce525921B2",
    "priceUsd": 0.001,
    "description": "Read any live web page as clean markdown, text or HTML, rendered in our own headless browser so JavaScript apps come out full, not blank. You get the page content and its HTTP stat",
    "tags": [
      "web-scraping",
      "fetch-url",
      "markdown",
      "headless-browser",
      "crawler"
    ],
    "settledCalls30d": 138,
    "uniquePayers30d": 25,
    "lastCalledAtUtc": "2026-11-29T18:39:34.293Z"
  },
  {
    "url": "https://vibesprings.net/api/price/btc-usd",
    "origin": "https://vibesprings.net",
    "host": "vibesprings.net",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x38C063312719220c676E988f0DEE14B4ec0e44C8",
    "priceUsd": 0.002,
    "description": "Real-time BTC/USD price feed oracle. Retrieves live spot rate, 24h high/low, and volume directly from Coinbase Exchange.",
    "tags": [
      "price",
      "oracle",
      "crypto",
      "market-data",
      "btc-usd"
    ],
    "settledCalls30d": 134,
    "uniquePayers30d": 25,
    "lastCalledAtUtc": "2026-11-29T00:15:14.967Z"
  },
  {
    "url": "https://x402engine.app/api/crypto/price",
    "origin": "https://x402engine.app",
    "host": "x402engine.app",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x7dd5Be069f2d2eAd75eC7C3423B116fF043c2629",
    "priceUsd": 0.001,
    "description": "x402engine — Real-time cryptocurrency prices for any coin in any fiat currency",
    "tags": [],
    "settledCalls30d": 174,
    "uniquePayers30d": 22,
    "lastCalledAtUtc": "2026-11-29T21:02:09.409Z"
  },
  {
    "url": "https://api.oblique.markets/api/v1/paid/base-block-number",
    "origin": "https://api.oblique.markets",
    "host": "api.oblique.markets",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x970007590aCC5C938cd51345B17AF51B1B40D3Ab",
    "priceUsd": 0.002,
    "description": "Use when an agent needs base block number. Returns Fetch the current Base mainnet block number from redundant public RPCs and return structured JSON with source and freshness metad",
    "tags": [
      "base",
      "block",
      "number",
      "chain-data"
    ],
    "settledCalls30d": 65,
    "uniquePayers30d": 32,
    "lastCalledAtUtc": "2026-11-29T00:17:16.862Z"
  },
  {
    "url": "https://x402.orthogonal.com/company-enrich/companies/enrich",
    "origin": "https://x402.orthogonal.com",
    "host": "x402.orthogonal.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xa136b6919A7b3C45c2c793B069ce6e3441AEc32a",
    "priceUsd": 0.01225,
    "description": "Enrich a company by domain name. Returns the full company profile including industry, employee count, revenue, location, funding, technologies, and social links. This is the primar",
    "tags": [],
    "settledCalls30d": 633,
    "uniquePayers30d": 13,
    "lastCalledAtUtc": "2026-11-29T01:31:19.32Z"
  },
  {
    "url": "https://websearch.use.x402atlas.com/search",
    "origin": "https://websearch.use.x402atlas.com",
    "host": "websearch.use.x402atlas.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xF752eEB75d3Bea24AA867ad93bfd8EF5a2F431B9",
    "priceUsd": 0.01,
    "description": "Real-time web search for AI agents — search the web and get ranked SERP-style results as clean JSON: title, URL, snippet, relevance score, optional LLM-generated answer. Find up-to",
    "tags": [
      "web-search",
      "search",
      "serp",
      "web",
      "internet-search"
    ],
    "settledCalls30d": 102,
    "uniquePayers30d": 25,
    "lastCalledAtUtc": "2026-11-29T20:33:38.894Z"
  },
  {
    "url": "https://api.402rates.com/v1/ping",
    "origin": "https://api.402rates.com",
    "host": "api.402rates.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xf567Cfe0FDb87A1D6Ca330e3f30f0D3DA0F7cb98",
    "priceUsd": 0.001,
    "description": "Payment integration check for 0.001 USDC; no external data lookup. Returns time, rail, network mode and free/paid capabilities. HTTP payment options can include Base, Polygon, Arbi",
    "tags": [
      "x402",
      "integration",
      "smoke-test",
      "payment-rail",
      "usdc"
    ],
    "settledCalls30d": 78,
    "uniquePayers30d": 28,
    "lastCalledAtUtc": "2026-11-29T00:13:36.282Z"
  },
  {
    "url": "https://coil.trade/api/crypto/gate",
    "origin": "https://coil.trade",
    "host": "coil.trade",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x7B53524d5c5D29EfB8C1d128C56F62FE38Cd9476",
    "priceUsd": 0.001,
    "description": "START HERE — the cheapest answer we sell ($0.001) and the call most agents make first. Is crypto risk-on right now? Whether the BTC 200-day master gate is open or closed, the LONG/",
    "tags": [],
    "settledCalls30d": 100,
    "uniquePayers30d": 25,
    "lastCalledAtUtc": "2026-11-29T02:23:55.696Z"
  },
  {
    "url": "https://x402tap.com/api/weather",
    "origin": "https://x402tap.com",
    "host": "x402tap.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xB810B599bc730Aa85800BABe7f5d160524322C86",
    "priceUsd": 0.01,
    "description": "Live current weather conditions for any city, sourced from Open-Meteo",
    "tags": [
      "weather",
      "forecast",
      "api",
      "data",
      "live"
    ],
    "settledCalls30d": 55,
    "uniquePayers30d": 32,
    "lastCalledAtUtc": "2026-11-29T00:08:15.337Z"
  },
  {
    "url": "https://api.koinelix.com/v1/images/generations",
    "origin": "https://api.koinelix.com",
    "host": "api.koinelix.com",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x8883a4955ae31b5e641080dd3bd7f4a04983a5e0",
    "priceUsd": 0.005,
    "description": "Generates or edits one image from a prompt and up to 3 reference images. Returns Base64 JSON. 0.005 USDC per x402 call. No account or API key required. A platform API key allows up",
    "tags": [
      "image-generation",
      "text-to-image",
      "ai-image-generator",
      "image-editing",
      "image-to-image"
    ],
    "settledCalls30d": 110,
    "uniquePayers30d": 23,
    "lastCalledAtUtc": "2026-11-29T11:29:58.831Z"
  },
  {
    "url": "https://x402.klimalabs.com/api/catalog",
    "origin": "https://x402.klimalabs.com",
    "host": "x402.klimalabs.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xf624f9Fe1D3165c5Ca32c7Fbdbf82f4a5b1D2d0e",
    "priceUsd": 0.001,
    "description": "Entry point to the x402 Carbon Retirement API on Base. Returns every endpoint you need plus a live snapshot of the top 3 carbon classes and marketplace listings by liquidity. Disco",
    "tags": [
      "carbon",
      "climate",
      "base"
    ],
    "settledCalls30d": 223,
    "uniquePayers30d": 17,
    "lastCalledAtUtc": "2026-11-29T19:30:51.27Z"
  },
  {
    "url": "https://api.opencheap.si/v1/chat/completions",
    "origin": "https://api.opencheap.si",
    "host": "api.opencheap.si",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xa123E634f9555bf67d028C7e242A942D50dc8f25",
    "priceUsd": 0.001,
    "description": "OpenAI-compatible chat completions for hundreds of open and closed models (DeepSeek, Kimi, GLM, Qwen, Llama, Claude, GPT, Gemini) through one endpoint, each call routed to the chea",
    "tags": [
      "llm",
      "chat-completions",
      "openai-compatible",
      "inference",
      "router"
    ],
    "settledCalls30d": 529,
    "uniquePayers30d": 12,
    "lastCalledAtUtc": "2026-11-29T01:04:28.104Z"
  },
  {
    "url": "https://api.bitrefill.com/x402/checkout/info",
    "origin": "https://api.bitrefill.com",
    "host": "api.bitrefill.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x480CD46E6faDe651a0437DeaddA53D5c8e7D846A",
    "priceUsd": 0.001,
    "description": "Discover the Bitrefill x402 storefront: supported networks, the full route flow, and wallet persistence rules.",
    "tags": [
      "checkout",
      "storefront",
      "discovery",
      "usdc",
      "base"
    ],
    "settledCalls30d": 132,
    "uniquePayers30d": 19,
    "lastCalledAtUtc": "2026-11-29T00:20:18.949Z"
  },
  {
    "url": "https://x402.asterpay.io/v2/x402/crypto/prices",
    "origin": "https://x402.asterpay.io",
    "host": "x402.asterpay.io",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xd5f8481D8F25d3966d2010DBf9B47fFbdf745A9E",
    "priceUsd": 0.0075,
    "description": "Up to 50 crypto prices in one call: 200+ coins from Hyperliquid markets, stablecoins and EURC from Chainlink feeds, Base tokens from on-chain pools. Each price names its source. Pa",
    "tags": [
      "payments",
      "eur",
      "sepa",
      "kya",
      "trust"
    ],
    "settledCalls30d": 48,
    "uniquePayers30d": 30,
    "lastCalledAtUtc": "2026-11-29T03:04:53.258Z"
  },
  {
    "url": "https://agent402.tools/api/demand-radar",
    "origin": "https://agent402.tools",
    "host": "agent402.tools",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xaBF4FAbd7c416fB67202E5f9002389Fc75e2a9D0",
    "priceUsd": 0.005,
    "description": "What agents keep asking for that nobody serves yet: aggregated, qualified demand clusters from a live agent-demand board, with caller counts and how long each need has persisted. U",
    "tags": [
      "research",
      "demand",
      "market-intelligence",
      "x402",
      "agents"
    ],
    "settledCalls30d": 99,
    "uniquePayers30d": 21,
    "lastCalledAtUtc": "2026-11-29T16:28:22.855Z"
  },
  {
    "url": "https://theartillerist.com/api/v1/x402-trial",
    "origin": "https://theartillerist.com",
    "host": "theartillerist.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xf69586f5E0e5B3b105A1937364D8B299877c9735",
    "priceUsd": 0.001,
    "description": "Verify an agent wallet can complete an x402 v2 Base-USDC payment before purchasing company intelligence, art research, or commission pricing.",
    "tags": [
      "x402 integration",
      "agent wallets",
      "base usdc",
      "payment readiness"
    ],
    "settledCalls30d": 67,
    "uniquePayers30d": 25,
    "lastCalledAtUtc": "2026-11-29T03:31:43.73Z"
  },
  {
    "url": "https://minifetch.com/api/v1/x402/preflight/url-check",
    "origin": "https://minifetch.com",
    "host": "minifetch.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xffA9155A0e4B3d8d42351Da226cC1feEe449686f",
    "priceUsd": 0.001,
    "description": "Cheap robots.txt preflight check before you call the Minifetch /extract and /run/seo-page-audit endpoints: returns whether Minifetch may fetch a target URL (allow/deny) plus its cr",
    "tags": [
      "seo",
      "robots-txt",
      "preflight",
      "crawlability",
      "indexability"
    ],
    "settledCalls30d": 96,
    "uniquePayers30d": 21,
    "lastCalledAtUtc": "2026-11-29T13:23:35.824Z"
  },
  {
    "url": "https://x402.asterpay.io/v2/x402/ai/sentiment",
    "origin": "https://x402.asterpay.io",
    "host": "x402.asterpay.io",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xd5f8481D8F25d3966d2010DBf9B47fFbdf745A9E",
    "priceUsd": 0.015,
    "description": "AI sentiment analysis (GET alias with ?text= query). Paid via x402.",
    "tags": [
      "payments",
      "eur",
      "sepa",
      "kya",
      "trust"
    ],
    "settledCalls30d": 44,
    "uniquePayers30d": 30,
    "lastCalledAtUtc": "2026-11-29T03:04:50.963Z"
  },
  {
    "url": "https://base-gas-x402-production.up.railway.app/gas",
    "origin": "https://base-gas-x402-production.up.railway.app",
    "host": "base-gas-x402-production.up.railway.app",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x0D083590c048A243e24a75E3a7C968145DE25B44",
    "priceUsd": 0.002,
    "description": "Current gas price on Base and what a transaction costs in USD right now: base fee, priority tiers, ready-to-sign maxFeePerGas.",
    "tags": [
      "gas",
      "gas price",
      "gas oracle",
      "base",
      "base-l2"
    ],
    "settledCalls30d": 155,
    "uniquePayers30d": 17,
    "lastCalledAtUtc": "2026-11-29T19:04:09.283Z"
  },
  {
    "url": "https://api.kadec0.xyz/v1/domain-info",
    "origin": "https://api.kadec0.xyz",
    "host": "api.kadec0.xyz",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x4df66B6c140778fe0717880A7c6dDE5Ea53AcDeA",
    "priceUsd": 0.02,
    "description": "Domain WHOIS and DNS lookup. Registrar, creation and expiry dates, nameservers, and full DNS records (A, AAAA, MX, NS, TXT, CNAME) for a domain.",
    "tags": [
      "whois",
      "dns",
      "domain",
      "registrar",
      "nameservers"
    ],
    "settledCalls30d": 395,
    "uniquePayers30d": 12,
    "lastCalledAtUtc": "2026-11-29T14:36:16.256Z"
  },
  {
    "url": "https://api-onchain.optimai.network/external/v1/x402/search",
    "origin": "https://api-onchain.optimai.network",
    "host": "api-onchain.optimai.network",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x98C67dfAd5f7D70e2782521cD09BB80f560ea2c3",
    "priceUsd": 0.001,
    "description": "OptimAI Search: an agent-ready decentralized search API powered by OptimAI Network nodes. Ask a natural-language question and get real-time, citation-backed search results across w",
    "tags": [
      "optimai",
      "search",
      "agent-search",
      "decentralized-search",
      "crypto-search"
    ],
    "settledCalls30d": 507,
    "uniquePayers30d": 11,
    "lastCalledAtUtc": "2026-11-29T07:06:09.844Z"
  },
  {
    "url": "https://api.agentsearchhq.com/x402/v1/extract",
    "origin": "https://api.agentsearchhq.com",
    "host": "api.agentsearchhq.com",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xC49B157887e51c21CB655f39CF65D6a4c2a4C337",
    "priceUsd": 0.002,
    "description": "URL to markdown web scraper: scrape a web page to clean, LLM-ready markdown. Give any public URL (article, docs, blog, product page) and get its main content as markdown plus title",
    "tags": [
      "markdown",
      "scrape",
      "scraping",
      "web-scraping",
      "url-to-markdown"
    ],
    "settledCalls30d": 173,
    "uniquePayers30d": 16,
    "lastCalledAtUtc": "2026-11-29T19:42:06.246Z"
  },
  {
    "url": "https://api.myceliasignal.com/oracle/price/btc/usd",
    "origin": "https://api.myceliasignal.com",
    "host": "api.myceliasignal.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xD593832Ce9C2B13B192ba50B55dd9AF44e96700d",
    "priceUsd": 0.01,
    "description": "Real-time Bitcoin price in USD, a median across 10 exchanges including Binance, Coinbase, Kraken and Bullish — Ed25519 signed attestation",
    "tags": [],
    "settledCalls30d": 147,
    "uniquePayers30d": 17,
    "lastCalledAtUtc": "2026-11-30T00:00:09.442Z"
  },
  {
    "url": "https://headers.use.x402atlas.com/",
    "origin": "https://headers.use.x402atlas.com",
    "host": "headers.use.x402atlas.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x7f8043c400799643bcb62B41B84b297a8Ecb7b9c",
    "priceUsd": 0.01,
    "description": "Audit a URL's HTTP security headers over a single body-free (HEAD) request. Grades Strict-Transport-Security, Content-Security-Policy, X-Frame-Options, X-Content-Type-Options, Refe",
    "tags": [
      "http",
      "headers",
      "security",
      "hsts",
      "csp"
    ],
    "settledCalls30d": 296,
    "uniquePayers30d": 13,
    "lastCalledAtUtc": "2026-11-29T00:30:25.503Z"
  },
  {
    "url": "https://x402.asterpay.io/v2/x402/agent-readiness",
    "origin": "https://x402.asterpay.io",
    "host": "x402.asterpay.io",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xd5f8481D8F25d3966d2010DBf9B47fFbdf745A9E",
    "priceUsd": 0.03,
    "description": "Agent-readiness scan of any public website: scores 0-100 on MCP server, /.well-known/agent.json, llms.txt, OpenAPI validity, JSON-LD catalog and x402/MPP payability. Same published",
    "tags": [
      "payments",
      "eur",
      "sepa",
      "kya",
      "trust"
    ],
    "settledCalls30d": 43,
    "uniquePayers30d": 29,
    "lastCalledAtUtc": "2026-11-29T03:04:42.798Z"
  },
  {
    "url": "https://x402.asterpay.io/v1/crypto/whale-alerts",
    "origin": "https://x402.asterpay.io",
    "host": "x402.asterpay.io",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xd5f8481D8F25d3966d2010DBf9B47fFbdf745A9E",
    "priceUsd": 0.03,
    "description": "Get recent large cryptocurrency movements (whale alerts)",
    "tags": [
      "payments",
      "eur",
      "sepa",
      "kya",
      "trust"
    ],
    "settledCalls30d": 43,
    "uniquePayers30d": 29,
    "lastCalledAtUtc": "2026-11-29T03:05:19.063Z"
  },
  {
    "url": "https://x402.ottoai.services/weather",
    "origin": "https://x402.ottoai.services",
    "host": "x402.ottoai.services",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x0E84dDEdAaE6A779c462C22a59F301EC31B6b808",
    "priceUsd": 0.002,
    "description": "Live weather for any city or lat/lon worldwide. Returns current conditions — temperature, feels-like, humidity, wind and sky — plus a 5-day forecast with daily highs/lows and preci",
    "tags": [
      "weather",
      "weather forecast",
      "weather api",
      "meteorology",
      "current weather"
    ],
    "settledCalls30d": 106,
    "uniquePayers30d": 19,
    "lastCalledAtUtc": "2026-11-29T00:27:41.779Z"
  },
  {
    "url": "https://readx.sh/api/search/tweets",
    "origin": "https://readx.sh",
    "host": "readx.sh",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x13E060ADcc6F4b731Da8382B333027B8B2bfF707",
    "priceUsd": 0.01,
    "description": "Search for tweets by query (optional product filter; paginate with cursor). Example: GET /api/search/tweets?q=typescript",
    "tags": [
      "twitter",
      "x",
      "social",
      "data",
      "api"
    ],
    "settledCalls30d": 326,
    "uniquePayers30d": 12,
    "lastCalledAtUtc": "2026-11-29T22:31:25.313Z"
  },
  {
    "url": "https://mcp.blocksize.info/v1/bidask/BTC-USD",
    "origin": "https://mcp.blocksize.info",
    "host": "mcp.blocksize.info",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x52C76F43aA871B407e242DCc396Ccc54a8C70aDe",
    "priceUsd": 0.002,
    "description": "Real-time shared bid/ask snapshot data, including crypto pairs and supported equity tickers, from Blocksize Capital.",
    "tags": [],
    "settledCalls30d": 112,
    "uniquePayers30d": 18,
    "lastCalledAtUtc": "2026-11-29T20:16:41.127Z"
  },
  {
    "url": "https://api.hyperextend.xyz/v1/candles/BTC/1m/latest",
    "origin": "https://api.hyperextend.xyz",
    "host": "api.hyperextend.xyz",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x548fC289526ab2F0391D562a723cdA64Bbf1abc4",
    "priceUsd": 0.002,
    "description": "The most-recent N OHLCV candles (≤5000), in Hyperliquid's candleSnapshot shape. Same per-row pricing as the windowed read ($0.00001 base for main/spot, $0.000025 premium for HIP-3/",
    "tags": [
      "hyperliquid",
      "market-data",
      "candles",
      "open-interest",
      "hip-3"
    ],
    "settledCalls30d": 53,
    "uniquePayers30d": 24,
    "lastCalledAtUtc": "2026-11-29T03:31:26.174Z"
  },
  {
    "url": "https://api.zkrobotics.fr/x402/weather/forecast",
    "origin": "https://api.zkrobotics.fr",
    "host": "api.zkrobotics.fr",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x60fd97850059dF9600C4E26f09aC58EF51561963",
    "priceUsd": 0.002,
    "description": "Weather forecast API for any latitude / longitude worldwide: current conditions, next 24 hours hour by hour and a 1-7 day daily summary (min / max temperature, precipitation, wind,",
    "tags": [
      "weather",
      "forecast",
      "temperature",
      "rain",
      "wind"
    ],
    "settledCalls30d": 111,
    "uniquePayers30d": 17,
    "lastCalledAtUtc": "2026-11-29T01:23:31.719Z"
  },
  {
    "url": "https://paid-md.hihat.workers.dev/md",
    "origin": "https://paid-md.hihat.workers.dev",
    "host": "paid-md.hihat.workers.dev",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xF00679CD8B440C8bd541fB2AAB1382E6fFd65A51",
    "priceUsd": 0.002,
    "description": "Read any public web page as clean, LLM-ready Markdown. URL to markdown web scraper: fetches the page, strips navigation, ads, scripts, cookie banners and boilerplate, keeps the mai",
    "tags": [
      "web page to markdown",
      "url to markdown",
      "web scraper",
      "markdown",
      "llm"
    ],
    "settledCalls30d": 272,
    "uniquePayers30d": 12,
    "lastCalledAtUtc": "2026-11-29T05:32:55.952Z"
  },
  {
    "url": "https://energy.halowerk.com/demo/paid-sample",
    "origin": "https://energy.halowerk.com",
    "host": "energy.halowerk.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x2880EdfFF13100677Bf97A3CBdF3Bc34771C4E5E",
    "priceUsd": 0.001,
    "description": "Cheapest end-to-end x402 purchase test. Always returns a 402 challenge without payment and the current full NegPrice decision after a valid USDC payment.",
    "tags": [
      "compute-scheduling",
      "depin-workloads",
      "carbon-aware-compute",
      "battery-dispatch",
      "power-trading"
    ],
    "settledCalls30d": 95,
    "uniquePayers30d": 18,
    "lastCalledAtUtc": "2026-11-29T00:23:42.401Z"
  },
  {
    "url": "https://scvd.store/api/buy/spot_check",
    "origin": "https://scvd.store",
    "host": "scvd.store",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xDD350976B8cfFc65938C0464d39A2C78BE079bd0",
    "priceUsd": 0.001,
    "description": "Spot Check. REQUIRES ?host= on the paid request — a signed request without it is refused before the gate and no money moves. Name a host and get what this observatory already holds",
    "tags": [
      "x402",
      "signed-artifacts",
      "verification",
      "attestation",
      "conformance"
    ],
    "settledCalls30d": 95,
    "uniquePayers30d": 18,
    "lastCalledAtUtc": "2026-11-29T13:27:37.659Z"
  },
  {
    "url": "https://stabletravel.dev/api/google-flights/search",
    "origin": "https://stabletravel.dev",
    "host": "stabletravel.dev",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xDd257723b86B4947483905cdAcBbBC70fACF2ec0",
    "priceUsd": 0.02,
    "description": "Search Google Flights for flight offers. Returns best flights, other flights, price insights, and airport info.",
    "tags": [
      "google flights"
    ],
    "settledCalls30d": 146,
    "uniquePayers30d": 15,
    "lastCalledAtUtc": "2026-11-29T00:29:14.381Z"
  },
  {
    "url": "https://search.cyberwarex.com/search",
    "origin": "https://search.cyberwarex.com",
    "host": "search.cyberwarex.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x058D0Cc5CC97e61e8A9f38D6d6365bce525921B2",
    "priceUsd": 0.00435,
    "description": "Search the live web and get up to 20 ranked results as JSON: title, link, snippet, source and date, for web, news or images. Use it when your agent needs current facts, links or do",
    "tags": [
      "web-search",
      "serp",
      "search-engine",
      "news-search",
      "research"
    ],
    "settledCalls30d": 73,
    "uniquePayers30d": 20,
    "lastCalledAtUtc": "2026-11-29T00:22:33.924Z"
  },
  {
    "url": "https://brasil-dados-api.onrender.com/cambio",
    "origin": "https://brasil-dados-api.onrender.com",
    "host": "brasil-dados-api.onrender.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x649006bC937E7a60F98e49455D0fE3425321A3b0",
    "priceUsd": 0.002,
    "description": "Official USD/BRL and EUR/BRL exchange rates (PTAX, Central Bank of Brazil).",
    "tags": [
      "brazil",
      "brasil",
      "data",
      "economy",
      "verify"
    ],
    "settledCalls30d": 90,
    "uniquePayers30d": 18,
    "lastCalledAtUtc": "2026-11-29T13:31:02.739Z"
  },
  {
    "url": "https://synap402.com/api/billing/x402/chat/completions",
    "origin": "https://synap402.com",
    "host": "synap402.com",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x1f291B5B41B6E5ffbDc4f2ad8b5F45811438184a",
    "priceUsd": 0.001,
    "description": "Synap402 — OpenAI-compatible chat completions for coding and agent workloads. Pay per call in USDC on any network offered in the payment challenge; no account, no API key. First ca",
    "tags": [
      "inference",
      "openai-compatible",
      "qwen3-coder",
      "code-generation",
      "coding-agent"
    ],
    "settledCalls30d": 194,
    "uniquePayers30d": 13,
    "lastCalledAtUtc": "2026-11-29T23:22:07.998Z"
  },
  {
    "url": "https://www.x402scan.com/api/x402/facilitators/stats",
    "origin": "https://www.x402scan.com",
    "host": "www.x402scan.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x2EC4545f96A24876764bF2B04D54E66A1351bE71",
    "priceUsd": 0.01,
    "description": "Overall high-level facilitator stats",
    "tags": [
      "x402"
    ],
    "settledCalls30d": 307,
    "uniquePayers30d": 11,
    "lastCalledAtUtc": "2026-11-29T23:30:12.056Z"
  },
  {
    "url": "https://x402.telnyx.com/v1/chat/completions/_t/llama-3.3-70b",
    "origin": "https://x402.telnyx.com",
    "host": "x402.telnyx.com",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x19a78B27a28eD93C3c914878bde7f2f843AfAEa8",
    "priceUsd": 0.002,
    "description": "Chat completions via Telnyx Inference (meta-llama/Llama-3.3-70B-Instruct). OpenAI-compatible. Up to $0.007502 USDC per call, quoted to your request (input + max_tokens at list rate",
    "tags": [
      "ai",
      "llm",
      "chat-completions",
      "openai-compatible",
      "telnyx"
    ],
    "settledCalls30d": 128,
    "uniquePayers30d": 15,
    "lastCalledAtUtc": "2026-11-29T00:44:51.445Z"
  },
  {
    "url": "https://rubric-protocol.com/v1/x402/hedera-facts/exchange-rate",
    "origin": "https://rubric-protocol.com",
    "host": "rubric-protocol.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xaB6731A0BcDf511c2842C768a03448075aB654ca",
    "priceUsd": 0.001,
    "description": "Attested Hedera network facts: HBAR exchange rate, gas fees, supply, node roster, throughput, topic state. Each response carries the ML-DSA-65 attestation ID of the served snapshot",
    "tags": [
      "hedera",
      "oracle",
      "data"
    ],
    "settledCalls30d": 52,
    "uniquePayers30d": 22,
    "lastCalledAtUtc": "2026-11-29T06:28:28.937Z"
  },
  {
    "url": "https://agdata.shveik.dev/x402/unblock",
    "origin": "https://agdata.shveik.dev",
    "host": "agdata.shveik.dev",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xbBa594F5549392DF7A8182049291b605948F5F86",
    "priceUsd": 0.01655,
    "description": "Unblocker for AI agents: send {url} and get the page back as clean Markdown, with title, description, language, final URL and HTTP status. Gets through Cloudflare and other common ",
    "tags": [
      "unblocker",
      "web-unblocker",
      "anti-bot",
      "cloudflare",
      "javascript-rendering"
    ],
    "settledCalls30d": 214,
    "uniquePayers30d": 12,
    "lastCalledAtUtc": "2026-11-27T13:34:42.189Z"
  },
  {
    "url": "https://api.printmoneylab.com/api/v1/kr-prices",
    "origin": "https://api.printmoneylab.com",
    "host": "api.printmoneylab.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xcF9223eCe895258dEa8D288AEBcf846Ab8E342fB",
    "priceUsd": 0.002,
    "description": "Korean exchange prices (Upbit, Bithumb) for a single token in KRW",
    "tags": [],
    "settledCalls30d": 47,
    "uniquePayers30d": 23,
    "lastCalledAtUtc": "2026-11-29T19:04:45.667Z"
  },
  {
    "url": "https://wiki.use.x402atlas.com/summary",
    "origin": "https://wiki.use.x402atlas.com",
    "host": "wiki.use.x402atlas.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x6A706D6Fcf192C15fB592d7502258Ed41425DD36",
    "priceUsd": 0.005,
    "description": "Get a Wikipedia article summary with plain-text and HTML extracts, a short description, images, Wikidata ID and CC-BY-SA attribution.",
    "tags": [
      "wikipedia",
      "summary",
      "encyclopedia",
      "knowledge",
      "extract"
    ],
    "settledCalls30d": 62,
    "uniquePayers30d": 20,
    "lastCalledAtUtc": "2026-11-29T00:21:13.525Z"
  },
  {
    "url": "https://x402.ochinimus.app/api/price",
    "origin": "https://x402.ochinimus.app",
    "host": "x402.ochinimus.app",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x22DB3A9686EE5261e7Bf3ed4f91277232E8076e6",
    "priceUsd": 0.001,
    "description": "Spot price: the on-chain DEX price for SOL, BTC or ETH, the median of deep USDC pools on Solana, Ethereum and Base read from chain state, and the pools that served it. Use when you",
    "tags": [
      "price",
      "spot",
      "crypto",
      "onchain",
      "dex"
    ],
    "settledCalls30d": 137,
    "uniquePayers30d": 14,
    "lastCalledAtUtc": "2026-11-29T13:23:41.216Z"
  },
  {
    "url": "https://www.x402financialdata.com/crypto-prices",
    "origin": "https://www.x402financialdata.com",
    "host": "www.x402financialdata.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xe4181c7de066959bcca010525304ba68a84768e0",
    "priceUsd": 0.01,
    "description": "Real crypto market data in one batched call: price, market cap, market-cap rank, 24h volume/high/low/change, circulating/total/max supply, and all-time-high with date -- for BTC, E",
    "tags": [
      "crypto",
      "bitcoin",
      "ethereum",
      "solana",
      "market-cap"
    ],
    "settledCalls30d": 137,
    "uniquePayers30d": 14,
    "lastCalledAtUtc": "2026-11-29T04:53:20.647Z"
  },
  {
    "url": "https://agent.massive.com/v2/reference/news",
    "origin": "https://agent.massive.com",
    "host": "agent.massive.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x525f6dDcE9aF7a7179D7696aaBfCd5FCd15a21e6",
    "priceUsd": 0.01,
    "description": "Get the most recent news articles relating to a stock ticker symbol, including a summary of the article and a link to the original source. Can't find what you're looking for? POST ",
    "tags": [
      "news",
      "articles",
      "stocks"
    ],
    "settledCalls30d": 71,
    "uniquePayers30d": 18,
    "lastCalledAtUtc": "2026-11-29T00:35:21.416Z"
  },
  {
    "url": "https://intel.degenscan.io/v1/pulse",
    "origin": "https://intel.degenscan.io",
    "host": "intel.degenscan.io",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x21f4A2DA07bccE60878cAb223358D11aD8F11a94",
    "priceUsd": 0.001,
    "description": "Cheapest probe: last-hour event counts by class, top-3 severe events with impacts, venues open. Call hourly or as a health check before deeper calls.",
    "tags": [
      "finance",
      "markets",
      "events",
      "crypto",
      "stocks"
    ],
    "settledCalls30d": 56,
    "uniquePayers30d": 20,
    "lastCalledAtUtc": "2026-11-29T00:23:42.508Z"
  },
  {
    "url": "https://api.financialdatasets.ai/prices",
    "origin": "https://api.financialdatasets.ai",
    "host": "api.financialdatasets.ai",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xC45E70793C01C6Ae4336dd5a5503baC958d32403",
    "priceUsd": 0.02,
    "description": "Historical end-of-day stock prices for a US-listed ticker: open, high, low, close and volume per day, week, month or year between start_date and end_date, oldest first. Paginated w",
    "tags": [
      "stock",
      "stock-prices",
      "market-data",
      "equities",
      "historical-prices"
    ],
    "settledCalls30d": 409,
    "uniquePayers30d": 9,
    "lastCalledAtUtc": "2026-11-28T20:48:04.264Z"
  },
  {
    "url": "https://api.orcatrace.dev/v1/latest",
    "origin": "https://api.orcatrace.dev",
    "host": "api.orcatrace.dev",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xf444abc53f5e1e73caec7df64d147ddb119514a0",
    "priceUsd": 0.01,
    "description": "Paid ($0.01 USDC via x402). Most recent Polymarket feed item — mover, whale entry (with calibration), or predetermined signal. Same shape as /v1/signal without ?index. Free index p",
    "tags": [],
    "settledCalls30d": 90,
    "uniquePayers30d": 16,
    "lastCalledAtUtc": "2026-11-29T13:51:21.109Z"
  },
  {
    "url": "https://api.gondola-ai.com/v1/images/generations",
    "origin": "https://api.gondola-ai.com",
    "host": "api.gondola-ai.com",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x8180A3CB090815D50dE7D786fA98f4a908E70cD0",
    "priceUsd": 0.021929,
    "description": "OpenAI-compatible image generation across the Venice AI model catalog. Pay per request in USDC on Base via x402, with no account and no API key. Overpayment is never lost: it banks",
    "tags": [
      "llm",
      "inference",
      "openai-compatible",
      "anthropic",
      "usdc"
    ],
    "settledCalls30d": 135,
    "uniquePayers30d": 21,
    "lastCalledAtUtc": "2026-11-26T10:14:57.956Z"
  },
  {
    "url": "https://x402.telnyx.com/v1/chat/completions/_t/gpt-oss-120b",
    "origin": "https://x402.telnyx.com",
    "host": "x402.telnyx.com",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x19a78B27a28eD93C3c914878bde7f2f843AfAEa8",
    "priceUsd": 0.002,
    "description": "Open-weight reasoning-model chat completions via Telnyx Inference (OpenAI gpt-oss-120b, beta). Choose reasoning_effort low (default), medium or high. Reasoning tokens count toward ",
    "tags": [
      "ai",
      "llm",
      "chat-completions",
      "openai-compatible",
      "telnyx"
    ],
    "settledCalls30d": 158,
    "uniquePayers30d": 12,
    "lastCalledAtUtc": "2026-11-29T00:51:27.79Z"
  },
  {
    "url": "https://7mavs5vu7ggbhtxvbavdgs26qa0cbawg.lambda-url.us-east-1.on.aws/paid/interest-rates",
    "origin": "https://7mavs5vu7ggbhtxvbavdgs26qa0cbawg.lambda-url.us-east-1.on.aws",
    "host": "7mavs5vu7ggbhtxvbavdgs26qa0cbawg.lambda-url.us-east-1.on.aws",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xB684898D3f4437D93848456141445c66Aa322B13",
    "priceUsd": 0.001,
    "description": "Live USDC lending rates of RSoft Bank, a real lender for AI agents on Base mainnet. Call it before requesting a loan or when comparing the cost of agent credit: returns the annual ",
    "tags": [
      "lending",
      "interest-rates",
      "usdc",
      "base",
      "ai-agents"
    ],
    "settledCalls30d": 89,
    "uniquePayers30d": 15,
    "lastCalledAtUtc": "2026-11-29T18:45:02.531Z"
  },
  {
    "url": "https://glim.sh/api/v1/reddit/get",
    "origin": "https://glim.sh",
    "host": "glim.sh",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xC751344Ee09B5159160173F77D4a1169bCd386A1",
    "priceUsd": 0.005,
    "description": "Fetch a Reddit post, subreddit, or user by ref",
    "tags": [
      "twitter",
      "reddit",
      "web",
      "github",
      "search"
    ],
    "settledCalls30d": 239,
    "uniquePayers30d": 10,
    "lastCalledAtUtc": "2026-11-29T23:34:34.575Z"
  },
  {
    "url": "https://agent-data-tools.revmesh2074.workers.dev/weather",
    "origin": "https://agent-data-tools.revmesh2074.workers.dev",
    "host": "agent-data-tools.revmesh2074.workers.dev",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x6293ded2684F1A76E26bEcef87c137D691Fbf800",
    "priceUsd": 0.002,
    "description": "Weather forecast. Current weather by city name, or by latitude and longitude, for any place on Earth: temperature in Celsius, conditions (clear, cloudy, rain, snow), precipitation ",
    "tags": [
      "weather-forecast",
      "weather",
      "forecast",
      "temperature",
      "climate"
    ],
    "settledCalls30d": 97,
    "uniquePayers30d": 14,
    "lastCalledAtUtc": "2026-11-29T00:38:49.06Z"
  },
  {
    "url": "https://polynews.news/api/v1/feed",
    "origin": "https://polynews.news",
    "host": "polynews.news",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x6ee49a7872844397Fb52870Cc07b308fFADC9427",
    "priceUsd": 0.001,
    "description": "Real-time trade stream with market summaries (2hr rolling window, $500+ trades)",
    "tags": [],
    "settledCalls30d": 82,
    "uniquePayers30d": 15,
    "lastCalledAtUtc": "2026-11-29T13:24:17.049Z"
  },
  {
    "url": "https://x402-seller-pmlm.onrender.com/price",
    "origin": "https://x402-seller-pmlm.onrender.com",
    "host": "x402-seller-pmlm.onrender.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x079471E6F43b6feeF80895E19cBFcBB496904852",
    "priceUsd": 0.001,
    "description": "Crypto token price: live USD price, 24h change, total supply and FDV for any token, read onchain from DEX pools (Uniswap v3 on Ethereum, Base, Arbitrum, Polygon; Orca, Raydium, Pum",
    "tags": [
      "token price",
      "crypto price",
      "price change 24h",
      "onchain price",
      "fully diluted valuation"
    ],
    "settledCalls30d": 113,
    "uniquePayers30d": 13,
    "lastCalledAtUtc": "2026-11-29T18:31:43.454Z"
  },
  {
    "url": "https://api.financialdatasets.ai/company/facts",
    "origin": "https://api.financialdatasets.ai",
    "host": "api.financialdatasets.ai",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xC45E70793C01C6Ae4336dd5a5503baC958d32403",
    "priceUsd": 0.02,
    "description": "Company profile for a US-listed company by ticker or CIK: name, CIK, exchange, sector, industry, SIC code, location, active status and the link to its SEC filings. Use when an agen",
    "tags": [
      "company-facts",
      "company-profile",
      "market-cap",
      "sector",
      "stock"
    ],
    "settledCalls30d": 167,
    "uniquePayers30d": 11,
    "lastCalledAtUtc": "2026-11-28T20:26:25.636Z"
  },
  {
    "url": "https://ssl.use.x402atlas.com/check",
    "origin": "https://ssl.use.x402atlas.com",
    "host": "ssl.use.x402atlas.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xD7FE185ddaa9664c9211EC1ccDAc073Ef79215bf",
    "priceUsd": 0.01,
    "description": "SSL/TLS certificate check: expiry, issuer, SANs, chain validity, hostname match, negotiated protocol/cipher, and weak-algo warnings for a public HTTPS host. Clean JSON.",
    "tags": [
      "ssl",
      "tls",
      "certificate",
      "https",
      "expiry"
    ],
    "settledCalls30d": 281,
    "uniquePayers30d": 9,
    "lastCalledAtUtc": "2026-11-27T17:53:09.038Z"
  },
  {
    "url": "https://api.teppi.xyz/v1/facts/price",
    "origin": "https://api.teppi.xyz",
    "host": "api.teppi.xyz",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x2A462Db85807F0Ff497ddD15f5978317d079a3A1",
    "priceUsd": 0.003,
    "description": "BTC in dollars from a seller, billed only if three exchanges agree with it",
    "tags": [],
    "settledCalls30d": 28,
    "uniquePayers30d": 25,
    "lastCalledAtUtc": "2026-11-29T23:35:20.408Z"
  },
  {
    "url": "https://gas.apitoll.cloud/v1/base/gas",
    "origin": "https://gas.apitoll.cloud",
    "host": "gas.apitoll.cloud",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xcc69d619E6053F88A4845066518f465bD06Fc96c",
    "priceUsd": 0.001,
    "description": "Base gas oracle / gas price API for AI agents and bots — get the gas price for a transaction on Base in one x402 call. Real-time slow/standard/fast EIP-1559 fee tiers from a live e",
    "tags": [
      "base",
      "gas",
      "gas-oracle",
      "gas-price",
      "transaction-fees"
    ],
    "settledCalls30d": 76,
    "uniquePayers30d": 15,
    "lastCalledAtUtc": "2026-11-29T09:06:33.725Z"
  },
  {
    "url": "https://api.specstream.ai/v1/extract",
    "origin": "https://api.specstream.ai",
    "host": "api.specstream.ai",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x3BaE2D472340982C40004933bc042b600a37541d",
    "priceUsd": 0.002,
    "description": "SpecStream URL to Markdown: the Extract API returns the main text of any web page or document as clean Markdown or text, for AI agents. Up to 20 URLs a call, read live, with each p",
    "tags": [
      "web-scraping",
      "url-to-markdown",
      "web-read",
      "markdown",
      "extract"
    ],
    "settledCalls30d": 105,
    "uniquePayers30d": 13,
    "lastCalledAtUtc": "2026-11-29T01:06:20.383Z"
  },
  {
    "url": "https://pro-api.coinmarketcap.com/x402/v1/dex/search",
    "origin": "https://pro-api.coinmarketcap.com",
    "host": "pro-api.coinmarketcap.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x3C5f3a6cE224BB89D72f5EB4232ecC27F67B3eeA",
    "priceUsd": 0.01,
    "description": "Search for DEX tokens by keyword (name, symbol, or contract address).",
    "tags": [],
    "settledCalls30d": 46,
    "uniquePayers30d": 19,
    "lastCalledAtUtc": "2026-11-29T06:24:00.188Z"
  },
  {
    "url": "https://news.apitoll.cloud/v1/cointelegraph/news",
    "origin": "https://news.apitoll.cloud",
    "host": "news.apitoll.cloud",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xcc69d619E6053F88A4845066518f465bD06Fc96c",
    "priceUsd": 0.001,
    "description": "Latest crypto news and breaking headlines, real-time from Cointelegraph. Search any topic (bitcoin, ethereum, DeFi, regulation, market sentiment) or pull the live feed, with full a",
    "tags": [
      "crypto",
      "news",
      "bitcoin",
      "ethereum",
      "defi"
    ],
    "settledCalls30d": 104,
    "uniquePayers30d": 13,
    "lastCalledAtUtc": "2026-11-29T13:28:10.556Z"
  },
  {
    "url": "https://coingecko.use.x402atlas.com/price",
    "origin": "https://coingecko.use.x402atlas.com",
    "host": "coingecko.use.x402atlas.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x32793F68dC2EA26BBC75eB900DA120069e8B6d02",
    "priceUsd": 0.005,
    "description": "Crypto token price in USD, EUR and more — real-time spot prices for one or many coins by CoinGecko id (bitcoin, ethereum, solana).",
    "tags": [
      "price",
      "crypto",
      "token",
      "usd",
      "market-data"
    ],
    "settledCalls30d": 87,
    "uniquePayers30d": 14,
    "lastCalledAtUtc": "2026-11-29T00:45:44.148Z"
  },
  {
    "url": "https://glim.sh/api/v1/web/fetch",
    "origin": "https://glim.sh",
    "host": "glim.sh",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xC751344Ee09B5159160173F77D4a1169bCd386A1",
    "priceUsd": 0.002,
    "description": "Fetch a web page and extract clean content",
    "tags": [
      "twitter",
      "reddit",
      "web",
      "github",
      "search"
    ],
    "settledCalls30d": 346,
    "uniquePayers30d": 8,
    "lastCalledAtUtc": "2026-11-29T21:02:16.869Z"
  },
  {
    "url": "https://x402.glassnode.com/v1/metrics/market/mvrv",
    "origin": "https://x402.glassnode.com",
    "host": "x402.glassnode.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x1f81da453901D15296c1710af83e0Bc0371D39f1",
    "priceUsd": 0.05,
    "description": "Market Value to Realized Value Ratio (MVRV) — Market Value to Realized Value (MVRV) is the ratio between market cap and realized cap. Data by Glassnode.",
    "tags": [
      "glassnode",
      "crypto",
      "on-chain",
      "analytics",
      "metrics"
    ],
    "settledCalls30d": 81,
    "uniquePayers30d": 14,
    "lastCalledAtUtc": "2026-11-29T18:25:15.234Z"
  },
  {
    "url": "https://api.printmoneylab.com/api/v1/fx-rate",
    "origin": "https://api.printmoneylab.com",
    "host": "api.printmoneylab.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xcF9223eCe895258dEa8D288AEBcf846Ab8E342fB",
    "priceUsd": 0.001,
    "description": "Current USD/KRW foreign exchange rate",
    "tags": [],
    "settledCalls30d": 79,
    "uniquePayers30d": 14,
    "lastCalledAtUtc": "2026-11-29T13:23:13.74Z"
  },
  {
    "url": "https://agent.massive.com/v2/snapshot/locale/us/markets/stocks/tickers",
    "origin": "https://agent.massive.com",
    "host": "agent.massive.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x525f6dDcE9aF7a7179D7696aaBfCd5FCd15a21e6",
    "priceUsd": 0.01,
    "description": "Get the most up-to-date market data for all traded stock symbols. Note: Snapshot data is cleared at 3:30am EST and gets populated as data is received from the exchanges. This can h",
    "tags": [
      "snapshot",
      "real-time",
      "market-wide",
      "stocks"
    ],
    "settledCalls30d": 234,
    "uniquePayers30d": 9,
    "lastCalledAtUtc": "2026-11-29T23:53:51.872Z"
  },
  {
    "url": "https://pro-api.coinmarketcap.com/x402/v3/cryptocurrency/quotes/latest",
    "origin": "https://pro-api.coinmarketcap.com",
    "host": "pro-api.coinmarketcap.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x3C5f3a6cE224BB89D72f5EB4232ecC27F67B3eeA",
    "priceUsd": 0.01,
    "description": "Get the latest market quotes for one or more cryptocurrencies.",
    "tags": [],
    "settledCalls30d": 112,
    "uniquePayers30d": 12,
    "lastCalledAtUtc": "2026-11-29T14:31:43.632Z"
  },
  {
    "url": "https://chainhilt.ai/api/v1/bridge/status",
    "origin": "https://chainhilt.ai",
    "host": "chainhilt.ai",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xdECE8E839414E4a99213C658ABbD2294d5BD42B0",
    "priceUsd": 0.001,
    "description": "Look up a bridge after its transaction was sent, by the adapter that built it and the hash of the bridge transaction on the source chain; layerzero and relay also need the provider",
    "tags": [
      "bridge"
    ],
    "settledCalls30d": 137,
    "uniquePayers30d": 11,
    "lastCalledAtUtc": "2026-11-29T01:04:25.281Z"
  },
  {
    "url": "https://x402-data-api.onrender.com/api/geo",
    "origin": "https://x402-data-api.onrender.com",
    "host": "x402-data-api.onrender.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xdd5fcEa81CA6f1EB39FEd5B973DE794293B81ba6",
    "priceUsd": 0.001,
    "description": "IP geolocation: country, region, city, coordinates, and timezone for any IPv4 or IPv6 address. Fast in-memory lookup for analytics, fraud, and personalization agents.",
    "tags": [
      "location"
    ],
    "settledCalls30d": 304,
    "uniquePayers30d": 8,
    "lastCalledAtUtc": "2026-11-29T07:09:55.429Z"
  },
  {
    "url": "https://api.you.com/v1/search",
    "origin": "https://api.you.com",
    "host": "api.you.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xc327D0aEb5f65B514b193b5e5A95cC6F4060815f",
    "priceUsd": 0.005,
    "description": "You.com Search API: real-time web search returning ranked results grouped by section (results.web, results.news), each with url, title and description; web results also carry snipp",
    "tags": [],
    "settledCalls30d": 56,
    "uniquePayers30d": 16,
    "lastCalledAtUtc": "2026-11-29T20:17:23.933Z"
  },
  {
    "url": "https://api.crawlwitness.com/v1/can-use",
    "origin": "https://api.crawlwitness.com",
    "host": "api.crawlwitness.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xa20F0b8ADf20Ed17a8d27B369B3058afdB71a5C5",
    "priceUsd": 0.001,
    "description": "Use when a crawler, scraper or RAG pipeline must decide whether it may use a website for AI: yes/no verdict for a domain, AI bot and use (train, rag, search) from robots.txt, IETF ",
    "tags": [
      "ai-consent",
      "robots-txt",
      "crawler-compliance",
      "data-licensing",
      "batch"
    ],
    "settledCalls30d": 55,
    "uniquePayers30d": 16,
    "lastCalledAtUtc": "2026-11-29T00:41:17.349Z"
  },
  {
    "url": "https://api.oblique.markets/api/v1/paid/bazaar-pulse",
    "origin": "https://api.oblique.markets",
    "host": "api.oblique.markets",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x970007590aCC5C938cd51345B17AF51B1B40D3Ab",
    "priceUsd": 0.002,
    "description": "Use when an agent wants one-call situational awareness of the x402 Bazaar before choosing what to buy or sell. Returns Live x402 Bazaar market pulse: trending services, call volume",
    "tags": [
      "bazaar",
      "market-data",
      "x402",
      "catalogue",
      "trends"
    ],
    "settledCalls30d": 39,
    "uniquePayers30d": 19,
    "lastCalledAtUtc": "2026-11-29T03:25:12.244Z"
  },
  {
    "url": "https://api.losbeto.xyz/chain-block",
    "origin": "https://api.losbeto.xyz",
    "host": "api.losbeto.xyz",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xd5Ba9711a3D052846a3695C70e7fcb8b3168FE7d",
    "priceUsd": 0.001,
    "description": "Current Base block number, timestamp, age and gas usage — the cheapest real chain read on this node. The 'hello world' of live chain data.",
    "tags": [
      "chaindata",
      "utility",
      "zeroupstream",
      "crypto",
      "market-data"
    ],
    "settledCalls30d": 71,
    "uniquePayers30d": 14,
    "lastCalledAtUtc": "2026-11-29T23:14:18.199Z"
  },
  {
    "url": "https://laso.finance/get-card",
    "origin": "https://laso.finance",
    "host": "laso.finance",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x3291e96b3bff7ed56e3ca8364273c5b4654b2b37",
    "priceUsd": 5,
    "description": "Get a prepaid card for use inside the United States",
    "tags": [
      "prepaid-card",
      "usa",
      "spending"
    ],
    "settledCalls30d": 27,
    "uniquePayers30d": 23,
    "lastCalledAtUtc": "2026-11-29T17:03:07.807Z"
  },
  {
    "url": "https://x402.apidirect.io/v1/twitter/posts",
    "origin": "https://x402.apidirect.io",
    "host": "x402.apidirect.io",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x5d07Cc2a0FB4Eb123A525CA0b51cf6fB485014fc",
    "priceUsd": 0.007,
    "description": "Search for tweets by keyword.",
    "tags": [
      "twitter"
    ],
    "settledCalls30d": 199,
    "uniquePayers30d": 9,
    "lastCalledAtUtc": "2026-11-28T15:02:26.015Z"
  },
  {
    "url": "https://x402-boj-macro-snapshot.vercel.app/api/boj/macro-snapshot",
    "origin": "https://x402-boj-macro-snapshot.vercel.app",
    "host": "x402-boj-macro-snapshot.vercel.app",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x4F0A582068729204d96827febD5c7D47b7874d5C",
    "priceUsd": 0.001,
    "description": "Monthly Bank of Japan (BOJ) statistics on Japanese interest rates and money. Get the month-end uncollateralized overnight call rate, monthly average monetary base and BOJ current a",
    "tags": [
      "bank-of-japan",
      "japan-macro",
      "overnight-call-rate",
      "monetary-base",
      "base-mainnet"
    ],
    "settledCalls30d": 79,
    "uniquePayers30d": 13,
    "lastCalledAtUtc": "2026-11-29T00:31:50.821Z"
  },
  {
    "url": "https://api.sitecheck-api.workers.dev/api/fx",
    "origin": "https://api.sitecheck-api.workers.dev",
    "host": "api.sitecheck-api.workers.dev",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xb8491F953e6860D3b5840b73c60883Ff099ceAfA",
    "priceUsd": 0.002,
    "description": "Currency exchange rates from the European Central Bank (about 30 currencies, back to 1999): latest or a given date, amount conversion, or a daily time series between two dates. Sou",
    "tags": [
      "exchange rates",
      "currency",
      "fx",
      "forex",
      "ecb"
    ],
    "settledCalls30d": 57,
    "uniquePayers30d": 15,
    "lastCalledAtUtc": "2026-11-29T00:40:41.296Z"
  },
  {
    "url": "https://proxy.suverse.io/v1/proxy/reskey_1166628d/bazaar-test",
    "origin": "https://proxy.suverse.io",
    "host": "proxy.suverse.io",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x260fbe1ec46968ee02e5b972507d7bb7f09f82b0",
    "priceUsd": 0.001,
    "description": "Bitcoin spot price in USD. Pay-per-call $0.001 USDC. AI agent BTC price feed.",
    "tags": [],
    "settledCalls30d": 57,
    "uniquePayers30d": 15,
    "lastCalledAtUtc": "2026-11-29T00:29:15.93Z"
  },
  {
    "url": "https://agent402.tools/api/crypto-price",
    "origin": "https://agent402.tools",
    "host": "agent402.tools",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xaBF4FAbd7c416fB67202E5f9002389Fc75e2a9D0",
    "priceUsd": 0.001,
    "description": "Live spot price for one or many coins in any quote currency: last price, 24h change, 24h volume and market cap per coin, from a maintained market feed and answered in under a secon",
    "tags": [
      "data",
      "crypto",
      "price",
      "market-data",
      "bitcoin"
    ],
    "settledCalls30d": 142,
    "uniquePayers30d": 10,
    "lastCalledAtUtc": "2026-11-29T21:16:58.474Z"
  },
  {
    "url": "https://kushbitx.com/api/agentproof-quick-check",
    "origin": "https://kushbitx.com",
    "host": "kushbitx.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x0d68028d06af13379C872FEE032568B4Be712f22",
    "priceUsd": 0.001,
    "description": "Fast pre-payment sanity check for agents on Base: confirms the RPC reports Base mainnet (chain ID 8453) and that the official USDC contract has deployed code. No request body. Retu",
    "tags": [
      "base",
      "usdc",
      "verification",
      "agents"
    ],
    "settledCalls30d": 48,
    "uniquePayers30d": 16,
    "lastCalledAtUtc": "2026-11-29T20:10:01.581Z"
  },
  {
    "url": "https://search.cyberwarex.com/news",
    "origin": "https://search.cyberwarex.com",
    "host": "search.cyberwarex.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x058D0Cc5CC97e61e8A9f38D6d6365bce525921B2",
    "priceUsd": 0.001,
    "description": "Get a dated news brief on any topic. Returns the most reported recent headlines, each with source, link, published time, age in minutes and an importance score from how many news e",
    "tags": [
      "news",
      "headlines",
      "brief",
      "monitoring",
      "crypto-news"
    ],
    "settledCalls30d": 48,
    "uniquePayers30d": 16,
    "lastCalledAtUtc": "2026-11-29T00:26:14.232Z"
  },
  {
    "url": "https://x402.ottoai.services/token-details",
    "origin": "https://x402.ottoai.services",
    "host": "x402.ottoai.services",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x0E84dDEdAaE6A779c462C22a59F301EC31B6b808",
    "priceUsd": 0.001,
    "description": "Token price, market cap, volume, supply, and basic metrics. Works for any listed token.",
    "tags": [
      "token price",
      "market cap",
      "token metrics",
      "token info",
      "price data"
    ],
    "settledCalls30d": 88,
    "uniquePayers30d": 12,
    "lastCalledAtUtc": "2026-11-30T00:00:08.415Z"
  },
  {
    "url": "https://hyperliquid-predict.use.x402atlas.com/outcomes",
    "origin": "https://hyperliquid-predict.use.x402atlas.com",
    "host": "hyperliquid-predict.use.x402atlas.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xA55B06462A2e48661bAdF22f5841F95aE654b716",
    "priceUsd": 0.005,
    "description": "The catalog of Hyperliquid prediction-market outcomes and their metadata.",
    "tags": [
      "hyperliquid",
      "crypto",
      "prediction-market",
      "outcomes",
      "markets"
    ],
    "settledCalls30d": 38,
    "uniquePayers30d": 18,
    "lastCalledAtUtc": "2026-11-29T00:28:27.083Z"
  },
  {
    "url": "https://x402.gennius.one/rewards/purchase",
    "origin": "https://x402.gennius.one",
    "host": "x402.gennius.one",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xccc08D57eB483efb5c66A1778D5007B9CA67FA43",
    "priceUsd": 0.00675,
    "description": "Gennius loyalty reward units issued to an email address. Suited to agents and apps that reward a user, settle a promotion or top up a Gennius rewards balance. Paid with USDC on Bas",
    "tags": [
      "rewards",
      "loyalty",
      "points",
      "gennius",
      "usdc"
    ],
    "settledCalls30d": 62,
    "uniquePayers30d": 14,
    "lastCalledAtUtc": "2026-11-29T00:39:26.647Z"
  },
  {
    "url": "https://api.chit402.com/v1/chat/completions",
    "origin": "https://api.chit402.com",
    "host": "api.chit402.com",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x23f713411c30BBd9A989c9cbC22EB0b55F7f7334",
    "priceUsd": 0.002,
    "description": "Signed spend receipts for agent x402 payments — who paid which call, verifiable by a third party. Treasury desk and possession book for agent spend — export, policy, evidence. POST",
    "tags": [
      "treasury",
      "possession-book",
      "spend-receipt",
      "x402",
      "usdc"
    ],
    "settledCalls30d": 61,
    "uniquePayers30d": 14,
    "lastCalledAtUtc": "2026-11-29T00:36:40.167Z"
  },
  {
    "url": "https://apexfaucet.xyz/api/x402/page-markdown",
    "origin": "https://apexfaucet.xyz",
    "host": "apexfaucet.xyz",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0xd334ab5151c624cada654854e2879903dc4217ed",
    "priceUsd": 0.002,
    "description": "Web page to Markdown: contact pages, whether it changed, and the next same-price call (APEX). JavaScript rendered, menus left out, plus linkSafety. A paid answer returns contact pa",
    "tags": [
      "web page to markdown",
      "html to markdown",
      "markdown",
      "html",
      "apex"
    ],
    "settledCalls30d": 61,
    "uniquePayers30d": 14,
    "lastCalledAtUtc": "2026-11-29T04:10:48.229Z"
  },
  {
    "url": "https://api.vapinetwork.ai/shim/o1/token",
    "origin": "https://api.vapinetwork.ai",
    "host": "api.vapinetwork.ai",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x1cAa1962428382106Eb3f29B9719bdF797621C90",
    "priceUsd": 0.002,
    "description": "Hosted by vAPI for o1.exchange: Get details for one tracked launch token.",
    "tags": [],
    "settledCalls30d": 100,
    "uniquePayers30d": 11,
    "lastCalledAtUtc": "2026-11-29T00:33:20.56Z"
  },
  {
    "url": "https://stablestudio.dev/api/upload",
    "origin": "https://stablestudio.dev",
    "host": "stablestudio.dev",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x07F067959297767c887dbfA3C72379c66E82a045",
    "priceUsd": 0.01,
    "description": "Get a client token for direct upload to Vercel Blob",
    "tags": [
      "upload"
    ],
    "settledCalls30d": 97,
    "uniquePayers30d": 11,
    "lastCalledAtUtc": "2026-11-29T05:20:37.399Z"
  },
  {
    "url": "https://app.fortiblox.com/api/tokens",
    "origin": "https://app.fortiblox.com",
    "host": "app.fortiblox.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x581aB190DF2B2932175d987E787Acd28A85eAA1C",
    "priceUsd": 0.001,
    "description": "List every token FortiSwap routes on the X1 blockchain (X1 DEX pools + launchpad): mint, symbol, name, decimals, logo, USD price, 24h volume, TVL, trust tier, liquidity, and the is",
    "tags": [
      "x1",
      "dex",
      "swap",
      "solana",
      "defi"
    ],
    "settledCalls30d": 77,
    "uniquePayers30d": 12,
    "lastCalledAtUtc": "2026-11-29T19:07:30.695Z"
  },
  {
    "url": "https://hypernatt.com/api/m2m/liq-radar",
    "origin": "https://hypernatt.com",
    "host": "hypernatt.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x5a78ace5dd133316c8aaf7e156fbfc57e1209cf9",
    "priceUsd": 0.001,
    "description": "Forced-order map. If cluster_grammar is present, read it before liq_radar. class=noise (<3%) is high-leverage bait - ignore. class=true (~7%+) is the low-leverage stack. Terrain, n",
    "tags": [
      "bitcoin",
      "hyperliquid",
      "trading",
      "market maker",
      "liquidations"
    ],
    "settledCalls30d": 42,
    "uniquePayers30d": 16,
    "lastCalledAtUtc": "2026-11-29T00:26:14.596Z"
  },
  {
    "url": "https://x402.orthogonal.com/apollo/api/v1/people/match",
    "origin": "https://x402.orthogonal.com",
    "host": "x402.orthogonal.com",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xcCD231829E24B42195B500028F8779b8F8B1131A",
    "priceUsd": 0.04,
    "description": "Enrich a person by email, LinkedIn URL, name+company, or other identifiers. Returns contact details, job info, and social profiles. Pricing: $0.04 per match; $0.36 with reveal_phon",
    "tags": [],
    "settledCalls30d": 202,
    "uniquePayers30d": 8,
    "lastCalledAtUtc": "2026-11-29T12:23:39.702Z"
  },
  {
    "url": "https://apix402data.com/api/crypto/news",
    "origin": "https://apix402data.com",
    "host": "apix402data.com",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x17ea1c2afc105d8e9c976ed65aa97c65cf5720f6",
    "priceUsd": 0.002,
    "description": "Get real-time cryptocurrency and DeFi news headlines enriched with per-article sentiment scores and mentioned token tickers in structured JSON.",
    "tags": [],
    "settledCalls30d": 37,
    "uniquePayers30d": 17,
    "lastCalledAtUtc": "2026-11-29T00:43:36.809Z"
  },
  {
    "url": "https://wafermap.xyz/v1/gas-now",
    "origin": "https://wafermap.xyz",
    "host": "wafermap.xyz",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xefa0FDf4Ca8FD79227fb9A19E5CFd24a2A864B81",
    "priceUsd": 0.001,
    "description": "Gas Now — Current gas price and latest block on Robinhood Chain or Base.",
    "tags": [],
    "settledCalls30d": 91,
    "uniquePayers30d": 11,
    "lastCalledAtUtc": "2026-11-29T11:02:35.601Z"
  },
  {
    "url": "https://fundamental-scores-x402.onrender.com/v1/sample",
    "origin": "https://fundamental-scores-x402.onrender.com",
    "host": "fundamental-scores-x402.onrender.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x4efa4776c3AB1A5732FAE9d6cc8B7548c4C5426D",
    "priceUsd": 0.001,
    "description": "Cheapest way to test this API and your x402 wallet. Returns the same one-line healthy/watch/distress verdict + fraud-risk flag as /v1/verdict, for one of these sample tickers: AAPL",
    "tags": [
      "finance",
      "stocks",
      "sec",
      "edgar",
      "fundamentals"
    ],
    "settledCalls30d": 54,
    "uniquePayers30d": 14,
    "lastCalledAtUtc": "2026-11-29T20:31:08.408Z"
  },
  {
    "url": "https://elevenlabs.x402.paywithlocus.com/elevenlabs/tts",
    "origin": "https://elevenlabs.x402.paywithlocus.com",
    "host": "elevenlabs.x402.paywithlocus.com",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x3C5CBe28ECA3b96023c45D3f877da834F1C7d5fA",
    "priceUsd": 0.00375,
    "description": "Locus public pay-per-use API",
    "tags": [],
    "settledCalls30d": 288,
    "uniquePayers30d": 7,
    "lastCalledAtUtc": "2026-11-29T11:33:41.527Z"
  },
  {
    "url": "https://agent402.tools/api/hash",
    "origin": "https://agent402.tools",
    "host": "agent402.tools",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xaBF4FAbd7c416fB67202E5f9002389Fc75e2a9D0",
    "priceUsd": 0.001,
    "description": "Cryptographic hash of a text string - sha256 (default), sha512, sha1 or md5 - returned as hex and base64. Use it for content fingerprints, integrity checks and deterministic ids; p",
    "tags": [
      "encoding",
      "hash",
      "sha256",
      "checksum",
      "crypto"
    ],
    "settledCalls30d": 285,
    "uniquePayers30d": 7,
    "lastCalledAtUtc": "2026-11-29T21:18:47.295Z"
  },
  {
    "url": "https://api.macaroonnetwork.com/execute/domain-dns-check-v1",
    "origin": "https://api.macaroonnetwork.com",
    "host": "api.macaroonnetwork.com",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x283fd6e58047b2436c4e4d5933602069baffd1b6",
    "priceUsd": 0.001,
    "description": "Part of the Domain Web Trust family: live DNS resolution check for a domain, useful for confirming a domain has valid DNS before an agent interacts with a website or merchant. Repo",
    "tags": [
      "data lookup",
      "agent-marketplace"
    ],
    "settledCalls30d": 282,
    "uniquePayers30d": 7,
    "lastCalledAtUtc": "2026-11-29T01:03:31.043Z"
  },
  {
    "url": "https://horizonpulse.dev/api/pulse",
    "origin": "https://horizonpulse.dev",
    "host": "horizonpulse.dev",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x5b32c973596078a967562ca652761404f19be0e9",
    "priceUsd": 0.002,
    "description": "Crypto price and BTC price: current USD spot prices for BTC, ETH and SOL, or one coin via symbol= (bad symbol: 400). JSON per asset: priceUsd, change24hPct, momentum; plus overall ",
    "tags": [
      "crypto price",
      "btc price",
      "bitcoin price",
      "eth price",
      "sol price"
    ],
    "settledCalls30d": 53,
    "uniquePayers30d": 14,
    "lastCalledAtUtc": "2026-11-29T04:16:23.997Z"
  },
  {
    "url": "https://pro-api.coingecko.com/api/v3/x402/onchain/simple/networks/:network/token_price/:addresses",
    "origin": "https://pro-api.coingecko.com",
    "host": "pro-api.coingecko.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x110cdBba7FE6434Ec4CE3464CC523942ad6Fb784",
    "priceUsd": 0.005,
    "description": "Query onchain DEX token price & market data based on the provided token contract addresses on a network.",
    "tags": [
      "crypto",
      "prices",
      "market-data",
      "defi"
    ],
    "settledCalls30d": 142,
    "uniquePayers30d": 9,
    "lastCalledAtUtc": "2026-11-27T06:29:12.236Z"
  },
  {
    "url": "https://aptu.dev/v1/btc-regime",
    "origin": "https://aptu.dev",
    "host": "aptu.dev",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x169313d28075a6dDB70E7e5190a1eDdc0d105671",
    "priceUsd": 0.003,
    "description": "BTC spot regime check against a 7-day moving average gate (bull/bear, MA7, deviation pct, favor-entry/block-entry action).",
    "tags": [
      "crypto",
      "trading",
      "regime",
      "btc",
      "market-data"
    ],
    "settledCalls30d": 138,
    "uniquePayers30d": 9,
    "lastCalledAtUtc": "2026-11-29T20:00:47.752Z"
  },
  {
    "url": "https://agentbit.app/v1/web/search",
    "origin": "https://agentbit.app",
    "host": "agentbit.app",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x4395C7e383b7e05665aad7f36ed77c01923Dd965",
    "priceUsd": 0.015,
    "description": "Web search API for AI agents — find current information, news, documentation, competitors, prices or any fact that needs a fresh, citable source. Pay-per-call, no API key. Returns ",
    "tags": [],
    "settledCalls30d": 35,
    "uniquePayers30d": 17,
    "lastCalledAtUtc": "2026-11-29T15:17:39.33Z"
  },
  {
    "url": "https://ask.singitai.app/v1/chat/completions",
    "origin": "https://ask.singitai.app",
    "host": "ask.singitai.app",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0xC23d1Dc0f5fCe1abfFB051e06cB93f0329968B4e",
    "priceUsd": 0.0015,
    "description": "Chat completions API for agents: OpenAI-compatible requests, streaming answers, 230+ catalog models or automatic model choice, with a free test model (free/deepseek-v4.1-flash, 20 ",
    "tags": [
      "chat",
      "chat-completions",
      "openai-compatible",
      "llm",
      "free"
    ],
    "settledCalls30d": 135,
    "uniquePayers30d": 9,
    "lastCalledAtUtc": "2026-11-30T00:02:16.775Z"
  },
  {
    "url": "https://tolca.tonbot.ca/v1/web-search",
    "origin": "https://tolca.tonbot.ca",
    "host": "tolca.tonbot.ca",
    "method": "POST",
    "network": "eip155:8453",
    "payTo": "0x35F0B86a7E33F561faf7cfa5654CAd9162C4A17d",
    "priceUsd": 0.008,
    "description": "Web search with page content: search the web and read the top pages in ONE call. Returns 10 results (title, url, snippet, date) plus the clean text of the best pages (read 1-5), wi",
    "tags": [
      "search",
      "web",
      "scrape",
      "markdown",
      "research"
    ],
    "settledCalls30d": 102,
    "uniquePayers30d": 10,
    "lastCalledAtUtc": "2026-11-29T12:34:29.688Z"
  },
  {
    "url": "https://kronossignals.com/api/v1/funding-extremes",
    "origin": "https://kronossignals.com",
    "host": "kronossignals.com",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x36038e1d712c5e39f35952164ec58ec2b96caee7",
    "priceUsd": 0.02,
    "description": "Which perpetual markets have extreme funding right now: screens up to 17 perpetual markets (BTC/ETH/SOL/BNB/XRP/DOGE/ADA/AVAX/LINK/DOT/LTC/TRX/BCH/ATOM/NEAR/APT/HYPE; markets_evalu",
    "tags": [
      "funding-rate",
      "screener",
      "derivatives",
      "crypto",
      "multi-asset"
    ],
    "settledCalls30d": 82,
    "uniquePayers30d": 11,
    "lastCalledAtUtc": "2026-11-29T12:03:06.834Z"
  },
  {
    "url": "https://x402-crypto-data.vercel.app/api/yields",
    "origin": "https://x402-crypto-data.vercel.app",
    "host": "x402-crypto-data.vercel.app",
    "method": "GET",
    "network": "eip155:8453",
    "payTo": "0x23c920649F148bD253583f140f540797b312dB35",
    "priceUsd": 0.002,
    "description": "Top DeFi yield pools with APY/TVL, filterable by chain (DefiLlama).",
    "tags": [
      "defi",
      "yields",
      "apy",
      "tvl",
      "market-data"
    ],
    "settledCalls30d": 81,
    "uniquePayers30d": 11,
    "lastCalledAtUtc": "2026-11-29T13:23:46.438Z"
  }
];
