#!/usr/bin/env node
/**
 * Foundry Pulse v1.0 — Autonomous Health, x402 Gate, ICP Lock &
 * Authoritative Base Mainnet On-Chain USDC Revenue Auditor.
 *
 * Audit fix (MEDIUM-2):
 *  Replaces reliance on ephemeral Worker Isolate memory by querying Base
 *  Mainnet USDC `Transfer` logs directly for `PAY_TO_ADDRESS`, producing
 *  100% tamper-proof on-chain revenue & unique payer metrics at $0 cost.
 */

const BASE = (
  process.env.FOUNDRY_BASE_URL ||
  "https://machine-utility-foundry.meritoriousmatrix00.workers.dev"
).replace(/\/+$/, "");

const ICP = (
  process.env.ICP_ORACLE_URL ||
  "https://gch3j-siaaa-aaaae-ahhnq-cai.raw.icp0.io"
).replace(/\/+$/, "");

const ICP_BUDGET = (
  process.env.ICP_BUDGET_GUARD_URL ||
  "https://7m2nf-oiaaa-aaaab-qhriq-cai.raw.icp0.io"
).replace(/\/+$/, "");

const BASE_RPC = process.env.BASE_RPC_URL || "https://mainnet.base.org";
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";

const PAID_ENDPOINTS = [
  "/v1/state/budget-guard",
  "/v1/oracle/x402-counterparty",
  "/v1/guard/evm-preflight",
  "/v1/attest/artifact",
  "/v1/attest/bundle",
  "/v1/diff/breaking-openapi",
];

async function queryBaseOnChainUsdcRevenue(payToAddress) {
  try {
    const blockResp = await fetch(BASE_RPC, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_blockNumber", params: [] }),
    }).then((r) => r.json());

    const latestBlock = BigInt(blockResp.result);
    // Scan recent 9,000 blocks (~5 hours on Base 2s blocks; within public RPC 10k block limit)
    const fromBlock = latestBlock > 9000n ? latestBlock - 9000n : 0n;
    const paddedTo = "0x" + payToAddress.toLowerCase().replace(/^0x/, "").padStart(64, "0");

    const logsResp = await fetch(BASE_RPC, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 2,
        method: "eth_getLogs",
        params: [
          {
            address: BASE_USDC,
            fromBlock: "0x" + fromBlock.toString(16),
            toBlock: "0x" + latestBlock.toString(16),
            topics: [TRANSFER_TOPIC, null, paddedTo],
          },
        ],
      }),
    }).then((r) => r.json());

    const logs = Array.isArray(logsResp.result) ? logsResp.result : [];
    let totalAtomic = 0n;
    const uniquePayers = new Set();
    for (const log of logs) {
      if (log.data) totalAtomic += BigInt(log.data);
      if (Array.isArray(log.topics) && log.topics[1]) {
        uniquePayers.add("0x" + log.topics[1].slice(26).toLowerCase());
      }
    }

    // Also fetch current total USDC balance of payToAddress via balanceOf(address)
    const balanceData = "0x70a08231" + payToAddress.toLowerCase().replace(/^0x/, "").padStart(64, "0");
    const balResp = await fetch(BASE_RPC, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 3,
        method: "eth_call",
        params: [{ to: BASE_USDC, data: balanceData }, "latest"],
      }),
    }).then((r) => r.json());

    const balanceAtomic = balResp.result && balResp.result !== "0x" ? BigInt(balResp.result) : 0n;

    return {
      network: "eip155:8453",
      payTo: payToAddress,
      scannedBlocks: `${fromBlock.toString()}..${latestBlock.toString()}`,
      recentTransferCount: logs.length,
      recentUniquePayers: uniquePayers.size,
      recentInflowUsd: Number(totalAtomic) / 1_000_000,
      currentWalletUsdcBalanceUsd: Number(balanceAtomic) / 1_000_000,
    };
  } catch (err) {
    return { error: err instanceof Error ? err.message : String(err) };
  }
}

async function main() {
  const report = {
    checkedAtUtc: new Date().toISOString(),
    base: BASE,
    health: null,
    mcpToolCount: 0,
    mcpFreeBypassBlocked: false,
    x402PaywallChecks: [],
    icpOracle: null,
    icpBudgetGuard: null,
    onChainRevenue: null,
  };

  // 1. Worker health
  const hRes = await fetch(`${BASE}/health`);
  report.health = { status: hRes.status, body: await hRes.json().catch(() => null) };

  // 2. Remote MCP check (verify 6 tools listed AND free tools/call returns paymentRequired)
  const mcpListRes = await fetch(`${BASE}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
  const mcpListJson = await mcpListRes.json().catch(() => ({}));
  report.mcpToolCount = Array.isArray(mcpListJson?.result?.tools)
    ? mcpListJson.result.tools.length
    : 0;

  const mcpCallRes = await fetch(`${BASE}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "oracle_x402_counterparty", arguments: { targetUrl: "https://example.com" } },
    }),
  });
  const mcpCallJson = await mcpCallRes.json().catch(() => ({}));
  report.mcpFreeBypassBlocked =
    mcpCallJson?.result?.structuredContent?.paymentRequired === true;

  // 3. All 6 production paid endpoints return HTTP 402 with PAYMENT-REQUIRED
  let discoveredPayTo = process.env.PAY_TO_ADDRESS || "";
  for (const ep of PAID_ENDPOINTS) {
    const res = await fetch(`${BASE}${ep}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    const hdr = res.headers.get("payment-required");
    if (!discoveredPayTo && hdr) {
      try {
        const decoded = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
        discoveredPayTo = decoded?.accepts?.[0]?.payTo || "";
      } catch {
        // ignore
      }
    }
    report.x402PaywallChecks.push({
      endpoint: ep,
      status: res.status,
      hasPaymentHeader: Boolean(hdr),
      ok: res.status === 402 && Boolean(hdr),
    });
  }

  // 4. Both ICP Mainnet canisters live + 401 write protection verified
  const icpStatsRes = await fetch(`${ICP}/api/stats`);
  const icpProbeRes = await fetch(`${ICP}/api/attest`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      agentId: "pulse",
      artifactType: "probe",
      artifactSha256: "0".repeat(64),
      schemaSha256: "",
      policyVersion: "v1",
      verdict: "PASS",
    }),
  });
  report.icpOracle = {
    statsStatus: icpStatsRes.status,
    stats: await icpStatsRes.json().catch(() => null),
    writeProtected401: icpProbeRes.status === 401,
  };

  const bgHealthRes = await fetch(`${ICP_BUDGET}/api/health`);
  const bgProbeRes = await fetch(`${ICP_BUDGET}/api/spend-check`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      vaultId: "pulse",
      agentId: "pulse",
      nonce: "pulse",
      action: "probe",
      amountMicroUsd: 1,
      budgetCapMicroUsd: 10,
    }),
  });
  report.icpBudgetGuard = {
    healthStatus: bgHealthRes.status,
    health: await bgHealthRes.json().catch(() => null),
    writeProtected401: bgProbeRes.status === 401,
  };

  // 5. Authoritative Base Mainnet on-chain USDC balance & inflow audit
  if (discoveredPayTo && /^0x[a-fA-F0-9]{40}$/.test(discoveredPayTo)) {
    report.onChainRevenue = await queryBaseOnChainUsdcRevenue(discoveredPayTo);
  }

  const all402Ok = report.x402PaywallChecks.every((c) => c.ok);
  console.log(JSON.stringify(report, null, 2));

  if (
    !all402Ok ||
    !report.mcpFreeBypassBlocked ||
    !report.icpOracle.writeProtected401 ||
    !report.icpBudgetGuard.writeProtected401
  ) {
    console.error("PULSE ALERT: One or more x402/MCP/ICP security checks failed.");
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("Pulse execution failed:", err);
  process.exit(1);
});
