#!/usr/bin/env node
/**
 * Foundry Pulse v1.0.1 — Autonomous Health, x402 Gate, Proxy &
 * Paginated Base Mainnet On-Chain USDC Revenue Auditor.
 *
 * Red-Team v2 Audit Fixes:
 *  1. Eliminates the 97% (163h) weekly blind spot by paginating `eth_getLogs`
 *     across `SCAN_HOURS` (default 8h for 6-hourly cron = 100% continuous coverage
 *     with 2h overlap; set `SCAN_HOURS=168` for full 7-day 302,400-block sweep)
 *     in safe 8,000-block RPC chunks with Base RPC failover.
 *  2. Stops burning ICP consensus Update Cycles on routine runs: verifies ICP
 *     reachability via the cached Query proxy (`GET /v1/verify/...`) and only sends
 *     direct canister POST lock probes when `VERIFY_ICP_WRITE_LOCKS=true`.
 *  3. Removes hardcoded raw `.icp0.io` canister IDs from source code.
 */

const BASE = (
  process.env.FOUNDRY_BASE_URL ||
  "https://machine-utility-foundry.meritoriousmatrix00.workers.dev"
).replace(/\/+$/, "");

const ICP = (process.env.ICP_ORACLE_URL || "").trim().replace(/\/+$/, "");
const ICP_BUDGET = (process.env.ICP_BUDGET_GUARD_URL || "").trim().replace(/\/+$/, "");
const VERIFY_ICP_WRITE_LOCKS =
  (process.env.VERIFY_ICP_WRITE_LOCKS || "false").toLowerCase() === "true";

const BASE_RPC_URLS = [
  process.env.BASE_RPC_URL,
  "https://mainnet.base.org",
  "https://base-rpc.publicnode.com",
].filter(Boolean);

const SCAN_HOURS = Math.min(
  Math.max(Number(process.env.SCAN_HOURS || "8"), 1),
  168,
);
const CHUNK_BLOCKS = 8000n; // Safely under 10k public RPC eth_getLogs block limit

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

async function baseRpcCall(method, params) {
  let lastErr = new Error("No Base RPC URL available");
  for (const url of BASE_RPC_URLS) {
    try {
      const res = await fetch(url, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      });
      if (!res.ok) throw new Error(`HTTP ${res.status} from ${url}`);
      const json = await res.json();
      if (json.error) throw new Error(json.error.message || "RPC error");
      if (!("result" in json)) throw new Error("Missing RPC result");
      return json.result;
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr;
}

async function queryBaseOnChainUsdcRevenue(payToAddress, scanHours) {
  try {
    const latestHex = await baseRpcCall("eth_blockNumber", []);
    const latestBlock = BigInt(latestHex);
    // Base Mainnet block time = 2.0s => 1,800 blocks/hour
    const totalLookbackBlocks = BigInt(Math.ceil(scanHours * 1800));
    const startBlock =
      latestBlock > totalLookbackBlocks ? latestBlock - totalLookbackBlocks : 0n;
    const paddedTo =
      "0x" + payToAddress.toLowerCase().replace(/^0x/, "").padStart(64, "0");

    let totalAtomic = 0n;
    let totalTransfers = 0;
    const uniquePayers = new Set();
    const seenTxLogKeys = new Set();
    let chunksScanned = 0;

    for (let cursor = startBlock; cursor <= latestBlock; cursor += CHUNK_BLOCKS) {
      const toBlock =
        cursor + CHUNK_BLOCKS - 1n < latestBlock
          ? cursor + CHUNK_BLOCKS - 1n
          : latestBlock;

      const logs = await baseRpcCall("eth_getLogs", [
        {
          address: BASE_USDC,
          fromBlock: "0x" + cursor.toString(16),
          toBlock: "0x" + toBlock.toString(16),
          topics: [TRANSFER_TOPIC, null, paddedTo],
        },
      ]);

      chunksScanned += 1;
      if (Array.isArray(logs)) {
        for (const log of logs) {
          const dedupKey = `${log.transactionHash || ""}:${log.logIndex || ""}`;
          if (seenTxLogKeys.has(dedupKey)) continue;
          seenTxLogKeys.add(dedupKey);
          totalTransfers += 1;
          if (log.data) totalAtomic += BigInt(log.data);
          if (Array.isArray(log.topics) && log.topics[1]) {
            uniquePayers.add("0x" + log.topics[1].slice(26).toLowerCase());
          }
        }
      }
    }

    const balanceData =
      "0x70a08231" + payToAddress.toLowerCase().replace(/^0x/, "").padStart(64, "0");
    const balHex = await baseRpcCall("eth_call", [
      { to: BASE_USDC, data: balanceData },
      "latest",
    ]);
    const balanceAtomic = balHex && balHex !== "0x" ? BigInt(balHex) : 0n;

    return {
      network: "eip155:8453",
      payTo: payToAddress,
      scanWindowHours: scanHours,
      chunksScanned,
      scannedBlocks: `${startBlock.toString()}..${latestBlock.toString()}`,
      windowTransferCount: totalTransfers,
      windowUniquePayers: uniquePayers.size,
      windowInflowUsd: Number(totalAtomic) / 1_000_000,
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
    verifyProxyAlive: false,
    icpDirectChecks: null,
    onChainRevenue: null,
  };

  // 1. Worker health
  const hRes = await fetch(`${BASE}/health`);
  const hBody = await hRes.json().catch(() => null);
  report.health = { status: hRes.status, body: hBody };

  // 2. Remote MCP check (verify 6 tools listed AND unpaid tools/call blocked)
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
      params: {
        name: "oracle_x402_counterparty",
        arguments: { targetUrl: "https://example.com" },
      },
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

  // 4. Zero-Cycle Query check through Worker ICP verification proxy (hides canister URL & costs 0 update cycles)
  const proxyRes = await fetch(`${BASE}/v1/verify/icp-att-000000`);
  report.verifyProxyAlive = proxyRes.status === 200 || proxyRes.status === 404;

  // 4b. Optional direct ICP checks ONLY when URLs are explicitly provided via env
  if (ICP || ICP_BUDGET) {
    report.icpDirectChecks = {};
    if (ICP) {
      const statsRes = await fetch(`${ICP}/api/stats`);
      let writeLockOk = null;
      if (VERIFY_ICP_WRITE_LOCKS) {
        const probeRes = await fetch(`${ICP}/api/attest`, {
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
        writeLockOk = probeRes.status === 401;
      }
      report.icpDirectChecks.oracle = {
        statsStatus: statsRes.status,
        writeProtected401: writeLockOk,
      };
    }
    if (ICP_BUDGET) {
      const bgHealthRes = await fetch(`${ICP_BUDGET}/api/health`);
      let writeLockOk = null;
      if (VERIFY_ICP_WRITE_LOCKS) {
        const probeRes = await fetch(`${ICP_BUDGET}/api/spend-check`, {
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
        writeLockOk = probeRes.status === 401;
      }
      report.icpDirectChecks.budgetGuard = {
        healthStatus: bgHealthRes.status,
        writeProtected401: writeLockOk,
      };
    }
  }

  // 5. Authoritative Paginated Base Mainnet on-chain USDC balance & inflow audit
  if (discoveredPayTo && /^0x[a-fA-F0-9]{40}$/.test(discoveredPayTo)) {
    report.onChainRevenue = await queryBaseOnChainUsdcRevenue(
      discoveredPayTo,
      SCAN_HOURS,
    );
  }

  const all402Ok = report.x402PaywallChecks.every((c) => c.ok);
  const healthOk =
    report.health?.status === 200 &&
    Boolean(report.health?.body?.icpOracleConfigured) &&
    Boolean(report.health?.body?.icpBudgetGuardConfigured);
  const directLockFailed =
    VERIFY_ICP_WRITE_LOCKS &&
    ((report.icpDirectChecks?.oracle &&
      report.icpDirectChecks.oracle.writeProtected401 === false) ||
      (report.icpDirectChecks?.budgetGuard &&
        report.icpDirectChecks.budgetGuard.writeProtected401 === false));

  console.log(JSON.stringify(report, null, 2));

  if (
    !healthOk ||
    !all402Ok ||
    !report.mcpFreeBypassBlocked ||
    !report.verifyProxyAlive ||
    directLockFailed
  ) {
    console.error("PULSE ALERT: One or more x402/MCP/ICP health checks failed.");
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("Pulse execution failed:", err);
  process.exit(1);
});
