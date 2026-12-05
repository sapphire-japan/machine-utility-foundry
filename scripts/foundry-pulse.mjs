#!/usr/bin/env node
/**
 * Foundry Pulse v1.1.0 — Autonomous Health, OpenAPI 3.1, MCP 2025-03-26,
 * Edge Reputation ICP Anchor & Paginated Base Mainnet On-Chain USDC Auditor.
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
  720,
);
const CHUNK_BLOCKS = 8000n;
const EXCLUDED_SELF_WALLETS = new Set(
  (process.env.EXCLUDED_SELF_WALLETS || "")
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter((s) => /^0x[a-f0-9]{40}$/.test(s)),
);

const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const TRANSFER_TOPIC =
  "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef";
const RFC_EMAIL_RE = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}$/;

const PAID_ENDPOINTS = [
  "/v1/x402/recommend",
  "/v1/x402/route-plan",
  "/v1/state/budget-guard",
  "/v1/oracle/x402-counterparty",
  "/v1/guard/evm-preflight",
  "/v1/attest/artifact",
  "/v1/attest/bundle",
  "/v1/diff/breaking-openapi",
];

const PAID_MCP_TOOLS = [
  ["recommend_x402_api", { need: "weather" }],
  ["plan_safe_x402_failover_route", { need: "weather" }],
  [
    "stateful_budget_guard_icp",
    {
      vaultId: "pulse-v1",
      agentId: "pulse",
      nonce: "n1",
      action: "check",
      amountMicroUsd: 100,
      budgetCapMicroUsd: 1000,
    },
  ],
  ["oracle_x402_counterparty", { targetUrl: "https://x402.org" }],
  [
    "guard_evm_preflight_base",
    {
      from: "0x1111111111111111111111111111111111111111",
      to: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
    },
  ],
  ["attest_artifact_onchain_icp", { agentId: "pulse", artifactType: "probe", payload: { ok: true } }],
  [
    "attest_compliance_bundle_icp",
    { agentId: "pulse", artifactType: "probe", payload: { ok: true }, policy: { maxAmountUsd: 1 } },
  ],
  ["diff_breaking_openapi", { previous: { paths: {} }, current: { paths: {} } }],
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
    const totalLookbackBlocks = BigInt(Math.ceil(scanHours * 1800));
    const startBlock =
      latestBlock > totalLookbackBlocks ? latestBlock - totalLookbackBlocks : 0n;
    const paddedTo =
      "0x" + payToAddress.toLowerCase().replace(/^0x/, "").padStart(64, "0");

    let totalAtomic = 0n;
    let totalTransfers = 0;
    let externalAtomic = 0n;
    let externalTransfers = 0;
    const uniquePayers = new Set();
    const externalUniquePayers = new Set();
    const seenTxLogKeys = new Set();
    let chunksScanned = 0;
    const selfSet = new Set([payToAddress.toLowerCase(), ...EXCLUDED_SELF_WALLETS]);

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
          const amountVal = log.data ? BigInt(log.data) : 0n;
          totalAtomic += amountVal;
          const payerLower =
            Array.isArray(log.topics) && log.topics[1]
              ? "0x" + log.topics[1].slice(26).toLowerCase()
              : null;
          if (payerLower) {
            uniquePayers.add(payerLower);
            if (!selfSet.has(payerLower)) {
              externalTransfers += 1;
              externalAtomic += amountVal;
              externalUniquePayers.add(payerLower);
            }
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
      externalTransferCount: externalTransfers,
      externalUniquePayers: externalUniquePayers.size,
      externalInflowUsd: Number(externalAtomic) / 1_000_000,
      excludedSelfWalletCount: selfSet.size,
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
    openApiValid: false,
    mcpChecks: null,
    reputationLedger: null,
    x402PaywallChecks: [],
    verifyProxyAlive: false,
    icpDirectChecks: null,
    onChainRevenue: null,
  };

  // 1. Worker health
  const hRes = await fetch(`${BASE}/health`);
  const hBody = await hRes.json().catch(() => null);
  report.health = { status: hRes.status, body: hBody };

  // 2. OpenAPI 3.1 schema & email validation
  const oaRes = await fetch(`${BASE}/openapi.json`);
  const oaJson = await oaRes.json().catch(() => null);
  const contactEmail = oaJson?.info?.contact?.email || "";
  const has200OutputSchemas = PAID_ENDPOINTS.every((ep) =>
    Boolean(oaJson?.paths?.[ep]?.post?.responses?.["200"]?.content?.["application/json"]?.schema),
  );
  report.openApiValid =
    oaRes.status === 200 && RFC_EMAIL_RE.test(contactEmail) && has200OutputSchemas;

  // 3. Remote MCP 2025-03-26 compliance check (GET->405, CORS, free tool ok, unpaid paid-tool blocked with payTo)
  const mcpGetRes = await fetch(`${BASE}/mcp`, { method: "GET" });
  const mcpListRes = await fetch(`${BASE}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
  const mcpListJson = await mcpListRes.json().catch(() => ({}));
  const toolList = Array.isArray(mcpListJson?.result?.tools) ? mcpListJson.result.tools : [];

  const mcpFreeRes = await fetch(`${BASE}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/call",
      params: { name: "get_x402_reputation_stats", arguments: {} },
    }),
  });
  const mcpFreeJson = await mcpFreeRes.json().catch(() => ({}));

  const mcpPaidToolChecks = [];
  for (const [idx, [toolName, toolArgs]] of PAID_MCP_TOOLS.entries()) {
    const mcpPaidUnpaidRes = await fetch(`${BASE}/mcp`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 100 + idx,
        method: "tools/call",
        params: {
          name: toolName,
          arguments: toolArgs,
        },
      }),
    });
    const mcpPaidUnpaidJson = await mcpPaidUnpaidRes.json().catch(() => ({}));
    const sc = mcpPaidUnpaidJson?.result?.structuredContent;
    const toolOk =
      mcpPaidUnpaidRes.status === 200 &&
      sc?.paymentRequired === true &&
      typeof sc?.paymentRequiredHeaderBase64 === "string" &&
      sc.paymentRequiredHeaderBase64.length > 20 &&
      Array.isArray(sc?.accepts) &&
      sc.accepts.length >= 1 &&
      typeof sc?.payTo === "string" &&
      /^0x[a-fA-F0-9]{40}$/.test(sc.payTo) &&
      sc.payTo !== "0x0000000000000000000000000000000000000000";
    mcpPaidToolChecks.push({
      tool: toolName,
      status: mcpPaidUnpaidRes.status,
      ok: toolOk,
    });
  }

  report.mcpChecks = {
    getReturns405: mcpGetRes.status === 405,
    toolCount: toolList.length,
    allToolsHaveOutputSchema: toolList.length >= 12 && toolList.every((t) => Boolean(t.outputSchema)),
    freeDiscoveryToolWorks: mcpFreeJson?.result?.isError === false,
    paidBypassBlockedWithPayTo: mcpPaidToolChecks.every((t) => t.ok),
    paidToolChallengeChecks: mcpPaidToolChecks,
  };

  // 4. Reputation Ledger, Free Recommend Preview & Zero-Charge Empty Guarantee check
  const repRes = await fetch(`${BASE}/v1/oracle/reputation-stats`);
  const repJson = await repRes.json().catch(() => null);
  const prevRes = await fetch(`${BASE}/v1/x402/recommend-preview?need=twitter+search`);
  const prevJson = await prevRes.json().catch(() => null);
  const zeroMatchRes = await fetch(`${BASE}/v1/x402/recommend?need=zzznonexistent9999xyz`);
  const zeroMatchJson = await zeroMatchRes.json().catch(() => null);

  report.reputationLedger = {
    status: repRes.status,
    totalSweeps: repJson?.totalSweeps ?? 0,
    trackedEndpoints: repJson?.trackedEndpoints ?? 0,
    trackedMerchantWallets: repJson?.trackedMerchantWallets ?? 0,
    icpAnchorReceiptId: repJson?.icpAnchorReceiptId ?? null,
    updatedAtUtc: repJson?.updatedAtUtc ?? null,
    recommendPreviewMatches: prevJson?.matchCount ?? 0,
    zeroMatchUncharged200Ok:
      zeroMatchRes.status === 200 && zeroMatchJson?.charged === false,
  };

  // 5. All 6 production paid endpoints return HTTP 402 with PAYMENT-REQUIRED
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
        discoveredPayTo = "";
      }
    }
    report.x402PaywallChecks.push({
      endpoint: ep,
      status: res.status,
      hasPaymentHeader: Boolean(hdr),
      ok: res.status === 402 && Boolean(hdr),
    });
  }

  // 6. Zero-Cycle Query check through Worker ICP verification proxy
  const verifyTarget = repJson?.icpAnchorReceiptId || "icp-att-000000";
  const proxyRes = await fetch(`${BASE}/v1/verify/${encodeURIComponent(verifyTarget)}`);
  report.verifyProxyAlive = proxyRes.status === 200 || proxyRes.status === 404;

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

  // 7. Authoritative Paginated Base Mainnet on-chain USDC balance & inflow audit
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
  const mcpOk =
    report.mcpChecks.getReturns405 &&
    report.mcpChecks.allToolsHaveOutputSchema &&
    report.mcpChecks.freeDiscoveryToolWorks &&
    report.mcpChecks.paidBypassBlockedWithPayTo;
  const directLockFailed =
    VERIFY_ICP_WRITE_LOCKS &&
    ((report.icpDirectChecks?.oracle &&
      report.icpDirectChecks.oracle.writeProtected401 === false) ||
      (report.icpDirectChecks?.budgetGuard &&
        report.icpDirectChecks.budgetGuard.writeProtected401 === false));

  console.log(JSON.stringify(report, null, 2));

  if (
    !healthOk ||
    !report.openApiValid ||
    !mcpOk ||
    !all402Ok ||
    !report.verifyProxyAlive ||
    directLockFailed
  ) {
    console.error("PULSE ALERT: One or more x402/OpenAPI/MCP/ICP health checks failed.");
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("Pulse execution failed:", err);
  process.exit(1);
});
