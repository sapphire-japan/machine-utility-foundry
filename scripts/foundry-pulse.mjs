#!/usr/bin/env node
/**
 * Foundry Pulse — Autonomous Health, x402 Gate & Natural Selection Auditor.
 * Runs locally (`npm.cmd run pulse`) or in GitHub Actions (free tier cron).
 *
 * Optional env vars:
 *   FOUNDRY_BASE_URL (default: https://machine-utility-foundry.meritoriousmatrix00.workers.dev)
 *   ICP_ORACLE_URL   (default: https://gch3j-siaaa-aaaae-ahhnq-cai.raw.icp0.io)
 *   ADMIN_SECRET     (optional: fetches /admin/metrics natural selection report)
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

const ADMIN_SECRET = process.env.ADMIN_SECRET || "";

const PAID_ENDPOINTS = [
  "/v1/validate/schema",
  "/v1/validate/cron",
  "/v1/validate/ledger",
  "/v1/allocate/proportional",
  "/v1/attest/artifact",
  "/v1/guard/policy",
  "/v1/diff/breaking-openapi",
  "/v1/solve/constraints",
  "/v1/solve/schedule-windows",
  "/v1/attest/bundle",
  "/v1/state/budget-guard",
];

async function main() {
  const report = {
    checkedAtUtc: new Date().toISOString(),
    base: BASE,
    health: null,
    mcpToolCount: 0,
    x402PaywallChecks: [],
    icpOracle: null,
    naturalSelection: null,
  };

  // 1. Worker health
  const hRes = await fetch(`${BASE}/health`);
  report.health = { status: hRes.status, body: await hRes.json().catch(() => null) };

  // 2. Remote MCP check
  const mcpRes = await fetch(`${BASE}/mcp`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/list" }),
  });
  const mcpJson = await mcpRes.json().catch(() => ({}));
  report.mcpToolCount = Array.isArray(mcpJson?.result?.tools)
    ? mcpJson.result.tools.length
    : 0;

  // 3. All 10 paid endpoints return HTTP 402 with PAYMENT-REQUIRED
  for (const ep of PAID_ENDPOINTS) {
    const res = await fetch(`${BASE}${ep}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    report.x402PaywallChecks.push({
      endpoint: ep,
      status: res.status,
      hasPaymentHeader: Boolean(res.headers.get("payment-required")),
      ok: res.status === 402 && Boolean(res.headers.get("payment-required")),
    });
  }

  // 4. ICP Mainnet Oracle stats + 401 lock verification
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

  // 4b. Gen-3 ICP Budget Guard canister health + 401 lock verification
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

  // 5. Optional natural selection metrics (when ADMIN_SECRET is supplied)
  if (ADMIN_SECRET) {
    const mRes = await fetch(`${BASE}/admin/metrics`, {
      headers: { "X-Admin-Secret": ADMIN_SECRET },
    });
    report.naturalSelection = {
      status: mRes.status,
      body: await mRes.json().catch(() => null),
    };
  }

  const all402Ok = report.x402PaywallChecks.every((c) => c.ok);
  console.log(JSON.stringify(report, null, 2));

  if (!all402Ok || !report.icpOracle.writeProtected401 || !report.icpBudgetGuard.writeProtected401) {
    console.error("PULSE ALERT: One or more x402/ICP checks failed.");
    process.exit(1);
  }
}

main().catch((err) => {
  console.error("Pulse execution failed:", err);
  process.exit(1);
});
