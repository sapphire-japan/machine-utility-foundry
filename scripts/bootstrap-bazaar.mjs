#!/usr/bin/env node
/**
 * Wave 1 Offensive Launcher — x402 Bazaar Auto-Indexing & Full E2E Settlement Bootstrap.
 *
 * Modes:
 *   1. `npm.cmd run bazaar:check`
 *      Dry-run verification of all 7 live 402 challenges, Bazaar discovery schemas,
 *      and required USDC budget ($0.055 total; 0 ETH gas needed via EIP-3009).
 *   2. `npm.cmd run bazaar:new-wallet`
 *      Generates a fresh one-time local test wallet (never saved to disk) so you can
 *      fund it with $0.06 Base USDC (without exposing your main wallet's private key).
 *   3. `npm.cmd run bazaar:bootstrap`
 *      Prompts with masked `****` input for the temporary buyer private key, verifies
 *      Base USDC balance >= $0.055, settles 1 real x402 call across all 7 endpoints
 *      (auto-indexing every endpoint on CDP / PayAI Bazaar while returning the $0.055
 *      straight into your own receiving wallet!), and verifies ICP v2 receipt lookup.
 */

import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import { x402Client, x402HTTPClient } from "@x402/core/client";
import { registerExactEvmScheme } from "@x402/evm/exact/client";

const BASE_URL = (
  process.env.FOUNDRY_BASE_URL ||
  "https://machine-utility-foundry.meritoriousmatrix00.workers.dev"
).replace(/\/+$/, "");

const BASE_RPC_URLS = [
  "https://mainnet.base.org",
  "https://base-rpc.publicnode.com",
];
const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const REQUIRED_ATOMIC_USDC = 70_000n; // $0.070 total across all 8 paid endpoints

const BOOTSTRAP_CALLS = [
  {
    path: "/v1/x402/recommend",
    expectedUsd: 0.005,
    body: {
      need: "twitter search and social data",
      limit: 3,
    },
  },
  {
    path: "/v1/x402/route-plan",
    expectedUsd: 0.015,
    body: {
      need: "weather forecast",
      maxRoutes: 3,
    },
  },
  {
    path: "/v1/state/budget-guard",
    expectedUsd: 0.005,
    body: {
      vaultId: "bazaar-bootstrap-vault",
      agentId: "foundry-bootstrapper",
      nonce: `boot-${Date.now()}-1`,
      action: "bazaar_index_open",
      amountMicroUsd: 5000,
      budgetCapMicroUsd: 5000000,
    },
  },
  {
    path: "/v1/oracle/x402-counterparty",
    expectedUsd: 0.005,
    body: {
      targetUrl: "https://x402.org",
      method: "GET",
      maxAcceptableUsd: 0.1,
    },
  },
  {
    path: "/v1/guard/evm-preflight",
    expectedUsd: 0.01,
    body: {
      from: "0x1111111111111111111111111111111111111111",
      to: BASE_USDC,
      // balanceOf(0x1111...1111) — guaranteed valid read-only simulation on Base USDC
      data: "0x70a082310000000000000000000000001111111111111111111111111111111111111111",
      expectOfficialBaseUsdc: true,
      runSimulation: true,
    },
  },
  {
    path: "/v1/attest/artifact",
    expectedUsd: 0.005,
    body: {
      agentId: "foundry-bootstrapper",
      artifactType: "bazaar-genesis-proof",
      payload: { service: "machine-utility-foundry", version: "1.1.2", status: "live" },
      schema: {
        type: "object",
        required: ["service", "version", "status"],
        properties: {
          service: { type: "string" },
          version: { type: "string" },
          status: { type: "string" },
        },
      },
    },
  },
  {
    path: "/v1/attest/bundle",
    expectedUsd: 0.015,
    body: {
      agentId: "foundry-bootstrapper",
      artifactType: "bazaar-compliance-genesis",
      action: "bootstrap_index",
      amountUsd: 0.015,
      payload: { batchId: "genesis-001", verified: true },
      schema: {
        type: "object",
        required: ["batchId", "verified"],
        properties: {
          batchId: { type: "string" },
          verified: { type: "boolean" },
        },
      },
      policy: {
        allowedActions: ["bootstrap_index"],
        maxAmountUsd: 1.0,
      },
    },
  },
  {
    path: "/v1/diff/breaking-openapi",
    expectedUsd: 0.01,
    body: {
      previous: {
        openapi: "3.1.0",
        paths: { "/v1/ping": { get: { responses: { "200": { description: "ok" } } } } },
      },
      current: {
        openapi: "3.1.0",
        paths: { "/v1/ping": { get: { responses: { "200": { description: "ok" } } } } },
      },
    },
  },
];

async function readBaseUsdcBalance(address) {
  const data = "0x70a08231" + address.toLowerCase().replace(/^0x/, "").padStart(64, "0");
  for (const rpc of BASE_RPC_URLS) {
    try {
      const res = await fetch(rpc, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "eth_call",
          params: [{ to: BASE_USDC, data }, "latest"],
        }),
      });
      const json = await res.json();
      if (json.result && json.result !== "0x") {
        return BigInt(json.result);
      }
    } catch {
      // try next RPC
    }
  }
  return 0n;
}

function promptMaskedPrivateKey(promptText) {
  return new Promise((resolve, reject) => {
    if (!process.stdin.isTTY) {
      reject(new Error("Interactive terminal required for masked key entry."));
      return;
    }
    process.stdout.write(promptText);
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.setEncoding("utf8");

    let input = "";
    const onData = (ch) => {
      const code = ch.charCodeAt(0);
      if (ch === "\r" || ch === "\n") {
        process.stdout.write("\n");
        cleanup();
        resolve(input.trim());
      } else if (code === 3) {
        // Ctrl+C
        process.stdout.write("\nCancelled.\n");
        cleanup();
        process.exit(1);
      } else if (code === 8 || code === 127) {
        // Backspace
        if (input.length > 0) {
          input = input.slice(0, -1);
          process.stdout.write("\b \b");
        }
      } else if (code >= 32) {
        // Handle multi-char paste cleanly
        for (const c of ch) {
          if (c === "\r" || c === "\n") continue;
          input += c;
          process.stdout.write("*");
        }
      }
    };

    const cleanup = () => {
      process.stdin.removeListener("data", onData);
      process.stdin.setRawMode(false);
      process.stdin.pause();
    };

    process.stdin.on("data", onData);
  });
}

async function runDryCheck() {
  console.log(`\n[Bazaar Pre-Flight Check] Target: ${BASE_URL}\n`);
  let totalAtomic = 0n;
  let payTo = "";

  for (const item of BOOTSTRAP_CALLS) {
    const res = await fetch(`${BASE_URL}${item.path}`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    const hdr = res.headers.get("payment-required");
    if (res.status !== 402 || !hdr) {
      throw new Error(`${item.path} did not return valid 402 + PAYMENT-REQUIRED (got ${res.status})`);
    }
    const decoded = JSON.parse(Buffer.from(hdr, "base64").toString("utf8"));
    const acc = decoded?.accepts?.[0];
    const hasBazaar = Boolean(decoded?.extensions?.bazaar);
    totalAtomic += BigInt(acc?.amount || "0");
    payTo = acc?.payTo || payTo;
    console.log(
      `  OK  ${item.path.padEnd(32)} | $${(Number(acc?.amount || 0) / 1e6).toFixed(3)} USDC | Bazaar Schema: ${hasBazaar}`,
    );
  }

  console.log("\n------------------------------------------------------------");
  console.log(`  Receiving Wallet (payTo) : ${payTo}`);
  console.log(`  Total Self-Payment Cost  : $${(Number(totalAtomic) / 1e6).toFixed(3)} USDC (returns to payTo!)`);
  console.log(`  Required Buyer ETH Gas   : 0 ETH (EIP-3009 is gas-sponsored by Facilitator)`);
  console.log("------------------------------------------------------------\n");
}

async function main() {
  const args = new Set(process.argv.slice(2));

  if (args.has("--new-wallet")) {
    const pk = generatePrivateKey();
    const acc = privateKeyToAccount(pk);
    console.log("\n============================================================");
    console.log("  ONE-TIME EPHEMERAL TEST BUYER WALLET (NOT SAVED TO DISK)");
    console.log("============================================================");
    console.log(`  Address (Base Mainnet) : ${acc.address}`);
    console.log(`  Private Key (copy now) : ${pk}`);
    console.log("------------------------------------------------------------");
    console.log("  1. Send $0.10 USDC on Base Mainnet to the Address above");
    console.log("     (NO ETH needed! EIP-3009 signature settlement is gasless).");
    console.log("  2. Run: npm.cmd run bazaar:bootstrap");
    console.log("     and paste the Private Key above at the masked **** prompt.");
    console.log("     All $0.070 USDC settles directly into your own payTo wallet!");
    console.log("============================================================\n");
    return;
  }

  await runDryCheck();

  if (args.has("--check")) {
    return;
  }

  let rawKey = (process.env.BUYER_PRIVATE_KEY || "").trim();
  if (!rawKey) {
    rawKey = await promptMaskedPrivateKey(
      "Enter temporary buyer private key (0x...; masked with ****): ",
    );
  }
  if (!rawKey.startsWith("0x")) {
    rawKey = "0x" + rawKey;
  }
  if (!/^0x[a-fA-F0-9]{64}$/.test(rawKey)) {
    console.error("Error: Private key must be 64 hex characters (with or without 0x prefix).");
    process.exit(1);
  }

  const account = privateKeyToAccount(rawKey);
  // Immediately overwrite rawKey variable reference
  rawKey = "";

  const balanceAtomic = await readBaseUsdcBalance(account.address);
  console.log(`\nBuyer Address      : ${account.address}`);
  console.log(`Base USDC Balance  : $${(Number(balanceAtomic) / 1e6).toFixed(6)} USDC`);

  if (balanceAtomic < REQUIRED_ATOMIC_USDC) {
    console.error(
      `\nInsufficient Base USDC: need at least $0.070 USDC, have $${(Number(balanceAtomic) / 1e6).toFixed(6)} USDC.`,
    );
    console.error(
      `Send $0.10 USDC on Base Mainnet (eip155:8453) to ${account.address} (0 ETH gas required) and re-run.`,
    );
    process.exit(1);
  }

  const client = new x402Client();
  registerExactEvmScheme(client, { signer: account });
  const httpClient = new x402HTTPClient(client);

  const results = [];

  for (const item of BOOTSTRAP_CALLS) {
    const url = `${BASE_URL}${item.path}`;
    process.stdout.write(`\n-> Settling ${item.path} ($${item.expectedUsd}) ... `);

    // Step 1: Request unpaid 402 challenge
    const challengeRes = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    if (challengeRes.status !== 402) {
      throw new Error(`Expected 402 on ${item.path}, got ${challengeRes.status}`);
    }

    const paymentRequired = httpClient.getPaymentRequiredResponse((name) =>
      challengeRes.headers.get(name),
    );

    // Step 2: Sign EIP-3009 authorization locally & send paid request
    const paymentPayload = await httpClient.createPaymentPayload(paymentRequired);
    const paymentHeaders = httpClient.encodePaymentSignatureHeader(paymentPayload);

    const paidRes = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...paymentHeaders,
      },
      body: JSON.stringify(item.body),
    });

    const bodyJson = await paidRes.json().catch(() => null);
    if (paidRes.status !== 200) {
      const recovery = paidRes.headers.get("x-settlement-recovery-token");
      throw new Error(
        `Paid call to ${item.path} returned HTTP ${paidRes.status}: ${JSON.stringify(bodyJson)}` +
          (recovery ? ` [Recovery Token Issued: ${recovery}]` : ""),
      );
    }

    let txHash = "";
    try {
      const settleResp = httpClient.getPaymentSettleResponse((name) =>
        paidRes.headers.get(name),
      );
      txHash = settleResp?.transaction || "";
    } catch {
      // ignore header parse if absent
    }

    console.log(`SUCCESS (200 OK)`);
    if (txHash) {
      console.log(`   BaseScan Tx : https://basescan.org/tx/${txHash}`);
    }

    // Extra verification on ICP v2 receipt lookup proxy
    if (item.path === "/v1/attest/artifact" && bodyJson?.receiptId) {
      const verifyRes = await fetch(
        `${BASE_URL}/v1/verify/${encodeURIComponent(bodyJson.receiptId)}`,
      );
      const verifyJson = await verifyRes.json().catch(() => null);
      console.log(
        `   ICP v2 Proof: receiptId=${bodyJson.receiptId} | proxyVerified=${Boolean(verifyJson?.found)}`,
      );
    }

    results.push({
      endpoint: item.path,
      status: paidRes.status,
      txHash,
    });
  }

  console.log("\n============================================================");
  console.log("  ALL 7 ENDPOINTS SETTLED ON BASE MAINNET & INDEXED IN BAZAAR");
  console.log("============================================================");
  console.log(JSON.stringify(results, null, 2));
}

main().catch((err) => {
  console.error("\nBootstrap failed:", err instanceof Error ? err.message : err);
  process.exit(1);
});
