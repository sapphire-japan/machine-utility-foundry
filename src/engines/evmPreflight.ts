import { canonicalHash } from "./canonical.js";

/**
 * Killer Engine 2 ($0.02): Base Mainnet EVM Transaction Preflight Safety Gate.
 *
 * Uses live Base Mainnet RPC (`eth_getCode` + `eth_call` simulation) combined
 * with deterministic 4-byte ABI decoding (zero LLM cost) to catch catastrophic
 * autonomous agent wallet errors BEFORE signing/broadcasting:
 *  - Unlimited ERC-20 approve (uint256.max / > 2^250)
 *  - Unlimited NFT setApprovalForAll(..., true)
 *  - Permit2 dangerous allowance delegations
 *  - Sending ERC-20 calldata to an EOA (no bytecode) or counterfeit USDC contract
 *  - Live eth_call execution revert prediction (saves wasted gas & stuck flows)
 */

const BASE_MAINNET_RPC = "https://mainnet.base.org";
const OFFICIAL_BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const UNLIMITED_THRESHOLD = (1n << 250n);

export interface EvmPreflightRequest {
  from: string;
  to: string;
  data?: string;
  valueWei?: string;
  expectOfficialBaseUsdc?: boolean;
  maxErc20AmountAtomic?: string;
  runSimulation?: boolean;
}

export interface EvmRiskFinding {
  code: string;
  severity: "CRITICAL" | "HIGH" | "WARN";
  message: string;
}

export interface EvmPreflightResult {
  decision: "ALLOW" | "DENY";
  network: "eip155:8453";
  decodedCall: {
    selector: string | null;
    signature: string | null;
    spenderOrRecipient: string | null;
    amountAtomic: string | null;
  };
  onChainChecks: {
    targetIsContract: boolean | null;
    simulationRan: boolean;
    simulationSucceeded: boolean | null;
    revertReason: string | null;
  };
  findings: EvmRiskFinding[];
  preflightSha256: string;
  evaluatedAtUtc: string;
}

const ADDR_RE = /^0x[a-fA-F0-9]{40}$/;
const HEX_RE = /^0x[a-fA-F0-9]*$/;

function decodeAddressWord(wordHex: string): string {
  return "0x" + wordHex.slice(24, 64).toLowerCase();
}

function decodeUint256Word(wordHex: string): bigint {
  return BigInt("0x" + (wordHex || "0"));
}

async function rpcCall(method: string, params: unknown[]): Promise<{ result?: unknown; error?: { message?: string; data?: string } }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 3500);
  try {
    const res = await fetch(BASE_MAINNET_RPC, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: controller.signal,
    });
    return (await res.json()) as { result?: unknown; error?: { message?: string; data?: string } };
  } finally {
    clearTimeout(timer);
  }
}

export async function runEvmPreflightGuard(
  req: EvmPreflightRequest,
): Promise<EvmPreflightResult> {
  const evaluatedAtUtc = new Date().toISOString();
  const findings: EvmRiskFinding[] = [];

  const from = (req.from ?? "").trim();
  const to = (req.to ?? "").trim();
  const data = (req.data ?? "0x").trim();
  const valueWeiStr = (req.valueWei ?? "0").trim();

  if (!ADDR_RE.test(from)) {
    findings.push({ code: "INVALID_FROM_ADDRESS", severity: "CRITICAL", message: `Invalid 'from' address: "${from}"` });
  }
  if (!ADDR_RE.test(to)) {
    findings.push({ code: "INVALID_TO_ADDRESS", severity: "CRITICAL", message: `Invalid 'to' address: "${to}"` });
  } else if (to.toLowerCase() === "0x0000000000000000000000000000000000000000") {
    findings.push({ code: "ZERO_ADDRESS_TARGET", severity: "CRITICAL", message: "Target address is the zero burn address" });
  }
  if (!HEX_RE.test(data) || data.length % 2 !== 0) {
    findings.push({ code: "INVALID_CALLDATA_HEX", severity: "CRITICAL", message: "Calldata must be valid even-length 0x hex" });
  }

  let valueHex = "0x0";
  try {
    const wei = BigInt(valueWeiStr);
    if (wei < 0n) throw new Error("negative");
    valueHex = "0x" + wei.toString(16);
  } catch {
    findings.push({ code: "INVALID_VALUE_WEI", severity: "CRITICAL", message: `Invalid valueWei: "${valueWeiStr}"` });
  }

  if (req.expectOfficialBaseUsdc && to.toLowerCase() !== OFFICIAL_BASE_USDC) {
    findings.push({
      code: "COUNTERFEIT_USDC_CONTRACT",
      severity: "CRITICAL",
      message: `Target "${to}" does not match official Base Mainnet USDC (${OFFICIAL_BASE_USDC})`,
    });
  }

  // Deterministic 4-byte ABI inspection
  let selector: string | null = null;
  let signature: string | null = null;
  let spenderOrRecipient: string | null = null;
  let amountAtomic: string | null = null;

  const cleanHex = data.startsWith("0x") ? data.slice(2).toLowerCase() : "";
  if (cleanHex.length >= 8) {
    selector = "0x" + cleanHex.slice(0, 8);
    const word1 = cleanHex.slice(8, 72);
    const word2 = cleanHex.slice(72, 136);
    const word3 = cleanHex.slice(136, 200);

    if (selector === "0x095ea7b3" && word1.length === 64 && word2.length === 64) {
      signature = "approve(address,uint256)";
      spenderOrRecipient = decodeAddressWord(word1);
      const amt = decodeUint256Word(word2);
      amountAtomic = amt.toString();
      if (amt >= UNLIMITED_THRESHOLD) {
        findings.push({
          code: "UNLIMITED_ERC20_APPROVAL",
          severity: "CRITICAL",
          message: "Calldata grants virtually unlimited ERC-20 token approval (uint256.max drain risk)",
        });
      }
    } else if (selector === "0xa22cb465" && word1.length === 64 && word2.length === 64) {
      signature = "setApprovalForAll(address,bool)";
      spenderOrRecipient = decodeAddressWord(word1);
      const approved = decodeUint256Word(word2) !== 0n;
      if (approved) {
        findings.push({
          code: "UNLIMITED_NFT_APPROVAL_FOR_ALL",
          severity: "CRITICAL",
          message: `Calldata grants full operator control (setApprovalForAll=true) to ${spenderOrRecipient}`,
        });
      }
    } else if (selector === "0x87517c45") {
      signature = "Permit2.approve(address,address,uint160,uint48)";
      findings.push({
        code: "PERMIT2_ALLOWANCE_MUTATION",
        severity: "HIGH",
        message: "Calldata modifies Permit2 token allowance; verify spender & expiration strictly",
      });
    } else if (selector === "0xa9059cbb" && word1.length === 64 && word2.length === 64) {
      signature = "transfer(address,uint256)";
      spenderOrRecipient = decodeAddressWord(word1);
      amountAtomic = decodeUint256Word(word2).toString();
    } else if (selector === "0x23b872dd" && word2.length === 64 && word3.length === 64) {
      signature = "transferFrom(address,address,uint256)";
      spenderOrRecipient = decodeAddressWord(word2);
      amountAtomic = decodeUint256Word(word3).toString();
    }

    if (amountAtomic && req.maxErc20AmountAtomic) {
      try {
        if (BigInt(amountAtomic) > BigInt(req.maxErc20AmountAtomic)) {
          findings.push({
            code: "ERC20_AMOUNT_EXCEEDS_CAP",
            severity: "CRITICAL",
            message: `Token amount (${amountAtomic}) exceeds caller cap (${req.maxErc20AmountAtomic})`,
          });
        }
      } catch {
        findings.push({ code: "INVALID_MAX_CAP", severity: "HIGH", message: "maxErc20AmountAtomic must be an integer string" });
      }
    }
  }

  // Live Base Mainnet RPC checks (eth_getCode + eth_call)
  let targetIsContract: boolean | null = null;
  let simulationRan = false;
  let simulationSucceeded: boolean | null = null;
  let revertReason: string | null = null;

  const canRunRpc =
    req.runSimulation !== false &&
    ADDR_RE.test(from) &&
    ADDR_RE.test(to) &&
    HEX_RE.test(data);

  if (canRunRpc) {
    try {
      const codeResp = await rpcCall("eth_getCode", [to, "latest"]);
      if (typeof codeResp.result === "string") {
        targetIsContract = codeResp.result !== "0x" && codeResp.result.length > 2;
        if (!targetIsContract && cleanHex.length >= 8) {
          findings.push({
            code: "CALLDATA_TO_EOA_NO_CODE",
            severity: "CRITICAL",
            message: `Target "${to}" has no deployed contract bytecode on Base Mainnet despite non-empty calldata`,
          });
        }
      }

      simulationRan = true;
      const callResp = await rpcCall("eth_call", [
        { from, to, data, value: valueHex },
        "latest",
      ]);
      if (callResp.error) {
        simulationSucceeded = false;
        revertReason = callResp.error.message || "Execution reverted";
        findings.push({
          code: "SIMULATION_REVERTED",
          severity: "CRITICAL",
          message: `Base Mainnet eth_call simulation reverted: ${revertReason}`,
        });
      } else {
        simulationSucceeded = true;
      }
    } catch (err) {
      findings.push({
        code: "RPC_SIMULATION_UNAVAILABLE",
        severity: "WARN",
        message: err instanceof Error ? err.message : "Base RPC simulation timed out",
      });
    }
  }

  const hasBlocking = findings.some(
    (f) => f.severity === "CRITICAL" || f.severity === "HIGH",
  );
  const decision: "ALLOW" | "DENY" = hasBlocking ? "DENY" : "ALLOW";

  const { sha256: preflightSha256 } = await canonicalHash({
    from: from.toLowerCase(),
    to: to.toLowerCase(),
    selector,
    amountAtomic,
    decision,
    findings,
    evaluatedAtUtc,
  });

  return {
    decision,
    network: "eip155:8453",
    decodedCall: {
      selector,
      signature,
      spenderOrRecipient,
      amountAtomic,
    },
    onChainChecks: {
      targetIsContract,
      simulationRan,
      simulationSucceeded,
      revertReason,
    },
    findings,
    preflightSha256,
    evaluatedAtUtc,
  };
}
