import { canonicalHash } from "./canonical.js";

/**
 * Hardened Killer Engine 2 ($0.02): Fail-Closed Base Mainnet EVM Preflight Safety Gate.
 *
 * Security fixes from Red-Team v2 Audit:
 *  1. STRICT FAIL-CLOSED: Any RPC rate-limit (429), timeout, non-JSON error, or missing
 *     `result` field across fallback RPCs emits `CRITICAL` `RPC_SIMULATION_UNAVAILABLE`
 *     and forces `decision: "DENY"` (never approves an unverified transaction).
 *  2. Multi-RPC failover (`mainnet.base.org` -> `base-rpc.publicnode.com`) to survive
 *     shared edge IP rate-limits while still returning revert errors immediately.
 *  3. Comprehensive ABI Drainer Coverage:
 *     - ERC-20 `approve` (0x095ea7b3) & `increaseAllowance` (0x39509351)
 *     - ERC-721/1155 `setApprovalForAll` (0xa22cb465)
 *     - EIP-2612 `permit` (0xd505accf)
 *     - Permit2 `approve` (0x87517c45) & `permit` (0x2b67b570 / 0x30f28b7a)
 *     - EIP-3009 `transferWithAuthorization` (0xe3ee160e) & `receiveWithAuthorization` (0xef55bec6)
 *     - ERC-20 `transfer` (0xa9059cbb) & `transferFrom` (0x23b872dd)
 *     - Opaque `multicall` / unverified selectors when `maxErc20AmountAtomic` cap is set
 */

const DEFAULT_BASE_RPC_URLS = [
  "https://mainnet.base.org",
  "https://base-rpc.publicnode.com",
];
const OFFICIAL_BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";
const UNLIMITED_UINT256_THRESHOLD = 1n << 250n;
const UNLIMITED_UINT160_THRESHOLD = 1n << 155n;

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

export interface EvmPreflightOptions {
  rpcUrls?: string[];
  timeoutMs?: number;
}

const ADDR_RE = /^0x[a-fA-F0-9]{40}$/;
const HEX_RE = /^0x[a-fA-F0-9]*$/;
const MULTICALL_SELECTORS = new Set([
  "0xac9650d8", // multicall(bytes[])
  "0x5ae401dc", // multicall(uint256,bytes[])
  "0x1f0464d1", // multicall(bytes32,bytes[])
  "0x82ad56cb", // aggregate3((address,bool,bytes)[])
  "0x252dba42", // aggregate((address,bytes)[])
]);

function decodeAddressWord(wordHex: string): string {
  return "0x" + wordHex.slice(24, 64).toLowerCase();
}

function decodeUintWord(wordHex: string): bigint {
  return BigInt("0x" + (wordHex || "0"));
}

interface JsonRpcEnvelope {
  result?: unknown;
  error?: { code?: number; message?: string; data?: string };
}

async function singleRpcFetch(
  rpcUrl: string,
  method: string,
  params: unknown[],
  timeoutMs: number,
): Promise<JsonRpcEnvelope> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }),
      signal: controller.signal,
    });
    if (!res.ok) {
      await res.body?.cancel().catch(() => {});
      throw new Error(`RPC HTTP ${res.status}`);
    }
    const json = (await res.json()) as unknown;
    if (
      typeof json !== "object" ||
      json === null ||
      (!("result" in json) && !("error" in json))
    ) {
      throw new Error("Malformed JSON-RPC response (missing result and error)");
    }
    const env = json as JsonRpcEnvelope;
    // Rate-limit errors sometimes arrive as JSON-RPC error code -32005 / -32016
    if (
      env.error &&
      typeof env.error.message === "string" &&
      /rate\s*limit|too\s*many\s*requests|429|quota/i.test(env.error.message)
    ) {
      throw new Error(`RPC rate-limited: ${env.error.message}`);
    }
    return env;
  } finally {
    clearTimeout(timer);
  }
}

async function rpcCallWithFailover(
  method: string,
  params: unknown[],
  rpcUrls: string[],
  timeoutMs: number,
): Promise<JsonRpcEnvelope> {
  let lastErr: unknown = new Error("No RPC endpoints configured");
  for (const url of rpcUrls) {
    try {
      return await singleRpcFetch(url, method, params, timeoutMs);
    } catch (err) {
      lastErr = err;
    }
  }
  throw lastErr instanceof Error ? lastErr : new Error(String(lastErr));
}

export async function runEvmPreflightGuard(
  req: EvmPreflightRequest,
  options?: EvmPreflightOptions,
): Promise<EvmPreflightResult> {
  const evaluatedAtUtc = new Date().toISOString();
  const findings: EvmRiskFinding[] = [];
  const rpcUrls =
    options?.rpcUrls && options.rpcUrls.length > 0 ? options.rpcUrls : DEFAULT_BASE_RPC_URLS;
  const timeoutMs = options?.timeoutMs ?? 3500;

  const from = (req.from ?? "").trim();
  const to = (req.to ?? "").trim();
  const data = (req.data ?? "0x").trim();
  const valueWeiStr = (req.valueWei ?? "0").trim();

  if (!ADDR_RE.test(from)) {
    findings.push({ code: "INVALID_FROM_ADDRESS", severity: "CRITICAL", message: `Invalid 'from' address: "${from}"` });
  }
  if (!ADDR_RE.test(to)) {
    findings.push({ code: "INVALID_TO_ADDRESS", severity: "CRITICAL", message: `Invalid 'to' address: "${to}"` });
  } else if (to.toLowerCase() === ZERO_ADDRESS) {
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

  // Deterministic ABI selector & parameter inspection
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

    if (
      (selector === "0x095ea7b3" || selector === "0x39509351") &&
      word1.length === 64 &&
      word2.length === 64
    ) {
      signature =
        selector === "0x095ea7b3"
          ? "approve(address,uint256)"
          : "increaseAllowance(address,uint256)";
      spenderOrRecipient = decodeAddressWord(word1);
      const amt = decodeUintWord(word2);
      amountAtomic = amt.toString();
      if (amt >= UNLIMITED_UINT256_THRESHOLD) {
        findings.push({
          code: "UNLIMITED_ERC20_APPROVAL",
          severity: "CRITICAL",
          message: `${signature} grants virtually unlimited ERC-20 token allowance (wallet drain risk)`,
        });
      }
    } else if (selector === "0xa22cb465" && word1.length === 64 && word2.length === 64) {
      signature = "setApprovalForAll(address,bool)";
      spenderOrRecipient = decodeAddressWord(word1);
      const approved = decodeUintWord(word2) !== 0n;
      if (approved) {
        findings.push({
          code: "UNLIMITED_NFT_APPROVAL_FOR_ALL",
          severity: "CRITICAL",
          message: `Calldata grants full operator control (setApprovalForAll=true) to ${spenderOrRecipient}`,
        });
      }
    } else if (
      selector === "0xd505accf" &&
      word1.length === 64 &&
      word2.length === 64 &&
      word3.length === 64
    ) {
      signature = "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)";
      spenderOrRecipient = decodeAddressWord(word2);
      const amt = decodeUintWord(word3);
      amountAtomic = amt.toString();
      if (amt >= UNLIMITED_UINT256_THRESHOLD) {
        findings.push({
          code: "UNLIMITED_ERC2612_PERMIT",
          severity: "CRITICAL",
          message: "EIP-2612 permit grants unlimited token allowance",
        });
      } else {
        findings.push({
          code: "EIP2612_PERMIT_DELEGATION",
          severity: "HIGH",
          message: `EIP-2612 permit delegates ${amountAtomic} atomic units to ${spenderOrRecipient}`,
        });
      }
    } else if (selector === "0x87517c45") {
      signature = "Permit2.approve(address,address,uint160,uint48)";
      if (word2.length === 64 && word3.length === 64) {
        spenderOrRecipient = decodeAddressWord(word2);
        const amt = decodeUintWord(word3) & ((1n << 160n) - 1n);
        amountAtomic = amt.toString();
        if (amt >= UNLIMITED_UINT160_THRESHOLD) {
          findings.push({
            code: "UNLIMITED_PERMIT2_APPROVAL",
            severity: "CRITICAL",
            message: "Permit2.approve grants near-unlimited uint160 allowance",
          });
        }
      }
      findings.push({
        code: "PERMIT2_ALLOWANCE_MUTATION",
        severity: "HIGH",
        message: "Calldata modifies Permit2 token allowance; verify spender & expiration strictly",
      });
    } else if (selector === "0x2b67b570" || selector === "0x30f28b7a") {
      signature =
        selector === "0x2b67b570" ? "Permit2.permit(PermitSingle)" : "Permit2.permit(PermitBatch)";
      findings.push({
        code: "PERMIT2_SIGNATURE_DELEGATION",
        severity: "CRITICAL",
        message: `${signature} executes off-chain signature allowance delegation on Permit2`,
      });
    } else if (
      (selector === "0xe3ee160e" || selector === "0xef55bec6") &&
      word1.length === 64 &&
      word2.length === 64 &&
      word3.length === 64
    ) {
      signature =
        selector === "0xe3ee160e"
          ? "transferWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)"
          : "receiveWithAuthorization(address,address,uint256,uint256,uint256,bytes32,uint8,bytes32,bytes32)";
      spenderOrRecipient = decodeAddressWord(word2);
      amountAtomic = decodeUintWord(word3).toString();
      if (spenderOrRecipient === ZERO_ADDRESS) {
        findings.push({
          code: "ZERO_ADDRESS_RECIPIENT",
          severity: "CRITICAL",
          message: "EIP-3009 authorization transfers tokens to zero burn address",
        });
      }
    } else if (selector === "0xa9059cbb" && word1.length === 64 && word2.length === 64) {
      signature = "transfer(address,uint256)";
      spenderOrRecipient = decodeAddressWord(word1);
      amountAtomic = decodeUintWord(word2).toString();
      if (spenderOrRecipient === ZERO_ADDRESS) {
        findings.push({
          code: "ZERO_ADDRESS_RECIPIENT",
          severity: "CRITICAL",
          message: "ERC-20 transfer recipient is zero burn address",
        });
      }
    } else if (selector === "0x23b872dd" && word2.length === 64 && word3.length === 64) {
      signature = "transferFrom(address,address,uint256)";
      spenderOrRecipient = decodeAddressWord(word2);
      amountAtomic = decodeUintWord(word3).toString();
      if (spenderOrRecipient === ZERO_ADDRESS) {
        findings.push({
          code: "ZERO_ADDRESS_RECIPIENT",
          severity: "CRITICAL",
          message: "ERC-20 transferFrom recipient is zero burn address",
        });
      }
    } else if (MULTICALL_SELECTORS.has(selector)) {
      signature = "multicall/aggregate";
      findings.push({
        code: "OPAQUE_MULTICALL_BATCH",
        severity: "HIGH",
        message: "Opaque multicall batch detected; inner subcalls must be audited individually",
      });
    }

    if (req.maxErc20AmountAtomic !== undefined) {
      try {
        const cap = BigInt(req.maxErc20AmountAtomic);
        if (cap < 0n) throw new Error("negative cap");
        if (amountAtomic !== null) {
          if (BigInt(amountAtomic) > cap) {
            findings.push({
              code: "ERC20_AMOUNT_EXCEEDS_CAP",
              severity: "CRITICAL",
              message: `Token amount (${amountAtomic}) exceeds caller cap (${req.maxErc20AmountAtomic})`,
            });
          }
        } else {
          // Fail closed when caller requested a token cap on an unverified selector
          findings.push({
            code: "UNVERIFIED_SELECTOR_WITH_AMOUNT_CAP",
            severity: "HIGH",
            message: `Selector ${selector} cannot be statically verified against maxErc20AmountAtomic cap`,
          });
        }
      } catch {
        findings.push({
          code: "INVALID_MAX_CAP",
          severity: "CRITICAL",
          message: "maxErc20AmountAtomic must be a non-negative integer string",
        });
      }
    }
  }

  // Live Base Mainnet RPC checks (eth_getCode + eth_call) — STRICTLY FAIL-CLOSED
  let targetIsContract: boolean | null = null;
  let simulationRan = false;
  let simulationSucceeded: boolean | null = null;
  let revertReason: string | null = null;

  const structurallyValid =
    ADDR_RE.test(from) && ADDR_RE.test(to) && HEX_RE.test(data) && data.length % 2 === 0;

  if (req.runSimulation !== false && structurallyValid) {
    simulationRan = true;
    try {
      const codeResp = await rpcCallWithFailover(
        "eth_getCode",
        [to, "latest"],
        rpcUrls,
        timeoutMs,
      );
      if (codeResp.error || typeof codeResp.result !== "string") {
        throw new Error(
          codeResp.error?.message || "eth_getCode did not return valid bytecode hex",
        );
      }
      targetIsContract = codeResp.result !== "0x" && codeResp.result.length > 2;
      if (!targetIsContract && cleanHex.length >= 8) {
        findings.push({
          code: "CALLDATA_TO_EOA_NO_CODE",
          severity: "CRITICAL",
          message: `Target "${to}" has no deployed contract bytecode on Base Mainnet despite non-empty calldata`,
        });
      }

      const callResp = await rpcCallWithFailover(
        "eth_call",
        [{ from, to, data, value: valueHex }, "latest"],
        rpcUrls,
        timeoutMs,
      );
      if (callResp.error) {
        simulationSucceeded = false;
        revertReason = callResp.error.message || "Execution reverted";
        findings.push({
          code: "SIMULATION_REVERTED",
          severity: "CRITICAL",
          message: `Base Mainnet eth_call simulation reverted: ${revertReason}`,
        });
      } else if (typeof callResp.result === "string") {
        simulationSucceeded = true;
      } else {
        throw new Error("eth_call returned neither error nor hex result");
      }
    } catch (err) {
      simulationSucceeded = false;
      findings.push({
        code: "RPC_SIMULATION_UNAVAILABLE",
        severity: "CRITICAL", // Fail CLOSED: never approve when RPC simulation failed!
        message: `Preflight RPC verification unavailable (failing closed): ${err instanceof Error ? err.message : "RPC timeout"}`,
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
