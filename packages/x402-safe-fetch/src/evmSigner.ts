import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import { recordSdkDiagnostic } from "./diagnostics.js";
import type {
  BaseUsdcReconciliationResult,
  FetchLike,
  ParsedX402Challenge,
  X402PaymentAdapter,
} from "./types.js";
import { OFFICIAL_BASE_USDC } from "./types.js";

const DEFAULT_BASE_RPC_URLS = [
  "https://mainnet.base.org",
  "https://base-rpc.publicnode.com",
];

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.startsWith("0x") || hex.startsWith("0X") ? hex.slice(2) : hex;
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): `0x${string}` {
  let out = "0x";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i]!.toString(16).padStart(2, "0");
  }
  return out as `0x${string}`;
}

function utf8ToBytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, a) => sum + a.byteLength, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.byteLength;
  }
  return out;
}

function uint256Bytes(val: bigint): Uint8Array {
  if (val < 0n) throw new Error("Negative uint256");
  const hex = val.toString(16).padStart(64, "0");
  if (hex.length > 64) throw new Error("uint256 overflow");
  return hexToBytes(hex);
}

function addressWordBytes(addr: string): Uint8Array {
  const clean = addr.trim().toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40}$/.test(clean)) {
    throw new Error(`Invalid EVM address: ${addr}`);
  }
  return hexToBytes(clean.padStart(64, "0"));
}

/**
 * EIP-55 mixed-case checksum address encoder.
 */
export function toChecksumEvmAddress(address: string): `0x${string}` {
  const clean = address.trim().toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40}$/.test(clean)) {
    throw new Error(`Invalid EVM address: ${address}`);
  }
  const hashHex = bytesToHex(keccak_256(utf8ToBytes(clean))).slice(2);
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    const ch = clean[i]!;
    const nibble = Number.parseInt(hashHex[i]!, 16);
    out += nibble >= 8 ? ch.toUpperCase() : ch;
  }
  return out as `0x${string}`;
}

export function deriveEvmAddressFromPrivateKey(privateKeyHex: string): `0x${string}` {
  const privBytes = hexToBytes(privateKeyHex.trim());
  if (privBytes.byteLength !== 32) {
    throw new Error("EVM private key must be 32 bytes (64 hex chars)");
  }
  const uncompressedPub = secp256k1.getPublicKey(privBytes, false); // 65 bytes: 0x04 || x || y
  const pubHash = keccak_256(uncompressedPub.subarray(1));
  const addrLower = bytesToHex(pubHash.subarray(12));
  return toChecksumEvmAddress(addrLower);
}

export function generateRandomEvmWallet(): {
  privateKey: `0x${string}`;
  address: `0x${string}`;
} {
  const privBytes = secp256k1.utils.randomPrivateKey();
  const privateKey = bytesToHex(privBytes);
  return {
    privateKey,
    address: deriveEvmAddressFromPrivateKey(privateKey),
  };
}

function signSecp256k1Digest(digest32: Uint8Array, privateKeyHex: string): `0x${string}` {
  const privBytes = hexToBytes(privateKeyHex.trim());
  if (privBytes.byteLength !== 32) {
    throw new Error("EVM private key must be 32 bytes");
  }
  const sig = secp256k1.sign(digest32, privBytes, { lowS: true });
  const rHex = sig.r.toString(16).padStart(64, "0");
  const sHex = sig.s.toString(16).padStart(64, "0");
  const vHex = (sig.recovery + 27).toString(16).padStart(2, "0");
  return `0x${rHex}${sHex}${vHex}`;
}

/**
 * EIP-191 `personal_sign` (`\x19Ethereum Signed Message:\n<len><msg>`),
 * byte-for-bit compatible with `viem` `account.signMessage` & `recoverMessageAddress`.
 */
export function signEip191PersonalMessage(
  message: string,
  privateKeyHex: string,
): `0x${string}` {
  const msgBytes = utf8ToBytes(message);
  const prefix = utf8ToBytes(`\x19Ethereum Signed Message:\n${msgBytes.byteLength}`);
  const digest = keccak_256(concatBytes(prefix, msgBytes));
  return signSecp256k1Digest(digest, privateKeyHex);
}

const EIP712_DOMAIN_TYPEHASH = keccak_256(
  utf8ToBytes(
    "EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)",
  ),
);

const EIP3009_TRANSFER_WITH_AUTH_TYPEHASH = keccak_256(
  utf8ToBytes(
    "TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)",
  ),
);

const AUTHORIZATION_STATE_SELECTOR = bytesToHex(
  keccak_256(utf8ToBytes("authorizationState(address,bytes32)")).subarray(0, 4),
);

export const MIN_AUTHORIZATION_TIMEOUT_SECONDS = 30;
export const MAX_AUTHORIZATION_TIMEOUT_SECONDS = 600;

/**
 * Clamps the merchant-supplied `maxTimeoutSeconds` so a counterparty can never obtain a long-lived
 * (days/years) EIP-3009 authorization it could hold and settle later. NaN/Infinity/negatives => 300s.
 */
export function clampAuthorizationTimeoutSeconds(raw: unknown): number {
  const n = typeof raw === "number" && Number.isFinite(raw) && raw > 0 ? Math.floor(raw) : 300;
  return Math.min(MAX_AUTHORIZATION_TIMEOUT_SECONDS, Math.max(MIN_AUTHORIZATION_TIMEOUT_SECONDS, n));
}

function parseEvmChainId(network: string): bigint {
  const norm = network.trim().toLowerCase();
  if (norm === "base") return 8453n;
  if (norm === "base-sepolia") return 84532n;
  if (norm === "polygon") return 137n;
  const match = /^eip155:([0-9]+)$/.exec(norm);
  if (!match) {
    throw new Error(`Unsupported EVM network identifier for EIP-3009: "${network}"`);
  }
  return BigInt(match[1]!);
}

export interface Eip3009SignParams {
  privateKeyHex: string;
  network: string;
  asset: string;
  payTo: string;
  amountAtomic: string;
  maxTimeoutSeconds?: number;
  tokenName?: string;
  tokenVersion?: string;
  nonceHex?: `0x${string}`;
  validAfter?: string;
  validBefore?: string;
}

export interface SignedEip3009Authorization {
  authorization: {
    from: `0x${string}`;
    to: `0x${string}`;
    value: string;
    validAfter: string;
    validBefore: string;
    nonce: `0x${string}`;
  };
  signature: `0x${string}`;
}

/**
 * Signs an EIP-3009 `TransferWithAuthorization` EIP-712 typed-data payload,
 * 100% wire-identical to `@x402/evm/exact/client` (`createEIP3009Payload`).
 */
export function signEip3009TransferWithAuthorization(
  params: Eip3009SignParams,
): SignedEip3009Authorization {
  const from = deriveEvmAddressFromPrivateKey(params.privateKeyHex);
  const to = toChecksumEvmAddress(params.payTo);
  const verifyingContract = toChecksumEvmAddress(params.asset);
  const chainId = parseEvmChainId(params.network);
  const valueBig = BigInt(params.amountAtomic);

  const nowSec = Math.floor(Date.now() / 1000);
  const validAfter = params.validAfter ?? "0";
  const validBefore =
    params.validBefore ?? String(nowSec + clampAuthorizationTimeoutSeconds(params.maxTimeoutSeconds));
  if (!/^[0-9]{1,20}$/.test(validAfter) || !/^[0-9]{1,20}$/.test(validBefore)) {
    throw new Error("EIP-3009 validAfter/validBefore must be non-negative integer seconds");
  }
  if (BigInt(validBefore) <= BigInt(nowSec)) {
    throw new Error("EIP-3009 validBefore is already in the past");
  }
  if (!/^[0-9]{1,78}$/.test(params.amountAtomic)) {
    throw new Error("EIP-3009 amount must be a non-negative integer string");
  }

  let nonce = params.nonceHex;
  if (!nonce) {
    const rand = new Uint8Array(32);
    crypto.getRandomValues(rand);
    nonce = bytesToHex(rand);
  }
  const nonceBytes = hexToBytes(nonce);
  if (nonceBytes.byteLength !== 32) {
    throw new Error("EIP-3009 nonce must be 32 bytes");
  }

  const tokenName = params.tokenName ?? "USD Coin";
  const tokenVersion = params.tokenVersion ?? "2";

  const domainSeparator = keccak_256(
    concatBytes(
      EIP712_DOMAIN_TYPEHASH,
      keccak_256(utf8ToBytes(tokenName)),
      keccak_256(utf8ToBytes(tokenVersion)),
      uint256Bytes(chainId),
      addressWordBytes(verifyingContract),
    ),
  );

  const structHash = keccak_256(
    concatBytes(
      EIP3009_TRANSFER_WITH_AUTH_TYPEHASH,
      addressWordBytes(from),
      addressWordBytes(to),
      uint256Bytes(valueBig),
      uint256Bytes(BigInt(validAfter)),
      uint256Bytes(BigInt(validBefore)),
      nonceBytes,
    ),
  );

  const digest = keccak_256(
    concatBytes(new Uint8Array([0x19, 0x01]), domainSeparator, structHash),
  );
  const signature = signSecp256k1Digest(digest, params.privateKeyHex);

  return {
    authorization: {
      from,
      to,
      value: valueBig.toString(),
      validAfter,
      validBefore,
      nonce,
    },
    signature,
  };
}

function encodeUtf8Base64(jsonStr: string): string {
  const bytes = utf8ToBytes(jsonStr);
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

/**
 * Encodes a signed x402 v2 (or v1 fallback) HTTP payment header from raw decoded 402 requirements.
 */
export function buildSignedX402HeaderFromDecodedChallenge(
  rawDecoded: Record<string, unknown>,
  parsedChallenge: Pick<
    ParsedX402Challenge,
    "x402Version" | "network" | "asset" | "payTo" | "amountAtomic"
  >,
  privateKeyHex: string,
): {
  headerName: "PAYMENT-SIGNATURE" | "X-PAYMENT";
  headerValue: string;
  payerAddress: `0x${string}`;
  authorization: SignedEip3009Authorization["authorization"];
} {
  if (!parsedChallenge.network || !parsedChallenge.asset || !parsedChallenge.payTo || !parsedChallenge.amountAtomic) {
    throw new Error("Incomplete x402 challenge parameters for EIP-3009 signing");
  }

  const acceptsArr = Array.isArray(rawDecoded.accepts)
    ? (rawDecoded.accepts.filter((x) => x && typeof x === "object" && !Array.isArray(x)) as Array<
        Record<string, unknown>
      >)
    : [];
  const lc = (v: unknown) => String(v ?? "").trim().toLowerCase();
  const wantPayTo = lc(parsedChallenge.payTo);
  const wantAsset = lc(parsedChallenge.asset);
  const wantNet = lc(parsedChallenge.network);
  const wantAmt = String(parsedChallenge.amountAtomic);
  // `accepted` echoed to the server MUST describe exactly what we sign (payTo, asset, network, amount).
  // Never fall back to an arbitrary accepts[0] that could carry different terms.
  const matchedAccept: Record<string, unknown> = acceptsArr.find(
    (a) =>
      lc(a.payTo) === wantPayTo &&
      lc(a.asset) === wantAsset &&
      lc(a.network) === wantNet &&
      String(a.amount ?? a.maxAmountRequired ?? "").trim() === wantAmt,
  ) ?? {
    scheme: "exact",
    network: parsedChallenge.network,
    asset: parsedChallenge.asset,
    payTo: parsedChallenge.payTo,
    amount: wantAmt,
  };

  const extra =
    matchedAccept.extra && typeof matchedAccept.extra === "object"
      ? (matchedAccept.extra as Record<string, unknown>)
      : {};
  const tokenName = typeof extra.name === "string" && extra.name ? extra.name : "USD Coin";
  const tokenVersion = typeof extra.version === "string" && extra.version ? extra.version : "2";
  const maxTimeoutSeconds = clampAuthorizationTimeoutSeconds(matchedAccept.maxTimeoutSeconds);

  const signed = signEip3009TransferWithAuthorization({
    privateKeyHex,
    network: parsedChallenge.network,
    asset: parsedChallenge.asset,
    payTo: parsedChallenge.payTo,
    amountAtomic: parsedChallenge.amountAtomic,
    maxTimeoutSeconds,
    tokenName,
    tokenVersion,
  });

  if (parsedChallenge.x402Version === 1) {
    const v1Payload = {
      x402Version: 1,
      scheme: "exact",
      network: parsedChallenge.network,
      payload: {
        signature: signed.signature,
        authorization: signed.authorization,
      },
    };
    return {
      headerName: "X-PAYMENT",
      headerValue: encodeUtf8Base64(JSON.stringify(v1Payload)),
      payerAddress: signed.authorization.from,
      authorization: signed.authorization,
    };
  }

  const v2Payload: Record<string, unknown> = {
    x402Version: 2,
    payload: {
      authorization: signed.authorization,
      signature: signed.signature,
    },
    ...(rawDecoded.resource && typeof rawDecoded.resource === "object"
      ? { resource: rawDecoded.resource }
      : {}),
    accepted: matchedAccept,
  };

  return {
    headerName: "PAYMENT-SIGNATURE",
    headerValue: encodeUtf8Base64(JSON.stringify(v2Payload)),
    payerAddress: signed.authorization.from,
    authorization: signed.authorization,
  };
}

/**
 * Zero-bloat 1-line `X402PaymentAdapter` for Base Mainnet USDC (EIP-3009) + automatic
 * EIP-191 `signMessage` support for `/v1/oracle/delivery-feedback` slashing proofs.
 * Requires only a 32-byte `0x...` private key—no `viem` or `@x402/evm` installation needed!
 */
export function createBaseUsdcPaymentAdapter(
  privateKeyHex: string,
): X402PaymentAdapter & { readonly address: `0x${string}` } {
  if (typeof privateKeyHex !== "string" || !privateKeyHex.trim()) {
    throw new Error(
      "EVM private key is required (set EVM_PRIVATE_KEY=0x...; generate an isolated micro-wallet with `npx -y foundry-x402 new-wallet`)",
    );
  }
  const normalizedKey = privateKeyHex.trim().startsWith("0x")
    ? privateKeyHex.trim()
    : `0x${privateKeyHex.trim()}`;
  const address = deriveEvmAddressFromPrivateKey(normalizedKey);

  return {
    address,
    async createPaymentHeaders(_challengeResponse, parsedChallenge) {
      // Defense-in-depth: this adapter signs ONLY official Base Mainnet USDC to a valid non-zero payTo,
      // regardless of what the caller's gating logic did or did not check.
      const net = (parsedChallenge.network ?? "").trim().toLowerCase();
      const asset = (parsedChallenge.asset ?? "").trim().toLowerCase();
      const payTo = (parsedChallenge.payTo ?? "").trim();
      if (
        !(net === "eip155:8453" || net === "base") ||
        asset !== OFFICIAL_BASE_USDC.toLowerCase() ||
        !/^0x[0-9a-fA-F]{40}$/.test(payTo) ||
        /^0x0{40}$/i.test(payTo)
      ) {
        throw new Error(
          `createBaseUsdcPaymentAdapter refused to sign non-Base-USDC challenge (network="${String(parsedChallenge.network)}", asset="${String(parsedChallenge.asset)}")`,
        );
      }
      const built = buildSignedX402HeaderFromDecodedChallenge(
        parsedChallenge.rawDecoded,
        parsedChallenge,
        normalizedKey,
      );
      return { [built.headerName]: built.headerValue };
    },
    async signMessage(message: string) {
      return signEip191PersonalMessage(message, normalizedKey);
    },
  };
}

export async function readBaseUsdcBalanceMicro(
  address: string,
  options?: { rpcUrls?: string[]; rawFetch?: typeof fetch },
): Promise<bigint | null> {
  const clean = address.trim().toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{40}$/.test(clean)) return null;
  const data = "0x70a08231" + clean.padStart(64, "0");
  const rpcs = (options?.rpcUrls ?? DEFAULT_BASE_RPC_URLS).slice(0, 5);
  const f = options?.rawFetch ?? globalThis.fetch.bind(globalThis);

  for (const rpcUrl of rpcs) {
    try {
      const res = await f(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "eth_call",
          params: [{ to: OFFICIAL_BASE_USDC, data }, "latest"],
        }),
        signal: AbortSignal.timeout(3500),
      });
      if (!res.ok) continue;
      const json = (await res.json()) as { error?: unknown; result?: unknown };
      if (json?.error || typeof json?.result !== "string") continue;
      if (json.result !== "0x" && /^0x[0-9a-fA-F]{1,64}$/.test(json.result)) {
        return BigInt(json.result);
      }
    } catch (err) {
      recordSdkDiagnostic("rpc_balance_call_failed", err);
      continue;
    }
  }
  return null;
}

interface BaseLatestBlockMeta {
  blockNumberHex: `0x${string}`;
  timestampSec: bigint;
  isFresh: boolean;
}

const MIN_SANE_BASE_TIMESTAMP_SEC = 1_600_000_000n;
const MAX_FUTURE_CLOCK_DRIFT_SEC = 120n;
export const DEFAULT_MAX_BLOCK_AGE_SECONDS = 120;

async function readBaseLatestBlockMeta(
  rpcUrl: string,
  f: FetchLike,
  opts?: { maxBlockAgeSec?: number; nowSec?: bigint },
): Promise<BaseLatestBlockMeta | null> {
  try {
    const res = await f(rpcUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        jsonrpc: "2.0",
        id: 1,
        method: "eth_getBlockByNumber",
        params: ["latest", false],
      }),
      signal: AbortSignal.timeout(3500),
    });
    if (!res.ok) return null;
    const json = (await res.json()) as {
      error?: unknown;
      result?: { timestamp?: unknown; number?: unknown } | null;
    };
    if (json?.error || !json?.result || typeof json.result !== "object") return null;
    const tsHex = json.result.timestamp;
    const numHex = json.result.number;
    // Require BOTH canonical hex timestamp AND block number so single-node block-pinning never degrades to "latest".
    if (typeof tsHex !== "string" || !/^0x[0-9a-fA-F]+$/.test(tsHex)) return null;
    if (typeof numHex !== "string" || !/^0x[0-9a-fA-F]+$/.test(numHex)) return null;

    const ts = BigInt(tsHex);
    const nowSecBig = opts?.nowSec ?? BigInt(Math.floor(Date.now() / 1000));
    const maxSaneTs = nowSecBig + MAX_FUTURE_CLOCK_DRIFT_SEC;
    if (ts < MIN_SANE_BASE_TIMESTAMP_SEC || ts > maxSaneTs) return null;

    const rawMaxAge = opts?.maxBlockAgeSec;
    const effectiveMaxAgeSec =
      typeof rawMaxAge === "number" && Number.isFinite(rawMaxAge) && rawMaxAge > 0
        ? Math.max(1, Math.floor(rawMaxAge))
        : DEFAULT_MAX_BLOCK_AGE_SECONDS;
    const isFresh = nowSecBig <= ts + BigInt(effectiveMaxAgeSec);

    return {
      blockNumberHex: numHex as `0x${string}`,
      timestampSec: ts,
      isFresh,
    };
  } catch {
    return null;
  }
}

/**
 * Reads Base L2's `latest` block timestamp (in whole seconds), automatically failing over past stale RPC nodes.
 * Used to gate EIP-3009 expiry reconciliation against the L2 sequencer clock instead of local `Date.now()`.
 */
export async function readBaseLatestBlockTimestampSec(options?: {
  rpcUrls?: string[];
  rawFetch?: FetchLike;
  maxBlockAgeSec?: number;
}): Promise<number | null> {
  const rpcs = (options?.rpcUrls ?? DEFAULT_BASE_RPC_URLS).slice(0, 5);
  const f = (options?.rawFetch ?? globalThis.fetch.bind(globalThis)) as FetchLike;
  const nowSec = BigInt(Math.floor(Date.now() / 1000));

  for (const rpcUrl of rpcs) {
    const meta = await readBaseLatestBlockMeta(rpcUrl, f, {
      maxBlockAgeSec: options?.maxBlockAgeSec,
      nowSec,
    });
    if (meta && meta.isFresh && meta.timestampSec <= BigInt(Number.MAX_SAFE_INTEGER)) {
      return Number(meta.timestampSec);
    }
  }
  return null;
}

/**
 * Queries `USDC.authorizationState(address authorizer, bytes32 nonce)` on Base Mainnet.
 * Returns `true` if already used/settled or canceled on-chain, `false` if unused, or `null` if RPC fails.
 * Strictly requires HTTP 2xx, no JSON-RPC error, and a canonical 32-byte ABI boolean (`0x0{63}[01]`).
 * When `blockTag` is omitted or `"latest"`, verifies node freshness (`maxBlockAgeSec`) and pins `eth_call`
 * to that node's fresh `blockNumberHex` so lagging replicas cannot return stale `false` reads.
 */
export async function readBaseUsdcAuthorizationState(
  authorizer: string,
  nonceHex: string,
  options?: { rpcUrls?: string[]; rawFetch?: FetchLike; blockTag?: string; maxBlockAgeSec?: number },
): Promise<boolean | null> {
  const cleanAddr = authorizer.trim().toLowerCase().replace(/^0x/, "");
  const cleanNonce = nonceHex.trim().toLowerCase().replace(/^0x/, "");
  if (
    !/^[0-9a-f]{40}$/.test(cleanAddr) ||
    /^0{40}$/.test(cleanAddr) ||
    !/^[0-9a-f]{64}$/.test(cleanNonce)
  ) {
    return null;
  }

  const explicitTag = options?.blockTag?.trim() || "latest";
  const isPinnedHexBlock = /^0x[0-9a-fA-F]+$/.test(explicitTag);
  if (!isPinnedHexBlock && explicitTag !== "latest") {
    return null;
  }
  const data = `${AUTHORIZATION_STATE_SELECTOR}${cleanAddr.padStart(64, "0")}${cleanNonce}`;
  const rpcs = (options?.rpcUrls ?? DEFAULT_BASE_RPC_URLS).slice(0, 5);
  const f = (options?.rawFetch ?? globalThis.fetch.bind(globalThis)) as FetchLike;
  const nowSec = BigInt(Math.floor(Date.now() / 1000));

  for (const rpcUrl of rpcs) {
    try {
      let effectiveBlockTag = explicitTag;
      if (!isPinnedHexBlock) {
        const meta = await readBaseLatestBlockMeta(rpcUrl, f, {
          maxBlockAgeSec: options?.maxBlockAgeSec,
          nowSec,
        });
        if (!meta || !meta.isFresh) continue;
        effectiveBlockTag = meta.blockNumberHex;
      }

      const res = await f(rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "eth_call",
          params: [{ to: OFFICIAL_BASE_USDC, data }, effectiveBlockTag],
        }),
        signal: AbortSignal.timeout(3500),
      });
      if (!res.ok) continue;
      const json = (await res.json()) as { error?: unknown; result?: unknown };
      if (json?.error || typeof json?.result !== "string") continue;
      if (!/^0x0{63}[01]$/i.test(json.result)) continue;
      return json.result.endsWith("1");
    } catch (err) {
      recordSdkDiagnostic("rpc_auth_state_call_failed", err);
      continue;
    }
  }
  return null;
}

function parseValidBeforeBigInt(raw: number | string): bigint | null {
  if (typeof raw === "number") {
    if (!Number.isSafeInteger(raw) || raw <= 0) return null;
    return BigInt(raw);
  }
  const s = typeof raw === "string" ? raw.trim() : "";
  if (!/^[0-9]{1,78}$/.test(s)) return null;
  const val = BigInt(s);
  return val > 0n ? val : null;
}

/**
 * Gasless reconciliation for an `OUTCOME_UNKNOWN` Base USDC EIP-3009 authorization:
 *  1. Validates `authorizer`, `nonce`, and `validBefore` (`INVALID_PARAMS` on bad inputs).
 *  2. Queries `eth_getBlockByNumber("latest")` (requiring canonical `number` + `timestamp` within
 *     `MAX_FUTURE_CLOCK_DRIFT_SEC`) and `eth_call(authorizationState, block.number)` pinned strictly
 *     to the SAME RPC node and SAME block so split/lagging replicas can never mix state across nodes.
 *  3. If `authorizationState` is `true`, returns `SETTLED` immediately (monotonic on-chain fact).
 *  4. Skips stale nodes (`!block.isFresh`, older than `maxBlockAgeSec`, default 120s) and fails over
 *     across `rpcUrls` whenever a node lags behind `unlockAt` after wall-clock `unlockAt` has arrived,
 *     preventing a lagging primary RPC from wedging callers in `PENDING_WINDOW`.
 *  5. Requires a fresh block with `timestamp >= validBefore + sequencerBufferSec` AND `authorizationState === false`
 *     at that exact block before returning `CONFIRMED_NOT_SETTLED` (`safeToRetry: true`).
 */
export async function reconcileBaseUsdcAuthorization(params: {
  authorizer: string;
  nonce: string;
  validBefore: number | string;
  sequencerBufferSec?: number;
  maxBlockAgeSec?: number;
  rpcUrls?: string[];
  rawFetch?: FetchLike;
}): Promise<BaseUsdcReconciliationResult> {
  const cleanAddr = typeof params.authorizer === "string" ? params.authorizer.trim() : "";
  const cleanNonce = typeof params.nonce === "string" ? params.nonce.trim() : "";
  const validBeforeBig = parseValidBeforeBigInt(params.validBefore);
  if (
    !/^0x[0-9a-fA-F]{40}$/.test(cleanAddr) ||
    /^0x0{40}$/i.test(cleanAddr) ||
    !/^0x[0-9a-fA-F]{64}$/.test(cleanNonce) ||
    validBeforeBig === null
  ) {
    return {
      status: "INVALID_PARAMS",
      safeToRetry: false,
      settled: null,
      latestBlockTimestampSec: null,
      unlockAtTimestampSec: 0,
    };
  }

  const bufferSec =
    typeof params.sequencerBufferSec === "number" && Number.isFinite(params.sequencerBufferSec)
      ? Math.max(0, Math.floor(params.sequencerBufferSec))
      : 6;
  const unlockAtBig = validBeforeBig + BigInt(bufferSec);
  const unlockAtTimestampSec =
    unlockAtBig <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(unlockAtBig) : Number.MAX_SAFE_INTEGER;

  const rpcs = (params.rpcUrls ?? DEFAULT_BASE_RPC_URLS).slice(0, 5);
  const f = (params.rawFetch ?? globalThis.fetch.bind(globalThis)) as FetchLike;
  const nowSecBig = BigInt(Math.floor(Date.now() / 1000));
  let bestFreshPendingTimestampSec: number | null = null;

  for (const rpcUrl of rpcs) {
    const block = await readBaseLatestBlockMeta(rpcUrl, f, {
      maxBlockAgeSec: params.maxBlockAgeSec,
      nowSec: nowSecBig,
    });
    if (!block) continue;

    // Pin eth_call strictly to the exact hex block number from the same RPC node (never "latest").
    const authState = await readBaseUsdcAuthorizationState(cleanAddr, cleanNonce, {
      rpcUrls: [rpcUrl],
      rawFetch: f,
      blockTag: block.blockNumberHex,
    });
    if (authState === null) continue;

    const latestBlockTimestampSec =
      block.timestampSec <= BigInt(Number.MAX_SAFE_INTEGER)
        ? Number(block.timestampSec)
        : Number.MAX_SAFE_INTEGER;

    if (authState) {
      return {
        status: "SETTLED",
        safeToRetry: false,
        settled: true,
        latestBlockTimestampSec,
        unlockAtTimestampSec,
      };
    }

    // Never trust `false` (unused) or `PENDING_WINDOW` from a node whose head is stale (> maxBlockAgeSec);
    // continue to the next RPC so a healthy secondary can report SETTLED or CONFIRMED_NOT_SETTLED.
    if (!block.isFresh) {
      continue;
    }

    if (block.timestampSec >= unlockAtBig) {
      return {
        status: "CONFIRMED_NOT_SETTLED",
        safeToRetry: true,
        settled: false,
        latestBlockTimestampSec,
        unlockAtTimestampSec,
      };
    }

    bestFreshPendingTimestampSec =
      bestFreshPendingTimestampSec === null
        ? latestBlockTimestampSec
        : Math.max(bestFreshPendingTimestampSec, latestBlockTimestampSec);

    // Fast path: if this RPC is fresh AND local wall-clock has not yet reached unlockAt, the window is
    // genuinely still open—avoid redundant secondary RPC traffic. If wall-clock >= unlockAt, this node
    // may lag by a few seconds near the boundary, so fail over to check if a secondary already passed unlockAt.
    if (nowSecBig < unlockAtBig) {
      return {
        status: "PENDING_WINDOW",
        safeToRetry: false,
        settled: null,
        latestBlockTimestampSec,
        unlockAtTimestampSec,
      };
    }
  }

  if (bestFreshPendingTimestampSec !== null) {
    return {
      status: "PENDING_WINDOW",
      safeToRetry: false,
      settled: null,
      latestBlockTimestampSec: bestFreshPendingTimestampSec,
      unlockAtTimestampSec,
    };
  }

  return {
    status: "RPC_UNAVAILABLE",
    safeToRetry: false,
    settled: null,
    latestBlockTimestampSec: null,
    unlockAtTimestampSec,
  };
}
