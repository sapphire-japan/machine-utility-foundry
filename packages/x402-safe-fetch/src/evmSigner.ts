import { secp256k1 } from "@noble/curves/secp256k1";
import { keccak_256 } from "@noble/hashes/sha3";
import type { ParsedX402Challenge, X402PaymentAdapter } from "./types.js";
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
    params.validBefore ?? String(nowSec + Math.max(30, params.maxTimeoutSeconds ?? 300));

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
): { headerName: "PAYMENT-SIGNATURE" | "X-PAYMENT"; headerValue: string; payerAddress: `0x${string}` } {
  if (!parsedChallenge.network || !parsedChallenge.asset || !parsedChallenge.payTo || !parsedChallenge.amountAtomic) {
    throw new Error("Incomplete x402 challenge parameters for EIP-3009 signing");
  }

  const acceptsArr = Array.isArray(rawDecoded.accepts)
    ? (rawDecoded.accepts.filter((x) => x && typeof x === "object") as Array<Record<string, unknown>>)
    : [];
  const matchedAccept =
    acceptsArr.find(
      (a) =>
        String(a.payTo ?? "").toLowerCase() === parsedChallenge.payTo!.toLowerCase() &&
        String(a.asset ?? "").toLowerCase() === parsedChallenge.asset!.toLowerCase(),
    ) ?? acceptsArr[0] ?? {};

  const extra =
    matchedAccept.extra && typeof matchedAccept.extra === "object"
      ? (matchedAccept.extra as Record<string, unknown>)
      : {};
  const tokenName = typeof extra.name === "string" && extra.name ? extra.name : "USD Coin";
  const tokenVersion = typeof extra.version === "string" && extra.version ? extra.version : "2";
  const maxTimeoutSeconds =
    typeof matchedAccept.maxTimeoutSeconds === "number" ? matchedAccept.maxTimeoutSeconds : 300;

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
  const normalizedKey = privateKeyHex.trim().startsWith("0x")
    ? privateKeyHex.trim()
    : `0x${privateKeyHex.trim()}`;
  const address = deriveEvmAddressFromPrivateKey(normalizedKey);

  return {
    address,
    async createPaymentHeaders(_challengeResponse, parsedChallenge) {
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
  const rpcs = options?.rpcUrls ?? DEFAULT_BASE_RPC_URLS;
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
      const json = (await res.json()) as { result?: string };
      if (json.result && json.result !== "0x" && /^0x[0-9a-fA-F]+$/.test(json.result)) {
        return BigInt(json.result);
      }
    } catch {
      // try next RPC
    }
  }
  return null;
}
