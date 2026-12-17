// A fake Foundry Oracle for the P0-2 multi-process tests (05zzk §6): signed counterparty verdicts and the JWKS
// they verify with, made the way Foundry makes them (src/security.ts resolveVerdictSigner / signFoundryVerdictDigest,
// src/engines/canonical.ts canonicalHash), with a test-only seed. Plain .mjs (no TypeScript), so the test process
// can serve them; nothing here reaches outside 127.0.0.1.
import { webcrypto as crypto } from "node:crypto";

const SEED = "p02-multiprocess-test-verdict-seed-v1";
const OFFICIAL_BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const PKCS8_PREFIX = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20]);
const enc = new TextEncoder();
const b64url = (bytes) => Buffer.from(bytes).toString("base64url");

function canonicalize(value) {
  if (value === null || typeof value !== "object") return JSON.stringify(value);
  if (Array.isArray(value)) return "[" + value.map(canonicalize).join(",") + "]";
  const parts = [];
  for (const k of Object.keys(value).sort()) if (value[k] !== undefined) parts.push(`${JSON.stringify(k)}:${canonicalize(value[k])}`);
  return "{" + parts.join(",") + "}";
}
async function sha256Hex(s) {
  return Buffer.from(await crypto.subtle.digest("SHA-256", enc.encode(s))).toString("hex");
}

let signerP = null;
function signer() {
  signerP ??= (async () => {
    const hmac = await crypto.subtle.importKey("raw", enc.encode(SEED), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const seed32 = new Uint8Array(await crypto.subtle.sign("HMAC", hmac, enc.encode("foundry-ed25519-verdict-signer-v1")));
    const pkcs8 = new Uint8Array(PKCS8_PREFIX.length + 32);
    pkcs8.set(PKCS8_PREFIX, 0);
    pkcs8.set(seed32, PKCS8_PREFIX.length);
    const priv = await crypto.subtle.importKey("pkcs8", pkcs8, { name: "Ed25519" }, true, ["sign"]);
    const { x } = await crypto.subtle.exportKey("jwk", priv);
    const kidDigest = new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(`foundry-kid:${x}`)));
    const kid = "muf-ed25519-" + Buffer.from(kidDigest.subarray(0, 6)).toString("hex");
    return { priv, jwk: { kty: "OKP", crv: "Ed25519", use: "sig", alg: "EdDSA", kid, x } };
  })();
  return signerP;
}

/** The JWKS document served at `${origin}/.well-known/jwks.json`. */
export async function fakeJwks() {
  return { keys: [(await signer()).jwk] };
}

/** A SAFE_TO_PAY verdict for `targetUrl` whose terms are `payTo` / `amountAtomic` in official Base USDC. */
export async function fakeVerdict(origin, targetUrl, payTo, amountAtomic) {
  const probedAtUtc = new Date().toISOString();
  const snapshotSha256 = "c".repeat(64);
  const trustScore = 90;
  const probeSha256 = await sha256Hex(
    canonicalize({ targetUrl, verdict: "SAFE_TO_PAY", trustScore, payTo, asset: OFFICIAL_BASE_USDC, amountAtomic, ledgerSnapshotSha256: snapshotSha256, probedAtUtc }),
  );
  const s = await signer();
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "Ed25519" }, s.priv, enc.encode(`muf-verdict-v1:${probeSha256}`)));
  const cleanOrigin = origin.replace(/\/+$/, "");
  return {
    verdict: "SAFE_TO_PAY",
    trustScore,
    targetUrl,
    httpStatus: 402,
    latencyMs: 1,
    x402Version: 2,
    paymentTerms: { network: "eip155:8453", asset: OFFICIAL_BASE_USDC, isOfficialBaseUsdc: true, payTo, amountAtomic, estimatedUsd: Number(amountAtomic) / 1e6, hasBazaarSchema: true },
    hasWellKnownX402: true,
    historicalReputation: {
      knownEndpoint: true,
      knownMerchantWallet: true,
      verifiedPaidSuccessCount: 5,
      postPaymentFailureCount: 0,
      baitAndSwitchDetected: false,
      washTradeSuspected: false,
      ledgerProof: { updatedAtUtc: probedAtUtc, trackedEndpoints: 1, trackedWallets: 1, snapshotSha256, icpAnchorReceiptId: "p02-rec", verifyUrl: `${cleanOrigin}/v1/verify/p02-rec` },
    },
    findings: [],
    probeSha256,
    cryptographicAttestation: { alg: "EdDSA", kid: s.jwk.kid, digestSha256: probeSha256, signatureBase64Url: b64url(sig), jwksUrl: `${cleanOrigin}/.well-known/jwks.json` },
    probedAtUtc,
  };
}

/** The host the paid external target of safe_x402_request is called by; stress-preload.mjs routes it to 127.0.0.1. */
export const PAYEE_HOST = "payee.p02-stress.test";
