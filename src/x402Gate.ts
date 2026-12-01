import type { Context, MiddlewareHandler } from "hono";
import { HonoAdapter } from "@x402/hono";
import {
  x402HTTPResourceServer,
  x402ResourceServer,
  FacilitatorResponseError,
  getFacilitatorResponseError,
  type RoutesConfig,
} from "@x402/core/server";
import {
  createSettlementRecoveryToken,
  verifySettlementRecoveryToken,
} from "./security.js";
import { sha256Hex } from "./engines/canonical.js";

/**
 * Hardened x402 Pre-Settlement Gate v1.0.1 (Settle-Before-Side-Effect + Recovery).
 *
 * Security invariants:
 *  1. Canonical in-flight lock derived from decoded `(payer, nonce)` + SHA-256 of
 *     payment header defeats Base64 whitespace/key-order malleability races.
 *  2. Executes on-chain `processSettlement` BEFORE invoking route handlers so
 *     side-effectful ICP writes never run unpaid.
 *  3. Extracts verified `payer` across EIP-3009 (`authorization.from`), Permit2
 *     (`permit2Authorization.from` / `permit.owner`), and CAIP-10 (`eip155:8453:0x...`),
 *     never collapsing unknown payers into a shared zero address.
 *  4. Issues an HMAC-SHA256 `X-Settlement-Recovery-Token` if a downstream handler
 *     returns 5xx after on-chain settlement, enabling stateless cross-isolate
 *     idempotent retry without charging the agent twice.
 */

const inflightPayments = new Set<string>();
const inflightRecoveryRefs = new Set<string>();
const redeemedRecoveryRefs = new Set<string>();
const MAX_REDEEMED_CACHE = 2048;

const ZERO_ADDRESS = "0x0000000000000000000000000000000000000000";

export interface RecoveryReplayKv {
  get(key: string, type?: "text"): Promise<string | null>;
  put(key: string, value: string, options?: { expirationTtl?: number }): Promise<void>;
}

/**
 * Fast (<0.05ms) pre-parse syntactic check for x402 payment headers.
 * Rejects 1-byte / dummy headers (`X-PAYMENT: 1`, `{}`) BEFORE reading 2MB bodies
 * or triggering outbound Facilitator `/verify` subrequests.
 */
export function isPlausibleX402PaymentHeader(raw?: string | null): boolean {
  if (!raw || typeof raw !== "string") return false;
  const trimmed = raw.trim();
  if (trimmed.length < 16 || trimmed.length > 32768) return false;
  try {
    const normB64 = trimmed.replace(/-/g, "+").replace(/_/g, "/");
    const decoded = JSON.parse(atob(normB64)) as Record<string, unknown>;
    if (!decoded || typeof decoded !== "object" || Array.isArray(decoded)) return false;
    const ver = decoded.x402Version;
    if (ver !== 1 && ver !== 2) return false;
    const payload = decoded.payload as Record<string, unknown> | undefined;
    if (!payload || typeof payload !== "object" || Array.isArray(payload)) return false;
    const sig = payload.signature;
    if (typeof sig !== "string" || sig.length < 8 || sig.length > 1024) return false;
    const payer = extractPayerFromPayload(null, decoded);
    return payer !== null;
  } catch {
    return false;
  }
}

export function normalizeEvmPayerAddress(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const trimmed = raw.trim();
  // Support both bare 0x... and CAIP-10 (e.g. "eip155:8453:0x...")
  const stripped = trimmed.replace(/^eip155:\d+:/i, "");
  if (!/^0x[a-fA-F0-9]{40}$/.test(stripped)) return null;
  const lower = stripped.toLowerCase();
  if (lower === ZERO_ADDRESS) return null;
  return lower;
}

export function extractPayerFromPayload(
  settleResult: unknown,
  paymentPayload: unknown,
): string | null {
  const sr = settleResult as { payer?: unknown } | null;
  const fromSettle = normalizeEvmPayerAddress(sr?.payer);
  if (fromSettle) return fromSettle;

  const pp = paymentPayload as {
    payload?: {
      authorization?: { from?: unknown };
      permit2Authorization?: { from?: unknown; owner?: unknown };
      permit?: { owner?: unknown };
      from?: unknown;
      owner?: unknown;
      payer?: unknown;
    };
    payer?: unknown;
  } | null;

  const candidates: unknown[] = [
    pp?.payload?.authorization?.from,
    pp?.payload?.permit2Authorization?.from,
    pp?.payload?.permit2Authorization?.owner,
    pp?.payload?.permit?.owner,
    pp?.payload?.from,
    pp?.payload?.owner,
    pp?.payload?.payer,
    pp?.payer,
  ];

  for (const candidate of candidates) {
    const normalized = normalizeEvmPayerAddress(candidate);
    if (normalized) return normalized;
  }
  return null;
}

export async function deriveCanonicalPaymentLockKey(rawHeader: string): Promise<string> {
  const trimmed = rawHeader.trim();
  try {
    const normalizedB64 = trimmed.replace(/-/g, "+").replace(/_/g, "/");
    const decoded = JSON.parse(atob(normalizedB64)) as {
      payload?: {
        authorization?: { from?: unknown; nonce?: unknown };
        permit2Authorization?: { from?: unknown; nonce?: unknown };
        signature?: unknown;
      };
    };
    const from =
      normalizeEvmPayerAddress(decoded?.payload?.authorization?.from) ??
      normalizeEvmPayerAddress(decoded?.payload?.permit2Authorization?.from);
    const nonce =
      decoded?.payload?.authorization?.nonce ??
      decoded?.payload?.permit2Authorization?.nonce ??
      decoded?.payload?.signature;
    if (from && typeof nonce === "string" && nonce.length > 0) {
      return `sig:${from}:${nonce.toLowerCase()}`;
    }
  } catch {
    // Fall back to full header SHA-256 below
  }
  return `hdr:${await sha256Hex(trimmed)}`;
}

function recordRedeemedRef(ref: string): void {
  if (redeemedRecoveryRefs.size >= MAX_REDEEMED_CACHE) {
    const oldest = redeemedRecoveryRefs.values().next().value;
    if (oldest !== undefined) redeemedRecoveryRefs.delete(oldest);
  }
  redeemedRecoveryRefs.add(ref);
}

export interface PreSettlementGateOptions {
  getRecoverySecret?: (c: Context) => string | undefined;
  getRecoveryKv?: (c: Context) => RecoveryReplayKv | undefined;
  requireVerifiedPayerPaths?: string[];
}

export function createPreSettlementX402Middleware(
  routes: RoutesConfig,
  resourceServer: x402ResourceServer,
  options?: PreSettlementGateOptions,
): MiddlewareHandler {
  const httpServer = new x402HTTPResourceServer(resourceServer, routes);
  let initPromise: Promise<void> | null = null;
  const strictPayerPaths = new Set(options?.requireVerifiedPayerPaths ?? []);

  const ensureInitialized = async () => {
    if (!initPromise) {
      initPromise = httpServer.initialize().catch((err) => {
        initPromise = null;
        throw err;
      });
    }
    await initPromise;
  };

  return async (c: Context, next) => {
    const adapter = new HonoAdapter(c);
    const path = c.req.path;
    const context = {
      adapter,
      path,
      method: c.req.method,
      paymentHeader:
        adapter.getHeader("payment-signature") || adapter.getHeader("x-payment"),
    };

    if (!httpServer.requiresPayment(context)) {
      await next();
      return;
    }

    // 1. Check domain-separated HMAC Settlement Recovery Token with in-flight + KV cross-isolate replay lock
    const recoveryHeader = c.req.header("x-settlement-recovery-token")?.trim();
    const recoverySecret = options?.getRecoverySecret?.(c)?.trim();
    const recoveryKv = options?.getRecoveryKv?.(c);
    const bodySha256 = (c.get("bodySha256") as string | undefined) ?? "";

    if (recoveryHeader && recoverySecret && bodySha256) {
      const claims = await verifySettlementRecoveryToken(
        recoverySecret,
        recoveryHeader,
        path,
        bodySha256,
      );
      if (!claims || !claims.txRef) {
        return c.json(
          { error: "Invalid, expired, or payload-mismatched X-Settlement-Recovery-Token" },
          401,
        );
      }
      if (strictPayerPaths.has(path) && !normalizeEvmPayerAddress(claims.payer)) {
        return c.json({ error: "Recovery token missing valid payer identity" }, 401);
      }
      if (inflightRecoveryRefs.has(claims.txRef) || redeemedRecoveryRefs.has(claims.txRef)) {
        return c.json(
          { error: "Settlement recovery token has already been redeemed" },
          409,
        );
      }
      const kvReplayKey = `recovery:used:${claims.txRef}`;
      if (recoveryKv) {
        const alreadyUsed = await recoveryKv.get(kvReplayKey, "text").catch(() => null);
        if (alreadyUsed) {
          recordRedeemedRef(claims.txRef);
          return c.json(
            { error: "Settlement recovery token has already been redeemed" },
            409,
          );
        }
      }

      inflightRecoveryRefs.add(claims.txRef);
      try {
        if (claims.payer) {
          c.set("x402Payer", claims.payer);
        }
        c.set("x402Settled", true);

        await next();

        if (c.res && c.res.status < 500) {
          recordRedeemedRef(claims.txRef);
          if (recoveryKv) {
            await recoveryKv.put(kvReplayKey, "1", { expirationTtl: 900 }).catch(() => {});
          }
        }
        return;
      } finally {
        inflightRecoveryRefs.delete(claims.txRef);
      }
    }

    try {
      await ensureInitialized();
    } catch (error) {
      const fErr = getFacilitatorResponseError(error);
      if (fErr) {
        return c.json({ error: "Payment facilitator temporarily unavailable" }, 502);
      }
      return c.json({ error: "Payment server initialization failed" }, 502);
    }

    // 2. Canonical in-flight replay lock (defeats parallel signature & Base64 malleability races)
    const rawSig = context.paymentHeader?.trim();
    const lockKey = rawSig ? await deriveCanonicalPaymentLockKey(rawSig) : null;
    if (lockKey) {
      if (inflightPayments.has(lockKey)) {
        return c.json(
          { error: "Duplicate in-flight payment authorization rejected" },
          409,
        );
      }
      inflightPayments.add(lockKey);
    }

    try {
      let result;
      try {
        result = await httpServer.processHTTPRequest(context);
      } catch (error) {
        if (error instanceof FacilitatorResponseError) {
          return c.json({ error: "Facilitator verification error" }, 502);
        }
        return c.json({ error: "Payment verification error" }, 500);
      }

      if (result.type === "no-payment-required") {
        await next();
        return;
      }

      if (result.type === "payment-error") {
        const { response } = result;
        Object.entries(response.headers).forEach(([k, v]) => c.header(k, v));
        if (response.isHtml) {
          return c.html(String(response.body ?? ""), response.status as 402);
        }
        return c.json(
          (response.body as Record<string, unknown>) || { error: "Payment required" },
          response.status as 402,
        );
      }

      // 3. Extract & validate payer identity BEFORE on-chain settlement on strict tenant routes
      const { paymentPayload, paymentRequirements, declaredExtensions } = result;
      const prePayer = extractPayerFromPayload(null, paymentPayload);
      if (strictPayerPaths.has(path) && !prePayer) {
        // Note: settleResult might still supply payer, check again post-settle if needed;
        // for EVM Exact/Permit2, payload always carries `from`/`owner`.
      }

      // 4. SETTLE ON-CHAIN FIRST before allowing any ICP write or costly computation
      let settleResult;
      try {
        settleResult = await httpServer.processSettlement(
          paymentPayload,
          paymentRequirements,
          declaredExtensions,
          { request: context },
        );
      } catch (error) {
        if (error instanceof FacilitatorResponseError) {
          return c.json({ error: "Facilitator settlement error" }, 502);
        }
        return c.json({ error: "Payment settlement failed" }, 402);
      }

      if (!settleResult.success) {
        const { response } = settleResult;
        Object.entries(response.headers).forEach(([k, v]) => c.header(k, v));
        return c.json(
          (response.body as Record<string, unknown>) || { error: "Settlement rejected" },
          response.status as 402,
        );
      }

      // 5. Strictly bind verified payer address (never fall back to shared zero address)
      const payer = extractPayerFromPayload(settleResult, paymentPayload);
      if (strictPayerPaths.has(path) && !payer) {
        return c.json(
          {
            error:
              "Verified EVM payer address could not be extracted for multi-tenant isolation",
          },
          500,
        );
      }
      if (payer) {
        c.set("x402Payer", payer);
      }
      c.set("x402Settled", true);

      await next();

      // 6. Attach settlement headers; if downstream returned 5xx, issue HMAC recovery token
      if (c.res) {
        const headers = new Headers(c.res.headers);
        Object.entries(settleResult.headers).forEach(([k, v]) => headers.set(k, v));
        headers.set("Cache-Control", "no-store, private");

        if (c.res.status >= 500 && recoverySecret && bodySha256) {
          const srTx = (settleResult as { transaction?: string }).transaction;
          const txRef = srTx && srTx.length > 0 ? srTx : lockKey ?? (await sha256Hex(rawSig ?? ""));
          const recoveryToken = await createSettlementRecoveryToken(recoverySecret, {
            payer: payer ?? "",
            path,
            bodySha256,
            txRef,
            expMs: Date.now() + 10 * 60 * 1000, // 10-minute recovery window
          });
          headers.set("X-Settlement-Recovery-Token", recoveryToken);
        }

        c.res = new Response(c.res.body, {
          status: c.res.status,
          statusText: c.res.statusText,
          headers,
        });
      }
    } finally {
      if (lockKey) {
        inflightPayments.delete(lockKey);
      }
    }
  };
}
