import type { Context, MiddlewareHandler } from "hono";
import { HonoAdapter } from "@x402/hono";
import {
  x402HTTPResourceServer,
  x402ResourceServer,
  FacilitatorResponseError,
  getFacilitatorResponseError,
  type RoutesConfig,
} from "@x402/core/server";

/**
 * Hardened x402 Pre-Settlement Gate (Settle-Before-Side-Effect).
 *
 * Fixes CRITICAL-2 & CRITICAL-4 from the Red-Team Audit:
 *  1. Rejects concurrent duplicate payment signatures in-flight (409) to stop
 *     parallel race attacks draining ICP cycles before settlement.
 *  2. Executes on-chain `processSettlement` BEFORE invoking the route handler
 *     so side-effectful ICP writes ONLY execute after USDC payment is finalized.
 *  3. Extracts the verified `payer` EVM address (`0x...`) and binds it onto
 *     Hono context (`c.set("x402Payer", payer)`) for strict multi-tenant vault
 *     isolation and cryptographic attestation provenance.
 */

const inflightPayments = new Set<string>();

function extractPayerFromPayload(
  settleResult: unknown,
  paymentPayload: unknown,
): string | null {
  const sr = settleResult as { payer?: unknown } | null;
  if (typeof sr?.payer === "string" && /^0x[a-fA-F0-9]{40}$/.test(sr.payer)) {
    return sr.payer.toLowerCase();
  }
  const pp = paymentPayload as {
    payload?: { authorization?: { from?: unknown }; from?: unknown };
  } | null;
  const from = pp?.payload?.authorization?.from ?? pp?.payload?.from;
  if (typeof from === "string" && /^0x[a-fA-F0-9]{40}$/.test(from)) {
    return from.toLowerCase();
  }
  return null;
}

export function createPreSettlementX402Middleware(
  routes: RoutesConfig,
  resourceServer: x402ResourceServer,
): MiddlewareHandler {
  const httpServer = new x402HTTPResourceServer(resourceServer, routes);
  let initPromise: Promise<void> | null = null;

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
    const context = {
      adapter,
      path: c.req.path,
      method: c.req.method,
      paymentHeader:
        adapter.getHeader("payment-signature") || adapter.getHeader("x-payment"),
    };

    if (!httpServer.requiresPayment(context)) {
      await next();
      return;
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

    // In-flight replay lock for identical payment signatures (prevents parallel race attacks)
    const sigKey = context.paymentHeader?.trim();
    if (sigKey) {
      if (inflightPayments.has(sigKey)) {
        return c.json(
          { error: "Duplicate in-flight payment signature rejected" },
          409,
        );
      }
      inflightPayments.add(sigKey);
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

      // result.type === "payment-verified":
      // SETTLE ON-CHAIN FIRST before allowing any ICP write or costly computation!
      const { paymentPayload, paymentRequirements, declaredExtensions } = result;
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

      // Bind verified payer address to Hono context for multi-tenant isolation & provenance
      const payer = extractPayerFromPayload(settleResult, paymentPayload);
      if (payer) {
        c.set("x402Payer", payer);
      }
      c.set("x402Settled", true);

      await next();

      // Attach x402 settlement receipt headers to the outgoing response
      if (c.res) {
        const headers = new Headers(c.res.headers);
        Object.entries(settleResult.headers).forEach(([k, v]) => headers.set(k, v));
        headers.set("Cache-Control", "no-store, private");
        c.res = new Response(c.res.body, {
          status: c.res.status,
          statusText: c.res.statusText,
          headers,
        });
      }
    } finally {
      if (sigKey) {
        inflightPayments.delete(sigKey);
      }
    }
  };
}
