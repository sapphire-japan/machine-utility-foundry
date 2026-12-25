import { assertAttemptStoreAllowed, markStoreSeenByBridge, storeSeenByBridge } from "./attemptStoreGate.js";
import { endCall, noteSettled } from "./callLedger.js";
import { JwksVerdictVerifier, sha256Hex } from "./crypto.js";
import { recordSdkDiagnostic } from "./diagnostics.js";
import { reconcileBaseUsdcAuthorization } from "./evmSigner.js";
import type {
  CounterpartyProbeResult,
  DeliveryFeedbackRequest,
  DeliveryFeedbackResult,
  DeliveryOutcome,
  FetchLike,
  ParsedX402Challenge,
  PaymentAttemptRecord,
  PaymentLock,
  PaymentWalView,
  RecommendX402Result,
  RoutePlanResult,
  SafeX402Fetch,
  SafeX402FetchOptions,
} from "./types.js";
import {
  DEFAULT_FOUNDRY_ORIGIN,
  OFFICIAL_BASE_USDC,
  X402BlockedError,
  X402OutcomeUnknownError,
} from "./types.js";
import { readArrival, refuseIfArrivalFailed, runGuardedPaidSection, type ArrivalCopy } from "./paidSection.js";
import { WalLockError } from "./walLock.js";
import {
  InMemoryPaymentAttemptStore,
  createKeyedMutex,
  type KeyedMutex,
} from "./walStore.js";
import {
  buildDeliveryFeedbackSigningMessage,
  decodeBase64Json,
  extractSettlementReceipt,
  isTrustedNonBaseAsset,
  isValidEvmPayTo,
  normalizeEndpointKey,
  parseX402Challenge,
  usdToMicroUsdc,
  withoutTrailing,
} from "./x402Headers.js";

interface CachedVerdictEntry {
  cachedAtMs: number;
  probedAtMs: number;
  result: CounterpartyProbeResult;
}

class BoundedVerdictCache {
  private readonly store = new Map<string, CachedVerdictEntry>();
  constructor(
    private readonly ttlMs: number,
    private readonly maxEntries: number,
  ) {}

  public get(key: string, nowMs = Date.now()): CounterpartyProbeResult | null {
    const entry = this.store.get(key);
    if (!entry) return null;
    if (
      nowMs - entry.cachedAtMs >= this.ttlMs ||
      (Number.isFinite(entry.probedAtMs) && nowMs - entry.probedAtMs >= this.ttlMs)
    ) {
      this.store.delete(key);
      return null;
    }
    // Refresh LRU order
    this.store.delete(key);
    this.store.set(key, entry);
    return entry.result;
  }

  public set(key: string, result: CounterpartyProbeResult, nowMs = Date.now()): void {
    const probedAtMs = Date.parse(result.probedAtUtc);
    if (this.store.has(key)) {
      this.store.delete(key);
    } else if (this.store.size >= this.maxEntries) {
      const oldestKey = this.store.keys().next().value;
      if (oldestKey !== undefined) {
        this.store.delete(oldestKey);
      }
    }
    this.store.set(key, { cachedAtMs: nowMs, probedAtMs, result });
  }

  public invalidate(key: string): void {
    this.store.delete(key);
  }
}

function challengeMatchesVerdictTerms(
  challenge: ParsedX402Challenge,
  verdict: CounterpartyProbeResult,
  opts?: { allowDynamicPayloadMultiplier?: bigint },
): boolean {
  const terms = verdict.paymentTerms;
  if (!terms) return false;
  const cPayTo = (challenge.payTo ?? "").toLowerCase();
  const vPayTo = (terms.payTo ?? "").toLowerCase();
  if (!isValidEvmPayTo(cPayTo) || cPayTo !== vPayTo) return false;

  const cAsset = (challenge.asset ?? "").toLowerCase();
  const vAsset = (terms.asset ?? "").toLowerCase();
  if (!cAsset || cAsset !== vAsset) return false;

  if (!challenge.amountAtomic || !terms.amountAtomic) return false;
  try {
    const liveAmt = BigInt(challenge.amountAtomic);
    const probedAmt = BigInt(terms.amountAtomic);
    const mult = opts?.allowDynamicPayloadMultiplier;
    if (mult && mult > 1n) {
      return liveAmt <= probedAmt * mult;
    }
    return liveAmt === probedAmt;
  } catch {
    return false;
  }
}

const responseAttemptMap = new WeakMap<Response, PaymentAttemptRecord>();

/**
 * The redirect mode of a request that carries a payment signature (23 §6): never followed, whatever the caller or a
 * `Request` object says, so a signature never reaches a host that was not checked. "error" stays "error".
 */
const signedRedirect = (asked: RequestInit["redirect"]): "error" | "manual" => (asked === "error" ? "error" : "manual");

/**
 * Retrieves the post-signing `PaymentAttemptRecord` associated with a `Response` returned by
 * `wrapFetchWithSafeX402` / `createSafeX402Fetch` (when an HTTP 402 settlement occurred).
 */
export function getPaymentAttemptForResponse(res: Response): PaymentAttemptRecord | undefined {
  return responseAttemptMap.get(res);
}

function extractBinaryView(body: BodyInit): Uint8Array | null {
  if (body instanceof Uint8Array) return body;
  if (body instanceof ArrayBuffer) return new Uint8Array(body);
  if (ArrayBuffer.isView(body)) {
    return new Uint8Array(body.buffer, body.byteOffset, body.byteLength);
  }
  return null;
}

function decodeBodyInitToText(body: BodyInit | null | undefined): string | null {
  if (body === undefined || body === null) return "";
  if (typeof body === "string") return body;
  const bin = extractBinaryView(body);
  if (bin) {
    try {
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(bin);
    } catch {
      return null;
    }
  }
  if (typeof URLSearchParams !== "undefined" && body instanceof URLSearchParams) {
    return body.toString();
  }
  return null;
}

function isDynamicRequestBody(methodUpper: string, body: BodyInit | null | undefined): boolean {
  if (methodUpper === "GET" || methodUpper === "HEAD") return false;
  if (body === undefined || body === null) return false;
  if (typeof Blob !== "undefined" && body instanceof Blob) {
    return body.size > 0;
  }
  const decoded = decodeBodyInitToText(body);
  if (decoded === null) return true;
  const trimmed = decoded.trim();
  return trimmed !== "" && trimmed !== "{}";
}

function normalizeEndpointPathOnly(rawUrl: string): string {
  try {
    const u = new URL(normalizeEndpointKey(rawUrl));
    u.search = "";
    u.hash = "";
    return u.toString();
  } catch {
    return normalizeEndpointKey(rawUrl).split("?")[0] ?? rawUrl.trim();
  }
}

function extractNormalizedHostname(rawUrl: string): string {
  try {
    return withoutTrailing(new URL(rawUrl).hostname.toLowerCase(), ".");
  } catch {
    return "";
  }
}

function resolveDynamicPriceMultiplier(
  targetUrl: string,
  defaultMultiplier: bigint,
  byEndpoint?: Record<string, number>,
): bigint {
  if (!byEndpoint) return defaultMultiplier;
  const normTargetWithQuery = normalizeEndpointKey(targetUrl);
  const normTargetNoQuery = normalizeEndpointPathOnly(targetUrl);
  const targetHost = extractNormalizedHostname(targetUrl);

  let exactQueryVal: number | undefined;
  let pathMatchVal: number | undefined;
  let hostMatchVal: number | undefined;

  for (const [rawKey, rawMult] of Object.entries(byEndpoint)) {
    const keyTrimmed = rawKey.trim();
    if (!keyTrimmed) continue;
    if (keyTrimmed.includes("://")) {
      const normKey = normalizeEndpointKey(keyTrimmed);
      if (normKey === normTargetWithQuery) {
        exactQueryVal = rawMult;
        break;
      }
      if (normKey === normTargetNoQuery) {
        pathMatchVal = rawMult;
      }
    } else if (targetHost && withoutTrailing(keyTrimmed.toLowerCase(), ".") === targetHost) {
      hostMatchVal = rawMult;
    }
  }

  const matchedVal = exactQueryVal ?? pathMatchVal ?? hostMatchVal;
  if (matchedVal === undefined) return defaultMultiplier;
  // Fail closed to 1n on invalid override configuration instead of widening back to defaultMultiplier.
  if (typeof matchedVal !== "number" || !Number.isFinite(matchedVal) || matchedVal <= 0) {
    return 1n;
  }
  return BigInt(Math.max(1, Math.round(matchedVal)));
}

function decodeSignedAuthorizationFromHeaders(headers: Record<string, string>): {
  authorizer: string | null;
  nonce: string | null;
  validBefore: string | null;
} {
  let rawB64: string | null = null;
  for (const [k, v] of Object.entries(headers)) {
    const lk = k.toLowerCase();
    if ((lk === "payment-signature" || lk === "x-payment") && typeof v === "string" && v.trim()) {
      rawB64 = v.trim();
      break;
    }
  }
  if (!rawB64) return { authorizer: null, nonce: null, validBefore: null };

  const json = decodeBase64Json(rawB64) as {
    payload?: {
      authorization?: { from?: unknown; nonce?: unknown; validBefore?: unknown };
    };
  } | null;
  const auth = json?.payload?.authorization;
  return {
    authorizer: typeof auth?.from === "string" ? auth.from : null,
    nonce: typeof auth?.nonce === "string" ? auth.nonce : null,
    validBefore:
      auth?.validBefore !== undefined && auth?.validBefore !== null
        ? String(auth.validBefore)
        : null,
  };
}

async function sha256BytesHex(bytes: Uint8Array): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const digest = await crypto.subtle.digest("SHA-256", copy.buffer);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * 0.4.8 (P0-3 C): exported inside the package, because the MCP bridge tells by this same rule whether two spellings
 * of Foundry's address are one address (mcpStdioBridge.ts). It is not part of the package's API (index.ts does not
 * export it), and the rule itself is as it was.
 * 0.4.8 (build-33): the bridge applies it to the address of every record in the WAL, which anything may have
 * written, so the dots after the host and the slashes after the path are cut in time that grows with the length
 * (`withoutTrailing`), not with its square. The letters that come out are the same.
 */
export function normalizeUrlForRequestDigest(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    u.hash = "";
    const proto = u.protocol.toLowerCase();
    const cleanHost = withoutTrailing(u.hostname.toLowerCase(), ".");
    const cleanPort =
      u.port &&
      !((proto === "https:" && u.port === "443") || (proto === "http:" && u.port === "80"))
        ? `:${u.port}`
        : "";
    const cleanPath = withoutTrailing(u.pathname, "/") || "/";
    let sortedSearch = "";
    if (u.search && u.search.length > 1) {
      const sp = new URLSearchParams(u.search);
      sp.sort();
      const qs = sp.toString();
      if (qs) sortedSearch = `?${qs}`;
    }
    return `${proto}//${cleanHost}${cleanPort}${cleanPath}${sortedSearch}`;
  } catch {
    return rawUrl.trim();
  }
}

/**
 * 0.4.8 (build-33): whether the answer to the unpaid request came from another address than the one that was called.
 * Two things tell it, and either is enough: the answer is marked `redirected`; or the answer names its own address
 * (`url`) and that is not the address called (a fetch built on XMLHttpRequest gives `url` but not `redirected`). The
 * two addresses are compared as the runtime writes them, without the fragment. Returns the host that answered ("" if
 * the answer does not name it), or null if nothing says the answer came from elsewhere. An answer with neither
 * (a `rawFetch` of the caller's that builds its own Response) says nothing, and is taken as before.
 */
function answeredElsewhere(res: Response, calledUrl: string): string | null {
  let host = "";
  let another = false;
  const named: unknown = res.url;
  if (typeof named === "string" && named !== "") {
    try {
      const answered = new URL(named);
      const called = new URL(calledUrl);
      answered.hash = "";
      called.hash = "";
      host = answered.host;
      another = answered.href !== called.href;
    } catch {
      // An address that cannot be read names nothing.
    }
  }
  return res.redirected === true || another ? host : null;
}

async function serializeBodyForRequestDigest(
  body: BodyInit | null | undefined,
): Promise<string> {
  const text = decodeBodyInitToText(body);
  if (text !== null) return text;

  if (body !== null && body !== undefined) {
    const bin = extractBinaryView(body);
    if (bin) {
      const bHash = await sha256BytesHex(bin);
      return `[bytes:${bin.byteLength}:${bHash}]`;
    }

    if (typeof Blob !== "undefined" && body instanceof Blob) {
      const bytes = new Uint8Array(await body.arrayBuffer());
      const bHash = await sha256BytesHex(bytes);
      return `[blob:${body.type}:${bytes.byteLength}:${bHash}]`;
    }

    if (typeof FormData !== "undefined" && body instanceof FormData) {
      const entries: Array<[string, string | Blob]> = [];
      body.forEach((value, name) => {
        entries.push([name, value as string | Blob]);
      });
      const parts: string[] = [];
      for (const [name, value] of entries) {
        if (typeof value === "string") {
          const vHash = await sha256Hex(value);
          parts.push(`s:${JSON.stringify(name)}:${vHash}`);
        } else {
          const bytes = new Uint8Array(await value.arrayBuffer());
          const bHash = await sha256BytesHex(bytes);
          const maybeName = (value as { name?: unknown }).name;
          const fileName = typeof maybeName === "string" ? maybeName : "";
          parts.push(
            `b:${JSON.stringify(name)}:${JSON.stringify(fileName)}:${value.type}:${bytes.byteLength}:${bHash}`,
          );
        }
      }
      return `[formdata:${parts.join(",")}]`;
    }
  }

  return `[opaque:${Object.prototype.toString.call(body)}]`;
}

async function computeRequestDigest(
  method: string,
  url: string,
  body: BodyInit | null | undefined,
): Promise<string> {
  const normUrl = normalizeUrlForRequestDigest(url);
  const bodyStr = await serializeBodyForRequestDigest(body);
  return sha256Hex(`${method.toUpperCase()}\n${normUrl}\n${bodyStr}`);
}

async function prepareReplayableRequest(
  input: string | URL | Request,
  init?: RequestInit,
): Promise<{ url: string; buildInit: (extraHeaders?: Record<string, string>) => RequestInit }> {
  if (typeof input === "string" || input instanceof URL) {
    const url = input.toString();
    let bufferedBody: BodyInit | null | undefined = init?.body;
    if (bufferedBody && typeof ReadableStream !== "undefined" && bufferedBody instanceof ReadableStream) {
      const ab = await new Response(bufferedBody).arrayBuffer();
      bufferedBody = new Uint8Array(ab);
    }
    return {
      url,
      buildInit(extraHeaders) {
        const merged = new Headers(init?.headers);
        if (extraHeaders) {
          for (const [k, v] of Object.entries(extraHeaders)) {
            merged.set(k, v);
          }
        }
        return {
          ...init,
          headers: merged,
          body: bufferedBody,
        };
      },
    };
  }

  // `input` is a Request instance
  const url = input.url;
  const method = init?.method ?? input.method;
  const baseHeaders = new Headers(input.headers);
  if (init?.headers) {
    const override = new Headers(init.headers);
    override.forEach((v, k) => baseHeaders.set(k, v));
  }
  let bufferedBody: BodyInit | null | undefined = init?.body;
  if (bufferedBody === undefined && method !== "GET" && method !== "HEAD" && input.body) {
    const ab = await input.clone().arrayBuffer();
    bufferedBody = new Uint8Array(ab);
  }
  return {
    url,
    buildInit(extraHeaders) {
      const merged = new Headers(baseHeaders);
      if (extraHeaders) {
        for (const [k, v] of Object.entries(extraHeaders)) {
          merged.set(k, v);
        }
      }
      return {
        method,
        headers: merged,
        body: bufferedBody,
        redirect: init?.redirect ?? input.redirect,
        signal: init?.signal ?? input.signal,
      };
    },
  };
}

async function evaluateDeliveryHealth(
  res: Response,
  challenge: ParsedX402Challenge,
  targetUrl: string,
  customValidator?: SafeX402FetchOptions["validateDelivery"],
): Promise<{ outcome: DeliveryOutcome | "SKIP_REPORT"; failureReason?: string }> {
  if (res.status === 402) {
    return {
      outcome: "POST_PAYMENT_FAILURE",
      failureReason: "Endpoint returned HTTP 402 again after payment settlement",
    };
  }
  if (res.status >= 500) {
    return {
      outcome: "POST_PAYMENT_FAILURE",
      failureReason: `Endpoint returned upstream server error HTTP ${res.status} after payment`,
    };
  }
  if (customValidator) {
    try {
      const verdict = await customValidator(res.clone(), { targetUrl, challenge });
      if (typeof verdict === "boolean") {
        return verdict
          ? { outcome: "DELIVERED_VALID" }
          : { outcome: "POST_PAYMENT_FAILURE", failureReason: "Custom delivery schema validation failed" };
      }
      if (verdict.skipReport) {
        return { outcome: "SKIP_REPORT" };
      }
      return verdict.valid
        ? { outcome: "DELIVERED_VALID" }
        : {
            outcome: "POST_PAYMENT_FAILURE",
            failureReason: (verdict.reason || "Custom delivery validation failed").slice(0, 240),
          };
    } catch (err) {
      return {
        outcome: "POST_PAYMENT_FAILURE",
        failureReason: `Delivery validator threw error: ${err instanceof Error ? err.message : "unknown"}`.slice(
          0,
          240,
        ),
      };
    }
  }
  if (res.status >= 400) {
    // 4xx (other than 402) is typically a caller-side input/validation error; do not falsely slash merchant
    return { outcome: "SKIP_REPORT" };
  }
  return { outcome: "DELIVERED_VALID" };
}

/**
 * 0.4.8 (build-33): for a request of the package's own to Foundry's address that carries no payment and is sent with
 * redirect: "manual" (the bridge's tools/list and unpaid tools/call, the delivery feedback below). If the answer is a
 * redirect, what there is to say of it, "HTTP 307, to <host>" (the host only if the answer names an address that can
 * be read); otherwise null. A redirect is: one of the statuses fetch follows, handed back as it is; the browser's
 * "opaqueredirect", which shows neither status nor address; or an answer marked `redirected`, from a `rawFetch` of
 * the caller's that followed whatever it was told.
 */
export function redirectOf(res: Response, requestUrl: string): string | null {
  const status = [301, 302, 303, 307, 308].includes(res.status) ? res.status : null;
  // (`type` is read as a string: the types this is compiled against do not all list "opaqueredirect".)
  if (status === null && (res.type as string) !== "opaqueredirect" && res.redirected !== true) return null;
  const named = status !== null ? res.headers.get("location") : res.redirected === true ? res.url : null;
  let host = "";
  if (named) {
    try {
      host = new URL(named, requestUrl).host;
    } catch {
      // An address that cannot be read names no host.
    }
  }
  const how = status !== null ? `HTTP ${status}` : res.redirected === true ? "followed by the fetch in use" : "not shown by the browser";
  return `${how}${host ? `, to ${host}` : ""}`;
}

async function postDeliveryFeedbackWithRetry(params: {
  rawFetch: FetchLike;
  foundryOrigin: string;
  payload: DeliveryFeedbackRequest;
  timeoutMs: number;
  retryDelayMs: number;
  onFeedbackResult?: (result: DeliveryFeedbackResult | null, error?: unknown) => void;
}): Promise<void> {
  const endpoint = `${params.foundryOrigin}/v1/oracle/delivery-feedback`;
  const sendOnce = async (): Promise<{ status: number; body: DeliveryFeedbackResult | null }> => {
    const res = await params.rawFetch(endpoint, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(params.payload),
      // 0.4.8 (build-33): the report is for Foundry. Up to build-32 it followed a redirect, and the report, signed
      // by the payer, went to whatever host Foundry's address named; that host's answer was handed on as Foundry's.
      redirect: "manual",
      signal: AbortSignal.timeout(params.timeoutMs),
    });
    const redirect = redirectOf(res, endpoint);
    if (redirect !== null) {
      await res.body?.cancel().catch(() => {});
      throw new Error(
        `Foundry answered the delivery feedback with a redirect (${redirect}), which is not followed. The report was not delivered. Check foundryOrigin: it has to be the address that answers itself.`,
      );
    }
    const body = (await res.json().catch(() => null)) as DeliveryFeedbackResult | null;
    return { status: res.status, body };
  };

  try {
    let attempt = await sendOnce();
    // Base Mainnet receipt indexing lag (~1-2s): retry once if HTTP 422 due to missing receipt
    if (
      attempt.status === 422 &&
      attempt.body &&
      !attempt.body.recorded &&
      typeof attempt.body.reason === "string" &&
      attempt.body.reason.includes("receipt not found") &&
      params.retryDelayMs > 0
    ) {
      await new Promise((resolve) => setTimeout(resolve, params.retryDelayMs));
      attempt = await sendOnce();
    }
    params.onFeedbackResult?.(attempt.body);
  } catch (err) {
    params.onFeedbackResult?.(null, err);
  }
}

/**
 * Wraps any x402-capable `paidFetch` (such as `@x402/fetch` or a custom signer fetch) with:
 *   1. Pre-settlement HTTP 402 inspection & fixed-point price cap enforcement
 *   2. Foundry `/v1/oracle/x402-counterparty` consultation + offline Ed25519 JWKS verification + LRU caching
 *   3. Split-horizon Bait-and-Switch detection (compares Foundry's signed `paymentTerms` against live 402 headers)
 *   4. Zero-latency post-payment `/v1/oracle/delivery-feedback` slashing/reputation telemetry
 */
export function wrapFetchWithSafeX402(
  paidFetch: FetchLike,
  options?: SafeX402FetchOptions & { verifier?: JwksVerdictVerifier; digestMutex?: KeyedMutex },
): SafeX402Fetch {
  const rawFetch = options?.rawFetch ?? globalThis.fetch.bind(globalThis);
  const foundryOrigin = (options?.foundryOrigin || DEFAULT_FOUNDRY_ORIGIN).replace(/\/+$/, "");
  const foundryOriginNorm = new URL(foundryOrigin).origin.toLowerCase();
  const policy = options?.policy ?? "block-do-not-pay";
  const attemptStore = options?.attemptStore === false ? undefined : options?.attemptStore;
  // build-25: a store that is not built in is refused here, when the fetch is made (`createSafeX402Fetch` comes
  // through here too), unless `allowCustomAttemptStore: true` and it has the two functions. build-26: not again
  // for a fetch the MCP bridge makes for one request: the bridge looked at its store once, when it was made.
  if (!storeSeenByBridge(options)) assertAttemptStoreAllowed(attemptStore, options?.allowCustomAttemptStore);
  // 05zzk §5: an arrival copy for this fetch's first call, given only inside the package (the MCP bridge's
  // safe_x402_request; `createSafeX402FetchWithArrival`), never by an option or a field of init.
  let presetArrival: ArrivalCopy | undefined = options ? presetArrivals.get(options) : undefined;
  if (options) presetArrivals.delete(options);
  // 23 §3: the MCP bridge reads the whole answer itself, and records the payment as settled only then.
  const callerRecordsSettled = presetArrival !== undefined;
  if (attemptStore && !options?.paymentAdapter) {
    throw new Error(
      "attemptStore requires paymentAdapter so EIP-3009 nonce/authorizer/validBefore can be durably persisted before socket egress",
    );
  }
  const maxAcceptableMicroUsdc = usdToMicroUsdc(options?.maxAcceptableUsd ?? 1.0);
  const paidProbeThresholdMicroUsdc = usdToMicroUsdc(options?.paidProbeThresholdUsd ?? 0);
  const allowNonBaseUsdcAssets = options?.allowNonBaseUsdcAssets ?? false;
  const maxAcceptableNonBaseAtomic: bigint | null = (() => {
    const raw = options?.maxAcceptableNonBaseAtomic;
    if (raw === undefined || raw === null) return null;
    const s = String(raw).trim();
    if (!/^[0-9]{1,78}$/.test(s)) {
      throw new Error(`Invalid maxAcceptableNonBaseAtomic: ${s}`);
    }
    return BigInt(s);
  })();
  const maxOracleFeeMicroUsdc = usdToMicroUsdc(options?.maxOracleFeeUsd ?? 0.02);
  const maxDynamicMultiplier = BigInt(
    Math.max(1, Math.round(options?.maxDynamicPriceMultiplier ?? 5)),
  );
  const maxDynamicMultiplierByEndpoint = options?.maxDynamicPriceMultiplierByEndpoint;
  const probeMode = options?.probeMode ?? "standard";
  const settledRetryCooldownMs =
    typeof options?.settledRetryCooldownMs === "number" &&
    Number.isFinite(options.settledRetryCooldownMs) &&
    options.settledRetryCooldownMs >= 0
      ? Math.floor(options.settledRetryCooldownMs)
      : 120_000;
  const localSettledCooldowns = new Map<string, { atMs: number; record: PaymentAttemptRecord }>();
  const digestMutex = options?.digestMutex ?? createKeyedMutex();
  const verifier =
    options?.verifier ??
    new JwksVerdictVerifier({
      foundryOrigin,
      trustedFoundryOrigins: options?.trustedFoundryOrigins,
      rawFetch,
    });
  const verdictCache = new BoundedVerdictCache(
    options?.verdictCacheTtlMs ?? 600_000,
    options?.maxVerdictCacheEntries ?? 500,
  );

  const telemetryCfg = {
    enabled: options?.telemetry?.enabled ?? true,
    reportSuccess: options?.telemetry?.reportSuccess ?? true,
    signFeedbackMessage:
      options?.telemetry?.signFeedbackMessage ?? options?.paymentAdapter?.signMessage,
    timeoutMs: options?.telemetry?.timeoutMs ?? 2500,
    receiptLagRetryDelayMs: options?.telemetry?.receiptLagRetryDelayMs ?? 2500,
    waitUntil: options?.telemetry?.waitUntil,
    onFeedbackResult: options?.telemetry?.onFeedbackResult,
  };

  interface GuardedCall {
    url: string;
    challengeRes: Response;
    method: string;
    body: BodyInit | null | undefined;
    /** What the WAL held when this call started, before its unpaid request (05z K3; `readArrival`; 05zzk §2). */
    arrival: ArrivalCopy;
    /** This is the Oracle's own fee (26 A; `paysAgainOnceSettled`). */
    paysAgainOnceSettled?: boolean;
    /** The `signal` the caller gave this call (27 E). For the Oracle's fee too: its requests are not cut by it. */
    signal: AbortSignal | null | undefined;
  }

  /** The guards of one paid call, and `signAndRecord` inside them. Throws the call's refusal; the 402 body is closed. */
  const runGuards = async <T>(
    params: GuardedCall & { requestDigest: string; lookOnly?: boolean },
    signAndRecord: (lock: PaymentLock | null) => Promise<T>,
  ): Promise<T> => {
    const { requestDigest } = params;

    // [cooldown check -> listUnresolved / reconcile -> sign -> recordSignedInFlight], serialized per requestDigest
    // in this process AND, with a file WAL, across every process sharing it (P0-2: the WAL payment lock),
    // so concurrent identical calls can never race past the pre-sign WAL guard and double-sign.
    const cancelChallenge = () =>
      params.challengeRes.body?.cancel().catch((cancelErr) => {
        recordSdkDiagnostic("challenge_body_cancel_failed", cancelErr);
      });
    // 05r J9: the 402 body is closed on every way out, also when the section throws (lock refused, orphan pause).
    const result = await runGuardedPaidSection<T>({
      store: attemptStore,
      digestMutex,
      requestDigest,
      arrival: params.arrival,
      paysAgainOnceSettled: params.paysAgainOnceSettled,
      lookOnly: params.lookOnly,
      // [A] Reflexive-retry cooldown guard after an OUTCOME_UNKNOWN attempt was reconciled as SETTLED on-chain:
      // prevents an LLM/caller from immediately re-paying when the prior call already settled but lost its response.
      settledRetryCooldownMs,
      localCooldownGet: (nowMs) => {
        const memHit = localSettledCooldowns.get(requestDigest);
        if (memHit && nowMs - memHit.atMs < settledRetryCooldownMs) return memHit.record;
        if (memHit) localSettledCooldowns.delete(requestDigest);
        return null;
      },
      localCooldownSet: (record) => {
        if (settledRetryCooldownMs > 0) localSettledCooldowns.set(requestDigest, { atMs: Date.now(), record });
      },
      // [B] Pre-sign duplicate guard + automatic Base L2 reconciliation:
      // never sign a fresh EIP-3009 nonce while an unresolved attempt for the same requestDigest exists in WAL,
      // UNLESS block-pinned Base L2 reconciliation proves `CONFIRMED_NOT_SETTLED` (`safeToRetry: true`).
      reconcile: (dup) => {
        const canReconcileBaseUsdc =
          Boolean(dup.authorizer && dup.nonce && dup.validBefore) &&
          (!dup.asset || dup.asset.toLowerCase() === OFFICIAL_BASE_USDC.toLowerCase());
        if (!canReconcileBaseUsdc) return null;
        return reconcileBaseUsdcAuthorization({
          authorizer: dup.authorizer!,
          nonce: dup.nonce!,
          validBefore: dup.validBefore!,
          rpcUrls: options?.rpcUrls,
          maxBlockAgeSec: options?.maxBlockAgeSec,
          rawFetch,
        });
      },
      onBlocked: (block) => markBlocked(async () => {
        await cancelChallenge();
        if (block.kind === "cooldown") {
          throw new X402OutcomeUnknownError({
            targetUrl: params.url,
            attempt: block.record,
            message: `Blocked duplicate retry for ${params.url}: previous attempt ${block.record.attemptId} (nonce=${String(block.record.nonce ?? "unknown")}) already settled on-chain (RECONCILED_SETTLED); automatic retry paused during cooldown to prevent double payment`,
          });
        }
        if (block.kind === "settledTogether") {
          throw new X402OutcomeUnknownError({
            targetUrl: params.url,
            attempt: block.record,
            haltFailover: true, // 05z K1: paid, or maybe paid (gone), by a call that ran together with this one
            message: block.gone
              ? `Blocked duplicate retry for ${params.url}: attempt ${block.record.attemptId} (nonce=${String(block.record.nonce ?? "unknown")}) of the same request was in flight when this call arrived and is no longer in the WAL; not signed, to prevent double payment`
              : `Blocked duplicate retry for ${params.url}: attempt ${block.record.attemptId} (nonce=${String(block.record.nonce ?? "unknown")}) of the same request settled (${block.record.state}) while this call was waiting; not signed again to prevent double payment`,
          });
        }
        if (block.kind === "reconciledSettled") {
          throw new X402OutcomeUnknownError({
            targetUrl: params.url,
            attempt: block.record,
            message: `Blocked duplicate retry for ${params.url}: previous attempt ${block.dup.attemptId} (nonce=${String(block.dup.nonce)}) settled on-chain (RECONCILED_SETTLED), response was lost`,
          });
        }
        throw new X402OutcomeUnknownError({
          targetUrl: params.url,
          attempt: block.record,
          message: `Blocked duplicate retry for ${params.url}: unresolved signed attempt ${block.record.attemptId} (nonce=${String(block.record.nonce ?? "unknown")}) exists in WAL`,
        });
      }),
      signAndRecord,
    }).catch(async (sectionErr: unknown) => {
      await cancelChallenge();
      throw sectionErr;
    });
    if (!params.lookOnly) await cancelChallenge();
    return result;
  };

  const executeSignedSettlement = async (
    params: GuardedCall & {
      buildInit: (extraHeaders?: Record<string, string>) => RequestInit;
      parsedChallenge: ParsedX402Challenge;
      /** The caller writes SETTLED_CONFIRMED itself, after it has read the answer's body (23 §3). */
      callerRecordsSettled?: boolean;
    },
  ): Promise<Response> => {
    const requestDigest = await computeRequestDigest(params.method, params.url, params.body);
    const { paymentHeaders, attemptId, inFlightRecord } = await runGuards(
      { ...params, requestDigest },
      async (lock) => {
        // 27 E: a signed request would not leave any more, but its record would block the same call for minutes.
        if (params.signal?.aborted) {
          throw new X402BlockedError({
            reasonCode: "ABORTED_BEFORE_SIGNING",
            message: `Not paid: the call's signal was aborted (for example its time limit ran out) before the payment to ${params.url} was signed; nothing was signed or recorded for it`,
            targetUrl: params.url,
            challenge: params.parsedChallenge,
          });
        }
        let signedHeaders: Record<string, string> | null = null;
        if (options?.paymentAdapter) {
          signedHeaders = await options.paymentAdapter.createPaymentHeaders(
            params.challengeRes,
            params.parsedChallenge,
          );
        }

        const authMeta = signedHeaders
          ? decodeSignedAuthorizationFromHeaders(signedHeaders)
          : { authorizer: null, nonce: null, validBefore: null };
        const nowIso = new Date().toISOString();
        const nextAttemptId = crypto.randomUUID();
        const nextInFlightRecord: PaymentAttemptRecord = {
          attemptId: nextAttemptId,
          requestDigest,
          targetUrl: params.url,
          method: params.method.toUpperCase(),
          authorizer: authMeta.authorizer,
          payTo: params.parsedChallenge.payTo,
          asset: params.parsedChallenge.asset,
          amountAtomic: params.parsedChallenge.amountAtomic,
          nonce: authMeta.nonce,
          validBefore: authMeta.validBefore,
          state: "SIGNED_IN_FLIGHT",
          createdAtUtc: nowIso,
          updatedAtUtc: nowIso,
        };

        // Durable write-ahead log (e.g. fsync) MUST succeed strictly before signed headers touch the socket.
        if (attemptStore) {
          await attemptStore.recordSignedInFlight(nextInFlightRecord);
        }
        // P0-2 (D2): send only if the payment lock is still ours after the record is durable. If not, nothing
        // is sent; the SIGNED_IN_FLIGHT record stays and blocks the same call until it is reconciled.
        await lock?.assertHeld();

        return {
          paymentHeaders: signedHeaders,
          attemptId: nextAttemptId,
          inFlightRecord: nextInFlightRecord,
        };
      },
    );

    let res: Response;
    try {
      if (paymentHeaders) {
        const signedInit = params.buildInit(paymentHeaders);
        // Never "follow" once signed payment headers are attached, so 307/308 redirects can never leak live
        // PAYMENT-SIGNATURE / X-PAYMENT authorizations to an unvalidated host.
        res = await rawFetch(params.url, {
          ...signedInit,
          redirect: signedRedirect(signedInit.redirect),
        });
      } else {
        const paidInit = params.buildInit();
        // 0.4.8 (P0-3 B): paidFetch signs, so it is never asked to "follow" either. Up to 0.4.7 this was
        // `paidInit.redirect ?? "manual"`, which handed on the "follow" of a Request object or of the caller's init.
        // This is all the SDK can do here: what paidFetch does with the mode it is asked for is not visible to it.
        res = await paidFetch(params.url, {
          ...paidInit,
          redirect: signedRedirect(paidInit.redirect),
        });
      }
    } catch (err) {
      const errIso = new Date().toISOString();
      const errMsg = err instanceof Error ? err.message : String(err);
      const unknownRecord: PaymentAttemptRecord = {
        ...inFlightRecord,
        state: "OUTCOME_UNKNOWN",
        updatedAtUtc: errIso,
        error: errMsg,
      };
      if (attemptStore) {
        try {
          await attemptStore.updateAttemptState(attemptId, {
            state: "OUTCOME_UNKNOWN",
            updatedAtUtc: errIso,
            error: errMsg,
          });
        } catch (walErr) {
          recordSdkDiagnostic("wal_update_outcome_unknown_failed", walErr);
        }
      }
      throw new X402OutcomeUnknownError({
        targetUrl: params.url,
        attempt: unknownRecord,
        message: `Signed x402 payment attempt to ${params.url} dropped before confirming outcome (nonce=${String(unknownRecord.nonce ?? "unknown")})`,
        cause: err,
      });
    }

    const doneIso = new Date().toISOString();
    const settleReceipt = extractSettlementReceipt(res);
    // Non-2xx responses MUST NEVER be marked SETTLED_CONFIRMED (even if a PAYMENT-RESPONSE header is present).
    const nextState = res.ok ? "SETTLED_CONFIRMED" : "OUTCOME_UNKNOWN";
    const updatedRecord: PaymentAttemptRecord = {
      ...inFlightRecord,
      state: nextState,
      updatedAtUtc: doneIso,
      httpStatus: res.status,
      ...(settleReceipt?.txHash ? { txHash: settleReceipt.txHash } : {}),
    };
    const settledNow = res.ok && !params.callerRecordsSettled;
    if (settledNow) noteSettled(digestMutex, requestDigest, updatedRecord);
    if (attemptStore && (settledNow || !res.ok)) {
      try {
        await attemptStore.updateAttemptState(attemptId, {
          state: nextState,
          updatedAtUtc: doneIso,
          httpStatus: res.status,
          ...(settleReceipt?.txHash ? { txHash: settleReceipt.txHash } : {}),
        });
      } catch (walErr) {
        recordSdkDiagnostic(
          res.ok ? "wal_update_settled_failed" : "wal_update_outcome_unknown_failed",
          walErr,
        );
      }
    }
    responseAttemptMap.set(res, updatedRecord);
    return res;
  };

  const executePaidOracleCall = async (
    targetUrl: string,
    method: "GET" | "POST",
    signal: AbortSignal | null | undefined,
  ): Promise<CounterpartyProbeResult> => {
    // 05z K3: the Oracle's paid call is a call of its own; its arrival is before its unpaid request.
    const oracleArrival = await readArrival(attemptStore, digestMutex);
    try {
      return await callPaidOracle(targetUrl, method, oracleArrival, signal);
    } finally {
      endCall(oracleArrival.call);
    }
  };

  const callPaidOracle = async (
    targetUrl: string,
    method: "GET" | "POST",
    oracleArrival: ArrivalCopy,
    signal: AbortSignal | null | undefined,
  ): Promise<CounterpartyProbeResult> => {
    const oracleUrl = `${foundryOrigin}/v1/oracle/x402-counterparty`;
    const bodyText = JSON.stringify({
      targetUrl,
      method,
      maxAcceptableUsd: options?.maxAcceptableUsd ?? 1.0,
    });

    const challengeRes = await rawFetch(oracleUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: bodyText,
      redirect: "manual",
    });

    let oracleRes: Response;
    if (challengeRes.status === 402) {
      const parsedOracleChallenge = await parseX402Challenge(challengeRes);
      if (!parsedOracleChallenge) {
        await challengeRes.body?.cancel().catch(() => {});
        throw new Error("Foundry Oracle returned unparseable HTTP 402 challenge");
      }
      // Enforce Oracle fee limits on BOTH `paymentAdapter` and black-box `paidFetch` paths before any signing.
      if (
        !parsedOracleChallenge.isOfficialBaseUsdc ||
        parsedOracleChallenge.amountMicroUsdc === null ||
        !isValidEvmPayTo(parsedOracleChallenge.payTo) ||
        parsedOracleChallenge.amountMicroUsdc > maxOracleFeeMicroUsdc
      ) {
        await challengeRes.body?.cancel().catch(() => {});
        throw new Error(
          `Refused to pay Foundry Oracle fee: challenge must be official Base USDC to a valid payTo and <= ${maxOracleFeeMicroUsdc.toString()} micro-USDC (got asset=${String(parsedOracleChallenge.asset)}, amount=${parsedOracleChallenge.amountAtomic})`,
        );
      }

      oracleRes = await executeSignedSettlement({
        url: oracleUrl,
        challengeRes,
        parsedChallenge: parsedOracleChallenge,
        method: "POST",
        body: bodyText,
        arrival: oracleArrival,
        paysAgainOnceSettled: true,
        signal,
        buildInit: (payHeaders) => ({
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            ...(payHeaders ?? {}),
          },
          body: bodyText,
          redirect: "manual",
        }),
      });
    } else {
      oracleRes = challengeRes;
    }

    if (!oracleRes.ok) {
      const trackedOracle = getPaymentAttemptForResponse(oracleRes);
      const errBody = await oracleRes.text().catch(() => "");
      if (trackedOracle) {
        throw new X402OutcomeUnknownError({
          targetUrl: oracleUrl,
          attempt: trackedOracle,
          message: `Foundry Oracle HTTP ${oracleRes.status} after signed payment: ${errBody.slice(0, 200)}`,
        });
      }
      throw new Error(`Foundry Oracle HTTP ${oracleRes.status}: ${errBody.slice(0, 200)}`);
    }
    return (await oracleRes.json()) as CounterpartyProbeResult;
  };

  const safeX402Fetch: FetchLike = async function safeX402Fetch(
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> {
    // 05z K3: what the WAL holds when this call starts, before its unpaid request and before the Oracle and
    // JWKS steps. An attempt of the same call that another process adds after this is one that ran together.
    // 05zzk §5: a copy the MCP bridge took at its tool's entry (before its DNS check) is used instead, once.
    if (presetArrival !== undefined) {
      const given = presetArrival;
      presetArrival = undefined;
      return safeX402FetchFrom(given, input, init); // its call is ended by the bridge, which took the copy
    }
    const arrival = await readArrival(attemptStore, digestMutex);
    try {
      return await safeX402FetchFrom(arrival, input, init);
    } finally {
      endCall(arrival.call);
    }
  };

  // 05zzp P3: one call with a copy its caller took (fetchWithSafeFailover at its entry); never reads the WAL itself.
  const safeX402FetchFrom = async (
    arrival: ArrivalCopy,
    input: string | URL | Request,
    init?: RequestInit,
  ): Promise<Response> => {
    const prepared = await prepareReplayableRequest(input, init);
    const parsedTarget = new URL(prepared.url);

    // Never recursively probe Foundry's own origin via the Oracle — but still apply every local hard
    // safety check (asset, payTo, price cap) before any payment is signed for a Foundry endpoint.
    const isFoundryTarget = parsedTarget.origin.toLowerCase() === foundryOriginNorm;

    // [1] Pre-settlement unpaid probe to inspect HTTP 402 challenge BEFORE signing any payment
    const baseInit = prepared.buildInit();
    const methodUpper = (baseInit.method ?? "GET").toUpperCase();
    const useEmptyProbe = probeMode === "x402-only-empty-probe" && !isFoundryTarget;
    const unpaidInit: RequestInit =
      useEmptyProbe && methodUpper !== "GET" && methodUpper !== "HEAD"
        ? { ...baseInit, body: "{}" }
        : baseInit;

    const challengeRes = await rawFetch(prepared.url, unpaidInit);
    if (challengeRes.status !== 402) {
      if (useEmptyProbe) {
        await challengeRes.body?.cancel().catch(() => {});
        throw new X402BlockedError({
          reasonCode: "MALFORMED_402_CHALLENGE",
          message: `Blocked ${prepared.url}: expected HTTP 402 challenge in x402-only-empty-probe mode, received HTTP ${challengeRes.status}`,
          targetUrl: prepared.url,
        });
      }
      return challengeRes;
    }

    // 0.4.8 (build-33). The unpaid request is the caller's own and follows redirects as the caller asked; an answer
    // that is not a 402 was returned above, as it always was. A 402 that came back through a redirect is the 402 of
    // another address. Up to build-32 it was taken for this one's: the Oracle's fee was paid for an address that
    // asks for nothing itself, and, where the Oracle is not asked (Foundry's own origin, a price under
    // paidProbeThresholdUsd), a payment on another address's terms was signed and sent here. Such a payment could
    // never be delivered: a signed request does not follow redirects. So it is refused here, before the Oracle is
    // asked and before anything is signed. fetchWithSafeFailover goes on to its next address.
    const answeredBy = answeredElsewhere(challengeRes, prepared.url);
    if (answeredBy !== null) {
      await challengeRes.body?.cancel().catch(() => {});
      throw new X402BlockedError({
        reasonCode: "PAYMENT_REQUIRED_AFTER_REDIRECT",
        message: `Blocked payment to ${prepared.url}: its HTTP 402 came back through a redirect${answeredBy ? ` (answered by ${answeredBy})` : ""}, so it is not this address that asks for payment. Nothing was signed and the Oracle was not asked. Call the address that asks for payment itself.`,
        targetUrl: prepared.url,
      });
    }

    const challenge = await parseX402Challenge(challengeRes);
    if (!challenge) {
      await challengeRes.body?.cancel().catch(() => {});
      throw new X402BlockedError({
        reasonCode: "MALFORMED_402_CHALLENGE",
        message: `Blocked payment to ${prepared.url}: malformed or oversized HTTP 402 challenge`,
        targetUrl: prepared.url,
      });
    }

    // [2] Local 0ms, $0 hard safety checks (asset contract, payTo address, exact BigInt price cap)
    if (!challenge.isOfficialBaseUsdc) {
      const allowedAlt =
        allowNonBaseUsdcAssets && isTrustedNonBaseAsset(challenge.network, challenge.asset);
      if (!allowedAlt) {
        await challengeRes.body?.cancel().catch(() => {});
        throw new X402BlockedError({
          reasonCode: "UNTRUSTED_ASSET",
          message: `Blocked payment to ${prepared.url}: untrusted settlement asset "${String(challenge.asset)}" on network "${String(challenge.network)}"`,
          targetUrl: prepared.url,
          challenge,
        });
      }
    }

    if (!isValidEvmPayTo(challenge.payTo)) {
      await challengeRes.body?.cancel().catch(() => {});
      throw new X402BlockedError({
        reasonCode: "INVALID_PAYTO",
        message: `Blocked payment to ${prepared.url}: invalid or zero merchant payTo address "${String(challenge.payTo)}"`,
        targetUrl: prepared.url,
        challenge,
      });
    }

    if (
      challenge.amountMicroUsdc !== null &&
      challenge.amountMicroUsdc > maxAcceptableMicroUsdc
    ) {
      await challengeRes.body?.cancel().catch(() => {});
      throw new X402BlockedError({
        reasonCode: "MAX_PRICE_EXCEEDED",
        message: `Blocked payment to ${prepared.url}: requested ${challenge.amountAtomic} micro-USDC exceeds maxAcceptableUsd (${maxAcceptableMicroUsdc.toString()} micro-USDC)`,
        targetUrl: prepared.url,
        challenge,
      });
    }

    // Non-USD assets cannot be bounded by `maxAcceptableUsd`: require an explicit atomic cap (fail closed).
    if (challenge.amountMicroUsdc === null) {
      let nonBaseAmt: bigint | null = null;
      try {
        nonBaseAmt = challenge.amountAtomic ? BigInt(challenge.amountAtomic) : null;
      } catch {
        nonBaseAmt = null;
      }
      if (
        maxAcceptableNonBaseAtomic === null ||
        nonBaseAmt === null ||
        nonBaseAmt > maxAcceptableNonBaseAtomic
      ) {
        await challengeRes.body?.cancel().catch(() => {});
        throw new X402BlockedError({
          reasonCode: "MAX_PRICE_EXCEEDED",
          message:
            maxAcceptableNonBaseAtomic === null
              ? `Blocked payment to ${prepared.url}: non-Base-USDC asset requires explicit maxAcceptableNonBaseAtomic cap`
              : `Blocked payment to ${prepared.url}: requested ${String(challenge.amountAtomic)} atomic units exceeds maxAcceptableNonBaseAtomic (${maxAcceptableNonBaseAtomic.toString()})`,
          targetUrl: prepared.url,
          challenge,
        });
      }
    }

    // 05zzk §2: the call is paid from here. If its arrival copy could not be taken it is refused now, before the
    // Oracle's fee is paid for it (the paid section's entry refuses it too, as the last line of defence).
    if (arrival.kind === "failed") {
      await challengeRes.body?.cancel().catch(() => {});
      refuseIfArrivalFailed(arrival);
    }

    // Foundry's own endpoints: skip the Oracle (no self-probe) and go straight to settlement.
    if (isFoundryTarget) {
      return executeSignedSettlement({
        url: prepared.url,
        buildInit: prepared.buildInit,
        challengeRes,
        parsedChallenge: challenge,
        method: methodUpper,
        body: baseInit.body,
        arrival,
        signal: baseInit.signal,
        callerRecordsSettled,
      });
    }

    // [3] Foundry Signed Verdict lookup (LRU cache + live Bait-and-Switch diff + Ed25519 verification)
    const hasDynamicPayload = isDynamicRequestBody(methodUpper, baseInit.body);
    const effectiveDynamicMultiplier = resolveDynamicPriceMultiplier(
      prepared.url,
      maxDynamicMultiplier,
      maxDynamicMultiplierByEndpoint,
    );
    const cacheKey = normalizeEndpointKey(prepared.url);
    let verdictResult = verdictCache.get(cacheKey);
    let fromCache = false;
    const willCallPaidOracleIfCleared =
      challenge.amountMicroUsdc === null ||
      challenge.amountMicroUsdc >= paidProbeThresholdMicroUsdc;

    if (verdictResult) {
      if (
        challengeMatchesVerdictTerms(challenge, verdictResult, {
          allowDynamicPayloadMultiplier: hasDynamicPayload ? effectiveDynamicMultiplier : 1n,
        })
      ) {
        fromCache = true;
      } else {
        const isBlockingVerdict =
          verdictResult.verdict === "DO_NOT_PAY" ||
          (policy === "strict-safe-only" && verdictResult.verdict === "CAUTION");
        if (willCallPaidOracleIfCleared || !isBlockingVerdict) {
          // Safe to force fresh Oracle probe (or non-blocking verdict when threshold skips Oracle)
          verdictCache.invalidate(cacheKey);
          verdictResult = null;
        } else {
          // Never drop a cached DO_NOT_PAY / strict CAUTION verdict if paidProbeThresholdUsd skips re-probing!
          fromCache = true;
        }
      }
    }

    const shouldCallPaidOracle =
      verdictResult === null && willCallPaidOracleIfCleared;

    if (shouldCallPaidOracle) {
      // 26 B: a call that would be refused now is refused here, before the Oracle's fee is paid for it. This look
      // never allows a payment: the target's own guards run in full below, whatever it found.
      await runGuards(
        {
          url: prepared.url,
          challengeRes,
          method: methodUpper,
          body: baseInit.body,
          arrival,
          signal: baseInit.signal,
          requestDigest: await computeRequestDigest(methodUpper, prepared.url, baseInit.body),
          lookOnly: true,
        },
        async () => null,
      );
      const reqMethod: "GET" | "POST" =
        (unpaidInit.method ?? "GET").toUpperCase() === "GET" ? "GET" : "POST";
      // The target's 402 body is closed if the Oracle's call throws (review of 05z: its arrival read may refuse).
      const freshVerdict = await executePaidOracleCall(prepared.url, reqMethod, baseInit.signal).catch(async (oracleErr: unknown) => {
        await challengeRes.body?.cancel().catch(() => {});
        // 05zzp P6: a refusal or unknown outcome of the Oracle's own paid call is returned apart from the target's
        // settlement: the target was not signed. Its record stays the Oracle call's (never the target's).
        // A block by another attempt of the same Oracle call (another process running the same step, or an earlier
        // call) that is unresolved or was found settled on chain (26 A: not one simply settled) keeps failover from
        // going on (haltFailover): another process may be paying this target now. Only the Oracle call's own
        // failure (its request dropped, or a non-2xx after its fee was signed) lets failover try the next URL.
        if (oracleErr instanceof X402OutcomeUnknownError && oracleErr.stage === "target") {
          throw new X402OutcomeUnknownError({
            message: `Oracle stage before paying ${prepared.url} (not signed): ${oracleErr.message}`,
            targetUrl: oracleErr.targetUrl,
            attempt: oracleErr.attempt,
            haltFailover: oracleErr.haltFailover || blockedErrors.has(oracleErr),
            stage: "oracle",
            probedTargetUrl: prepared.url,
            cause: oracleErr,
          });
        }
        throw oracleErr;
      });
      const sigOk = await verifier.verifyCounterpartyProbeResult(freshVerdict);
      if (!sigOk) {
        await challengeRes.body?.cancel().catch(() => {});
        throw new X402BlockedError({
          reasonCode: "ORACLE_SIGNATURE_INVALID",
          message: `Blocked payment to ${prepared.url}: Foundry verdict Ed25519 signature or canonical digest verification failed`,
          targetUrl: prepared.url,
          challenge,
          oracleResult: freshVerdict,
        });
      }

      // The signed verdict must be about THIS endpoint (prevents replay of a valid verdict for another URL).
      if (normalizeEndpointKey(String(freshVerdict.targetUrl ?? "")) !== cacheKey) {
        await challengeRes.body?.cancel().catch(() => {});
        throw new X402BlockedError({
          reasonCode: "ORACLE_SIGNATURE_INVALID",
          message: `Blocked payment to ${prepared.url}: Foundry verdict targetUrl (${String(freshVerdict.targetUrl)}) does not match the requested endpoint`,
          targetUrl: prepared.url,
          challenge,
          oracleResult: freshVerdict,
        });
      }

      // Split-Horizon Bait-and-Switch check: payTo & asset MUST match identically;
      // on non-empty POST/PUT bodies, allow dynamic payload pricing up to effective endpoint multiplier (still <= maxAcceptableUsd)
      if (
        freshVerdict.verdict !== "DO_NOT_PAY" &&
        // If Foundry's probe did NOT see a 402 while we do, the merchant is serving different
        // responses to the Oracle and to us: treat as split-horizon instead of skipping the comparison.
        (freshVerdict.httpStatus !== 402 ||
          !challengeMatchesVerdictTerms(challenge, freshVerdict, {
            allowDynamicPayloadMultiplier: hasDynamicPayload ? effectiveDynamicMultiplier : 1n,
          }))
      ) {
        await challengeRes.body?.cancel().catch(() => {});
        throw new X402BlockedError({
          reasonCode: "SPLIT_HORIZON_BAIT_AND_SWITCH",
          message: `Blocked payment to ${prepared.url}: live 402 terms (payTo=${challenge.payTo}, amount=${challenge.amountAtomic}) do not match Foundry's probed terms (httpStatus=${String(freshVerdict.httpStatus)}, payTo=${String(freshVerdict.paymentTerms?.payTo)}, amount=${String(freshVerdict.paymentTerms?.amountAtomic)})`,
          targetUrl: prepared.url,
          challenge,
          oracleResult: freshVerdict,
        });
      }

      verdictCache.set(cacheKey, freshVerdict);
      verdictResult = freshVerdict;
    }

    if (verdictResult) {
      options?.onVerdict?.(verdictResult, fromCache);

      // [4] Policy gate enforcement
      if (policy !== "canary-observe-only") {
        if (verdictResult.verdict === "DO_NOT_PAY") {
          await challengeRes.body?.cancel().catch(() => {});
          throw new X402BlockedError({
            reasonCode: "ORACLE_VERDICT_DO_NOT_PAY",
            message: `Blocked payment to ${prepared.url}: Foundry Oracle returned DO_NOT_PAY (trustScore=${verdictResult.trustScore})`,
            targetUrl: prepared.url,
            challenge,
            oracleResult: verdictResult,
          });
        }
        if (policy === "strict-safe-only" && verdictResult.verdict === "CAUTION") {
          await challengeRes.body?.cancel().catch(() => {});
          throw new X402BlockedError({
            reasonCode: "ORACLE_VERDICT_CAUTION",
            message: `Blocked payment to ${prepared.url}: Foundry Oracle returned CAUTION under strict-safe-only policy (trustScore=${verdictResult.trustScore})`,
            targetUrl: prepared.url,
            challenge,
            oracleResult: verdictResult,
          });
        }
      }
    }

    // [5] Execute real x402 settlement (persisting SIGNED_IN_FLIGHT before socket egress)
    const paidRes = await executeSignedSettlement({
      url: prepared.url,
      buildInit: prepared.buildInit,
      challengeRes,
      parsedChallenge: challenge,
      method: methodUpper,
      body: baseInit.body,
      arrival,
      signal: baseInit.signal,
      callerRecordsSettled,
    });

    // [6] Asynchronous Post-Payment Delivery Validation & Slashing Telemetry
    if (telemetryCfg.enabled) {
      const telemetryTask = (async () => {
        const evalOutcome = await evaluateDeliveryHealth(
          paidRes,
          challenge,
          prepared.url,
          options?.validateDelivery,
        );
        if (evalOutcome.outcome === "SKIP_REPORT") {
          return;
        }
        if (evalOutcome.outcome === "DELIVERED_VALID" && !telemetryCfg.reportSuccess) {
          return;
        }
        if (!telemetryCfg.signFeedbackMessage) {
          // Foundry v1.2+ requires EIP-191 payerSignature to prevent $0 BaseScan txHash griefing
          return;
        }

        const settleReceipt = extractSettlementReceipt(paidRes);
        let txHash = settleReceipt?.txHash ?? null;
        if (!txHash && options?.resolveMissingTxHash) {
          txHash = await options
            .resolveMissingTxHash({
              targetUrl: prepared.url,
              challenge,
              response: paidRes.clone(),
            })
            .catch(() => null);
        }
        if (!txHash || !/^0x[0-9a-f]{64}$/i.test(txHash)) {
          return;
        }

        // Immediately evict local cache if post-payment failure occurred
        if (evalOutcome.outcome === "POST_PAYMENT_FAILURE") {
          verdictCache.invalidate(cacheKey);
        }

        const normTxHash = txHash.toLowerCase();
        let payerSignature = "";
        try {
          const signingMsg = buildDeliveryFeedbackSigningMessage({
            targetUrl: prepared.url,
            txHash: normTxHash,
            outcome: evalOutcome.outcome,
          });
          payerSignature = await telemetryCfg.signFeedbackMessage(signingMsg);
        } catch (err) {
          telemetryCfg.onFeedbackResult?.(null, err);
          return;
        }
        if (!/^0x[0-9a-fA-F]{130}$/.test(payerSignature)) {
          return;
        }

        const payload: DeliveryFeedbackRequest = {
          targetUrl: prepared.url,
          txHash: normTxHash,
          outcome: evalOutcome.outcome,
          payerSignature,
          httpStatus: paidRes.status,
          ...(evalOutcome.failureReason ? { failureReason: evalOutcome.failureReason } : {}),
        };

        await postDeliveryFeedbackWithRetry({
          rawFetch,
          foundryOrigin,
          payload,
          timeoutMs: telemetryCfg.timeoutMs,
          retryDelayMs: telemetryCfg.receiptLagRetryDelayMs,
          onFeedbackResult: telemetryCfg.onFeedbackResult,
        });
      })().catch((err: unknown) => {
        // 23 §7: the payment is made and its answer is the caller's. A report that fails (a body already read, a
        // function of the caller's that throws) never changes that, nor ends the process as an unhandled rejection.
        recordSdkDiagnostic("telemetry_failed", err);
      });

      if (telemetryCfg.waitUntil) {
        try {
          const kept: unknown = telemetryCfg.waitUntil(telemetryTask);
          Promise.resolve(kept).catch((err: unknown) => recordSdkDiagnostic("telemetry_wait_until_failed", err));
        } catch (err) {
          recordSdkDiagnostic("telemetry_wait_until_failed", err);
        }
      }
    }

    return paidRes;
  };

  failoverRoutes.set(safeX402Fetch, {
    takeArrival: () => readArrival(attemptStore, digestMutex),
    fetchFrom: safeX402FetchFrom,
  });
  return Object.assign(safeX402Fetch, {
    async seedVerifiedVerdict(probe: CounterpartyProbeResult): Promise<boolean> {
      const ok = await verifier.verifyCounterpartyProbeResult(probe);
      if (!ok) return false;
      verdictCache.set(normalizeEndpointKey(probe.targetUrl), probe);
      return true;
    },
  });
}

/**
 * Convenience constructor when using a `paymentAdapter` (such as `createX402HttpClientAdapter(httpClient)`)
 * without needing a separate `paidFetch` wrapper.
 */
export function createSafeX402Fetch(
  options: SafeX402FetchOptions & {
    paymentAdapter: NonNullable<SafeX402FetchOptions["paymentAdapter"]>;
    verifier?: JwksVerdictVerifier;
    digestMutex?: KeyedMutex;
  },
): SafeX402Fetch {
  return createSafeX402FetchInner(options, undefined);
}

type CreateSafeX402FetchOptions = SafeX402FetchOptions & {
  paymentAdapter: NonNullable<SafeX402FetchOptions["paymentAdapter"]>;
  verifier?: JwksVerdictVerifier;
  digestMutex?: KeyedMutex;
};

/**
 * 05zzp P6 (review of the change): the errors a paid section threw because of ANOTHER attempt of the same call (in
 * flight, settled, settled together, or in its cooldown), as opposed to the call's own payment failing. For the
 * Oracle's call, such a block means another process is running the same failover step: failover must stop then.
 */
const blockedErrors = new WeakSet<object>();
async function markBlocked<T>(fn: () => Promise<T>): Promise<T> {
  try {
    return await fn();
  } catch (err) {
    if (err !== null && typeof err === "object") blockedErrors.add(err);
    throw err;
  }
}

/** 05zzk §5: arrival copies handed to `wrapFetchWithSafeX402` inside the package, keyed by its options object. */
const presetArrivals = new WeakMap<object, ArrivalCopy>();

/**
 * 05zzp P3: package-internal (never an option, a field or an export): for each fetch `wrapFetchWithSafeX402` made,
 * how `fetchWithSafeFailover` takes one arrival copy from its WAL at its own entry and calls each candidate with
 * that copy. A fetch the user wrapped around it is not in here: each of its calls reads its own copy (a remaining
 * way, written in 04-build-17).
 */
const failoverRoutes = new WeakMap<
  object,
  {
    takeArrival: () => Promise<ArrivalCopy>;
    fetchFrom: (arrival: ArrivalCopy, input: string | URL | Request, init?: RequestInit) => Promise<Response>;
  }
>();

/**
 * Package-internal (not exported from index.ts): `createSafeX402Fetch` whose FIRST call uses `arrival`, a copy the
 * caller took itself at its own entry (the MCP bridge's safe_x402_request, before its DNS check; 05zzk §5),
 * instead of reading the WAL again. Later calls read their own copy. `arrival` must come from `readArrival` of the
 * same `attemptStore` and `digestMutex`. For a paid answer that is ok, the attempt of the URL itself stays
 * SIGNED_IN_FLIGHT: the caller reads the body, then writes SETTLED_CONFIRMED, or OUTCOME_UNKNOWN if it was cut
 * (23 §3). The Oracle's own call is recorded here as before.
 */
export function createSafeX402FetchWithArrival(options: CreateSafeX402FetchOptions, arrival: ArrivalCopy): SafeX402Fetch {
  return createSafeX402FetchInner(options, arrival);
}

function createSafeX402FetchInner(options: CreateSafeX402FetchOptions, arrival: ArrivalCopy | undefined): SafeX402Fetch {
  const rawFetch = options.rawFetch ?? globalThis.fetch.bind(globalThis);
  // build-33 (relay 49), kept as it is: with a `paymentAdapter` as the types have it, nothing calls this. The wrapper
  // made below signs with the adapter itself and sends the signed request with `rawFetch`; it asks its `paidFetch`
  // (this) only when it got no headers to send. That takes what the types do not allow (so JavaScript only), and
  // both ways were the same in 0.4.7:
  // - no `paymentAdapter` at all, with `attemptStore: false`: this throws on the adapter that is not there, and the
  //   call ends as "outcome unknown" with nothing signed;
  // - an adapter that answered the wrapper with null or undefined: this asks the payee once more without a
  //   signature, and the adapter a second time. If the adapter signs now, this sends the signed request, never
  //   following a redirect (test (6) of build-22 in p02Fixes22 comes through here); if it answers with nothing again,
  //   this asks the payee a third time without a signature and hands that answer back.
  const directAdapterFetch: FetchLike = async (input, init) => {
    const prepared = await prepareReplayableRequest(input, init);
    const first = await rawFetch(prepared.url, prepared.buildInit());
    if (first.status !== 402) return first;
    const parsed = await parseX402Challenge(first);
    if (!parsed) return first;
    const headers = await options.paymentAdapter.createPaymentHeaders(first, parsed);
    await first.body?.cancel().catch(() => {});
    const signedInit = prepared.buildInit(headers);
    return rawFetch(prepared.url, { ...signedInit, redirect: signedRedirect(signedInit.redirect) });
  };
  const wrapOptions = {
    ...options,
    // 0.4.8 (P0-3): null is the same as nothing written here (the default store in memory), as it is in the bridge.
    // Up to 0.4.7 a null (which the type does not allow, so from JavaScript only) fell through as "no record".
    // "No record" is `false` alone.
    attemptStore:
      options.attemptStore === undefined || (options.attemptStore as unknown) === null
        ? new InMemoryPaymentAttemptStore()
        : options.attemptStore,
  };
  if (arrival !== undefined) presetArrivals.set(wrapOptions, arrival);
  // build-26: the bridge's mark is on the options it passed; the copy made above carries it to the entry.
  if (storeSeenByBridge(options)) markStoreSeenByBridge(wrapOptions);
  return wrapFetchWithSafeX402(directAdapterFetch, wrapOptions);
}

export type FailoverAttemptOutcomeState =
  | "PRE_SIGN_FAILED"
  | "SETTLED_CONFIRMED"
  | "OUTCOME_UNKNOWN";

export interface SafeFailoverAttempt {
  url: string;
  ok: boolean;
  status?: number;
  error?: string;
  outcomeState?: FailoverAttemptOutcomeState;
  attemptRecord?: PaymentAttemptRecord;
  /** 05zzp P6: the record of the Oracle's own paid call when that stage failed (this URL itself was not signed). */
  oracleAttempt?: PaymentAttemptRecord;
}

export interface SafeFailoverResult {
  response: Response;
  selectedUrl: string;
  attempts: SafeFailoverAttempt[];
  routePlan?: RoutePlanResult;
}

/**
 * Autonomous Failover Execution Client:
 *  - When `need` is passed (default `strategy: "route-plan"`), calls Foundry's `$0.015`
 *    `POST /v1/x402/route-plan` (1 roundtrip for parallel live quarantine of up to 4 candidates),
 *    verifies Ed25519 `routePlanSha256` + embedded `counterpartyProbe` proofs offline, and
 *    pre-seeds `safeFetch`'s verdict cache so executing `primary` / `fallback_1` costs $0 extra Oracle fee!
 *  - Fail-closed on post-signing ambiguity: if an attempt signed an EIP-3009 authorization and ended
 *    in `OUTCOME_UNKNOWN` (e.g. network drop/timeout or HTTP 5xx after signing), failover halts by
 *    default (`failoverOnUnknownOutcome = false`) and throws `X402OutcomeUnknownError` to prevent
 *    settling twice for one logical call. Pre-sign failures (`X402BlockedError`, unpaid 402/5xx)
 *    still fail over safely to the next candidate.
 */
export async function fetchWithSafeFailover(params: SafeFailoverParams): Promise<SafeFailoverResult> {
  // 05zzp P3: what the WAL holds when this failover starts, taken once, before route-plan and recommend. Those two
  // (23 §5) and every candidate are called with this copy (none reads again), so an attempt of one of these calls
  // that another process adds while this failover runs is one that ran together with it. A copy that could not be
  // taken is refused at the first paid point (a free candidate still passes). Never given to the Oracle's own calls.
  const route = failoverRoutes.get(params.safeFetch);
  if (!route) return runFailover(params, params.safeFetch);
  const arrival = await route.takeArrival();
  try {
    return await runFailover(params, (url, init) => route.fetchFrom(arrival, url, init));
  } finally {
    endCall(arrival.call);
  }
}

interface SafeFailoverParams {
  safeFetch: FetchLike | SafeX402Fetch;
  candidates?: string[];
  need?: string;
  maxPriceUsd?: number;
  limit?: number;
  strategy?: "route-plan" | "recommend";
  /**
   * Default `false` (fail-closed): halt automatic paid failover once a signed EIP-3009 attempt enters
   * `OUTCOME_UNKNOWN`. Set `true` only if you explicitly accept paying twice under the cap.
   */
  failoverOnUnknownOutcome?: boolean;
  requestInit?: RequestInit;
  foundryOrigin?: string;
  rawFetch?: FetchLike;
  verifier?: JwksVerdictVerifier;
}

/** The failover itself; `call` is one call of `params.safeFetch` with the failover's own arrival copy. */
async function runFailover(params: SafeFailoverParams, call: FetchLike): Promise<SafeFailoverResult> {
  const foundryOrigin = (params.foundryOrigin || DEFAULT_FOUNDRY_ORIGIN).replace(/\/+$/, "");
  const verifier =
    params.verifier ??
    new JwksVerdictVerifier({
      foundryOrigin,
      rawFetch: params.rawFetch,
    });

  let targets: Array<{ url: string; defaultMethod?: "GET" | "POST" }> = (
    params.candidates ?? []
  ).map((url) => ({ url }));
  let routePlan: RoutePlanResult | undefined;

  if (targets.length === 0 && params.need) {
    const strategy = params.strategy ?? "route-plan";
    if (strategy === "route-plan") {
      const planUrl = `${foundryOrigin}/v1/x402/route-plan`;
      const planRes = await call(planUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          need: params.need,
          maxRoutes: Math.min(3, Math.max(1, params.limit ?? 3)),
          ...(params.maxPriceUsd !== undefined ? { maxPriceUsd: params.maxPriceUsd } : {}),
        }),
      });
      if (!planRes.ok) {
        const trackedPlan = getPaymentAttemptForResponse(planRes);
        await planRes.body?.cancel().catch(() => {});
        if (trackedPlan) {
          throw new X402OutcomeUnknownError({
            targetUrl: planUrl,
            attempt: trackedPlan,
            message: `Foundry /v1/x402/route-plan failed with HTTP ${planRes.status} after signed payment (nonce=${String(trackedPlan.nonce ?? "unknown")})`,
          });
        }
        throw new Error(`Foundry /v1/x402/route-plan failed with HTTP ${planRes.status}`);
      }
      const planJson = (await planRes.json()) as RoutePlanResult;
      const sigOk = await verifier.verifyRoutePlanResult(planJson);
      if (!sigOk) {
        throw new Error(
          "Foundry /v1/x402/route-plan Ed25519 signature or embedded probe verification failed",
        );
      }
      routePlan = planJson;

      const seedFn = (params.safeFetch as Partial<SafeX402Fetch>).seedVerifiedVerdict;
      for (const r of planJson.executableRoutes ?? []) {
        if (typeof seedFn === "function" && r.counterpartyProbe) {
          await seedFn(r.counterpartyProbe);
        }
        targets.push({ url: r.url, defaultMethod: r.method });
      }
    } else {
      const recUrl = `${foundryOrigin}/v1/x402/recommend`;
      const recRes = await call(recUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          need: params.need,
          limit: params.limit ?? 3,
          ...(params.maxPriceUsd !== undefined ? { maxPriceUsd: params.maxPriceUsd } : {}),
        }),
      });
      if (!recRes.ok) {
        const trackedRec = getPaymentAttemptForResponse(recRes);
        await recRes.body?.cancel().catch(() => {});
        if (trackedRec) {
          throw new X402OutcomeUnknownError({
            targetUrl: recUrl,
            attempt: trackedRec,
            message: `Foundry /v1/x402/recommend failed with HTTP ${recRes.status} after signed payment (nonce=${String(trackedRec.nonce ?? "unknown")})`,
          });
        }
        throw new Error(`Foundry /v1/x402/recommend failed with HTTP ${recRes.status}`);
      }
      const recJson = (await recRes.json()) as RecommendX402Result;
      const ok = await verifier.verifyRecommendationResult(recJson);
      if (!ok) {
        throw new Error("Foundry /v1/x402/recommend Ed25519 signature verification failed");
      }
      targets = (recJson.picks ?? []).map((p) => ({ url: p.url, defaultMethod: p.method }));
    }
  }

  if (targets.length === 0) {
    throw new Error("No executable x402 endpoints available for failover execution");
  }

  const attempts: SafeFailoverAttempt[] = [];
  let lastError: unknown = null;
  const allowFailoverOnUnknown = params.failoverOnUnknownOutcome === true;

  for (const target of targets) {
    const chosenMethod = (params.requestInit?.method ?? target.defaultMethod ?? "GET").toUpperCase();
    const isBodylessMethod = chosenMethod === "GET" || chosenMethod === "HEAD";
    const effectiveInit: RequestInit | undefined =
      params.requestInit || target.defaultMethod
        ? {
            ...params.requestInit,
            method: chosenMethod,
            ...(isBodylessMethod ? { body: undefined } : {}),
          }
        : undefined;

    try {
      const res = await call(target.url, effectiveInit);
      const tracked = getPaymentAttemptForResponse(res);
      if (res.ok) {
        attempts.push({
          url: target.url,
          ok: true,
          status: res.status,
          ...(tracked
            ? {
                outcomeState:
                  tracked.state === "SETTLED_CONFIRMED" ? "SETTLED_CONFIRMED" : undefined,
                attemptRecord: tracked,
              }
            : {}),
        });
        return {
          response: res,
          selectedUrl: target.url,
          attempts,
          ...(routePlan ? { routePlan } : {}),
        };
      }

      await res.body?.cancel().catch(() => {});
      if (tracked) {
        // Any post-signing non-2xx response (whether OUTCOME_UNKNOWN or unverified txHash on 5xx)
        // MUST halt fail-closed by default so we never double-pay on a fallback endpoint.
        attempts.push({
          url: target.url,
          ok: false,
          status: res.status,
          error: `HTTP ${res.status}`,
          outcomeState: "OUTCOME_UNKNOWN",
          attemptRecord: tracked,
        });
        const unknownErr = new X402OutcomeUnknownError({
          targetUrl: target.url,
          attempt: tracked,
          message: `Halted failover after signed payment to ${target.url} returned ambiguous HTTP ${res.status} (nonce=${String(tracked.nonce ?? "unknown")})`,
        });
        lastError = unknownErr;
        if (!allowFailoverOnUnknown) {
          throw unknownErr;
        }
        continue;
      }

      attempts.push({
        url: target.url,
        ok: false,
        status: res.status,
        error: `HTTP ${res.status}`,
        outcomeState: "PRE_SIGN_FAILED",
      });
    } catch (err) {
      // 05zzp P6: the Oracle stage failed before this target was signed: the target was not paid. If the Oracle's
      // own call failed, the next URL is tried (its Oracle call is a call of its own). If another attempt of the same
      // Oracle call blocked it (haltFailover: another process is running this same step and may be paying this
      // target), failover stops, as 05z K1 does for the target itself.
      if (err instanceof X402OutcomeUnknownError && err.stage === "oracle") {
        lastError = err;
        attempts.push({
          url: target.url,
          ok: false,
          error: err.message,
          outcomeState: "PRE_SIGN_FAILED",
          oracleAttempt: err.attempt,
        });
        if (err.haltFailover) throw err;
        continue;
      }
      if (err instanceof X402OutcomeUnknownError) {
        lastError = err;
        attempts.push({
          url: target.url,
          ok: false,
          error: err.message,
          outcomeState: "OUTCOME_UNKNOWN",
          attemptRecord: err.attempt,
        });
        // 05r J2: a settled attempt (by the payee's answer or on chain) is never paid again at another URL.
        // 05z K1: nor a call whose same call ran together with it and was paid, or may have been (gone).
        if (
          !allowFailoverOnUnknown ||
          err.attempt.state === "RECONCILED_SETTLED" ||
          err.attempt.state === "SETTLED_CONFIRMED" ||
          err.haltFailover
        ) {
          throw err;
        }
        continue;
      }
      lastError = err;
      attempts.push({
        url: target.url,
        ok: false,
        error: err instanceof Error ? err.message : String(err),
        outcomeState: "PRE_SIGN_FAILED",
      });
      // P0-2 (review of 05z, 2026-12-16): a payment-lock error is about the shared WAL, not this endpoint. It
      // may mean that another process is paying, or paid, the same call (busy, compacted while waiting, lost):
      // never pay the same call at another URL then. The next URL would share the same WAL and lock anyway.
      if (err instanceof WalLockError) throw err;
    }
  }

  throw new Error(
    `All ${attempts.length} candidate x402 endpoints failed: ${attempts
      .map((a) => `${a.url} -> ${a.error}`)
      .join("; ")}`,
    lastError ? { cause: lastError } : undefined,
  );
}
