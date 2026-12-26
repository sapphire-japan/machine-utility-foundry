export const DEFAULT_FOUNDRY_ORIGIN =
  "https://machine-utility-foundry.meritoriousmatrix00.workers.dev";

export const LEGACY_FOUNDRY_ORIGINS = [
  "https://machine-utility-foundry.meritoriousmatrix00.workers.dev",
] as const;

export const OFFICIAL_BASE_USDC = "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913";
export const OFFICIAL_POLYGON_JPYC = "0xe7c3d8c9a439fede00d2600032d5db0be71c3c29";

/**
 * 0.4.8 (P0-3): this package as `npx` is told to run it, with this very version. Every command the package prints
 * or returns for a user to run names it (the config of `new-wallet` since build-32; `--help`, the error of a missing
 * key and the bridge's `howToFix` and `setupCommand` since build-33): without a version `npx` may run an older copy
 * it has cached. Kept equal to package.json's version by test/p03CliVersionPin.test.ts. Not part of the package's
 * exports.
 */
export const NPX_PACKAGE_SPEC = "foundry-x402@0.4.8";

export type CounterpartyVerdict = "SAFE_TO_PAY" | "CAUTION" | "DO_NOT_PAY";
export type SafeX402Policy =
  | "block-do-not-pay"
  | "strict-safe-only"
  | "canary-observe-only";
export type DeliveryOutcome = "DELIVERED_VALID" | "POST_PAYMENT_FAILURE";

export interface FoundryPublicJwk {
  kty: "OKP";
  crv: "Ed25519";
  use?: "sig";
  alg?: "EdDSA";
  kid: string;
  x: string;
}

export interface FoundryJwksResponse {
  keys: FoundryPublicJwk[];
}

export interface CryptographicVerdictAttestation {
  alg: "EdDSA";
  kid: string;
  digestSha256: string;
  signatureBase64Url: string;
  jwksUrl: string;
}

export interface CounterpartyFinding {
  code: string;
  severity: "CRITICAL" | "WARN" | "INFO";
  message: string;
}

export interface CounterpartyPaymentTerms {
  network: string | null;
  asset: string | null;
  isOfficialBaseUsdc: boolean;
  payTo: string | null;
  amountAtomic: string | null;
  estimatedUsd: number | null;
  hasBazaarSchema: boolean;
}

export interface CounterpartyProbeResult {
  verdict: CounterpartyVerdict;
  trustScore: number;
  targetUrl: string;
  httpStatus: number | null;
  latencyMs: number;
  x402Version: number | null;
  paymentTerms: CounterpartyPaymentTerms;
  hasWellKnownX402: boolean;
  historicalReputation: {
    knownEndpoint: boolean;
    knownMerchantWallet: boolean;
    verifiedPaidSuccessCount: number;
    postPaymentFailureCount: number;
    baitAndSwitchDetected: boolean;
    washTradeSuspected: boolean;
    ledgerProof: {
      updatedAtUtc: string;
      trackedEndpoints: number;
      trackedWallets: number;
      snapshotSha256: string;
      icpAnchorReceiptId: string | null;
      verifyUrl: string | null;
    };
    [key: string]: unknown;
  };
  findings: CounterpartyFinding[];
  probeSha256: string;
  cryptographicAttestation?: CryptographicVerdictAttestation;
  probedAtUtc: string;
}

export interface RecommendPick {
  url: string;
  method: "GET" | "POST";
  network: string;
  priceUsd: number;
  trustScore: number;
  [key: string]: unknown;
}

export interface RecommendX402Result {
  need: string;
  picks: RecommendPick[];
  totalCandidatesEvaluated: number;
  charged: boolean;
  neutralityPolicy: string;
  ledgerProof: {
    snapshotSha256: string;
    icpAnchorReceiptId: string | null;
    [key: string]: unknown;
  };
  recommendationSha256: string;
  cryptographicAttestation?: CryptographicVerdictAttestation;
  evaluatedAtUtc: string;
}

export type FailoverRouteRole = "primary" | "fallback_1" | "fallback_2";

export interface ExecutableFailoverRoute {
  role: FailoverRouteRole;
  rank: number;
  url: string;
  method: "GET" | "POST";
  verdict: "SAFE_TO_PAY" | "CAUTION";
  trustScore: number;
  liveLatencyMs: number;
  paymentTerms: {
    network: string | null;
    asset: string | null;
    isOfficialBaseUsdc: boolean;
    payTo: string | null;
    amountAtomic: string | null;
    estimatedUsd: number | null;
  };
  selfListed: boolean;
  counterpartyProbe: CounterpartyProbeResult;
}

export interface QuarantinedCandidateSummary {
  url: string;
  verdict: CounterpartyVerdict;
  httpStatus: number | null;
  reason: string;
}

export interface RoutePlanResult {
  need: string;
  charged: boolean;
  readyToExecute: boolean;
  primaryUrl: string | null;
  executableRoutes: ExecutableFailoverRoute[];
  quarantinedOut: QuarantinedCandidateSummary[];
  totalCatalogCandidatesEvaluated: number;
  liveProbedCount: number;
  neutralityPolicy: string;
  ledgerProof: {
    snapshotSha256: string;
    icpAnchorReceiptId: string | null;
    [key: string]: unknown;
  };
  routePlanSha256: string;
  cryptographicAttestation?: CryptographicVerdictAttestation;
  plannedAtUtc: string;
}

export interface DeliveryFeedbackRequest {
  targetUrl: string;
  txHash: string;
  outcome: DeliveryOutcome;
  payerSignature: string;
  httpStatus?: number;
  failureReason?: string;
}

export interface DeliveryFeedbackResult {
  recorded: boolean;
  verifiedOnChain: boolean;
  targetUrl: string;
  txHash: string;
  payerAddress: string | null;
  merchantPayTo: string | null;
  settledUsdc: number | null;
  outcome: DeliveryOutcome;
  endpointPostPaymentFailures: number;
  endpointVerifiedDeliveries: number;
  snapshotSha256: string;
  reason?: string;
}

export interface ParsedX402Challenge {
  x402Version: number | null;
  headerSource: "payment-required" | "body-v1";
  network: string | null;
  asset: string | null;
  payTo: string | null;
  amountAtomic: string | null;
  /** Fixed-point micro-USD (1 USD = 1_000_000n) when asset is 6-decimal Base USDC; null otherwise */
  amountMicroUsdc: bigint | null;
  isOfficialBaseUsdc: boolean;
  rawDecoded: Record<string, unknown>;
}

export interface ParsedX402SettleReceipt {
  txHash: string;
  network: string | null;
  payer: string | null;
}

export type FetchLike = (input: string | URL | Request, init?: RequestInit) => Promise<Response>;

export type SafeX402Fetch = FetchLike & {
  /**
   * Verifies a Foundry `CounterpartyProbeResult` offline via Ed25519 JWKS and seeds it into
   * the local LRU verdict cache so subsequent calls to `targetUrl` execute with $0 extra Oracle fee.
   */
  seedVerifiedVerdict: (probe: CounterpartyProbeResult) => Promise<boolean>;
};

/**
 * Optional zero-extra-roundtrip payment adapter (e.g. wrapping `@x402/core`'s `x402HTTPClient`).
 * When supplied, `safeFetch` reuses the already-fetched HTTP 402 response to generate payment
 * headers directly, eliminating the duplicate 402 roundtrip of black-box `paidFetch` wrappers.
 */
export interface X402PaymentAdapter {
  createPaymentHeaders(
    challengeResponse: Response,
    parsedChallenge: ParsedX402Challenge,
  ): Promise<Record<string, string>>;
  /** Optional EIP-191 personal_sign hook used to cryptographically sign `/v1/oracle/delivery-feedback` reports */
  signMessage?: (message: string) => Promise<string>;
}

export interface DeliveryValidationResult {
  valid: boolean;
  reason?: string;
  /** When true (e.g. caller-side 400 missing query/body field), skips reporting either success or failure */
  skipReport?: boolean;
}

export interface TelemetryOptions {
  /** Enable automatic post-settlement reporting to `/v1/oracle/delivery-feedback` (default: true) */
  enabled?: boolean;
  /** Also report positive `DELIVERED_VALID` outcomes to strengthen organic reputation (default: true) */
  reportSuccess?: boolean;
  /**
   * EIP-191 `personal_sign` callback from the paying wallet (e.g. `(msg) => account.signMessage({ message: msg })`).
   * Required by Foundry v1.2+ so third parties cannot spoof delivery feedback using scraped BaseScan txHashes.
   */
  signFeedbackMessage?: (message: string) => Promise<string>;
  /** Timeout per feedback call in milliseconds (default: 2500) */
  timeoutMs?: number;
  /** Delay before 1 retry when Base RPC has not indexed the tx receipt yet (HTTP 422, default: 2500ms; 0 disables retry) */
  receiptLagRetryDelayMs?: number;
  /** Cloudflare Workers `ExecutionContext.waitUntil`-compatible hook for background promises */
  waitUntil?: (promise: Promise<unknown>) => void;
  /** Optional observer invoked after feedback completes or fails */
  onFeedbackResult?: (result: DeliveryFeedbackResult | null, error?: unknown) => void;
}

export interface SafeX402FetchOptions {
  /** Unpaid standard fetch used to inspect 402 challenges & fetch JWKS (defaults to `globalThis.fetch`) */
  rawFetch?: FetchLike;
  /** Foundry origin URL (defaults to production Machine Utility Foundry) */
  foundryOrigin?: string;
  /** Additional trusted Foundry origins accepted during JWKS verification (for seamless custom-domain migration) */
  trustedFoundryOrigins?: string[];
  /** Enforcement policy (default: `"block-do-not-pay"`) */
  policy?: SafeX402Policy;
  /** Local hard cap in USD per request (e.g. `0.05` = $0.05 max; default: `1.00`) */
  maxAcceptableUsd?: number;
  /**
   * Maximum multiplier over Foundry's `{}` baseline probe quote allowed on non-empty POST/PUT payloads
   * before triggering `SPLIT_HORIZON_BAIT_AND_SWITCH` (default: `5`, still capped by `maxAcceptableUsd`).
   * Set `1` for strict exact-amount matching even on dynamic POST payloads.
   */
  maxDynamicPriceMultiplier?: number;
  /**
   * Optional per-endpoint or per-host overrides for `maxDynamicPriceMultiplier`.
   * Matches exact normalized URL first (e.g. `"https://api.example.com/v1/llm"`), then lowercase hostname
   * (e.g. `"api.example.com"`). Falls back to `maxDynamicPriceMultiplier`.
   */
  maxDynamicPriceMultiplierByEndpoint?: Record<string, number>;
  /**
   * Optional write-ahead attempt store that durably persists `SIGNED_IN_FLIGHT` BEFORE outbound
   * socket I/O and tracks `OUTCOME_UNKNOWN` / `SETTLED_CONFIRMED` / `RECONCILED_*` state transitions.
   * Note: `createSafeX402Fetch` enables `new InMemoryPaymentAttemptStore()` by default when omitted;
   * pass `new FileWriteAheadPaymentStore(path)` to persist across process crashes/restarts, or `false` to disable.
   * Anything that is not one of these two built-in stores themselves (a store of your own, a subclass, an object
   * around a built-in store, a built-in store with a function replaced or added) is refused when the fetch is made
   * (`X402AttemptStoreError`), unless `allowCustomAttemptStore` is `true`. The store is looked at once, then.
   */
  attemptStore?: PaymentAttemptStore | false;
  /**
   * `true` lets a store of your own through as `attemptStore` (default: refused when the fetch is made). The store
   * must have `listUnresolved` and `findRecentReconciledSettled`, or it is refused all the same. With a store of
   * your own, the SDK does not promise that the same call made several times at once is paid only once (README 3b).
   * It changes nothing for the two built-in stores, for `attemptStore: false`, or when no store is passed.
   */
  allowCustomAttemptStore?: boolean;
  /** Custom Base Mainnet JSON-RPC URLs used for automatic `OUTCOME_UNKNOWN` L2 reconciliation */
  rpcUrls?: string[];
  /** Maximum acceptable Base L2 `latest` block age in seconds during RPC reconciliation (default: `120`) */
  maxBlockAgeSec?: number;
  /**
   * Cooldown window in milliseconds after an `OUTCOME_UNKNOWN` attempt is reconciled as `SETTLED` on-chain
   * during which reflexive duplicate retries for the same `requestDigest` remain blocked (default: `120_000`).
   */
  settledRetryCooldownMs?: number;
  /**
   * When `"x402-only-empty-probe"`, non-GET unpaid 402 discovery probes send `{}` instead of the caller's
   * body and throw if the target is not an HTTP 402 endpoint—preventing state mutation on non-x402 POST APIs.
   * Default `"standard"` preserves transparent pass-through for regular non-402 URLs.
   */
  probeMode?: "standard" | "x402-only-empty-probe";
  /**
   * Minimum target price in USD required before triggering a paid `$0.005` Oracle lookup on cache miss.
   * Default `0` (always query Oracle on cache miss). Set e.g. `0.02` for `"telemetry-first"` mode on micro-calls.
   */
  paidProbeThresholdUsd?: number;
  /** Local TTL for verified Foundry verdicts in milliseconds (default: `600_000` = 10 minutes) */
  verdictCacheTtlMs?: number;
  /** Maximum cached endpoint verdicts in memory (default: `500`) */
  maxVerdictCacheEntries?: number;
  /** Allow non-Base-USDC assets such as official Polygon JPYC (default: `false`) */
  allowNonBaseUsdcAssets?: boolean;
  /**
   * Hard cap in the asset's own atomic units for allowed non-Base-USDC assets (e.g. JPYC has 18 decimals).
   * REQUIRED when `allowNonBaseUsdcAssets` is `true`; without it every non-USDC payment is blocked
   * (`MAX_PRICE_EXCEEDED`) because `maxAcceptableUsd` cannot be applied to non-USD assets.
   */
  maxAcceptableNonBaseAtomic?: string | bigint;
  /**
   * Hard cap in USD for the Foundry Oracle's own x402 fee when paid via `paymentAdapter` (default: `0.02`).
   * The Oracle challenge must also be official Base USDC with a valid `payTo`, otherwise nothing is signed.
   */
  maxOracleFeeUsd?: number;
  /** Optional zero-extra-RTT payment signer adapter */
  paymentAdapter?: X402PaymentAdapter;
  /** Optional custom post-payment response validator (receives a cloned Response) */
  validateDelivery?: (
    response: Response,
    context: { targetUrl: string; challenge: ParsedX402Challenge },
  ) => Promise<boolean | DeliveryValidationResult> | boolean | DeliveryValidationResult;
  /** Optional fallback hook to recover txHash from Base RPC when a malicious server strips PAYMENT-RESPONSE */
  resolveMissingTxHash?: (context: {
    targetUrl: string;
    challenge: ParsedX402Challenge;
    response: Response;
  }) => Promise<string | null>;
  /** Optional hook called whenever a verified Foundry verdict is evaluated */
  onVerdict?: (verdict: CounterpartyProbeResult, fromCache: boolean) => void;
  /** Post-payment slashing & reputation telemetry settings */
  telemetry?: TelemetryOptions;
}

export type X402BlockReasonCode =
  | "MALFORMED_402_CHALLENGE"
  | "UNTRUSTED_ASSET"
  | "INVALID_PAYTO"
  | "MAX_PRICE_EXCEEDED"
  | "ORACLE_VERDICT_DO_NOT_PAY"
  | "ORACLE_VERDICT_CAUTION"
  | "ORACLE_SIGNATURE_INVALID"
  | "SPLIT_HORIZON_BAIT_AND_SWITCH"
  /** The call's own `signal` was aborted before this payment was signed: nothing was signed or recorded for it. */
  | "ABORTED_BEFORE_SIGNING"
  /**
   * 0.4.8: the HTTP 402 came back through a redirect, so it is not the 402 of the address that was called. Nothing
   * was signed and the Oracle was not asked. Call the address that asks for payment itself.
   */
  | "PAYMENT_REQUIRED_AFTER_REDIRECT";

export class X402BlockedError extends Error {
  public readonly reasonCode: X402BlockReasonCode;
  public readonly targetUrl: string;
  public readonly challenge: ParsedX402Challenge | null;
  public readonly oracleResult: CounterpartyProbeResult | null;

  constructor(params: {
    reasonCode: X402BlockReasonCode;
    message: string;
    targetUrl: string;
    challenge?: ParsedX402Challenge | null;
    oracleResult?: CounterpartyProbeResult | null;
  }) {
    super(params.message);
    this.name = "X402BlockedError";
    this.reasonCode = params.reasonCode;
    this.targetUrl = params.targetUrl;
    this.challenge = params.challenge ?? null;
    this.oracleResult = params.oracleResult ?? null;
  }
}

/**
 * Thrown when a fetch or the MCP bridge is made (`createSafeX402Fetch`, `wrapFetchWithSafeX402`,
 * `new FoundryLocalMcpBridge`), before any request, signature or record (build-25): `attemptStore` is not one of
 * the two built-in stores themselves, and either `allowCustomAttemptStore: true` was not passed, or the store has
 * no `listUnresolved` or no `findRecentReconciledSettled`. The `code` is the same in both cases, also when the flag
 * was passed and a function is missing; which function is missing is in the `message` only.
 */
export class X402AttemptStoreError extends Error {
  public readonly code = "ATTEMPT_STORE_NOT_BUILT_IN" as const;

  constructor(message: string) {
    super(message);
    this.name = "X402AttemptStoreError";
  }
}

export type PaymentAttemptState =
  | "SIGNED_IN_FLIGHT"
  | "SETTLED_CONFIRMED"
  | "OUTCOME_UNKNOWN"
  | "RECONCILED_NOT_SETTLED"
  | "RECONCILED_SETTLED";

export interface PaymentAttemptRecord {
  attemptId: string;
  requestDigest: string;
  targetUrl: string;
  method: string;
  authorizer: string | null;
  payTo: string | null;
  asset: string | null;
  amountAtomic: string | null;
  nonce: string | null;
  validBefore: string | null;
  state: PaymentAttemptState;
  createdAtUtc: string;
  updatedAtUtc: string;
  httpStatus?: number;
  txHash?: string;
  error?: string;
}

/** What a store shared between processes held at one moment (P0-2, 05z K2/K3). */
export interface PaymentWalView {
  /** Every record, in any state. */
  records: PaymentAttemptRecord[];
  /** The last compaction of the WAL then, and the one before it (null: not compacted by this SDK yet). */
  compaction: { id: string; prev: string | null } | null;
}

/** The cross-process payment lock of a store, as a paid call holds it (P0-2). */
export interface PaymentLock {
  /** Throws (code `WAL_LOCK_LOST`) unless this call still holds the lock. Call it before writing or sending. */
  assertHeld(): Promise<void>;
}

/**
 * What the two built-in stores are. An object of your own with this shape is refused as `attemptStore` unless
 * `allowCustomAttemptStore: true` is passed, and then it must also have `listUnresolved` and
 * `findRecentReconciledSettled` (required below from build-26; a store that is not written in TypeScript and lacks
 * one is refused when the fetch or the bridge is made).
 */
export interface PaymentAttemptStore {
  /**
   * Optional: runs `fn` while holding a lock shared by every process that uses the same store
   * (`FileWriteAheadPaymentStore` locks its WAL file). Paid calls check, sign and record inside it.
   */
  withPaymentLock?<T>(fn: (lock: PaymentLock) => Promise<T>): Promise<T>;
  recordSignedInFlight(record: PaymentAttemptRecord): Promise<void> | void;
  /**
   * Applies `patch` to a record. A store of your own should do as the two built in do: a SETTLED_CONFIRMED on a
   * record that is RECONCILED_SETTLED changes neither its state nor its `updatedAtUtc`, or the pause after a payment
   * was found settled on chain ends early.
   */
  updateAttemptState(
    attemptId: string,
    patch: Partial<
      Pick<PaymentAttemptRecord, "state" | "updatedAtUtc" | "httpStatus" | "txHash" | "error">
    >,
  ): Promise<void> | void;
  /**
   * Every record that is still undecided. Required (build-26; optional in the type up to build-25): a store without
   * it is refused when the fetch or the bridge is made, also with `allowCustomAttemptStore: true`.
   */
  listUnresolved(): Promise<PaymentAttemptRecord[]> | PaymentAttemptRecord[];
  /**
   * The newest record of `requestDigest` that was found settled on chain within `withinMs`. Required (build-26;
   * optional in the type up to build-25): a store without it is refused when the fetch or the bridge is made, also
   * with `allowCustomAttemptStore: true`.
   */
  findRecentReconciledSettled(
    requestDigest: string,
    withinMs: number,
    nowMs?: number,
  ): Promise<PaymentAttemptRecord | null> | PaymentAttemptRecord | null;
  /**
   * 0.4.8 (build-33). Optional: every record that was found settled on chain within `withinMs`, of any
   * `requestDigest`. Asked only of a store without `withPaymentLock`, and only by the MCP bridge: it is how the wait
   * after such a payment is seen for a record of the same call that was written under another spelling of Foundry's
   * address. The store in memory has it. A store shared between processes does not need it (its records are read
   * through `walView`).
   */
  listRecentReconciledSettled?(withinMs: number, nowMs?: number): Promise<PaymentAttemptRecord[]> | PaymentAttemptRecord[];
  /**
   * Writes `patch` only if the record is still in `expected.state` with the same nonce, re-reading under the
   * store's lock; returns whether it wrote (03-design 4.3). Stores without it get a plain update.
   */
  patchIfUnchanged?(
    attemptId: string,
    expected: Pick<PaymentAttemptRecord, "state" | "nonce">,
    patch: Partial<Pick<PaymentAttemptRecord, "state" | "updatedAtUtc" | "httpStatus" | "txHash" | "error">>,
  ): Promise<boolean> | boolean;
  /**
   * Every record of `requestDigest` in the store, in any state (P0-2, 05r J1). A paid call reads it once when it
   * arrives (outside the lock) and again inside the lock: an attempt that was in flight when it arrived, or that
   * appeared after it arrived, and is settled now ran together with this call, so this call is not signed.
   * No clock is compared. Only stores shared between processes (with `withPaymentLock`) need it.
   */
  listAttemptsOfRequest?(requestDigest: string): Promise<PaymentAttemptRecord[]>;
  /**
   * The whole store now, with its last compaction (P0-2, 05z K2/K3). A paid call reads it at its very start,
   * before its unpaid request, and again inside the lock. A compaction keeps every record added since the
   * compaction before it, so if at most one compaction ran in between, nothing added after the call arrived
   * was dropped; if more ran, the call is refused without signing.
   * Required for a store that has `withPaymentLock`: without it, paid calls are refused before signing
   * (`WAL_STORE_WITHOUT_VIEW`, 05ze decision 1). Free calls are not affected. Only a store of your own, let through
   * with `allowCustomAttemptStore`, can lack it; having it does not make the promise of the built-in stores hold
   * for that store (build-25).
   */
  walView?(): Promise<PaymentWalView>;
  /**
   * True if the current async call chain already holds this store's payment lock (P0-2, 05r J3). A paid call
   * started from inside a paid call of the same store is refused at once (`WAL_LOCK_REENTRANT`), before it
   * waits for anything.
   */
  isPaymentLockHeld?(): Promise<boolean>;
}

export type BaseUsdcReconciliationStatus =
  | "PENDING_WINDOW"
  | "CONFIRMED_NOT_SETTLED"
  | "SETTLED"
  | "RPC_UNAVAILABLE"
  | "INVALID_PARAMS";

export interface BaseUsdcReconciliationResult {
  status: BaseUsdcReconciliationStatus;
  safeToRetry: boolean;
  settled: boolean | null;
  latestBlockTimestampSec: number | null;
  unlockAtTimestampSec: number;
  rpcIndex: number | null;
  blockNumber: number | null;
}

export class X402OutcomeUnknownError extends Error {
  public readonly code = "OUTCOME_UNKNOWN" as const;
  public readonly targetUrl: string;
  public readonly attempt: PaymentAttemptRecord;
  /**
   * True when another call of the same request ran together with this one and was paid, or may have been
   * (its record left the WAL): the call is never paid again at another URL, even with
   * `failoverOnUnknownOutcome: true` (P0-2, 05z K1).
   */
  public readonly haltFailover: boolean;
  /**
   * "oracle" (05zzp P6): this is about the paid Foundry Oracle probe made before paying `probedTargetUrl`
   * (`targetUrl` and `attempt` are the Oracle call's). The endpoint asked for was NOT signed or paid by this call,
   * and `fetchWithSafeFailover` goes on to its next URL, unless `haltFailover` (another attempt of the same Oracle
   * call blocked it: another process running the same step, or an earlier call whose attempt is still unresolved). "target": about the endpoint asked for.
   */
  public readonly stage: "target" | "oracle";
  /** With stage "oracle": the endpoint the Oracle was probing (not paid by this call). */
  public readonly probedTargetUrl?: string;

  constructor(params: {
    message: string;
    targetUrl: string;
    attempt: PaymentAttemptRecord;
    cause?: unknown;
    haltFailover?: boolean;
    stage?: "target" | "oracle";
    probedTargetUrl?: string;
  }) {
    super(params.message, params.cause !== undefined ? { cause: params.cause } : undefined);
    this.name = "X402OutcomeUnknownError";
    this.targetUrl = params.targetUrl;
    this.attempt = params.attempt;
    this.haltFailover = params.haltFailover === true;
    this.stage = params.stage ?? "target";
    if (params.probedTargetUrl !== undefined) this.probedTargetUrl = params.probedTargetUrl;
  }
}
