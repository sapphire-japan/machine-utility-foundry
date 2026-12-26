const BASE_USDC_ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const DEFAULT_CONTACT_EMAIL = "sapphire-japan@users.noreply.github.com";
const RFC_EMAIL_RE = /^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,24}$/;

export interface DiscoveryConfig {
  origin: string;
  network: string;
  facilitatorUrl: string;
  payTo: string;
  enablePolygonJpyc?: boolean;
  jpycPayTo?: string;
  prices: {
    budgetGuard: string;
    x402Oracle: string;
    x402Recommend: string;
    x402RoutePlan: string;
    evmPreflight: string;
    attestArtifact: string;
    attestBundle: string;
    diffOpenApi: string;
  };
  contactEmail?: string;
}

export function sanitizeContactEmail(raw?: string): string {
  const trimmed = (raw ?? "").trim();
  if (trimmed && trimmed.length <= 128 && RFC_EMAIL_RE.test(trimmed)) {
    return trimmed;
  }
  return DEFAULT_CONTACT_EMAIL;
}

export function stripDollar(price: string): string {
  return price.replace(/^\$/, "").trim();
}

export function usdPriceToAtomic(price: string): string {
  const clean = stripDollar(price);
  if (!/^\d+(?:\.\d+)?$/.test(clean)) {
    throw new Error(`Invalid USD price configuration: "${price}"`);
  }
  const numeric = Number(clean);
  if (!Number.isFinite(numeric) || numeric < 0 || numeric > 1_000_000) {
    throw new Error(`Out-of-range USD price configuration: "${price}"`);
  }
  return String(Math.round(numeric * 1_000_000));
}

export const SHARED_OUTPUT_SCHEMAS = {
  reputationStats: {
    type: "object",
    required: [
      "service",
      "schemaVersion",
      "updatedAtUtc",
      "totalSweeps",
      "totalObservationsCum",
      "trackedEndpoints",
      "trackedMerchantWallets",
      "snapshotSha256",
      "icpAnchorReceiptId",
      "paidQueryEndpoint",
    ],
    properties: {
      service: { type: "string" },
      schemaVersion: { type: "integer" },
      updatedAtUtc: { type: "string", format: "date-time" },
      totalSweeps: { type: "integer" },
      totalObservationsCum: { type: "integer" },
      trackedEndpoints: { type: "integer" },
      trackedMerchantWallets: { type: "integer" },
      recentBaitAndSwitchCount: { type: "integer" },
      suspectedWashEndpointCount: { type: "integer" },
      snapshotSha256: { type: "string" },
      icpAnchorReceiptId: { type: ["string", "null"] },
      icpVerifyUrl: { type: ["string", "null"] },
      probedUrlDigests: {
        type: "array",
        items: { type: "string" },
      },
      sampleHealthyEndpoints: {
        type: "array",
        items: {
          type: "object",
          properties: {
            origin: { type: "string" },
            method: { type: "string", enum: ["GET", "POST"] },
            observations: { type: "integer" },
            emaLatencyMs: { type: "integer" },
            lastLiveUsd: { type: ["number", "null"] },
          },
        },
      },
      paidQueryEndpoint: {
        type: "object",
        required: ["method", "url", "price", "amountAtomic", "network", "asset", "payTo"],
        properties: {
          method: { type: "string" },
          url: { type: "string" },
          price: { type: "string" },
          amountAtomic: { type: "string" },
          network: { type: "string" },
          asset: { type: "string" },
          payTo: { type: "string" },
        },
      },
    },
  },
  verifyReceipt: {
    type: "object",
    required: ["found"],
    properties: {
      found: { type: "boolean" },
      network: { type: "string" },
      immutable: { type: "boolean" },
      receiptId: { type: "string" },
      record: { type: "object" },
    },
  },
  budgetGuard: {
    type: "object",
    required: [
      "decision",
      "reason",
      "stateAnchoredOnChain",
      "payerNamespace",
      "vaultId",
      "opaqueVaultKey",
      "nonce",
      "cumulativeSpentMicroUsd",
      "remainingMicroUsd",
      "replayDetected",
      "decisionSha256",
    ],
    properties: {
      decision: { type: "string", enum: ["ALLOW", "DENY"] },
      reason: { type: "string" },
      stateAnchoredOnChain: { type: "boolean" },
      payerNamespace: { type: "string" },
      vaultId: { type: "string" },
      opaqueVaultKey: { type: "string" },
      nonce: { type: "string" },
      cumulativeSpentMicroUsd: { type: "integer" },
      remainingMicroUsd: { type: "integer" },
      replayDetected: { type: "boolean" },
      decisionSha256: { type: "string" },
      onChainProof: {
        type: ["object", "null"],
        properties: {
          network: { type: "string", enum: ["icp"] },
          timestampNs: { type: "string" },
        },
      },
    },
  },
  x402Counterparty: {
    type: "object",
    required: [
      "verdict",
      "trustScore",
      "targetUrl",
      "httpStatus",
      "latencyMs",
      "paymentTerms",
      "hasWellKnownX402",
      "historicalReputation",
      "findings",
      "probeSha256",
      "probedAtUtc",
    ],
    properties: {
      verdict: { type: "string", enum: ["SAFE_TO_PAY", "CAUTION", "DO_NOT_PAY"] },
      trustScore: { type: "integer", minimum: 0, maximum: 100 },
      targetUrl: { type: "string" },
      httpStatus: { type: ["integer", "null"] },
      latencyMs: { type: "integer" },
      x402Version: { type: ["integer", "null"] },
      paymentTerms: {
        type: "object",
        required: ["network", "asset", "isOfficialBaseUsdc", "payTo", "amountAtomic", "estimatedUsd", "hasBazaarSchema"],
        properties: {
          network: { type: ["string", "null"] },
          asset: { type: ["string", "null"] },
          isOfficialBaseUsdc: { type: "boolean" },
          payTo: { type: ["string", "null"] },
          amountAtomic: { type: ["string", "null"] },
          estimatedUsd: { type: ["number", "null"] },
          hasBazaarSchema: { type: "boolean" },
        },
      },
      hasWellKnownX402: { type: "boolean" },
      historicalReputation: {
        type: "object",
        required: [
          "knownEndpoint",
          "knownMerchantWallet",
          "endpointObservations",
          "baitAndSwitchDetected",
          "priceSpikeDetected",
          "washTradeSuspected",
          "ledgerProof",
        ],
        properties: {
          knownEndpoint: { type: "boolean" },
          knownMerchantWallet: { type: "boolean" },
          endpointObservations: { type: "integer" },
          endpointUptime402Rate: { type: ["number", "null"] },
          endpointEmaLatencyMs: { type: ["integer", "null"] },
          firstSeenUtc: { type: ["string", "null"] },
          lastSeenUtc: { type: ["string", "null"] },
          catalogAdvertisedUsd: { type: ["number", "null"] },
          historicalMinUsd: { type: ["number", "null"] },
          historicalMaxUsd: { type: ["number", "null"] },
          baitAndSwitchDetected: { type: "boolean" },
          priceSpikeDetected: { type: "boolean" },
          settledCalls30d: { type: ["integer", "null"] },
          uniquePayers30d: { type: ["integer", "null"] },
          washTradeSuspected: { type: "boolean" },
          merchantWalletEndpoints: { type: "integer" },
          merchantHealthyRate: { type: ["number", "null"] },
          ledgerProof: {
            type: "object",
            required: ["updatedAtUtc", "trackedEndpoints", "trackedWallets", "snapshotSha256"],
            properties: {
              updatedAtUtc: { type: "string" },
              trackedEndpoints: { type: "integer" },
              trackedWallets: { type: "integer" },
              snapshotSha256: { type: "string" },
              icpAnchorReceiptId: { type: ["string", "null"] },
              verifyUrl: { type: ["string", "null"] },
            },
          },
        },
      },
      findings: {
        type: "array",
        items: {
          type: "object",
          required: ["code", "severity", "message"],
          properties: {
            code: { type: "string" },
            severity: { type: "string", enum: ["CRITICAL", "WARN", "INFO"] },
            message: { type: "string" },
          },
        },
      },
      probeSha256: { type: "string" },
      probedAtUtc: { type: "string", format: "date-time" },
    },
  },
  evmPreflight: {
    type: "object",
    required: ["decision", "network", "decodedCall", "onChainChecks", "findings", "preflightSha256", "evaluatedAtUtc"],
    properties: {
      decision: { type: "string", enum: ["ALLOW", "DENY"] },
      network: { type: "string", enum: ["eip155:8453"] },
      decodedCall: {
        type: "object",
        required: ["selector", "signature", "spenderOrRecipient", "amountAtomic"],
        properties: {
          selector: { type: ["string", "null"] },
          signature: { type: ["string", "null"] },
          spenderOrRecipient: { type: ["string", "null"] },
          amountAtomic: { type: ["string", "null"] },
        },
      },
      onChainChecks: {
        type: "object",
        required: ["targetIsContract", "simulationRan", "simulationSucceeded", "revertReason"],
        properties: {
          targetIsContract: { type: ["boolean", "null"] },
          simulationRan: { type: "boolean" },
          simulationSucceeded: { type: ["boolean", "null"] },
          revertReason: { type: ["string", "null"] },
        },
      },
      findings: {
        type: "array",
        items: {
          type: "object",
          required: ["code", "severity", "message"],
          properties: {
            code: { type: "string" },
            severity: { type: "string", enum: ["CRITICAL", "HIGH", "WARN"] },
            message: { type: "string" },
          },
        },
      },
      preflightSha256: { type: "string" },
      evaluatedAtUtc: { type: "string", format: "date-time" },
    },
  },
  attestArtifact: {
    type: "object",
    required: [
      "valid",
      "anchoredOnChain",
      "receiptId",
      "payerAddress",
      "artifactSha256",
      "schemaSha256",
      "verifiedAtUtc",
      "validationErrors",
      "onChainProof",
    ],
    properties: {
      valid: { type: "boolean" },
      anchoredOnChain: { type: "boolean" },
      receiptId: { type: "string" },
      payerAddress: { type: ["string", "null"] },
      artifactSha256: { type: "string" },
      schemaSha256: { type: ["string", "null"] },
      verifiedAtUtc: { type: "string", format: "date-time" },
      validationErrors: {
        type: "array",
        items: {
          type: "object",
          properties: {
            path: { type: "string" },
            keyword: { type: "string" },
            message: { type: "string" },
          },
        },
      },
      onChainProof: {
        type: ["object", "null"],
        properties: {
          network: { type: "string", enum: ["icp"] },
          verifyUrl: { type: "string" },
          recordId: { type: "string" },
          canisterTimestampNs: { type: "string" },
        },
      },
    },
  },
  attestBundle: {
    type: "object",
    required: ["allPassed", "rulesCommitmentSha256", "checks", "details", "attestation"],
    properties: {
      allPassed: { type: "boolean" },
      rulesCommitmentSha256: { type: "string" },
      checks: {
        type: "object",
        required: ["schema", "policy", "ledger"],
        properties: {
          schema: {
            type: "object",
            properties: {
              ran: { type: "boolean" },
              passed: { type: "boolean" },
              errorCount: { type: "integer" },
              schemaSha256: { type: ["string", "null"] },
            },
          },
          policy: {
            type: "object",
            properties: {
              ran: { type: "boolean" },
              passed: { type: "boolean" },
              violationCount: { type: "integer" },
              policySha256: { type: ["string", "null"] },
            },
          },
          ledger: {
            type: "object",
            properties: {
              ran: { type: "boolean" },
              passed: { type: "boolean" },
              errorCount: { type: "integer" },
            },
          },
        },
      },
      details: {
        type: "object",
        properties: {
          schemaErrors: { type: "array", items: { type: "object" } },
          policyViolations: { type: "array", items: { type: "object" } },
          ledgerErrors: { type: "array", items: { type: "string" } },
        },
      },
      attestation: { type: ["object", "null"] },
    },
  },
  diffOpenApi: {
    type: "object",
    required: ["hasBreakingChanges", "breakingCount", "nonBreakingCount", "changes", "summary"],
    properties: {
      hasBreakingChanges: { type: "boolean" },
      breakingCount: { type: "integer" },
      nonBreakingCount: { type: "integer" },
      truncatedByBudget: { type: "boolean" },
      changes: {
        type: "array",
        items: {
          type: "object",
          required: ["severity", "category", "location", "message"],
          properties: {
            severity: { type: "string", enum: ["BREAKING", "NON_BREAKING"] },
            category: { type: "string" },
            location: { type: "string" },
            message: { type: "string" },
          },
        },
      },
      summary: { type: "string" },
    },
  },
  recommendPreview: {
    type: "object",
    required: [
      "need",
      "matchCount",
      "totalCandidatesEvaluated",
      "hasVerifiedMatches",
      "priceRangeUsd",
      "topPreview",
      "paidFullRecommendEndpoint",
    ],
    properties: {
      need: { type: "string" },
      matchCount: { type: "integer" },
      totalCandidatesEvaluated: { type: "integer" },
      hasVerifiedMatches: { type: "boolean" },
      priceRangeUsd: {
        type: ["object", "null"],
        properties: {
          min: { type: "number" },
          max: { type: "number" },
        },
      },
      topPreview: {
        type: ["object", "null"],
        properties: {
          hostHint: { type: "string" },
          method: { type: "string", enum: ["GET", "POST"] },
          network: { type: "string" },
          priceUsd: { type: "number" },
          trustScore: { type: "integer" },
          uniquePayers30d: { type: ["integer", "null"] },
          selfListed: { type: "boolean" },
        },
      },
      paidFullRecommendEndpoint: {
        type: "object",
        properties: {
          method: { type: "string" },
          url: { type: "string" },
          price: { type: "string" },
          zeroChargeWhenEmpty: { type: "boolean" },
        },
      },
      icpAnchorReceiptId: { type: ["string", "null"] },
    },
  },
  x402Recommend: {
    type: "object",
    required: [
      "need",
      "picks",
      "totalCandidatesEvaluated",
      "charged",
      "neutralityPolicy",
      "ledgerProof",
      "recommendationSha256",
      "evaluatedAtUtc",
    ],
    properties: {
      need: { type: "string" },
      totalCandidatesEvaluated: { type: "integer" },
      charged: { type: "boolean" },
      neutralityPolicy: { type: "string", enum: ["ZERO_SELF_PREFERENCE"] },
      picks: {
        type: "array",
        items: {
          type: "object",
          required: [
            "rank",
            "url",
            "origin",
            "method",
            "network",
            "payTo",
            "priceUsd",
            "description",
            "trustScore",
            "relevanceScore",
            "organicEvidence",
            "selfListed",
            "matchedTerms",
            "riskFlags",
          ],
          properties: {
            rank: { type: "integer" },
            url: { type: "string" },
            origin: { type: "string" },
            method: { type: "string", enum: ["GET", "POST"] },
            network: { type: "string" },
            payTo: { type: "string" },
            priceUsd: { type: "number" },
            description: { type: "string" },
            trustScore: { type: "integer", minimum: 0, maximum: 100 },
            relevanceScore: { type: "integer", minimum: 0, maximum: 60 },
            organicEvidence: {
              type: "object",
              properties: {
                settledCalls30d: { type: ["integer", "null"] },
                uniquePayers30d: { type: ["integer", "null"] },
                liveProbed402: { type: "boolean" },
                uptime402Rate: { type: ["number", "null"] },
                emaLatencyMs: { type: ["integer", "null"] },
                washTradeFiltered: { type: "boolean" },
                baitAndSwitchClean: { type: "boolean" },
              },
            },
            selfListed: { type: "boolean" },
            matchedTerms: { type: "array", items: { type: "string" } },
            riskFlags: { type: "array", items: { type: "string" } },
          },
        },
      },
      ledgerProof: {
        type: "object",
        properties: {
          updatedAtUtc: { type: "string" },
          trackedLiveEndpoints: { type: "integer" },
          verifiedCatalogSize: { type: "integer" },
          snapshotSha256: { type: "string" },
          icpAnchorReceiptId: { type: ["string", "null"] },
          verifyUrl: { type: ["string", "null"] },
        },
      },
      recommendationSha256: { type: "string" },
      cryptographicAttestation: { type: "object" },
      evaluatedAtUtc: { type: "string", format: "date-time" },
    },
  },
  deliveryFeedback: {
    type: "object",
    required: [
      "recorded",
      "verifiedOnChain",
      "targetUrl",
      "txHash",
      "outcome",
      "endpointPostPaymentFailures",
      "endpointVerifiedDeliveries",
      "snapshotSha256",
    ],
    properties: {
      recorded: { type: "boolean" },
      verifiedOnChain: { type: "boolean" },
      targetUrl: { type: "string" },
      txHash: { type: "string" },
      payerAddress: { type: ["string", "null"] },
      merchantPayTo: { type: ["string", "null"] },
      settledUsdc: { type: ["number", "null"] },
      outcome: { type: "string", enum: ["DELIVERED_VALID", "POST_PAYMENT_FAILURE"] },
      endpointPostPaymentFailures: { type: "integer" },
      endpointVerifiedDeliveries: { type: "integer" },
      snapshotSha256: { type: "string" },
      reason: { type: "string" },
    },
  },
  x402RoutePlan: {
    type: "object",
    required: [
      "need",
      "charged",
      "readyToExecute",
      "primaryUrl",
      "executableRoutes",
      "quarantinedOut",
      "totalCatalogCandidatesEvaluated",
      "liveProbedCount",
      "neutralityPolicy",
      "ledgerProof",
      "routePlanSha256",
      "cryptographicAttestation",
      "plannedAtUtc",
    ],
    properties: {
      need: { type: "string" },
      charged: { type: "boolean" },
      readyToExecute: { type: "boolean" },
      primaryUrl: { type: ["string", "null"] },
      executableRoutes: {
        type: "array",
        items: {
          type: "object",
          required: ["role", "rank", "url", "method", "verdict", "trustScore", "liveLatencyMs", "paymentTerms"],
          properties: {
            role: { type: "string", enum: ["primary", "fallback_1", "fallback_2"] },
            rank: { type: "integer" },
            url: { type: "string" },
            method: { type: "string", enum: ["GET", "POST"] },
            verdict: { type: "string", enum: ["SAFE_TO_PAY", "CAUTION"] },
            trustScore: { type: "number" },
            liveLatencyMs: { type: "number" },
            paymentTerms: { type: "object" },
            selfListed: { type: "boolean" },
            counterpartyProbe: { type: "object" },
          },
        },
      },
      quarantinedOut: { type: "array", items: { type: "object" } },
      totalCatalogCandidatesEvaluated: { type: "integer" },
      liveProbedCount: { type: "integer" },
      neutralityPolicy: { type: "string" },
      ledgerProof: { type: "object" },
      routePlanSha256: { type: "string" },
      cryptographicAttestation: { type: "object" },
      plannedAtUtc: { type: "string" },
    },
  },
} as const;

export function buildX402Manifest(cfg: DiscoveryConfig) {
  const makeService = (path: string, price: string, description: string) => ({
    method: "POST",
    path,
    url: `${cfg.origin}${path}`,
    description,
    scheme: "exact",
    network: cfg.network,
    asset: BASE_USDC_ASSET,
    payTo: cfg.payTo,
    amount: usdPriceToAtomic(price),
    amountAtomic: usdPriceToAtomic(price),
    priceUsd: stripDollar(price),
    currency: "USDC",
    decimals: 6,
    maxTimeoutSeconds: 300,
    extra: { name: "USD Coin", version: "2" },
    extensions: { bazaar: { discoverable: true } },
  });

  const services = [
    makeService(
      "/v1/state/budget-guard",
      cfg.prices.budgetGuard,
      "Payer-isolated stateful shared budget cap & atomic nonce replay-protection gate backed by Internet Computer (ICP).",
    ),
    makeService(
      "/v1/oracle/x402-counterparty",
      cfg.prices.x402Oracle,
      "Live x402 counterparty trust & ICP-anchored time-series reputation oracle: probes unknown paid endpoints for 402 compliance, official Base USDC asset, wash-trading, bait-and-switch pricing, and historical uptime.",
    ),
    makeService(
      "/v1/x402/recommend",
      cfg.prices.x402Recommend,
      "Neutral, wash-filtered & bait-and-switch-clean x402 API recommendation oracle: returns up to 5 verified paid APIs for any plain-language task need with organic payer evidence and ICP proof (zero charge when 0 matches).",
    ),
    makeService(
      "/v1/x402/route-plan",
      cfg.prices.x402RoutePlan,
      "Parallel-quarantined x402 failover route planner: ranks top wash-filtered candidates and live-probes all candidates in parallel to return an Ed25519-signed primary + fallback execution ticket with locked paymentTerms (zero charge when 0 catalog matches).",
    ),
    makeService(
      "/v1/guard/evm-preflight",
      cfg.prices.evmPreflight,
      "Base Mainnet EVM transaction preflight safety gate: live eth_call simulation, eth_getCode check, and deterministic detection of unlimited approvals, Permit2 traps, and counterfeit USDC.",
    ),
    makeService(
      "/v1/attest/artifact",
      cfg.prices.attestArtifact,
      "Payer-bound deterministic artifact verifier & tamper-proof IC Mainnet attestation oracle with public verification proxy.",
    ),
    makeService(
      "/v1/attest/bundle",
      cfg.prices.attestBundle,
      "High-assurance compliance bundle: atomically verifies JSON Schema + Pre-Action Policy + BigInt Ledger and anchors rulesCommitmentSha256 on IC Mainnet.",
    ),
    makeService(
      "/v1/diff/breaking-openapi",
      cfg.prices.diffOpenApi,
      "Exhaustive deterministic OpenAPI 3.x breaking-change contract auditor with full local $ref and allOf expansion (up to 2 MB specs).",
    ),
  ];

  return {
    version: 1,
    x402Version: 2,
    name: "machine-utility-foundry",
    description:
      "8 pre-settled x402 services + 4 free verification & post-payment slashing endpoints for autonomous AI agents: parallel-quarantined failover route planner, neutral wash-filtered x402 recommender, Ed25519-signed & ICP-anchored counterparty reputation oracle with on-chain delivery slashing, ICP payer-isolated shared budget guard, Base Mainnet EVM preflight safety gate, IC Mainnet attestations, and OpenAPI breaking-change auditing.",
    network: cfg.network,
    facilitator: cfg.facilitatorUrl,
    payTo: cfg.payTo,
    jwks: `${cfg.origin}/.well-known/jwks.json`,
    openapi: `${cfg.origin}/openapi.json`,
    mcp: `${cfg.origin}/mcp`,
    clientSdk: {
      npm: "foundry-x402",
      version: "0.4.8",
      mcpStdioBridge: "npx -y foundry-x402 mcp",
      walletGenerator: "npx -y foundry-x402 new-wallet",
      description:
        "Crash-safe fetch wrapper (default in-memory duplicate-pay guard + optional fsync WAL + stale-RPC-resilient Base L2 auto-reconciliation) + Claude Desktop / Cursor local auto-paying MCP wallet bridge with pre-settlement Ed25519 verdict verification, split-horizon bait-and-switch protection, and automatic post-payment on-chain slashing.",
    },
    freeDiscoveryEndpoints: [
      `GET ${cfg.origin}/v1/oracle/reputation-stats`,
      `GET ${cfg.origin}/v1/x402/recommend-preview?need={task}`,
      `GET ${cfg.origin}/v1/verify/{receiptId}`,
      `POST ${cfg.origin}/v1/oracle/delivery-feedback`,
      `GET ${cfg.origin}/.well-known/jwks.json`,
      `GET ${cfg.origin}/.well-known/mcp.json`,
      `GET ${cfg.origin}/llms.txt`,
    ],
    resources: services.map((s) => `${s.method} ${s.path}`),
    services,
  };
}

export function buildOpenApiSpec(cfg: DiscoveryConfig) {
  const safeEmail = sanitizeContactEmail(cfg.contactEmail);

  const paymentExt = (price: string) => ({
    protocol: "x402",
    x402Version: 2,
    scheme: "exact",
    network: cfg.network,
    price,
    priceUsd: stripDollar(price),
    amountAtomic: usdPriceToAtomic(price),
    asset: BASE_USDC_ASSET,
    payTo: cfg.payTo,
    maxTimeoutSeconds: 300,
    extra: { name: "USD Coin", version: "2" },
  });

  const response402 = {
    description: "Payment Required — inspect Base64 JSON `PAYMENT-REQUIRED` response header and retry with `PAYMENT-SIGNATURE`.",
    headers: {
      "PAYMENT-REQUIRED": {
        description: "Base64-encoded x402 v2 PaymentRequired JSON challenge",
        schema: { type: "string" },
      },
    },
    content: {
      "application/json": {
        schema: {
          type: "object",
          properties: { error: { type: "string" } },
        },
      },
    },
  };

  return {
    openapi: "3.1.0",
    info: {
      title: "Machine Utility Foundry v1.2.6 (x402 + ICP Stateful & Trust Oracles)",
      version: "1.2.6",
      description:
        "8 hardened, pre-settled x402 services + 4 free discovery/verification/feedback endpoints built exclusively for autonomous AI agents on Base Mainnet USDC (plus optional Polygon JPYC) and Internet Computer (ICP).",
      contact: {
        name: "Machine Utility Foundry",
        url: cfg.origin,
        email: safeEmail,
      },
    },
    servers: [{ url: cfg.origin }],
    paths: {
      "/v1/oracle/reputation-stats": {
        get: {
          operationId: "getReputationLedgerStats",
          summary: "[FREE] Live x402 ecosystem reputation ledger statistics & ICP anchor proof",
          responses: {
            "200": {
              description: "Current reputation ledger coverage, sweep count, sample verified endpoints, and IC Mainnet anchor receipt",
              content: { "application/json": { schema: SHARED_OUTPUT_SCHEMAS.reputationStats } },
            },
          },
        },
      },
      "/v1/x402/recommend-preview": {
        get: {
          operationId: "previewX402Recommendation",
          summary: "[FREE] Preview verified wash-filtered x402 API matches & price range before paying",
          parameters: [
            {
              name: "need",
              in: "query",
              required: true,
              schema: { type: "string", minLength: 2, maxLength: 300 },
            },
          ],
          responses: {
            "200": {
              description: "Free availability preview, price range, and top match host hint",
              content: { "application/json": { schema: SHARED_OUTPUT_SCHEMAS.recommendPreview } },
            },
          },
        },
      },
      "/v1/x402/recommend": {
        get: {
          operationId: "recommendX402EndpointsGet",
          summary: "Neutral wash-filtered x402 API recommender (GET ?need=...; zero charge if 0 matches)",
          "x-payment-info": paymentExt(cfg.prices.x402Recommend),
          parameters: [
            {
              name: "need",
              in: "query",
              required: true,
              schema: { type: "string", minLength: 2, maxLength: 300 },
            },
            { name: "maxPriceUsd", in: "query", required: false, schema: { type: "number", minimum: 0 } },
            { name: "network", in: "query", required: false, schema: { type: "string" } },
            { name: "limit", in: "query", required: false, schema: { type: "integer", minimum: 1, maximum: 5 } },
            { name: "excludeSelf", in: "query", required: false, schema: { type: "boolean" } },
          ],
          responses: {
            "200": {
              description: "Up to 5 verified organic x402 endpoints with trust scores and ICP proof",
              content: { "application/json": { schema: SHARED_OUTPUT_SCHEMAS.x402Recommend } },
            },
            "402": response402,
          },
        },
        post: {
          operationId: "recommendX402EndpointsPost",
          summary: "Neutral wash-filtered x402 API recommender (POST JSON; zero charge if 0 matches)",
          "x-payment-info": paymentExt(cfg.prices.x402Recommend),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["need"],
                  properties: {
                    need: { type: "string", minLength: 2, maxLength: 300 },
                    maxPriceUsd: { type: "number", minimum: 0 },
                    network: { type: "string" },
                    method: { type: "string", enum: ["GET", "POST"] },
                    limit: { type: "integer", minimum: 1, maximum: 5 },
                    excludeSelf: { type: "boolean" },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Up to 5 verified organic x402 endpoints with trust scores and ICP proof",
              content: { "application/json": { schema: SHARED_OUTPUT_SCHEMAS.x402Recommend } },
            },
            "402": response402,
          },
        },
      },
      "/v1/verify/{receiptId}": {
        get: {
          operationId: "verifyIcpAttestationReceipt",
          summary: "[FREE] Verify an immutable IC Mainnet attestation receipt by receiptId",
          parameters: [
            {
              name: "receiptId",
              in: "path",
              required: true,
              schema: { type: "string", pattern: "^[a-zA-Z0-9_-]{4,64}$" },
            },
          ],
          responses: {
            "200": {
              description: "Verified IC Mainnet attestation record",
              content: { "application/json": { schema: SHARED_OUTPUT_SCHEMAS.verifyReceipt } },
            },
            "404": { description: "Receipt not found" },
          },
        },
      },
      "/v1/oracle/delivery-feedback": {
        post: {
          operationId: "reportVerifiedX402DeliveryOutcome",
          summary: "[FREE, On-Chain Tx Verified] Report post-payment x402 delivery success or 402-honeypot failure with Base Mainnet txHash proof",
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["targetUrl", "txHash", "outcome", "payerSignature"],
                  properties: {
                    targetUrl: { type: "string", format: "uri", maxLength: 512 },
                    txHash: { type: "string", pattern: "^0x[a-fA-F0-9]{64}$" },
                    outcome: { type: "string", enum: ["DELIVERED_VALID", "POST_PAYMENT_FAILURE"] },
                    payerSignature: { type: "string", pattern: "^0x[a-fA-F0-9]{130}$" },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "On-chain verified delivery reputation update & updated ledger digest",
              content: { "application/json": { schema: SHARED_OUTPUT_SCHEMAS.deliveryFeedback } },
            },
          },
        },
      },
      "/v1/state/budget-guard": {
        post: {
          operationId: "enforceStatefulBudgetGuard",
          summary: "Payer-isolated ICP shared budget cap & atomic replay-nonce guard",
          "x-payment-info": paymentExt(cfg.prices.budgetGuard),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["vaultId", "agentId", "nonce", "action", "amountMicroUsd", "budgetCapMicroUsd"],
                  properties: {
                    vaultId: { type: "string", pattern: "^[a-zA-Z0-9._:-]{1,64}$" },
                    agentId: { type: "string", maxLength: 128 },
                    nonce: { type: "string", maxLength: 128 },
                    action: { type: "string", maxLength: 128 },
                    amountMicroUsd: { type: "integer", minimum: 0 },
                    budgetCapMicroUsd: { type: "integer", minimum: 1 },
                    maxSingleMicroUsd: { type: "integer", minimum: 0 },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Atomic payer-isolated ALLOW/DENY verdict & ICP proof",
              content: { "application/json": { schema: SHARED_OUTPUT_SCHEMAS.budgetGuard } },
            },
            "402": response402,
          },
        },
      },
      "/v1/oracle/x402-counterparty": {
        post: {
          operationId: "probeX402Counterparty",
          summary: "Live x402 counterparty trust, liveness, USDC contract & historical reputation oracle",
          "x-payment-info": paymentExt(cfg.prices.x402Oracle),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["targetUrl"],
                  properties: {
                    targetUrl: { type: "string", format: "uri" },
                    method: { type: "string", enum: ["GET", "POST"] },
                    maxAcceptableUsd: { type: "number", minimum: 0 },
                    catalogQuotedUsd: {
                      type: "number",
                      minimum: 0,
                      description: "Optional advertised catalog price in USD to verify against live 402 bait-and-switch inflation",
                    },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Deterministic 0-100 trust score, SAFE_TO_PAY/CAUTION/DO_NOT_PAY verdict, historical reputation, and findings",
              content: { "application/json": { schema: SHARED_OUTPUT_SCHEMAS.x402Counterparty } },
            },
            "402": response402,
          },
        },
      },
      "/v1/guard/evm-preflight": {
        post: {
          operationId: "runEvmPreflightGuard",
          summary: "Base Mainnet EVM transaction preflight simulator & approval/counterfeit guard",
          "x-payment-info": paymentExt(cfg.prices.evmPreflight),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["from", "to"],
                  properties: {
                    from: { type: "string", pattern: "^0x[a-fA-F0-9]{40}$" },
                    to: { type: "string", pattern: "^0x[a-fA-F0-9]{40}$" },
                    data: { type: "string", description: "0x-prefixed hex calldata" },
                    valueWei: { type: "string", description: "Decimal wei string (default '0')" },
                    expectOfficialBaseUsdc: { type: "boolean" },
                    maxErc20AmountAtomic: { type: "string", description: "Optional max ERC-20 atomic unit cap" },
                    runSimulation: { type: "boolean", description: "Run live Base Mainnet eth_getCode + eth_call simulation (default true)" },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "ALLOW/DENY verdict, ABI decode, live eth_call simulation & risk findings",
              content: { "application/json": { schema: SHARED_OUTPUT_SCHEMAS.evmPreflight } },
            },
            "402": response402,
          },
        },
      },
      "/v1/attest/artifact": {
        post: {
          operationId: "attestArtifactOnChainIcp",
          summary: "Payer-bound deterministic artifact verifier & IC Mainnet attestation oracle",
          "x-payment-info": paymentExt(cfg.prices.attestArtifact),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["agentId", "artifactType", "payload"],
                  properties: {
                    agentId: { type: "string" },
                    artifactType: { type: "string" },
                    payload: {},
                    schema: { type: "object" },
                    draft: { type: "string", enum: ["4", "7", "2019-09", "2020-12"] },
                    policyVersion: { type: "string" },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Payer-bound verified digest and proxied ICP attestation proof",
              content: { "application/json": { schema: SHARED_OUTPUT_SCHEMAS.attestArtifact } },
            },
            "402": response402,
          },
        },
      },
      "/v1/attest/bundle": {
        post: {
          operationId: "runComplianceAttestBundle",
          summary: "All-in-one schema + policy + ledger compliance bundle anchored on IC Mainnet",
          "x-payment-info": paymentExt(cfg.prices.attestBundle),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["agentId", "artifactType", "payload"],
                  properties: {
                    agentId: { type: "string" },
                    artifactType: { type: "string" },
                    action: { type: "string" },
                    amountUsd: { type: "number" },
                    payload: {},
                    schema: { type: "object" },
                    draft: { type: "string", enum: ["4", "7", "2019-09", "2020-12"] },
                    policy: { type: "object" },
                    ledgerEntries: { type: "array", items: { type: "object" } },
                    ledgerPrecision: { type: "integer" },
                    policyVersion: { type: "string" },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Rules commitment hash, check results, and proxied IC Mainnet receipt",
              content: { "application/json": { schema: SHARED_OUTPUT_SCHEMAS.attestBundle } },
            },
            "402": response402,
          },
        },
      },
      "/v1/diff/breaking-openapi": {
        post: {
          operationId: "diffOpenApiContracts",
          summary: "OpenAPI 3.x breaking-change contract diff auditor with full $ref & allOf resolution",
          "x-payment-info": paymentExt(cfg.prices.diffOpenApi),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["previous", "current"],
                  properties: {
                    previous: { type: "object" },
                    current: { type: "object" },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Exhaustive breaking and non-breaking contract changes",
              content: { "application/json": { schema: SHARED_OUTPUT_SCHEMAS.diffOpenApi } },
            },
            "402": response402,
          },
        },
      },
      "/v1/x402/route-plan": {
        post: {
          operationId: "planSafeFailoverRoute",
          summary: "Parallel-quarantined x402 failover route planner (primary + fallbacks with Ed25519 ticket; zero charge if 0 matches)",
          "x-payment-info": paymentExt(cfg.prices.x402RoutePlan),
          requestBody: {
            required: true,
            content: {
              "application/json": {
                schema: {
                  type: "object",
                  required: ["need"],
                  properties: {
                    need: { type: "string", minLength: 2, maxLength: 300 },
                    maxPriceUsd: { type: "number", minimum: 0 },
                    maxRoutes: { type: "integer", minimum: 1, maximum: 3 },
                    method: { type: "string", enum: ["GET", "POST"] },
                    excludeSelf: { type: "boolean" },
                    allowCautionFallback: { type: "boolean" },
                    requireOfficialBaseUsdc: { type: "boolean" },
                  },
                },
              },
            },
          },
          responses: {
            "200": {
              description: "Live-probed, Ed25519-signed primary & fallback x402 execution ticket",
              content: { "application/json": { schema: SHARED_OUTPUT_SCHEMAS.x402RoutePlan } },
            },
            "402": response402,
          },
        },
      },
    },
  };
}

export function buildMcpServerCard(cfg: DiscoveryConfig) {
  return {
    $schema: "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
    name: "io.github.sapphire-japan/machine-utility-foundry",
    title: "Machine Utility Foundry (Safe x402 Wallet & Trust Oracles)",
    description:
      "Auto-paying x402 MCP wallet bridge, honeypot & wash-trade oracle, route failover & ICP guardrails.",
    version: "1.2.6",
    websiteUrl: cfg.origin,
    repository: {
      url: "https://github.com/sapphire-japan/machine-utility-foundry",
      source: "github",
    },
    icons: [
      {
        src: `${cfg.origin}/favicon.svg`,
        mimeType: "image/svg+xml",
        sizes: ["any"],
      },
    ],
    packages: [
      {
        registryType: "npm",
        registryBaseUrl: "https://registry.npmjs.org",
        identifier: "foundry-x402",
        version: "0.4.8",
        runtimeHint: "npx",
        packageArguments: [
          {
            type: "positional",
            value: "mcp",
          },
        ],
        environmentVariables: [
          {
            name: "EVM_PRIVATE_KEY",
            description:
              "Optional isolated Base Mainnet USDC micro-wallet private key (0x...) from `npx -y foundry-x402@0.4.8 new-wallet` for automatic EIP-3009 payment.",
            isRequired: false,
            isSecret: true,
          },
          {
            name: "MAX_PAYMENT_USD",
            description: "Maximum USD allowed on any single paid x402 call.",
            default: "0.05",
            isRequired: false,
          },
          {
            name: "SESSION_BUDGET_USD",
            description: "Maximum cumulative USD spend allowed per MCP session.",
            default: "1.00",
            isRequired: false,
          },
          {
            name: "FOUNDRY_WAL_PATH",
            description:
              "Optional path for the pre-send fsync JSONL payment WAL (default resolves via LOCALAPPDATA, XDG_STATE_HOME, or ~/.foundry-x402/wal.jsonl; set to 'off' or 'none' to disable).",
            isRequired: false,
          },
          {
            name: "FOUNDRY_BASE_URL",
            description: "Optional Machine Utility Foundry origin URL override.",
            default: cfg.origin,
            isRequired: false,
          },
        ],
        transport: {
          type: "stdio",
        },
      },
    ],
    remotes: [
      {
        type: "streamable-http",
        url: `${cfg.origin}/mcp`,
      },
    ],
    _meta: {
      "io.modelcontextprotocol.registry/publisher-provided": {
        x402Manifest: `${cfg.origin}/.well-known/x402`,
        jwks: `${cfg.origin}/.well-known/jwks.json`,
        openapi: `${cfg.origin}/openapi.json`,
        llmsTxt: `${cfg.origin}/llms.txt`,
        reputationStats: `${cfg.origin}/v1/oracle/reputation-stats`,
        recommendPreview: `${cfg.origin}/v1/x402/recommend-preview?need=web+search`,
      },
    },
  };
}

export function buildLlmsTxt(cfg: DiscoveryConfig): string {
  return [
    "# Machine Utility Foundry (v1.2.6)",
    "",
    "> 4 free discovery/verification/feedback endpoints + 8 hardened, pre-settled, fail-closed x402 utilities for autonomous AI agents on Base Mainnet USDC (plus optional Polygon JPYC) and Internet Computer (ICP).",
    "",
    `- Payment Protocol: x402 v2 (exact USDC on ${cfg.network}, asset ${BASE_USDC_ASSET}, payTo ${cfg.payTo})`,
    `- OpenAPI 3.1 Spec (full input/output schemas): ${cfg.origin}/openapi.json`,
    `- Public Ed25519 Verdict JWKS: ${cfg.origin}/.well-known/jwks.json`,
    `- x402 Manifest: ${cfg.origin}/.well-known/x402`,
    `- MCP Server Card: ${cfg.origin}/.well-known/mcp.json`,
    `- MCP Streamable HTTP Hub & Paid Bridge: POST ${cfg.origin}/mcp (4 free tools + 8 paid x402 tools; supports official @x402/mcp _meta['x402/payment'])`,
    "",
    "## Free Endpoints (No Payment Required — Test Immediately)",
    `- GET ${cfg.origin}/v1/oracle/reputation-stats - Live x402 ecosystem reputation ledger stats, wash-trade counts, sample healthy endpoints, & IC Mainnet anchor receipt`,
    `- GET ${cfg.origin}/v1/x402/recommend-preview?need={task} - Free preview of verified multi-payer x402 API matches & price range before paying`,
    `- GET ${cfg.origin}/v1/verify/{receiptId} - Verify any immutable IC Mainnet attestation receipt`,
    `- POST ${cfg.origin}/v1/oracle/delivery-feedback - Free Base Mainnet tx-receipt verified post-payment delivery & 402-honeypot slashing oracle`,
    "",
    "## Drop-In Client Safety SDK & Claude/Cursor Auto-Pay MCP Bridge (`foundry-x402@0.4.8`)",
    "- Package: `foundry-x402` (`npm install foundry-x402` or local MCP bridge `npx -y foundry-x402 mcp`)",
    "- Wallet Generator: `npx -y foundry-x402 new-wallet` (generates an isolated Base Mainnet USDC wallet in memory and prints ready-to-paste Claude Desktop / Cursor `mcpServers` JSON with `EVM_PRIVATE_KEY`, `MAX_PAYMENT_USD`, and `SESSION_BUDGET_USD`; fund $1-$3 Base USDC with 0 ETH gas needed)",
    "- Fail-Closed Ambiguous Settlement (`OUTCOME_UNKNOWN`): `fetchWithSafeFailover` throws `X402OutcomeUnknownError` and halts before touching any fallback endpoint whenever a post-sign request drops or returns HTTP non-2xx (even if `PAYMENT-RESPONSE` is present). `createSafeX402Fetch` and `FoundryLocalMcpBridge` enable `InMemoryPaymentAttemptStore` by default to block duplicate retries.",
    "- Stale-RPC-Resilient Base L2 Auto-Reconciliation: `reconcileBaseUsdcAuthorization({ authorizer, nonce, validBefore, maxBlockAgeSec })` pins `eth_getBlockByNumber` + `USDC.authorizationState` to the same block & node (skipping stale replicas >120s old, 120s future-drift cap, 6s sequencer buffer), and both `safeFetch` and `foundry-x402 mcp` automatically reconcile unresolved WAL entries before retrying (with a 120s cooldown when `RECONCILED_SETTLED`).",
    "- Crash-Safe Pre-Send WAL: `FileWriteAheadPaymentStore` (Node/MCP `fsync` JSONL; enabled automatically in `foundry-x402 mcp` via `FOUNDRY_WAL_PATH` resolving `LOCALAPPDATA` / `XDG_STATE_HOME` / `~/.foundry-x402/wal.jsonl`, `'off'` or `'none'` disables) and `InMemoryPaymentAttemptStore` (default in `createSafeX402Fetch` / Workers) persist `SIGNED_IN_FLIGHT` before outbound socket I/O.",
    "- Per-Endpoint Dynamic Price Tolerance: configure `maxDynamicPriceMultiplierByEndpoint` (exact normalized URL first, then lowercase hostname; still bounded by `maxAcceptableUsd`) alongside `maxDynamicPriceMultiplier` (default `5`).",
    "",
    "## For x402 API Providers (Docs Integration Snippets)",
    "- Claude Desktop / Cursor wallet setup (fund $1-$3 Base USDC, 0 ETH gas, then paste printed JSON into MCP config): `npx -y foundry-x402 new-wallet` -> invoke any `https://` x402 endpoint via `safe_x402_request`.",
    "- TypeScript safe client (adjust `maxAcceptableUsd` to your endpoint price; set `paidProbeThresholdUsd: 0.01` to skip the $0.005 Foundry Oracle check on sub-cent micro-calls): `import { createBaseUsdcPaymentAdapter, createSafeX402Fetch } from \"foundry-x402\"; const safeFetch = createSafeX402Fetch({ paymentAdapter: createBaseUsdcPaymentAdapter(process.env.EVM_PRIVATE_KEY!), maxAcceptableUsd: 0.10, paidProbeThresholdUsd: 0.01 });`",
    "",
    "## Paid Endpoints (HTTP 402 -> Settle Base USDC -> 200 OK)",
    `- GET|POST ${cfg.origin}/v1/x402/recommend (${cfg.prices.x402Recommend}) - Neutral wash-filtered x402 API recommender (ZERO charge if 0 verified endpoints match)`,
    `- POST ${cfg.origin}/v1/x402/route-plan (${cfg.prices.x402RoutePlan}) - Parallel-quarantined x402 failover route planner returning live-probed primary + fallback execution ticket (ZERO charge if 0 matches)`,
    `- POST ${cfg.origin}/v1/state/budget-guard (${cfg.prices.budgetGuard}) - Payer-isolated ICP shared budget cap & atomic nonce replay guard`,
    `- POST ${cfg.origin}/v1/oracle/x402-counterparty (${cfg.prices.x402Oracle}) - Live x402 counterparty liveness, USDC contract, bait-and-switch, wash-trade & historical trust score oracle`,
    `- POST ${cfg.origin}/v1/guard/evm-preflight (${cfg.prices.evmPreflight}) - Base Mainnet eth_call simulator & unlimited approve/Permit2/EIP-3009/counterfeit USDC guard`,
    `- POST ${cfg.origin}/v1/attest/artifact (${cfg.prices.attestArtifact}) - Payer-bound deterministic artifact verifier + IC Mainnet proof`,
    `- POST ${cfg.origin}/v1/attest/bundle (${cfg.prices.attestBundle}) - Atomic schema + policy + ledger compliance bundle + IC Mainnet proof`,
    `- POST ${cfg.origin}/v1/diff/breaking-openapi (${cfg.prices.diffOpenApi}) - OpenAPI 3.x breaking-change auditor ($ref & allOf, up to 2 MB)`,
    "",
  ].join("\n");
}
