#!/usr/bin/env node
/**
 * Synchronizes shared hardened engines & security primitives from `src/` into
 * `apify-actor/src/` so the Docker build context never drifts from the Worker.
 */
import { copyFileSync, mkdirSync, rmSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { fileURLToPath } from "node:url";

const root = join(dirname(fileURLToPath(import.meta.url)), "..");

const SHARED_FILES = [
  ["src/security.ts", "apify-actor/src/security.ts"],
  ["src/data/reputationSnapshot.ts", "apify-actor/src/data/reputationSnapshot.ts"],
  ["src/data/verifiedCatalogSeed.ts", "apify-actor/src/data/verifiedCatalogSeed.ts"],
  ["src/engines/canonical.ts", "apify-actor/src/engines/canonical.ts"],
  ["src/engines/evmPreflight.ts", "apify-actor/src/engines/evmPreflight.ts"],
  ["src/engines/x402Counterparty.ts", "apify-actor/src/engines/x402Counterparty.ts"],
  ["src/engines/x402Recommend.ts", "apify-actor/src/engines/x402Recommend.ts"],
  ["src/engines/openapiDiff.ts", "apify-actor/src/engines/openapiDiff.ts"],
];

const DEPRECATED_FILES = [
  "src/engines/cron.ts",
  "src/engines/dagSolver.ts",
  "src/engines/intervals.ts",
  "apify-actor/src/engines/bundleAttest.ts",
  "apify-actor/src/engines/cron.ts",
  "apify-actor/src/engines/dagSolver.ts",
  "apify-actor/src/engines/icpBridge.ts",
  "apify-actor/src/engines/intervals.ts",
  "apify-actor/src/engines/ledger.ts",
  "apify-actor/src/engines/policy.ts",
  "apify-actor/src/engines/schema.ts",
];

for (const rel of DEPRECATED_FILES) {
  const target = join(root, rel);
  if (existsSync(target)) {
    rmSync(target, { force: true });
  }
}

for (const [srcRel, destRel] of SHARED_FILES) {
  const srcPath = join(root, srcRel);
  const destPath = join(root, destRel);
  mkdirSync(dirname(destPath), { recursive: true });
  copyFileSync(srcPath, destPath);
}

console.log(`Synced ${SHARED_FILES.length} hardened modules to apify-actor/src and pruned deprecated files.`);
