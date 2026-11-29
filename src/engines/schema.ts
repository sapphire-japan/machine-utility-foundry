import { Validator, type Schema } from "@cfworker/json-schema";
import { canonicalHash } from "./canonical.js";
import { assertSafeJsonSchema } from "../security.js";

export type SchemaDraft = "4" | "7" | "2019-09" | "2020-12";

export interface SchemaValidationRequest {
  schema: Schema;
  payload: unknown;
  draft?: SchemaDraft;
  shortCircuit?: boolean;
}

export interface CompactValidationError {
  path: string;
  keyword: string;
  keywordPath: string;
  message: string;
}

export interface SchemaValidationResult {
  valid: boolean;
  draft: SchemaDraft;
  errorCount: number;
  errors: CompactValidationError[];
  repairPromptHint: string | null;
  digests: {
    schemaSha256: string;
    payloadSha256: string;
  };
}

export async function validateJsonSchema(
  req: SchemaValidationRequest,
): Promise<SchemaValidationResult> {
  // Enforce ReDoS & remote-$ref safety before compiling schema
  assertSafeJsonSchema(req.schema);

  const draft: SchemaDraft = req.draft ?? "2020-12";
  const shortCircuit = req.shortCircuit ?? false;

  const validator = new Validator(req.schema, draft, shortCircuit);
  const result = validator.validate(req.payload);

  const errors: CompactValidationError[] = result.errors.map((e) => ({
    path: e.instanceLocation || "#",
    keyword: e.keyword,
    keywordPath: e.keywordLocation,
    message: e.error,
  }));

  const [{ sha256: schemaSha256 }, { sha256: payloadSha256 }] = await Promise.all([
    canonicalHash(req.schema),
    canonicalHash(req.payload),
  ]);

  const repairPromptHint =
    errors.length === 0
      ? null
      : `Fix ${errors.length} schema violation(s): ` +
        errors
          .slice(0, 5)
          .map((e) => `[${e.path}] (${e.keyword}) ${e.message}`)
          .join("; ");

  return {
    valid: result.valid,
    draft,
    errorCount: errors.length,
    errors,
    repairPromptHint,
    digests: {
      schemaSha256,
      payloadSha256,
    },
  };
}
