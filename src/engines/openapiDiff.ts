/**
 * Hardened OpenAPI 3.x Breaking-Change Diff Auditor (v1.0.1).
 *
 * Security & Performance upgrades:
 *  - Per-document `$ref` memoization cache prevents exponential re-traversal on
 *    large 2 MB specs with shared `#/components/schemas/*` references, staying
 *    safely inside Cloudflare Workers' 10ms CPU budget.
 *  - Hard node-visit budget (`MAX_VISITED_NODES = 15000`) + depth cap (`32`).
 *  - Supports path-level shared `parameters` inheritance and `200`/`201`/`202`/`204` responses.
 */

type JsonObject = Record<string, unknown>;

export interface OpenApiDiffRequest {
  previous: JsonObject;
  current: JsonObject;
}

export interface ContractChange {
  severity: "BREAKING" | "NON_BREAKING";
  category: string;
  location: string;
  message: string;
}

export interface OpenApiDiffResult {
  hasBreakingChanges: boolean;
  breakingCount: number;
  nonBreakingCount: number;
  truncatedByBudget?: boolean;
  changes: ContractChange[];
  summary: string;
}

const HTTP_METHODS = ["get", "post", "put", "patch", "delete", "head", "options"];
const SUCCESS_CODES = ["200", "201", "202", "204"];
const MAX_DIFF_DEPTH = 32;
const MAX_VISITED_NODES = 15000;

interface TraversalContext {
  oldRoot: JsonObject;
  newRoot: JsonObject;
  oldRefCache: Map<string, JsonObject | null>;
  newRefCache: Map<string, JsonObject | null>;
  visitedNodes: number;
  truncated: boolean;
}

function isObj(v: unknown): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function resolveJsonPointer(root: JsonObject, ref: string): unknown {
  if (!ref.startsWith("#/")) return undefined;
  const parts = ref
    .slice(2)
    .split("/")
    .map((p) => p.replace(/~1/g, "/").replace(/~0/g, "~"));
  let cur: unknown = root;
  for (const part of parts) {
    if (!isObj(cur) || !(part in cur)) return undefined;
    cur = cur[part];
  }
  return cur;
}

function derefSchema(
  node: unknown,
  root: JsonObject,
  refCache: Map<string, JsonObject | null>,
  seenRefs: Set<string>,
  depth: number,
): JsonObject | null {
  if (!isObj(node) || depth > MAX_DIFF_DEPTH) return null;

  let resolved: JsonObject = node;
  if (typeof node.$ref === "string") {
    const ref = node.$ref;
    if (seenRefs.has(ref)) return null; // Cycle guard
    if (refCache.has(ref)) {
      return refCache.get(ref) ?? null;
    }
    const target = resolveJsonPointer(root, ref);
    if (!isObj(target)) {
      refCache.set(ref, null);
      return null;
    }
    const nextSeen = new Set(seenRefs);
    nextSeen.add(ref);
    const inner = derefSchema(target, root, refCache, nextSeen, depth + 1);
    refCache.set(ref, inner);
    if (!inner) return null;
    resolved = inner;
  }

  if (Array.isArray(resolved.allOf)) {
    const mergedProps: JsonObject = isObj(resolved.properties) ? { ...resolved.properties } : {};
    const mergedReq = new Set<string>(
      Array.isArray(resolved.required) ? resolved.required.map(String) : [],
    );
    let inferredType = resolved.type;
    for (const sub of resolved.allOf) {
      const subObj = derefSchema(sub, root, refCache, seenRefs, depth + 1);
      if (!subObj) continue;
      if (!inferredType && subObj.type) inferredType = subObj.type;
      if (isObj(subObj.properties)) {
        Object.assign(mergedProps, subObj.properties);
      }
      if (Array.isArray(subObj.required)) {
        for (const r of subObj.required) mergedReq.add(String(r));
      }
    }
    return {
      ...resolved,
      ...(inferredType ? { type: inferredType } : {}),
      properties: mergedProps,
      required: Array.from(mergedReq),
    };
  }

  return resolved;
}

function diffSchemaNode(
  oldRaw: unknown,
  newRaw: unknown,
  ctx: TraversalContext,
  location: string,
  direction: "request" | "response",
  changes: ContractChange[],
  depth = 0,
): void {
  if (depth > MAX_DIFF_DEPTH) return;
  ctx.visitedNodes += 1;
  if (ctx.visitedNodes > MAX_VISITED_NODES) {
    ctx.truncated = true;
    return;
  }

  const oldNode = derefSchema(oldRaw, ctx.oldRoot, ctx.oldRefCache, new Set(), depth);
  const newNode = derefSchema(newRaw, ctx.newRoot, ctx.newRefCache, new Set(), depth);
  if (!oldNode || !newNode) return;

  if (oldNode.type && newNode.type && oldNode.type !== newNode.type) {
    changes.push({
      severity: "BREAKING",
      category: "SCHEMA_TYPE_CHANGED",
      location,
      message: `Type changed from "${String(oldNode.type)}" to "${String(newNode.type)}"`,
    });
  }

  if (Array.isArray(oldNode.enum) && Array.isArray(newNode.enum)) {
    const newSet = new Set(newNode.enum.map((x) => JSON.stringify(x)));
    for (const oldVal of oldNode.enum) {
      if (!newSet.has(JSON.stringify(oldVal))) {
        changes.push({
          severity: "BREAKING",
          category: "ENUM_VALUE_REMOVED",
          location,
          message: `Enum value ${JSON.stringify(oldVal)} was removed`,
        });
      }
    }
  }

  const oldReq = new Set(Array.isArray(oldNode.required) ? oldNode.required.map(String) : []);
  const newReq = new Set(Array.isArray(newNode.required) ? newNode.required.map(String) : []);

  if (direction === "request") {
    for (const r of newReq) {
      if (!oldReq.has(r)) {
        changes.push({
          severity: "BREAKING",
          category: "REQUEST_FIELD_BECAME_REQUIRED",
          location: `${location}.${r}`,
          message: `Request property "${r}" became required`,
        });
      }
    }
  } else {
    for (const r of oldReq) {
      if (!newReq.has(r)) {
        changes.push({
          severity: "BREAKING",
          category: "RESPONSE_REQUIRED_FIELD_DROPPED",
          location: `${location}.${r}`,
          message: `Response property "${r}" is no longer guaranteed required`,
        });
      }
    }
  }

  const oldProps = isObj(oldNode.properties) ? oldNode.properties : {};
  const newProps = isObj(newNode.properties) ? newNode.properties : {};

  for (const propName of Object.keys(oldProps)) {
    if (ctx.truncated) return;
    if (!(propName in newProps)) {
      changes.push({
        severity: "BREAKING",
        category:
          direction === "response" ? "RESPONSE_PROPERTY_REMOVED" : "REQUEST_PROPERTY_REMOVED",
        location: `${location}.${propName}`,
        message: `${direction} property "${propName}" was removed`,
      });
    } else {
      diffSchemaNode(
        oldProps[propName],
        newProps[propName],
        ctx,
        `${location}.${propName}`,
        direction,
        changes,
        depth + 1,
      );
    }
  }

  for (const propName of Object.keys(newProps)) {
    if (!(propName in oldProps)) {
      changes.push({
        severity: "NON_BREAKING",
        category: "PROPERTY_ADDED",
        location: `${location}.${propName}`,
        message: `${direction} property "${propName}" was added`,
      });
    }
  }

  if (oldNode.items && newNode.items && !ctx.truncated) {
    diffSchemaNode(
      oldNode.items,
      newNode.items,
      ctx,
      `${location}[]`,
      direction,
      changes,
      depth + 1,
    );
  }
}

export function diffOpenApiContracts(req: OpenApiDiffRequest): OpenApiDiffResult {
  const changes: ContractChange[] = [];
  const oldRoot = isObj(req.previous) ? req.previous : {};
  const newRoot = isObj(req.current) ? req.current : {};
  const ctx: TraversalContext = {
    oldRoot,
    newRoot,
    oldRefCache: new Map(),
    newRefCache: new Map(),
    visitedNodes: 0,
    truncated: false,
  };

  const oldPaths = isObj(oldRoot.paths) ? oldRoot.paths : {};
  const newPaths = isObj(newRoot.paths) ? newRoot.paths : {};

  const collectParams = (
    pathItem: JsonObject,
    op: JsonObject,
    root: JsonObject,
    cache: Map<string, JsonObject | null>,
  ): Map<string, JsonObject> => {
    const map = new Map<string, JsonObject>();
    const rawList = [
      ...(Array.isArray(pathItem.parameters) ? pathItem.parameters : []),
      ...(Array.isArray(op.parameters) ? op.parameters : []),
    ];
    for (const p of rawList) {
      const resolved = derefSchema(p, root, cache, new Set(), 0);
      if (isObj(resolved)) {
        const key = `${String(resolved.in ?? "")}:${String(resolved.name ?? "")}`;
        map.set(key, resolved); // Operation-level overrides path-level
      }
    }
    return map;
  };

  for (const pathKey of Object.keys(oldPaths)) {
    if (ctx.truncated) break;
    if (!(pathKey in newPaths)) {
      changes.push({
        severity: "BREAKING",
        category: "PATH_REMOVED",
        location: pathKey,
        message: `Endpoint path "${pathKey}" was removed`,
      });
      continue;
    }

    const oldPathItem = isObj(oldPaths[pathKey]) ? oldPaths[pathKey] : {};
    const newPathItem = isObj(newPaths[pathKey]) ? newPaths[pathKey] : {};

    for (const method of HTTP_METHODS) {
      if (ctx.truncated) break;
      const oldOp = oldPathItem[method];
      const newOp = newPathItem[method];
      const opLoc = `${method.toUpperCase()} ${pathKey}`;

      if (oldOp && !newOp) {
        changes.push({
          severity: "BREAKING",
          category: "METHOD_REMOVED",
          location: opLoc,
          message: `HTTP method ${method.toUpperCase()} was removed from "${pathKey}"`,
        });
        continue;
      }

      if (!oldOp && newOp) {
        changes.push({
          severity: "NON_BREAKING",
          category: "METHOD_ADDED",
          location: opLoc,
          message: `HTTP method ${method.toUpperCase()} was added to "${pathKey}"`,
        });
        continue;
      }

      if (!isObj(oldOp) || !isObj(newOp)) continue;

      const oldParamMap = collectParams(oldPathItem, oldOp, oldRoot, ctx.oldRefCache);
      const newParamMap = collectParams(newPathItem, newOp, newRoot, ctx.newRefCache);

      for (const [k, oldP] of oldParamMap.entries()) {
        const newP = newParamMap.get(k);
        if (!newP) {
          changes.push({
            severity: "BREAKING",
            category: "PARAMETER_REMOVED",
            location: `${opLoc} param(${k})`,
            message: `Parameter "${k}" was removed`,
          });
        } else {
          if (!oldP.required && newP.required) {
            changes.push({
              severity: "BREAKING",
              category: "PARAMETER_BECAME_REQUIRED",
              location: `${opLoc} param(${k})`,
              message: `Parameter "${k}" became required`,
            });
          }
          diffSchemaNode(
            oldP.schema,
            newP.schema,
            ctx,
            `${opLoc} param(${k})`,
            "request",
            changes,
          );
        }
      }

      for (const [k, newP] of newParamMap.entries()) {
        if (!oldParamMap.has(k)) {
          changes.push({
            severity: newP.required ? "BREAKING" : "NON_BREAKING",
            category: newP.required ? "REQUIRED_PARAMETER_ADDED" : "OPTIONAL_PARAMETER_ADDED",
            location: `${opLoc} param(${k})`,
            message: `New ${newP.required ? "required" : "optional"} parameter "${k}" was added`,
          });
        }
      }

      const oldReqBody = derefSchema(oldOp.requestBody, oldRoot, ctx.oldRefCache, new Set(), 0);
      const newReqBody = derefSchema(newOp.requestBody, newRoot, ctx.newRefCache, new Set(), 0);
      const oldReqSchema =
        oldReqBody &&
        isObj(oldReqBody.content) &&
        isObj(oldReqBody.content["application/json"])
          ? (oldReqBody.content["application/json"] as JsonObject).schema
          : undefined;
      const newReqSchema =
        newReqBody &&
        isObj(newReqBody.content) &&
        isObj(newReqBody.content["application/json"])
          ? (newReqBody.content["application/json"] as JsonObject).schema
          : undefined;

      if (oldReqSchema && newReqSchema) {
        diffSchemaNode(
          oldReqSchema,
          newReqSchema,
          ctx,
          `${opLoc} requestBody`,
          "request",
          changes,
        );
      }

      const oldResponses = isObj(oldOp.responses) ? oldOp.responses : {};
      const newResponses = isObj(newOp.responses) ? newOp.responses : {};
      for (const statusCode of SUCCESS_CODES) {
        const oldResp = derefSchema(oldResponses[statusCode], oldRoot, ctx.oldRefCache, new Set(), 0);
        const newResp = derefSchema(newResponses[statusCode], newRoot, ctx.newRefCache, new Set(), 0);
        if (oldResp && !newResp) {
          changes.push({
            severity: "BREAKING",
            category: "SUCCESS_RESPONSE_REMOVED",
            location: `${opLoc} response(${statusCode})`,
            message: `Success response status ${statusCode} was removed`,
          });
        } else if (oldResp && newResp) {
          const oldRespSchema =
            isObj(oldResp.content) && isObj(oldResp.content["application/json"])
              ? (oldResp.content["application/json"] as JsonObject).schema
              : undefined;
          const newRespSchema =
            isObj(newResp.content) && isObj(newResp.content["application/json"])
              ? (newResp.content["application/json"] as JsonObject).schema
              : undefined;
          if (oldRespSchema && newRespSchema) {
            diffSchemaNode(
              oldRespSchema,
              newRespSchema,
              ctx,
              `${opLoc} response(${statusCode})`,
              "response",
              changes,
            );
          }
        }
      }
    }
  }

  for (const pathKey of Object.keys(newPaths)) {
    if (!(pathKey in oldPaths)) {
      changes.push({
        severity: "NON_BREAKING",
        category: "PATH_ADDED",
        location: pathKey,
        message: `Endpoint path "${pathKey}" was added`,
      });
    }
  }

  const breakingCount = changes.filter((c) => c.severity === "BREAKING").length;
  const nonBreakingCount = changes.length - breakingCount;

  return {
    hasBreakingChanges: breakingCount > 0,
    breakingCount,
    nonBreakingCount,
    ...(ctx.truncated ? { truncatedByBudget: true } : {}),
    changes,
    summary:
      breakingCount > 0
        ? `Detected ${breakingCount} BREAKING and ${nonBreakingCount} non-breaking contract change(s).`
        : `No breaking changes detected (${nonBreakingCount} non-breaking change(s)).`,
  };
}
