/**
 * Upgraded OpenAPI 3.x Breaking-Change Diff Auditor (v1.0).
 *
 * Audit fixes:
 *  - Full local JSON Pointer `$ref` resolution (`#/components/schemas/...`, `#/components/parameters/...`)
 *    with cycle protection and hard recursion depth cap (16) to defeat CPU exhaustion.
 *  - Merges `allOf` subschemas deterministically before diffing properties & required fields.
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
  changes: ContractChange[];
  summary: string;
}

const HTTP_METHODS = ["get", "post", "put", "patch", "delete", "head", "options"];
const MAX_DIFF_DEPTH = 16;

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
  seenRefs: Set<string>,
  depth: number,
): JsonObject | null {
  if (!isObj(node) || depth > MAX_DIFF_DEPTH) return null;

  let resolved: JsonObject = node;
  if (typeof node.$ref === "string") {
    if (seenRefs.has(node.$ref)) return null; // Cycle guard
    const target = resolveJsonPointer(root, node.$ref);
    if (!isObj(target)) return null;
    const nextSeen = new Set(seenRefs);
    nextSeen.add(node.$ref);
    const inner = derefSchema(target, root, nextSeen, depth + 1);
    if (!inner) return null;
    resolved = inner;
  }

  // Merge `allOf` deterministically into a single flat schema view
  if (Array.isArray(resolved.allOf)) {
    const mergedProps: JsonObject = isObj(resolved.properties) ? { ...resolved.properties } : {};
    const mergedReq = new Set<string>(
      Array.isArray(resolved.required) ? resolved.required.map(String) : [],
    );
    for (const sub of resolved.allOf) {
      const subObj = derefSchema(sub, root, seenRefs, depth + 1);
      if (!subObj) continue;
      if (isObj(subObj.properties)) {
        Object.assign(mergedProps, subObj.properties);
      }
      if (Array.isArray(subObj.required)) {
        for (const r of subObj.required) mergedReq.add(String(r));
      }
    }
    return {
      ...resolved,
      properties: mergedProps,
      required: Array.from(mergedReq),
    };
  }

  return resolved;
}

function diffSchemaNode(
  oldRaw: unknown,
  newRaw: unknown,
  oldRoot: JsonObject,
  newRoot: JsonObject,
  location: string,
  direction: "request" | "response",
  changes: ContractChange[],
  depth = 0,
): void {
  if (depth > MAX_DIFF_DEPTH) return;
  const oldNode = derefSchema(oldRaw, oldRoot, new Set(), depth);
  const newNode = derefSchema(newRaw, newRoot, new Set(), depth);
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
        oldRoot,
        newRoot,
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

  if (oldNode.items && newNode.items) {
    diffSchemaNode(
      oldNode.items,
      newNode.items,
      oldRoot,
      newRoot,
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
  const oldPaths = isObj(oldRoot.paths) ? oldRoot.paths : {};
  const newPaths = isObj(newRoot.paths) ? newRoot.paths : {};

  for (const pathKey of Object.keys(oldPaths)) {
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

      const resolveParam = (p: unknown, root: JsonObject) =>
        derefSchema(p, root, new Set(), 0);

      const oldParams = Array.isArray(oldOp.parameters)
        ? oldOp.parameters.map((p) => resolveParam(p, oldRoot)).filter(isObj)
        : [];
      const newParams = Array.isArray(newOp.parameters)
        ? newOp.parameters.map((p) => resolveParam(p, newRoot)).filter(isObj)
        : [];
      const paramKey = (p: JsonObject) => `${String(p.in ?? "")}:${String(p.name ?? "")}`;
      const oldParamMap = new Map(oldParams.map((p) => [paramKey(p), p]));
      const newParamMap = new Map(newParams.map((p) => [paramKey(p), p]));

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
            oldRoot,
            newRoot,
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

      const oldReqSchema =
        isObj(oldOp.requestBody) &&
        isObj(oldOp.requestBody.content) &&
        isObj(oldOp.requestBody.content["application/json"])
          ? (oldOp.requestBody.content["application/json"] as JsonObject).schema
          : undefined;
      const newReqSchema =
        isObj(newOp.requestBody) &&
        isObj(newOp.requestBody.content) &&
        isObj(newOp.requestBody.content["application/json"])
          ? (newOp.requestBody.content["application/json"] as JsonObject).schema
          : undefined;

      if (oldReqSchema && newReqSchema) {
        diffSchemaNode(
          oldReqSchema,
          newReqSchema,
          oldRoot,
          newRoot,
          `${opLoc} requestBody`,
          "request",
          changes,
        );
      }

      const oldResponses = isObj(oldOp.responses) ? oldOp.responses : {};
      const newResponses = isObj(newOp.responses) ? newOp.responses : {};
      for (const statusCode of ["200", "201"]) {
        const oldResp = oldResponses[statusCode];
        const newResp = newResponses[statusCode];
        if (oldResp && !newResp) {
          changes.push({
            severity: "BREAKING",
            category: "SUCCESS_RESPONSE_REMOVED",
            location: `${opLoc} response(${statusCode})`,
            message: `Success response status ${statusCode} was removed`,
          });
        } else if (isObj(oldResp) && isObj(newResp)) {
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
              oldRoot,
              newRoot,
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
    changes,
    summary:
      breakingCount > 0
        ? `Detected ${breakingCount} BREAKING and ${nonBreakingCount} non-breaking contract change(s).`
        : `No breaking changes detected (${nonBreakingCount} non-breaking change(s)).`,
  };
}
