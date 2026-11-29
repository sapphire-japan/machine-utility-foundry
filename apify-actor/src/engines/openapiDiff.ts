/**
 * Gen-2 Engine 2: Deterministic OpenAPI 3.x Breaking-Change Diff Auditor.
 * Exhaustively detects API contract regressions that LLMs routinely miss
 * (removed paths/methods, newly required parameters/properties, type narrowing,
 * removed enum values, response field regressions).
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

function isObj(v: unknown): v is JsonObject {
  return typeof v === "object" && v !== null && !Array.isArray(v);
}

function diffSchemaNode(
  oldNode: unknown,
  newNode: unknown,
  location: string,
  direction: "request" | "response",
  changes: ContractChange[],
): void {
  if (!isObj(oldNode) || !isObj(newNode)) return;

  // Type change
  if (oldNode.type && newNode.type && oldNode.type !== newNode.type) {
    changes.push({
      severity: "BREAKING",
      category: "SCHEMA_TYPE_CHANGED",
      location,
      message: `Type changed from "${String(oldNode.type)}" to "${String(newNode.type)}"`,
    });
  }

  // Enum value removal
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

  // Required fields diff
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

  // Properties diff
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
        `${location}.${propName}`,
        direction,
        changes,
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

  // Array items recursion
  if (oldNode.items && newNode.items) {
    diffSchemaNode(oldNode.items, newNode.items, `${location}[]`, direction, changes);
  }
}

export function diffOpenApiContracts(req: OpenApiDiffRequest): OpenApiDiffResult {
  const changes: ContractChange[] = [];
  const oldPaths = isObj(req.previous?.paths) ? req.previous.paths : {};
  const newPaths = isObj(req.current?.paths) ? req.current.paths : {};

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

      // Parameters diff
      const oldParams = Array.isArray(oldOp.parameters) ? oldOp.parameters.filter(isObj) : [];
      const newParams = Array.isArray(newOp.parameters) ? newOp.parameters.filter(isObj) : [];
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
          diffSchemaNode(oldP.schema, newP.schema, `${opLoc} param(${k})`, "request", changes);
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

      // Request body JSON schema diff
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
        diffSchemaNode(oldReqSchema, newReqSchema, `${opLoc} requestBody`, "request", changes);
      }

      // 200 / 201 JSON response schema diff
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
