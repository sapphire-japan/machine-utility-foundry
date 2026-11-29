/**
 * Gen-2 Engine 3: Deterministic Task DAG Solver (Topological Stages, Critical Path,
 * Cycle Detection & Budget Constraint Check) for Multi-Agent Orchestration.
 */

export interface DagTask {
  id: string;
  durationSec?: number;
  costUsd?: number;
  dependsOn?: string[];
}

export interface DagSolveRequest {
  tasks: DagTask[];
  maxBudgetUsd?: number;
}

export interface DagSolveResult {
  valid: boolean;
  hasCycle: boolean;
  cycleNodes: string[];
  missingDependencies: { taskId: string; missingDep: string }[];
  executionStages: string[][];
  topologicalOrder: string[];
  criticalPath: string[];
  totalSequentialDurationSec: number;
  minParallelDurationSec: number;
  totalCostUsd: number;
  withinBudget: boolean;
  error: string | null;
}

export function solveTaskDag(req: DagSolveRequest): DagSolveResult {
  if (!Array.isArray(req.tasks) || req.tasks.length === 0) {
    return {
      valid: false,
      hasCycle: false,
      cycleNodes: [],
      missingDependencies: [],
      executionStages: [],
      topologicalOrder: [],
      criticalPath: [],
      totalSequentialDurationSec: 0,
      minParallelDurationSec: 0,
      totalCostUsd: 0,
      withinBudget: true,
      error: "tasks must be a non-empty array",
    };
  }

  const taskMap = new Map<string, DagTask>();
  for (const t of req.tasks) {
    if (!t.id || typeof t.id !== "string") {
      return {
        valid: false,
        hasCycle: false,
        cycleNodes: [],
        missingDependencies: [],
        executionStages: [],
        topologicalOrder: [],
        criticalPath: [],
        totalSequentialDurationSec: 0,
        minParallelDurationSec: 0,
        totalCostUsd: 0,
        withinBudget: true,
        error: "Every task must have a non-empty string id",
      };
    }
    if (taskMap.has(t.id)) {
      return {
        valid: false,
        hasCycle: false,
        cycleNodes: [],
        missingDependencies: [],
        executionStages: [],
        topologicalOrder: [],
        criticalPath: [],
        totalSequentialDurationSec: 0,
        minParallelDurationSec: 0,
        totalCostUsd: 0,
        withinBudget: true,
        error: `Duplicate task id: "${t.id}"`,
      };
    }
    taskMap.set(t.id, t);
  }

  const missingDependencies: { taskId: string; missingDep: string }[] = [];
  const inDegree = new Map<string, number>();
  const dependents = new Map<string, string[]>();

  for (const id of taskMap.keys()) {
    inDegree.set(id, 0);
    dependents.set(id, []);
  }

  for (const task of taskMap.values()) {
    const deps = Array.from(new Set(task.dependsOn ?? []));
    for (const dep of deps) {
      if (!taskMap.has(dep)) {
        missingDependencies.push({ taskId: task.id, missingDep: dep });
      } else {
        inDegree.set(task.id, (inDegree.get(task.id) ?? 0) + 1);
        dependents.get(dep)!.push(task.id);
      }
    }
  }

  if (missingDependencies.length > 0) {
    return {
      valid: false,
      hasCycle: false,
      cycleNodes: [],
      missingDependencies,
      executionStages: [],
      topologicalOrder: [],
      criticalPath: [],
      totalSequentialDurationSec: 0,
      minParallelDurationSec: 0,
      totalCostUsd: 0,
      withinBudget: true,
      error: `Found ${missingDependencies.length} missing dependency reference(s)`,
    };
  }

  // Kahn's algorithm grouped by parallel execution waves
  const executionStages: string[][] = [];
  const topologicalOrder: string[] = [];
  let frontier = Array.from(inDegree.entries())
    .filter(([, deg]) => deg === 0)
    .map(([id]) => id)
    .sort();

  while (frontier.length > 0) {
    executionStages.push(frontier);
    const nextFrontier: string[] = [];
    for (const id of frontier) {
      topologicalOrder.push(id);
      for (const nextId of dependents.get(id) ?? []) {
        const updated = (inDegree.get(nextId) ?? 1) - 1;
        inDegree.set(nextId, updated);
        if (updated === 0) {
          nextFrontier.push(nextId);
        }
      }
    }
    frontier = nextFrontier.sort();
  }

  if (topologicalOrder.length !== taskMap.size) {
    const cycleNodes = Array.from(inDegree.entries())
      .filter(([, deg]) => deg > 0)
      .map(([id]) => id)
      .sort();
    return {
      valid: false,
      hasCycle: true,
      cycleNodes,
      missingDependencies: [],
      executionStages,
      topologicalOrder,
      criticalPath: [],
      totalSequentialDurationSec: 0,
      minParallelDurationSec: 0,
      totalCostUsd: 0,
      withinBudget: true,
      error: `Cyclic dependency detected involving: ${cycleNodes.join(", ")}`,
    };
  }

  // Critical path (longest duration path in DAG)
  const earliestFinish = new Map<string, number>();
  const predecessor = new Map<string, string | null>();
  let totalSequentialDurationSec = 0;
  let totalCostUsd = 0;

  for (const id of topologicalOrder) {
    const task = taskMap.get(id)!;
    const dur = Math.max(0, task.durationSec ?? 0);
    const cost = Math.max(0, task.costUsd ?? 0);
    totalSequentialDurationSec += dur;
    totalCostUsd += cost;

    let maxDepFinish = 0;
    let bestPred: string | null = null;
    for (const dep of task.dependsOn ?? []) {
      const f = earliestFinish.get(dep) ?? 0;
      if (f > maxDepFinish || (bestPred === null && dep)) {
        if (f >= maxDepFinish) {
          maxDepFinish = f;
          bestPred = dep;
        }
      }
    }
    earliestFinish.set(id, maxDepFinish + dur);
    predecessor.set(id, bestPred);
  }

  let minParallelDurationSec = 0;
  let endNode: string | null = null;
  for (const [id, finish] of earliestFinish.entries()) {
    if (finish > minParallelDurationSec || endNode === null) {
      if (finish >= minParallelDurationSec) {
        minParallelDurationSec = finish;
        endNode = id;
      }
    }
  }

  const criticalPath: string[] = [];
  let cursor = endNode;
  while (cursor) {
    criticalPath.unshift(cursor);
    cursor = predecessor.get(cursor) ?? null;
  }

  const roundedCost = Number(totalCostUsd.toFixed(6));
  const withinBudget =
    typeof req.maxBudgetUsd === "number" ? roundedCost <= req.maxBudgetUsd : true;

  return {
    valid: withinBudget,
    hasCycle: false,
    cycleNodes: [],
    missingDependencies: [],
    executionStages,
    topologicalOrder,
    criticalPath,
    totalSequentialDurationSec,
    minParallelDurationSec,
    totalCostUsd: roundedCost,
    withinBudget,
    error: withinBudget
      ? null
      : `Total cost ($${roundedCost}) exceeds maxBudgetUsd ($${req.maxBudgetUsd})`,
  };
}
