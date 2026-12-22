// Run budgets: stop runaway agents. A top-level run and all of its helpers share one ledger of steps, agent-to-agent
// hops and tokens, and one clock. Helpers can only nest so deep. Ideas from the AWS software factory teams: a hop and
// depth budget for agents messaging agents, an alarm for long runs, and a token ledger per run.
import type { BudgetLimits, Ledger, Run } from "./types.js";

export interface BudgetCheck {
  ok: boolean;
  reason?: string;
}

export const DEFAULT_LIMITS: Required<BudgetLimits> = {
  maxSteps: 50,
  maxDepth: 3,
  maxHops: 20,
  maxDurationMs: 30 * 60_000,
  maxTokens: 2_000_000,
};

export function mergeLimits(...layers: (BudgetLimits | undefined)[]): BudgetLimits {
  const out: BudgetLimits = {};
  for (const l of layers) for (const [k, v] of Object.entries(l ?? {})) if (typeof v === "number" && v >= 0) (out as Record<string, number>)[k] = v;
  return out;
}

/** Checks a run against its limits before one more tool call. */
export function checkBudget(run: Pick<Run, "limits" | "ledger" | "startedAt" | "depth">, now: number): BudgetCheck {
  const l = run.limits, g = run.ledger;
  if (l.maxDepth !== undefined && run.depth > l.maxDepth) return { ok: false, reason: `helpers can only nest ${l.maxDepth} deep` };
  if (l.maxSteps !== undefined && g.steps >= l.maxSteps) return { ok: false, reason: `this run has used its ${l.maxSteps} tool calls` };
  if (l.maxHops !== undefined && g.hops > l.maxHops) return { ok: false, reason: `agents have passed messages ${g.hops} times (limit ${l.maxHops})` };
  if (l.maxTokens !== undefined && g.inputTokens + g.outputTokens > l.maxTokens) return { ok: false, reason: `this run has used ${g.inputTokens + g.outputTokens} tokens (limit ${l.maxTokens})` };
  if (l.maxDurationMs !== undefined && now - run.startedAt > l.maxDurationMs) return { ok: false, reason: `this run has gone on longer than ${Math.round(l.maxDurationMs / 60_000)} minutes` };
  return { ok: true };
}

export const emptyLedger = (): Ledger => ({ steps: 0, hops: 0, inputTokens: 0, outputTokens: 0 });
