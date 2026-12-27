// Shared types. Every tool call is checked against a Run: one agent turn (or a helper agent working for it).

/** read: runs freely. write: runs and is logged; it only touches the user's own data. critical: does something other
 *  people see or that cannot be undone (send, pay, delete, post). A critical call never runs on its own: it becomes an
 *  approval request and runs only after a person approves that exact call. */
export type Level = "read" | "write" | "critical";

/** A tool call as the model asked for it. */
export interface ToolCall {
  tool: string;
  args: unknown;
}

/** The score shown to the approver. A warning only: it never unlocks anything. */
export interface InjectionScore {
  score: number;
  reasons: string[];
}

export type BlockCode = "killed" | "budget" | "path" | "url" | "rate_limit" | "approvals_full" | "policy" | "audit_failed";

/** What the guard decided for one tool call. */
export type Decision =
  | { action: "allow"; level: Level }
  | { action: "approve"; level: "critical"; approvalId: string; reason: string; injection: InjectionScore | null }
  | { action: "block"; code: BlockCode; reason: string };

/** Taint is shared by a run and every helper run it starts: if a helper reads an email, the parent is tainted too. */
export interface TaintState {
  tainted: boolean;
  /** Tools whose output tainted this run, in order. */
  sources: string[];
  /** The outside text itself (bounded), so the approval card can show an injection score. */
  outside: string[];
}

/** Totals for one top-level run and all of its helpers. */
export interface Ledger {
  steps: number;
  hops: number;
  inputTokens: number;
  outputTokens: number;
}

export interface BudgetLimits {
  /** Tool calls across the run and its helpers. */
  maxSteps?: number;
  /** How deep helpers can nest (0 = no helpers). */
  maxDepth?: number;
  /** Messages between agents (see guard.hop). */
  maxHops?: number;
  /** Wall-clock time from the start of the top-level run. */
  maxDurationMs?: number;
  /** Input plus output tokens (see guard.recordTokens). */
  maxTokens?: number;
}

export interface Run {
  readonly id: string;
  readonly rootId: string;
  readonly parentId: string | null;
  /** Who asked for the work (a user id). */
  readonly requester: string;
  /** Which agent is doing it. Helpers have their own name. */
  readonly agent: string;
  /** The user's own words for this turn. Used to tell whether the user named a web address themselves. */
  readonly userText: string;
  readonly depth: number;
  readonly startedAt: number;
  readonly limits: BudgetLimits;
  readonly taint: TaintState;
  readonly ledger: Ledger;
  /** Aborted by the kill switch or when the run ends. Pass it to your model and tool calls. */
  readonly signal: AbortSignal;
}

/** "alert": an alert on unusual tool use was raised (or dropped), see GuardOptions.alerts. */
export type AuditOutcome = "allowed" | "needs_approval" | "blocked" | "approved" | "denied" | "executed" | "failed" | "unknown" | "tainted" | "killed" | "alert";

/** One line of the audit log. Who asked and which agent acted are always both recorded. */
export interface AuditEvent {
  at: number;
  runId: string;
  requester: string;
  agent: string;
  tool: string;
  level?: Level;
  outcome: AuditOutcome;
  reason?: string;
  approvalId?: string;
  /** Only when audit.includeArgs is on, and redacted first. */
  args?: unknown;
  /** Only with auditChain on: this entry's place in the chain (0, 1, 2, ...). */
  seq?: number;
  /** Only with auditChain on: the hash of the entry before this one (AUDIT_GENESIS for the first). */
  prev?: string;
  /** Only with auditChain on: HMAC-SHA256 over this entry and prev. */
  hash?: string;
}

export interface AuditSink {
  write(event: AuditEvent): void | Promise<void>;
}
