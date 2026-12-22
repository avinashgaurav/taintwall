// The guard: one object that sits between an agent and its tools. For every tool call it decides allow, ask a person,
// or block; after each call it records taint and redacts what goes back to the model.
//
//   check order: kill switch -> run budget -> path rules -> level (with taint and web addresses) -> rate limits ->
//   approval request for critical calls -> audit
import { Approvals, type ApprovalAnswer, type ApprovalsOptions, type DecideResult } from "./approvals.js";
import { checkBudget, DEFAULT_LIMITS, emptyLedger, mergeLimits } from "./budget.js";
import { DeviceRegistry } from "./devices.js";
import { EgressLog } from "./egress.js";
import { scoreInjection, type InjectionOptions } from "./injection.js";
import { checkPath, type PathRules } from "./paths.js";
import { Policy, type PolicyConfig, type ToolPolicy } from "./policy.js";
import { RateLimiter, type Limit, type RateLimitConfig } from "./ratelimit.js";
import { redactDeep, type RedactionCounts } from "./redact.js";
import { memoryStores } from "./stores/memory.js";
import type { ApprovalRecord, Stores } from "./stores/types.js";
import type { AuditEvent, AuditSink, BudgetLimits, Decision, InjectionScore, Run, ToolCall } from "./types.js";
import { randomId } from "./util.js";

export interface ToolContext {
  run: Run | null;
  requester: string;
  agent: string;
  /** Set when this call runs after a person approved it. */
  approvalId?: string;
  signal?: AbortSignal;
}

/** A tool with its safety settings in one place. */
export interface ToolDef<A = any, R = unknown> extends ToolPolicy {
  name: string;
  description?: string;
  /** Own rate limit for this tool. */
  rateLimit?: Limit;
  run: (args: A, ctx: ToolContext) => Promise<R> | R;
}

export function defineTool<A = any, R = unknown>(def: ToolDef<A, R>): ToolDef<A, R> {
  if (!/^[\w.:-]{1,128}$/.test(def.name)) throw new Error(`taintwall: bad tool name ${JSON.stringify(def.name)}`);
  return def;
}

export interface GuardOptions {
  policy?: PolicyConfig;
  /** Tools defined with defineTool: their settings join the policy, and approved calls can run them. */
  tools?: ToolDef[];
  /** Where state lives. Default: in memory. */
  stores?: Partial<Stores>;
  approvals?: Omit<ApprovalsOptions, "audit" | "now">;
  rateLimits?: RateLimitConfig;
  /** Limits for every run, on top of the defaults (50 steps, depth 3, 20 hops, 30 minutes, 2M tokens). */
  budget?: BudgetLimits;
  paths?: PathRules;
  /** Redact tool results before they go back to the model. Default true. */
  redactOutputs?: boolean;
  injection?: InjectionOptions;
  audit?: AuditSink;
  /** Put redacted arguments in audit events. Default false. */
  auditArgs?: boolean;
  /** Time zone for the egress log's days. Default "UTC". */
  egressTimeZone?: string;
  /** Called when a run hits its budget (raise an alarm here). */
  onBudgetExceeded?: (run: Run, reason: string) => void;
  /** Revoke every device when the kill switch is pulled. Default true. */
  killRevokesDevices?: boolean;
  now?: () => number;
}

export type GuardedResult<R = unknown> =
  | { status: "ok"; output: R; tainted: boolean }
  | { status: "needs_approval"; approvalId: string; reason: string; injection: InjectionScore | null }
  | { status: "blocked"; code: string; reason: string }
  | { status: "error"; error: string };

/** What to hand back to the model for a result that is not "ok". */
export function toModel(r: GuardedResult): unknown {
  switch (r.status) {
    case "ok": return r.output;
    case "needs_approval": return { status: "waiting_for_approval", approval_id: r.approvalId, message: "A person must approve this action first. Tell the user it is waiting for their approval. Do not try to do it another way." };
    case "blocked": return { status: "blocked", reason: r.reason, message: "This action was refused by a safety rule. Tell the user why. Do not try to do it another way." };
    case "error": return { status: "error", error: r.error };
  }
}

type Executor = (args: any, ctx: ToolContext) => Promise<unknown> | unknown;

export class Guard {
  readonly policy: Policy;
  readonly approvals: Approvals;
  readonly stores: Stores;
  readonly egress: EgressLog;
  readonly devices: DeviceRegistry;
  private readonly rate: RateLimiter;
  private readonly now: () => number;
  private readonly defs = new Map<string, ToolDef>();
  private readonly active = new Map<string, { run: Run; ctrl: AbortController }>();
  private killedLocal = false;
  private killCache: { at: number; value: boolean } | null = null;

  constructor(private readonly opts: GuardOptions = {}) {
    this.now = opts.now ?? Date.now;
    const mem = memoryStores();
    this.stores = { ...mem, ...(opts.stores ?? {}) };
    const tools: Record<string, ToolPolicy> = { ...(opts.policy?.tools ?? {}) };
    const perTool: Record<string, Limit> = { ...(opts.rateLimits?.perTool ?? {}) };
    for (const d of opts.tools ?? []) {
      if (this.defs.has(d.name)) throw new Error(`taintwall: tool ${d.name} is defined twice`);
      this.defs.set(d.name, d);
      tools[d.name] = d;
      if (d.rateLimit) perTool[d.name] = d.rateLimit;
    }
    this.policy = new Policy({ ...(opts.policy ?? {}), tools });
    this.rate = new RateLimiter(this.stores.rate, { ...(opts.rateLimits ?? {}), perTool }, this.now);
    this.approvals = new Approvals(this.stores.approvals, { ...(opts.approvals ?? {}), audit: opts.audit, now: this.now });
    this.egress = new EgressLog(this.stores.egress, opts.egressTimeZone ?? "UTC", this.now);
    this.devices = new DeviceRegistry(this.stores.devices, { now: this.now });
  }

  // ---------- runs ----------

  /** Starts a top-level run for one turn. End it with endRun(). */
  startRun(o: { requester: string; agent: string; userText?: string; limits?: BudgetLimits; signal?: AbortSignal }): Run {
    const ctrl = new AbortController();
    if (o.signal) o.signal.aborted ? ctrl.abort(o.signal.reason) : o.signal.addEventListener("abort", () => ctrl.abort(o.signal!.reason), { once: true });
    const id = randomId();
    const run: Run = {
      id, rootId: id, parentId: null, requester: String(o.requester), agent: String(o.agent), userText: String(o.userText ?? ""), depth: 0,
      startedAt: this.now(), limits: mergeLimits(DEFAULT_LIMITS, this.opts.budget, o.limits),
      taint: { tainted: false, sources: [], outside: [] }, ledger: emptyLedger(), signal: ctrl.signal,
    };
    this.active.set(id, { run, ctrl });
    return run;
  }

  /** Starts a helper run. It shares the parent's taint, ledger, clock and limits, one level deeper. */
  childRun(parent: Run, agent: string, o: { userText?: string } = {}): Run {
    const ctrl = new AbortController();
    parent.signal.aborted ? ctrl.abort(parent.signal.reason) : parent.signal.addEventListener("abort", () => ctrl.abort(parent.signal.reason), { once: true });
    const run: Run = {
      id: randomId(), rootId: parent.rootId, parentId: parent.id, requester: parent.requester, agent: String(agent),
      userText: o.userText ?? parent.userText, depth: parent.depth + 1, startedAt: parent.startedAt, limits: parent.limits,
      taint: parent.taint, ledger: parent.ledger, signal: ctrl.signal,
    };
    this.active.set(run.id, { run, ctrl });
    return run;
  }

  /** Ends a run and stops anything still listening to its signal. */
  endRun(run: Run): void {
    const a = this.active.get(run.id);
    if (a) { a.ctrl.abort(new Error("run ended")); this.active.delete(run.id); }
  }

  /** Counts one message passed between agents (an agent asking another agent). Returns false when over budget. */
  hop(run: Run): boolean {
    run.ledger.hops++;
    const b = checkBudget(run, this.now());
    if (!b.ok) this.opts.onBudgetExceeded?.(run, b.reason!);
    return b.ok;
  }

  /** Adds a model call's tokens to the run's ledger and the egress log. */
  async recordTokens(run: Run, inputTokens: number, outputTokens: number, kind = "model_call"): Promise<void> {
    run.ledger.inputTokens += Math.max(0, Math.round(inputTokens || 0));
    run.ledger.outputTokens += Math.max(0, Math.round(outputTokens || 0));
    await this.egress.record([{ kind, count: 1, tokens: Math.max(0, inputTokens || 0) + Math.max(0, outputTokens || 0) }]);
  }

  // ---------- the check ----------

  private async audit(run: Run, e: Omit<AuditEvent, "at" | "runId" | "requester" | "agent">, args?: unknown) {
    if (!this.opts.audit) return;
    const ev: AuditEvent = { at: this.now(), runId: run.id, requester: run.requester, agent: run.agent, ...e };
    if (this.opts.auditArgs && args !== undefined) ev.args = redactDeep(args);
    try { await this.opts.audit.write(ev); } catch { /* auditing must not break a call */ }
  }

  async isKilled(): Promise<boolean> {
    if (this.killedLocal) return true;
    const now = this.now();
    if (this.killCache && now - this.killCache.at < 1000) return this.killCache.value;
    const value = await this.stores.kill.isKilled().catch(() => true);   // if the store is down, fail closed
    this.killCache = { at: now, value };
    return value;
  }

  private async block(run: Run, call: ToolCall, code: Exclude<Decision, { action: "allow" | "approve" }>["code"], reason: string): Promise<Decision> {
    await this.audit(run, { tool: call.tool, outcome: "blocked", reason: `${code}: ${reason}` }, call.args);
    return { action: "block", code, reason };
  }

  /** Decides one tool call. Call it before running the tool. */
  async check(run: Run, call: ToolCall): Promise<Decision> {
    if (await this.isKilled()) return this.block(run, call, "killed", "the kill switch is on; nothing runs until it is reset");
    if (run.signal.aborted) return this.block(run, call, "killed", "this run was stopped");
    const b = checkBudget(run, this.now());
    if (!b.ok) { this.opts.onBudgetExceeded?.(run, b.reason!); return this.block(run, call, "budget", b.reason!); }
    run.ledger.steps++;

    const rules = this.opts.paths;
    const pathArgs = this.policy.tool(call.tool)?.pathArgs ?? [];
    if (rules && pathArgs.length && (!rules.tools || rules.tools.includes(call.tool))) {
      for (const key of pathArgs) {
        const v = (call.args as Record<string, unknown> | null)?.[key];
        for (const p of Array.isArray(v) ? v : v === undefined || v === null ? [] : [v]) {
          const why = checkPath(String(p), rules);
          if (why) return this.block(run, call, "path", why);
        }
      }
    }

    const { level, reason } = this.policy.effectiveLevel(call.tool, call.args, run);
    if (level !== "critical") {
      const limited = await this.rate.take(call.tool, level);
      if (limited) return this.block(run, call, "rate_limit", limited);
      await this.audit(run, { tool: call.tool, level, outcome: "allowed" }, call.args);
      return { action: "allow", level };
    }

    const injection = run.taint.tainted && run.taint.outside.length ? scoreInjection(run.taint.outside, this.opts.injection) : null;
    // An identical request that is still waiting is reused, and does not count against the rate limit again.
    const hash = this.approvals.hashOf(call.tool, call.args);
    const ttl = this.opts.approvals?.ttlMs ?? 30 * 60_000;
    const same = await this.stores.approvals.findPending(hash, this.now() - ttl);
    if (same) {
      await this.stores.approvals.mergeRisk(same.id, run.taint.tainted, injection);
      await this.audit(run, { tool: call.tool, level, outcome: "needs_approval", reason, approvalId: same.id }, call.args);
      return { action: "approve", level: "critical", approvalId: same.id, reason, injection };
    }
    const limited = await this.rate.take(call.tool, "critical");
    if (limited) return this.block(run, call, "rate_limit", limited);
    const req = await this.approvals.request(run, call, "critical", this.policy.summarize(call.tool, call.args), injection);
    if (!req.ok) return this.block(run, call, "approvals_full", req.reason);
    await this.audit(run, { tool: call.tool, level, outcome: "needs_approval", reason, approvalId: req.id }, call.args);
    return { action: "approve", level: "critical", approvalId: req.id, reason, injection };
  }

  /** Records a tool's output: taints the run if it is outside text, and returns the output redacted for the model. */
  async observe<R>(run: Run, call: ToolCall, output: R): Promise<{ output: R; tainted: boolean; redactions: RedactionCounts }> {
    const tainted = this.policy.observe(run, call.tool, output);
    if (tainted) await this.audit(run, { tool: call.tool, outcome: "tainted", reason: "the result is outside text" });
    const redactions: RedactionCounts = {};
    const out = this.opts.redactOutputs === false ? output : redactDeep(output, redactions);
    if (Object.keys(redactions).length) await this.egress.recordRedactions(redactions);
    return { output: out, tainted, redactions };
  }

  private readonly locks = new Map<string, Promise<void>>();

  /** check, run, observe in one go. `exec` runs only when the call is allowed.
   *  Calls in the same run go one at a time, even when the model asks for several at once: otherwise a write could be
   *  checked before a parallel read's outside text had tainted the run. (Helper runs have their own queue, so a tool
   *  that starts a helper does not deadlock; they still share taint.) */
  async call<R>(run: Run, call: ToolCall, exec: (args: any) => Promise<R> | R): Promise<GuardedResult<R>> {
    const prev = this.locks.get(run.id) ?? Promise.resolve();
    let release!: () => void;
    const mine = new Promise<void>((r) => { release = r; });
    const tail = prev.then(() => mine);
    this.locks.set(run.id, tail);
    await prev;
    try {
      return await this.callNow(run, call, exec);
    } finally {
      release();
      if (this.locks.get(run.id) === tail) this.locks.delete(run.id);
    }
  }

  private async callNow<R>(run: Run, call: ToolCall, exec: (args: any) => Promise<R> | R): Promise<GuardedResult<R>> {
    const d = await this.check(run, call);
    if (d.action === "block") return { status: "blocked", code: d.code, reason: d.reason };
    if (d.action === "approve") return { status: "needs_approval", approvalId: d.approvalId, reason: d.reason, injection: d.injection };
    try {
      const raw = await exec(call.args);
      const o = await this.observe(run, call, raw);
      return { status: "ok", output: o.output, tainted: o.tainted };
    } catch (e) {
      const msg = String((e as Error)?.message ?? e).slice(0, 2000);
      // An error from an outside-data tool can quote outside text, so it taints like a result would.
      await this.observe(run, call, this.policy.isTaintSource(call.tool) ? msg : null);
      await this.audit(run, { tool: call.tool, outcome: "failed", reason: "the tool threw an error" });
      return { status: "error", error: this.opts.redactOutputs === false ? msg : redactDeep(msg) };
    }
  }

  /** Runs a tool defined with defineTool, through the guard. */
  async run<R = unknown>(run: Run, tool: string, args: unknown): Promise<GuardedResult<R>> {
    const def = this.defs.get(tool);
    if (!def) return { status: "blocked", code: "policy", reason: `unknown tool ${tool}` };
    return this.call<R>(run, { tool, args }, (a) => def.run(a, { run, requester: run.requester, agent: run.agent, signal: run.signal }) as Promise<R>);
  }

  /** Hooks shaped like an agent framework's before/after tool events, for writing adapters. */
  hooks(run: Run) {
    return {
      beforeToolCall: (call: ToolCall) => this.check(run, call),
      afterToolCall: async <R>(call: ToolCall, output: R) => (await this.observe(run, call, output)).output,
    };
  }

  // ---------- approvals ----------

  /** Requests waiting for a person. */
  pending(): Promise<ApprovalRecord[]> {
    return this.approvals.pending();
  }

  /** Checks a person's answer and runs the exact stored call. Tools from defineTool run by themselves; pass
   *  `executors` for anything else. */
  async decide(answer: ApprovalAnswer, executors: Record<string, Executor> | ((tool: string) => Executor | undefined) = {}): Promise<DecideResult> {
    if (await this.isKilled()) return { ok: false, code: "not_waiting", error: "The kill switch is on; nothing runs until it is reset." };
    return this.approvals.decide(answer, async (rec) => {
      const ex = (typeof executors === "function" ? executors(rec.tool) : Object.prototype.hasOwnProperty.call(executors, rec.tool) ? executors[rec.tool] : undefined) ?? this.defs.get(rec.tool)?.run;
      if (!ex) throw new Error(`no executor for ${rec.tool}`);
      return ex(rec.args, { run: null, requester: rec.requester, agent: rec.agent, approvalId: rec.id });
    });
  }

  // ---------- kill switch ----------

  private killHandlers: (() => unknown)[] = [];

  /** Adds something to do when the kill switch is pulled (stop a queue, revoke tokens). */
  onKill(fn: () => unknown): void {
    this.killHandlers.push(fn);
  }

  /** Stops everything: no tool call runs, waiting approvals expire, active runs are aborted, devices are revoked,
   *  and your onKill handlers run. Stays on (across servers, with a shared store) until revive(). */
  async kill(): Promise<{ expiredApprovals: number; abortedRuns: number; revokedDevices: number; handlersFailed: number }> {
    this.killedLocal = true;
    await this.stores.kill.setKilled(true);
    const expiredApprovals = await this.stores.approvals.expireAll();
    let abortedRuns = 0;
    for (const { run, ctrl } of this.active.values()) {
      ctrl.abort(new Error("kill switch"));
      abortedRuns++;
      void this.audit(run, { tool: "*", outcome: "killed" });
    }
    this.active.clear();
    const revokedDevices = this.opts.killRevokesDevices === false ? 0 : await this.devices.revokeAll();
    let handlersFailed = 0;
    for (const h of this.killHandlers) { try { await h(); } catch { handlersFailed++; } }
    return { expiredApprovals, abortedRuns, revokedDevices, handlersFailed };
  }

  /** Turns the kill switch off. Revoked devices stay revoked: register them again. */
  async revive(): Promise<void> {
    await this.stores.kill.setKilled(false);
    this.killedLocal = false;
    this.killCache = null;
  }
}

export function createGuard(opts: GuardOptions = {}): Guard {
  return new Guard(opts);
}

/** An audit sink that keeps events in an array (tests, debugging). */
export function memoryAudit(): AuditSink & { events: AuditEvent[] } {
  const events: AuditEvent[] = [];
  return { events, write: (e) => { events.push(e); } };
}
