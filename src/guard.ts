// The guard: one object that sits between an agent and its tools. For every tool call it decides allow, ask a person,
// or block; after each call it records taint and redacts what goes back to the model.
//
//   check order: kill switch -> run budget -> path rules -> level (with taint and web addresses) -> rate limits ->
//   approval request for critical calls -> audit
import { AsyncLocalStorage } from "node:async_hooks";
import { setMaxListeners } from "node:events";
import { AlertTracker, GLOBAL_FACTOR, type Alert, type AlertKind, type AlertOptions } from "./alerts.js";
import { Approvals, type ApprovalAnswer, type ApprovalsOptions, type DecideResult } from "./approvals.js";
import { sealAuditEvent, verifyAuditChain, type AuditChainResult, type AuditCheckpoint } from "./audit-chain.js";
import { checkBudget, DEFAULT_LIMITS, emptyLedger, mergeLimits } from "./budget.js";
import { DeviceRegistry } from "./devices.js";
import { EgressLog } from "./egress.js";
import { scoreInjection, type InjectionOptions } from "./injection.js";
import { checkPath, globToRegExp, type PathRules } from "./paths.js";
import { Policy, type PolicyConfig, type ToolPolicy } from "./policy.js";
import { RateLimiter, type Limit, type RateLimitConfig } from "./ratelimit.js";
import { redactDeep, redactText, type RedactionCounts } from "./redact.js";
import { memoryStores } from "./stores/memory.js";
import type { ApprovalRecord, Stores } from "./stores/types.js";
import type { AuditEvent, AuditSink, BudgetLimits, Decision, InjectionScore, Run, TaintState, ToolCall } from "./types.js";
import { headTail, MAX_TIMER_MS, randomId, toText, ToolStoppedError, ToolTimeoutError, withTimeout } from "./util.js";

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
  approvals?: Omit<ApprovalsOptions, "audit" | "now" | "auditFailClosed" | "onError">;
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
  /** Tamper-evident audit log. Every audit event is added to one hash chain in `stores.audit` (seq, prev, hash) and
   *  then passed to `audit` (if set) with those fields. `true` keys the chain with a key derived from
   *  `approvals.hashKey` (which must then be set, 16 bytes or more); or pass `{ key }` (16 bytes or more). `chainId`
   *  (default: the store's own id) is hashed into the first entry. Check it with guard.verifyAudit() or
   *  verifyAuditChain(). Default off. */
  auditChain?: boolean | { key?: string | Buffer; chainId?: string };
  /** Called (later, never changing the decision) when an audit write fails. Default: console.error once per distinct
   *  failure. */
  onAuditError?: (err: unknown) => unknown;
  /** Block a call when its own audit write fails (code "audit_failed"), and do not run an approved call when its
   *  "approved" entry cannot be written. Default false: auditing fails open, and calls go on. */
  auditFailClosed?: boolean;
  /** Time zone for the egress log's days. Default "UTC". */
  egressTimeZone?: string;
  /** Stop waiting for a tool after this long, so a hung tool cannot hold its run forever. Default 2 minutes. A tool's
   *  own timeoutMs wins. The tool gets an AbortSignal (ctx.signal, or the second argument of an exec function): listen
   *  to it to really stop the work. */
  toolTimeoutMs?: number;
  /** Called when a run hits its budget (raise an alarm here). */
  onBudgetExceeded?: (run: Run, reason: string) => void;
  /** Alerts on unusual tool use (many blocks or approval requests, a high injection score, a run near its budget, an
   *  unlisted tool, a denied call asked for again). Off unless given. onAlert never changes a decision and is not
   *  waited for; keep it fast, since slow synchronous code in it still blocks the event loop. */
  alerts?: AlertOptions;
  /** Revoke every device when the kill switch is pulled. Default true. */
  killRevokesDevices?: boolean;
  now?: () => number;
}

export type GuardedResult<R = unknown> =
  | { status: "ok"; output: R; tainted: boolean }
  | { status: "needs_approval"; approvalId: string; reason: string; injection: InjectionScore | null }
  | { status: "blocked"; code: string; reason: string }
  | { status: "error"; error: string; timedOut?: boolean; stopped?: boolean };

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
  private readonly active = new Map<string, { run: Run; ctrl: AbortController; seen: number }>();
  /** Marks the guard's own store and audit calls, so the egress guard never holds them. */
  private readonly internal = new AsyncLocalStorage<true>();
  private readonly alertTracker: AlertTracker | null;
  private killedLocal = false;
  private chainKey: string | Buffer | null = null;
  private chainId = "taintwall";
  private readonly auditErrorsSeen = new Set<string>();
  private killCache: { at: number; value: boolean } | null = null;

  constructor(private opts: GuardOptions = {}) {
    this.now = opts.now ?? Date.now;
    const mem = memoryStores();
    const given = { ...mem, ...(opts.stores ?? {}) };
    // Store and audit calls run in the guard's own context: a database connection opened from inside a tainted run is
    // the guard's, not the run's, and the egress guard lets it through.
    this.stores = { approvals: this.internalOnly(given.approvals), rate: this.internalOnly(given.rate), egress: this.internalOnly(given.egress), kill: this.internalOnly(given.kill), devices: this.internalOnly(given.devices) };
    if (given.audit) this.stores.audit = this.internalOnly(given.audit);
    let write: ((e: AuditEvent) => Promise<void>) | null = null;
    if (opts.auditChain) {
      if (!this.stores.audit) throw new Error("taintwall: auditChain needs stores.audit");
      const chain = this.stores.audit, sink = opts.audit;
      // Seal into the chain first, then hand the sealed entry to the user's sink. The key is set below, once
      // approvals exist; no event can be written before the constructor ends.
      write = async (e) => {
        const key = this.chainKey!, chainId = this.chainId;
        const sealed = await chain.append((prev, seq) => sealAuditEvent(e, prev, seq, key, chainId));
        if (sink) await this.internal.run(true, () => sink.write(sealed));
      };
    } else if (opts.audit) { const sink = opts.audit; write = async (e) => { await this.internal.run(true, () => sink.write(e)); }; }
    if (write) {
      const w = write;
      // Every audit write (the guard's and the approvals') reports its failure, then throws on so the caller knows.
      this.opts = { ...opts, audit: { write: async (e) => {
        try { await w(e); } catch (err) { this.reportAuditError(err); throw err; }
      } } };
    }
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
    this.approvals = new Approvals(this.stores.approvals, { ...(opts.approvals ?? {}), audit: this.opts.audit, auditFailClosed: opts.auditFailClosed === true, onError: (e) => this.reportAuditError(e), now: this.now });
    if (opts.auditChain) {
      const o = typeof opts.auditChain === "object" ? opts.auditChain : {};
      const key = o.key ?? this.approvals.derivedKey("audit-chain");
      if (!key || key.length === 0) throw new Error("taintwall: auditChain needs a key. Set approvals.hashKey (16 bytes or more) or pass auditChain: { key }.");
      if ((typeof key === "string" ? Buffer.byteLength(key) : key.length) < 16) throw new Error("taintwall: auditChain key must be at least 16 bytes");
      this.chainKey = key;
      this.chainId = o.chainId ?? given.audit?.chainId ?? "taintwall";
    }
    this.egress = new EgressLog(this.stores.egress, opts.egressTimeZone ?? "UTC", this.now);
    this.devices = new DeviceRegistry(this.stores.devices, { now: this.now });
    for (const g of [...(opts.paths?.allow ?? []), ...(opts.paths?.deny ?? [])]) globToRegExp(g);   // bad globs fail here
    this.alertTracker = opts.alerts ? new AlertTracker(opts.alerts, this.now) : null;
  }

  // ---------- alerts ----------

  /** Sends an alert (debounced) and writes an audit event of outcome "alert", awaited in order with the other audit
   *  writes. A dropped alert (onAlert busy) is audited too, once per kind per window. Never throws. */
  private async alert(run: Run, debounceKey: string, a: { kind: AlertKind; count: number; windowMs: number; detail: string; tool?: string; perRun?: boolean; requester?: string }, o: { force?: boolean } = {}): Promise<{ alert: Alert | null; ok: boolean }> {
    const t = this.alertTracker;
    if (!t) return { alert: null, ok: true };
    let sent: Alert | null = null;
    let ok = true;
    try {
      const r = t.fire(debounceKey, { kind: a.kind, requester: a.requester ?? run.requester, count: a.count, windowMs: a.windowMs, detail: a.detail, ...(a.perRun ? { runId: run.id } : {}), ...(a.tool ? { tool: a.tool } : {}) }, o);
      if (r.status === "sent") {
        sent = r.alert;
        ok = (await this.audit(run, { tool: sent.tool ?? "*", outcome: "alert", reason: `${sent.kind}: ${sent.detail}${sent.droppedSince ? ` (${sent.droppedSince} dropped before this)` : ""}` })) && ok;
      } else if (r.status === "dropped" && !t.isDebounced(a.kind, "\0dropped")) {
        t.mark(a.kind, "\0dropped", a.windowMs);
        ok = (await this.audit(run, { tool: a.tool ?? "*", outcome: "alert", reason: `alert_dropped: ${a.kind}: onAlert is busy (${t.dropped} dropped in all)` })) && ok;
      }
      ok = (await this.checkSaturated(run)) && ok;
    } catch { /* an alert must never break a call */ }
    return { alert: sent, ok };
  }

  /** Fires one (debounced) tracker_saturated alert after live keys had to be evicted. Polled after every count. */
  private async checkSaturated(run: Run): Promise<boolean> {
    const t = this.alertTracker;
    if (!t?.takeSaturated()) return true;
    try {
      const s2 = t.fire("\0saturated", { kind: "tracker_saturated", requester: "*", count: 1, windowMs: 10 * 60_000, detail: "too many alert counters: some were dropped, so alerts may be missed. Raise alerts.maxKeys or look for a requester flooding calls" });
      if (s2.status === "sent") return await this.audit(run, { tool: "*", outcome: "alert", reason: `tracker_saturated: ${s2.alert.detail}` });
    } catch { /* an alert must never break a call */ }
    return true;
  }

  /** The backstop across all requesters: alerts when one kind is seen GLOBAL_FACTOR times its threshold. The helpers
   *  below return false when an alert's audit write failed (with auditFailClosed, the call is then blocked). */
  private async globalAlert(run: Run, kind: AlertKind, threshold: number, windowMs: number, tool: string): Promise<boolean> {
    const t = this.alertTracker!;
    const limit = threshold * GLOBAL_FACTOR;
    const n = t.countGlobal(kind, windowMs, limit);
    if (n < limit) return true;
    return (await this.alert(run, `\0global`, { kind, requester: "*", count: n, windowMs, tool, detail: `${n} ${kind.replace(/_/g, " ")} events across all requesters in ${fmtWindow(windowMs)}` })).ok;
  }

  /** Counts an event for a count rule and alerts when its threshold is reached in the window. */
  private async countAlert(run: Run, kind: "blocked_calls" | "approval_requests", tool: string, detail: (n: number, windowMs: number) => string): Promise<boolean> {
    const t = this.alertTracker;
    const r = t?.rule(kind === "blocked_calls" ? "blockedCalls" : "approvalRequests");
    if (!t || !r) return true;
    const n = t.count(kind, run.requester, run.requester, r.windowMs, r.threshold);
    let ok = await this.checkSaturated(run);
    if (n >= r.threshold) ok = (await this.alert(run, run.requester, { kind, count: n, windowMs: r.windowMs, tool, detail: detail(n, r.windowMs) })).ok && ok;
    return (await this.globalAlert(run, kind, r.threshold, r.windowMs, tool)) && ok;
  }

  /** Alerts when the run is near its hop, depth or time budget, or over any budget (`over` is the reason). */
  private async budgetAlert(run: Run, over: string | null): Promise<boolean> {
    const r = this.alertTracker?.rule("budget");
    if (!r) return true;
    if (over) return (await this.alert(run, `over\0${run.requester}\0${run.rootId}`, { kind: "budget", count: 1, windowMs: r.windowMs, perRun: true, detail: `over budget: ${over}` })).ok;
    const l = run.limits, g = run.ledger;
    const elapsed = Math.max(0, this.now() - run.startedAt);
    const parts: [string, number, number, number][] = [];
    if (l.maxHops !== undefined && l.maxHops > 0) parts.push(["hops", g.hops, l.maxHops, g.hops / l.maxHops]);
    if (l.maxDepth !== undefined && l.maxDepth > 0) parts.push(["helper depth", run.depth, l.maxDepth, run.depth / l.maxDepth]);
    if (l.maxDurationMs !== undefined && l.maxDurationMs > 0) parts.push(["minutes", Math.round(elapsed / 60_000), Math.round(l.maxDurationMs / 60_000), elapsed / l.maxDurationMs]);
    const near = parts.filter((p) => p[3] >= r.nearRatio);
    if (!near.length) return true;
    return (await this.alert(run, `near\0${run.requester}\0${run.rootId}`, { kind: "budget", count: 1, windowMs: r.windowMs, perRun: true, detail: `near budget: ${near.map(([name, used, max]) => `${name} ${used} of ${max}`).join(", ")}` })).ok;
  }

  /** A tool not in the policy: at most one alert per requester per window, naming up to 5 new tools and a count. */
  private async unlistedAlert(run: Run, tool: string): Promise<boolean> {
    const t = this.alertTracker;
    const r = t?.rule("unlistedTool");
    if (!t || !r || this.policy.tool(tool)) return true;
    const mark = t.runMark("unlisted_tool", run.requester, `${run.requester}\0${run.rootId}`);
    let ok = await this.checkSaturated(run);
    const name = tool.slice(0, 128);
    mark.seen ??= [];
    if (mark.seen.includes(name)) return ok;
    if (mark.seen.length < 200) mark.seen.push(name);
    mark.pending ??= [];
    if (mark.pending.length < 5) mark.pending.push(name);
    mark.newCount = (mark.newCount ?? 0) + 1;
    const n = mark.newCount;
    const names = mark.pending.join(", ");
    const r2 = await this.alert(run, run.requester, { kind: "unlisted_tool", count: n, windowMs: r.windowMs, perRun: true, tool: mark.pending[0]!, detail: `${n} tool${n === 1 ? "" : "s"} not in the policy called: ${names}${n > mark.pending.length ? ` and ${n - mark.pending.length} more` : ""}` });
    if (r2.alert) { mark.pending = []; mark.newCount = 0; }
    ok = r2.ok && ok;
    return (await this.globalAlert(run, "unlisted_tool", 2, r.windowMs, tool)) && ok;
  }

  /** A critical call whose exact action (approval hash) a person denied before: count the retry. */
  private async deniedRetryAlert(run: Run, tool: string, hash: string): Promise<boolean> {
    const t = this.alertTracker;
    const r = t?.rule("deniedRetry");
    if (!t || !r) return true;
    const key = `${run.requester}\0${hash}`;
    if (!t.wasDenied(key)) return true;
    const n = t.count("denied_retry", run.requester, key, r.windowMs, r.threshold);
    let ok = await this.checkSaturated(run);
    if (n >= r.threshold) ok = (await this.alert(run, key, { kind: "denied_retry", count: n, windowMs: r.windowMs, tool, detail: `a call a person denied was asked for again ${n} times` })).ok && ok;
    return (await this.globalAlert(run, "denied_retry", r.threshold, r.windowMs, tool)) && ok;
  }

  /** A high injection score: once per run per window, and again when a later result scores higher. The call has
   *  already run, so a failed audit write here is reported (onAuditError) but blocks nothing. */
  private async injectionAlert(run: Run, tool: string, output: unknown): Promise<void> {
    const t = this.alertTracker;
    const r = t?.rule("injection");
    if (!t || !r) return;
    const s = scoreInjection([headTail(toText(output))], this.opts.injection);
    if (s.score < r.minScore) return;
    const key = `${run.requester}\0${run.rootId}`;
    const mark = t.runMark("injection", run.requester, key);
    await this.checkSaturated(run);
    const higher = mark.score !== undefined && s.score > mark.score;
    const r2 = await this.alert(run, key, { kind: "injection", count: 1, windowMs: r.windowMs, perRun: true, tool, detail: `tool result scored ${s.score} for prompt injection${s.reasons.length ? `: ${s.reasons.join("; ")}` : ""}` }, { force: higher });
    if (r2.alert) mark.score = Math.max(mark.score ?? 0, s.score);
  }

  /** Waits (up to ms, default the alert timeout) for alerts still being delivered. Call it before the process exits:
   *  an alert raised just before exit may otherwise not reach onAlert. */
  async flushAlerts(ms?: number): Promise<void> {
    await this.alertTracker?.flush(ms);
  }

  // ---------- runs ----------

  /** Starts a top-level run for one turn. End it with endRun().
   *  Pass `taint` to carry taint across turns of one conversation (keep one newTaint() per conversation): the model
   *  still remembers outside text it read in an earlier turn. Without it, each run starts clean. */
  startRun(o: { requester: string; agent: string; userText?: string; limits?: BudgetLimits; signal?: AbortSignal; taint?: TaintState }): Run {
    const ctrl = new AbortController();
    if (o.signal) o.signal.aborted ? ctrl.abort(o.signal.reason) : o.signal.addEventListener("abort", () => ctrl.abort(o.signal!.reason), { once: true });
    const id = randomId();
    const run: Run = {
      id, rootId: id, parentId: null, requester: String(o.requester), agent: String(o.agent), userText: String(o.userText ?? ""), depth: 0,
      startedAt: this.now(), limits: mergeLimits(DEFAULT_LIMITS, this.opts.budget, o.limits),
      taint: o.taint ?? { tainted: false, sources: [], outside: [] }, ledger: emptyLedger(), signal: ctrl.signal,
    };
    this.active.set(id, { run, ctrl, seen: this.now() });
    return run;
  }

  /** Starts a helper run. It shares the parent's taint, ledger, clock, limits and the user's own words (never the
   *  task text the parent wrote, which could name a site the user never named), one level deeper. */
  childRun(parent: Run, agent: string): Run {
    const ctrl = new AbortController();
    parent.signal.aborted ? ctrl.abort(parent.signal.reason) : parent.signal.addEventListener("abort", () => ctrl.abort(parent.signal.reason), { once: true });
    const run: Run = {
      id: randomId(), rootId: parent.rootId, parentId: parent.id, requester: parent.requester, agent: String(agent),
      userText: parent.userText, depth: parent.depth + 1, startedAt: parent.startedAt, limits: parent.limits,
      taint: parent.taint, ledger: parent.ledger, signal: ctrl.signal,
    };
    this.active.set(run.id, { run, ctrl, seen: this.now() });
    return run;
  }

  /** Ends a run and stops anything still listening to its signal. */
  endRun(run: Run): void {
    const a = this.active.get(run.id);
    if (a) { a.ctrl.abort(new Error("run ended")); this.active.delete(run.id); }
  }

  /** Counts one message passed between agents (an agent asking another agent). Returns false when over budget. */
  hop(run: Run): boolean {
    this.touch(run);
    run.ledger.hops++;
    const b = checkBudget(run, this.now());
    if (!b.ok) this.opts.onBudgetExceeded?.(run, b.reason!);
    // hop() is synchronous, so this alert and its audit event are not awaited.
    void this.budgetAlert(run, b.ok ? null : b.reason!);
    return b.ok;
  }

  /** Adds a model call's tokens to the run's ledger and the egress log. */
  async recordTokens(run: Run, inputTokens: number, outputTokens: number, kind = "model_call"): Promise<void> {
    this.touch(run);
    run.ledger.inputTokens += Math.max(0, Math.round(inputTokens || 0));
    run.ledger.outputTokens += Math.max(0, Math.round(outputTokens || 0));
    await this.egress.record([{ kind, count: 1, tokens: Math.max(0, inputTokens || 0) + Math.max(0, outputTokens || 0) }]);
  }

  // ---------- which run is current ----------

  private readonly runCtx = new AsyncLocalStorage<{ run: Run; tool?: string }>();

  /** Runs fn with `run` as the current run, for code that does not go through a tool (the agent loop itself). The
   *  egress guard (taintwall/egress-guard) uses it to know which run sent a network request. guard.call and the
   *  adapters set it for each tool call by themselves. */
  withRun<T>(run: Run, fn: () => T): T {
    this.touch(run);
    return this.runCtx.run({ run }, fn);
  }

  /** The current run (set by withRun or a guarded tool call), or null. */
  currentRun(): Run | null {
    return this.runCtx.getStore()?.run ?? null;
  }

  /** @internal The current run and, inside a guarded tool call, the tool's name. For taintwall's own modules. */
  runContext(): { run: Run; tool?: string } | null {
    return this.runCtx.getStore() ?? null;
  }

  /** @internal Runs of this guard that have read outside text and have not ended, with how long since each was last
   *  used. For taintwall's own modules (the egress guard uses it for traffic that has lost its run context). */
  taintedRuns(): { run: Run; idleMs: number }[] {
    const now = this.now();
    const out: { run: Run; idleMs: number }[] = [];
    for (const { run, seen } of this.active.values()) if (run.taint.tainted && !run.signal.aborted) out.push({ run, idleMs: now - seen });
    return out;
  }

  /** Checks the audit chain in stores.audit (needs auditChain on). On success it returns a `checkpoint`: save it
   *  somewhere the store's writers can't change, and pass it back later to also catch entries cut from the end. */
  async verifyAudit(opts: { checkpoint?: AuditCheckpoint } = {}): Promise<AuditChainResult> {
    if (!this.chainKey || !this.stores.audit) throw new Error("taintwall: verifyAudit needs the auditChain option");
    return verifyAuditChain(await this.stores.audit.list(), this.chainKey, { ...opts, chainId: this.chainId });
  }

  private reportAuditError(err: unknown): void {
    const fn = this.opts.onAuditError;
    if (fn) {
      queueMicrotask(() => { try { Promise.resolve(fn(err)).catch(() => {}); } catch { /* a handler must not break a call */ } });
      return;
    }
    const msg = err instanceof Error ? err.message : String(err);
    if (this.auditErrorsSeen.has(msg) || this.auditErrorsSeen.size >= 100) return;
    this.auditErrorsSeen.add(msg);
    console.error(`taintwall: an audit write failed (shown once per distinct error): ${msg}`);
  }

  /** @internal True inside the guard's own store and audit calls. */
  inInternalCall(): boolean {
    return this.internal.getStore() === true;
  }

  private touch(run: Run): void {
    const a = this.active.get(run.id);
    if (a) a.seen = this.now();
  }

  private internalOnly<T extends object>(store: T): T {
    const internal = this.internal;
    return new Proxy(store, {
      get(target, key) {
        const v = Reflect.get(target, key, target);
        return typeof v === "function" ? (...args: unknown[]) => internal.run(true, () => v.apply(target, args)) : v;
      },
    });
  }

  private readonly extraExecutors = new Map<string, Executor>();

  /** @internal Adds an executor that decide() uses for a tool with no other executor. For taintwall's own modules.
   *  Returns a function that removes it. */
  registerExecutor(tool: string, ex: Executor): () => void {
    if (this.extraExecutors.has(tool)) throw new Error(`taintwall: an executor for ${tool} is already registered`);
    this.extraExecutors.set(tool, ex);
    return () => { if (this.extraExecutors.get(tool) === ex) this.extraExecutors.delete(tool); };
  }

  /** @internal Creates (or reuses) an approval request for a call that is not a tool call (a network request seen by
   *  the egress guard), with the same rate limits, risk score and audit as a critical tool call. It does not count as
   *  a step of the run. */
  async askApproval(run: Run, call: ToolCall, summary: string, reason: string): Promise<{ ok: true; approvalId: string; reused: boolean } | { ok: false; code: "rate_limit" | "approvals_full" | "policy" | "audit_failed"; reason: string }> {
    if (await this.isKilled()) return { ok: false, code: "policy", reason: "the kill switch is on" };
    const injection = run.taint.tainted && run.taint.outside.length ? scoreInjection(run.taint.outside, this.opts.injection) : null;
    const same = await this.approvals.findReusable(run, call);
    if (same) {
      await this.stores.approvals.mergeRisk(same.id, run.taint.tainted, injection);
      const ok = await this.audit(run, { tool: call.tool, level: "critical", outcome: "needs_approval", reason, approvalId: same.id }, call.args);
      if (this.auditBlocked(ok)) return { ok: false, code: "audit_failed", reason: "the audit log could not be written" };
      return { ok: true, approvalId: same.id, reused: true };
    }
    const limited = await this.rate.take(call.tool, "critical", run.requester);
    if (limited) { await this.audit(run, { tool: call.tool, outcome: "blocked", reason: `rate_limit: ${limited}` }, call.args); return { ok: false, code: "rate_limit", reason: limited }; }
    let req: Awaited<ReturnType<Approvals["request"]>>;
    try { req = await this.approvals.request(run, call, "critical", summary, injection); } catch { return { ok: false, code: "policy", reason: "the approval request could not be saved; try again later" }; }
    if (!req.ok) { await this.audit(run, { tool: call.tool, outcome: "blocked", reason: `approvals_full: ${req.reason}` }, call.args); return { ok: false, code: "approvals_full", reason: req.reason }; }
    const ok = await this.audit(run, { tool: call.tool, level: "critical", outcome: "needs_approval", reason, approvalId: req.id }, call.args);
    if (this.auditBlocked(ok)) return { ok: false, code: "audit_failed", reason: "the audit log could not be written" };
    if (!req.reused && this.auditBlocked(await this.countAlert(run, "approval_requests", call.tool, (n, w) => `${n} new approval requests in ${fmtWindow(w)}`))) return { ok: false, code: "audit_failed", reason: "the audit log could not be written" };
    return { ok: true, approvalId: req.id, reused: req.reused };
  }

  /** @internal Writes an audit event for a call that is not a tool call. For taintwall's own modules. */
  async recordEvent(run: Run, e: Omit<AuditEvent, "at" | "runId" | "requester" | "agent">): Promise<void> {
    await this.audit(run, e);
  }

  // ---------- the check ----------

  /** Writes an audit event. Returns false if the write failed (already reported); it never throws. */
  private async audit(run: Run, e: Omit<AuditEvent, "at" | "runId" | "requester" | "agent">, args?: unknown): Promise<boolean> {
    if (!this.opts.audit) return true;
    try {
      const ev: AuditEvent = { at: this.now(), runId: run.id, requester: run.requester, agent: run.agent, ...e };
      if (this.opts.auditArgs && args !== undefined) ev.args = redactDeep(args);
      await this.opts.audit.write(ev);
      return true;
    } catch { return false; /* reported by the wrapper; fail open unless auditFailClosed */ }
  }

  /** With auditFailClosed, a call whose audit write failed is blocked. */
  private auditBlocked(ok: boolean): boolean { return !ok && this.opts.auditFailClosed === true; }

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
    if (code !== "killed") await this.countAlert(run, "blocked_calls", call.tool, (n, w) => `${n} blocked calls in ${fmtWindow(w)} (last: ${code})`);
    return { action: "block", code, reason };
  }

  /** Decides one tool call. Call it before running the tool. */
  async check(run: Run, call: ToolCall): Promise<Decision> {
    this.touch(run);
    if (await this.isKilled()) return this.block(run, call, "killed", "the kill switch is on; nothing runs until it is reset");
    if (run.signal.aborted) return this.block(run, call, "killed", "this run was stopped");
    const b = checkBudget(run, this.now());
    if (!b.ok) { this.opts.onBudgetExceeded?.(run, b.reason!); await this.budgetAlert(run, b.reason!); return this.block(run, call, "budget", b.reason!); }
    run.ledger.steps++;
    if (this.alertTracker) {
      const ok = (await this.budgetAlert(run, null)) && (await this.unlistedAlert(run, call.tool));
      if (this.auditBlocked(ok)) return { action: "block", code: "audit_failed", reason: "the audit log could not be written" };
    }

    const rules = this.opts.paths;
    const pathArgs = this.policy.tool(call.tool)?.pathArgs ?? [];
    if (rules && pathArgs.length && (!rules.tools || rules.tools.includes(call.tool))) {
      for (const key of pathArgs) {
        const v = (call.args as Record<string, unknown> | null)?.[key];
        for (const p of Array.isArray(v) ? v : v === undefined || v === null ? [] : [v]) {
          if (typeof p !== "string") return this.block(run, call, "path", `the ${key} argument must be a plain text path`);
          const why = checkPath(p, rules);
          if (why) return this.block(run, call, "path", why);
        }
      }
    }

    // Arguments must be plain JSON, so the approval hash covers exactly what will run.
    let hash: string;
    try { hash = this.approvals.hashOf(call.tool, call.args); } catch (e) { return this.block(run, call, "policy", (e as Error).message.replace(/^taintwall: /, "")); }

    const { level, reason } = this.policy.effectiveLevel(call.tool, call.args, run);
    if (level !== "critical") {
      const limited = await this.rate.take(call.tool, level, run.requester);
      if (limited) return this.block(run, call, "rate_limit", limited);
      const ok = await this.audit(run, { tool: call.tool, level, outcome: "allowed" }, call.args);
      if (this.auditBlocked(ok)) return { action: "block", code: "audit_failed", reason: "the audit log could not be written" };
      return { action: "allow", level };
    }

    if (this.alertTracker && this.auditBlocked(await this.deniedRetryAlert(run, call.tool, hash))) return { action: "block", code: "audit_failed", reason: "the audit log could not be written" };
    const injection = run.taint.tainted && run.taint.outside.length ? scoreInjection(run.taint.outside, this.opts.injection) : null;
    // An identical request from the same requester that is still waiting is reused. It is not counted again by the
    // rate limit or by the approval_requests alert.
    const same = await this.approvals.findReusable(run, call);
    if (same) {
      await this.stores.approvals.mergeRisk(same.id, run.taint.tainted, injection);
      const ok = await this.audit(run, { tool: call.tool, level, outcome: "needs_approval", reason, approvalId: same.id }, call.args);
      if (this.auditBlocked(ok)) return { action: "block", code: "audit_failed", reason: "the audit log could not be written" };
      return { action: "approve", level: "critical", approvalId: same.id, reason, injection };
    }
    const limited = await this.rate.take(call.tool, "critical", run.requester);
    if (limited) return this.block(run, call, "rate_limit", limited);
    let req: Awaited<ReturnType<Approvals["request"]>>;
    try {
      req = await this.approvals.request(run, call, "critical", this.policy.summarize(call.tool, call.args), injection);
    } catch (e) {
      // A store that rejects the arguments (a character Postgres refuses, say) blocks the call; it never throws past us.
      // The store's own message can name hosts or SQL: keep it out of what the model sees.
      void e;
      return this.block(run, call, "policy", "the approval request could not be saved; try again later");
    }
    if (!req.ok) return this.block(run, call, "approvals_full", req.reason);
    const ok = await this.audit(run, { tool: call.tool, level, outcome: "needs_approval", reason, approvalId: req.id }, call.args);
    if (this.auditBlocked(ok)) return { action: "block", code: "audit_failed", reason: "the audit log could not be written" };
    if (!req.reused && this.auditBlocked(await this.countAlert(run, "approval_requests", call.tool, (n, w) => `${n} new approval requests in ${fmtWindow(w)}`))) return { action: "block", code: "audit_failed", reason: "the audit log could not be written" };
    return { action: "approve", level: "critical", approvalId: req.id, reason, injection };
  }

  /** Records a tool's output: taints the run if it is outside text, and returns the output redacted for the model. */
  async observe<R>(run: Run, call: ToolCall, output: R): Promise<{ output: R; tainted: boolean; redactions: RedactionCounts }> {
    this.touch(run);
    const tainted = this.policy.observe(run, call.tool, output);
    if (tainted) await this.audit(run, { tool: call.tool, outcome: "tainted", reason: "the result is outside text" });
    if (tainted && this.alertTracker) { try { await this.injectionAlert(run, call.tool, output); } catch { /* an alert must not break a call */ } }
    const redactions: RedactionCounts = {};
    const out = await this.redactOutput(output, redactions);
    return { output: out, tainted, redactions };
  }

  /** @internal Redacts a result for the model the way observe does: honours redactOutputs and counts redactions in
   *  the egress log. For taintwall's own adapters. */
  async redactOutput<R>(output: R, redactions: RedactionCounts = {}): Promise<R> {
    if (this.opts.redactOutputs === false) return output;
    const out = redactDeep(output, redactions);
    if (Object.keys(redactions).length) await this.egress.recordRedactions(redactions);
    return out;
  }

  private readonly locks = new Map<string, Promise<void>>();
  private readonly inCall = new AsyncLocalStorage<Set<string>>();

  /** check, run, observe in one go. `exec` runs only when the call is allowed.
   *  Calls in the same run go one at a time, even when the model asks for several at once: otherwise a write could be
   *  checked before a parallel read's outside text had tainted the run. (Helper runs have their own queue, so a tool
   *  that starts a helper does not deadlock; they still share taint.) */
  async call<R>(run: Run, call: ToolCall, exec: (args: any, signal: AbortSignal) => Promise<R> | R): Promise<GuardedResult<R>> {
    const held = this.inCall.getStore();
    // A tool calling back into its own run would wait for itself forever: refuse, and point to childRun.
    if (held?.has(run.id)) return { status: "blocked", code: "policy", reason: "a tool cannot call another tool in its own run; start a helper with childRun" };
    const prev = this.locks.get(run.id) ?? Promise.resolve();
    let release!: () => void;
    const mine = new Promise<void>((r) => { release = r; });
    const tail = prev.then(() => mine);
    this.locks.set(run.id, tail);
    // Wait for the call before this one, but stop waiting if the run is stopped (kill switch, endRun).
    const stop = abortedPromise(run.signal);
    const stopped = await Promise.race([prev.then(() => false), stop.promise]);
    stop.cleanup();
    if (stopped) {
      release();
      if (this.locks.get(run.id) === tail) this.locks.delete(run.id);
      await this.block(run, call, "killed", "this run was stopped");
      return { status: "blocked", code: "killed", reason: "this run was stopped" };
    }
    try {
      return await this.inCall.run(new Set([...(held ?? []), run.id]), () => this.runCtx.run({ run, tool: call.tool }, () => this.callNow(run, call, exec)));
    } finally {
      release();
      if (this.locks.get(run.id) === tail) this.locks.delete(run.id);
    }
  }

  private timeoutFor(tool: string): number {
    const own = this.policy.tool(tool)?.timeoutMs;
    const t = own ?? this.opts.toolTimeoutMs ?? 120_000;
    if (t === Infinity || (Number.isFinite(t) && t > MAX_TIMER_MS)) return Infinity;   // "no limit"
    return Number.isFinite(t) && t > 0 ? t : 120_000;
  }

  private async callNow<R>(run: Run, call: ToolCall, exec: (args: any, signal: AbortSignal) => Promise<R> | R): Promise<GuardedResult<R>> {
    const d = await this.check(run, call);
    if (d.action === "block") return { status: "blocked", code: d.code, reason: d.reason };
    if (d.action === "approve") return { status: "needs_approval", approvalId: d.approvalId, reason: d.reason, injection: d.injection };
    let raw: unknown;
    try {
      raw = await withTimeout(this.timeoutFor(call.tool), run.signal, async (signal) => drain(await exec(call.args, signal), signal));
    } catch (e) {
      if (e instanceof ToolTimeoutError || e instanceof ToolStoppedError) {
        // Its result was never seen: a tool that reads outside text may still have brought some in, so fail closed.
        if (this.policy.isTaintSource(call.tool)) this.failSafe(run, call);
        await this.audit(run, { tool: call.tool, outcome: "unknown", reason: e instanceof ToolTimeoutError ? "timed out" : "stopped" });
        return e instanceof ToolTimeoutError ? { status: "error", error: e.message, timedOut: true } : { status: "error", error: e.message, stopped: true };
      }
      const msg = String((e as Error)?.message ?? e).slice(0, 2000);
      // An error from an outside-data tool can quote outside text, so it taints like a result would.
      await this.observe(run, call, this.policy.isTaintSource(call.tool) ? msg : null).catch(() => this.failSafe(run, call));
      await this.audit(run, { tool: call.tool, outcome: "failed", reason: "the tool threw an error" });
      return { status: "error", error: this.opts.redactOutputs === false ? msg : redactDeep(msg) };
    }
    // The tool has run. If recording fails now, fail safe (taint, redact) rather than report a failure, which would
    // make the model try the action again.
    try {
      const o = await this.observe(run, call, raw as R);
      return { status: "ok", output: o.output, tainted: o.tainted };
    } catch {
      this.failSafe(run, call);
      return { status: "ok", output: redactDeep(raw) as R, tainted: true };
    }
  }

  private failSafe(run: Run, call: ToolCall) {
    run.taint.tainted = true;
    run.taint.sources.push(call.tool);
  }

  /** @internal Writes an audit event for a call an adapter refused before it reached check (a policy block). For
   *  taintwall's own adapters only, not part of the documented API. The reason is capped, redacted and prefixed. */
  async recordRefusal(run: Run, call: ToolCall, reason: string): Promise<void> {
    await this.block(run, call, "policy", `adapter: ${redactText(String(reason).slice(0, 500)).text}`);
  }

  /** Runs a tool defined with defineTool, through the guard. */
  async run<R = unknown>(run: Run, tool: string, args: unknown): Promise<GuardedResult<R>> {
    const def = this.defs.get(tool);
    if (!def) return { status: "blocked", code: "policy", reason: `unknown tool ${tool}` };
    return this.call<R>(run, { tool, args }, (a, signal) => def.run(a, { run, requester: run.requester, agent: run.agent, signal }) as Promise<R>);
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
   *  `executors` for anything else.
   *  The result is redacted, like any tool result. If the tool reads outside text, `tainted` is true: pass the
   *  conversation's taint (the same object you give startRun) as `taint` and it is marked, so the next run that sees
   *  this result is gated. */
  async decide(answer: ApprovalAnswer, executors: Record<string, Executor> | ((tool: string) => Executor | undefined) = {}, o: { taint?: TaintState } = {}): Promise<DecideResult & { tainted?: boolean }> {
    if (await this.isKilled()) return { ok: false, code: "not_waiting", error: "The kill switch is on; nothing runs until it is reset." };
    let tool = "";
    const r = await this.approvals.decide(answer, async (rec) => {
      tool = rec.tool;
      const ex = (typeof executors === "function" ? executors(rec.tool) : Object.prototype.hasOwnProperty.call(executors, rec.tool) ? executors[rec.tool] : undefined) ?? this.defs.get(rec.tool)?.run ?? this.extraExecutors.get(rec.tool);
      if (!ex) throw new Error(`no executor for ${rec.tool}`);
      // The kill switch may have been pulled while the answer was being checked: never start after it.
      // Read the store directly (not the 1-second cache), so a kill pulled on another server is seen too.
      if (this.killedLocal || this.approvedCtrl.signal.aborted || (await this.stores.kill.isKilled().catch(() => true))) throw new ToolStoppedError(new Error("kill switch"));
      // Approved calls have no run: the guard's own signal lets the kill switch stop them too.
      return withTimeout(this.timeoutFor(rec.tool), this.approvedCtrl.signal, async (signal) => drain(await ex(rec.args, { run: null, requester: rec.requester, agent: rec.agent, approvalId: rec.id, signal }), signal));
    });
    if (r.ok && r.status === "denied" && this.alertTracker) {
      const rec = await this.stores.approvals.get(answer.approvalId).catch(() => null);
      const r2 = this.alertTracker.rule("deniedRetry");
      if (rec && r2) this.alertTracker.markDenied(rec.requester, `${rec.requester}\0${rec.callHash}`, r2.windowMs);
    }
    if (!(r.ok && r.status === "executed")) return r;
    const tainted = this.policy.taints(tool, r.result);
    if (tainted && o.taint) this.policy.observe({ taint: o.taint } as Run, tool, r.result);
    const redactions: RedactionCounts = {};
    const result = this.opts.redactOutputs === false ? r.result : redactDeep(r.result, redactions);
    if (Object.keys(redactions).length) await this.egress.recordRedactions(redactions);
    return { ...r, result, tainted };
  }

  // ---------- kill switch ----------

  private killHandlers: (() => unknown)[] = [];
  private approvedCtrl = newShared();

  /** Adds something to do when the kill switch is pulled (stop a queue, revoke tokens). */
  onKill(fn: () => unknown): void {
    this.killHandlers.push(fn);
  }

  /** Stops everything: no tool call runs, waiting approvals expire, active runs are aborted, devices are revoked,
   *  and your onKill handlers run. Stays on (across servers, with a shared store) until revive(). */
  async kill(): Promise<{ expiredApprovals: number; abortedRuns: number; revokedDevices: number; handlersFailed: number; storeErrors: string[] }> {
    // Local steps first: they cannot fail, and they must happen even if the database is down.
    this.killedLocal = true;
    let abortedRuns = 0;
    for (const { run, ctrl } of this.active.values()) {
      ctrl.abort(new Error("kill switch"));
      abortedRuns++;
      void this.audit(run, { tool: "*", outcome: "killed" });
    }
    this.active.clear();
    // Stays aborted until revive(), so an approved call that was about to start cannot pick up a fresh signal.
    this.approvedCtrl.abort(new Error("kill switch"));
    const storeErrors: string[] = [];
    const [killed, expired, revoked] = await Promise.allSettled([
      this.stores.kill.setKilled(true),
      this.stores.approvals.expireAll(),
      this.opts.killRevokesDevices === false ? Promise.resolve(0) : this.devices.revokeAll(),
    ]);
    if (killed.status === "rejected") storeErrors.push(`kill flag not saved: ${String((killed.reason as Error)?.message ?? killed.reason)}`);
    if (expired.status === "rejected") storeErrors.push(`approvals not expired: ${String((expired.reason as Error)?.message ?? expired.reason)}`);
    if (revoked.status === "rejected") storeErrors.push(`devices not revoked: ${String((revoked.reason as Error)?.message ?? revoked.reason)}`);
    let handlersFailed = 0;
    for (const h of this.killHandlers) { try { await h(); } catch { handlersFailed++; } }
    return {
      expiredApprovals: expired.status === "fulfilled" ? expired.value : 0, abortedRuns,
      revokedDevices: revoked.status === "fulfilled" ? revoked.value : 0, handlersFailed, storeErrors,
    };
  }

  /** Turns the kill switch off. Revoked devices stay revoked: register them again. */
  async revive(): Promise<void> {
    await this.stores.kill.setKilled(false);
    this.killedLocal = false;
    this.approvedCtrl = newShared();
    this.killCache = null;
  }
}

/** "60s", "10 min", "1 h". */
function fmtWindow(ms: number): string {
  return ms < 60_000 ? `${Math.round(ms / 1000)}s` : ms < 3_600_000 ? `${Math.round(ms / 60_000)} min` : `${Math.round(ms / 3_600_000)} h`;
}

/** One controller shared by all approved calls (many may listen at once). */
function newShared(): AbortController {
  const c = new AbortController();
  setMaxListeners(0, c.signal);
  return c;
}

/** Collects a streamed tool result (an async generator) into an array, so it can be checked and redacted like any
 *  other. At most 1,000 pieces; if there were more, the last item is "[truncated]". */
async function drain(v: unknown, signal?: AbortSignal): Promise<unknown> {
  if (v === null || typeof v !== "object" || typeof (v as AsyncIterable<unknown>)[Symbol.asyncIterator] !== "function") return v;
  const parts: unknown[] = [];
  // Breaking out of for-await calls the generator's return(), so a stopped or timed-out stream is closed, not left running.
  for await (const p of v as AsyncIterable<unknown>) {
    if (signal?.aborted) break;
    if (parts.length >= 1000) { parts.push("[truncated]"); break; }
    parts.push(p);
  }
  return parts;
}

/** A promise that resolves true when the signal aborts, and a cleanup that removes its listener. */
function abortedPromise(signal: AbortSignal): { promise: Promise<boolean>; cleanup: () => void } {
  if (signal.aborted) return { promise: Promise.resolve(true), cleanup: () => {} };
  let onAbort!: () => void;
  const promise = new Promise<boolean>((resolve) => { onAbort = () => resolve(true); signal.addEventListener("abort", onAbort, { once: true }); });
  return { promise, cleanup: () => signal.removeEventListener("abort", onAbort) };
}

export function createGuard(opts: GuardOptions = {}): Guard {
  return new Guard(opts);
}

/** An audit sink that keeps events in an array (tests, debugging). */
export function memoryAudit(): AuditSink & { events: AuditEvent[] } {
  const events: AuditEvent[] = [];
  return { events, write: (e) => { events.push(e); } };
}
