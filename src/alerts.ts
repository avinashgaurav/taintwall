// Alerts on unusual tool use. Opt in: pass `alerts: { onAlert }` to createGuard. The guard counts what it sees per
// requester (and per run where a rule says so) in sliding windows, and calls onAlert when a rule's threshold is hit.
// An alert never changes a decision: onAlert runs later, its errors are caught, and a slow one is not waited for.
import { redactText } from "./redact.js";

export type AlertKind = "blocked_calls" | "approval_requests" | "injection" | "budget" | "unlisted_tool" | "denied_retry";

export interface Alert {
  kind: AlertKind;
  /** Who asked for the work (capped and redacted). */
  requester: string;
  runId?: string;
  tool?: string;
  /** How many events were seen in the window. */
  count: number;
  windowMs: number;
  at: number;
  /** A short plain reason. Redacted and capped; never holds arguments or secrets. */
  detail: string;
}

export interface CountRule {
  /** Alert when this many events are seen within windowMs. */
  threshold?: number;
  windowMs?: number;
}

export interface AlertRules {
  /** Many blocked calls from one requester. Default 5 in 60 seconds. Kill switch blocks are not counted. */
  blockedCalls?: CountRule | false;
  /** Many approval requests from one requester. Default 10 in 10 minutes. */
  approvalRequests?: CountRule | false;
  /** A tool result with a high injection score. Default: score 0.6 or more (the "high" label), once per run in 10 minutes. */
  injection?: { minScore?: number; windowMs?: number } | false;
  /** A run near or over its hop, depth or time budget. Default: at 80% (near) and when over, once each per run in 10 minutes. */
  budget?: { nearRatio?: number; windowMs?: number } | false;
  /** A tool that is not in the policy was called. Once per tool per run (a run's marks are kept 24 hours by default). */
  unlistedTool?: { windowMs?: number } | false;
  /** The same call (same approval hash) was denied by a person and then asked for again. Default 3 retries in 1 hour. */
  deniedRetry?: CountRule | false;
}

export interface AlertOptions {
  onAlert: (alert: Alert) => void | Promise<void>;
  rules?: AlertRules;
  /** Stop waiting for onAlert after this long. Default 5 seconds. Its result is never waited for by a tool call. */
  timeoutMs?: number;
  /** Most counters kept at once. Old ones are dropped first. Default 10,000. */
  maxKeys?: number;
}

const MIN = 60_000;
export const ALERT_DEFAULTS = {
  blockedCalls: { threshold: 5, windowMs: MIN },
  approvalRequests: { threshold: 10, windowMs: 10 * MIN },
  injection: { minScore: 0.6, windowMs: 10 * MIN },
  budget: { nearRatio: 0.8, windowMs: 10 * MIN },
  unlistedTool: { windowMs: 24 * 60 * MIN },
  deniedRetry: { threshold: 3, windowMs: 60 * MIN },
} as const;

const MAX_INFLIGHT = 100;

/** Removes control characters, caps the length, then redacts secrets, cards, Aadhaar and the like. */
export function cleanAlertText(v: unknown, max: number): string {
  // eslint-disable-next-line no-control-regex
  const s = String(v ?? "").replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]/g, " ");
  const red = redactText(s.slice(0, max * 2)).text;
  return red.length > max ? `${red.slice(0, max - 3)}...` : red;
}

const num = (v: unknown, d: number) => (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : d);

/** Sliding-window counters and debounce, bounded in memory. */
export class AlertTracker {
  private readonly counters = new Map<string, number[]>();
  private readonly lastFired = new Map<string, { at: number; windowMs: number }>();
  private readonly maxKeys: number;
  private readonly timeoutMs: number;
  private inflight = 0;
  private ops = 0;
  /** Alerts not delivered because too many onAlert calls were still running. */
  dropped = 0;

  private readonly denied = new Map<string, number>();

  constructor(private readonly opts: AlertOptions, private readonly now: () => number) {
    if (typeof opts?.onAlert !== "function") throw new Error("taintwall: alerts.onAlert must be a function");
    this.maxKeys = Math.floor(num(opts.maxKeys, 10_000));
    this.timeoutMs = num(opts.timeoutMs, 5_000);
  }

  /** The rule's settings with defaults, or null when it is turned off. */
  rule<K extends keyof AlertRules>(k: K): (typeof ALERT_DEFAULTS)[K] | null {
    const r = this.opts.rules?.[k];
    if (r === false) return null;
    const d = ALERT_DEFAULTS[k] as Record<string, number>;
    const out: Record<string, number> = {};
    for (const key of Object.keys(d)) out[key] = num((r as Record<string, unknown> | undefined)?.[key], d[key]!);
    return out as unknown as (typeof ALERT_DEFAULTS)[K];
  }

  /** Counts one event under `key` and returns how many are in the window now. */
  count(key: string, windowMs: number, keep: number): number {
    const now = this.now();
    this.maybePrune();
    let list = this.counters.get(key);
    if (list) this.counters.delete(key);   // re-insert so the newest keys are last (oldest are dropped first)
    else list = [];
    list.push(now);
    while (list.length && list[0]! <= now - windowMs) list.shift();
    if (list.length > keep) list.splice(0, list.length - keep);
    this.counters.set(key, list);
    return list.length;
  }

  /** Forgets a counter (a denied call that later ran, say). */
  reset(key: string): void {
    this.counters.delete(key);
  }

  /** Remembers that a person denied the call under `key`. */
  markDenied(key: string): void {
    this.denied.delete(key);
    this.denied.set(key, this.now());
    this.maybePrune();
  }

  /** True when the call under `key` was denied within windowMs. */
  wasDenied(key: string, windowMs: number): boolean {
    const at = this.denied.get(key);
    if (at === undefined) return false;
    if (this.now() - at >= windowMs) { this.denied.delete(key); return false; }
    return true;
  }

  /** Sends an alert unless the same debounce key fired within its window, and returns it (or null). Never throws,
   *  never waits for onAlert. */
  fire(debounceKey: string, a: Omit<Alert, "at">): Alert | null {
    const now = this.now();
    const last = this.lastFired.get(debounceKey);
    if (last && now - last.at < last.windowMs) return null;
    this.lastFired.delete(debounceKey);
    this.lastFired.set(debounceKey, { at: now, windowMs: a.windowMs });
    this.maybePrune();
    const alert: Alert = {
      kind: a.kind, requester: cleanAlertText(a.requester, 128), count: a.count, windowMs: a.windowMs, at: now,
      detail: cleanAlertText(a.detail, 300),
    };
    if (a.runId) alert.runId = cleanAlertText(a.runId, 64);
    if (a.tool) alert.tool = cleanAlertText(a.tool, 128);
    this.deliver(alert);
    return alert;
  }

  private deliver(alert: Alert): void {
    if (this.inflight >= MAX_INFLIGHT) { this.dropped++; return; }
    this.inflight++;
    let timer: ReturnType<typeof setTimeout> | undefined;
    let done = false;
    const finish = () => { if (done) return; done = true; this.inflight--; if (timer) clearTimeout(timer); };
    // setImmediate: onAlert starts after the current call has moved on, so even a slow synchronous start is not inside it.
    setImmediate(() => {
      timer = setTimeout(finish, this.timeoutMs);
      timer.unref?.();
      Promise.resolve().then(() => this.opts.onAlert({ ...alert })).then(finish, finish);
    }).unref?.();
  }

  private maybePrune(): void {
    if (++this.ops % 256 !== 0 && this.counters.size <= this.maxKeys && this.lastFired.size <= this.maxKeys && this.denied.size <= this.maxKeys) return;
    this.prune();
  }

  /** Drops counters with nothing left in their window and old debounce marks, then the oldest keys over the cap. */
  prune(): void {
    const now = this.now();
    const longest = Math.max(...Object.values(ALERT_DEFAULTS).map((d) => d.windowMs), ...Object.values(this.opts.rules ?? {}).map((r) => (r && typeof r === "object" ? num(r.windowMs, 0) : 0)));
    for (const [k, list] of this.counters) if (!list.length || list[list.length - 1]! <= now - longest) this.counters.delete(k);
    for (const [k, v] of this.lastFired) if (now - v.at >= v.windowMs) this.lastFired.delete(k);
    const deniedWindow = this.rule("deniedRetry")?.windowMs ?? ALERT_DEFAULTS.deniedRetry.windowMs;
    for (const [k, at] of this.denied) if (now - at >= deniedWindow) this.denied.delete(k);
    for (const m of [this.counters, this.lastFired, this.denied] as Map<string, unknown>[]) {
      for (const k of m.keys()) { if (m.size <= this.maxKeys) break; m.delete(k); }
    }
  }

  /** For tests: how many keys are held. */
  sizes(): { counters: number; debounce: number; denied: number } {
    return { counters: this.counters.size, debounce: this.lastFired.size, denied: this.denied.size };
  }
}
