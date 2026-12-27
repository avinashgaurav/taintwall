// Alerts on unusual tool use. Opt in: pass `alerts: { onAlert }` to createGuard. The guard counts what it sees per
// requester (and per run where a rule says so) in sliding windows, and calls onAlert when a rule's threshold is hit.
// An alert never changes a decision: onAlert runs later, its errors are caught, and a slow one is not waited for.
import { redactText } from "./redact.js";

export type AlertKind = "blocked_calls" | "approval_requests" | "injection" | "budget" | "unlisted_tool" | "denied_retry" | "tracker_saturated";

export interface Alert {
  kind: AlertKind;
  /** Who asked for the work (capped and redacted). "*" for an alert across all requesters. */
  requester: string;
  runId?: string;
  tool?: string;
  /** How many events were seen in the window. */
  count: number;
  windowMs: number;
  at: number;
  /** A short plain reason, redacted and capped. Built from fixed text, tool names and counts: never arguments. */
  detail: string;
  /** Alerts dropped since the last one delivered, because too many onAlert calls were still running. */
  droppedSince?: number;
}

export interface CountRule {
  /** Alert when this many events are seen within windowMs. */
  threshold?: number;
  windowMs?: number;
}

export interface AlertRules {
  /** Many blocked calls from one requester. Default 5 in 60 seconds. Kill switch blocks are not counted. */
  blockedCalls?: CountRule | false;
  /** Many new approval requests from one requester (reused, rate limited or refused ones don't count). Default 10 in 10 minutes. */
  approvalRequests?: CountRule | false;
  /** A tool result with a high injection score. Default: score 0.6 or more (the "high" label). Once per run in 10
   *  minutes, and again when a later result in the run scores higher. */
  injection?: { minScore?: number; windowMs?: number } | false;
  /** A run near or over its hop, depth or time budget. Default: at 80% (near) and when over, once each per run in 10 minutes. */
  budget?: { nearRatio?: number; windowMs?: number } | false;
  /** A tool that is not in the policy was called. At most one alert per requester per window (default 1 hour),
   *  naming up to 5 new tools and a count. */
  unlistedTool?: { windowMs?: number } | false;
  /** The exact same call (same approval hash) was denied by a person and then asked for again. Changed arguments
   *  make a new hash and start over. Default 3 retries in 1 hour. */
  deniedRetry?: CountRule | false;
}

export interface AlertOptions {
  onAlert: (alert: Alert) => void | Promise<void>;
  rules?: AlertRules;
  /** Stop waiting for onAlert after this long. Default 5 seconds. Its result is never waited for by a tool call. */
  timeoutMs?: number;
  /** Most keys (counters and marks) kept at once. Default 10,000. */
  maxKeys?: number;
}

const MIN = 60_000;
export const ALERT_DEFAULTS = {
  blockedCalls: { threshold: 5, windowMs: MIN },
  approvalRequests: { threshold: 10, windowMs: 10 * MIN },
  injection: { minScore: 0.6, windowMs: 10 * MIN },
  budget: { nearRatio: 0.8, windowMs: 10 * MIN },
  unlistedTool: { windowMs: 60 * MIN },
  deniedRetry: { threshold: 3, windowMs: 60 * MIN },
} as const;

/** onAlert calls running at once before new alerts are dropped (each kind also has one extra slot). */
export const MAX_INFLIGHT = 100;
/** Largest threshold a rule accepts (each counter keeps up to this many timestamps). */
export const MAX_THRESHOLD = 10_000;
/** A backstop across all requesters alerts at this many times a rule's threshold. */
export const GLOBAL_FACTOR = 10;
const SATURATED_WINDOW = 10 * MIN;
/** How long per-run marks (injection score, unlisted tools seen) are kept. */
const RUN_MARK_MS = 24 * 60 * MIN;

/** Redacts secrets, cards, Aadhaar and the like, removes control, zero-width and direction characters, then caps. */
export function cleanAlertText(v: unknown, max: number): string {
  const red = redactText(String(v ?? "")).text
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2064\u2066-\u2069\ufeff]/g, " ");
  return red.length > max ? `${red.slice(0, max - 3)}...` : red;
}

const num = (v: unknown, d: number) => (typeof v === "number" && Number.isFinite(v) && v > 0 ? v : d);

interface Entry {
  requester: string;
  /** Last activity. */
  at: number;
  windowMs: number;
  times?: number[];
  score?: number;
  seen?: string[];
  pending?: string[];
  newCount?: number;
}

export type FireResult = { status: "sent"; alert: Alert } | { status: "debounced" } | { status: "dropped" };

/** Sliding-window counters, debounce marks and per-run marks, bounded in memory. */
export class AlertTracker {
  /** "c:<kind>" counters, "d:<kind>" debounce marks, "x:denied" denied calls, "r:<kind>" per-run marks. */
  private readonly maps = new Map<string, Map<string, Entry>>();
  private size = 0;
  private readonly perRequester = new Map<string, number>();
  /** Each requester's last activity, so eviction can pick the least recently active first. */
  private readonly requesterSeen = new Map<string, number>();
  /** Backstop counters across all requesters: one per kind, never evicted. */
  private readonly global = new Map<string, number[]>();
  private readonly maxKeys: number;
  private readonly timeoutMs: number;
  private inflight = 0;
  private readonly overflow = new Set<AlertKind>();
  private readonly pendingDeliveries = new Set<Promise<void>>();
  private droppedSince = 0;
  private lastPrune: number;
  private saturated = false;
  /** All alerts dropped because onAlert was busy. */
  dropped = 0;

  constructor(private readonly opts: AlertOptions, private readonly now: () => number) {
    if (typeof opts?.onAlert !== "function") throw new Error("taintwall: alerts.onAlert must be a function");
    this.maxKeys = Math.max(10, Math.floor(num(opts.maxKeys, 10_000)));
    this.timeoutMs = num(opts.timeoutMs, 5_000);
    this.lastPrune = now();
    for (const [name, r] of Object.entries(opts.rules ?? {})) {
      const th = r && typeof r === "object" ? (r as CountRule).threshold : undefined;
      if (typeof th === "number" && th > MAX_THRESHOLD) throw new Error(`taintwall: alerts.rules.${name}.threshold must be at most ${MAX_THRESHOLD}`);
    }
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

  /** Time since t, never negative (a clock that steps back counts as no time passed). */
  private since(t: number): number {
    return Math.max(0, this.now() - t);
  }

  private live(e: Entry): boolean {
    return this.since(e.at) < e.windowMs;
  }

  private map(name: string): Map<string, Entry> {
    let m = this.maps.get(name);
    if (!m) { m = new Map(); this.maps.set(name, m); }
    return m;
  }

  private get(name: string, key: string): Entry | undefined {
    const e = this.maps.get(name)?.get(key);
    if (e && !this.live(e)) { this.del(name, key); return undefined; }
    return e;
  }

  private put(name: string, key: string, e: Entry): void {
    const m = this.map(name);
    const old = m.get(key);
    if (old) { m.delete(key); this.dec(old.requester); }
    m.set(key, e);
    this.size++;
    this.perRequester.set(e.requester, (this.perRequester.get(e.requester) ?? 0) + 1);
    this.requesterSeen.set(e.requester, Math.max(this.requesterSeen.get(e.requester) ?? 0, this.now()));
    this.maybePrune();
  }

  private del(name: string, key: string): void {
    const m = this.maps.get(name);
    const e = m?.get(key);
    if (!m || !e) return;
    m.delete(key);
    this.dec(e.requester);
  }

  private dec(requester: string): void {
    this.size--;
    const n = (this.perRequester.get(requester) ?? 1) - 1;
    if (n <= 0) { this.perRequester.delete(requester); this.requesterSeen.delete(requester); } else this.perRequester.set(requester, n);
  }

  private slide(times: number[], windowMs: number, keep: number): number[] {
    const now = this.now();
    times.push(now);
    const kept = times.filter((t) => this.since(t) < windowMs);
    return kept.length > keep ? kept.slice(kept.length - keep) : kept;
  }

  /** Counts one event for `kind` under `key` and returns how many are in the window now. */
  count(kind: AlertKind, requester: string, key: string, windowMs: number, keep: number): number {
    const e = this.get(`c:${kind}`, key);
    const times = this.slide(e?.times ?? [], windowMs, keep);
    // Last activity never moves back, even if the clock does.
    this.put(`c:${kind}`, key, { requester, at: Math.max(this.now(), ...times), windowMs, times });
    return times.length;
  }

  /** Counts one event for `kind` across all requesters (the backstop). */
  countGlobal(kind: AlertKind, windowMs: number, keep: number): number {
    const times = this.slide(this.global.get(kind) ?? [], windowMs, keep);
    this.global.set(kind, times);
    return times.length;
  }

  /** Remembers that a person denied the call under `key`. */
  markDenied(requester: string, key: string, windowMs: number): void {
    this.put("x:denied", key, { requester, at: this.now(), windowMs });
  }

  /** True when the call under `key` was denied and not yet forgotten. */
  wasDenied(key: string): boolean {
    return this.get("x:denied", key) !== undefined;
  }

  /** A per-run mark (created when missing). Kept 24 hours after its last use. */
  runMark(kind: AlertKind, requester: string, key: string): Entry {
    const e = this.get(`r:${kind}`, key) ?? { requester, at: this.now(), windowMs: RUN_MARK_MS };
    e.at = this.now();
    this.put(`r:${kind}`, key, e);
    return e;
  }

  /** Sets a debounce mark without sending anything. */
  mark(kind: AlertKind, key: string, windowMs: number): void {
    this.put(`d:${kind}`, key, { requester: "*", at: this.now(), windowMs });
  }

  isDebounced(kind: AlertKind, key: string): boolean {
    return this.get(`d:${kind}`, key) !== undefined;
  }

  /** Sends an alert unless the same debounce key fired within its window. The debounce mark is set only when the
   *  alert is accepted for delivery. Never throws, never waits for onAlert. */
  fire(debounceKey: string, a: Omit<Alert, "at" | "droppedSince">, o: { force?: boolean } = {}): FireResult {
    if (!o.force && this.isDebounced(a.kind, debounceKey)) return { status: "debounced" };
    let usesOverflow = false;
    if (this.inflight >= MAX_INFLIGHT) {
      if (this.overflow.has(a.kind)) { this.dropped++; this.droppedSince++; return { status: "dropped" }; }
      this.overflow.add(a.kind);
      usesOverflow = true;
    }
    this.put(`d:${a.kind}`, debounceKey, { requester: a.requester, at: this.now(), windowMs: a.windowMs });
    const alert: Alert = {
      kind: a.kind, requester: a.requester === "*" ? "*" : cleanAlertText(a.requester, 128), count: a.count, windowMs: a.windowMs, at: this.now(),
      detail: cleanAlertText(a.detail, 300),
    };
    if (a.runId) alert.runId = cleanAlertText(a.runId, 64);
    if (a.tool) alert.tool = cleanAlertText(a.tool, 128);
    if (this.droppedSince) { alert.droppedSince = this.droppedSince; this.droppedSince = 0; }
    this.deliver(alert, usesOverflow);
    return { status: "sent", alert };
  }

  private deliver(alert: Alert, usesOverflow: boolean): void {
    this.inflight++;
    let finish!: () => void;
    const p = new Promise<void>((resolve) => {
      let done = false;
      let timer: ReturnType<typeof setTimeout> | undefined;
      finish = () => {
        if (done) return;
        done = true;
        this.inflight--;
        if (usesOverflow) this.overflow.delete(alert.kind);
        if (timer) clearTimeout(timer);
        this.pendingDeliveries.delete(p);
        resolve();
      };
      // setImmediate: onAlert starts after the current call has moved on.
      setImmediate(() => {
        timer = setTimeout(finish, this.timeoutMs);
        timer.unref?.();
        Promise.resolve().then(() => this.opts.onAlert({ ...alert })).then(finish, finish);
      });
    });
    this.pendingDeliveries.add(p);
  }

  /** Waits (up to ms) for alerts still being delivered. */
  async flush(ms = this.timeoutMs): Promise<void> {
    if (!this.pendingDeliveries.size) return;
    let timer: ReturnType<typeof setTimeout> | undefined;
    await Promise.race([Promise.allSettled([...this.pendingDeliveries]), new Promise<void>((r) => { timer = setTimeout(r, ms); })]);   // not unref'd: a top-level await must not exit early
    if (timer) clearTimeout(timer);
  }

  /** True once after live keys had to be evicted. */
  takeSaturated(): boolean {
    const s = this.saturated;
    this.saturated = false;
    return s;
  }

  private maybePrune(): void {
    if (this.size > this.maxKeys || this.since(this.lastPrune) >= MIN) this.prune();
  }

  /** Drops entries past their own window. If live entries still exceed maxKeys, evicts about 10% in one batch,
   *  taking from the requesters with the most keys first, and marks the tracker saturated. */
  prune(): void {
    this.lastPrune = this.now();
    for (const [name, m] of this.maps) for (const [k, e] of m) if (!this.live(e)) this.del(name, k);
    if (this.size <= this.maxKeys) return;
    this.saturated = true;
    const toEvict = this.size - Math.floor(this.maxKeys * 0.9);
    // Level the heaviest requesters down: find the highest key count L where trimming everyone above L to L frees
    // enough keys, then trim. Light requesters keep their keys.
    // Marks for requester "*" (global debounce marks, a few per kind) are never evicted, or a flood could repeat them.
    const people = [...this.perRequester].filter(([r]) => r !== "*");
    const counts = people.map(([, n]) => n);
    const freed = (level: number) => counts.reduce((sum, n) => sum + Math.max(0, n - level), 0);
    let lo = 0, hi = Math.max(0, ...counts);
    while (lo < hi) { const mid = Math.ceil((lo + hi) / 2); if (freed(mid) >= toEvict) lo = mid; else hi = mid - 1; }
    // Trim everyone above lo + 1 down to lo + 1, then take one more key from as many of those above lo as needed.
    const quota = new Map<string, number>();
    let extra = toEvict - freed(lo + 1);
    // The extra keys come from the least recently active requesters first, not the oldest ones.
    const byActivity = people.sort((a, b) => (this.requesterSeen.get(a[0]) ?? 0) - (this.requesterSeen.get(b[0]) ?? 0));
    for (const [req, n] of byActivity) {
      let q = Math.max(0, n - lo - 1);
      if (n > lo && extra > 0) { q++; extra--; }
      if (q) quota.set(req, q);
    }
    for (const [name, m] of this.maps) {
      for (const [k, e] of m) {
        const q = quota.get(e.requester);
        if (!q) continue;
        this.del(name, k);
        if (q <= 1) quota.delete(e.requester); else quota.set(e.requester, q - 1);
      }
    }
  }

  /** For tests: how many keys one requester holds. */
  keysFor(requester: string): number {
    return this.perRequester.get(requester) ?? 0;
  }

  /** For tests: how many keys are held. */
  sizes(): { total: number; requesters: number } {
    return { total: this.size, requesters: this.perRequester.size };
  }
}
