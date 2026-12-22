// Per-tool rate limits: an extra brake on a looping or manipulated model. They never approve anything; they only
// refuse when a kind of action happens too often. Ported from Nat (lib/ratelimit.ts).
import type { RateStore } from "./stores/types.js";
import type { Level } from "./types.js";
import { DAY, HOUR, MINUTE } from "./util.js";

export interface Limit {
  n: number;
  per: "minute" | "hour" | "day";
}

export interface RateLimitConfig {
  /** Approval requests created. Default 10 per hour. Set to null to turn off. */
  approvals?: Limit | null;
  /** Limits for single tools, by name. */
  perTool?: Record<string, Limit>;
  /** Named groups of tools that share one limit: { email: { tools: ["gmail_draft", "outlook_draft"], limit: {...} } }. */
  groups?: Record<string, { tools: string[]; limit: Limit }>;
  /** Every tool call, across tools. */
  allCalls?: Limit;
  /** "requester" (default): every requester has their own counters, so one user (or one injected loop) cannot use up
   *  everyone's limits. "global": one set of counters for everyone. */
  scope?: "requester" | "global";
  /** With scope "requester", also cap approval requests across everyone. Default 100 per hour; null turns it off.
   *  Requester ids should be authenticated user ids: if they are cheap to make, this cap is what protects the person
   *  approving. */
  globalApprovals?: Limit | null;
}

export const windowMs = (l: Limit) => (l.per === "minute" ? MINUTE : l.per === "hour" ? HOUR : DAY);

export function validLimit(l: unknown): l is Limit {
  const x = l as Limit;
  return !!x && Number.isInteger(x.n) && x.n >= 1 && x.n <= 1_000_000 && (x.per === "minute" || x.per === "hour" || x.per === "day");
}

/** Which buckets a call counts against. `critical` means it will become an approval request. */
export function bucketsFor(cfg: RateLimitConfig, tool: string, level: Level): { name: string; limit: Limit }[] {
  const out: { name: string; limit: Limit }[] = [];
  const approvals = cfg.approvals === undefined ? { n: 10, per: "hour" as const } : cfg.approvals;
  if (level === "critical" && approvals) out.push({ name: "approvals", limit: approvals });
  const own = cfg.perTool && Object.prototype.hasOwnProperty.call(cfg.perTool, tool) ? cfg.perTool[tool] : undefined;
  if (own) out.push({ name: `tool:${tool}`, limit: own });
  for (const [g, spec] of Object.entries(cfg.groups ?? {})) if (spec.tools.includes(tool)) out.push({ name: `group:${g}`, limit: spec.limit });
  if (cfg.allCalls) out.push({ name: "all", limit: cfg.allCalls });
  for (const b of out) if (!validLimit(b.limit)) throw new Error(`taintwall: invalid rate limit for ${b.name}`);
  return out;
}

/** Checks every configured limit up front, so a bad one fails when the guard is created, not on first use. */
export function validateRateLimits(cfg: RateLimitConfig): void {
  const all: [string, unknown][] = [["approvals", cfg.approvals], ["allCalls", cfg.allCalls], ["globalApprovals", cfg.globalApprovals]];
  for (const [k, v] of Object.entries(cfg.perTool ?? {})) all.push([`perTool.${k}`, v]);
  for (const [k, v] of Object.entries(cfg.groups ?? {})) all.push([`groups.${k}`, v?.limit]);
  for (const [name, l] of all) if (l !== undefined && l !== null && !validLimit(l)) throw new Error(`taintwall: invalid rate limit for ${name}`);
  if (cfg.scope !== undefined && cfg.scope !== "requester" && cfg.scope !== "global") throw new Error("taintwall: rate limit scope must be requester or global");
}

export class RateLimiter {
  constructor(private readonly store: RateStore, private readonly cfg: RateLimitConfig = {}, private readonly now: () => number = Date.now) {
    validateRateLimits(cfg);
  }

  /** Counts this call. Returns a plain refusal when a bucket is full (nothing is counted then), or null. */
  async take(tool: string, level: Level, requester = ""): Promise<string | null> {
    const own = bucketsFor(this.cfg, tool, level);
    const perRequester = (this.cfg.scope ?? "requester") === "requester";
    const buckets = own.map((b) => ({ ...b, key: perRequester ? JSON.stringify(["r", requester, b.name]) : b.name }));
    const globalCap = this.cfg.globalApprovals === undefined ? { n: 100, per: "hour" as const } : this.cfg.globalApprovals;
    if (perRequester && level === "critical" && globalCap && this.cfg.approvals !== null) buckets.push({ name: "approvals", limit: globalCap, key: "approvals" });
    if (!buckets.length) return null;
    const full = await this.store.take(buckets.map((b) => ({ name: b.key, limit: b.limit.n, windowMs: windowMs(b.limit) })), this.now());
    if (!full) return null;
    const b = buckets.find((x) => x.key === full)!;
    const what = b.name === "approvals" ? "approval requests" : b.name === "all" ? "tool calls" : b.name.startsWith("tool:") ? `${tool} calls` : `${b.name.slice(6)} actions`;
    return `Safety limit reached: ${b.limit.n} ${what} per ${b.limit.per}. Try again later.`;
  }
}
