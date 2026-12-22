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

export class RateLimiter {
  constructor(private readonly store: RateStore, private readonly cfg: RateLimitConfig = {}, private readonly now: () => number = Date.now) {}

  /** Counts this call. Returns a plain refusal when a bucket is full (nothing is counted then), or null. */
  async take(tool: string, level: Level): Promise<string | null> {
    const buckets = bucketsFor(this.cfg, tool, level);
    if (!buckets.length) return null;
    const full = await this.store.take(buckets.map((b) => ({ name: b.name, limit: b.limit.n, windowMs: windowMs(b.limit) })), this.now());
    if (!full) return null;
    const b = buckets.find((x) => x.name === full)!;
    const what = full === "approvals" ? "approval requests" : full === "all" ? "tool calls" : full.startsWith("tool:") ? `${tool} calls` : `${full.slice(6)} actions`;
    return `Safety limit reached: ${b.limit.n} ${what} per ${b.limit.per}. Try again later.`;
  }
}
