// "What left my system": a per-day count of everything sent out (model calls, web fetches, API calls) and how many
// sensitive values were redacted on the way. Counts and token totals only, never content. Ported from Nat
// (lib/egress.ts).
import type { RedactionCounts } from "./redact.js";
import type { EgressStore } from "./stores/types.js";

export interface EgressItem {
  kind: string;
  count?: number;
  tokens?: number;
}

/** Merges items of the same kind. */
export function mergeEgress(items: EgressItem[]): { kind: string; count: number; tokens: number }[] {
  const m = new Map<string, { count: number; tokens: number }>();
  for (const i of items) {
    const kind = String(i.kind ?? "").replace(/[^\w.:-]/g, "_").slice(0, 64);
    const c = Math.max(0, Math.round(i.count ?? 1)), t = Math.max(0, Math.round(i.tokens ?? 0));
    if (!kind || (!c && !t)) continue;
    const cur = m.get(kind) ?? { count: 0, tokens: 0 };
    m.set(kind, { count: cur.count + c, tokens: cur.tokens + t });
  }
  return [...m.entries()].map(([kind, v]) => ({ kind, ...v }));
}

export const redactionItems = (counts: RedactionCounts): EgressItem[] =>
  Object.entries(counts).filter(([, n]) => !!n).map(([k, n]) => ({ kind: `redacted_${k}`, count: n as number }));

/** The calendar day in a time zone, as YYYY-MM-DD. */
export function dayIn(timeZone: string, at: number): string {
  return new Intl.DateTimeFormat("en-CA", { timeZone, year: "numeric", month: "2-digit", day: "2-digit" }).format(new Date(at));
}

export class EgressLog {
  constructor(private readonly store: EgressStore, private readonly timeZone = "UTC", private readonly now: () => number = Date.now) {
    dayIn(timeZone, 0); // throws early on a bad time zone
  }

  /** Adds to today's counts. Never throws: a counting failure must not break a reply. */
  async record(items: EgressItem[]): Promise<void> {
    const day = dayIn(this.timeZone, this.now());
    for (const r of mergeEgress(items)) {
      try { await this.store.add(day, r.kind, r.count, r.tokens); } catch { /* counting is best effort */ }
    }
  }

  async recordRedactions(counts: RedactionCounts): Promise<void> {
    await this.record(redactionItems(counts));
  }

  /** The last `days` days, newest first. */
  async report(days = 14): Promise<{ day: string; kind: string; count: number; tokens: number }[]> {
    return this.store.report(dayIn(this.timeZone, this.now() - days * 86_400_000));
  }
}
