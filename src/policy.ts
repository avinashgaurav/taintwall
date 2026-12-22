// Taint gating. Text from outside (emails, web pages, files, tickets, chat messages) can try to talk the agent into
// doing things. Once a run has read such text it is "tainted", and from then on every tool that could carry data out
// or plant something lasting needs a person's approval, whatever the model says. Ported from Nat (lib/policy.ts),
// with Nat's own tool lists replaced by configuration.
import type { Level, Run, TaintState } from "./types.js";
import { headTail, stableStringify, toText } from "./util.js";

/** A fresh, clean taint state. Keep one per conversation and pass it to every startRun of that conversation: the
 *  model still remembers outside text from earlier turns. */
export const newTaint = (): TaintState => ({ tainted: false, sources: [], outside: [] });

export type LevelSpec = Level | ((args: any) => Level);

export interface ToolPolicy {
  /** How risky the tool is. Missing tools use policy.defaultLevel. */
  level?: LevelSpec;
  /** Its output is outside text: reading it taints the run (unless the result is empty). Default: true for "read"
   *  tools (most reads bring in text someone else wrote), false for others. Set false for a read of your own trusted
   *  data, such as the user's settings. */
  taints?: boolean | ((output: unknown) => boolean);
  /** A write tool that stays allowed after taint (it cannot carry data out or plant anything: start a timer). */
  safeWhenTainted?: boolean | ((args: any) => boolean);
  /** Always needs approval for these arguments, tainted or not. */
  alwaysApprove?: (args: any) => boolean;
  /** Argument names that hold a web address the tool will open or fetch. See urlNeedsApproval. */
  urlArgs?: string[];
  /** Argument names that hold a file path. Checked against guard paths rules. */
  pathArgs?: string[];
  /** One plain line for the approval card. */
  summarize?: (args: any) => string;
}

export interface PolicyConfig {
  tools?: Record<string, ToolPolicy>;
  /** Level for a tool that is not listed. Default "critical": an unknown tool never runs without approval. */
  defaultLevel?: Level;
  /** Extra rule for tools whose output is outside text, e.g. every connector: (name) => name.startsWith("mcp_"). */
  isTaintSource?: (tool: string) => boolean;
  /** Extra rule for tools that are critical once tainted even if their level is "read", e.g. a connector search that
   *  could carry private text out in its query. */
  sensitiveWhenTainted?: (tool: string, args: any) => boolean;
  /** How much outside text to keep per run for the injection score. Default 12 pieces. */
  maxOutsidePieces?: number;
  /** Whether a "read" tool with no `taints` setting taints the run. Default true. */
  readsTaintByDefault?: boolean;
}

/** Longest approval card text. Anything longer is cut with a visible "[+N more characters not shown]" marker. */
export const MAX_SUMMARY = 2000;

/** True when an outside-data tool found nothing: no result, an empty list, an empty string or an empty plain object.
 *  Nothing from outside reached the model, so the run stays clean. Anything else, including a "no results" message
 *  (which can echo the search text), counts as outside text. */
export function emptyResult(output: unknown): boolean {
  if (output === null || output === undefined) return true;
  if (typeof output === "string") return output.trim() === "";
  if (Array.isArray(output)) return output.length === 0;
  if (typeof output !== "object") return false;
  const proto = Object.getPrototypeOf(output);
  return (proto === Object.prototype || proto === null) && Object.keys(output).length === 0;
}

/** True when the user named this host themselves in this turn ("watch the price on flipkart.com"). */
export function hostNamed(host: string, userText: string): boolean {
  const h = host.toLowerCase().replace(/^www\./, "");
  if (!h) return false;
  // The name must end there: "evil.com" is not named by "evil.com.au", but "evil.com." at the end of a sentence is.
  const re = new RegExp(`(^|[^a-z0-9.-])(www\\.)?${h.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}(?=$|[^a-z0-9.-]|\\.(?:$|[^a-z0-9-]))`, "i");
  return re.test(userText);
}

/** True when opening or fetching this address needs approval: it can carry data out (a query, a fragment, a login
 *  part) or the user did not name the site themselves. A malformed address always needs approval. */
export function urlNeedsApproval(raw: unknown, userText: string): boolean {
  let u: URL;
  try { u = new URL(String(raw ?? "")); } catch { return true; }
  if (!/^https?:$/.test(u.protocol)) return true;
  if (u.search || u.hash || u.username || u.password) return true;
  return !hostNamed(u.hostname, userText);
}

export class Policy {
  constructor(readonly config: PolicyConfig = {}) {}

  tool(name: string): ToolPolicy | undefined {
    return Object.prototype.hasOwnProperty.call(this.config.tools ?? {}, name) ? this.config.tools![name] : undefined;
  }

  /** The tool's own level, before taint. */
  baseLevel(name: string, args: unknown): Level {
    const spec = this.tool(name)?.level ?? this.config.defaultLevel ?? "critical";
    const l = typeof spec === "function" ? spec(args) : spec;
    return l === "read" || l === "write" || l === "critical" ? l : "critical";
  }

  isTaintSource(name: string): boolean {
    if (this.config.isTaintSource?.(name)) return true;
    const p = this.tool(name);
    const t = p?.taints;
    if (t === true || typeof t === "function") return true;
    if (t === false || !p) return false;
    // Listed tool with no setting: a "read" taints unless turned off (a level that depends on args is checked as read).
    const isRead = typeof p.level === "function" || p.level === "read" || (p.level === undefined && (this.config.defaultLevel ?? "critical") === "read");
    return isRead && this.config.readsTaintByDefault !== false;
  }

  /** Does this output taint the run? */
  taints(name: string, output: unknown): boolean {
    const t = this.tool(name)?.taints;
    if (typeof t === "function") { try { return !!t(output); } catch { return true; } }
    if (!this.isTaintSource(name)) return false;
    return !emptyResult(output);
  }

  /** A tool that needs approval once the run is tainted. By default every "write" tool, plus anything
   *  config.sensitiveWhenTainted names. A "critical" tool needs approval anyway. */
  sensitiveWhenTainted(name: string, args: unknown, base: Level): boolean {
    if (this.config.sensitiveWhenTainted?.(name, args)) return true;
    if (base !== "write") return false;
    const safe = this.tool(name)?.safeWhenTainted;
    const isSafe = typeof safe === "function" ? !!safe(args) : !!safe;
    return !isSafe;
  }

  /** The level a call really runs at, given the run's taint and the user's own words, plus why. */
  effectiveLevel(name: string, args: unknown, run: Pick<Run, "taint" | "userText">): { level: Level; reason: string } {
    const base = this.baseLevel(name, args);
    if (base === "critical") return { level: "critical", reason: this.tool(name) ? "this action always needs approval" : "this tool is not in the policy, so it needs approval" };
    const p = this.tool(name);
    if (p?.alwaysApprove?.(args)) return { level: "critical", reason: "these arguments always need approval" };
    for (const key of p?.urlArgs ?? []) {
      const v = (args as Record<string, unknown> | null)?.[key];
      for (const url of Array.isArray(v) ? v : v === undefined || v === null || v === "" ? [] : [v]) {
        // Only plain strings are checked; anything else (an object holding addresses) needs approval.
        if (typeof url !== "string" || urlNeedsApproval(url, run.userText)) return { level: "critical", reason: "the web address could carry data out, or you did not name the site yourself" };
      }
    }
    if (run.taint.tainted && this.sensitiveWhenTainted(name, args, base)) {
      return { level: "critical", reason: `this run has read outside text (${run.taint.sources.slice(-3).join(", ") || "a tool result"}), so this action needs approval` };
    }
    return { level: base, reason: base };
  }

  /** Records a tool's output on the run. Returns true if it tainted the run. */
  observe(run: Run, name: string, output: unknown): boolean {
    if (!this.taints(name, output)) return false;
    const t = run.taint;
    t.tainted = true;
    t.sources.push(name);
    const max = this.config.maxOutsidePieces ?? 12;
    const text = headTail(toText(output));
    // Past the cap, later pieces are folded into the last slot (head and tail), so the newest text is always scored.
    if (t.outside.length < max) t.outside.push(text);
    else t.outside[max - 1] = headTail(`${t.outside[max - 1]}\n${text}`);
    return true;
  }

  /** The approval card text. Never cut silently: a person must not approve something they could not see. Without a
   *  summarize function, the card shows every argument (keys sorted). */
  summarize(name: string, args: unknown): string {
    const s = this.tool(name)?.summarize;
    let text: string | null = null;
    if (s) { try { text = String(s(args)); } catch { text = null; } }
    if (text === null) {
      let all: string;
      try { all = stableStringify(args); } catch { all = toText(args); }
      text = `${name} ${all}`;
    }
    return text.length <= MAX_SUMMARY ? text : `${text.slice(0, MAX_SUMMARY)} [+${text.length - MAX_SUMMARY} more characters not shown: open the full request before approving]`;
  }
}
