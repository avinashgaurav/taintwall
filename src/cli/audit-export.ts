// `taintwall audit export`: one file an auditor can read, from taintwall's audit logs. It reads the hook logs
// (<dir>/claude-code, <dir>/codex, <dir>/copilot, <dir>/antigravity) and any audit.jsonl you name, checks each log's hash chain with its
// key, and writes a report: where each log came from and whether its chain is intact, counts by agent and outcome, and
// every event. Read-only: it never changes a log or creates a key.
import { existsSync, lstatSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { parseAuditLine, verifyAuditChain } from "../audit-chain.js";
import { redactText } from "../redact.js";
import { checkPrivate, writeFileAtomic } from "../stores/file.js";
import type { AuditEvent } from "../types.js";

export type ExportFormat = "md" | "csv" | "json";

export interface AuditSource {
  path: string;
  /** The agent the log belongs to (claude-code, codex, copilot, antigravity), or the folder name. */
  agent: string;
  entries: number;
  /** "verified", "no key" (the chain could not be checked), or what is wrong and where. */
  chain: string;
  ok: boolean;
  first?: number;
  last?: number;
  /** The last entry's place and hash, so an auditor can pin the log and spot entries removed from the end later. */
  lastSeq?: number;
  lastHash?: string;
}

export interface ExportRow { at: number; agent: string; session: string; tool: string; outcome: string; level?: string; reason?: string; source: string; seq: number }

const MAX_LOG = 200 * 1024 * 1024;
const clean = (s: unknown, max = 500) => redactText(String(s ?? "")).text.replace(/[\u0000-\u001f\u007f]/g, " ").slice(0, max);

/** Reads one audit.jsonl and checks its chain with the `key` file next to it. */
export function readLog(path: string, agent: string): { source: AuditSource; rows: ExportRow[] } {
  const abs = resolve(path);
  const st = lstatSync(abs);
  if (!st.isFile()) throw new Error(`${abs} is not a plain file`);
  if (st.size > MAX_LOG) throw new Error(`${abs} is larger than 200 MB`);
  const entries: unknown[] = [];
  let unreadable = 0;
  for (const line of readFileSync(abs, "utf8").split("\n")) {
    if (!line.trim()) continue;
    const e = parseAuditLine(line);
    if (e) entries.push(e); else { entries.push(null); unreadable++; }
  }
  const keyPath = join(dirname(abs), "key");
  let chain = "no key next to the log, so the chain could not be checked";
  let ok = false;
  let keySt: ReturnType<typeof lstatSync> | null = null;
  try { keySt = lstatSync(keyPath); } catch { /* no key */ }
  if (keySt) {
    const key = keySt.isFile() ? readFileSync(keyPath, "utf8").trim() : "";
    let keyProblem = "";
    if (!keySt.isFile()) keyProblem = "the key next to it is not a plain file";
    else if (!/^[0-9a-f]{32,128}$/i.test(key)) keyProblem = "the key next to it is not in taintwall's format";
    else { try { checkPrivate(keyPath, keySt, "file"); } catch { keyProblem = "the key next to it can be read by other users"; } }
    if (keyProblem && keyProblem !== "the key next to it can be read by other users") chain = `could not be checked: ${keyProblem}`;
    else {
      const r = verifyAuditChain(entries, key, { chainId: `file:${abs}` });
      ok = r.ok;
      chain = r.ok
        ? `checks out (${r.count} entries)${keyProblem ? `, but ${keyProblem}` : ""}`
        : r.reason === "genesis_mismatch"
          ? "NOT intact: the first entry belongs to another chain (a log copied or moved from elsewhere, or replaced)"
          : `NOT intact: entry ${r.index + 1} was ${r.reason.replace("_", " ")}`;
      if (keyProblem) ok = false;
    }
  }
  const events = entries.filter((e): e is AuditEvent => e !== null && typeof e === "object");
  const rows: ExportRow[] = events.map((e) => ({
    at: Number(e.at) || 0, agent: clean(e.agent || agent, 40), session: clean(e.runId, 120), tool: clean(e.tool, 120),
    outcome: clean(e.outcome, 40), ...(e.level ? { level: clean(e.level, 20) } : {}), ...(e.reason ? { reason: clean(e.reason) } : {}), source: abs,
    seq: Number.isSafeInteger(e.seq) ? e.seq! : -1,
  }));
  // A loop, not Math.min(...): a spread of hundreds of thousands of values overflows the stack.
  let first = Infinity, last = -Infinity;
  for (const r of rows) if (r.at > 0) { if (r.at < first) first = r.at; if (r.at > last) last = r.at; }
  const tail = events[events.length - 1];
  return {
    source: {
      path: abs, agent, entries: events.length, chain, ok,
      ...(Number.isFinite(first) ? { first, last } : {}),
      ...(tail && typeof tail.hash === "string" ? { lastSeq: tail.seq ?? events.length - 1, lastHash: tail.hash } : {}),
    },
    rows,
  };
}

/** The hook logs in a taintwall folder. */
export function defaultLogs(dir: string): { path: string; agent: string }[] {
  return ["claude-code", "codex", "copilot", "antigravity"].map((agent) => ({ path: join(dir, agent, "audit.jsonl"), agent })).filter((l) => existsSync(l.path));
}

const iso = (t: number | undefined) => (t ? new Date(t).toISOString().replace(".000Z", "Z") : "");
const csvCell = (s: unknown) => {
  let v = String(s ?? "");
  if (/^[=+\-@\t\r]/.test(v)) v = `'${v}`;   // a spreadsheet must not run a cell as a formula
  return /[",\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
};
/** Escapes text for a Markdown table cell, so text an agent wrote cannot break the table or render as links,
 *  images, code or HTML. */
const mdCell = (s: unknown) => String(s ?? "").replace(/\n/g, " ").replace(/[\\`*_[\]<>!|#]/g, (c) => `\\${c}`);

/** What each outcome the hooks write means. */
const OUTCOME_MEANING: Record<string, string> = {
  tainted: "the session read outside text, or read secrets (see the reason)",
  needs_approval: "a call needed a person's OK (a prompt, or a Codex hold)",
  approved: "a held call was let through, or taint was cleared from the command line (see the tool column)",
  blocked: "a call was refused",
  allowed: "a call was allowed without a prompt",
  denied: "a person said no",
  executed: "a call ran",
  failed: "a call failed",
  killed: "a run was stopped",
  alert: "an alert was raised",
};

export function formatExport(sources: AuditSource[], rows: ExportRow[], format: ExportFormat, now = Date.now(), limit = Infinity): string {
  if (format === "json") return `${JSON.stringify({ generatedAt: iso(now), sources, events: rows.map((r) => ({ ...r, at: iso(r.at) })) }, null, 2)}\n`;
  if (format === "csv") {
    // chain_checks_out: the log's chain checked out with the key stored next to it (not independent proof).
    const head = ["time", "agent", "session", "tool", "outcome", "level", "reason", "source", "seq", "chain_checks_out"];
    const okBy = new Map(sources.map((s) => [s.path, s.ok]));
    return `${[head.join(","), ...rows.map((r) => [iso(r.at), r.agent, r.session, r.tool, r.outcome, r.level ?? "", r.reason ?? "", r.source, r.seq, okBy.get(r.source) ? "yes" : "no"].map(csvCell).join(","))].join("\n")}\n`;
  }
  const counts = new Map<string, Map<string, number>>();
  for (const r of rows) {
    const m = counts.get(r.agent) ?? new Map<string, number>();
    m.set(r.outcome, (m.get(r.outcome) ?? 0) + 1);
    counts.set(r.agent, m);
  }
  const outcomes = [...new Set(rows.map((r) => r.outcome))].sort();
  const logNo = new Map(sources.map((s, i) => [s.path, i + 1]));
  const shown = rows.slice(0, limit);
  const lines = [
    "# taintwall audit export",
    "",
    `Generated ${iso(now)}. ${rows.length} event(s) from ${sources.length} log(s). Times are UTC.`,
    "",
    "Each log is a hash chain: every entry is signed (HMAC-SHA256) together with the one before it, so a changed,",
    "inserted or reordered entry, or one removed from the middle, breaks the chain from that point. \"Checks out\" means",
    "the chain is intact with the key stored next to the log. That key is readable by the same user (and anything",
    "running as them), who could rewrite and re-sign the whole log; and entries removed from the end are not detected",
    "without a saved copy of the last entry. So this shows the log was not edited by someone without the key; it is not",
    "independent proof. To detect later changes, keep this report (it lists each log's last entry) somewhere else.",
    "",
    "## Logs",
    "",
    "| # | Log | Agent | Entries in log | First | Last | Last entry (seq, hash) | Chain |",
    "| -: | :- | :- | -: | :- | :- | :- | :- |",
    ...sources.map((s, i) => `| ${i + 1} | ${mdCell(s.path)} | ${mdCell(s.agent)} | ${s.entries} | ${iso(s.first)} | ${iso(s.last)} | ${s.lastHash ? `${s.lastSeq}, ${s.lastHash.slice(0, 16)}...` : ""} | ${mdCell(s.chain)} |`),
    "",
    "## Events by agent and outcome",
    "",
    `| Agent | ${outcomes.map(mdCell).join(" | ")} |`,
    `| :- | ${outcomes.map(() => "-:").join(" | ")} |`,
    ...[...counts].map(([agent, m]) => `| ${mdCell(agent)} | ${outcomes.map((o) => m.get(o) ?? 0).join(" | ")} |`),
    "",
    ...outcomes.map((o) => `- ${mdCell(o)}: ${OUTCOME_MEANING[o] ?? "see the reason column"}`),
    "",
    "## Events",
    "",
    shown.length < rows.length ? `Showing the first ${shown.length} of ${rows.length} events; use --since, --limit or --format csv for the rest.` : "",
    "",
    "| Time | Log | Agent | Session | Tool | Outcome | Reason |",
    "| :- | -: | :- | :- | :- | :- | :- |",
    ...shown.map((r) => `| ${iso(r.at)} | ${logNo.get(r.source) ?? ""} | ${mdCell(r.agent)} | ${mdCell(r.session.slice(0, 60))} | ${mdCell(r.tool)} | ${mdCell(r.outcome)} | ${mdCell(r.reason ?? "")} |`),
    "",
  ];
  return lines.join("\n");
}

export const AUDIT_HELP = `taintwall audit export [--dir folder] [--file audit.jsonl ...] [--since YYYY-MM-DD] [--format md|csv|json] [--limit n] [--out file] [--force]

One file an auditor can read, from taintwall's audit logs: the Claude Code, Codex, Copilot and Antigravity hook logs in the
taintwall folder (default $TAINTWALL_DIR or ~/.taintwall), plus any audit.jsonl named with --file (its key must be in
the same folder). Each log's hash chain is checked and the result shown. Reasons are redacted. Read-only: it never
changes a log.

  --since <date>   Only events on or after this date (UTC).
  --format <f>     md (default, a readable report), csv (one row per event, for a spreadsheet), json.
  --limit <n>      Most events listed in the Markdown report (default 5000; csv and json list all).
  --out <file>     Write to this file instead of the screen. An existing file is kept unless --force.

Exit codes: 0 every chain checks out, 1 a chain is not intact or could not be checked, 2 usage error.`;

export function runAudit(argv: string[], io: { out: (t: string) => void; err: (t: string) => void }, env: NodeJS.ProcessEnv = process.env, now = Date.now()): number {
  const [sub, ...rest] = argv;
  if (!sub || sub === "-h" || sub === "--help") { (sub ? io.out : io.err)(AUDIT_HELP); return sub ? 0 : 2; }
  if (sub !== "export") { io.err(`taintwall audit: unknown command "${sub}"\n\n${AUDIT_HELP}`); return 2; }
  let dirArg: string | undefined, since: number | undefined, out: string | undefined, force = false, format: ExportFormat = "md", limit = 5000;
  const files: string[] = [];
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    const value = () => { const v = rest[++i]; if (v === undefined || v.startsWith("--")) throw new Error(`${a} needs a value`); return v; };
    try {
      if (a === "--dir") dirArg = value();
      else if (a === "--file") files.push(value());
      else if (a === "--out") out = value();
      else if (a === "--force") force = true;
      else if (a === "--format") { const f = value(); if (f !== "md" && f !== "csv" && f !== "json") throw new Error("--format must be md, csv or json"); format = f; }
      else if (a === "--since") {
        const v = value();
        const t = /^\d{4}-\d{2}-\d{2}$/.test(v) ? Date.parse(`${v}T00:00:00Z`) : NaN;
        // Reject dates that roll over (2026-02-31 would become March 3).
        if (!Number.isFinite(t) || new Date(t).toISOString().slice(0, 10) !== v) throw new Error("--since needs a real date like 2026-12-01");
        since = t;
      }
      else if (a === "--limit") { const n = Number(value()); if (!Number.isSafeInteger(n) || n < 1) throw new Error("--limit needs a whole number above 0"); limit = n; }
      else if (a === "-h" || a === "--help") { io.out(AUDIT_HELP); return 0; }
      else throw new Error(`unknown option ${a}`);
    } catch (e) { io.err(`taintwall audit export: ${(e as Error).message}`); return 2; }
  }
  const dir = dirArg ? resolve(dirArg) : env.TAINTWALL_DIR ? resolve(env.TAINTWALL_DIR) : join(homedir(), ".taintwall");
  const seenPaths = new Set<string>();
  const logs = [...defaultLogs(dir), ...files.map((f) => ({ path: f, agent: basename(dirname(resolve(f))) }))]
    .filter((l) => { const p = resolve(l.path); if (seenPaths.has(p)) return false; seenPaths.add(p); return true; });
  if (!logs.length) { io.err(`taintwall audit export: no audit logs found in ${dir} (and no --file given).`); return 1; }
  const sources: AuditSource[] = [];
  let rows: ExportRow[] = [];
  for (const l of logs) {
    try {
      const r = readLog(l.path, l.agent);
      sources.push(r.source);
      rows.push(...r.rows);
    } catch (e) {
      sources.push({ path: resolve(l.path), agent: l.agent, entries: 0, chain: `could not be read: ${clean((e as Error).message, 200)}`, ok: false });
    }
  }
  if (since !== undefined) rows = rows.filter((r) => r.at >= since!);
  rows.sort((a, b) => a.at - b.at || a.source.localeCompare(b.source) || a.seq - b.seq);
  const text = formatExport(sources, rows, format, now, format === "md" ? limit : Infinity);
  if (out) {
    const path = resolve(out);
    let exists = false;
    try { lstatSync(path); exists = true; } catch { /* free */ }
    if (exists && !force) { io.err(`taintwall audit export: ${path} exists; pass --force to replace it.`); return 2; }
    try { writeFileAtomic(path, text); }
    catch (e) { io.err(`taintwall audit export: could not write ${path}: ${clean((e as Error).message, 200)}`); return 2; }
    io.out(`Wrote ${rows.length} event(s) from ${sources.length} log(s) to ${path}.`);
  } else {
    io.out(text.replace(/\n$/, ""));
  }
  for (const s of sources.filter((x) => !x.ok)) io.err(`taintwall audit export: ${s.path}: ${s.chain}`);
  return sources.every((s) => s.ok) ? 0 : 1;
}
