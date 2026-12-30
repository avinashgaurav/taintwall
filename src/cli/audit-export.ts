// `taintwall audit export`: one file an auditor can read, from taintwall's audit logs. It reads the hook logs
// (<dir>/claude-code, <dir>/codex, <dir>/copilot) and any audit.jsonl you name, checks each log's hash chain with its
// key, and writes a report: where each log came from and whether its chain is intact, counts by agent and outcome, and
// every event. Read-only: it never changes a log or creates a key.
import { existsSync, lstatSync, readFileSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, dirname, join, resolve } from "node:path";
import { parseAuditLine, verifyAuditChain } from "../audit-chain.js";
import { redactText } from "../redact.js";
import type { AuditEvent } from "../types.js";

export type ExportFormat = "md" | "csv" | "json";

export interface AuditSource {
  path: string;
  /** The agent the log belongs to (claude-code, codex, copilot), or the folder name. */
  agent: string;
  entries: number;
  /** "verified", "no key" (the chain could not be checked), or what is wrong and where. */
  chain: string;
  ok: boolean;
  first?: number;
  last?: number;
}

export interface ExportRow { at: number; agent: string; session: string; tool: string; outcome: string; level?: string; reason?: string; source: string }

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
  if (existsSync(keyPath)) {
    const key = readFileSync(keyPath, "utf8").trim();
    const r = verifyAuditChain(entries, key, { chainId: `file:${abs}` });
    ok = r.ok;
    chain = r.ok ? `verified (${r.count} entries, chain intact)` : `NOT intact: entry ${r.index + 1} was ${r.reason.replace("_", " ")}`;
  }
  if (unreadable && ok) { ok = false; chain = `NOT intact: ${unreadable} unreadable line(s)`; }
  const events = entries.filter((e): e is AuditEvent => e !== null && typeof e === "object");
  const rows: ExportRow[] = events.map((e) => ({
    at: Number(e.at) || 0, agent: clean(e.agent || agent, 40), session: clean(e.runId, 120), tool: clean(e.tool, 120),
    outcome: clean(e.outcome, 40), ...(e.level ? { level: clean(e.level, 20) } : {}), ...(e.reason ? { reason: clean(e.reason) } : {}), source: abs,
  }));
  const times = rows.map((r) => r.at).filter((t) => t > 0);
  return {
    source: { path: abs, agent, entries: events.length, chain, ok, ...(times.length ? { first: Math.min(...times), last: Math.max(...times) } : {}) },
    rows,
  };
}

/** The hook logs in a taintwall folder. */
export function defaultLogs(dir: string): { path: string; agent: string }[] {
  return ["claude-code", "codex", "copilot"].map((agent) => ({ path: join(dir, agent, "audit.jsonl"), agent })).filter((l) => existsSync(l.path));
}

const iso = (t: number | undefined) => (t ? new Date(t).toISOString().replace(".000Z", "Z") : "");
const csvCell = (s: unknown) => {
  let v = String(s ?? "");
  if (/^[=+\-@\t\r]/.test(v)) v = `'${v}`;   // a spreadsheet must not run a cell as a formula
  return /[",\n]/.test(v) ? `"${v.replace(/"/g, '""')}"` : v;
};
const mdCell = (s: unknown) => String(s ?? "").replace(/\|/g, "\\|").replace(/\n/g, " ");

export function formatExport(sources: AuditSource[], rows: ExportRow[], format: ExportFormat, now = Date.now()): string {
  if (format === "json") return `${JSON.stringify({ generatedAt: iso(now), sources, events: rows.map((r) => ({ ...r, at: iso(r.at) })) }, null, 2)}\n`;
  if (format === "csv") {
    const head = ["time", "agent", "session", "tool", "outcome", "level", "reason", "source", "chain_intact"];
    const okBy = new Map(sources.map((s) => [s.path, s.ok]));
    return `${[head.join(","), ...rows.map((r) => [iso(r.at), r.agent, r.session, r.tool, r.outcome, r.level ?? "", r.reason ?? "", r.source, okBy.get(r.source) ? "yes" : "no"].map(csvCell).join(","))].join("\n")}\n`;
  }
  const counts = new Map<string, Map<string, number>>();
  for (const r of rows) {
    const m = counts.get(r.agent) ?? new Map<string, number>();
    m.set(r.outcome, (m.get(r.outcome) ?? 0) + 1);
    counts.set(r.agent, m);
  }
  const outcomes = [...new Set(rows.map((r) => r.outcome))].sort();
  const lines = [
    "# taintwall audit export",
    "",
    `Generated ${iso(now)}. ${rows.length} event(s) from ${sources.length} log(s). Times are UTC.`,
    "",
    "Each log is a hash chain: every entry is signed together with the one before it, so a changed, removed, inserted",
    "or reordered entry breaks the chain from that point. \"Verified\" means the chain checked out with the log's key.",
    "",
    "## Logs",
    "",
    "| Log | Agent | Entries | First | Last | Chain |",
    "| :- | :- | -: | :- | :- | :- |",
    ...sources.map((s) => `| ${mdCell(s.path)} | ${mdCell(s.agent)} | ${s.entries} | ${iso(s.first)} | ${iso(s.last)} | ${mdCell(s.chain)} |`),
    "",
    "## Events by agent and outcome",
    "",
    `| Agent | ${outcomes.join(" | ")} |`,
    `| :- | ${outcomes.map(() => "-:").join(" | ")} |`,
    ...[...counts].map(([agent, m]) => `| ${mdCell(agent)} | ${outcomes.map((o) => m.get(o) ?? 0).join(" | ")} |`),
    "",
    "What the outcomes mean: `tainted` (the session read outside text or secrets), `needs_approval` (a call waited for",
    "a person), `approved` (a person let it through), `blocked` (refused).",
    "",
    "## Events",
    "",
    "| Time | Agent | Session | Tool | Outcome | Reason |",
    "| :- | :- | :- | :- | :- | :- |",
    ...rows.map((r) => `| ${iso(r.at)} | ${mdCell(r.agent)} | ${mdCell(r.session.slice(0, 40))} | ${mdCell(r.tool)} | ${mdCell(r.outcome)} | ${mdCell(r.reason ?? "")} |`),
    "",
  ];
  return lines.join("\n");
}

export const AUDIT_HELP = `taintwall audit export [--dir folder] [--file audit.jsonl ...] [--since YYYY-MM-DD] [--format md|csv|json] [--out file] [--force]

One file an auditor can read, from taintwall's audit logs: the Claude Code, Codex and Copilot hook logs in the
taintwall folder (default $TAINTWALL_DIR or ~/.taintwall), plus any audit.jsonl named with --file (its key must be in
the same folder). Each log's hash chain is checked and the result shown. Reasons are redacted. Read-only: it never
changes a log.

  --since <date>   Only events on or after this date (UTC).
  --format <f>     md (default, a readable report), csv (one row per event, for a spreadsheet), json.
  --out <file>     Write to this file instead of the screen. An existing file is kept unless --force.

Exit codes: 0 every chain verified, 1 a chain is not intact or could not be checked, 2 usage error.`;

export function runAudit(argv: string[], io: { out: (t: string) => void; err: (t: string) => void }, env: NodeJS.ProcessEnv = process.env, now = Date.now()): number {
  const [sub, ...rest] = argv;
  if (!sub || sub === "-h" || sub === "--help") { (sub ? io.out : io.err)(AUDIT_HELP); return sub ? 0 : 2; }
  if (sub !== "export") { io.err(`taintwall audit: unknown command "${sub}"\n\n${AUDIT_HELP}`); return 2; }
  let dirArg: string | undefined, since: number | undefined, out: string | undefined, force = false, format: ExportFormat = "md";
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
      else if (a === "--since") { const t = Date.parse(`${value()}T00:00:00Z`); if (!Number.isFinite(t)) throw new Error("--since needs a date like 2026-12-01"); since = t; }
      else if (a === "-h" || a === "--help") { io.out(AUDIT_HELP); return 0; }
      else throw new Error(`unknown option ${a}`);
    } catch (e) { io.err(`taintwall audit export: ${(e as Error).message}`); return 2; }
  }
  const dir = dirArg ? resolve(dirArg) : env.TAINTWALL_DIR ? resolve(env.TAINTWALL_DIR) : join(homedir(), ".taintwall");
  const logs = [...defaultLogs(dir), ...files.map((f) => ({ path: f, agent: basename(dirname(resolve(f))) }))];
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
  rows.sort((a, b) => a.at - b.at);
  const text = formatExport(sources, rows, format, now);
  if (out) {
    const path = resolve(out);
    if (existsSync(path) && !force) { io.err(`taintwall audit export: ${path} exists; pass --force to replace it.`); return 2; }
    writeFileSync(path, text, { mode: 0o600 });
    io.out(`Wrote ${rows.length} event(s) from ${sources.length} log(s) to ${path}.`);
  } else {
    io.out(text.replace(/\n$/, ""));
  }
  for (const s of sources.filter((x) => !x.ok)) io.err(`taintwall audit export: ${s.path}: ${s.chain}`);
  return sources.every((s) => s.ok) ? 0 : 1;
}
