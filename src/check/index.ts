// `taintwall check`: finds AI tools in a project that do not go through taintwall. It reports; it blocks nothing.
// It is a heuristic. It can miss tools (a tool built in a way it does not know) and can flag tools that are in fact
// guarded (a wrapper it cannot follow). See docs/check.md.
import { readdirSync, readFileSync, statSync, type Stats } from "node:fs";
import { homedir } from "node:os";
import { basename, join, relative, resolve, sep } from "node:path";
import { loadTypeScript, readFacts, type Engine } from "./facts.js";
import { isMcpConfigPath, parseMcpConfig, userConfigPaths, type McpServer } from "./mcp.js";
import { findToolDefs, genkitToolWrapped, wrappersCalled, type ToolDef } from "./source.js";

export type GapKind = "mcp-stdio" | "mcp-remote" | "tool" | "hosted-tool" | "genkit-partial";

export interface Gap {
  file: string;
  line: number;
  kind: GapKind;
  framework?: string;
  name?: string;
  message: string;
  fix: string;
}

export interface Covered {
  file: string;
  line: number;
  kind: "mcp-stdio" | "tool";
  framework?: string;
  name?: string;
  /** taintwall-mcp: the server runs through the proxy. same-file: the adapter is called in the same file.
   *  other-file: only another file calls the adapter, which this check cannot follow. */
  via: "taintwall-mcp" | "same-file" | "other-file";
  wrapperFiles?: string[];
}

export interface CheckReport {
  version: 1;
  root: string;
  heuristic: true;
  engine: Engine;
  gaps: Gap[];
  covered: Covered[];
  ignored: number;
  notes: string[];
  scanned: { sourceFiles: number; mcpConfigs: number; skippedLargeFiles: number; stoppedAtFileLimit: boolean };
  summary: { gaps: number; mcpGaps: number; toolGaps: number; covered: number };
}

export interface CheckOptions {
  /** Also read the user-level MCP configs (Claude Desktop, Claude Code, Cursor, VS Code) in their default places. */
  userConfigs?: boolean;
  /** For tests: the home folder and %APPDATA% used to find user configs. */
  homeDir?: string;
  appData?: string;
  /** auto (default) uses the TypeScript compiler when it can be loaded, else the regex reader. */
  engine?: "auto" | Engine;
  maxFiles?: number;
  maxFileBytes?: number;
}

const SKIP_DIRS = new Set(["node_modules", "dist", "build", "out", ".git", ".hg", ".svn", ".next", ".nuxt", ".svelte-kit", ".turbo", ".cache", ".vercel", ".output", "coverage", ".venv", "venv", "__pycache__", "bower_components", "vendor", ".yarn", ".pnpm-store"]);
const SOURCE_EXT = /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i;
const MAX_FILES = 5000;
const MAX_FILE_BYTES = 1_000_000;
const MAX_CONFIG_BYTES = 10_000_000;

const IGNORE_FILE = /taintwall-check:\s*ignore-file\b/;
const IGNORE_LINE = /taintwall-check:\s*ignore(?!-)\b/;

const toPosix = (p: string) => p.split(sep).join("/");

function lineStarts(text: string): number[] {
  const out = [0];
  for (let k = 0; k < text.length; k++) if (text.charCodeAt(k) === 10) out.push(k + 1);
  return out;
}
function lineAt(starts: number[], index: number): number {
  let lo = 0, hi = starts.length - 1;
  while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid]! <= index) lo = mid; else hi = mid - 1; }
  return lo + 1;
}

interface Walked { sources: string[]; configs: string[]; skippedLarge: number; stopped: boolean }

function walk(root: string, maxFiles: number, maxBytes: number): Walked {
  const w: Walked = { sources: [], configs: [], skippedLarge: 0, stopped: false };
  const stack = [root];
  while (stack.length) {
    const dir = stack.pop()!;
    let entries: import("node:fs").Dirent[];
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { continue; }
    entries.sort((a, b) => (a.name < b.name ? 1 : -1));
    for (const e of entries) {
      const full = join(dir, e.name);
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name)) stack.push(full); continue; }
      if (!e.isFile()) continue;
      const rel = toPosix(relative(root, full));
      if (isMcpConfigPath(rel)) { w.configs.push(full); continue; }
      if (!SOURCE_EXT.test(e.name) || /\.d\.(m|c)?ts$/i.test(e.name)) continue;
      if (w.sources.length >= maxFiles) { w.stopped = true; continue; }
      let st: Stats;
      try { st = statSync(full); } catch { continue; }
      if (st.size > maxBytes) { w.skippedLarge++; continue; }
      w.sources.push(full);
    }
  }
  w.sources.sort();
  w.configs.sort();
  return w;
}

const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export async function runCheck(path: string, o: CheckOptions = {}): Promise<CheckReport> {
  const target = resolve(path);
  const st = statSync(target);
  const root = st.isDirectory() ? target : resolve(target, "..");
  const maxFiles = o.maxFiles ?? MAX_FILES;
  const maxBytes = o.maxFileBytes ?? MAX_FILE_BYTES;
  const walked: Walked = st.isDirectory() ? walk(root, maxFiles, maxBytes)
    : isMcpConfigPath(basename(target)) || /\.json$/i.test(target)
      ? { sources: [], configs: [target], skippedLarge: 0, stopped: false }
      : { sources: st.size > maxBytes ? [] : [target], configs: [], skippedLarge: st.size > maxBytes ? 1 : 0, stopped: false };

  const ts = o.engine === "regex" ? null : loadTypeScript(root);
  if (o.engine === "typescript" && !ts) throw new Error("the typescript package could not be loaded");
  const engine: Engine = ts ? "typescript" : "regex";

  const gaps: Gap[] = [];
  const covered: Covered[] = [];
  const notes: string[] = [];
  let ignored = 0;

  // --- MCP configs ---
  const home = o.homeDir ?? homedir();
  const configFiles = walked.configs.map((f) => ({ full: f, shown: toPosix(relative(root, f)) || basename(f) }));
  if (o.userConfigs) {
    const seen = new Set(configFiles.map((c) => c.full));
    for (const p of userConfigPaths(home, o.appData ?? process.env.APPDATA)) {
      if (seen.has(p)) continue;
      try { if (!statSync(p).isFile()) continue; } catch { continue; }
      seen.add(p);
      const rel = relative(home, p);
      configFiles.push({ full: p, shown: rel.startsWith("..") ? toPosix(p) : `~/${toPosix(rel)}` });
    }
  }
  let mcpConfigs = 0;
  for (const cf of configFiles) {
    let raw: string;
    try {
      if (statSync(cf.full).size > MAX_CONFIG_BYTES) { notes.push(`${cf.shown}: skipped, larger than 10 MB`); continue; }
      raw = readFileSync(cf.full, "utf8");
    } catch { notes.push(`${cf.shown}: could not be read`); continue; }
    let servers: McpServer[];
    try { servers = parseMcpConfig(raw, cf.full); } catch { notes.push(`${cf.shown}: not valid JSON, skipped`); continue; }
    mcpConfigs++;
    for (const s of servers) {
      const label = s.scope ? `${s.scope} "${s.name}"` : `"${s.name}"`;
      if (s.kind === "remote") {
        gaps.push({ file: cf.shown, line: s.line, kind: "mcp-remote", name: s.name,
          message: `MCP server ${label} is remote (${s.display}): the stdio proxy cannot cover it`,
          fix: "guard its tools in code with a taintwall adapter, or run a local stdio version of the server behind taintwall-mcp" });
      } else if (!s.covered) {
        gaps.push({ file: cf.shown, line: s.line, kind: "mcp-stdio", name: s.name,
          message: `MCP server ${label} runs without taintwall-mcp (${s.display})`,
          fix: "run it as: npx -y taintwall-mcp --config <your taintwall.mcp.json> -- <its command> (see docs/mcp-proxy.md)" });
      } else {
        covered.push({ file: cf.shown, line: s.line, kind: "mcp-stdio", name: s.name, via: "taintwall-mcp" });
      }
    }
  }

  // --- Source files ---
  interface FileScan { rel: string; defs: Array<ToolDef & { line: number }>; wrappers: Set<string> }
  const scans: FileScan[] = [];
  for (const full of walked.sources) {
    let text: string;
    try { text = readFileSync(full, "utf8"); } catch { continue; }
    if (IGNORE_FILE.test(text)) {
      const facts = readFacts(full, text, ts);
      ignored += findToolDefs(facts).length;
      continue;
    }
    // Quick skip: a file that names no framework and no adapter has nothing to report.
    if (!/["'](ai|@ai-sdk\/mcp|@anthropic-ai\/sdk[^"']*|@google\/(genai|generative-ai|adk)[^"']*|openai[^"']*|@openai\/agents[^"']*|@langchain\/[^"']*|langchain[^"']*|genkit[^"']*|@genkit-ai\/[^"']*|@strands-agents\/sdk[^"']*|taintwall[^"']*)["']/.test(text)
      && !/guard(Vercel|Claude|LangChain|Genkit|Agents?)|claudeToolResult|geminiFunctionRespons|openai(FunctionCallOutput|ChatToolMessage)|genkitGuard|adkGuard|strandsGuard/.test(text)) continue;
    const facts = readFacts(full, text, ts);
    const starts = lineStarts(text);
    const lines = text.split("\n");
    const defs: FileScan["defs"] = [];
    for (const d of findToolDefs(facts)) {
      const line = lineAt(starts, d.index);
      if (IGNORE_LINE.test(lines[line - 1] ?? "") || IGNORE_LINE.test(lines[line - 2] ?? "")) { ignored++; continue; }
      defs.push({ ...d, line });
    }
    scans.push({ rel: toPosix(relative(root, full)) || basename(full), defs, wrappers: wrappersCalled(facts) });
  }

  const filesWith = (wrapper: (w: Set<string>) => boolean) => scans.filter((s) => wrapper(s.wrappers)).map((s) => s.rel);
  const genkitToolFiles = filesWith(genkitToolWrapped);
  const genkitMiddlewareFiles = filesWith((w) => w.has("genkitGuard"));
  let genkitPartialReported = false;

  for (const s of scans) {
    for (const d of s.defs) {
      const base = { file: s.rel, line: d.line, framework: d.rule.label, ...(d.name ? { name: d.name } : {}) };
      const named = d.name ? ` "${d.name}"` : "";
      if (d.hosted) {
        gaps.push({ ...base, kind: "hosted-tool", message: `${d.rule.label} hosted tool ${d.what} runs on the provider's side: taintwall cannot guard it`,
          fix: "remove it if the agent reads outside text, or accept the risk; no adapter can check it" });
        continue;
      }
      const isWrapper = (w: Set<string>) => d.rule.wrappers.some((x) => w.has(x));
      if (isWrapper(s.wrappers)) {
        covered.push({ ...base, kind: "tool", via: "same-file" });
      } else {
        const others = scans.filter((o2) => o2 !== s && isWrapper(o2.wrappers)).map((o2) => o2.rel);
        if (others.length) covered.push({ ...base, kind: "tool", via: "other-file", wrapperFiles: others.slice(0, 5) });
        else {
          gaps.push({ ...base, kind: "tool", message: `${d.rule.label} tool${named} (${d.what}) is not wrapped by a taintwall adapter`, fix: d.rule.fix });
          continue;
        }
      }
      // Genkit needs both parts: the middleware and the wrapped tools.
      if (d.rule.id === "genkit" && !genkitPartialReported && (!genkitToolFiles.length || !genkitMiddlewareFiles.length)) {
        genkitPartialReported = true;
        const missing = genkitToolFiles.length ? "genkitGuard(guard, run) in generate's use" : "guardGenkitTools(guard, run, tools)";
        gaps.push({ ...base, kind: "genkit-partial", message: `Firebase Genkit uses only one of the two taintwall parts: ${missing} is missing`,
          fix: "use both: guardGenkitTools for the tools and genkitGuard in use (docs/adapters.md, Genkit)" });
      }
    }
  }

  if (walked.stopped) notes.push(`stopped after ${maxFiles} source files: run it on a smaller folder to see the rest`);
  if (walked.skippedLarge) notes.push(`${plural(walked.skippedLarge, "file")} over ${Math.round(maxBytes / 1000)} KB skipped`);

  gaps.sort((a, b) => (a.file === b.file ? a.line - b.line : a.file < b.file ? -1 : 1));
  covered.sort((a, b) => (a.file === b.file ? a.line - b.line : a.file < b.file ? -1 : 1));
  const mcpGaps = gaps.filter((g) => g.kind === "mcp-stdio" || g.kind === "mcp-remote").length;
  return {
    version: 1, root, heuristic: true, engine, gaps, covered, ignored, notes,
    scanned: { sourceFiles: walked.sources.length, mcpConfigs, skippedLargeFiles: walked.skippedLarge, stoppedAtFileLimit: walked.stopped },
    summary: { gaps: gaps.length, mcpGaps, toolGaps: gaps.length - mcpGaps, covered: covered.length },
  };
}

/** The short report for people. */
export function formatReport(r: CheckReport): string {
  const out: string[] = [];
  out.push(`taintwall check: ${r.root}`);
  out.push(`Scanned ${plural(r.scanned.sourceFiles, "source file")} and ${plural(r.scanned.mcpConfigs, "MCP config")}.`);
  out.push("");
  let file = "";
  for (const g of r.gaps) {
    if (g.file !== file) { if (file) out.push(""); file = g.file; out.push(g.file); }
    out.push(`  ${String(g.line).padStart(4)}  ${g.message}`);
    out.push(`        fix: ${g.fix}`);
  }
  if (r.gaps.length) out.push("");
  const other = r.covered.filter((c) => c.via === "other-file").length;
  const coveredText = `${r.covered.length} covered${other ? ` (${other} only by an adapter in another file, which this check cannot follow)` : ""}`;
  if (r.gaps.length) {
    out.push(`Summary: ${plural(r.gaps.length, "gap")} (${plural(r.summary.mcpGaps, "MCP server")}, ${plural(r.summary.toolGaps, "tool")}). ${coveredText}.`);
  } else {
    out.push(`No gaps found. ${coveredText}.`);
  }
  if (r.ignored) out.push(`${plural(r.ignored, "tool")} skipped by a taintwall-check: ignore comment.`);
  for (const n of r.notes) out.push(`Note: ${n}`);
  out.push("This is a heuristic: it can miss tools and can flag ones that are guarded. See docs/check.md.");
  return out.join("\n");
}
