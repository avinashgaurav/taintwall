// `taintwall check`: finds AI tools in a project that do not go through taintwall. It reports; it blocks nothing.
// It is a heuristic. It can miss tools (a tool built in a way it does not know) and can flag tools that are in fact
// guarded (a wrapper it cannot follow). See docs/check.md.
import { readdirSync, readFileSync, realpathSync, statSync, type Stats } from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join, relative, resolve, sep } from "node:path";
import { loadTypeScript, readFacts, type Engine } from "./facts.js";
import { configFormat, defaultPrefixes, lineIndex, parseMcpConfig, safeText, stripBom, stripJsonc, userConfigPaths, type ConfigFormat, type McpServer } from "./mcp.js";
import { findToolDefs, genkitToolWrapped, RULES, tracedInto, wrapperCalls, type ToolDef, type WrapperCall } from "./source.js";

const DOCS = "https://github.com/avinashgaurav/taintwall/blob/main/docs";

export type GapKind = "mcp-stdio" | "mcp-remote" | "mcp-unverified-registry" | "mcp-unverified-binary" | "mcp-env-override" | "tool" | "possibly-covered" | "hosted-tool" | "genkit-partial";

export interface Gap {
  file: string;
  line: number;
  kind: GapKind;
  framework?: string;
  name?: string;
  message: string;
  fix: string;
  wrapperFiles?: string[];
}

export interface Covered {
  file: string;
  line: number;
  kind: "mcp-stdio" | "tool";
  framework?: string;
  name?: string;
  /** taintwall-mcp: the server runs through the proxy. same-file: the tool is passed into an adapter call in its file.
   *  Only with --lenient: same-file-untraced (its file calls the adapter, but the tool was not seen going in) and
   *  other-file (only another file calls the adapter). Without --lenient both are "possibly-covered" gaps. */
  via: "taintwall-mcp" | "same-file" | "same-file-untraced" | "other-file";
  wrapperFiles?: string[];
}

export interface Accepted { file: string; line: number; name: string; reason: string; kind: GapKind }

export interface CheckReport {
  version: 1;
  /** Absolute path of the folder checked. */
  root: string;
  heuristic: true;
  /** Which reader read the source. The two can differ on unusual code. */
  engine: Engine;
  gaps: Gap[];
  covered: Covered[];
  accepted: Accepted[];
  ignored: number;
  notes: string[];
  /** Why the scan did not see everything. Empty when it did. A non-empty list means exit code 3. */
  incomplete: string[];
  scanned: { sourceFiles: number; mcpConfigs: number; skippedLargeFiles: number; stoppedAtFileLimit: boolean };
  summary: { gaps: number; mcpGaps: number; toolGaps: number; covered: number; accepted: number };
  frameworks: string[];
  notScanned: string[];
}

export interface CheckOptions {
  /** Also read the user-level MCP configs (Claude Desktop, Claude Code, Cursor, VS Code, Gemini CLI, Codex, GitHub
   *  Copilot CLI). */
  userConfigs?: boolean;
  /** With userConfigs: report servers of every project in ~/.claude.json, not just the one checked. */
  allProjects?: boolean;
  /** Count a tool as covered when only another file calls the adapter. Default: reported as "possibly covered". */
  lenient?: boolean;
  /** For tests: the home folder and %APPDATA% used to find user configs. */
  homeDir?: string;
  appData?: string;
  /** For tests: GitHub Copilot CLI's config folder. Default $COPILOT_HOME, else ~/.copilot. */
  copilotHome?: string;
  /** auto (default) uses the TypeScript compiler when taintwall can load it, else the regex reader. */
  engine?: "auto" | Engine;
  maxFiles?: number;
  maxFileBytes?: number;
  /** For tests: global npm prefixes where a node_modules taintwall-mcp is trusted. */
  npmPrefixes?: string[];
}

export const NOT_SCANNED = [
  "Claude Agent SDK tools",
  "MCP SDK clients in code",
  "Mastra",
  "plain-object tools in files that do not import their framework",
  "frameworks with no taintwall adapter",
];

/** Always skipped, without a note: dependencies, git data and build output. */
const SKIP_SILENT = new Set(["node_modules", ".git", "dist", ".hg", ".svn"]);
/** Skipped with a note, since real code sometimes lives there. */
const SKIP_NOTED = new Set(["build", "out", "vendor", "coverage", ".next", ".nuxt", ".svelte-kit", ".turbo", ".cache", ".vercel", ".output", ".venv", "venv", "__pycache__", "bower_components", ".yarn", ".pnpm-store"]);
const SOURCE_EXT = /\.(ts|tsx|mts|cts|js|jsx|mjs|cjs)$/i;
const MAX_FILES = 5000;
const MAX_FILE_BYTES = 1_000_000;
const MAX_CONFIG_BYTES = 10_000_000;
/** Paths whose adapter calls do not count as evidence for tools in other files. */
const NON_APP_PATH = /(^|\/)(tests?|__tests__|specs?|examples?|docs?|fixtures?|__fixtures__|__mocks__)(\/|$)|\.(test|spec)\.[cm]?[jt]sx?$/i;
const ACCEPT_FILE = "taintwall-check.json";

const IGNORE_FILE = /taintwall-check:\s*ignore-file\b/;
const IGNORE_LINE = /taintwall-check:\s*ignore(?!-)\b/;

const toPosix = (p: string) => p.split(sep).join("/");
const under = (child: string, parent: string) => { const r = relative(parent, child); return r === "" || (!r.startsWith("..") && !isAbsolute(r)); };
const plural = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;
const listSome = (xs: string[], max = 5) => `${xs.slice(0, max).join(", ")}${xs.length > max ? `, and ${xs.length - max} more` : ""}`;

interface Walked { sources: string[]; configs: Array<{ full: string; format: ConfigFormat }>; skippedLarge: string[]; stopped: boolean; errors: string[]; noted: string[]; outside: string[]; nonRegular: string[]; outsideConfigs: string[] }

function walk(root: string, maxFiles: number, maxBytes: number): Walked {
  const w: Walked = { sources: [], configs: [], skippedLarge: [], stopped: false, errors: [], noted: [], outside: [], nonRegular: [], outsideConfigs: [] };
  const rootReal = realpathSync(root);
  const visited = new Set<string>([rootReal]);
  const stack = [root];
  const rel = (p: string) => toPosix(relative(root, p)) || ".";
  while (stack.length) {
    const dir = stack.pop()!;
    let entries: import("node:fs").Dirent[];
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch (e) { w.errors.push(`${rel(dir)}/: ${(e as NodeJS.ErrnoException).code ?? "could not be read"}`); continue; }
    entries.sort((a, b) => (a.name < b.name ? 1 : -1));
    for (const e of entries) {
      const full = join(dir, e.name);
      let isDir = e.isDirectory();
      let isFile = e.isFile();
      if (e.isSymbolicLink()) {
        let real: string;
        let st: Stats;
        try { real = realpathSync(full); st = statSync(real); } catch { w.errors.push(`${rel(full)}: broken link`); continue; }
        if (!under(real, rootReal)) {
          // A config that is a link to a file outside the folder (dotfiles) is not read, so the scan is incomplete.
          if (configFormat(rel(full))) w.outsideConfigs.push(rel(full));
          else w.outside.push(rel(full));
          continue;
        }
        isDir = st.isDirectory();
        isFile = st.isFile();
        if (isDir) {
          if (visited.has(real)) continue;
          visited.add(real);
        }
      } else if (isDir) {
        try { const real = realpathSync(full); if (visited.has(real)) continue; visited.add(real); } catch { /* read below */ }
      }
      if (isDir) {
        if (SKIP_SILENT.has(e.name)) continue;
        if (SKIP_NOTED.has(e.name)) { w.noted.push(`${rel(full)}/`); continue; }
        stack.push(full);
        continue;
      }
      if (!isFile) { w.nonRegular.push(rel(full)); continue; }
      const r = rel(full);
      const format = configFormat(r);
      if (format) { w.configs.push({ full, format }); continue; }
      if (!SOURCE_EXT.test(e.name) || /\.d\.(m|c)?ts$/i.test(e.name)) continue;
      if (w.sources.length >= maxFiles) { w.stopped = true; continue; }
      let st: Stats;
      try { st = statSync(full); } catch (err) { w.errors.push(`${r}: ${(err as NodeJS.ErrnoException).code ?? "could not be read"}`); continue; }
      if (!st.isFile()) { w.nonRegular.push(r); continue; }
      if (st.size > maxBytes) { w.skippedLarge.push(r); continue; }
      w.sources.push(full);
    }
  }
  w.sources.sort();
  for (const list of [w.skippedLarge, w.errors, w.noted, w.outside, w.nonRegular, w.outsideConfigs]) list.sort();
  w.configs.sort((a, b) => (a.full < b.full ? -1 : 1));
  return w;
}

/** `file`: the config it applies to, as the report shows it. Without it, the entry applies to configs inside the
 *  folder only, never to user-level ones. */
interface AcceptEntry { server: string; reason: string; line: number; file?: string; used?: boolean }

function readAcceptFile(root: string, incomplete: string[]): AcceptEntry[] {
  const full = join(root, ACCEPT_FILE);
  let raw: string;
  try {
    const st = statSync(full);
    if (!st.isFile()) { incomplete.push(`${ACCEPT_FILE}: not a regular file`); return []; }
    raw = stripBom(readFileSync(full, "utf8"));
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return [];
    incomplete.push(`${ACCEPT_FILE}: could not be read`);
    return [];
  }
  let json: unknown;
  try { json = JSON.parse(stripJsonc(raw)); } catch { incomplete.push(`${ACCEPT_FILE}: not valid JSON`); return []; }
  const list = (json as { accept?: unknown })?.accept;
  if (!Array.isArray(list)) { incomplete.push(`${ACCEPT_FILE}: needs an "accept" list`); return []; }
  const lineAt = lineIndex(raw);
  const out: AcceptEntry[] = [];
  for (const item of list) {
    const it = item as { server?: unknown; reason?: unknown; file?: unknown };
    if (typeof it?.server !== "string" || typeof it.reason !== "string" || !it.reason.trim() || (it.file !== undefined && typeof it.file !== "string")) {
      incomplete.push(`${ACCEPT_FILE}: every entry needs "server" and a non-empty "reason" ("file" is optional)`);
      continue;
    }
    const at = raw.indexOf(JSON.stringify(it.server));
    out.push({ server: it.server, reason: it.reason.trim(), line: at < 0 ? 1 : lineAt(at), ...(typeof it.file === "string" ? { file: it.file.replace(/\\/g, "/").replace(/^\.\//, "") } : {}) });
  }
  return out;
}

export async function runCheck(path: string, o: CheckOptions = {}): Promise<CheckReport> {
  const target = resolve(path);
  const st = statSync(target);
  if (!st.isDirectory() && !st.isFile()) throw new Error(`not a regular file or folder: ${path}`);
  const root = st.isDirectory() ? target : resolve(target, "..");
  const maxFiles = o.maxFiles ?? MAX_FILES;
  const maxBytes = o.maxFileBytes ?? MAX_FILE_BYTES;
  let walked: Walked;
  if (st.isDirectory()) walked = walk(root, maxFiles, maxBytes);
  else {
    walked = { sources: [], configs: [], skippedLarge: [], stopped: false, errors: [], noted: [], outside: [], nonRegular: [], outsideConfigs: [] };
    const format = configFormat(toPosix(target)) ?? (/\.json$/i.test(target) ? "mcp-json" : /\.toml$/i.test(target) ? "codex-toml" : undefined);
    if (format) walked.configs.push({ full: target, format });
    else if (st.size > maxBytes) walked.skippedLarge.push(basename(target));
    else walked.sources.push(target);
  }

  const ts = o.engine === "regex" ? null : loadTypeScript();
  if (o.engine === "typescript" && !ts) throw new Error("the typescript package could not be loaded");
  const engine: Engine = ts ? "typescript" : "regex";

  const gaps: Gap[] = [];
  const covered: Covered[] = [];
  const accepted: Accepted[] = [];
  const notes: string[] = [];
  const incomplete: string[] = [...walked.errors, ...walked.outsideConfigs.map((p) => `${safeText(p, 200)}: a link to a config outside the folder, not read (check it with taintwall check <its real path>)`)];
  let ignored = 0;
  const acceptList = readAcceptFile(root, incomplete);
  const isProjectFile = (shown: string) => !shown.startsWith("~/") && !isAbsolute(shown) && !/^[A-Za-z]:/.test(shown);
  const findAccept = (file: string, server: string) => acceptList.find((a) => a.server === server && (a.file !== undefined ? a.file === file : isProjectFile(file)));

  // --- MCP configs ---
  const home = o.homeDir ?? homedir();
  const configFiles = walked.configs.map((c) => ({ ...c, shown: safeText(toPosix(relative(root, c.full)) || basename(c.full), 200) }));
  if (o.userConfigs) {
    const seen = new Set(configFiles.map((c) => c.full));
    for (const uc of userConfigPaths(home, o.appData ?? process.env.APPDATA, o.copilotHome ?? process.env.COPILOT_HOME)) {
      if (seen.has(uc.path)) continue;
      let ust: Stats;
      try { ust = statSync(uc.path); } catch { continue; }
      seen.add(uc.path);
      const rel = relative(home, uc.path);
      const shown = safeText(rel.startsWith("..") ? toPosix(uc.path) : `~/${toPosix(rel)}`, 200);
      if (!ust.isFile()) { incomplete.push(`${shown}: not a regular file`); continue; }
      configFiles.push({ full: uc.path, format: uc.format, shown });
    }
  }
  let rootReal = root;
  try { rootReal = realpathSync(root); } catch { /* keep */ }
  let mcpConfigs = 0;
  for (const cf of configFiles) {
    let raw: string;
    try {
      const cst = statSync(cf.full);
      if (!cst.isFile()) { incomplete.push(`${cf.shown}: not a regular file`); continue; }
      if (cst.size > MAX_CONFIG_BYTES) { incomplete.push(`${cf.shown}: larger than 10 MB, not read`); continue; }
      raw = readFileSync(cf.full, "utf8");
    } catch { incomplete.push(`${cf.shown}: could not be read`); continue; }
    let servers: McpServer[];
    try {
      servers = parseMcpConfig(raw, cf.format, { projectPath: rootReal, allProjects: o.allProjects ?? false, verify: { root: rootReal, prefixes: o.npmPrefixes ?? defaultPrefixes() } });
    } catch { incomplete.push(`${cf.shown}: could not be parsed`); continue; }
    mcpConfigs++;
    for (const s of servers) {
      const shownName = safeText(s.name);
      const label = s.scope ? `${s.scope} "${shownName}"` : `"${shownName}"`;
      let gap: Gap | undefined;
      if (s.kind === "remote") {
        gap = { file: cf.shown, line: s.line, kind: "mcp-remote", name: shownName,
          message: `MCP server ${label} is remote (${s.display}) and does not go through taintwall-mcp`,
          fix: `run it through the proxy: npx -y taintwall-mcp --config <your taintwall.mcp.json> --remote <its url> [--header "Authorization: Bearer @secret:<name>"] (${DOCS}/mcp-proxy.md#remote-servers). A server that needs an interactive OAuth sign-in is not supported yet: guard its tools in code with a taintwall adapter, or accept it in ${ACCEPT_FILE}` };
      } else if (s.verdict === "unverified-registry") {
        gap = { file: cf.shown, line: s.line, kind: "mcp-unverified-registry", name: shownName,
          message: `MCP server ${label} runs taintwall-mcp from a custom registry, which this check cannot verify (${s.display})`,
          fix: "install taintwall-mcp from the public npm registry, or check that your registry serves the real package" };
      } else if (s.verdict === "unverified-binary") {
        gap = { file: cf.shown, line: s.line, kind: "mcp-unverified-binary", name: shownName,
          message: `MCP server ${label} runs a taintwall-mcp from a path outside node_modules, which this check cannot verify (${s.display})`,
          fix: "run taintwall-mcp by its bare name (from PATH) or through npx -y taintwall-mcp" };
      } else if (s.verdict === "env-override") {
        gap = { file: cf.shown, line: s.line, kind: "mcp-env-override", name: shownName,
          message: `MCP server ${label} runs through taintwall-mcp but sets PATH or NODE_OPTIONS in its env, which can make it run something else`,
          fix: "remove PATH and NODE_OPTIONS from the server's env, or check what they point to" };
      } else if (s.verdict === "gap") {
        gap = { file: cf.shown, line: s.line, kind: "mcp-stdio", name: shownName,
          message: `MCP server ${label} runs without taintwall-mcp (${s.display})`,
          fix: `run it as: npx -y taintwall-mcp --config <your taintwall.mcp.json> -- <its command> (${DOCS}/mcp-proxy.md)` };
      } else {
        covered.push({ file: cf.shown, line: s.line, kind: "mcp-stdio", name: shownName, via: "taintwall-mcp" });
      }
      if (!gap) continue;
      const acc = findAccept(cf.shown, s.name);
      if (acc) acc.used = true;
      if (acc) accepted.push({ file: gap.file, line: gap.line, name: shownName, reason: safeText(acc.reason, 200), kind: gap.kind });
      else gaps.push(gap);
    }
  }

  // --- Source files ---
  interface FileScan { rel: string; defs: Array<ToolDef & { line: number }>; calls: WrapperCall[]; wrappers: Set<string>; code: string }
  const scans: FileScan[] = [];
  for (const full of walked.sources) {
    let text: string;
    try {
      // statSync again: the file could have been swapped for a FIFO since the walk, and reading one would hang.
      if (!statSync(full).isFile()) { walked.nonRegular.push(toPosix(relative(root, full))); continue; }
      text = stripBom(readFileSync(full, "utf8"));
    } catch { incomplete.push(`${safeText(toPosix(relative(root, full)), 200)}: could not be read`); continue; }
    const rel = safeText(toPosix(relative(root, full)) || basename(full), 200);
    if (IGNORE_FILE.test(text)) {
      ignored += findToolDefs(readFacts(full, text, ts)).length;
      continue;
    }
    // Quick skip: a file that names no framework and no taintwall import has nothing to report.
    if (!/["'](ai|@ai-sdk\/mcp|@anthropic-ai\/sdk[^"']*|@google\/(genai|generative-ai|adk)[^"']*|openai[^"']*|@openai\/agents[^"']*|@langchain\/[^"']*|langchain[^"']*|genkit[^"']*|@genkit-ai\/[^"']*|@strands-agents\/sdk[^"']*|taintwall[^"']*)["']/.test(text)) continue;
    const facts = readFacts(full, text, ts);
    const lineAt = lineIndex(text);
    const lines = text.split("\n");
    const defs: FileScan["defs"] = [];
    for (const d of findToolDefs(facts)) {
      const line = lineAt(d.index);
      if (IGNORE_LINE.test(lines[line - 1] ?? "") || IGNORE_LINE.test(lines[line - 2] ?? "")) { ignored++; continue; }
      defs.push({ ...d, line });
    }
    const calls = wrapperCalls(facts);
    scans.push({ rel, defs, calls, wrappers: new Set(calls.map((c) => c.name)), code: facts.code });
  }

  const appScans = scans.filter((s) => !NON_APP_PATH.test(s.rel));
  const genkitToolFiles = appScans.filter((s) => genkitToolWrapped(s.wrappers));
  const genkitMiddlewareFiles = appScans.filter((s) => s.wrappers.has("genkitGuard"));
  let genkitPartialReported = false;

  for (const s of scans) {
    for (const d of s.defs) {
      const name = d.name ? safeText(d.name) : undefined;
      const base = { file: s.rel, line: d.line, framework: d.rule.label, ...(name ? { name } : {}) };
      const named = name ? ` "${name}"` : "";
      if (d.hosted) {
        gaps.push({ ...base, kind: "hosted-tool", message: `${d.rule.label} hosted tool ${d.what} runs on the provider's side: taintwall cannot guard it`,
          fix: "remove it if the agent reads outside text, or accept the risk; no adapter can check it" });
        continue;
      }
      // Genkit needs both parts: the middleware and the wrapped tools. Said once, whatever the tool's own status.
      if (d.rule.id === "genkit" && !genkitPartialReported && (genkitToolFiles.length || genkitMiddlewareFiles.length) && (!genkitToolFiles.length || !genkitMiddlewareFiles.length)) {
        genkitPartialReported = true;
        const missing = genkitToolFiles.length ? "genkitGuard(guard, run) in generate's use" : "guardGenkitTools(guard, run, tools)";
        gaps.push({ ...base, kind: "genkit-partial", message: `Firebase Genkit uses only one of the two taintwall parts: ${missing} is missing`,
          fix: `use both: guardGenkitTools for the tools and genkitGuard in use (${DOCS}/adapters.md#genkit)` });
      }
      const isWrapper = (w: Set<string>) => d.rule.wrappers.some((x) => w.has(x));
      if (isWrapper(s.wrappers)) {
        if (tracedInto(d, s.calls, s.code, d.rule.wrappers)) covered.push({ ...base, kind: "tool", via: "same-file" });
        else if (o.lenient) covered.push({ ...base, kind: "tool", via: "same-file-untraced" });
        else {
          gaps.push({ ...base, kind: "possibly-covered",
            message: `${d.rule.label} tool${named} (${d.what}) is possibly covered: this file calls the adapter, but the tool was not seen going into it`,
            fix: `check that this tool is passed to the adapter (or the plugin is on the agent that uses it), then mark it with a taintwall-check: ignore comment, or run with --lenient` });
          continue;
        }
      } else {
        const others = appScans.filter((o2) => o2 !== s && isWrapper(o2.wrappers)).map((o2) => o2.rel);
        if (others.length && o.lenient) covered.push({ ...base, kind: "tool", via: "other-file", wrapperFiles: others.slice(0, 5) });
        else if (others.length) {
          gaps.push({ ...base, kind: "possibly-covered", wrapperFiles: others.slice(0, 5),
            message: `${d.rule.label} tool${named} (${d.what}) is possibly covered: only another file calls the adapter (${listSome(others, 3)}), which this check cannot follow`,
            fix: `check that this tool is passed to the adapter, then mark it with a taintwall-check: ignore comment, or run with --lenient` });
          continue;
        } else {
          gaps.push({ ...base, kind: "tool", message: `${d.rule.label} tool${named} (${d.what}) is not wrapped by a taintwall adapter`, fix: d.rule.fix });
          continue;
        }
      }
    }
  }

  for (const a of acceptList) if (!a.used) notes.push(`${ACCEPT_FILE}: "${safeText(a.server)}"${a.file ? ` in ${safeText(a.file, 200)}` : ""} matched no gap`);
  if (walked.stopped) incomplete.push(`stopped after ${maxFiles} source files`);
  if (walked.skippedLarge.length) incomplete.push(`${plural(walked.skippedLarge.length, "file")} over ${Math.round(maxBytes / 1000)} KB not read: ${listSome(walked.skippedLarge.map((p) => safeText(p, 200)))}`);
  if (walked.nonRegular.length) notes.push(`skipped, not a regular file: ${listSome(walked.nonRegular.map((p) => safeText(p, 200)))}`);
  if (walked.outside.length) notes.push(`skipped, links outside the folder: ${listSome(walked.outside.map((p) => safeText(p, 200)))}`);
  if (walked.noted.length) notes.push(`skipped folders that usually hold build output or dependencies: ${listSome(walked.noted.map((p) => safeText(p, 200)))}`);

  const byPlace = <T extends { file: string; line: number }>(a: T, b: T) => (a.file === b.file ? a.line - b.line : a.file < b.file ? -1 : 1);
  gaps.sort(byPlace);
  covered.sort(byPlace);
  accepted.sort(byPlace);
  const mcpGaps = gaps.filter((g) => g.kind.startsWith("mcp-")).length;
  return {
    version: 1, root, heuristic: true, engine, gaps, covered, accepted, ignored, notes, incomplete,
    scanned: { sourceFiles: walked.sources.length, mcpConfigs, skippedLargeFiles: walked.skippedLarge.length, stoppedAtFileLimit: walked.stopped },
    summary: { gaps: gaps.length, mcpGaps, toolGaps: gaps.length - mcpGaps, covered: covered.length, accepted: accepted.length },
    frameworks: RULES.map((r) => r.label),
    notScanned: NOT_SCANNED,
  };
}

/** 0 no gaps, 1 gaps, 3 the scan did not see everything (wins over 1, so a partial scan is never read as clean). */
export const exitCodeOf = (r: CheckReport) => (r.incomplete.length ? 3 : r.gaps.length ? 1 : 0);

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
  const untraced = r.covered.filter((c) => c.via === "same-file-untraced").length;
  const other = r.covered.filter((c) => c.via === "other-file").length;
  const extra = [untraced ? `${untraced} counted by --lenient where the tool was not traced into the adapter` : "", other ? `${other} counted by --lenient only by an adapter in another file` : ""].filter(Boolean);
  const coveredText = `${r.covered.length} covered${extra.length ? ` (${extra.join("; ")})` : ""}`;
  const acceptedText = r.accepted.length ? ` ${plural(r.accepted.length, "server")} accepted in ${ACCEPT_FILE}.` : "";
  if (r.incomplete.length) {
    out.push(`Scan incomplete (${plural(r.incomplete.length, "problem")}): the results below may miss tools.`);
    for (const reason of r.incomplete) out.push(`  - ${reason}`);
  }
  if (r.gaps.length) {
    out.push(`Summary: ${plural(r.gaps.length, "gap")} (${plural(r.summary.mcpGaps, "MCP server")}, ${plural(r.summary.toolGaps, "tool")}). ${coveredText}.${acceptedText}`);
  } else if (r.incomplete.length) {
    out.push(`No gaps in what was scanned. ${coveredText}.${acceptedText}`);
  } else {
    out.push(`No gaps found. ${coveredText}.${acceptedText}`);
  }
  for (const a of r.accepted) out.push(`  accepted: ${a.file}:${a.line} "${a.name}" (${a.reason})`);
  if (r.ignored) out.push(`${plural(r.ignored, "tool")} skipped by a taintwall-check: ignore comment.`);
  for (const n of r.notes) out.push(`Note: ${n}`);
  out.push(`Recognised frameworks: ${r.frameworks.join(", ")}.`);
  out.push(`Not scanned: ${r.notScanned.join(", ")}.`);
  out.push(`This is a heuristic: it can miss tools and can flag ones that are guarded. See ${DOCS}/check.md`);
  return out.join("\n");
}
