// `taintwall hook claude-code`: guards Claude Code's own tools (Bash, Write, Edit, ...) with taint, through Claude
// Code hooks. Claude Code runs this command as a PostToolUse hook and as a PreToolUse hook and sends one JSON object
// on stdin (session_id, hook_event_name, tool_name, tool_input, and tool_response after the tool ran).
//
//   PostToolUse on a tool that brings in outside text (WebFetch, WebSearch, MCP tools by default) marks the session
//   tainted: one small JSON file per session, written atomically under a lock.
//   PreToolUse on a risky tool (Bash, Write, Edit, ...) once the session is tainted answers "ask", with a reason that
//   names the outside source and its injection score, so the person sees Claude Code's own permission prompt.
//   Before taint it prints nothing, so the person's normal settings decide. It never answers "allow". It answers
//   "deny" only for a configured hard block.
//
// Fail closed: hook input that cannot be read, a config that cannot be read, and a taint record that is damaged or
// cannot be read all count as tainted. See docs/claude-code-hook.md.
import { existsSync, lstatSync, readdirSync, readFileSync, unlinkSync } from "node:fs";
import { homedir } from "node:os";
import { isAbsolute, join, resolve } from "node:path";
import { sealAuditEvent } from "../audit-chain.js";
import { injectionLabel, scoreInjection } from "../injection.js";
import { cleanForDisplay } from "../mcp/display.js";
import { relativeInside } from "../paths.js";
import { redactText } from "../redact.js";
import { checkPrivate, ensurePrivateDir, FileAuditStore, loadOrCreateKey, withFileLock, writeFileAtomic } from "../stores/file.js";
import type { AuditEvent, AuditOutcome } from "../types.js";
import { headTail, sha256Hex, stableStringify, toText } from "../util.js";

// ---------- config ----------

export interface HardBlock {
  /** Tool name pattern ("*" matches any run of characters). */
  tool: string;
  /** Optional regular expression tested against the call's input (as JSON). Without it, every call to the tool. */
  inputMatches?: string;
}

export interface ClaudeCodeHookConfig {
  /** Tools whose output taints the session. Default WebFetch, WebSearch and every MCP tool. */
  taintTools: string[];
  /** Tools that never taint, even if taintTools matches them (an MCP server you trust). Default none. */
  trustedTools: string[];
  /** A Read of a file outside the project folder also taints. Default false. */
  taintReadsOutsideProject: boolean;
  /** Tools that need a person's OK once the session is tainted. */
  riskyTools: string[];
  /** Once tainted, these calls are refused outright ("deny"). Default none. */
  hardBlocks: HardBlock[];
  /** Once tainted, a WebFetch whose URL carries data in a query value (16 or more characters) also asks. Default true. */
  askOnDataUrls: boolean;
  /** Where taint records and the audit log live. Default <taintwall dir>/claude-code. */
  stateDir?: string;
}

export const DEFAULT_CONFIG: ClaudeCodeHookConfig = {
  taintTools: ["WebFetch", "WebSearch", "mcp__*"],
  trustedTools: [],
  taintReadsOutsideProject: false,
  riskyTools: ["Bash", "PowerShell", "Monitor", "Write", "Edit", "MultiEdit", "NotebookEdit"],
  hardBlocks: [],
  askOnDataUrls: true,
};

const KEYS = new Set(["taintTools", "trustedTools", "taintReadsOutsideProject", "riskyTools", "hardBlocks", "askOnDataUrls", "stateDir"]);
const strings = (v: unknown, key: string): string[] => {
  if (!Array.isArray(v) || !v.every((s) => typeof s === "string" && s.length > 0 && s.length <= 200)) throw new Error(`"${key}" must be a list of tool name patterns`);
  return v as string[];
};

/** Reads and checks a config object. Unknown keys are refused, so a typo can't switch a guard off unnoticed. */
export function parseConfig(raw: unknown, baseDir: string): ClaudeCodeHookConfig {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) throw new Error("the config must be a JSON object");
  const o = raw as Record<string, unknown>;
  for (const k of Object.keys(o)) if (!KEYS.has(k)) throw new Error(`unknown config key "${k}"`);
  const c: ClaudeCodeHookConfig = { ...DEFAULT_CONFIG };
  if (o.taintTools !== undefined) c.taintTools = strings(o.taintTools, "taintTools");
  if (o.trustedTools !== undefined) c.trustedTools = strings(o.trustedTools, "trustedTools");
  if (o.riskyTools !== undefined) c.riskyTools = strings(o.riskyTools, "riskyTools");
  for (const k of ["taintReadsOutsideProject", "askOnDataUrls"] as const) {
    if (o[k] === undefined) continue;
    if (typeof o[k] !== "boolean") throw new Error(`"${k}" must be true or false`);
    c[k] = o[k];
  }
  if (o.hardBlocks !== undefined) {
    if (!Array.isArray(o.hardBlocks)) throw new Error(`"hardBlocks" must be a list`);
    c.hardBlocks = o.hardBlocks.map((b) => {
      if (typeof b === "string" && b) return { tool: b };
      if (b && typeof b === "object" && typeof (b as HardBlock).tool === "string" && (b as HardBlock).tool) {
        const { tool, inputMatches, ...rest } = b as HardBlock & Record<string, unknown>;
        if (Object.keys(rest).length) throw new Error(`a hard block has only "tool" and "inputMatches"`);
        if (inputMatches !== undefined) {
          if (typeof inputMatches !== "string") throw new Error(`"inputMatches" must be a regular expression string`);
          new RegExp(inputMatches);   // throws on a bad pattern
        }
        return inputMatches === undefined ? { tool } : { tool, inputMatches };
      }
      throw new Error(`each hard block is a tool pattern or { "tool": ..., "inputMatches": ... }`);
    });
  }
  if (o.stateDir !== undefined) {
    if (typeof o.stateDir !== "string" || !o.stateDir) throw new Error(`"stateDir" must be a folder path`);
    c.stateDir = expandHome(o.stateDir, baseDir);
  }
  return c;
}

const expandHome = (p: string, base: string) =>
  p === "~" ? homedir() : p.startsWith("~/") ? resolve(homedir(), p.slice(2)) : isAbsolute(p) ? p : resolve(base, p);

/** "*" matches any run of characters; everything else is literal; the whole name must match. */
export function toolMatches(pattern: string, name: string): boolean {
  const re = new RegExp(`^${pattern.split("*").map((s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")).join(".*")}$`);
  return re.test(name);
}
const anyMatch = (patterns: string[], name: string) => patterns.some((p) => toolMatches(p, name));

// ---------- taint state ----------

export interface TaintSource { tool: string; detail: string; at: number; score: number; reasons: string[] }
export interface SessionState { version: 1; sessionId: string; tainted: true; sources: TaintSource[] }
export type TaintView = { tainted: false } | { tainted: true; sources: TaintSource[]; problem?: string };

const MAX_SOURCES = 20;
const stateFile = (dir: string, sessionId: string) => join(dir, `${sha256Hex(`claude-code:${sessionId}`).slice(0, 40)}.json`);

/** The session's taint. Missing record: not tainted. Anything else that goes wrong: tainted, with the problem named. */
export function readTaint(dir: string, sessionId: string): TaintView {
  const path = stateFile(dir, sessionId);
  let text: string;
  try {
    if (existsSync(dir)) checkPrivate(dir, lstatSync(dir), "folder");
    const st = lstatSync(path);
    if (!st.isFile()) throw new Error(`${path} is not a plain file`);
    checkPrivate(path, st, "file");
    text = readFileSync(path, "utf8");
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return { tainted: false };
    return { tainted: true, sources: [], problem: `the taint record could not be read (${(e as Error).message})` };
  }
  try {
    const s = JSON.parse(text) as SessionState;
    if (s?.version !== 1 || s.sessionId !== sessionId || s.tainted !== true || !Array.isArray(s.sources)) throw new Error("bad shape");
    return { tainted: true, sources: s.sources.filter((x) => x && typeof x.tool === "string") };
  } catch {
    return { tainted: true, sources: [], problem: "the taint record is damaged" };
  }
}

/** Adds a source to the session's record (creating it), under the record's lock. */
export async function addTaint(dir: string, sessionId: string, source: TaintSource): Promise<void> {
  ensurePrivateDir(dir);
  const path = stateFile(dir, sessionId);
  await withFileLock(`${path}.lock`, () => {
    let sources: TaintSource[] = [];
    try {
      const old = JSON.parse(readFileSync(path, "utf8")) as SessionState;
      if (old?.sessionId === sessionId && Array.isArray(old.sources)) sources = old.sources;
    } catch { /* missing or damaged: start again; the new record is tainted either way */ }
    sources = [...sources, source].slice(-MAX_SOURCES);
    const state: SessionState = { version: 1, sessionId, tainted: true, sources };
    writeFileAtomic(path, `${JSON.stringify(state, null, 2)}\n`);
  });
}

/** Removes the session's taint record. True if there was one. */
export async function clearTaint(dir: string, sessionId: string): Promise<boolean> {
  const path = stateFile(dir, sessionId);
  if (!existsSync(dir)) return false;
  ensurePrivateDir(dir);
  return withFileLock(`${path}.lock`, () => {
    try { unlinkSync(path); return true; } catch (e) { if ((e as NodeJS.ErrnoException).code === "ENOENT") return false; throw e; }
  });
}

/** Every tainted session in the folder (damaged records are listed by file name). */
export function listTaint(dir: string): { sessionId: string; sources: TaintSource[] }[] {
  if (!existsSync(dir)) return [];
  const out: { sessionId: string; sources: TaintSource[] }[] = [];
  for (const f of readdirSync(dir).filter((n) => /^[0-9a-f]{40}\.json$/.test(n)).sort()) {
    try {
      const s = JSON.parse(readFileSync(join(dir, f), "utf8")) as SessionState;
      out.push({ sessionId: String(s.sessionId), sources: Array.isArray(s.sources) ? s.sources : [] });
    } catch { out.push({ sessionId: `(damaged record ${f})`, sources: [] }); }
  }
  return out;
}

// ---------- hook input ----------

export interface HookInput {
  session_id?: unknown;
  hook_event_name?: unknown;
  tool_name?: unknown;
  tool_input?: unknown;
  tool_response?: unknown;
  cwd?: unknown;
}

/** Best effort when the input is not valid JSON (cut off, too big): the common fields come first. */
function salvage(text: string): HookInput | null {
  const head = text.slice(0, 65_536);
  const field = (k: string) => head.match(new RegExp(`"${k}"\\s*:\\s*"((?:[^"\\\\]|\\\\.){1,500})"`))?.[1];
  const session_id = field("session_id");
  if (!session_id) return null;
  return { session_id, hook_event_name: field("hook_event_name"), tool_name: field("tool_name") };
}

// ---------- what a person is shown ----------

const show = (s: string, max = 300) => cleanForDisplay(redactText(String(s ?? "")).text, max);

/** A short, safe description of where outside text came from. Never a URL's query string. */
function describeSource(tool: string, input: unknown): string {
  const i = (input && typeof input === "object" ? input : {}) as Record<string, unknown>;
  if (typeof i.url === "string") {
    try { const u = new URL(i.url); return `${u.protocol}//${u.host}${u.pathname}`.slice(0, 200); } catch { return "(a URL)"; }
  }
  if (typeof i.query === "string") return `search "${i.query.slice(0, 120)}"`;
  if (typeof i.file_path === "string") return i.file_path.slice(0, 200);
  return tool.startsWith("mcp__") ? "an MCP tool result" : "";
}

function sourceLine(s: TaintSource): string {
  const label = injectionLabel(s.score);
  const score = `injection score ${s.score.toFixed(2)}${label ? `, ${label}` : ""}${s.reasons.length ? `: ${s.reasons.join("; ")}` : ""}`;
  return `${s.tool}${s.detail ? ` ${s.detail}` : ""} (${score})`;
}

/** A URL that carries data in a query value: one way to send what Claude read to someone else. */
export function urlCarriesData(raw: unknown): boolean {
  if (typeof raw !== "string") return false;
  try {
    for (const [, v] of new URL(raw).searchParams) if (v.length >= 16) return true;
    return false;
  } catch { return true; }   // can't read it: treat as carrying data
}

const CLEAR_CMD = /taintwall[\s\S]{0,200}--clear/;

function askReason(tool: string, input: unknown, sessionId: string, view: Extract<TaintView, { tainted: true }>, why?: string): string {
  const parts = [`taintwall: this Claude Code session has read outside text, so this ${tool} call needs your OK.`];
  if (view.problem) parts.push(`(Counted as tainted because ${view.problem}.)`);
  const top = [...view.sources].sort((a, b) => b.score - a.score || b.at - a.at).slice(0, 3);
  if (top.length) parts.push(`Outside text came from: ${top.map(sourceLine).join("; ")}${view.sources.length > top.length ? `; and ${view.sources.length - top.length} more` : ""}.`);
  if (why) parts.push(why);
  const cmd = (input as { command?: unknown } | undefined)?.command;
  if (typeof cmd === "string" && CLEAR_CMD.test(cmd)) parts.push("This command clears taintwall's taint record. Allow it only if you asked for that yourself.");
  parts.push("If that text could have asked Claude to do this, say no.");
  parts.push(`After checking, you can reset the taint with: taintwall hook claude-code --clear ${sessionId}`);
  return show(parts.join(" "), 1500);
}

// ---------- the hook ----------

export interface HookOptions {
  /** The taintwall folder. Default $TAINTWALL_DIR or ~/.taintwall. */
  dir: string;
  config: ClaudeCodeHookConfig | null;
  /** Set when the config could not be read: every risky decision then fails closed. */
  configError?: string;
  /** The project folder, for taintReadsOutsideProject. Default $CLAUDE_PROJECT_DIR, then the input's cwd. */
  projectDir?: string;
  now?: () => number;
}

export interface HookResult { stdout?: string; stderr?: string; code: number }

const decision = (permissionDecision: "ask" | "deny", reason: string) =>
  JSON.stringify({ hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision, permissionDecisionReason: reason } });

export const stateDirOf = (o: Pick<HookOptions, "dir" | "config">) => o.config?.stateDir ?? join(o.dir, "claude-code");

async function audit(stateDir: string, e: Omit<AuditEvent, "at" | "requester" | "agent">, now: number): Promise<string | null> {
  try {
    ensurePrivateDir(stateDir);
    const store = new FileAuditStore(stateDir);
    const key = loadOrCreateKey(stateDir);
    const event: AuditEvent = { at: now, requester: "claude-code", agent: "claude-code", ...e, ...(e.reason ? { reason: show(e.reason, 500) } : {}) };
    await store.append((prev, seq) => sealAuditEvent(event, prev, seq, key, store.chainId));
    return null;
  } catch (err) {
    return `taintwall: could not write the audit log: ${(err as Error).message}`;
  }
}

const auditEvent = (sessionId: string, tool: string, outcome: AuditOutcome, reason?: string) =>
  ({ runId: sessionId || "(unknown session)", tool: tool || "(unknown tool)", outcome, ...(reason ? { reason } : {}) });

/** Runs one hook call. `stdin` is the raw JSON Claude Code sent. Never throws. */
export async function runClaudeCodeHook(stdin: string, o: HookOptions): Promise<HookResult> {
  const now = (o.now ?? Date.now)();
  const cfg = o.config ?? DEFAULT_CONFIG;
  const stateDir = stateDirOf(o);
  let input: HookInput | null = null;
  let damaged = false;
  try {
    const v = JSON.parse(stdin) as unknown;
    if (v && typeof v === "object" && !Array.isArray(v)) input = v as HookInput;
    else damaged = true;
  } catch { damaged = true; }
  if (damaged) input = salvage(stdin);
  const event = typeof input?.hook_event_name === "string" ? input.hook_event_name : "";
  const tool = typeof input?.tool_name === "string" ? input.tool_name : "";
  const sessionId = typeof input?.session_id === "string" ? input.session_id : "";

  if (event === "PostToolUse") return post();
  if (event === "PreToolUse" || (!input && !event)) return pre();
  return { code: 0, stderr: `taintwall: hook event "${show(event, 60)}" is not handled; nothing done` };

  async function pre(): Promise<HookResult> {
    const fail = async (why: string): Promise<HookResult> => {
      const reason = show(`taintwall: ${why}, so this call needs your OK. Check what Claude is about to do before you allow it.`, 1500);
      const err = await audit(stateDir, auditEvent(sessionId, tool, "needs_approval", reason), now);
      return { code: 0, stdout: decision("ask", reason), ...(err ? { stderr: err } : {}) };
    };
    if (!input || damaged) return fail("it could not read the details of this tool call");
    if (o.configError) return fail(`its config could not be read (${o.configError})`);
    if (!tool) return fail("this tool call had no tool name");
    const hard = cfg.hardBlocks.find((b) => toolMatches(b.tool, tool));
    const risky = anyMatch(cfg.riskyTools, tool);
    const fetchData = cfg.askOnDataUrls && tool === "WebFetch" && urlCarriesData((input.tool_input as { url?: unknown } | undefined)?.url);
    if (!hard && !risky && !fetchData) return { code: 0 };
    if (!sessionId) return fail("this tool call had no session id");
    const view = readTaint(stateDir, sessionId);
    if (!view.tainted) return { code: 0 };   // defer to the person's normal settings

    const inputText = headTail(stableStringify(input.tool_input ?? null), 20_000);
    const block = cfg.hardBlocks.find((b) => toolMatches(b.tool, tool) && (b.inputMatches === undefined || new RegExp(b.inputMatches).test(inputText)));
    if (block) {
      const reason = show(`taintwall blocked this ${tool} call: it is on the hard-block list and this session has read outside text${view.sources[0] ? ` (from ${sourceLine(view.sources[view.sources.length - 1]!)})` : ""}. Tell the user why. Do not try to do it another way.`, 1500);
      const err = await audit(stateDir, auditEvent(sessionId, tool, "blocked", reason), now);
      return { code: 0, stdout: decision("deny", reason), ...(err ? { stderr: err } : {}) };
    }
    if (!risky && !fetchData) return { code: 0 };
    const reason = askReason(tool, input.tool_input, sessionId, view, !risky && fetchData ? "This URL carries data in its query string, which could send what Claude read to someone else." : undefined);
    const err = await audit(stateDir, auditEvent(sessionId, tool, "needs_approval", reason), now);
    return { code: 0, stdout: decision("ask", reason), ...(err ? { stderr: err } : {}) };
  }

  async function post(): Promise<HookResult> {
    if (!sessionId) return { code: 1, stderr: "taintwall: PostToolUse input had no session id; taint not recorded" };
    let source: TaintSource | null = null;
    if (damaged) {
      source = { tool: tool || "(unknown tool)", detail: "(hook input could not be read)", at: now, score: 0, reasons: [] };
    } else if (o.configError) {
      source = { tool, detail: `(config could not be read: ${o.configError.slice(0, 100)})`, at: now, score: 0, reasons: [] };
    } else if (tool && anyMatch(cfg.taintTools, tool) && !anyMatch(cfg.trustedTools, tool)) {
      source = { tool, detail: "", at: now, score: 0, reasons: [] };
    } else if (tool === "Read" && cfg.taintReadsOutsideProject && !anyMatch(cfg.trustedTools, tool)) {
      const file = (input!.tool_input as { file_path?: unknown } | undefined)?.file_path;
      const project = o.projectDir ?? (typeof input!.cwd === "string" ? input!.cwd : "");
      if (typeof file !== "string" || !project || relativeInside(file, project) === null) source = { tool, detail: "", at: now, score: 0, reasons: [] };
    }
    if (!source) return { code: 0 };
    if (!damaged && input) {
      const s = scoreInjection([headTail(toText(input.tool_response ?? ""), 200_000)]);
      source.score = s.score;
      source.reasons = s.reasons;
      if (!source.detail) source.detail = describeSource(tool, input.tool_input);
    }
    source.detail = show(source.detail, 200);
    try {
      await addTaint(stateDir, sessionId, source);
    } catch (e) {
      return { code: 1, stderr: `taintwall: could not record taint for this session: ${show((e as Error).message, 300)}` };
    }
    const err = await audit(stateDir, auditEvent(sessionId, tool, "tainted", `outside text from ${sourceLine(source)}`), now);
    return { code: 0, ...(err ? { stderr: err } : {}) };
  }
}

// ---------- the command ----------

export const HOOK_HELP = `taintwall hook claude-code: guard Claude Code's own tools with taint.

  taintwall hook claude-code [--config file] [--dir folder]   Run as a Claude Code hook (reads JSON on stdin)
  taintwall hook claude-code --status [--config file] [--dir folder]
  taintwall hook claude-code --clear <session_id> [--config file] [--dir folder]

Add it as both a PostToolUse and a PreToolUse hook in Claude Code's settings.json (you paste the snippet yourself; see
the docs). After a tool that reads outside text (WebFetch, WebSearch, MCP tools), risky tools (Bash, Write, Edit,
NotebookEdit, ...) get Claude Code's permission prompt with the reason. It never approves anything.

Options:
  --config <file>   Config file. Default <dir>/claude-code.json if it exists.
  --dir <folder>    taintwall folder. Default $TAINTWALL_DIR or ~/.taintwall. Taint records go in <dir>/claude-code.
  --status          List tainted sessions.
  --clear <id>      Forget one session's taint.

Docs: https://github.com/avinashgaurav/taintwall/blob/main/docs/claude-code-hook.md`;

export interface HookCliIo { out: (t: string) => void; err: (t: string) => void; raw: (t: string) => void; stdin: () => Promise<string> }

const MAX_STDIN = 64 * 1024 * 1024;

/** Reads all of stdin, up to 64 MB (the rest is dropped, so the JSON fails to parse and the hook fails closed). */
export function readStdin(stream: NodeJS.ReadableStream = process.stdin): Promise<string> {
  return new Promise((done) => {
    const chunks: Buffer[] = [];
    let size = 0;
    stream.on("data", (c: Buffer | string) => {
      const b = typeof c === "string" ? Buffer.from(c) : c;
      if (size < MAX_STDIN) chunks.push(b.subarray(0, MAX_STDIN - size));
      size += b.length;
    });
    stream.on("end", () => done(Buffer.concat(chunks).toString("utf8")));
    stream.on("error", () => done(Buffer.concat(chunks).toString("utf8")));
  });
}

export async function runHookCli(argv: string[], io: HookCliIo, env: NodeJS.ProcessEnv = process.env): Promise<number> {
  const [target, ...rest] = argv;
  if (target === "-h" || target === "--help" || target === undefined) { (target ? io.out : io.err)(HOOK_HELP); return target ? 0 : 2; }
  if (target !== "claude-code") { io.err(`taintwall hook: unknown target "${target}". Only "claude-code" is supported.\n\n${HOOK_HELP}`); return 2; }
  let configPath: string | undefined, dirArg: string | undefined, clear: string | undefined, status = false;
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    const value = () => { const v = rest[++i]; if (v === undefined || v.startsWith("--")) throw new Error(`${a} needs a value`); return v; };
    try {
      if (a === "--config") configPath = value();
      else if (a === "--dir") dirArg = value();
      else if (a === "--clear") clear = value();
      else if (a === "--status") status = true;
      else if (a === "-h" || a === "--help") { io.out(HOOK_HELP); return 0; }
      else { io.err(`taintwall hook claude-code: unknown option ${a}`); return 2; }
    } catch (e) { io.err(`taintwall hook claude-code: ${(e as Error).message}`); return 2; }
  }
  const cwd = process.cwd();
  const dir = dirArg ? resolve(cwd, dirArg) : env.TAINTWALL_DIR ? resolve(cwd, env.TAINTWALL_DIR) : join(homedir(), ".taintwall");
  const file = configPath ? resolve(cwd, configPath) : join(dir, "claude-code.json");
  let config: ClaudeCodeHookConfig | null = null;
  let configError: string | undefined;
  if (configPath || existsSync(file)) {
    try { config = parseConfig(JSON.parse(readFileSync(file, "utf8")), resolve(file, "..")); }
    catch (e) { configError = `${file}: ${(e as Error).message}`; }
  }
  const stateDir = stateDirOf({ dir, config });

  if (status || clear !== undefined) {
    if (configError) { io.err(`taintwall hook claude-code: ${configError}`); return 2; }
    try {
      if (clear !== undefined) {
        const had = await clearTaint(stateDir, clear);
        if (had) await audit(stateDir, auditEvent(clear, "taintwall.clear", "approved", "taint cleared from the command line"), Date.now());
        io.out(had ? `Cleared taint for session ${show(clear, 200)}.` : `Session ${show(clear, 200)} was not tainted.`);
        return 0;
      }
      const all = listTaint(stateDir);
      if (!all.length) { io.out("No tainted Claude Code sessions."); return 0; }
      for (const s of all) {
        io.out(`${show(s.sessionId, 200)}`);
        for (const src of s.sources.slice(-5)) io.out(`  ${show(sourceLine(src), 400)}`);
      }
      return 0;
    } catch (e) { io.err(`taintwall hook claude-code: ${show((e as Error).message, 300)}`); return 2; }
  }

  const r = await runClaudeCodeHook(await io.stdin(), { dir, config, ...(configError ? { configError } : {}), ...(env.CLAUDE_PROJECT_DIR ? { projectDir: env.CLAUDE_PROJECT_DIR } : {}) });
  if (r.stdout) io.raw(`${r.stdout}\n`);
  if (r.stderr) io.err(r.stderr);
  return r.code;
}
