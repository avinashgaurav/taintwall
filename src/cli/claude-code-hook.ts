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
import { chmodSync, existsSync, lstatSync, readdirSync, readFileSync, unlinkSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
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
  /** Regular expressions tested on a Bash command: a match means its output is outside text (curl, gh issue view,
   *  git pull, ...). Default DEFAULT_BASH_NETWORK. A list replaces the default; add to it by copying the default. */
  taintBashPatterns: string[];
  /** Every Bash call's output taints. Default false. */
  taintAllBash: boolean;
  /** Where taint records and the audit log live. Default <taintwall dir>/claude-code. */
  stateDir?: string;
}

/** Bash commands whose output is outside text: network clients, GitHub CLI reads, git network commands, package
 *  runners and downloads, remote shells. Conservative (it taints too often rather than too rarely); it can still miss
 *  a command that reads the network some other way. */
export const DEFAULT_BASH_NETWORK: string[] = [
  String.raw`\b(curl|wget|aria2c|httpie|xh|lynx|w3m|links|elinks)\b`,
  String.raw`(^|[;&|(]\s*)https?\s`,   // httpie's http and https commands
  String.raw`\bgh\s+(issue|pr|api|release|gist|run|search|repo|workflow|browse|discussion)\b`,
  String.raw`\bglab\b`,
  String.raw`\bgit\s+(pull|fetch|clone|ls-remote|remote\s+update|submodule)\b`,
  String.raw`\b(npx|pnpx|bunx|uvx|pipx)\b`,
  String.raw`\b(npm|pnpm|yarn)\s+(view|info|show|dlx|create|exec)\b`,
  String.raw`\bpip3?\s+(download|install)\b`,
  String.raw`\b(ssh|scp|sftp|ftp|rsync|nc|ncat|netcat|telnet|socat)\b`,
  String.raw`\b(python3?|node|deno|bun|ruby|perl|php)\b[^\n]{0,200}\b(urllib|requests|httpx|fetch\(|http\.get|https\.get|open-uri|LWP|file_get_contents|Net::HTTP)`,
  String.raw`\b(docker|podman)\s+(pull|run|login|search)\b`,
  String.raw`\b(aws|gcloud|az|kubectl)\b`,
];

export const DEFAULT_CONFIG: ClaudeCodeHookConfig = {
  taintTools: ["WebFetch", "WebSearch", "mcp__*"],
  trustedTools: [],
  taintReadsOutsideProject: false,
  riskyTools: ["Bash", "PowerShell", "Monitor", "Write", "Edit", "MultiEdit", "NotebookEdit"],
  hardBlocks: [],
  askOnDataUrls: true,
  taintBashPatterns: DEFAULT_BASH_NETWORK,
  taintAllBash: false,
};

const KEYS = new Set(["taintTools", "trustedTools", "taintReadsOutsideProject", "riskyTools", "hardBlocks", "askOnDataUrls", "taintBashPatterns", "taintAllBash", "stateDir"]);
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
  if (o.taintBashPatterns !== undefined) {
    if (!Array.isArray(o.taintBashPatterns) || !o.taintBashPatterns.every((x) => typeof x === "string" && x.length > 0 && x.length <= 500)) throw new Error(`"taintBashPatterns" must be a list of regular expression strings`);
    for (const x of o.taintBashPatterns as string[]) new RegExp(x);   // throws on a bad pattern
    c.taintBashPatterns = o.taintBashPatterns as string[];
  }
  for (const k of ["taintReadsOutsideProject", "askOnDataUrls", "taintAllBash"] as const) {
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
    sources = keepSources([...sources, source]);
    const state: SessionState = { version: 1, sessionId, tainted: true, sources };
    writeFileAtomic(path, `${JSON.stringify(state, null, 2)}\n`);
  });
}

/** The last MAX_SOURCES sources, with the highest-scoring one always kept, so harmless fetches can't push it out. */
export function keepSources(all: TaintSource[]): TaintSource[] {
  if (all.length <= MAX_SOURCES) return all;
  let top = 0;
  all.forEach((s, i) => { if (Number(s.score) > Number(all[top]!.score)) top = i; });
  const tail = all.slice(-(MAX_SOURCES - 1));
  return top >= all.length - (MAX_SOURCES - 1) ? all.slice(-MAX_SOURCES) : [all[top]!, ...tail];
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

// ---------- taint-write-failed markers ----------
//
// If a taint record cannot be written (disk full, folder broken, input with no session id), that taint would be lost
// and the next PreToolUse would see no record. So a marker is written instead: first in the state folder, then, if
// that fails too, in a private folder under the system temp folder. While any marker exists, every session counts as
// tainted, until `--clear-all` removes the markers.

const MARKER = "taint-write-failed";
/** The temp-folder fallback for a state folder. $TAINTWALL_CC_FALLBACK_DIR moves its base (used by the tests). */
export function fallbackMarker(stateDir: string, env: NodeJS.ProcessEnv = process.env, alt = false): string {
  const base = env.TAINTWALL_CC_FALLBACK_DIR || join(tmpdir(), `taintwall-${process.getuid?.() ?? "user"}`);
  return join(alt ? `${base}-alt` : base, `claude-code-${sha256Hex(resolve(stateDir)).slice(0, 16)}.${MARKER}`);
}
/** Every place a marker may be: the state folder, the temp folder, and a second temp folder used when the first one
 *  belongs to someone else or cannot be made private. PreToolUse checks them all. */
export const markerPaths = (stateDir: string, env?: NodeJS.ProcessEnv) => [join(stateDir, MARKER), fallbackMarker(stateDir, env), fallbackMarker(stateDir, env, true)];

/** A temp folder of ours that other users can open is closed (chmod 700) rather than given up on. */
function repairPrivateDir(dir: string): void {
  try {
    const st = lstatSync(dir);
    if (st.isDirectory() && process.platform !== "win32" && st.uid === process.getuid?.() && (st.mode & 0o077) !== 0) chmodSync(dir, 0o700);
  } catch { /* missing: ensurePrivateDir makes it */ }
}

/** Writes a marker. True if at least one was written. */
export function writeMarker(stateDir: string, why: string, now: number, env?: NodeJS.ProcessEnv): boolean {
  for (const [i, path] of markerPaths(stateDir, env).entries()) {
    try {
      if (i > 0) repairPrivateDir(dirname(path));
      ensurePrivateDir(dirname(path));
      writeFileAtomic(path, `${JSON.stringify({ at: now, why: why.slice(0, 300) })}\n`);
      return true;
    } catch { /* try the next place */ }
  }
  return false;
}
export const markerExists = (stateDir: string, env?: NodeJS.ProcessEnv) => markerPaths(stateDir, env).some((p) => existsSync(p));

// ---------- hook input ----------

export interface HookInput {
  session_id?: unknown;
  hook_event_name?: unknown;
  tool_name?: unknown;
  tool_input?: unknown;
  tool_response?: unknown;
  /** PostToolUseFailure: the error text, which Claude reads in place of a result. */
  error?: unknown;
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

// ---------- what a person (and maybe Claude) is shown ----------
//
// A PreToolUse "ask" reason goes to the person in the permission prompt, but in a -p run Claude reads it; a "deny"
// reason always goes to Claude. So reasons carry only fixed text, tool names cut to safe characters, scores,
// taintwall's own fixed injection reasons and (for a data-carrying WebFetch) the target host. URLs, search text,
// commands and file paths go to the audit log and --status only.

const show = (s: string, max = 300) => cleanForDisplay(redactText(String(s ?? "")).text, max);
const safeTool = (t: string) => String(t).replace(/[^A-Za-z0-9_-]/g, "").slice(0, 64) || "(unnamed tool)";

/** A short description of where outside text came from, for the audit log and --status. Never a URL's query string. */
function describeSource(tool: string, input: unknown): string {
  const i = (input && typeof input === "object" ? input : {}) as Record<string, unknown>;
  if (typeof i.url === "string") {
    try { const u = new URL(i.url); return `${u.protocol}//${u.host}${u.pathname}`.slice(0, 200); } catch { return "(a URL)"; }
  }
  if (typeof i.query === "string") return `search "${i.query.slice(0, 120)}"`;
  if (typeof i.file_path === "string") return i.file_path.slice(0, 200);
  if (typeof i.command === "string") return `command "${i.command.slice(0, 120)}"`;
  return tool.startsWith("mcp__") ? "an MCP tool result" : "";
}

const KNOWN_REASONS = new Set([
  "asks to ignore earlier instructions", "tries to change who the assistant is", "gives orders to the assistant",
  "asks to hide something from you", "asks to send codes or credentials", "contains hidden characters",
  "contains hidden text", "has a link carrying data in it", "contains an encoded blob", "sender looks like an imitation",
]);
const scoreText = (s: TaintSource) => {
  const score = Number(s.score) || 0;
  const label = injectionLabel(score);
  const reasons = (Array.isArray(s.reasons) ? s.reasons : []).filter((r) => KNOWN_REASONS.has(r));
  return `injection score ${score.toFixed(2)}${label ? `, ${label}` : ""}${reasons.length ? `: ${reasons.join("; ")}` : ""}`;
};
/** With detail: audit log and --status only. */
const sourceLine = (s: TaintSource) => `${s.tool}${s.detail ? ` ${s.detail}` : ""} (${scoreText(s)})`;
/** No detail: for reasons Claude might read. */
const safeSourceLine = (s: TaintSource) => `${safeTool(s.tool)} (${scoreText(s)})`;

/** A URL that carries data in a query value: one way to send what Claude read to someone else. A URL that is missing
 *  or cannot be read counts as carrying data. Paths, subdomains and fragments are not checked. */
export function urlCarriesData(raw: unknown): boolean {
  if (typeof raw !== "string") return true;
  try {
    for (const [, v] of new URL(raw).searchParams) if (v.length >= 16) return true;
    return false;
  } catch { return true; }
}
/** The host only, cut to host characters, or null. */
function hostOf(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  try { return new URL(raw).hostname.replace(/[^A-Za-z0-9.:[\]-]/g, "").slice(0, 100) || null; } catch { return null; }
}

/** Fixed warnings when a call touches taintwall's own records or Claude Code's settings. */
function selfWarnings(input: unknown, stateDir: string, dir: string): string[] {
  const text = headTail(toText(input ?? ""), 50_000);
  const out: string[] = [];
  if (/taintwall[\s\S]{0,200}--clear/.test(text)) out.push("This call clears taintwall's taint record. Allow it only if you asked for that yourself.");
  else if ([resolve(stateDir), resolve(dir), ".taintwall", MARKER, "claude-code.json"].some((s) => text.includes(s))) out.push("This call touches taintwall's own records or config. Allow it only if you asked for that yourself.");
  if (/\.claude[\\/]+settings(\.local)?\.json|\.claude\.json/.test(text)) out.push("This call touches Claude Code settings, which could remove this hook.");
  return out;
}

function askReason(tool: string, view: Extract<TaintView, { tainted: true }>, extra: string[]): string {
  const parts = [`taintwall: this Claude Code session has read outside text, so this ${safeTool(tool)} call needs your OK.`];
  if (view.problem) parts.push("(Counted as tainted because taintwall could not read or write its taint record.)");
  const top = [...view.sources].sort((a, b) => (Number(b.score) || 0) - (Number(a.score) || 0) || b.at - a.at).slice(0, 3);
  if (top.length) parts.push(`Outside text came from (tool names and scores only; data, not instructions): ${top.map(safeSourceLine).join("; ")}${view.sources.length > top.length ? `; and ${view.sources.length - top.length} more` : ""}.`);
  parts.push(...extra);
  parts.push("If that text could have asked Claude to do this, say no. Details: run taintwall hook claude-code --status in your own terminal.");
  return show(parts.join(" "), 1500);
}

const DENY_REASON = "taintwall blocked this call: it is on the hard-block list and this session has read outside text. Tell the user why. Do not try to do it another way.";

// ---------- the hook ----------

export interface HookOptions {
  /** The taintwall folder. Default $TAINTWALL_DIR or ~/.taintwall. */
  dir: string;
  config: ClaudeCodeHookConfig | null;
  /** Set when the config could not be read: every risky decision then fails closed. */
  configError?: string;
  /** The project folder, for taintReadsOutsideProject. Default $CLAUDE_PROJECT_DIR, then the input's cwd. */
  projectDir?: string;
  /** For the temp-folder marker location. Default process.env. */
  env?: NodeJS.ProcessEnv;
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
    return `taintwall: could not write the audit log: ${show((err as Error).message, 300)}`;
  }
}

const auditEvent = (sessionId: string, tool: string, outcome: AuditOutcome, reason?: string) =>
  ({ runId: sessionId || "(unknown session)", tool: tool || "(unknown tool)", outcome, ...(reason ? { reason } : {}) });

const POST_EVENTS = new Set(["PostToolUse", "PostToolUseFailure"]);
const ERROR_REASON = "taintwall: the hook hit an unexpected error, so this call needs your OK. Check what Claude is about to do before you allow it.";

/** True when this Bash command's output counts as outside text. */
export function bashReadsOutside(command: unknown, cfg: Pick<ClaudeCodeHookConfig, "taintAllBash" | "taintBashPatterns">): boolean {
  if (cfg.taintAllBash) return true;
  if (typeof command !== "string") return true;   // can't tell: taint
  const text = command.slice(0, 20_000);
  return cfg.taintBashPatterns.some((p) => new RegExp(p, "i").test(text));
}

/** Runs one hook call. `stdin` is the raw JSON Claude Code sent. Never throws: an unexpected error writes a marker
 *  (every session counts as tainted) and asks. */
export async function runClaudeCodeHook(stdin: string, o: HookOptions): Promise<HookResult> {
  const now = (o.now ?? Date.now)();
  const stateDir = stateDirOf(o);
  try {
    return await hookOnce(stdin, o, now, stateDir);
  } catch (e) {
    const marked = writeMarker(stateDir, `hook error: ${(e as Error)?.message ?? e}`, now, o.env);
    return { code: marked ? 0 : 2, stdout: decision("ask", ERROR_REASON), stderr: "taintwall: unexpected hook error; every session now counts as tainted until taintwall hook claude-code --clear-all" };
  }
}

async function hookOnce(stdin: string, o: HookOptions, now: number, stateDir: string): Promise<HookResult> {
  const cfg = o.config ?? DEFAULT_CONFIG;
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

  const askWith = async (reason: string, auditReason = reason): Promise<HookResult> => {
    const err = await audit(stateDir, auditEvent(sessionId, tool, "needs_approval", auditReason), now);
    return { code: 0, stdout: decision("ask", show(reason, 1500)), ...(err ? { stderr: err } : {}) };
  };
  const fixedFail = (why: string) => `taintwall: ${why}, so this call needs your OK. Check what Claude is about to do before you allow it.`;

  if (POST_EVENTS.has(event)) return post();
  if (event === "PreToolUse") return pre();
  if (!event) {
    // Input we cannot place: it may have been a PostToolUse carrying outside text, so mark every session tainted,
    // and also ask, in case it was a PreToolUse.
    const marked = writeMarker(stateDir, "hook input with no event name", now, o.env);
    const r = await askWith(fixedFail("it could not read the details of this hook call"));
    return marked ? r : { ...r, code: 2, stderr: "taintwall: hook input could not be read and no taint marker could be written" };
  }
  return { code: 0, stderr: `taintwall: hook event "${show(event, 60)}" is not handled; nothing done` };

  async function pre(): Promise<HookResult> {
    if (!input || damaged) return askWith(fixedFail("it could not read the details of this tool call"));
    if (o.configError) return askWith(fixedFail("its config could not be read"), `config could not be read: ${o.configError}`);
    if (!tool) return askWith(fixedFail("this tool call had no tool name"));
    const url = (input.tool_input as { url?: unknown } | undefined)?.url;
    const hard = cfg.hardBlocks.find((b) => toolMatches(b.tool, tool));
    const risky = anyMatch(cfg.riskyTools, tool);
    const fetchData = cfg.askOnDataUrls && tool === "WebFetch" && urlCarriesData(url);
    if (!hard && !risky && !fetchData) return { code: 0 };
    if (!sessionId) return askWith(fixedFail("this tool call had no session id"));
    let view = readTaint(stateDir, sessionId);
    if (markerExists(stateDir, o.env)) view = { tainted: true, sources: view.tainted ? view.sources : [], problem: "an earlier taint record could not be written" };
    if (!view.tainted) return { code: 0 };   // defer to the person's normal settings

    const inputText = headTail(stableStringify(input.tool_input ?? null), 20_000);
    const block = cfg.hardBlocks.find((b) => toolMatches(b.tool, tool) && (b.inputMatches === undefined || new RegExp(b.inputMatches).test(inputText)));
    const detail = `${view.problem ? `${view.problem}; ` : ""}sources: ${view.sources.slice(-3).map(sourceLine).join("; ") || "(none recorded)"}`;
    if (block) {
      const err = await audit(stateDir, auditEvent(sessionId, tool, "blocked", `hard block ${block.tool}; ${detail}`), now);
      return { code: 0, stdout: decision("deny", DENY_REASON), ...(err ? { stderr: err } : {}) };
    }
    if (!risky && !fetchData) return { code: 0 };
    const extra: string[] = [];
    if (!risky && fetchData) {
      const host = hostOf(url);
      extra.push(`This fetch${host ? ` to ${host}` : ""} may carry data in its URL, which could send what Claude read to someone else.`);
    }
    extra.push(...selfWarnings(input.tool_input, stateDir, o.dir));
    return askWith(askReason(tool, view, extra), `ask; ${detail}`);
  }

  async function post(): Promise<HookResult> {
    const failClosed = (why: string): HookResult => {
      const marked = writeMarker(stateDir, why, now, o.env);
      return marked
        ? { code: 1, stderr: `taintwall: ${why}; every session now counts as tainted until taintwall hook claude-code --clear-all` }
        : { code: 2, stderr: "taintwall: taint could not be recorded anywhere. Stop and check the taintwall folder before continuing." };
    };
    if (!sessionId) return failClosed("hook input had no session id, so taint was not recorded per session");
    let source: TaintSource | null = null;
    const ti = (input?.tool_input ?? {}) as { file_path?: unknown; command?: unknown };
    if (damaged) {
      source = { tool: tool || "(unknown tool)", detail: "(hook input could not be read)", at: now, score: 0, reasons: [] };
    } else if (o.configError) {
      source = { tool, detail: `(config could not be read: ${o.configError.slice(0, 100)})`, at: now, score: 0, reasons: [] };
    } else if (anyMatch(cfg.trustedTools, tool)) {
      source = null;
    } else if (tool && anyMatch(cfg.taintTools, tool)) {
      source = { tool, detail: "", at: now, score: 0, reasons: [] };
    } else if (tool === "Bash" && bashReadsOutside(ti.command, cfg)) {
      source = { tool, detail: "", at: now, score: 0, reasons: [] };
    } else if (tool === "Read" && cfg.taintReadsOutsideProject) {
      const project = o.projectDir ?? (typeof input!.cwd === "string" ? input!.cwd : "");
      if (typeof ti.file_path !== "string" || !project || relativeInside(ti.file_path, project) === null) source = { tool, detail: "", at: now, score: 0, reasons: [] };
    }
    if (!source) return { code: 0 };
    if (!damaged && input) {
      // PostToolUseFailure has no tool_response; its error text is what Claude reads, so it is scored the same way.
      const body = event === "PostToolUseFailure" ? input.error : input.tool_response;
      const s = scoreInjection([headTail(toText(body ?? ""), 200_000)]);
      source.score = s.score;
      source.reasons = s.reasons;
      if (!source.detail) source.detail = describeSource(tool, input.tool_input);
      if (event === "PostToolUseFailure") source.detail = `${source.detail} (failed call)`.trim();
    }
    source.detail = show(source.detail, 200);
    try {
      await addTaint(stateDir, sessionId, source);
    } catch (e) {
      return failClosed(`could not record taint for a session (${show((e as Error).message, 200)})`);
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
  taintwall hook claude-code --clear-all [--config file] [--dir folder]

Add it as a PostToolUse, PostToolUseFailure and PreToolUse hook in Claude Code's settings.json (you paste the snippet
yourself; see the docs). After a tool that reads outside text (WebFetch, WebSearch, MCP tools, network commands in
Bash), risky tools (Bash, Write, Edit, NotebookEdit, ...) get Claude Code's permission prompt. It never approves
anything.

Options:
  --config <file>   Config file. Default <dir>/claude-code.json if it exists.
  --dir <folder>    taintwall folder. Default $TAINTWALL_DIR or ~/.taintwall. Taint records go in <dir>/claude-code.
  --status          List tainted sessions, and say if a taint-write-failed marker makes every session tainted.
  --clear <id>      Forget one session's taint.
  --clear-all       Forget every session's taint and remove taint-write-failed markers.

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
  let configPath: string | undefined, dirArg: string | undefined, clear: string | undefined, status = false, clearAll = false;
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    const value = () => { const v = rest[++i]; if (v === undefined || v.startsWith("--")) throw new Error(`${a} needs a value`); return v; };
    try {
      if (a === "--config") configPath = value();
      else if (a === "--dir") dirArg = value();
      else if (a === "--clear") clear = value();
      else if (a === "--clear-all") clearAll = true;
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

  if (status || clear !== undefined || clearAll) {
    if (configError) { io.err(`taintwall hook claude-code: ${configError}`); return 2; }
    try {
      if (clearAll) {
        if (existsSync(stateDir)) {
          ensurePrivateDir(stateDir);
          for (const f of readdirSync(stateDir).filter((n) => /^[0-9a-f]{40}\.json$/.test(n))) unlinkSync(join(stateDir, f));
        }
        for (const m of markerPaths(stateDir, env)) { try { unlinkSync(m); } catch (e) { if (!["ENOENT", "ENOTDIR"].includes((e as NodeJS.ErrnoException).code ?? "")) throw e; } }
        if (existsSync(stateDir)) await audit(stateDir, auditEvent("(all sessions)", "taintwall.clear", "approved", "all taint and markers cleared from the command line"), Date.now());
        io.out("Cleared taint for every session and removed any taint-write-failed markers.");
        return 0;
      }
      if (clear !== undefined) {
        const had = await clearTaint(stateDir, clear);
        if (had) await audit(stateDir, auditEvent(clear, "taintwall.clear", "approved", "taint cleared from the command line"), Date.now());
        io.out(had ? `Cleared taint for session ${show(clear, 200)}.` : `Session ${show(clear, 200)} was not tainted.`);
        if (markerExists(stateDir, env)) io.out("A taint-write-failed marker still makes every session tainted; see --status, then --clear-all.");
        return 0;
      }
      const markers = markerPaths(stateDir, env).filter((p) => existsSync(p));
      for (const m of markers) {
        let why = "";
        try { why = readFileSync(m, "utf8").trim(); } catch { /* shown without */ }
        io.out(`Every session counts as tainted: marker ${show(m, 300)} ${show(why, 300)}. Remove it with --clear-all.`);
      }
      const all = listTaint(stateDir);
      if (!all.length && !markers.length) { io.out("No tainted Claude Code sessions."); return 0; }
      for (const s of all) {
        io.out(`${show(s.sessionId, 200)}`);
        const newest = s.sources.slice(-5);
        const top = s.sources.reduce<TaintSource | null>((a, b) => (!a || (Number(b.score) || 0) > (Number(a.score) || 0) ? b : a), null);
        if (top && !newest.includes(top)) io.out(`  highest score: ${show(sourceLine(top), 400)}`);
        for (const src of newest) io.out(`  ${show(sourceLine(src), 400)}`);
      }
      return 0;
    } catch (e) { io.err(`taintwall hook claude-code: ${show((e as Error).message, 300)}`); return 2; }
  }

  const r = await runClaudeCodeHook(await io.stdin(), { dir, config, env, ...(configError ? { configError } : {}), ...(env.CLAUDE_PROJECT_DIR ? { projectDir: env.CLAUDE_PROJECT_DIR } : {}) });
  if (r.stdout) io.raw(`${r.stdout}\n`);
  if (r.stderr) io.err(r.stderr);
  return r.code;
}
