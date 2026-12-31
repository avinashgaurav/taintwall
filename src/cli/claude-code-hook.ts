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
import { chmodSync, existsSync, lstatSync, readdirSync, readFileSync, realpathSync, unlinkSync } from "node:fs";
import { homedir, tmpdir } from "node:os";
import { dirname, isAbsolute, join, resolve } from "node:path";
import { sealAuditEvent } from "../audit-chain.js";
import { injectionLabel, scoreInjection } from "../injection.js";
import { cleanForDisplay } from "../mcp/display.js";
import { relativeInside } from "../paths.js";
import { redactText } from "../redact.js";
import { commandSecretUse, findSecrets, isSecretPath, loadSecretValues, secretFileLabel, stringsOf, usesSecrets, type SecretPathOptions } from "../secrets.js";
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
  /** Reading a secret file (.env, SSH keys, cloud credentials) or printing secrets in Bash: "ask" (default), "allow"
   *  or "deny". */
  secretReads: SecretMode;
  /** A call that would send a secret out, or put one in a file: "ask" (default), "deny" or "off". Also covers a
   *  network call in a session that has read secrets. */
  secretsOut: "ask" | "deny" | "off";
  /** Extra regular expressions (tested on the path with "/" separators) that count as secret files. */
  secretPaths: string[];
  /** Regular expressions for paths that never count as secret files. */
  allowSecretPaths: string[];
  /** Tools whose input is checked for secrets before they run. */
  secretScanTools: string[];
  /** Once a session has read secrets, calls that can reach the network ask. Default true. */
  askAfterSecretRead: boolean;
}

export type SecretMode = "ask" | "allow" | "deny";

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
  secretReads: "ask",
  secretsOut: "ask",
  secretPaths: [],
  allowSecretPaths: [],
  secretScanTools: ["Bash", "PowerShell", "WebFetch", "WebSearch", "mcp__*", "Write", "Edit", "MultiEdit", "NotebookEdit", "Task", "Agent"],
  askAfterSecretRead: true,
};

const KEYS = new Set(["taintTools", "trustedTools", "taintReadsOutsideProject", "riskyTools", "hardBlocks", "askOnDataUrls", "taintBashPatterns", "taintAllBash", "stateDir", "secretReads", "secretsOut", "secretPaths", "allowSecretPaths", "secretScanTools", "askAfterSecretRead"]);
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
  for (const k of ["taintReadsOutsideProject", "askOnDataUrls", "taintAllBash", "askAfterSecretRead"] as const) {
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
  if (o.secretReads !== undefined) {
    if (!["ask", "allow", "deny"].includes(o.secretReads as string)) throw new Error(`"secretReads" must be "ask", "allow" or "deny"`);
    c.secretReads = o.secretReads as SecretMode;
  }
  if (o.secretsOut !== undefined) {
    if (!["ask", "deny", "off"].includes(o.secretsOut as string)) throw new Error(`"secretsOut" must be "ask", "deny" or "off"`);
    c.secretsOut = o.secretsOut as ClaudeCodeHookConfig["secretsOut"];
  }
  for (const k of ["secretPaths", "allowSecretPaths"] as const) {
    if (o[k] === undefined) continue;
    if (!Array.isArray(o[k]) || !(o[k] as unknown[]).every((x) => typeof x === "string" && x.length > 0 && x.length <= 500)) throw new Error(`"${k}" must be a list of regular expression strings`);
    for (const x of o[k] as string[]) new RegExp(x);   // throws on a bad pattern
    c[k] = o[k] as string[];
  }
  if (o.secretScanTools !== undefined) c.secretScanTools = strings(o.secretScanTools, "secretScanTools");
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

// ---------- secret-read records ----------
//
// Separate from taint: a session that has read secrets (a .env file, a key, a tool result holding a known secret
// value) gets a prompt before any call that can send data out. One small file per session, like the taint record.

export interface SecretSource { tool: string; detail: string; at: number }
interface SecretState { version: 1; sessionId: string; secretsRead: true; sources: SecretSource[] }
export type SecretView = { read: false } | { read: true; sources: SecretSource[]; problem?: string };

const secretFile = (dir: string, sessionId: string) => join(dir, `secrets-${sha256Hex(`claude-code:${sessionId}`).slice(0, 40)}.json`);
const SECRET_RECORD = /^secrets-[0-9a-f]{40}\.json$/;

/** The session's secret-read record. Missing: not read. Anything else that goes wrong: read, with the problem named. */
export function readSecretMark(dir: string, sessionId: string): SecretView {
  const path = secretFile(dir, sessionId);
  try {
    const st = lstatSync(path);
    if (!st.isFile()) throw new Error(`${path} is not a plain file`);
    checkPrivate(path, st, "file");
    const s = JSON.parse(readFileSync(path, "utf8")) as SecretState;
    if (s?.version !== 1 || s.sessionId !== sessionId || s.secretsRead !== true || !Array.isArray(s.sources)) throw new Error("the record is damaged");
    return { read: true, sources: s.sources.filter((x) => x && typeof x.tool === "string") };
  } catch (e) {
    if ((e as NodeJS.ErrnoException).code === "ENOENT") return { read: false };
    return { read: true, sources: [], problem: "the secret-read record could not be read or is damaged" };
  }
}

export async function addSecretMark(dir: string, sessionId: string, source: SecretSource): Promise<void> {
  ensurePrivateDir(dir);
  const path = secretFile(dir, sessionId);
  await withFileLock(`${path}.lock`, () => {
    let sources: SecretSource[] = [];
    try {
      const old = JSON.parse(readFileSync(path, "utf8")) as SecretState;
      if (old?.sessionId === sessionId && Array.isArray(old.sources)) sources = old.sources;
    } catch { /* missing or damaged: start again */ }
    const state: SecretState = { version: 1, sessionId, secretsRead: true, sources: [...sources, source].slice(-MAX_SOURCES) };
    writeFileAtomic(path, `${JSON.stringify(state, null, 2)}\n`);
  });
}

async function clearSecretMark(dir: string, sessionId: string): Promise<boolean> {
  const path = secretFile(dir, sessionId);
  if (!existsSync(dir)) return false;
  return withFileLock(`${path}.lock`, () => {
    try { unlinkSync(path); return true; } catch (e) { if ((e as NodeJS.ErrnoException).code === "ENOENT") return false; throw e; }
  });
}

function listSecretMarks(dir: string): { sessionId: string; sources: SecretSource[] }[] {
  if (!existsSync(dir)) return [];
  const out: { sessionId: string; sources: SecretSource[] }[] = [];
  for (const f of readdirSync(dir).filter((n) => SECRET_RECORD.test(n)).sort()) {
    try {
      const s = JSON.parse(readFileSync(join(dir, f), "utf8")) as SecretState;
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

/** Codex, Copilot and Antigravity hook settings: removing taintwall from them switches it off. */
export const AGENT_SETTINGS = /\.gemini[\\/]+config[\\/]+(hooks\.json|plugins[\\/])|\.agents[\\/]+(hooks\.json|plugins[\\/])|\.codex[\\/]+(hooks\.json|config\.toml)|\.github[\\/]+hooks[\\/]|\.copilot[\\/]+(hooks|settings\.json|config\.json)|\.github[\\/]+copilot[\\/]+settings\.json/;

/** Fixed warnings when a call touches taintwall's own records or an agent's hook settings. */
function selfWarnings(input: unknown, stateDir: string, dir: string): string[] {
  const text = headTail(toText(input ?? ""), 50_000);
  const out: string[] = [];
  if (/taintwall[\s\S]{0,200}--clear/.test(text)) out.push("This call clears taintwall's taint record. Allow it only if you asked for that yourself.");
  else if ([resolve(stateDir), resolve(dir), ".taintwall", MARKER, "claude-code.json", join(dir, "codex.json"), join(dir, "copilot.json"), join(dir, "antigravity.json")].some((s) => text.includes(s))) out.push("This call touches taintwall's own records or config. Allow it only if you asked for that yourself.");
  if (/\.claude[\\/]+settings(\.local)?\.json|\.claude\.json/.test(text)) out.push("This call touches Claude Code settings, which could remove this hook.");
  if (AGENT_SETTINGS.test(text)) out.push("This call touches a coding agent's hook settings (Codex, Copilot or Antigravity), which could remove this hook.");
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

// ---------- secrets ----------

const READ_TOOLS = new Set(["Read", "NotebookRead"]);
const WRITE_TOOLS = new Set(["Write", "Edit", "MultiEdit", "NotebookEdit"]);

export interface SecretCheck {
  decision: "ask" | "deny";
  /** For the person (and, in a -p run or on deny, Claude): file names, variable names and kinds only. */
  reason: string;
  /** For the audit log. */
  audit: string;
}

const secretPathOpts = (cfg: ClaudeCodeHookConfig, cwd?: string): SecretPathOptions => ({ extra: cfg.secretPaths, allow: cfg.allowSecretPaths, ...(cwd ? { cwd } : {}) });
const safeName = (s: string) => s.replace(/[^A-Za-z0-9_.-]/g, "").slice(0, 60);
const listOf = (xs: string[], n = 3) => xs.slice(0, n).join(", ") + (xs.length > n ? ` and ${xs.length - n} more` : "");

/** The secret files a Read, NotebookRead or Grep call opens. */
function secretPathsRead(tool: string, ti: Record<string, unknown>, cfg: ClaudeCodeHookConfig, cwd?: string): string[] {
  const o = secretPathOpts(cfg);
  // A link to a secret file counts as the file.
  const real = (p: string): string => { try { return realpathSync(isAbsolute(p) || !cwd ? p : resolve(cwd, p)); } catch { return p; } };
  const secret = (p: unknown): p is string => typeof p === "string" && (isSecretPath(p, o) || isSecretPath(real(p), o));
  if (READ_TOOLS.has(tool)) {
    const p = ti.file_path ?? ti.notebook_path;
    return secret(p) ? [p] : [];
  }
  if (tool === "Grep") return [ti.path, ti.glob].filter(secret);
  // MCP tools (a filesystem server's read_file and the like): string fields named like a path.
  if (tool.startsWith("mcp__")) {
    const out: string[] = [];
    for (const [k, v] of Object.entries(ti)) {
      if (!/^(path|paths|file|files|file_?path|filename|uri|source|target)$/i.test(k)) continue;
      for (const x of Array.isArray(v) ? v : [v]) if (secret(x)) out.push(x);
    }
    return out.slice(0, 5);
  }
  return [];
}

/** Commands that can send data out, on top of the commands that read the network: pushes, publishes, raw sockets,
 *  mail. */
export const SEND_PATTERNS: string[] = [
  String.raw`\bgit\s+(push|send-email|request-pull)\b`,
  String.raw`\b(npm|pnpm|yarn|bun)\s+publish\b`,
  String.raw`\b(docker|podman)\s+push\b`,
  String.raw`\b(cargo|twine|gem|poetry)\s+(publish|upload|push)\b`,
  String.raw`/dev/(tcp|udp)/`,
  String.raw`\b(mail|mailx|sendmail|mutt)\b`,
  String.raw`\bopenssl\s+s_client\b`,
  String.raw`\bgh\b`,
];

/** True when a call can send data off this machine: a network command in Bash, a web fetch or search, an MCP tool
 *  that is not in trustedTools. */
function canSendOut(tool: string, ti: Record<string, unknown>, cfg: ClaudeCodeHookConfig): boolean {
  if (tool === "WebFetch" || tool === "WebSearch") return true;
  if (tool.startsWith("mcp__")) return !anyMatch(cfg.trustedTools, tool);
  if (tool === "Bash" || tool === "PowerShell") {
    if (typeof ti.command !== "string") return true;
    const cmd = ti.command.slice(0, 1_000_000);
    return [...cfg.taintBashPatterns, ...SEND_PATTERNS].some((p) => new RegExp(p, "i").test(cmd));
  }
  return false;
}

/** The part of a write call that ends up in the file (not Edit's old_string, which is being removed). */
function writtenText(tool: string, ti: Record<string, unknown>): unknown {
  if (!WRITE_TOOLS.has(tool)) return ti;
  const edits = Array.isArray(ti.edits) ? (ti.edits as Record<string, unknown>[]).map((e) => e?.new_string) : [];
  return [ti.content, ti.new_string, ti.new_source, ...edits].filter((x) => x !== undefined);
}

const OUT_DENY = "taintwall blocked this call: it would send a secret out or put one in a file, and secretsOut is set to deny. Tell the user which secret and why. Do not try to do it another way.";
const READ_DENY = "taintwall blocked this call: reading secrets is switched off (secretReads is deny). Tell the user. Do not try to read it another way.";

/** What the secret guard says about a PreToolUse call, or null. A deny beats an ask. */
export interface SecretContext { projectDir?: string; cwd?: string; env?: NodeJS.ProcessEnv }

/** The folders whose .env files hold the values to look for: the project folder, the working folder, and the nearest
 *  folder above the working folder that has .git (the repository root). */
export function envDirs(c: SecretContext): { projectDir?: string; moreDirs: string[] } {
  const more: string[] = [];
  if (c.cwd && isAbsolute(c.cwd)) {
    more.push(c.cwd);
    let d = c.cwd;
    for (let i = 0; i < 30; i++) {
      if (existsSync(join(d, ".git"))) { more.push(d); break; }
      const up = dirname(d);
      if (up === d) break;
      d = up;
    }
  }
  return { ...(c.projectDir ? { projectDir: c.projectDir } : {}), moreDirs: more };
}

export function secretCheck(tool: string, toolInput: unknown, cfg: ClaudeCodeHookConfig, mark: SecretView | null, ctx: SecretContext = {}): SecretCheck | null {
  const ti = (toolInput && typeof toolInput === "object" ? toolInput : {}) as Record<string, unknown>;
  const o = secretPathOpts(cfg);
  const reads: string[] = [], readAudit: string[] = [];
  const outs: string[] = [], outAudit: string[] = [];

  // 1. Reading a secret file, or printing secrets in a shell.
  const files = secretPathsRead(tool, ti, cfg, ctx.cwd);
  let shell = (tool === "Bash" || tool === "PowerShell") ? commandSecretUse(ti.command, secretPathOpts(cfg, ctx.cwd)) : null;
  if (shell && !usesSecrets(shell)) shell = null;
  // The network test runs on the command with the secret paths blanked out: "~/.aws/credentials" names a file, it is
  // not the aws command.
  const withoutSecretPaths = shell ? shell.files.reduce((c, f) => c.split(f).join(" "), String(ti.command)) : "";
  const shellSends = shell !== null && canSendOut(tool, { command: withoutSecretPaths }, cfg);
  if (files.length) {
    reads.push(`Claude wants to read ${listOf(files.map(secretFileLabel))}, which holds secrets.`);
    readAudit.push(`reads secret file ${listOf(files.map((f) => f.slice(0, 200)))}`);
  }
  if (shell) {
    const what = [...shell.files.map(secretFileLabel), ...shell.vars.map((v) => `$${safeName(v)}`), ...(shell.dumpsEnv ? ["every environment variable"] : [])];
    // A command that uses secrets is always a read; one that can also reach the network is a send as well, so
    // either setting can stop it and a deny from either wins.
    if (shellSends) {
      outs.push(`This ${safeTool(tool)} command uses ${listOf(what)} and can reach the network, so the secret may leave your computer.`);
      outAudit.push(`network command uses ${listOf(what)}`);
      readAudit.push(`command reads ${listOf(what)}`);
      if (cfg.secretsOut === "off") reads.push(`This ${safeTool(tool)} command reads ${listOf(what)}, so Claude would see secrets.`);
    } else {
      reads.push(`This ${safeTool(tool)} command reads ${listOf(what)}, so Claude would see secrets.`);
      readAudit.push(`command reads ${listOf(what)}`);
    }
  }

  // 2. A secret value or secret shape in what the call sends or writes. Writing to a secret file (.env) is its job.
  const writesSecretFile = WRITE_TOOLS.has(tool) && isSecretPath(ti.file_path ?? ti.notebook_path, o);
  if (cfg.secretsOut !== "off" && anyMatch(cfg.secretScanTools, tool) && !writesSecretFile) {
    const found = findSecrets(stringsOf(writtenText(tool, ti)), loadSecretValues({ ...envDirs(ctx), ...(ctx.env ? { env: ctx.env } : {}), paths: o }));
    if (found.what.length) {
      const where = WRITE_TOOLS.has(tool) ? "would write it into a file, where it could be committed or shared" : "could send it off your computer";
      outs.push(`This ${safeTool(tool)} call contains ${listOf(found.what)}, and ${where}.`);
      outAudit.push(`input contains ${listOf(found.what, 6)}`);
    }
  }

  // 3. A session that has read secrets, about to make a call that can send data out.
  if (cfg.secretsOut !== "off" && cfg.askAfterSecretRead && mark?.read && !outs.length && canSendOut(tool, ti, cfg)) {
    const from = [...new Set(mark.sources.map((s) => s.detail.replace(/[^A-Za-z0-9_.$ ,-]/g, "").slice(0, 80) || safeTool(s.tool)))];
    outs.push(`This session has read secrets${from.length ? ` (from ${listOf(from)})` : ""}${mark.problem ? " (or taintwall could not read its record)" : ""}, and this ${safeTool(tool)} call can send data off your computer.`);
    outAudit.push(`session read secrets${mark.problem ? ` (${mark.problem})` : ""}; call can send data out`);
  }

  const readMode = cfg.secretReads;
  const outMode = cfg.secretsOut;
  if (outs.length && outMode === "deny") return { decision: "deny", reason: OUT_DENY, audit: `secret out (deny): ${outAudit.join("; ")}` };
  if (readAudit.length && readMode === "deny") return { decision: "deny", reason: READ_DENY, audit: `secret read (deny): ${readAudit.join("; ")}` };
  const parts: string[] = [];
  const audits: string[] = [];
  if (outs.length && outMode === "ask") { parts.push(...outs); audits.push(`secret out: ${outAudit.join("; ")}`); }
  if (reads.length && readMode === "ask") { parts.push(...reads); audits.push(`secret read: ${readAudit.join("; ")}`); }
  if (!parts.length) return null;
  return {
    decision: "ask",
    reason: show(`taintwall: ${parts.join(" ")} Allow it only if you meant this. (Settings: secretReads, secretsOut.)`, 1200),
    audit: audits.join("; "),
  };
}

/** Why a finished call means the session has read secrets, or null. */
export function secretReadSource(tool: string, toolInput: unknown, toolResponse: unknown, cfg: ClaudeCodeHookConfig, ctx: SecretContext = {}): string | null {
  const ti = (toolInput && typeof toolInput === "object" ? toolInput : {}) as Record<string, unknown>;
  const files = secretPathsRead(tool, ti, cfg, ctx.cwd);
  if (files.length) return listOf(files.map(secretFileLabel));
  if (tool === "Bash" || tool === "PowerShell") {
    const u = commandSecretUse(ti.command, secretPathOpts(cfg, ctx.cwd));
    if (usesSecrets(u)) return listOf([...u.files.map(secretFileLabel), ...u.vars.map((v) => `$${safeName(v)}`), ...(u.dumpsEnv ? ["the environment"] : [])]);
  }
  if (toolResponse === undefined || toolResponse === null) return null;
  // Text Claude read: known values and private keys only. Docs and examples are full of JWTs and user:pass@host URLs.
  const found = findSecrets(stringsOf(toolResponse), loadSecretValues({ ...envDirs(ctx), ...(ctx.env ? { env: ctx.env } : {}), paths: secretPathOpts(cfg) }), { shapes: "keys" });
  const real = found.what.filter((w) => !w.startsWith("an input too long"));
  return real.length ? `a ${safeTool(tool)} result holding ${listOf(real)}` : null;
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
    const ctx: SecretContext = { ...(o.projectDir ? { projectDir: o.projectDir } : {}), ...(typeof input.cwd === "string" ? { cwd: input.cwd } : {}), ...(o.env ? { env: o.env } : {}) };
    const mark = cfg.secretsOut === "off" || !cfg.askAfterSecretRead ? null : sessionId ? readSecretMark(stateDir, sessionId) : { read: true as const, sources: [], problem: "no session id" };
    const sec = secretCheck(tool, input.tool_input, cfg, mark, ctx);
    if (sec?.decision === "deny") {
      const err = await audit(stateDir, auditEvent(sessionId, tool, "blocked", sec.audit), now);
      return { code: 0, stdout: decision("deny", sec.reason), ...(err ? { stderr: err } : {}) };
    }
    const secretOnly = async (): Promise<HookResult> => sec ? askWith(sec.reason, sec.audit) : { code: 0 };
    const url = (input.tool_input as { url?: unknown } | undefined)?.url;
    const hard = cfg.hardBlocks.find((b) => toolMatches(b.tool, tool));
    const risky = anyMatch(cfg.riskyTools, tool);
    const fetchData = cfg.askOnDataUrls && tool === "WebFetch" && urlCarriesData(url);
    if (!hard && !risky && !fetchData) return secretOnly();
    if (!sessionId) return askWith(fixedFail("this tool call had no session id"));
    let view = readTaint(stateDir, sessionId);
    if (markerExists(stateDir, o.env)) view = { tainted: true, sources: view.tainted ? view.sources : [], problem: "an earlier taint record could not be written" };
    if (!view.tainted) return secretOnly();   // otherwise defer to the person's normal settings

    const inputText = headTail(stableStringify(input.tool_input ?? null), 20_000);
    const block = cfg.hardBlocks.find((b) => toolMatches(b.tool, tool) && (b.inputMatches === undefined || new RegExp(b.inputMatches).test(inputText)));
    const detail = `${view.problem ? `${view.problem}; ` : ""}sources: ${view.sources.slice(-3).map(sourceLine).join("; ") || "(none recorded)"}`;
    if (block) {
      const err = await audit(stateDir, auditEvent(sessionId, tool, "blocked", `hard block ${block.tool}; ${detail}`), now);
      return { code: 0, stdout: decision("deny", DENY_REASON), ...(err ? { stderr: err } : {}) };
    }
    if (!risky && !fetchData) return secretOnly();
    const extra: string[] = [];
    if (sec) extra.push(sec.reason.replace(/^taintwall: /, "Also: "));
    if (!risky && fetchData) {
      const host = hostOf(url);
      extra.push(`This fetch${host ? ` to ${host}` : ""} may carry data in its URL, which could send what Claude read to someone else.`);
    }
    extra.push(...selfWarnings(input.tool_input, stateDir, o.dir));
    return askWith(askReason(tool, view, extra), `ask; ${detail}${sec ? `; ${sec.audit}` : ""}`);
  }

  async function post(): Promise<HookResult> {
    const failClosed = (why: string): HookResult => {
      const marked = writeMarker(stateDir, why, now, o.env);
      return marked
        ? { code: 1, stderr: `taintwall: ${why}; every session now counts as tainted until taintwall hook claude-code --clear-all` }
        : { code: 2, stderr: "taintwall: taint could not be recorded anywhere. Stop and check the taintwall folder before continuing." };
    };
    if (!sessionId) return failClosed("hook input had no session id, so taint was not recorded per session");
    let secretNote: string | undefined;
    if (!damaged && input && !o.configError && cfg.secretsOut !== "off" && cfg.askAfterSecretRead && event === "PostToolUse") {
      const ctx: SecretContext = { ...(o.projectDir ? { projectDir: o.projectDir } : {}), ...(typeof input.cwd === "string" ? { cwd: input.cwd } : {}), ...(o.env ? { env: o.env } : {}) };
      const why = secretReadSource(tool, input.tool_input, input.tool_response, cfg, ctx);
      if (why) {
        try {
          await addSecretMark(stateDir, sessionId, { tool, detail: show(why, 120), at: now });
          secretNote = (await audit(stateDir, auditEvent(sessionId, tool, "tainted", `session read secrets: ${why}`), now)) ?? undefined;
        } catch (e) {
          return failClosed(`could not record that a session read secrets (${show((e as Error).message, 200)})`);
        }
      }
    }
    const withNote = (r: HookResult): HookResult => secretNote ? { ...r, stderr: [r.stderr, secretNote].filter(Boolean).join("\n") } : r;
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
    if (!source) return withNote({ code: 0 });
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
    return withNote({ code: 0, ...(err ? { stderr: err } : {}) });
  }
}

// ---------- the command ----------

export const HOOK_HELP = `taintwall hook claude-code | codex | copilot | antigravity: guard a coding agent's own tools with taint
and the secret guard.

  taintwall hook claude-code [--config file] [--dir folder]   Run as a Claude Code hook (reads JSON on stdin)
  taintwall hook codex [--config file] [--dir folder]         Run as a Codex CLI hook
  taintwall hook copilot --event pre|post|failure [...]       Run as a Copilot CLI hook
  taintwall hook antigravity [--config file] [--dir folder]   Run as an Antigravity CLI hook
  taintwall hook codex --pending | --approve <code>           See and let through calls Codex was blocked on
  taintwall hook claude-code --status [--config file] [--dir folder]
  taintwall hook claude-code --clear <session_id> [--config file] [--dir folder]
  taintwall hook claude-code --clear-all [--config file] [--dir folder]

Add it as a PostToolUse, PostToolUseFailure and PreToolUse hook in Claude Code's settings.json (you paste the snippet
yourself; see the docs). After a tool that reads outside text (WebFetch, WebSearch, MCP tools, network commands in
Bash), risky tools (Bash, Write, Edit, NotebookEdit, ...) get Claude Code's permission prompt. The hook itself never
approves anything; only you can, in the prompt or (Codex) with --approve in your own terminal. --status, --clear and
--clear-all work for every target.

Secret guard (on by default): reading a secret file (.env, SSH keys, cloud credentials) asks first; a call that would
send a secret out or write one into a file asks first; and once a session has read secrets, calls that can reach the
network ask first. Set "secretReads" (ask, allow, deny) and "secretsOut" (ask, deny, off) in the config.

Options:
  --config <file>   Config file. Default <dir>/claude-code.json if it exists.
  --dir <folder>    taintwall folder. Default $TAINTWALL_DIR or ~/.taintwall. Taint records go in <dir>/claude-code.
  --status          List tainted sessions and sessions that have read secrets, and say if a taint-write-failed
                    marker makes every session tainted.
  --clear <id>      Forget one session's taint and secret-read record.
  --clear-all       Forget every session's taint and secret-read records and remove taint-write-failed markers.
  --pending         Codex only: list held calls (redacted) with their codes. Codex hooks cannot ask, so a call that
                    needs your OK is blocked and held; the code is shown only here, never to Codex.
  --approve <code>  Codex only: let that held call through, once, within 10 minutes. Run it in your own terminal,
                    then tell Codex to try again.
  --event <e>       Copilot only: pre, post or failure, for the hook entry that runs it (camelCase payloads name
                    no event).

Codex CLI: taintwall hook codex, as a PreToolUse and PostToolUse hook in ~/.codex/hooks.json. State and config:
<dir>/codex and <dir>/codex.json. Copilot CLI: taintwall hook copilot, as preToolUse and postToolUse hooks in
.github/hooks/*.json or ~/.copilot/hooks/. State and config: <dir>/copilot and <dir>/copilot.json. Antigravity
CLI: taintwall hook antigravity, as PreToolUse and PostToolUse hooks in ~/.gemini/config/hooks.json or a project's
.agents/hooks.json. State and config: <dir>/antigravity and <dir>/antigravity.json.

Docs: https://github.com/avinashgaurav/taintwall/blob/main/docs/claude-code-hook.md
      https://github.com/avinashgaurav/taintwall/blob/main/docs/agent-hooks.md`;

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

/** Antigravity lets a call through when its hook exits non-zero or prints no valid decision, so a hook call (not
 *  --status, --clear, --clear-all or --help) always ends in exit 0 with a JSON decision, even on a bad flag or a crash. */
export const AG_HOOK_ERROR = "taintwall could not run its Antigravity hook (a bad option in hooks.json, or an internal error), so it stopped this call. Tell the user to run taintwall hook antigravity in a terminal to see the error. Do not try another way.";
export const isAntigravityHookCall = (argv: string[]) =>
  argv[0] === "antigravity" && !argv.some((a) => ["--status", "--clear", "--clear-all", "-h", "--help"].includes(a));

export async function runHookCli(argv: string[], io: HookCliIo, env: NodeJS.ProcessEnv = process.env): Promise<number> {
  if (!isAntigravityHookCall(argv)) return runHookCliOnce(argv, io, env);
  let wrote = false;
  const guarded: HookCliIo = { ...io, raw: (t) => { wrote = true; io.raw(t); } };
  try {
    const code = await runHookCliOnce(argv, guarded, env);
    if (code === 0 && wrote) return 0;
    if (!wrote) io.raw(`${JSON.stringify({ decision: "deny", reason: AG_HOOK_ERROR })}\n`);
    return 0;
  } catch (e) {
    io.err(`taintwall hook antigravity: ${show((e as Error)?.message ?? String(e), 300)}`);
    if (!wrote) io.raw(`${JSON.stringify({ decision: "deny", reason: AG_HOOK_ERROR })}\n`);
    return 0;
  }
}

async function runHookCliOnce(argv: string[], io: HookCliIo, env: NodeJS.ProcessEnv = process.env): Promise<number> {
  const [target, ...rest] = argv;
  if (target === "-h" || target === "--help" || target === undefined) { (target ? io.out : io.err)(HOOK_HELP); return target ? 0 : 2; }
  if (target !== "claude-code" && target !== "codex" && target !== "copilot" && target !== "antigravity") { io.err(`taintwall hook: unknown target "${target}". Use claude-code, codex, copilot or antigravity.\n\n${HOOK_HELP}`); return 2; }
  let configPath: string | undefined, dirArg: string | undefined, clear: string | undefined, status = false, clearAll = false, approve: string | undefined, pending = false, event: "pre" | "post" | "failure" | undefined;
  for (let i = 0; i < rest.length; i++) {
    const a = rest[i]!;
    const value = () => { const v = rest[++i]; if (v === undefined || v.startsWith("--")) throw new Error(`${a} needs a value`); return v; };
    try {
      if (a === "--config") configPath = value();
      else if (a === "--dir") dirArg = value();
      else if (a === "--clear") clear = value();
      else if (a === "--clear-all") clearAll = true;
      else if (a === "--status") status = true;
      else if (a === "--approve" && target === "codex") approve = value();
      else if (a === "--pending" && target === "codex") pending = true;
      else if (a === "--event" && target === "copilot") {
        const v = value();
        if (v !== "pre" && v !== "post" && v !== "failure") throw new Error(`--event must be pre, post or failure`);
        event = v;
      }
      else if (a === "-h" || a === "--help") { io.out(HOOK_HELP); return 0; }
      else { io.err(`taintwall hook ${target}: unknown option ${a}`); return 2; }
    } catch (e) { io.err(`taintwall hook ${target}: ${(e as Error).message}`); return 2; }
  }
  const cwd = process.cwd();
  const dir = dirArg ? resolve(cwd, dirArg) : env.TAINTWALL_DIR ? resolve(cwd, env.TAINTWALL_DIR) : join(homedir(), ".taintwall");
  const file = configPath ? resolve(cwd, configPath) : join(dir, `${target}.json`);
  let config: ClaudeCodeHookConfig | null = null;
  let configError: string | undefined;
  if (configPath || existsSync(file)) {
    try { config = parseConfig(JSON.parse(readFileSync(file, "utf8")), resolve(file, "..")); }
    catch (e) { configError = `${file}: ${(e as Error).message}`; }
  }
  const stateDir = config?.stateDir ?? join(dir, target);
  const agent = target === "claude-code" ? null : target;

  if (pending) {
    if (configError) { io.err(`taintwall hook codex: ${configError}`); return 2; }
    const { pendingHolds } = await import("./agent-hooks.js");
    const holds = await pendingHolds(stateDir);
    if (!holds.length) { io.out(`No held Codex calls in ${show(stateDir, 200)}. (Holds last 10 minutes. If Codex runs with another TAINTWALL_DIR, pass --dir.)`); return 0; }
    io.out("Held Codex calls (check each one before you approve it):");
    for (const h of holds) {
      io.out("");
      io.out(`  ${h.approved ? "[approved, waiting for Codex to retry]" : `code ${h.code}`}  (${h.ageSeconds}s ago)`);
      for (const line of h.summary.split("\n")) io.out(`    ${line}`);
    }
    io.out("");
    io.out("To let one through once: taintwall hook codex --approve <code>, then tell Codex to try again. Running");
    io.out("--pending again makes new codes.");
    return 0;
  }

  if (approve !== undefined) {
    if (configError) { io.err(`taintwall hook codex: ${configError}`); return 2; }
    const { approveCode } = await import("./agent-hooks.js");
    const summary = await approveCode(stateDir, approve);
    if (summary === null) { io.err(`taintwall hook codex: no held call with code ${show(approve, 20)} in ${show(stateDir, 200)} (holds last 10 minutes; see --pending, and pass --dir if Codex uses another TAINTWALL_DIR).`); return 1; }
    await audit(stateDir, auditEvent("(codex)", "taintwall.approve", "approved", `held call approved from the command line: ${summary}`), Date.now());
    io.out(`Approved: ${summary}`);
    io.out("Tell Codex to try the call again; that exact call goes through once, within 10 minutes.");
    return 0;
  }

  if (status || clear !== undefined || clearAll) {
    if (configError) { io.err(`taintwall hook ${target}: ${configError}`); return 2; }
    try {
      if (clearAll) {
        if (existsSync(stateDir)) {
          ensurePrivateDir(stateDir);
          for (const f of readdirSync(stateDir).filter((n) => /^[0-9a-f]{40}\.json$/.test(n) || SECRET_RECORD.test(n))) unlinkSync(join(stateDir, f));
        }
        for (const m of markerPaths(stateDir, env)) { try { unlinkSync(m); } catch (e) { if (!["ENOENT", "ENOTDIR"].includes((e as NodeJS.ErrnoException).code ?? "")) throw e; } }
        if (existsSync(stateDir)) await audit(stateDir, auditEvent("(all sessions)", "taintwall.clear", "approved", "all taint and markers cleared from the command line"), Date.now());
        io.out("Cleared taint and secret-read records for every session and removed any taint-write-failed markers.");
        return 0;
      }
      if (clear !== undefined) {
        const had = await clearTaint(stateDir, clear);
        const hadSecrets = await clearSecretMark(stateDir, clear);
        if (had || hadSecrets) await audit(stateDir, auditEvent(clear, "taintwall.clear", "approved", "taint and secret-read record cleared from the command line"), Date.now());
        io.out(had || hadSecrets ? `Cleared ${[had ? "taint" : "", hadSecrets ? "the secret-read record" : ""].filter(Boolean).join(" and ")} for session ${show(clear, 200)}.` : `Session ${show(clear, 200)} was not tainted and had not read secrets.`);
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
      const secretSessions = listSecretMarks(stateDir);
      for (const s of secretSessions) {
        io.out(`${show(s.sessionId, 200)} has read secrets:`);
        for (const src of s.sources.slice(-5)) io.out(`  ${show(`${src.tool} ${src.detail}`, 300)}`);
      }
      if (!all.length && !markers.length) { if (!secretSessions.length) io.out(`No tainted ${target === "claude-code" ? "Claude Code" : { codex: "Codex", copilot: "Copilot", antigravity: "Antigravity" }[target]} sessions.`); return 0; }
      for (const s of all) {
        io.out(`${show(s.sessionId, 200)}`);
        const newest = s.sources.slice(-5);
        const top = s.sources.reduce<TaintSource | null>((a, b) => (!a || (Number(b.score) || 0) > (Number(a.score) || 0) ? b : a), null);
        if (top && !newest.includes(top)) io.out(`  highest score: ${show(sourceLine(top), 400)}`);
        for (const src of newest) io.out(`  ${show(sourceLine(src), 400)}`);
      }
      return 0;
    } catch (e) { io.err(`taintwall hook ${target}: ${show((e as Error).message, 300)}`); return 2; }
  }

  const projectDir = env.CLAUDE_PROJECT_DIR;
  let r: HookResult;
  if (agent) {
    const { runAgentHook } = await import("./agent-hooks.js");
    r = await runAgentHook(await io.stdin(), { agent, dir, config, env, ...(configError ? { configError } : {}), ...(event ? { event } : {}) });
  } else {
    r = await runClaudeCodeHook(await io.stdin(), { dir, config, env, ...(configError ? { configError } : {}), ...(projectDir ? { projectDir } : {}) });
  }
  if (r.stdout) io.raw(`${r.stdout}\n`);
  if (r.stderr) io.err(r.stderr);
  return r.code;
}
