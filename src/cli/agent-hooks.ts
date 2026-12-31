// `taintwall hook codex`, `taintwall hook copilot` and `taintwall hook antigravity`: the Claude Code hook's taint and
// secret guard for OpenAI Codex CLI, GitHub Copilot CLI and Google Antigravity CLI. Each agent's hook input is turned into the Claude Code shape, run through the same
// checks, and the answer is written back in the agent's own shape.
//
//   Codex CLI: same JSON as Claude Code (session_id, tool_name, tool_input, tool_response). Its hooks cannot ask the
//   person ("ask" is parsed but not supported, and the tool runs), so a call that needs an OK is denied and held. The
//   model is told only to ask the user to run `taintwall hook codex --pending` in their own terminal, which shows each
//   held call in full and makes a fresh code for it; hold files keep only a hash of the code. An approval is tied to
//   the exact raw call (session, tool, input, folder), signed, and used once within 10 minutes. Codex calls that
//   plainly reach taintwall (its approve, pending or clear commands, its folder) are denied: a speed bump against a
//   model that can run any command as you, not a wall (see the same-user limit below).
//
//   Copilot CLI: camelCase events (preToolUse: sessionId, toolName, toolArgs; postToolUse: toolResult) or the
//   PascalCase events (Claude-style fields and tool names). A camelCase payload names no event, so each hook entry
//   passes `--event pre|post|failure`. Copilot's tool names are mapped to Claude Code's; an unknown tool counts as an
//   MCP-style tool that needs an OK once the session is tainted. The answer carries Copilot's top-level
//   permissionDecision and Claude's hookSpecificOutput.
//
//   Antigravity CLI: camelCase input (conversationId, hookEventName, toolCall {name, args}, result, error). Tool names
//   are mapped to Claude Code's (both sets its docs use); MCP tools (call_mcp_tool with ServerName and ToolName, or
//   eager mcp_<server>_<tool>) become mcp__<server>__<tool>; an unknown tool is checked as a shell command. The answer
//   is {"decision": "force_ask" | "deny" | "allow", "reason"}: force_ask because plain "ask" is skipped after "Always
//   Allow". Antigravity ignores a hook that fails or prints no valid decision, so this hook always exits 0 with JSON.
//
// Same-user limit: a model that can run any shell command as you can, with enough effort, reach anything you can,
// including this hook's files and settings. The checks here make that hard and visible; a sandbox (Codex's default
// workspace-write sandbox keeps writes inside the project) is what makes it impossible.
import { createHmac, randomInt } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, unlinkSync } from "node:fs";
import { basename, join, resolve } from "node:path";
import { redactText } from "../redact.js";
import { isSecretPath, stringsOf } from "../secrets.js";
import { ensurePrivateDir, loadOrCreateKey, withFileLock, writeFileAtomic } from "../stores/file.js";
import { safeEqual, sha256Hex, stableStringify } from "../util.js";
import { cleanForDisplay, cleanMultiline } from "../mcp/display.js";
import { DEFAULT_CONFIG, runClaudeCodeHook, type ClaudeCodeHookConfig, type HookInput, type HookResult } from "./claude-code-hook.js";

export type AgentName = "codex" | "copilot" | "antigravity";
export type CopilotEvent = "pre" | "post" | "failure";
export const AGENT_LABEL: Record<AgentName, { long: string; short: string }> = {
  codex: { long: "Codex CLI", short: "Codex" },
  copilot: { long: "Copilot CLI", short: "Copilot" },
  antigravity: { long: "Antigravity CLI", short: "Antigravity" },
};

const obj = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? v as Record<string, unknown> : {});
const show = (s: string, max = 300) => cleanForDisplay(redactText(String(s ?? "")).text, max);

// ---------- shell commands and patches ----------

const SHELLS = new Set(["bash", "sh", "zsh", "dash", "ksh", "fish", "pwsh", "powershell", "cmd", "cmd.exe"]);

/** A shell command given as an argument list as one string. ["bash", "-lc", "cat .env"] gives "cat .env"; any
 *  other list is joined whole (["git", "-c", "x=y", "push"] stays "git -c x=y push"). */
export function commandText(c: unknown): unknown {
  if (!Array.isArray(c)) return c;
  const parts = c.map(String);
  if (parts.length >= 3 && SHELLS.has(basename(parts[0]!).toLowerCase()) && /^-[a-z]*c$|^\/c$|^-Command$/i.test(parts[1]!)) return parts.slice(2).join(" ");
  return parts.join(" ");
}

export interface PatchFile { op: "add" | "update" | "delete" | "move"; path: string; added: string }

/** Every file a patch adds, changes, deletes or moves to, with the lines it adds to each. */
export function parsePatch(text: string): PatchFile[] {
  const files: PatchFile[] = [];
  let cur: PatchFile | null = null;
  for (const line of text.split(/\r?\n/)) {
    const h = line.match(/^\*\*\* (Add|Update|Delete) File: (.+)$/);
    const mv = line.match(/^\*\*\* Move to: (.+)$/);
    if (h) {
      cur = { op: h[1]!.toLowerCase() as PatchFile["op"], path: h[2]!.trim(), added: "" };
      files.push(cur);
    } else if (mv) {
      cur = { op: "move", path: mv[1]!.trim(), added: "" };
      files.push(cur);
    } else if (cur && line.startsWith("+")) {   // Codex patches have no "+++" headers, so every "+" line is content
      cur.added += `${line.slice(1)}\n`;
    }
  }
  return files;
}

/** The patch text in an apply_patch input: the first string holding "*** Begin Patch", else every string in it. */
export function patchText(input: unknown): string {
  for (const v of Object.values(obj(input))) {
    const s = Array.isArray(v) ? v.map(String).join("\n") : typeof v === "string" ? v : "";
    if (s.includes("*** Begin Patch")) return s;
  }
  return typeof input === "string" ? input : stringsOf(input);
}

/** One Write check per file in a patch; a patch with no file headers is one Write of the whole text. */
export function patchWrites(input: unknown): { file_path?: string; content: string }[] {
  const text = patchText(input);
  const files = parsePatch(text);
  if (!files.length) return [{ content: text }];
  return files.map((f) => ({ file_path: f.path, content: f.added }));
}

// ---------- input ----------

const CODEX_SHELLS = new Set(["Bash", "exec_command", "shell", "local_shell", "shell_command", "unified_exec", "container.exec", "write_stdin"]);
/** Codex tools that cannot run commands or write files. Any other unknown tool is checked as a shell command. */
const CODEX_SAFE = new Set(["update_plan", "view_image", "web_search", "WebSearch", "request_user_input"]);

const COPILOT_EVENTS: Record<string, string> = {
  preToolUse: "PreToolUse", postToolUse: "PostToolUse", postToolUseFailure: "PostToolUseFailure",
  PreToolUse: "PreToolUse", PostToolUse: "PostToolUse", PostToolUseFailure: "PostToolUseFailure",
};
const COPILOT_FLAG: Record<CopilotEvent, string> = { pre: "PreToolUse", post: "PostToolUse", failure: "PostToolUseFailure" };
const COPILOT_TOOLS: Record<string, string> = {
  bash: "Bash", shell: "Bash", write_bash: "Bash", read_bash: "Bash", powershell: "PowerShell", view: "Read",
  create: "Write", edit: "Edit", str_replace_editor: "Edit", grep: "Grep", rg: "Grep", glob: "Glob",
  web_fetch: "WebFetch", web_search: "WebSearch", task: "Agent", update_todo: "TodoWrite", ask_user: "AskUserQuestion",
};
/** Claude Code tool names Copilot's PascalCase events already use. */
const CLAUDE_TOOLS = new Set(["Bash", "PowerShell", "Read", "Write", "Edit", "MultiEdit", "Grep", "Glob", "WebFetch", "WebSearch", "Agent", "TodoWrite", "AskUserQuestion", "NotebookEdit"]);
const COPILOT_SAFE = new Set(["report_intent", "list_bash", "stop_bash", "think"]);
const COPILOT_ARGS: Record<string, string> = { path: "file_path", file_text: "content", new_str: "new_string", old_str: "old_string" };

/** A JSON string argument object is parsed. Anything that is not an object (or a string that is not JSON) becomes an
 *  empty object, so the hook's own missing-field rules (which fail closed) apply. */
function parseArgs(v: unknown): Record<string, unknown> {
  if (typeof v === "string") { try { return obj(JSON.parse(v)); } catch { return {}; } }
  return obj(v);
}

function renameArgs(o: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(o)) {
    const to = COPILOT_ARGS[k];
    out[to && !(to in o) ? to : k] = x;
  }
  return out;
}

const SHELL_ARGS = (ti: Record<string, unknown>) => ti.command ?? ti.cmd ?? ti.script ?? ti.input;

// Antigravity CLI. Its docs name the built-in tools two ways (hooks page and SDK page), so both sets are mapped.
// Unknown tools are checked as shell commands, so they fail closed.
const AG_TOOLS: Record<string, string> = {
  run_command: "Bash", read_file: "Read", view_file: "Read", view_file_outline: "Read", write_file: "Write", create_file: "Write",
  write_to_file: "Write", edit_file: "Edit", replace_file_content: "Edit", multi_replace_file_content: "Edit",
  read_url_content: "WebFetch", search_web: "WebSearch", grep_search: "Grep", list_dir: "Glob", find_by_name: "Glob",
  invoke_subagent: "Agent", ask_question: "AskUserQuestion",
};
const AG_SAFE = new Set(["send_message", "task_boundary", "notify_user", "manage_task"]);
/** MCP resource tools bring in a server's text, like an MCP tool call. */
const AG_MCP_RESOURCES = new Set(["read_resource", "list_resources"]);
const AG_ARGS: Record<string, string> = {
  AbsolutePath: "file_path", TargetFile: "file_path", FilePath: "file_path", Path: "file_path", path: "file_path",
  CodeContent: "content", Content: "content", TargetContent: "old_string", ReplacementContent: "new_string",
  CommandLine: "command", Url: "url", URL: "url", Query: "query", SearchPath: "path", Pattern: "pattern",
};
function renameAgArgs(o: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(o)) {
    const to = AG_ARGS[k];
    out[to && !(to in o) ? to : k] = x;
  }
  return out;
}
/** A name part for mcp__<server>__<tool>: runs of "_" are collapsed so a part cannot fake the "__" separator. */
const toolPart = (s: unknown) => String(s ?? "").replace(/[^A-Za-z0-9_-]/g, "_").replace(/_{2,}/g, "_");
const AG_PATH_KEYS = ["file_path", "AbsolutePath", "TargetFile", "FilePath", "Path", "path"];
/** Command argument names, compared lowercased and trimmed. */
const AG_CMD_KEYS = new Set(["command", "commandline", "cmd", "script", "input", "commands"]);
const MAX_VARIANTS = 16;
const MAX_LEAVES = 2000;
const MAX_DEPTH = 64;
/** Fields that describe a shell call rather than run anything; left out of the command text when a command is named. */
const AG_PROSE_KEYS = new Set(["toolsummary", "cwd", "waitmsbeforeasync", "bypasssandbox"]);
/** Every string in an argument tree (nested objects and arrays included), each once. `cut` is set when the tree is too
 *  big or deep to read in full, so the caller can ask instead of letting the unread part through. */
function leaves(v: unknown, acc: { out: Set<string>; cut: boolean } = { out: new Set(), cut: false }, depth = 0): { out: Set<string>; cut: boolean } {
  if (acc.out.size >= MAX_LEAVES || depth > MAX_DEPTH) { acc.cut = true; return acc; }
  if (typeof v === "string") { if (v.trim()) acc.out.add(v); }
  else if (Array.isArray(v)) for (const x of v) leaves(x, acc, depth + 1);
  else if (v && typeof v === "object") for (const x of Object.values(v)) leaves(x, acc, depth + 1);
  return acc;
}
const AG_PATH_TOOLS = new Set(["Read", "Write", "Edit", "Grep", "Glob"]);
const WRITE_LIKE = new Set(["Write", "Edit"]);
/** Antigravity args: an object, a JSON string of one, or (fails closed) any other string kept as text to check. */
function agArgs(v: unknown): Record<string, unknown> {
  if (typeof v === "string") {
    try { const o = JSON.parse(v) as unknown; if (o && typeof o === "object" && !Array.isArray(o)) return o as Record<string, unknown>; } catch { /* text */ }
    return v ? { command: v, _raw: v } : {};
  }
  return obj(v);
}

export interface ClaudeShaped {
  /** Claude Code hook inputs to check (several for a patch that touches several files). */
  inputs: string[];
  /** Antigravity: the arguments were too big or deep to check in full, so the call needs the person's OK. */
  unchecked?: boolean;
  /** The event, after mapping ("" if unknown). */
  event: string;
}

/** The agent's hook input in Claude Code's shape. Input that is not a JSON object is passed on as it is, so the
 *  hook's own fail-closed handling applies. */
export function toClaudeInput(agent: AgentName, stdin: string, eventFlag?: CopilotEvent): ClaudeShaped {
  let raw: Record<string, unknown>;
  try {
    const v = JSON.parse(stdin) as unknown;
    if (!v || typeof v !== "object" || Array.isArray(v)) return { inputs: [stdin], event: "" };
    raw = v as Record<string, unknown>;
  } catch { return { inputs: [stdin], event: "" }; }
  const out: Record<string, unknown> = { ...raw };
  let patch: unknown = null;

  if (agent === "copilot") {
    out.session_id = raw.session_id ?? raw.sessionId;
    out.tool_name = raw.tool_name ?? raw.toolName;
    out.tool_input = parseArgs(raw.tool_input ?? raw.toolArgs);
    const result = raw.tool_response ?? raw.tool_result ?? raw.toolResult;
    if (result !== undefined) out.tool_response = obj(result).textResultForLlm ?? result;
    const named = String(raw.hook_event_name ?? raw.hookEventName ?? "");
    // An event name in the payload wins; otherwise the --event flag of the hook entry. Neither: unknown (fails closed).
    out.hook_event_name = named ? (COPILOT_EVENTS[named] ?? "") : eventFlag ? COPILOT_FLAG[eventFlag] : "";
    let tool = typeof out.tool_name === "string" ? out.tool_name : "";
    if (tool === "apply_patch") patch = out.tool_input;
    else if (COPILOT_TOOLS[tool]) tool = COPILOT_TOOLS[tool]!;
    else if (tool && !CLAUDE_TOOLS.has(tool) && !COPILOT_SAFE.has(tool) && !tool.startsWith("mcp__")) tool = `mcp__copilot__${tool.replace(/[^A-Za-z0-9_-]/g, "_")}`;
    out.tool_name = tool;
    out.tool_input = renameArgs(obj(out.tool_input));
    if (tool === "Bash" || tool === "PowerShell") out.tool_input = { ...obj(out.tool_input), command: commandText(SHELL_ARGS(obj(out.tool_input))) };
  } else if (agent === "antigravity") {
    const call = obj(raw.toolCall);
    out.session_id = raw.session_id ?? raw.conversationId;
    out.transcript_path = raw.transcript_path ?? raw.transcriptPath;
    let tool = String(call.name ?? raw.tool_name ?? "");
    const rawArgs = call.args ?? raw.tool_input;
    let args = agArgs(rawArgs);
    if (tool === "call_mcp_tool") {
      // MCP tools go through one built-in tool unless set to load eagerly.
      tool = `mcp__${toolPart(args.ServerName ?? args.serverName) || "antigravity"}__${toolPart(args.ToolName ?? args.toolName)}`;
      args = agArgs(args.Arguments ?? args.arguments);
    } else if (tool.startsWith("mcp_")) tool = `mcp__antigravity__${toolPart(tool.slice(4))}`;   // server_tool: the split is ambiguous
    else if (AG_MCP_RESOURCES.has(tool)) tool = `mcp__${toolPart(args.ServerName ?? args.serverName) || "antigravity"}__${tool}`;
    else if (AG_TOOLS[tool]) tool = AG_TOOLS[tool]!;
    else if (!AG_SAFE.has(tool)) tool = "Bash";   // unknown tools are checked as shell commands (fail closed)
    out.tool_name = tool;
    const ev = String(raw.hookEventName ?? raw.hook_event_name ?? "");
    // error is "" on success; any other error marks a failed call, whose error text is what the model reads.
    const err = raw.error;
    const failed = ev === "PostToolUse" && err !== undefined && err !== null && err !== "";
    out.hook_event_name = failed ? "PostToolUseFailure" : ev === "PreToolUse" || ev === "PostToolUse" ? ev : "";
    if (raw.result !== undefined) out.tool_response = raw.result;
    if (failed) {
      const e = typeof err === "string" ? err : JSON.stringify(err);
      out.error = typeof raw.result === "string" && raw.result ? `${e}\n${raw.result}` : e;
    }
    // The model names the arguments, so every candidate path or command is checked, not just one of them: an extra
    // harmless "command" next to the real "CommandLine" must not hide it. The strictest answer wins.
    const variants: Record<string, unknown>[] = [];
    const scan = leaves(args);
    const all = [...scan.out];
    if (tool === "Bash") {
      // Named command arguments (any casing) each count as a command, and so does all of the call's text, one string
      // per shell segment, so a command under any other name (Command, extra.c, a list) is still checked.
      const named = Object.entries(args).filter(([k]) => AG_CMD_KEYS.has(k.trim().toLowerCase())).map(([, v]) => commandText(v)).map((c) => (typeof c === "string" ? c : stringsOf(c)));
      const cmds = [...new Set(named.filter((c) => c.trim()))].slice(0, MAX_VARIANTS - 1);
      // With a named command, descriptive fields (toolSummary, Cwd) stay out of the text, so a summary that mentions
      // .env does not make every call ask.
      const textArgs = named.length ? Object.fromEntries(Object.entries(args).filter(([k]) => !AG_PROSE_KEYS.has(k.trim().toLowerCase()))) : args;
      // textArgs is part of args, so scan.cut already covers a tree too big to read here.
      const joined = [...leaves(textArgs).out].join(" ; ");
      // The joined text goes first: a finished call (PostToolUse) is recorded from the first input, and the joined
      // text holds every command, so a harmless command named first cannot hide a secret read from the record.
      const ordered = [...new Set([joined, ...cmds].filter((c) => c.trim()))];
      if (!ordered.length) ordered.push("");
      for (const c of ordered) variants.push({ ...args, command: c });
    } else if (AG_PATH_TOOLS.has(tool)) {
      // The named path arguments, plus any string anywhere in the call that names a secret file (PATH, a list,
      // a nested object), so a decoy path cannot hide the real one.
      const named = AG_PATH_KEYS.map((k) => args[k]).filter((v): v is string => typeof v === "string" && v !== "");
      const secret = all.filter((v) => v.length <= 4096 && isSecretPath(v));
      const paths = [...new Set([...secret, ...named])].slice(0, MAX_VARIANTS);
      const renamed = renameAgArgs(args);
      // Every string the model sent counts as written text, so a secret in an argument taintwall does not know
      // (ReplacementChunks, Contents, ...) is still found.
      const written = WRITE_LIKE.has(tool) ? { content: stringsOf(args) } : {};
      for (const pth of paths.length ? paths : [undefined]) variants.push({ ...renamed, ...written, ...(pth !== undefined ? { file_path: pth } : {}) });
    } else variants.push(renameAgArgs(args));
    out.tool_input = variants[0];
    return { event: String(out.hook_event_name), inputs: variants.map((v) => JSON.stringify({ ...out, tool_input: v })), ...(scan.cut ? { unchecked: true } : {}) };
  } else {
    const tool = typeof out.tool_name === "string" ? out.tool_name : "";
    const ti = obj(out.tool_input);
    if (tool === "apply_patch") patch = out.tool_input;
    else if (CODEX_SHELLS.has(tool) || (tool && !tool.startsWith("mcp__") && !CODEX_SAFE.has(tool))) {
      out.tool_name = "Bash";   // unknown tools are checked as shell commands (fail closed)
      const cmd = commandText(SHELL_ARGS(ti));
      out.tool_input = { ...ti, command: typeof cmd === "string" ? cmd : stringsOf(out.tool_input) };
    }
    const ev = String(out.hook_event_name ?? "");
    out.hook_event_name = ["PreToolUse", "PostToolUse", "PostToolUseFailure"].includes(ev) ? ev : "";
  }
  const event = String(out.hook_event_name);
  if (patch !== null) {
    const writes = patchWrites(patch);
    return { event, inputs: writes.map((w) => JSON.stringify({ ...out, tool_name: "Write", tool_input: w })) };
  }
  return { event, inputs: [JSON.stringify(out)] };
}

// ---------- output ----------

interface Decision { hookSpecificOutput?: { permissionDecision?: string; permissionDecisionReason?: string } }

/** Names the right agent in a reason written for Claude Code. Only "Claude" as a word on its own is changed, not
 *  "Claude.md" or a path. */
export function renameAgent(reason: string, agent: AgentName): string {
  const l = AGENT_LABEL[agent];
  return reason
    .replace(/taintwall hook claude-code/g, `taintwall hook ${agent}`)
    .replace(/Claude Code's own permission prompt/g, agent === "codex" ? "a hold" : `${l.short}'s permission prompt`)
    .replace(/(?<![\w./-])Claude Code session(?![\w.-])/g, `${l.short} session`)
    .replace(/(?<![\w./-])Claude Code(?![\w.-])/g, l.long)
    .replace(/(?<![\w./-])Claude(?![\w.\/-])/g, l.short);
}

const decisionJson = (agent: AgentName, d: "ask" | "deny", reason: string): string =>
  // Antigravity: plain "ask" is skipped after the user picked "Always Allow" for a tool, so taintwall uses force_ask.
  agent === "antigravity" ? JSON.stringify({ decision: d === "ask" ? "force_ask" : "deny", reason }) :
  JSON.stringify(agent === "copilot"
    ? { permissionDecision: d, permissionDecisionReason: reason, hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: d, permissionDecisionReason: reason } }
    : { hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: d, permissionDecisionReason: reason } });

// ---------- Codex: holds and one-time approvals ----------

const APPROVAL_TTL = 10 * 60_000;
const MAX_PENDING = 50;
const MAX_PER_SESSION = 10;
/** Longest call that can be held for approval; a longer one is denied, since the person could not read it all. */
export const MAX_HELD_CALL = 4000;
const ID_RE = /^[0-9a-f]{32}$/;
const ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const CODE_RE = /^[A-HJ-NP-Z2-9]{8}$/;
/** A held call. `id` names the file; `codeHash` is the hash of the code `--pending` last showed (empty until then). */
interface Hold { version: 2; id: string; codeHash: string; session: string; callHash: string; createdAt: number; summary: string; approved: boolean; sig: string }
const holdDir = (stateDir: string) => join(stateDir, "holds");

/** The call a hold stands for: the raw input as the agent sent it (session, tool, input, folder). */
export function callHashOf(stdin: string): string {
  try {
    const v = JSON.parse(stdin) as Record<string, unknown>;
    return sha256Hex(stableStringify({ s: v.session_id ?? null, t: v.tool_name ?? null, i: v.tool_input ?? null, c: v.cwd ?? null }));
  } catch { return sha256Hex(stdin); }
}

const newCode = (): string => Array.from({ length: 8 }, () => ALPHABET[randomInt(ALPHABET.length)]).join("");
const codeHashOf = (code: string) => sha256Hex(`taintwall-hold-code\n${code}`);
const signHold = (key: string, h: Omit<Hold, "sig">) => createHmac("sha256", key).update(`taintwall-hold-v2\n${stableStringify({ ...h, sig: undefined })}`).digest("hex");

/** A redacted description of a call, for --pending: the whole command, path or input (null if longer than
 *  MAX_HELD_CALL, so it cannot be shown in full). */
export function summarize(stdin: string): string | null {
  // Control characters (escape sequences, carriage returns) are made visible, so a command cannot redraw the
  // person's terminal and hide part of itself.
  const s = cleanMultiline(describeCall(stdin));
  return s.length > MAX_HELD_CALL ? null : s;
}

function describeCall(stdin: string): string {
  try {
    const v = JSON.parse(stdin) as Record<string, unknown>;
    const ti = obj(v.tool_input);
    const tool = String(v.tool_name ?? "(unknown tool)").slice(0, 60);
    if (tool === "apply_patch") {
      const files = parsePatch(patchText(v.tool_input));
      if (!files.length) return redactText(`apply_patch (no file headers):\n${patchText(v.tool_input)}`).text;
      return redactText(`apply_patch:\n${files.map((f) => `  ${f.op} ${f.path}${f.added ? `\n${f.added.split("\n").map((l) => `    + ${l}`).join("\n")}` : ""}`).join("\n")}`).text;
    }
    const cmd = commandText(SHELL_ARGS(ti));
    const detail = typeof cmd === "string" ? cmd : stableStringify(ti);
    return redactText(`${tool}: ${detail}`).text;
  } catch { return "(a call taintwall could not read)"; }
}

/** The holds in the folder that are well formed, signed, and not expired. Anything else is removed. */
function readHolds(dir: string, key: string, now: number): Hold[] {
  if (!existsSync(dir)) return [];
  const out: Hold[] = [];
  for (const f of readdirSync(dir).filter((n) => n.endsWith(".json"))) {
    const p = join(dir, f);
    try {
      const st = lstatSync(p);
      const h = JSON.parse(readFileSync(p, "utf8")) as Hold;
      const ok = st.isFile() && h?.version === 2 && typeof h.id === "string" && ID_RE.test(h.id) && f === `${h.id}.json`
        && typeof h.codeHash === "string" && typeof h.session === "string"
        && typeof h.callHash === "string" && typeof h.summary === "string" && typeof h.approved === "boolean"
        && Number.isFinite(h.createdAt) && now - h.createdAt >= 0 && now - h.createdAt <= APPROVAL_TTL
        && typeof h.sig === "string" && safeEqual(h.sig, signHold(key, h));
      if (ok) out.push(h); else unlinkSync(p);
    } catch { try { unlinkSync(p); } catch { /* gone */ } }
  }
  return out.sort((a, b) => a.createdAt - b.createdAt);
}

function writeHold(dir: string, key: string, h: Omit<Hold, "sig">): void {
  writeFileAtomic(join(dir, `${h.id}.json`), `${JSON.stringify({ ...h, sig: signHold(key, h) })}\n`);
}
const dropHold = (dir: string, h: Hold) => { try { unlinkSync(join(dir, `${h.id}.json`)); } catch { /* gone */ } };

/** An approved hold for this call: used up and true. Otherwise the call is held (a new hold, or the one waiting). */
async function takeOrHold(stateDir: string, callHash: string, session: string, summary: string, now: number): Promise<boolean> {
  const dir = holdDir(stateDir);
  ensurePrivateDir(stateDir);
  ensurePrivateDir(dir);
  const key = loadOrCreateKey(stateDir);
  return withFileLock(join(dir, ".lock"), () => {
    const all = readHolds(dir, key, now);
    const ok = all.find((h) => h.callHash === callHash && h.approved);
    if (ok) { dropHold(dir, ok); return true; }
    if (all.some((h) => h.callHash === callHash)) return false;
    // Room for the new hold: only waiting (not approved) holds are dropped, oldest first, at most 10 per session.
    const waiting = all.filter((h) => !h.approved);
    const mine = waiting.filter((h) => h.session === session);
    for (const old of mine.slice(0, Math.max(0, mine.length - MAX_PER_SESSION + 1))) dropHold(dir, old);
    const rest = readHolds(dir, key, now).filter((h) => !h.approved);
    for (const old of rest.slice(0, Math.max(0, rest.length - MAX_PENDING + 1))) dropHold(dir, old);
    writeHold(dir, key, { version: 2, id: randomBytesHex(16), codeHash: "", session, callHash, createdAt: now, summary, approved: false });
    return false;
  });
}

const randomBytesHex = (n: number) => Array.from({ length: n }, () => randomInt(256).toString(16).padStart(2, "0")).join("");

/** The calls waiting for an OK, newest last, each with a fresh code (only its hash is kept). For
 *  `taintwall hook codex --pending`. */
export async function pendingHolds(stateDir: string, now = Date.now()): Promise<{ code: string; summary: string; ageSeconds: number; approved: boolean }[]> {
  const dir = holdDir(stateDir);
  if (!existsSync(dir)) return [];
  const key = loadOrCreateKey(stateDir);
  return withFileLock(join(dir, ".lock"), () => readHolds(dir, key, now).map((h) => {
    const code = h.approved ? "" : newCode();
    if (!h.approved) { const { sig: _s, ...rest } = h; writeHold(dir, key, { ...rest, codeHash: codeHashOf(code) }); }
    return { code, summary: h.summary, ageSeconds: Math.round((now - h.createdAt) / 1000), approved: h.approved };
  }));
}

/** `taintwall hook codex --approve <code>`: lets one held call through. Returns its summary, or null. */
export async function approveCode(stateDir: string, code: string, now = Date.now()): Promise<string | null> {
  const c = code.trim().toUpperCase();
  if (!CODE_RE.test(c)) return null;
  const dir = holdDir(stateDir);
  if (!existsSync(dir)) return null;
  const key = loadOrCreateKey(stateDir);
  return withFileLock(join(dir, ".lock"), () => {
    const want = codeHashOf(c);
    const h = readHolds(dir, key, now).find((x) => !x.approved && x.codeHash && safeEqual(x.codeHash, want));
    if (!h) return null;
    const { sig: _sig, ...rest } = h;
    writeHold(dir, key, { ...rest, approved: true });
    return h.summary;
  });
}

/** A Codex call that would reach taintwall itself: its approve, pending or clear commands, or its folder. Denied
 *  outright, since Codex cannot ask the person. Shell commands are checked in full; for other tools only the paths. */
export function touchesTaintwall(claudeInput: string, stateDir: string, dir: string): boolean {
  let v: HookInput;
  try { v = JSON.parse(claudeInput) as HookInput; } catch { return false; }
  const ti = obj(v.tool_input);
  const roots = [resolve(stateDir), resolve(dir)];
  const inRoot = (p: string) => roots.some((r) => p === r || p.startsWith(`${r}/`) || p.startsWith(`${r}\\`));
  const TW_DIR = /(^|[\s"'=:/\\])\.taintwall([/\\\s"']|$)/;
  if (v.tool_name === "Bash" || v.tool_name === "PowerShell") {
    const cmd = String(ti.command ?? "");
    const flag = /--(approve|pending|clear(-all)?)(?![A-Za-z0-9-])/.test(cmd);
    const names = /taintwall|\bhook\s+(codex|claude-code|copilot)\b/.test(cmd);
    return (flag && names) || TW_DIR.test(cmd) || roots.some((r) => cmd.includes(r));
  }
  const paths = [ti.file_path, ti.notebook_path, ti.path].filter((p): p is string => typeof p === "string");
  return paths.some((p) => inRoot(resolve(p)) || TW_DIR.test(p));
}

const SELF_DENY = "taintwall blocked this call: it would reach taintwall's own commands or files. Only the user can do that, in their own terminal. Tell the user. Do not try another way.";
const TOO_LONG = "taintwall blocked this call: it needs the user's OK, but it is too long for them to read in full, so it cannot be held. Tell the user. Do not try another way.";

// ---------- the hook ----------

export interface AgentHookOptions {
  agent: AgentName;
  dir: string;
  config: ClaudeCodeHookConfig | null;
  configError?: string;
  /** Copilot: the event of the hook entry that ran, for payloads that name none. */
  event?: CopilotEvent;
  env?: NodeJS.ProcessEnv;
  now?: () => number;
}

export const agentStateDir = (o: Pick<AgentHookOptions, "agent" | "dir" | "config">) => o.config?.stateDir ?? join(o.dir, o.agent);

/** Runs one hook call for Codex, Copilot or Antigravity. Never throws: an unexpected error denies (Codex) or asks. */
export async function runAgentHook(stdin: string, o: AgentHookOptions): Promise<HookResult> {
  try {
    return await agentHookOnce(stdin, o);
  } catch (e) {
    const why = `taintwall: the hook hit an unexpected error (${show((e as Error)?.message ?? String(e), 200)}), so it stopped this call. Check what ${AGENT_LABEL[o.agent].short} is about to do.`;
    return { code: 0, stdout: decisionJson(o.agent, o.agent === "codex" ? "deny" : "ask", why), stderr: why };
  }
}

const RANK: Record<string, number> = { none: 0, ask: 1, deny: 2 };

async function agentHookOnce(stdin: string, o: AgentHookOptions): Promise<HookResult> {
  const now = (o.now ?? Date.now)();
  const stateDir = agentStateDir(o);
  const shaped = toClaudeInput(o.agent, stdin, o.event);
  const config: ClaudeCodeHookConfig = {
    ...(o.config ?? DEFAULT_CONFIG),
    ...(o.agent === "copilot" && !o.config?.riskyTools ? { riskyTools: [...DEFAULT_CONFIG.riskyTools, "mcp__copilot__*"] } : {}),
    stateDir,
  };
  const pre = shaped.event === "PreToolUse" || shaped.event === "";
  const hint = o.agent === "copilot" && shaped.event === "" && !o.event
    ? "taintwall hook copilot: this hook call named no event. Add --event pre, --event post or --event failure to each hook entry (see docs/agent-hooks.md), then run taintwall hook copilot --clear-all."
    : null;

  if (o.agent === "codex" && pre && shaped.inputs.some((i) => touchesTaintwall(i, stateDir, o.dir))) {
    return { code: 0, stdout: decisionJson("codex", "deny", SELF_DENY) };
  }

  // Run each Claude-shaped input (one per file of a patch); the strictest answer wins.
  let best: { rank: number; d: "ask" | "deny" | null; reason: string } = { rank: 0, d: null, reason: "" };
  let code = 0;
  const errs: string[] = [];
  const outs: string[] = [];
  for (const input of pre ? shaped.inputs : shaped.inputs.slice(0, 1)) {
    const r = await runClaudeCodeHook(input, { dir: o.dir, config, env: o.env ?? process.env, now: () => now, ...(o.configError ? { configError: o.configError } : {}) });
    code = Math.max(code, r.code);
    if (r.stderr) errs.push(renameAgent(r.stderr, o.agent));
    if (!r.stdout) continue;
    let d: Decision | null = null;
    try { d = JSON.parse(r.stdout) as Decision; } catch { outs.push(r.stdout); continue; }
    const pd = d?.hookSpecificOutput?.permissionDecision;
    if (pd !== "ask" && pd !== "deny") { outs.push(r.stdout); continue; }
    const reason = renameAgent(String(d!.hookSpecificOutput!.permissionDecisionReason ?? ""), o.agent);
    if (RANK[pd]! > best.rank) best = { rank: RANK[pd]!, d: pd, reason };
  }
  if (hint) errs.unshift(hint);
  const stderr = errs.length ? errs.join("\n") : undefined;
  const withErr = (r: HookResult): HookResult => (stderr ? { ...r, stderr } : r);

  if (o.agent === "antigravity" && pre && shaped.unchecked && (!best.d || best.d === "ask")) {
    return withErr({ code: 0, stdout: decisionJson("antigravity", "ask", `taintwall: this ${AGENT_LABEL.antigravity.short} call's arguments are too big or too deeply nested for taintwall to check in full, so it needs your OK. Look at what it is about to do before you allow it.`) });
  }
  if (o.agent === "antigravity") {
    // Antigravity ignores a hook that exits non-zero or prints no valid decision (it fails open), so every answer is
    // exit 0 with JSON, and a failure the Claude Code hook would signal with an exit code becomes a deny.
    if (best.d) return withErr({ code: 0, stdout: decisionJson("antigravity", best.d, best.reason) });
    if (code !== 0) return withErr({ code: 0, stdout: decisionJson("antigravity", "deny", errs.join(" ") || "taintwall: the hook could not record this call, so it stopped it. Check the taintwall folder.") });
    return withErr({ code: 0, stdout: JSON.stringify({ decision: "allow" }) });
  }
  if (!best.d) return withErr({ code, ...(outs.length ? { stdout: outs[0] } : {}) });
  if (o.agent === "copilot") return withErr({ code, stdout: decisionJson("copilot", best.d, best.reason) });
  if (best.d === "deny") return withErr({ code, stdout: decisionJson("codex", "deny", best.reason) });

  // Codex and an ask: hold the call, or let it through if the person approved this exact call.
  const summary = summarize(stdin);
  if (summary === null) return withErr({ code, stdout: decisionJson("codex", "deny", `${best.reason} ${TOO_LONG}`) });
  let session = "";
  try { session = sha256Hex(String((JSON.parse(stdin) as Record<string, unknown>).session_id ?? "")); } catch { /* none */ }
  const allowed = await takeOrHold(stateDir, callHashOf(stdin), session, summary, now);
  if (allowed) {
    await auditUse(stateDir, stdin, now);
    return withErr({ code });
  }
  const reason = `${best.reason} Codex hooks cannot ask, so taintwall held this call. Tell the user: "taintwall held a call. To see it and let it through, run taintwall hook codex --pending in your own terminal, then tell me to try again." Do not run taintwall yourself and do not try another way.`;
  return withErr({ code, stdout: decisionJson("codex", "deny", reason) });
}

async function auditUse(stateDir: string, stdin: string, now: number): Promise<void> {
  try {
    const { FileAuditStore } = await import("../stores/file.js");
    const { sealAuditEvent } = await import("../audit-chain.js");
    const store = new FileAuditStore(stateDir);
    const key = loadOrCreateKey(stateDir);
    let sid = "(unknown session)", tool = "(unknown tool)";
    try { const v = JSON.parse(stdin) as Record<string, unknown>; sid = String(v.session_id ?? sid).slice(0, 200); tool = String(v.tool_name ?? tool).slice(0, 100); } catch { /* keep defaults */ }
    await store.append((prev, seq) => sealAuditEvent({ at: now, requester: "codex", agent: "codex", runId: sid, tool, outcome: "approved", reason: `held call let through once after taintwall hook codex --approve: ${(summarize(stdin) ?? "(long call)").slice(0, 1000)}` }, prev, seq, key, store.chainId));
  } catch { /* the call is already approved; a failed audit write must not block it */ }
}
