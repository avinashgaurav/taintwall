// `taintwall hook codex` and `taintwall hook copilot`: the Claude Code hook's taint and secret guard for OpenAI Codex
// CLI and GitHub Copilot CLI. Each agent's hook input is turned into the Claude Code shape, run through the same
// checks, and the answer is written back in the agent's own shape.
//
//   Codex CLI: same JSON as Claude Code (session_id, tool_name, tool_input, tool_response). Tools: Bash (also
//   exec_command), apply_patch, mcp__<server>__<tool>. Its hooks cannot ask the person ("ask" is parsed but not
//   supported, and the tool runs), so an ask becomes a deny with a one-time code: the person runs
//   `taintwall hook codex --approve <code>` in their own terminal, then tells Codex to try again. That exact call then
//   goes through once, within 10 minutes. Codex itself is never let through to run --approve.
//
//   Copilot CLI: camelCase events (preToolUse: sessionId, toolName, toolArgs; postToolUse: toolResult) or the
//   PascalCase events (Claude-style fields and tool names). Copilot's own tool names (bash, view, create, edit,
//   web_fetch, ...) are mapped to Claude Code's. The answer carries Copilot's top-level permissionDecision and
//   Claude's hookSpecificOutput. Copilot turns "ask" into "deny" in autopilot and for the cloud agent.
import { existsSync, readdirSync, readFileSync, unlinkSync } from "node:fs";
import { join } from "node:path";
import { ensurePrivateDir, withFileLock, writeFileAtomic } from "../stores/file.js";
import { randomId, sha256Hex, stableStringify } from "../util.js";
import { DEFAULT_CONFIG, runClaudeCodeHook, type ClaudeCodeHookConfig, type HookInput, type HookResult } from "./claude-code-hook.js";

export type AgentName = "codex" | "copilot";
export const AGENT_LABEL: Record<AgentName, { long: string; short: string }> = {
  codex: { long: "Codex CLI", short: "Codex" },
  copilot: { long: "Copilot CLI", short: "Copilot" },
};

// ---------- input ----------

const COPILOT_EVENTS: Record<string, string> = { preToolUse: "PreToolUse", postToolUse: "PostToolUse", postToolUseFailure: "PostToolUseFailure" };
const COPILOT_TOOLS: Record<string, string> = {
  bash: "Bash", powershell: "PowerShell", view: "Read", create: "Write", edit: "Edit", str_replace_editor: "Edit",
  apply_patch: "Edit", grep: "Grep", rg: "Grep", glob: "Glob", web_fetch: "WebFetch", web_search: "WebSearch", task: "Agent",
};
/** Copilot argument names to Claude Code's, so the path and written-text checks find them. */
const COPILOT_ARGS: Record<string, string> = { path: "file_path", file_text: "content", new_str: "new_string", old_str: "old_string" };

const obj = (v: unknown): Record<string, unknown> => (v && typeof v === "object" && !Array.isArray(v) ? v as Record<string, unknown> : {});

/** A JSON string argument object is parsed; anything else is kept as it is. */
function parseArgs(v: unknown): unknown {
  if (typeof v !== "string") return v;
  try { return JSON.parse(v) as unknown; } catch { return { raw: v }; }
}

function renameArgs(v: unknown): unknown {
  const o = obj(v);
  if (!Object.keys(o).length) return v;
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(o)) out[COPILOT_ARGS[k] && !(COPILOT_ARGS[k]! in o) ? COPILOT_ARGS[k]! : k] = x;
  return out;
}

/** A shell command given as an argument list (["bash", "-lc", "cat .env"]) as one string. */
function commandText(c: unknown): unknown {
  if (!Array.isArray(c)) return c;
  const parts = c.map(String);
  const i = parts.findIndex((p) => /^-l?c$/.test(p));
  return i >= 0 && i + 1 < parts.length ? parts.slice(i + 1).join(" ") : parts.join(" ");
}

/** An apply_patch call as a Write: the first file it adds or changes, and the lines it adds. */
export function patchAsWrite(input: unknown): { file_path?: string; content: string; patch: string } {
  const text = JSON.stringify(input ?? "");
  let patch = "";
  for (const v of Object.values(obj(input))) {
    const s = Array.isArray(v) ? v.map(String).join("\n") : typeof v === "string" ? v : "";
    if (s.includes("*** Begin Patch") || /^\+/m.test(s)) { patch = s; break; }
  }
  if (!patch) patch = typeof input === "string" ? input : text;
  const file = patch.match(/^\*\*\* (?:Add|Update) File: (.+)$/m)?.[1]?.trim();
  const added = patch.split("\n").filter((l) => l.startsWith("+") && !l.startsWith("+++")).map((l) => l.slice(1));
  return { ...(file ? { file_path: file } : {}), content: added.join("\n"), patch };
}

/** The agent's hook input in Claude Code's shape. Input that is not JSON is passed on as it is, so the hook's own
 *  fail-closed handling applies. */
export function toClaudeInput(agent: AgentName, stdin: string): string {
  let raw: Record<string, unknown>;
  try {
    const v = JSON.parse(stdin) as unknown;
    if (!v || typeof v !== "object" || Array.isArray(v)) return stdin;
    raw = v as Record<string, unknown>;
  } catch { return stdin; }
  const out: HookInput & Record<string, unknown> = { ...raw };
  if (agent === "copilot") {
    if (typeof raw.hookEventName === "string" || typeof raw.toolName === "string" || raw.toolArgs !== undefined || typeof raw.sessionId === "string") {
      out.session_id = raw.sessionId ?? raw.session_id;
      out.tool_name = raw.toolName ?? raw.tool_name;
      out.tool_input = parseArgs(raw.toolArgs ?? raw.tool_input);
      const result = obj(raw.toolResult);
      out.tool_response = raw.toolResult === undefined ? raw.tool_response : (result.textResultForLlm ?? raw.toolResult);
      const ev = String(raw.hookEventName ?? raw.hook_event_name ?? "");
      out.hook_event_name = COPILOT_EVENTS[ev] ?? (ev || (raw.toolResult !== undefined ? "PostToolUse" : raw.error !== undefined ? "PostToolUseFailure" : "PreToolUse"));
    }
    if (out.tool_response === undefined && raw.tool_result !== undefined) out.tool_response = obj(raw.tool_result).textResultForLlm ?? raw.tool_result;
    if (typeof out.hook_event_name === "string" && COPILOT_EVENTS[out.hook_event_name]) out.hook_event_name = COPILOT_EVENTS[out.hook_event_name];
    if (typeof out.tool_name === "string" && COPILOT_TOOLS[out.tool_name]) out.tool_name = COPILOT_TOOLS[out.tool_name];
    out.tool_input = renameArgs(out.tool_input);
  } else {
    if (out.tool_name === "exec_command" || out.tool_name === "shell") out.tool_name = "Bash";
    if (out.tool_name === "Bash") out.tool_input = { ...obj(out.tool_input), command: commandText(obj(out.tool_input).command) };
    if (out.tool_name === "apply_patch") {
      const w = patchAsWrite(out.tool_input);
      out.tool_name = "Write";
      out.tool_input = { ...(w.file_path ? { file_path: w.file_path } : {}), content: w.content };
    }
  }
  return JSON.stringify(out);
}

// ---------- output ----------

interface Decision { hookSpecificOutput: { hookEventName: string; permissionDecision: "ask" | "deny"; permissionDecisionReason: string } }

/** Names the right agent in a reason written for Claude Code. */
export function renameAgent(reason: string, agent: AgentName): string {
  const l = AGENT_LABEL[agent];
  return reason.replace(/Claude Code session/g, `${l.short} session`).replace(/Claude Code/g, l.long).replace(/\bClaude\b/g, l.short)
    .replace(/taintwall hook claude-code/g, `taintwall hook ${agent}`);
}

const decisionJson = (agent: AgentName, d: "ask" | "deny", reason: string): string =>
  JSON.stringify(agent === "copilot"
    ? { permissionDecision: d, permissionDecisionReason: reason, hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: d, permissionDecisionReason: reason } }
    : { hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: d, permissionDecisionReason: reason } });

// ---------- Codex one-time approvals ----------

const APPROVAL_TTL = 10 * 60_000;
const CODE_RE = /^[A-Z2-9]{8}$/;
interface Approval { version: 1; code: string; callHash: string; createdAt: number; approved: boolean }
const approvalDir = (stateDir: string) => join(stateDir, "approvals");

/** The call a code stands for: session, tool and input, after normalising. */
export const callHashOf = (claudeInput: string): string => {
  try {
    const v = JSON.parse(claudeInput) as HookInput;
    return sha256Hex(stableStringify({ s: v.session_id ?? null, t: v.tool_name ?? null, i: v.tool_input ?? null }));
  } catch { return sha256Hex(claudeInput); }
};

const newCode = (): string => randomId(16).toUpperCase().replace(/[^A-Z2-9]/g, "").slice(0, 8).padEnd(8, "X");

function readApprovals(dir: string, now: number): Approval[] {
  if (!existsSync(dir)) return [];
  const out: Approval[] = [];
  for (const f of readdirSync(dir).filter((n) => /^[A-Z2-9]{8}\.json$/.test(n))) {
    try {
      const a = JSON.parse(readFileSync(join(dir, f), "utf8")) as Approval;
      if (now - a.createdAt > APPROVAL_TTL) { unlinkSync(join(dir, f)); continue; }
      out.push(a);
    } catch { try { unlinkSync(join(dir, f)); } catch { /* gone */ } }
  }
  return out;
}

/** An approved code for this call: used up and true. Otherwise a pending code for it (new, or the one already
 *  waiting) and false. */
async function takeOrRequest(stateDir: string, callHash: string, now: number): Promise<{ allowed: true } | { allowed: false; code: string }> {
  const dir = approvalDir(stateDir);
  ensurePrivateDir(stateDir);
  ensurePrivateDir(dir);
  return withFileLock(join(dir, ".lock"), () => {
    const all = readApprovals(dir, now);
    const ok = all.find((a) => a.callHash === callHash && a.approved);
    if (ok) { unlinkSync(join(dir, `${ok.code}.json`)); return { allowed: true as const }; }
    const waiting = all.find((a) => a.callHash === callHash && !a.approved);
    if (waiting) return { allowed: false as const, code: waiting.code };
    const code = newCode();
    writeFileAtomic(join(dir, `${code}.json`), `${JSON.stringify({ version: 1, code, callHash, createdAt: now, approved: false } satisfies Approval)}\n`);
    return { allowed: false as const, code };
  });
}

/** `taintwall hook codex --approve <code>`: marks a waiting call as approved. */
export async function approveCode(stateDir: string, code: string, now = Date.now()): Promise<"approved" | "unknown"> {
  const c = code.trim().toUpperCase();
  if (!CODE_RE.test(c)) return "unknown";
  const dir = approvalDir(stateDir);
  if (!existsSync(dir)) return "unknown";
  return withFileLock(join(dir, ".lock"), () => {
    const a = readApprovals(dir, now).find((x) => x.code === c);
    if (!a) return "unknown";
    writeFileAtomic(join(dir, `${c}.json`), `${JSON.stringify({ ...a, approved: true })}\n`);
    return "approved";
  });
}

/** True when a call tries to approve or clear taintwall itself: never let through for an agent that cannot ask. */
const SELF_APPROVE = /taintwall[\s\S]{0,300}--(approve|clear)/;

// ---------- the hook ----------

export interface AgentHookOptions {
  agent: AgentName;
  dir: string;
  config: ClaudeCodeHookConfig | null;
  configError?: string;
  projectDir?: string;
  env?: NodeJS.ProcessEnv;
  now?: () => number;
}

export const agentStateDir = (o: Pick<AgentHookOptions, "agent" | "dir" | "config">) => o.config?.stateDir ?? join(o.dir, o.agent);

/** Runs one hook call for Codex or Copilot. Never throws. */
export async function runAgentHook(stdin: string, o: AgentHookOptions): Promise<HookResult> {
  const now = (o.now ?? Date.now)();
  const stateDir = agentStateDir(o);
  const input = toClaudeInput(o.agent, stdin);
  const config: ClaudeCodeHookConfig = { ...(o.config ?? DEFAULT_CONFIG), stateDir };
  const r = await runClaudeCodeHook(input, {
    dir: o.dir, config, env: o.env ?? process.env, now: () => now,
    ...(o.configError ? { configError: o.configError } : {}), ...(o.projectDir ? { projectDir: o.projectDir } : {}),
  });
  const stderr = r.stderr ? renameAgent(r.stderr, o.agent) : undefined;
  let d: Decision | null = null;
  try { d = r.stdout ? JSON.parse(r.stdout) as Decision : null; } catch { d = null; }

  if (o.agent === "codex") {
    let pre = false;
    try { pre = (JSON.parse(input) as HookInput).hook_event_name === "PreToolUse"; } catch { pre = true; }
    if (pre && SELF_APPROVE.test(input)) {
      return { code: 0, stdout: decisionJson("codex", "deny", "taintwall blocked this call: it would approve or clear taintwall's own checks. Only the user can do that, in their own terminal. Tell the user. Do not try another way."), ...(stderr ? { stderr } : {}) };
    }
    if (d?.hookSpecificOutput?.permissionDecision === "ask") {
      const why = renameAgent(d.hookSpecificOutput.permissionDecisionReason, "codex");
      try {
        const t = await takeOrRequest(stateDir, callHashOf(input), now);
        if (t.allowed) return { code: r.code, ...(stderr ? { stderr } : {}) };   // approved once by the person: defer to Codex
        const reason = `${why} Codex hooks cannot ask, so taintwall blocked it. Tell the user this, word for word: "taintwall held this call. If you want it, run taintwall hook codex --approve ${t.code} in your own terminal, then tell me to try again." Do not run that command yourself and do not try another way.`;
        return { code: r.code, stdout: decisionJson("codex", "deny", reason), ...(stderr ? { stderr } : {}) };
      } catch (e) {
        return { code: r.code, stdout: decisionJson("codex", "deny", `${why} taintwall could not save an approval code (${(e as Error).message.slice(0, 200)}), so it blocked the call.`), ...(stderr ? { stderr } : {}) };
      }
    }
  }
  if (!d) return { code: r.code, ...(r.stdout ? { stdout: r.stdout } : {}), ...(stderr ? { stderr } : {}) };
  const h = d.hookSpecificOutput;
  return { code: r.code, stdout: decisionJson(o.agent, h.permissionDecision, renameAgent(h.permissionDecisionReason, o.agent)), ...(stderr ? { stderr } : {}) };
}
