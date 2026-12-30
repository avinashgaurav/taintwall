// `taintwall init claude-code | codex | copilot`: prints the hook settings snippet for this machine and agent, and
// where to paste it. It only reads (to say whether the file exists and already mentions taintwall); it never writes an
// agent's settings, so a person stays in charge of what runs on every tool call.
import { existsSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, join } from "node:path";

export type InitTarget = "claude-code" | "codex" | "copilot";

export interface InitOptions {
  /** Repository-level settings (.claude/settings.json, .codex/hooks.json, .github/hooks/) instead of user-level. */
  project?: boolean;
  cwd?: string;
  home?: string;
  env?: NodeJS.ProcessEnv;
}

/** The command a hook should run: `taintwall` when it is on PATH (fast), otherwise npx with the version pinned. */
export function hookCommand(target: InitTarget, env: NodeJS.ProcessEnv = process.env, version = pkgVersion()): { command: string; installed: boolean } {
  const exts = process.platform === "win32" ? (env.PATHEXT ?? ".CMD;.EXE").split(";") : [""];
  const installed = (env.PATH ?? env.Path ?? "").split(delimiter).filter(Boolean).some((d) => exts.some((x) => {
    try { return statSync(join(d, `taintwall${x}`)).isFile(); } catch { return false; }
  }));
  const run = installed ? "taintwall" : `npx -y -p taintwall@${version} taintwall`;
  return { command: `${run} hook ${target}`, installed };
}

function pkgVersion(): string {
  try {
    const p = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as { version?: string };
    return p.version ?? "latest";
  } catch { return "latest"; }
}

const CLAUDE_PRE = "Bash|PowerShell|Monitor|Write|Edit|MultiEdit|NotebookEdit|WebFetch|WebSearch|Read|Grep|mcp__.*";
const CLAUDE_POST = "WebFetch|WebSearch|Bash|Read|Grep|mcp__.*";

/** The settings snippet (a JSON object) for an agent. */
export function snippet(target: InitTarget, command: string): Record<string, unknown> {
  if (target === "claude-code") {
    const h = (extra: Record<string, unknown> = {}) => [{ type: "command", command, timeout: 30, ...extra }];
    return { hooks: {
      PostToolUse: [{ matcher: CLAUDE_POST, hooks: h() }],
      PostToolUseFailure: [{ matcher: CLAUDE_POST, hooks: h() }],
      PreToolUse: [{ matcher: CLAUDE_PRE, hooks: h({ onFailure: "block" }) }],
    } };
  }
  if (target === "codex") {
    const h = [{ type: "command", command, timeout: 30 }];
    return { hooks: { PreToolUse: [{ matcher: "", hooks: h }], PostToolUse: [{ matcher: "", hooks: h }] } };
  }
  const e = (ev: string) => [{ type: "command", bash: `${command} --event ${ev}`, powershell: `${command} --event ${ev}`, timeoutSec: 30 }];
  return { version: 1, hooks: { preToolUse: e("pre"), postToolUse: e("post"), postToolUseFailure: e("failure") } };
}

/** Where the snippet goes. */
export function settingsPath(target: InitTarget, o: InitOptions = {}): string {
  const home = o.home ?? homedir();
  const cwd = o.cwd ?? process.cwd();
  const env = o.env ?? process.env;
  if (target === "claude-code") return o.project ? join(cwd, ".claude", "settings.json") : join(home, ".claude", "settings.json");
  if (target === "codex") return o.project ? join(cwd, ".codex", "hooks.json") : join(env.CODEX_HOME || join(home, ".codex"), "hooks.json");
  return o.project ? join(cwd, ".github", "hooks", "taintwall.json") : join(env.COPILOT_HOME || join(home, ".copilot"), "hooks", "taintwall.json");
}

const DOCS: Record<InitTarget, string> = {
  "claude-code": "https://github.com/avinashgaurav/taintwall/blob/main/docs/claude-code-hook.md",
  codex: "https://github.com/avinashgaurav/taintwall/blob/main/docs/agent-hooks.md#codex-cli",
  copilot: "https://github.com/avinashgaurav/taintwall/blob/main/docs/agent-hooks.md#copilot-cli",
};

/** The full text `taintwall init` prints. */
export function initText(target: InitTarget, o: InitOptions = {}): string {
  const env = o.env ?? process.env;
  const { command, installed } = hookCommand(target, env);
  const path = settingsPath(target, o);
  let state = "does not exist yet: create it with the snippet below.";
  if (existsSync(path)) {
    let text = "";
    try { text = readFileSync(path, "utf8"); } catch { /* unreadable: said below */ }
    state = /taintwall\s+hook/.test(text)
      ? "exists and already runs taintwall. Compare it with the snippet below (the matchers may have grown since)."
      : target === "copilot"
        ? "exists. Replace it, or save the snippet under another name in the same folder."
        : "exists. Merge the \"hooks\" part below into it, keeping any hooks you already have.";
  }
  const lines = [
    `taintwall init ${target}: paste this yourself. taintwall never edits an agent's settings.`,
    "",
    `File: ${path}`,
    `      ${state}`,
    "",
    JSON.stringify(snippet(target, command), null, 2),
    "",
  ];
  if (!installed) lines.push("The command uses npx, which adds start time to every tool call. Faster: npm install -g taintwall, then run taintwall init again.");
  if (target === "codex") lines.push("Codex hooks cannot ask, so held calls are blocked: run taintwall hook codex --pending, then --approve <code>.");
  if (target === "claude-code" && !o.project) lines.push(`For one repository only, run taintwall init ${target} --project.`);
  lines.push(`Then start a new session and check it works: ${target === "claude-code" ? "ask it to fetch a web page, then to run ls; you should get a prompt starting with taintwall:." : `ask it to cat .env; taintwall should ${target === "codex" ? "hold" : "ask about"} it.`}`);
  lines.push(`Docs: ${DOCS[target]}`);
  return lines.join("\n");
}

export const INIT_HELP = `taintwall init claude-code | codex | copilot [--project] [--json]

Prints the hook settings for that agent on this machine, and the file to paste them into. It reads the file only to
say whether it exists and already runs taintwall; it never writes it.

  --project   Settings for this repository (.claude/settings.json, .codex/hooks.json, .github/hooks/taintwall.json)
              instead of your user settings.
  --json      Only the JSON snippet.`;

export function runInit(argv: string[], io: { out: (t: string) => void; err: (t: string) => void }, o: InitOptions = {}): number {
  const [target, ...rest] = argv;
  if (!target || target === "-h" || target === "--help") { (target ? io.out : io.err)(INIT_HELP); return target ? 0 : 2; }
  if (target !== "claude-code" && target !== "codex" && target !== "copilot") { io.err(`taintwall init: unknown agent "${target}". Use claude-code, codex or copilot.\n\n${INIT_HELP}`); return 2; }
  let project = false, json = false;
  for (const a of rest) {
    if (a === "--project") project = true;
    else if (a === "--json") json = true;
    else { io.err(`taintwall init: unknown option ${a}`); return 2; }
  }
  const opts = { ...o, project };
  if (json) io.out(JSON.stringify(snippet(target, hookCommand(target, o.env ?? process.env).command), null, 2));
  else io.out(initText(target, opts));
  return 0;
}
