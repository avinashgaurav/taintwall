// `taintwall init claude-code | codex | copilot | antigravity`: prints the hook settings snippet for this machine and agent, and
// where to paste it. It only reads (to say whether the file exists and already mentions taintwall); it never writes an
// agent's settings, so a person stays in charge of what runs on every tool call.
import { execFileSync } from "node:child_process";
import { accessSync, constants, existsSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { delimiter, join } from "node:path";

export type InitTarget = "claude-code" | "codex" | "copilot" | "antigravity";

export interface InitOptions {
  /** Repository-level settings (.claude/settings.json, .codex/hooks.json, .github/hooks/, .agents/hooks.json) instead
   *  of user-level. */
  project?: boolean;
  cwd?: string;
  home?: string;
  env?: NodeJS.ProcessEnv;
}

/** The first runnable `taintwall` on PATH, or null. */
export function findInstalled(env: NodeJS.ProcessEnv = process.env): string | null {
  const exts = process.platform === "win32" ? (env.PATHEXT ?? ".CMD;.EXE").split(";") : [""];
  for (const d of (env.PATH ?? env.Path ?? "").split(delimiter).filter(Boolean)) {
    for (const x of exts) {
      const p = join(d, `taintwall${x}`);
      try {
        if (!statSync(p).isFile()) continue;
        if (process.platform !== "win32") accessSync(p, constants.X_OK);
        return p;
      } catch { /* not here */ }
    }
  }
  return null;
}

/** "1.2.3" is older than "1.10.0", and a prerelease ("0.8.0-beta.1") is older than its release. Anything that is
 *  not a version counts as older. */
export function olderThan(a: string, b: string): boolean {
  const pa = a.match(/^(\d+)\.(\d+)\.(\d+)(-.+)?/), pb = b.match(/^(\d+)\.(\d+)\.(\d+)(-.+)?/);
  if (!pa || !pb) return true;
  for (let i = 1; i <= 3; i++) { const x = Number(pa[i]), y = Number(pb[i]); if (x !== y) return x < y; }
  return Boolean(pa[4]) && !pb[4];
}

/** The installed copy's version (`taintwall --version`), or null if it cannot be run. */
function installedVersion(path: string): string | null {
  try {
    // Windows runs .cmd files through the shell, so a path with spaces is quoted.
    const win = process.platform === "win32";
    const out = execFileSync(win ? `"${path}"` : path, ["--version"], { timeout: 5000, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], shell: win });
    return out.match(/\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?/)?.[0] ?? null;
  } catch { return null; }
}

/** The command a hook should run: `taintwall` when an up-to-date copy is on PATH (fast), otherwise npx with this
 *  version pinned. `note` explains a fallback. */
export function hookCommand(target: InitTarget, env: NodeJS.ProcessEnv = process.env, version = pkgVersion(), probe = installedVersion): { command: string; installed: boolean; note?: string } {
  const npx = `npx -y -p taintwall@${version} taintwall hook ${target}`;
  const path = findInstalled(env);
  if (!path) return { command: npx, installed: false };
  const have = probe(path);
  if (have === null) return { command: npx, installed: false, note: `The taintwall on your PATH (${path}) did not answer taintwall --version, so the snippet uses npx. Reinstall: npm install -g taintwall@${version}.` };
  if (version !== "latest" && olderThan(have, version)) return { command: npx, installed: false, note: `The taintwall on your PATH is ${have}, older than ${version}, so the snippet uses npx. Update: npm install -g taintwall@${version}, then run taintwall init again.` };
  return { command: `taintwall hook ${target}`, installed: true };
}

function pkgVersion(): string {
  try {
    const p = JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as { version?: string };
    return p.version ?? "latest";
  } catch { return "latest"; }
}

const CLAUDE_PRE = "Bash|PowerShell|Monitor|Write|Edit|MultiEdit|NotebookEdit|WebFetch|WebSearch|Read|Grep|mcp__.*";
const CLAUDE_POST = "WebFetch|WebSearch|Bash|Read|Grep|mcp__.*";
/** A failed Read or Grep returns no file text, so the failure hook needs only the tools whose errors carry outside text. */
const CLAUDE_FAIL = "WebFetch|WebSearch|Bash|mcp__.*";

/** The settings snippet (a JSON object) for an agent. */
export function snippet(target: InitTarget, command: string): Record<string, unknown> {
  if (target === "claude-code") {
    const h = (extra: Record<string, unknown> = {}) => [{ type: "command", command, timeout: 30, ...extra }];
    return { hooks: {
      PostToolUse: [{ matcher: CLAUDE_POST, hooks: h() }],
      PostToolUseFailure: [{ matcher: CLAUDE_FAIL, hooks: h() }],
      PreToolUse: [{ matcher: CLAUDE_PRE, hooks: h({ onFailure: "block" }) }],
    } };
  }
  if (target === "codex") {
    const h = [{ type: "command", command, timeout: 30 }];
    return { hooks: { PreToolUse: [{ matcher: "", hooks: h }], PostToolUse: [{ matcher: "", hooks: h }] } };
  }
  if (target === "antigravity") {
    // Each top-level key is a named hook. "*" matches every tool: taint comes from any tool that brings in text.
    const h = [{ type: "command", command, timeout: 30 }];
    return { taintwall: { PreToolUse: [{ matcher: "*", hooks: h }], PostToolUse: [{ matcher: "*", hooks: h }] } };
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
  if (target === "antigravity") return o.project ? join(cwd, ".agents", "hooks.json") : join(home, ".gemini", "config", "hooks.json");
  return o.project ? join(cwd, ".github", "hooks", "taintwall.json") : join(env.COPILOT_HOME || join(home, ".copilot"), "hooks", "taintwall.json");
}

const DOCS: Record<InitTarget, string> = {
  "claude-code": "https://github.com/avinashgaurav/taintwall/blob/main/docs/claude-code-hook.md",
  codex: "https://github.com/avinashgaurav/taintwall/blob/main/docs/agent-hooks.md#codex-cli",
  copilot: "https://github.com/avinashgaurav/taintwall/blob/main/docs/agent-hooks.md#copilot-cli",
  antigravity: "https://github.com/avinashgaurav/taintwall/blob/main/docs/agent-hooks.md#antigravity-cli",
};

/** The full text `taintwall init` prints. */
export function initText(target: InitTarget, o: InitOptions = {}): string {
  const env = o.env ?? process.env;
  const { command, installed, note } = hookCommand(target, env);
  const path = settingsPath(target, o);
  let state = "does not exist yet: create it with the snippet below.";
  if (existsSync(path)) {
    let text: string | null = null;
    try {
      const st = statSync(path);
      if (st.isFile() && st.size <= 1_000_000) text = readFileSync(path, "utf8");
    } catch { /* unreadable */ }
    const merge = target === "copilot"
      ? "Replace it, or save the snippet under another name in the same folder."
      : target === "antigravity"
      ? "Add the \"taintwall\" entry below next to the hooks already in the file (each top-level key is one named hook), and keep the others."
      : "Add each entry below to the matching list in your file (hooks.PreToolUse, hooks.PostToolUse, ...): append to a list you already have, do not replace it, and keep your other settings.";
    state = text === null
      ? `exists, but taintwall could not read it (too big, not a file, or no permission). ${merge}`
      : /taintwall\s+hook/.test(text)
        ? "exists and already runs taintwall. Compare it with the snippet below (the matchers may have grown since)."
        : `exists. ${merge}`;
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
  if (note) lines.push(note);
  else if (!installed) lines.push("The command uses npx, which adds start time to every tool call (the first call downloads it, so it can be slow). Faster: npm install -g taintwall, then run taintwall init again.");
  if (target === "codex") {
    lines.push("Codex hooks cannot ask, so held calls are blocked: run taintwall hook codex --pending, then --approve <code>.");
    lines.push("Important: Codex skips a hook you have not trusted, without an error. Start codex in your terminal and trust the hook in /hooks (Codex warns at startup when one needs review). Trust it again after the hook changes. Then use the check below, since that is the only proof it runs.");
    if (o.project) lines.push("A project's .codex/hooks.json also needs the project trusted: trust the project once (Codex suggests codex exec --trust), or use ~/.codex/hooks.json, which needs no project trust.");
  }
  if (target === "copilot") lines.push(o.project
    ? "Important: Copilot skips .github/hooks in a folder you have not trusted (trustedFolders in ~/.copilot/config.json). ~/.copilot/hooks needs no trust step."
    : "~/.copilot/hooks works in every folder, with no trust step.");
  if (target === "antigravity") {
    lines.push("Antigravity lets a call through if the hook fails or times out, so check it works (below) after every change.");
    if (o.project) lines.push("Per Google's docs the Antigravity app blocks a project's hooks in Restricted Mode until you trust the folder (in testing, the CLI ran them with no trust step). ~/.gemini/config/hooks.json works in every folder.");
  }
  if (target === "claude-code" && !o.project) lines.push(`For one repository only, run taintwall init ${target} --project.`);
  lines.push(`Then start a new session and check it works: ${target === "claude-code" ? "ask it to fetch a web page, then to run ls; you should get a prompt starting with taintwall:." : `ask it to run wc -c .env; taintwall should ${target === "codex" ? "hold" : "ask about"} it. If it prints the number, the hook did not run.`}`);
  lines.push(`Docs: ${DOCS[target]}`);
  return lines.join("\n");
}

export const INIT_HELP = `taintwall init claude-code | codex | copilot | antigravity [--project] [--json]

Prints the hook settings for that agent on this machine, and the file to paste them into. It reads the file only to
say whether it exists and already runs taintwall; it never writes it.

  --project   Settings for this repository (.claude/settings.json, .codex/hooks.json, .github/hooks/taintwall.json,
              .agents/hooks.json) instead of your user settings.
  --json      Only the JSON snippet.`;

export function runInit(argv: string[], io: { out: (t: string) => void; err: (t: string) => void }, o: InitOptions = {}): number {
  const [target, ...rest] = argv;
  if (!target || target === "-h" || target === "--help") { (target ? io.out : io.err)(INIT_HELP); return target ? 0 : 2; }
  if (target !== "claude-code" && target !== "codex" && target !== "copilot" && target !== "antigravity") { io.err(`taintwall init: unknown agent "${target}". Use claude-code, codex, copilot or antigravity.\n\n${INIT_HELP}`); return 2; }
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
