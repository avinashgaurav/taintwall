// The `taintwall` command. Subcommands:
//
//   taintwall check [path] [--json] [--user-configs] [--all-projects] [--lenient]
//   taintwall hook claude-code [--config file] [--dir folder] [--status] [--clear <session>]   (see ./claude-code-hook.ts)
//
// check exit codes: 0 no gaps found, 1 gaps found, 2 usage error (or the check could not run), 3 scan incomplete.
// Each command loads only its own code (the hook runs on every tool call, so its start time matters).
import { statSync } from "node:fs";
import type { CheckOptions } from "../check/index.js";

export const HELP = `taintwall: tools for the taintwall agent-safety library.

  taintwall check [path] [--json] [--user-configs] [--all-projects] [--lenient]
  taintwall hook claude-code [--config file] [--dir folder] [--status] [--clear <session>]
  taintwall init claude-code | codex | copilot | antigravity [--project] [--json]
  taintwall audit export [--format md|csv|json] [--out file] [--since date]
  taintwall --version

init prints the hook settings for an agent on this machine and the file to paste them into (it never writes it).

hook claude-code runs as a Claude Code PreToolUse and PostToolUse hook: once a session reads outside text, Claude
Code's own risky tools (Bash, Write, Edit, ...) get a permission prompt. See taintwall hook claude-code --help.

check finds AI tools in a project that do not go through taintwall: MCP servers in client configs that do not run
through taintwall-mcp, and tool definitions (Vercel AI SDK, Claude, Gemini, OpenAI, LangChain, Genkit, Google ADK,
Strands) with no taintwall adapter. It only reports; it changes and blocks nothing. It is a heuristic: it can miss
tools and can flag ones that are guarded.

Options:
  --json           Machine-readable output.
  --user-configs   Also read your user-level MCP configs (Claude Desktop, Claude Code, Cursor, VS Code,
                   Gemini CLI, Codex, GitHub Copilot CLI).
  --all-projects   With --user-configs: report every project's servers in ~/.claude.json, not just this one.
  --lenient        Count a tool as covered when only another file calls the adapter.
  -h, --help       This help.

Exit codes: 0 no gaps, 1 gaps found, 2 usage error, 3 scan incomplete (some files or configs not read).

Docs: https://github.com/avinashgaurav/taintwall/blob/main/docs/check.md`;

export interface Io {
  out: (t: string) => void;
  err: (t: string) => void;
  /** Writes exactly this text to stdout (the hook's JSON answer). Default: out without the trailing newline. */
  raw?: (t: string) => void;
  /** All of stdin, for the hook. Default: read process.stdin. */
  stdin?: () => Promise<string>;
}

export async function runCli(argv: string[], io: Io, extra: Pick<CheckOptions, "homeDir" | "appData"> & { env?: NodeJS.ProcessEnv } = {}): Promise<number> {
  const [sub, ...rest] = argv;
  if (sub === "-h" || sub === "--help" || sub === "help") { io.out(HELP); return 0; }
  if (sub === "-v" || sub === "--version" || sub === "version") {
    const { readFileSync } = await import("node:fs");
    try { io.out((JSON.parse(readFileSync(new URL("../../package.json", import.meta.url), "utf8")) as { version: string }).version); }
    catch { io.out("unknown"); }
    return 0;
  }
  if (sub === "audit") {
    const { runAudit } = await import("./audit-export.js");
    return runAudit(rest, io, extra.env ?? process.env);
  }
  if (sub === "init") {
    const { runInit } = await import("./init.js");
    return runInit(rest, io, { ...(extra.env ? { env: extra.env } : {}), ...(extra.homeDir ? { home: extra.homeDir } : {}) });
  }
  if (sub === "hook") {
    const { readStdin, runHookCli } = await import("./claude-code-hook.js");
    return runHookCli(rest, { out: io.out, err: io.err, raw: io.raw ?? ((t) => io.out(t.replace(/\n$/, ""))), stdin: io.stdin ?? (() => readStdin()) }, extra.env ?? process.env);
  }
  if (sub !== "check") {
    io.err(sub ? `taintwall: unknown command "${sub}"\n\n${HELP}` : HELP);
    return 2;
  }
  let json = false;
  let userConfigs = false;
  let allProjects = false;
  let lenient = false;
  const positional: string[] = [];
  for (const a of rest) {
    if (a === "--json") json = true;
    else if (a === "--user-configs") userConfigs = true;
    else if (a === "--all-projects") allProjects = true;
    else if (a === "--lenient") lenient = true;
    else if (a === "-h" || a === "--help") { io.out(HELP); return 0; }
    else if (a.startsWith("-")) { io.err(`taintwall check: unknown option ${a}`); return 2; }
    else positional.push(a);
  }
  if (positional.length > 1) { io.err("taintwall check: give at most one path"); return 2; }
  const path = positional[0] ?? ".";
  let st;
  try { st = statSync(path); } catch { io.err(`taintwall check: no such file or folder: ${path}`); return 2; }
  if (!st.isFile() && !st.isDirectory()) { io.err(`taintwall check: not a regular file or folder: ${path}`); return 2; }
  try {
    const { env: _env, ...checkExtra } = extra;
    const { exitCodeOf, formatReport, runCheck } = await import("../check/index.js");
    const report = await runCheck(path, { userConfigs, allProjects, lenient, ...checkExtra });
    io.out(json ? JSON.stringify(report, null, 2) : formatReport(report));
    return exitCodeOf(report);
  } catch (e) {
    io.err(`taintwall check: ${(e as Error).message}`);
    return 2;
  }
}
