// The `taintwall` command. Today it has one subcommand:
//
//   taintwall check [path] [--json] [--user-configs]
//
// Exit codes: 0 no gaps found, 1 gaps found, 2 usage error (or the check could not run).
import { statSync } from "node:fs";
import { formatReport, runCheck, type CheckOptions } from "../check/index.js";

export const HELP = `taintwall: tools for the taintwall agent-safety library.

  taintwall check [path] [--json] [--user-configs]

check finds AI tools in a project that do not go through taintwall: MCP servers in client configs that do not run
through taintwall-mcp, and tool definitions (Vercel AI SDK, Claude, Gemini, OpenAI, LangChain, Genkit, Google ADK,
Strands) with no taintwall adapter. It only reports; it changes and blocks nothing. It is a heuristic: it can miss
tools and can flag ones that are guarded.

Options:
  --json           Machine-readable output.
  --user-configs   Also read your user-level MCP configs (Claude Desktop, Claude Code, Cursor, VS Code).
  -h, --help       This help.

Exit codes: 0 no gaps, 1 gaps found, 2 usage error.

Docs: https://github.com/avinashgaurav/taintwall/blob/main/docs/check.md`;

export interface Io { out: (t: string) => void; err: (t: string) => void }

export async function runCli(argv: string[], io: Io, extra: Pick<CheckOptions, "homeDir" | "appData"> = {}): Promise<number> {
  const [sub, ...rest] = argv;
  if (sub === "-h" || sub === "--help" || sub === "help") { io.out(HELP); return 0; }
  if (sub !== "check") {
    io.err(sub ? `taintwall: unknown command "${sub}"\n\n${HELP}` : HELP);
    return 2;
  }
  let json = false;
  let userConfigs = false;
  const positional: string[] = [];
  for (const a of rest) {
    if (a === "--json") json = true;
    else if (a === "--user-configs") userConfigs = true;
    else if (a === "-h" || a === "--help") { io.out(HELP); return 0; }
    else if (a.startsWith("-")) { io.err(`taintwall check: unknown option ${a}`); return 2; }
    else positional.push(a);
  }
  if (positional.length > 1) { io.err("taintwall check: give at most one path"); return 2; }
  const path = positional[0] ?? ".";
  try { statSync(path); } catch { io.err(`taintwall check: no such file or folder: ${path}`); return 2; }
  try {
    const report = await runCheck(path, { userConfigs, ...extra });
    io.out(json ? JSON.stringify(report, null, 2) : formatReport(report));
    return report.gaps.length ? 1 : 0;
  } catch (e) {
    io.err(`taintwall check: ${(e as Error).message}`);
    return 2;
  }
}
