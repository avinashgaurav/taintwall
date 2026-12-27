# taintwall check

[Back to the README](../README.md)

taintwall only protects the tool calls that go through it: an adapter in your code, or the MCP proxy in front of a
server. A tool that skips it runs with no check. `taintwall check` looks through a project and lists the tools that
seem to skip it, so you can see the gaps.

It only reports. It changes nothing and blocks nothing.

```bash
npx -y -p taintwall taintwall check            # the current folder
npx -y -p taintwall taintwall check ./my-app   # another folder
npx -y -p taintwall taintwall check --json     # for scripts and CI
npx -y -p taintwall taintwall check --user-configs
```

If taintwall is installed in the project, `npx taintwall check` works too.

## It is a heuristic

It reads names and imports. It does not run your code or follow values from one variable or file to another. So:

- **It can miss tools.** A tool built in a way it does not know, a framework it does not cover, or a tool list made
  far from its imports will not show up. "No gaps found" does not prove every tool is guarded.
- **It can flag tools that are guarded.** If you guard calls yourself with `guard.check` and `guard.observe`, or through
  a helper of your own, it cannot see that. Mark those with an ignore comment (below).

Treat the report as a list to look at, not a verdict.

## What it looks for

**MCP servers in client configs.** It reads `.mcp.json` (Claude Code), `.cursor/mcp.json`, `.vscode/mcp.json`,
`claude_desktop_config.json` and `.claude/settings.json` anywhere in the folder. With `--user-configs` it also reads
your own configs in their usual places: Claude Desktop (macOS, Windows, Linux), `~/.claude.json` (Claude Code),
`~/.claude/settings.json`, `~/.cursor/mcp.json` and the VS Code user `mcp.json`.

- A server that runs a local command is a gap unless the command runs `taintwall-mcp` (`npx -y taintwall-mcp ...`,
  `npx -y -p taintwall taintwall-mcp ...`, or a global `taintwall-mcp`).
- A remote server (a `url`, or type `http` or `sse`) is always a gap: the proxy only works with servers that run over
  stdio, so it cannot cover it.
- Servers marked `"disabled": true` are skipped.

**Tool definitions in JS and TS files**, for each framework taintwall has an adapter for:

| Framework | What counts as a tool | Adapter it looks for |
|---|---|---|
| Vercel AI SDK | `tool(...)`, `dynamicTool(...)`, an MCP client | `guardVercelTools` |
| Claude (Anthropic SDK) | an object with `input_schema`, `betaZodTool(...)` | `guardClaudeTools`, `claudeToolResult` |
| Gemini | `functionDeclarations`, `mcpToTool(...)` | `geminiFunctionResponses` |
| OpenAI API | `{ type: "function", ... parameters }`, `zodFunction(...)` | `openaiFunctionCallOutputs`, `openaiChatToolMessages` |
| OpenAI Agents SDK | `tool(...)`, MCP servers | `guardAgent`, `guardAgentsTools` |
| LangChain.js | `tool(...)`, `DynamicStructuredTool`, `DynamicTool`, a class that extends `StructuredTool` or `Tool` | `guardLangChainTools` |
| Firebase Genkit | `ai.defineTool(...)` | `guardGenkitTools` and `genkitGuard` (both) |
| Google ADK | `new FunctionTool(...)`, `McpToolset` | `adkGuard` |
| Strands Agents | `tool(...)`, `FunctionTool`, `ZodTool`, `McpClient` | `strandsGuard` |

A tool only counts when the file imports that framework. It is covered when the same file calls the matching
adapter. If only another file in the project calls it, the tool is counted as covered but marked "only by an adapter
in another file": check that the tool really goes through it. OpenAI hosted tools (`webSearchTool()` and the like) run
on OpenAI's side, so no adapter can guard them: they are always listed.

It skips `node_modules`, `dist`, `build`, `.git` and similar folders, files over 1 MB, and stops after 5,000 files. The
report says when it skipped or stopped.

It uses the TypeScript compiler to read files when the `typescript` package can be loaded (from your project or next
to taintwall), and a simpler reader otherwise. Both ignore code in comments and strings.

## Secrets

Config files often hold API keys. The report never prints `env` values or headers. In commands and URLs it hides
anything that looks like a token, the value after a flag like `--token` or `--api-key`, `NAME=value` pairs with a
secret-sounding name, and URL query strings and passwords.

## Ignoring a tool

Put `taintwall-check: ignore` in a comment on the line of the tool, or the line above it. Put
`taintwall-check: ignore-file` anywhere in a file to skip the whole file. The report counts how many were skipped.

```ts
// taintwall-check: ignore (this loop calls guard.check itself)
const lookup = tool({ ... });
```

## Output and exit codes

The normal report is grouped by file, one line per gap with its line number and a one-line fix, then a summary.
`--json` prints the same as JSON: `gaps` (file, line, kind, framework, name, message, fix), `covered`, `ignored`,
`notes`, `scanned` and `summary`.

| Exit code | Meaning |
|---|---|
| 0 | No gaps found |
| 1 | Gaps found |
| 2 | Usage error (unknown option, no such path) |

So `taintwall check` can fail a CI step when a new unguarded tool shows up.
