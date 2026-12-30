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
npx -y -p taintwall taintwall check --lenient    # trust adapter calls in other files
```

If taintwall is installed in the project, `npx taintwall check` works too.

## It is a heuristic

It reads names and imports. It does not run your code or follow values from one variable or file to another. So:

- **It can miss tools.** A tool built in a way it does not know, a framework it does not cover, or a tool list made
  far from its imports will not show up. "No gaps found" does not prove every tool is guarded.
- **It can flag tools that are guarded.** If you guard calls yourself with `guard.check` and `guard.observe`, or through
  a helper of your own, it cannot see that. Mark those with an ignore comment (below).
- **Results can differ a little by reader.** It reads files with the TypeScript compiler when taintwall can load
  `typescript`, and with a simpler reader otherwise. `--json` says which one ran in `engine`.

Treat the report as a list to look at, not a verdict. The report ends with the frameworks it recognises and what it
does not scan, so a quiet report is not read as a safe one.

**Not scanned:** Claude Agent SDK tools, MCP SDK clients in your own code, Mastra, plain tool objects in a file that
does not import their framework, and frameworks with no taintwall adapter.

## What it looks for

**MCP servers in client configs.** It reads `.mcp.json` (Claude Code, GitHub Copilot CLI), `.github/mcp.json`
(GitHub Copilot CLI), `.cursor/mcp.json`, `.vscode/mcp.json`, `.vscode/settings.json` (`mcp.servers`),
`claude_desktop_config.json`, `.claude/settings.json`, `.gemini/settings.json` and `.codex/config.toml` anywhere in
the folder. In `.mcp.json` and `.github/mcp.json` it reads `mcpServers`, or, when that key is missing, Copilot CLI's
bare form where each top-level key is a server. With `--user-configs` it also reads your own configs in their usual
places: Claude Desktop (macOS, Windows, Linux), `~/.claude.json` (Claude Code), `~/.claude/settings.json`,
`~/.cursor/mcp.json`, `~/.gemini/settings.json`, `~/.codex/config.toml`, the VS Code user `mcp.json` and
`settings.json`, and GitHub Copilot CLI's `~/.copilot/mcp-config.json` (or `$COPILOT_HOME/mcp-config.json` when
`COPILOT_HOME` is set). From `~/.claude.json` it reports only the servers of the folder you check; add
`--all-projects` for every project.

- A server that runs a local command is a gap unless it runs `taintwall-mcp` exactly: `npx -y taintwall-mcp ...`,
  `npx -y -p taintwall taintwall-mcp ...` (an `@version` is fine), the same through `pnpm dlx`, `yarn dlx`, `bunx` or
  `cmd /c`, a bare `taintwall-mcp` found on PATH, `.../node_modules/.bin/taintwall-mcp`, or
  `node .../node_modules/taintwall/dist/mcp/bin.js`, where that `node_modules` is inside the folder you check or in
  the global npm prefix (anywhere else it is an "unverified binary"). It must be followed by `--` and the server command;
  before `--` only the proxy's own options are allowed (`--config`, `--preset` with a built-in preset name such as
  `filesystem`, `github`, `slack` or `postgres`, `--dir`, `--env-secret`, `--secret-store`, `--secret-dir`, `--quiet`).
  For a remote server it may instead have `--remote <url>` with no `--` and no command, plus `--header`,
  `--remote-timeout`, `--remote-allow` and `--remote-private`; the address must be one the proxy accepts (https, or http on localhost) and every header one it
  accepts (no raw key), or it is a gap. A look-alike
  name (`evil-taintwall-mcp`) or a shell line that mentions it is a gap. A path outside `node_modules`
  (`/tmp/x/taintwall-mcp`) is listed as "unverified binary", and `PATH` or `NODE_OPTIONS` in the server's env as an
  "env override", since either could make something else run.
- With a custom `--registry` (or `npm_config_registry` in its env), the server is listed as "unverified registry":
  the check cannot tell what package that registry serves.
- A remote server (a `url`, or type `http` or `sse`) is a gap. The fix is to run it through the proxy:
  `npx -y taintwall-mcp --config <file> --remote <its url> [--header "Authorization: Bearer @secret:<name>"]` (see
  [Remote servers](mcp-proxy.md#remote-servers)). A server that needs an interactive OAuth sign-in can't go through the
  proxy yet; you can accept it (below).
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

A tool only counts when the file imports that framework. An adapter only counts when it is imported from `taintwall`
or `taintwall/...` (a function of your own with the same name does not).

- **Covered:** the tool is passed into the adapter call in its file, directly or through a variable that holds it.
  Only this counts as covered by default.
- **Possibly covered (a gap):** the check saw an adapter, but not this tool going into it. Either its file calls the
  adapter with other things (plugins on ADK and Strands, or your own loop for Claude, Gemini and OpenAI often look
  like this), or only another file calls the adapter. A call like `guardVercelTools(guard, {})` next to an unguarded
  `generateText` is exactly what this catches. Look at each one: if the tool really goes through the adapter, add an
  ignore comment.
- **`--lenient`** counts both kinds of "possibly covered" as covered instead. Use it when you trust that every
  adapter call in the project wraps all the tools near it. Adapter calls in test, spec, example, docs and fixture
  paths never count for other files, even with `--lenient`.

OpenAI hosted tools (`webSearchTool()` and the like) run on OpenAI's side, so no adapter can guard them: they are
always listed.

It skips `node_modules`, `.git` and `dist`. It also skips `build`, `out`, `vendor`, `coverage` and similar folders, and
says so in a note. It follows links inside the folder (each folder once) but never outside it, and notes the ones it
skipped. A config file that is a link to outside the folder (to your dotfiles, say) is not read and makes the scan
incomplete; check it by its real path. It does not read pipes or devices. Files over 1 MB are not read, and it stops after 5,000 files: both make the
scan incomplete (exit code 3).

It uses the TypeScript compiler when taintwall can load the `typescript` package from its own install. It never loads
it from the folder you check, since that would run code from a project you may not trust. Without it, a simpler reader
is used. Both ignore code in comments and strings.

## Secrets

Config files often hold API keys. The report never prints `env` values or headers. Of a command line it shows the
command, long flag names (`--api-key=[hidden]`), the first two characters of a short flag (`-p[hidden]`, since
`-pPassword` glues a value on), subcommand words like `run`, and the first script or package argument when it
passes a strict check. Every other argument prints as `[hidden]`, and so does the value after any flag that is not a known
switch (`--pass hunter` prints as `--pass [hidden]`) or after an argument with a secret-like name (key, token,
secret, pass, pin, auth, credential). URLs keep only
the host and plain path parts. Server names and file paths go through taintwall's redaction too.

## Ignoring a tool

Put `taintwall-check: ignore` in a comment on the line of the tool, or the line above it. Put
`taintwall-check: ignore-file` anywhere in a file to skip the whole file. The report counts how many were skipped.

```ts
// taintwall-check: ignore (this loop calls guard.check itself)
const lookup = tool({ ... });
```

These comments are plain text in your code, so anyone who can change the code (a contributor, or a coding agent that
read a prompt injection) can add one. Review them like any other change.

## Accepting an MCP server

A remote server that needs an interactive OAuth sign-in can't be covered by the proxy yet. To accept one (or any other gap) so CI can pass, add `taintwall-check.json` at the
root of the folder you check. Each entry needs a reason:

```json
{ "accept": [
  { "server": "linear", "reason": "read-only API, reviewed 2026-12" },
  { "file": "~/.cursor/mcp.json", "server": "search", "reason": "public search only" }
] }
```

Without `file`, an entry applies to configs inside the folder only, never to user-level ones. With `file`, it applies
to that config, written as the report shows it. Accepted servers are listed as accepted, not as gaps. An entry with no
reason makes the scan incomplete, and an entry that matched nothing is noted.

## Output and exit codes

The normal report is grouped by file, one line per gap with its line number and a one-line fix, then a summary.
`--json` prints the same as JSON: `gaps` (file, line, kind, framework, name, message, fix), `covered`, `accepted`,
`ignored`, `notes`, `incomplete` (the reasons the scan did not see everything), `scanned`, `summary`, `engine` and
`root`. `root` is the absolute path of the folder checked, so do not publish the JSON if that path is private.

| Exit code | Meaning |
|---|---|
| 0 | No gaps found, and everything was read |
| 1 | Gaps found |
| 2 | Usage error (unknown option, no such path, not a regular file or folder) |
| 3 | Scan incomplete: a config could not be read or parsed, a file was too large, the file limit was hit, or a folder could not be read. Wins over 1, so a partial scan is never read as clean. |

So `taintwall check` can fail a CI step when a new unguarded tool shows up.
