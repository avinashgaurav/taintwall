# Changelog

## 0.9.0 (2026-12-31)

- **Antigravity CLI hook.** `taintwall hook antigravity` brings the taint and secret guard to Google Antigravity CLI
  (the Gemini CLI replacement), and `taintwall init antigravity` prints its `hooks.json` snippet. Tested for real with
  `agy -p` on Antigravity CLI 1.6.7. It answers with `force_ask` (a plain `ask` is skipped after "Always Allow") and
  always exits 0 with JSON, since Antigravity lets a call through when a hook fails. Found in testing:
  `--dangerously-skip-permissions` approves asks, so set `secretReads` and `secretsOut` to `deny` if you use it.
- **`taintwall check` reads Antigravity's MCP configs:** a project's `.agents/mcp_config.json`, and
  `~/.gemini/config/mcp_config.json` with `--user-configs`.
- Docs: Codex hooks are trusted in `/hooks`, per OpenAI's docs.

## 0.8.0 (2026-12-30)

Secret guard for coding agents, hooks for Codex CLI and Copilot CLI, token checks, `taintwall init` and
`taintwall audit export`. No breaking API changes. **One behaviour change:** the Claude Code hook's secret guard is on
by default, so after upgrading you get prompts before Claude reads `.env` and keys or sends a secret out; set
`"secretReads": "allow"` and `"secretsOut": "off"` in `claude-code.json` for the 0.7.0 behaviour. The settings
snippet's matchers grew; run `taintwall init claude-code` to see them.

- **Codex and Copilot hooks tested for real** (`codex exec` on Codex CLI 0.180.0, `copilot -p` on Copilot CLI 1.0.129;
  interactive trust prompts not tested). The docs and `taintwall init`
  now warn about what testing found: both agents skip a hook you have not trusted, without an error. Codex needs the
  hook trusted once (and `codex exec --trust` for a project's `.codex/hooks.json`); Copilot needs the folder in
  `trustedFolders` for `.github/hooks/`. Each comes with a one-line check that the hook runs.
- README: a short demo of the Claude Code hook's prompts (secret read, secret going out, a risky command after
  outside text), drawn from the hook's real output.
- **`taintwall audit export`.** One file an auditor can read, from the Claude Code, Codex and Copilot hook logs (and
  any `audit.jsonl` named with `--file`): each log with its hash-chain result (checks out, or which entry was changed,
  inserted, reordered or removed from the middle) and its last entry, counts by agent and outcome, and every event. Markdown (default), CSV or JSON;
  `--since`, `--out` (keeps an existing file unless `--force`). Read-only. Exit 1 if a chain is not intact. See
  docs/audit-export.md.
- **Token check for Slack, GitHub Enterprise, GitHub's remote server and cloud keys.** `taintwall-mcp` now checks a
  Slack server's token (one `auth.test` call to Slack) and flags admin, impersonation and workspace-changing scopes;
  checks GitHub Enterprise Server tokens against that server's own API; checks the token sent to GitHub's remote MCP
  server (`--remote` to api.githubcopilot.com) against api.github.com, the one documented exception to per-server
  secrets; and notes, offline, long-lived AWS, Google and Azure keys it hands a server from the secret store.
  `--token-check warn|hold|off` covers them all.
- **`taintwall init claude-code | codex | copilot`.** Prints the hook settings for that agent with the right command for
  this machine (`taintwall` when installed, else a pinned npx), the file to paste them into (`--project` for a
  repository), and whether that file already runs taintwall. It reads the file but never writes it. `--json` prints
  only the snippet. An installed `taintwall` older than this version, or one that does not run, falls back to the
  pinned npx form with a note. New `taintwall --version`.
- **Faster hook start.** `taintwall` loads only the code of the command it runs, so each hook call starts about 15 ms
  sooner (about 44 ms instead of 58 on a laptop, where Node alone takes about 28). A broken install now makes the
  hook exit 2, which blocks the call, instead of crashing before it starts.
- Fixed a test that failed now and then (a request left over from an earlier test was counted).
- **Over-broad GitHub token check in `taintwall-mcp`.** For a GitHub server (`--preset github`, or a command naming
  github), the proxy asks GitHub which scopes the server's token has (one `GET /user`; the token goes only to
  api.github.com) and warns, in plain words, about scopes an agent rarely needs: `delete_repo`, `admin:org`,
  `workflow`, webhook and key admin, and others. `--token-check hold` also makes every tool that is not read-only wait
  for your OK; `--token-check off` skips it. Fine-grained tokens are noted, not flagged. See docs/mcp-proxy.md.
- **Hooks for Codex CLI and Copilot CLI.** `taintwall hook codex` and `taintwall hook copilot` run the Claude Code
  hook's taint and secret guard for those agents, with each agent's input and output shapes, their own config
  (`~/.taintwall/codex.json`, `copilot.json`) and state folders. Codex hooks cannot ask (Codex runs the tool on an
  "ask"), so a call that needs your OK is blocked and held; Codex is told only to ask you to run
  `taintwall hook codex --pending`, which shows each held call in full (redacted) with a fresh code (hold files keep
  only its hash), and `taintwall hook codex --approve <code>` lets that exact call through once, within 10 minutes.
  Holds are signed and checked, at most 10 waiting per session; a call too long to show in full is refused. Codex
  commands that plainly reach taintwall are denied (a speed bump; Codex's sandbox is the wall). Unknown Codex tools are checked as shell
  commands, and `apply_patch` file by file. Copilot hook entries pass `--event pre|post|failure` (camelCase payloads
  name no event); PascalCase events are read by name; tool names are mapped, unknown tools need an OK once tainted,
  and the answer carries Copilot's top-level `permissionDecision`. Edits to Codex or Copilot hook settings now get a
  warning in every hook's prompt. See docs/agent-hooks.md.
- **Secret guard for coding agents, starting with Claude Code.** `taintwall hook claude-code` now also guards secrets,
  from the first call of a session (no taint needed):
  - Reading a secret file (`.env`, `.envrc`, `~/.ssh/`, `~/.aws/credentials`, gcloud, Azure, kube and Docker
    credentials, `.pem`, `.key`, `.netrc`, `.npmrc`, `credentials.json`, service account JSON, Terraform state, ...)
    with `Read` or `Grep`, or a shell command that reads one or prints secrets (`cat .env`, `printenv`,
    `echo $API_KEY`), asks first. `secretReads`: `ask` (default), `allow` or `deny`.
  - A call whose input holds a secret value (from the project's `.env` files or a secret-named environment variable;
    also base64, base64url, URL-encoded or hex) or a known key shape asks first: Bash, WebFetch, WebSearch, MCP tools,
    and Write or Edit (except into a secret file itself). So does a network command that uses a secret file or
    variable (`curl -d @.env`). `secretsOut`: `ask` (default), `deny` or `off`.
  - Once a session has read secrets (a secret file, or a tool result holding a known secret value or a private key),
    calls that can send data out ask first: web fetch and search, MCP tools not in `trustedTools`, network commands,
    and `git push`, `npm publish`, `docker push`, `gh`, mail and raw sockets. `askAfterSecretRead: false` turns this off. Recorded per session next to the taint record; `--status`, `--clear` and
    `--clear-all` cover it.
  - Prompts and the audit log name the file, variable or kind, never the value. Values are read on each call and
    kept in memory only. `.env` values whose names don't say they are secrets count only if they look random.
    `secretPaths` and `allowSecretPaths` add or exempt files; `secretScanTools` picks the tools.
  - **New prompts by default.** Upgrading users get prompts for the cases above; set `"secretReads": "allow"` and
    `"secretsOut": "off"` for the 0.7.0 behaviour. The settings snippet's matchers grew (`Read|Grep` for
    PostToolUse; `WebSearch|Read|Grep|mcp__.*` for PreToolUse); see docs/claude-code-hook.md.
  - New exports, for guarding other agents: `isSecretPath`, `isSecretVarName`, `commandSecretUse`, `usesSecrets`,
    `loadSecretValues`, `findSecrets` and `secretShapes`.

## 0.7.0 (2026-12-30)

No breaking API or CLI changes; every new feature is opt in. `taintwall check` reads more client configs (Copilot), so it may report new gaps in a repo that was clean before. Release automation (RELEASING.md) and the taintwall-mcp wrapper now live in this repo.

- **MCP proxy: remote servers over Streamable HTTP.** `taintwall-mcp --remote https://mcp.example.com/mcp` guards a
  remote MCP server with the same pipeline as stdio (taint, approvals, redaction, logs, alerts); the client still talks
  stdio to the proxy. https only (plain http only for localhost); keys only through `--header "Name: @secret:<name>"`,
  allowed per origin with `taintwall-mcp secret allow <name> --remote <url>`, never raw on the command line, and
  scrubbed from output and logs. Session ids, the protocol version header, JSON and SSE answers, stream resumption
  with `Last-Event-ID`, the server's GET stream and `DELETE` on close are handled. Only same-origin 307/308
  redirects are followed. A public address must not resolve to a private, loopback, link-local or metadata address
  (`--remote-private` for LAN servers). Time limit for every request, answer included (`--remote-timeout`, default
  120 seconds; keep-alives don't extend it), and a byte budget, event cap and 8 MB event cap per SSE stream; any transport failure is an error for the requests it carried.
  Sampling, roots and elicitation requests from the remote server are refused unless `--remote-allow` names them,
  and only safe notifications pass. Servers that need an interactive OAuth
  sign-in aren't supported yet. No new dependencies. `TAINTWALL_SECRET_DIR` moves the secrets to a scratch folder for
  tests (file store only while set).
- **`taintwall check`: remote servers can now be covered.** `taintwall-mcp --remote <url>` (with an accepted address
  and headers) counts as covered, and the fix for a remote gap now suggests it.
- **`taintwall check` reads GitHub Copilot CLI configs.** In a project it now reads `.github/mcp.json`, and in
  `.mcp.json` and `.github/mcp.json` also Copilot's bare form (each top-level key a server). With `--user-configs` it
  reads `~/.copilot/mcp-config.json`, or `$COPILOT_HOME/mcp-config.json`. Local servers not run through
  `taintwall-mcp` are gaps and remote ones are remote gaps, as for the other clients. The taintwall-mcp detection
  now also accepts `--preset <name>` (only built-in presets: `filesystem`, `github`, `slack`, `postgres`),
  `--env-secret`, `--secret-store` and `--secret-dir` before `--`; before, a server guarded with a preset was
  wrongly reported as a gap.
- **Approve from your phone: `telegramApprover`.** Sends each held call to your private Telegram chat with Approve and
  Deny buttons (redacted card: tool, arguments, why it was held, injection score). Long polling with the global
  `fetch`, no webhook and no new dependency. Only presses of its own buttons count, from the configured chat and user
  ids; message text is never read. Each button carries a one-time token bound to the approval id and the exact call
  hash, and a press goes through the normal signed, single-use, expiring approval path. Cards are one line per value (no forged lines), cut-short or over-long cards offer only Deny, presses on edited cards are ignored, and errors leave the call held. In
  the MCP proxy: `--approver telegram`, the bot token from `taintwall-mcp secret set telegram-bot-token` and ids in
  `approvals.telegram`. See docs/approvals.md.
- **MCP proxy: `--preset github`, `--preset slack`, `--preset postgres`.** Built-in tool levels for more servers, so
  their calls don't all wait for a person. `github` covers the official `github/github-mcp-server` (v2.4.2 default
  toolsets) and the archived `@modelcontextprotocol/server-github`: reads run and taint; opening, editing and
  commenting run until the session is tainted; `push_files`, `create_or_update_file`, `delete_file`,
  `merge_pull_request`, `delete_repository`, approving a pull request and submitting a pending review always ask. `slack` covers
  `@modelcontextprotocol/server-slack` and `@zencoderai/slack-mcp-server`: reads run and taint, posting always asks.
  `postgres` covers `@modelcontextprotocol/server-postgres`: `query` runs freely only for one read statement with no
  write words and only a short list of safe function calls, since the server's read-only transaction can be ended with
  `COMMIT;`; anything else always asks. Tools a preset doesn't
  list still wait for a person. `--preset filesystem` is unchanged. No email preset: no widely used, maintained stdio
  email server. See docs/mcp-proxy.md.
- **Claude Code hook.** `taintwall hook claude-code` guards Claude Code's own tools, which the MCP proxy does not
  see. Added by hand as both a PostToolUse and a PreToolUse hook in settings.json (the docs give the snippet;
  taintwall never writes it). After a tool that brings in outside text (`WebFetch`, `WebSearch` and MCP tools by
  default, plus Bash commands that read the network such as `curl`, `gh issue view` and `git pull`, configurable,
  and failed calls through PostToolUseFailure) the session is tainted, with an injection score. After that, risky tools (`Bash`, `PowerShell`,
  `Monitor`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit` by default) get `ask`, so the person sees Claude Code's
  permission prompt with the source tool and score (URLs, commands and paths stay in the audit log, since Claude can
  read the reason in `-p` runs); a `WebFetch` with data in its query string asks too, naming the host. Before taint it
  prints nothing. It never answers `allow`; it answers `deny` only for configured hard blocks. One record per
  session in `~/.taintwall/claude-code/` (atomic writes, file lock); damaged or unreadable records, unreadable hook
  input and a bad config all count as tainted; if a record cannot be written, a marker makes every session tainted
  until `--clear-all`. Reasons are redacted; every taint, prompt, block and clear goes to a
  hash-chained audit log. `--status` lists tainted sessions and `--clear <session>` resets one. Optional config in
  `~/.taintwall/claude-code.json`. See docs/claude-code-hook.md.

- **Gemini CLI extension.** The repository is now a Gemini CLI extension:
  `gemini extensions install https://github.com/avinashgaurav/taintwall`. It adds one MCP server,
  `filesystem-guarded` (the filesystem server for the workspace behind `taintwall-mcp --preset filesystem`), a
  context file (`TAINTWALL.md`) that tells the model a held call needs a person and to retry the exact call after
  approval, and two commands: `/taintwall:check` and `/taintwall:approvals` (lists waiting requests; never approves).
  Every package it runs is pinned (`taintwall-mcp@0.7.0`, `taintwall@0.7.0`,
  `@modelcontextprotocol/server-filesystem@2.6.0`); a test fails if the pins or the manifest version drift from
  package.json. Approvals happen in a terminal, since Gemini CLI does not offer MCP elicitation yet. Gemini CLI's
  built-in tools are not guarded; the docs show a Gemini policy file that denies its own `write_file` and `replace`
  tools and shell commands that answer an approval. The extension files are not in the npm package. See
  docs/mcp-proxy.md.

## 0.6.0 (2026-12-29)

No breaking changes; the new adapter is opt in.

- **New adapter: your own MCP server.** `mcpServerGuard` from `taintwall/adapters/mcp-server` is a `tools/call`
  middleware for servers built on the official MCP TypeScript SDK v2 (`@modelcontextprotocol/server` 2.6 or later):
  `mcp.server.use("tools/call", mcpServerGuard(guard, run))`. Every tool call is checked against the policy; a
  blocked or waiting call does not run and comes back as an `isError` tool result with the usual
  `waiting_for_approval` or `blocked` JSON; results taint and are redacted (image and audio data and blobs pass
  through). With `answers`, the model calls the tool again after the person answers and the approved exact call runs
  once. `mcpSessionRuns` keeps one run per session, so taint carries across a session's calls. Only `tools/call`
  is gated; `mcpServerReadGuard` redacts and taints `resources/read` and `prompts/get` results (no gating). The SDK marks its
  middleware as experimental. `@modelcontextprotocol/server` is a new optional peer dependency. See docs/adapters.md.
- Examples: `examples/adk-quickstart.ts`, a Google ADK agent with three tools behind the ADK plugin. It runs
  without an API key (a scripted model) and uses Gemini when `GEMINI_API_KEY` or `GOOGLE_API_KEY` is set. See
  docs/adapters.md.
- README: a listing badge for Sagargupta16/awesome-mcp-servers.

## 0.5.3 (2026-12-28)

- README: one logo everywhere, on a white tile, so it shows on npm's dark theme. No library code changes.

## 0.5.2 (2026-12-28)

- README: badges for every place taintwall is listed (MCP Registry, Glama, mcpservers.org, awesome-mcp-servers,
  awesome-ai-security-tools), plus a CodeQL badge and an npm badge for taintwall-mcp. This release puts them on the
  npm page.
- Repository: vitest 4 for the test suite, Dependabot set to skip updates that would break Node 20 or the build, and
  actions/checkout and actions/setup-node 7. No library code changes.

## 0.5.1 (2026-12-27)

- README: the taintwall logo at the top (with a dark-mode version). Brand files live in `docs/assets`.
- Repository: Dependabot updates and CodeQL code scanning. No library code changes.

## 0.5.0 (2026-12-27)

No breaking API changes; the new library features are opt in. Three things can show up without opting in: `BlockCode`
gains `audit_failed` and `AuditEvent.outcome` gains `"alert"` (a `switch` that must cover every case needs a branch
for each), and a failed audit write is now reported with `console.error` once per distinct error instead of staying
silent. In the MCP proxy, alerts are on by default; in the library they are off until you pass `alerts`.

- **Alerts on unusual tool use, opt in.** `createGuard({ alerts: { onAlert, rules? } })` calls `onAlert` when a
  requester has many blocked calls (5 in 60 seconds), many new approval requests (10 in 10 minutes), a tool result with
  a high injection score, a run near or over its hop, depth or time budget, tools not in the policy, or the exact
  denied call asked for again (3 times). Each rule has its own threshold and window, or `false` to turn it off. A
  backstop across all requesters catches floods. The alert text is redacted and capped and is never built from
  arguments. `onAlert` never changes a decision and is not waited for; errors are caught and it is time-boxed. When it
  is busy, alerts are dropped without muting the kind, audited, and counted in the next alert. Counters are bounded in
  memory. `guard.flushAlerts()` waits for pending alerts before exit. See docs/production.md.
- **New audit outcome `"alert"`.** With an audit sink, each alert (and each dropped alert) is written as an audit
  event with outcome `"alert"`. Code that switches on `AuditEvent.outcome` should handle it.
- **MCP proxy:** alerts are on by default. They print to stderr on one line (free text JSON-quoted), even with
  `--quiet`, and are flushed on shutdown. `"alerts": false` in the config turns them off; `"alerts": { "rules": { ... } }`
  changes them.
- **Tamper-evident audit log.** New `auditChain` guard option (off by default). Each audit event gets `seq`, `prev`
  and `hash` (HMAC-SHA256, keyed from `approvals.hashKey` or `auditChain: { key }`, 16 bytes or more), kept in one
  chain per store. A chain id is hashed into the first entry.
- `guard.verifyAudit()` and `verifyAuditChain(entries, key)` never throw. They return `{ ok: true, checkpoint }` or
  the first bad index with a reason: changed, deleted, reordered, inserted, unreadable, genesis_mismatch (wrong
  chain id), or truncated (with a saved checkpoint).
- New `onAuditError` option: audit write failures are no longer silent (default `console.error`, once per distinct
  error). New `auditFailClosed` option blocks calls (code `audit_failed`) when the audit write fails. Default stays
  fail open. `BlockCode` gains `audit_failed`: a `switch` over `BlockCode` that must cover every case needs a branch
  for it.
- New `AuditStore` (optional in `Stores`): memory, `FileAuditStore` (lock file) and Postgres (one append at a time
  per process, unique `seq` and retry across servers). Safe with many parallel writers.
- Postgres: new `taintwall_audit` table, used only with `auditChain`. If you turn it on, run `migrate(sql)` again;
  nothing else changes. No new dependencies.
- **MCP proxy: `--preset filesystem`.** Built-in tool levels for `@modelcontextprotocol/server-filesystem`, so a setup
  that can't ship a config file (a shared template) no longer makes every read wait for a person. Reads and listings
  run and taint the session (your files can hold outside text); `get_file_info` and `list_allowed_directories` don't
  taint; `write_file`, `edit_file` and `create_directory` are writes (they ask once the session is tainted), and
  `edit_file` also taints because its diff shows the file's text;
  `move_file` always asks; any tool the preset doesn't list stays critical. A tool listed in `--config` replaces the
  preset's settings for that tool. An unknown preset name is refused with the list of presets. While the session is
  clean, writes can overwrite any file in the server's folders: docs/mcp-proxy.md shows a `paths.deny` list for
  `.git`, shell startup files and editor settings.
- The stderr hint printed when no config is given now reads "no --config or --preset given", and start-up errors no
  longer repeat the "taintwall-mcp:" prefix.
- **MCP proxy: Windows batch files start (experimental).** On Windows, `npx` is `npx.cmd`, which can't run without
  `cmd.exe`, so `taintwall-mcp -- npx -y some-server` never started the server. The proxy now finds the command on
  PATH (absolute folders only, never the current folder, and only `.com`, `.exe`, `.bat` or `.cmd`; a name it can't
  find is refused) and runs a `.cmd` or `.bat` through `cmd.exe /d /s /v:off /c` by its full path, with every argument
  quoted and every `cmd.exe` special character escaped (the cross-spawn approach, no new dependency), and with
  `NoDefaultCurrentDirectoryInExePath=1`. An argument with `"`, `%`, `!`, a control character or a fullwidth quote is
  refused, because `cmd.exe` can't pass it through a batch file safely. A `.exe` still runs directly, with no shell,
  and nothing changes on macOS or Linux. Windows support is experimental: the escaping is tested with Windows simulated, not yet on a real Windows machine.

## 0.4.0 (2026-12-27)

No breaking changes: everything new is opt in, and `typescript` is an optional peer used only by `taintwall check`.
One internal change you may notice in a debugger: `guard.call` now runs each tool inside a run context, and the
guard's own store and audit calls are marked internal (custom stores are wrapped in a proxy). No code change is needed.

- **MCP proxy: keep keys out of the AI app's config.** The proxy can hold a server's API keys and pass each one only to
  a server command you allowed, so the client's config doesn't hold them.
  - `taintwall-mcp secret set <name>` saves a key (asked for, or read from stdin; never from the command line).
    `secret list` shows names, `secret delete` removes one.
  - `taintwall-mcp secret allow <name> -- <server command>` (in a terminal, after typing `yes`) lets that exact
    program and arguments get the key. `secret allow --list` and `secret revoke` manage it. Any other command does
    not start, and the proxy prints the `allow` command to run.
  - Use a key with `"env": { "GITHUB_TOKEN": { "secret": "github" } }` in the config or `--env-secret GITHUB_TOKEN=github`.
    If a key is missing or not allowed, the server does not start.
- Keys live in the macOS Keychain (written through `security -i` on stdin; by default macOS asks each time one is
  read, `--no-prompt` turns that off), the Linux Secret Service through `secret-tool`, or an encrypted file
  (AES-256-GCM, scrypt) anywhere else, Windows included. The file's passphrase can come from
  `TAINTWALL_SECRET_PASSPHRASE_FILE`. No new dependencies.
- Secrets, their names and their allowed commands always live in `~/.taintwall` under the real home folder (from the
  user database, not `$HOME`); `--dir` moves approvals only, so a changed client config can't plant its own list of
  allowed commands.
- A server that gets a key does not inherit the client's environment: it gets PATH and HOME recorded by
  `secret allow`, a few safe variables (locale, time zone, temp folder), names allowed with `secret allow --env NAME`,
  and its keys. `TAINTWALL_SECRET_*` variables never reach any server.
- An allow covers the program's real path, its arguments, and the content of every argument that is a local file;
  a changed file needs a new allow. Imported modules and npx-downloaded packages are not hashed. Replacing or deleting a key needs a terminal and a typed `yes`.
- Exact copies of a key sent back by the server (results, errors, notifications, its stderr) become `[secret]`.
- Limits: the server holds the key; programs running as you can still get it; scrubbing only catches exact copies.
  See docs/mcp-proxy.md.
- **Egress guard (`taintwall/egress-guard`), opt in.** taintwall only saw tool calls that went through it; if app code
  sent data out another way, it was never checked. `installEgressGuard(guard, { allow })` checks fetch, `node:http` and
  `node:https` requests, and TCP connections (`net.connect`, `tls.connect`, SMTP and database clients, the undici
  package) made in this Node process. In a tainted run, a request to a host not on the allow list needs a person's
  approval of that exact request (method, host, port, path, and the query by its hash), through the usual approvals,
  rate limits and audit. Mode "ask" (default) holds the request until the answer comes, then sends it or fails it with
  the approval id; mode "block" fails it at once, and the identical retry in the same run passes once after approval.
  Traffic with no run context is checked the same way while any run is tainted and not ended. Private and local
  addresses are refused in a tainted run unless listed, also when an approved name resolves to one. Wildcard allow
  entries must be spelled out with `wildcard: "i-control-every-subdomain"`, and are refused on shared platforms and
  public suffixes. A tainted run left idle stops counting after `taintedRunIdleMs`. The guard's own store connections
  are never held. Not covered: child processes, worker threads, native addons, other
  processes, DNS lookups, UDP, connections opened before the run was tainted, and references to fetch or http taken
  before install. See docs/egress-guard.md.
- `guard.withRun(run, fn)` and `guard.currentRun()`: mark which run the code in `fn` belongs to. Guarded tool calls set
  it by themselves.
- **`taintwall check`** (a new `taintwall` bin): lists the AI tools in a project that do not go through taintwall, so
  you can see what it does not protect. It only reports. It reads MCP client configs (Claude Desktop, Claude Code,
  Cursor, VS Code, Gemini CLI, Codex; your user-level ones with `--user-configs`) and flags every local server not run
  exactly through `taintwall-mcp`, every remote server (the stdio proxy cannot cover it; accept one in
  `taintwall-check.json` with a reason), and a custom registry. It reads JS and TS files and flags tool definitions
  for each framework taintwall has an adapter for (Vercel AI SDK, Claude, Gemini, OpenAI and the Agents SDK,
  LangChain.js, Genkit, Google ADK, Strands) unless a `taintwall` adapter is called on them. A tool not seen going
  into an adapter call (only another file calls it, or the call takes other things) is "possibly covered" (a gap)
  unless `--lenient`. Each gap has a line number and a one-line fix, or use
  `--json`. Exit code 0 means no gaps, 1 gaps, 2 a usage error, 3 an incomplete scan. Only arguments that pass a
  strict check are printed; env values, headers and anything else are hidden. It is a heuristic: it can miss tools and
  can flag guarded ones. It uses the TypeScript compiler when taintwall can load `typescript` (now an optional peer
  dependency), never from the scanned project. See docs/check.md.

## 0.3.1 (2026-12-23)

- **Redaction: numbers written in non-ASCII digits are caught (#32).** Before, Aadhaar, card, account, PAN and
  one-time code numbers written in Devanagari digits ("आधार २३४१ २३४१ २३४६") were never hidden, because the patterns
  only read ASCII digits. Now the text is matched on a copy where every Unicode decimal digit (all Indic scripts, Ol
  Chiki, Meetei Mayek, Tibetan, Arabic-Indic, Thai, Myanmar, fullwidth, mathematical bold and the rest) reads as its
  ASCII digit, and the result is written from the original: a hidden number becomes its placeholder, and every other
  digit (a year, a price, a phone number) stays as it was written. Checksums (Verhoeff, Luhn) run on the read digits,
  so a number that fails one stays visible. A kept account number (`keep: ["account"]`) comes back in its own digits.
- Hindi words count as the English ones do: "ओटीपी" / "ओटिपी", "कोड", "पिन", "पासवर्ड" (one-time codes), "आधार"
  (Aadhaar) and "खाता" with "संख्या", "नंबर", "नम्बर", "क्रमांक", "नं." or "सं." (account number). Phone numbers
  still stay, in any digits.
  This also applies to ASCII digits: text like "कोड 2024" or "पिन 1234" now has the number hidden, as "code 2024"
  already did. These Hindi words are new in this release.
- Under a sensitive JSON key (`account_number`, `card`, ...), a value with three or more non-ASCII digits is now
  hidden whole, as one with ASCII digits was.
- Known limit: which digit sets are read follows the Node runtime's Unicode tables, so Node 20 does not read digit
  sets added in Unicode 16.

## 0.3.0 (2026-12-23)

**Breaking:** LangGraph apps using `interruptApprovals` must send the pause's `nonce` back in the resume value (see below).

Other behaviour changes to know about when upgrading:

- `interruptApprovals` now throws at setup if the guard's `approvals.hashKey` is shorter than 16 bytes and no `secret` is passed.
- Redaction hides more than before (bracketed secret values, text with NULs), so redacted output can differ.
- The injection score reads up to 2 MB of outside text (was 60,000 characters), so scores on long input can differ.
- Run the MCP proxy with `npx -y -p taintwall taintwall-mcp ...` (the bin ships inside the `taintwall` package).

- **LangChain: approval replays are bound to the pause (#21). Breaking change to the resume value.** Each pause from
  `interruptApprovals` now carries a `nonce` (an HMAC of the request id and the LangGraph thread and namespace), and
  the resume value must send it back: `new Command({ resume: { ...signedAnswer, nonce } })`. Before, the step that
  replays a stored result when LangGraph runs the tools node again trusted any resume naming an earlier request for
  the same call: a stale or forged resume could tell the model an identical call was sent when it did not run, expire
  a waiting request, or decline a new one. Nothing ran without approval, but the model and the request list could be
  misled. Now a resume value with no nonce, or one from another request or an earlier step, is refused and the graph
  pauses again with the same request (with a `rejected` reason): nothing runs, nothing expires, and the approval is not
  used up. The duplicate request is expired only when an executed or declined result is returned. Outside a LangGraph
  task (no `thread_id` or `checkpoint_ns`) it refuses instead of pausing.
- New option `secret` (at least 16 bytes). Without it the nonce key is derived (HKDF) from the guard's
  `approvals.hashKey` when one is set, else it is random per process. Serverless, several servers, or a restart with a
  persistent checkpointer need one of the two. Pauses saved before the upgrade have no nonce and are paused again.
- Passing `secret: undefined` explicitly (an unset environment variable, say) now throws at setup, and a `hashKey`
  used for the nonce key must be at least 16 bytes. After 11 refused resume values for one pause, the request is
  cancelled and the model gets an error: that approval is lost.
- **Genkit**: `guardGenkitTools` (and `guardGenkitTool`) wrap Genkit tools so a call you make yourself, and a call from a
  `generate()`, prompt or resume without `genkitGuard` in `use`, goes through the guard too. Use both: with the
  middleware, each call is checked exactly once (the middleware gives the checked tool run a one-use pass, which tool
  arguments and nested tool calls cannot get). `genkitExecutors` runs approved calls with the original tools. If the pass does not reach the tool (a middleware
  after `genkitGuard`, or a Genkit version that copies the call), the call is refused with a "pass mismatch" reason
  and written to the audit log. `genkitExecutors` returns only a multipart tool's `output` and drops its content parts. Closes #22.
- **MCP proxy** (`taintwall-mcp`, a new bin): put the guard in front of any stdio MCP server, for Claude Desktop,
  Claude Code, Cursor or any MCP client, without writing code. Every message passes through unchanged except
  `tools/call`, which goes through the guard. Results are checked for taint and redacted (text only; binary data is
  left alone). `resources/read` and `prompts/get` answers count as outside text too. Anything that only looks like a
  tool call (wrong case, no id, a repeated key, a nested batch) is refused, and MCP tasks aren't passed on yet. The
  config is the library's own policy, budget, rate limit and path options as JSON (or a `.js` config for functions).
  Tools you don't list are `critical` and count as outside text. Every argument gets its own line on the approval
  card, and `taintwall-mcp show <id>` prints the full call. A call that needs a person returns
  an error result with the approval id; `npx -y -p taintwall taintwall-mcp approve <id>` (in a terminal) approves it, and the
  identical retry runs once. `deny` and `pending` too. Clients that support MCP elicitation are asked in the client.
  Approvals persist in a private file store (`~/.taintwall`, 0600, owner checked, atomic writes, a token lock) and stay
  bound to the exact tool and arguments. Finished requests keep no arguments on disk. No new runtime dependency. Docs: [docs/mcp-proxy.md](https://github.com/avinashgaurav/taintwall/blob/main/docs/mcp-proxy.md).

Fixes for [#25](https://github.com/avinashgaurav/taintwall/issues/25) (redaction and injection score).

- Redaction: a UPI id followed by `-text` or `.digit` (`sam@ybl-SAMEER`, `sam@ybl.5`) is now hidden. Emails such as
  `sam@ybl.co.in`, `sam@hsbc.com` and `support@jio.com` are still left alone. Known limit: a UPI id run into a word
  after a dot (`sam@ybl.Thanks`) still reads as an email.
- Redaction: a secret value that starts with `[` (`token=[hunter2xyz]`) is now hidden, and so is one with more after
  a placeholder (`token=[SECRET]hunter2`, `Bearer [SECRET]abc...`). A value that is exactly one of our placeholders
  (`[SECRET]`, `[PRIVATE KEY]`, `[REDACTED]` and the like) is left alone, so redacting text twice changes nothing.
  Other bracketed values that were skipped before, such as `[REDACTED_KEY]` or `[Circular]`, are now hidden as
  `[SECRET]` when they follow a secret key name.
- Redaction: a NUL character can no longer hide a secret. Text with NULs is read three times: with every NUL as a
  space (so `Bearer\0token` and `2341\02341\02346` are caught), with NULs inside a word deleted, and with every NUL
  deleted; the last two also need no word break
  before a key name or code word, so mixed forms (`x\0pass\0word=...`) are caught. That can hide a little more than
  usual in text that had NULs. NULs are still removed from the result.
- Injection score: look-alike senders under `.nic.in`, `.res.in`, `.gen.in`, `.firm.in`, `.ind.in` and `.mil.in`
  are now caught.
- Injection score: every piece is now read whole, up to 2 MB of outside text in all (was 60,000 characters, head
  and tail only). Past 2 MB the short pieces are read whole and the long ones share the rest, start and end. The
  HTML comment and data-link checks are now one pass, and every sender is checked (the brand list is worked out
  once per score), so scoring stays fast.

## 0.2.1 (2026-12-23)

- README: a clearer opening (what it does, an example attack, how it works, the benchmark result, every adapter) and what the name means. Status updated to 0.2.
- Tests: the speed checks use the fastest of 3 runs, so a busy machine doesn't fail them.
- No library code changes.

## 0.2.0 (2026-12-22)

Four new adapters. Each one has tests that run it against the real framework package. The
frameworks are optional peers: installing taintwall doesn't pull them in, and `undici` is still the only runtime
dependency. Details and limits for each: [docs/adapters.md](https://github.com/avinashgaurav/taintwall/blob/main/docs/adapters.md).

- **LangChain.js and LangGraph.js** (`taintwall/adapters/langchain`, `@langchain/core` ^1.5.0): `guardLangChainTools`
  wraps tools so every call goes through the guard. `interruptApprovals` pauses a LangGraph graph for approval and
  resumes it with the signed answer. Known limit: a tool that overrides `invoke` or `call` itself is not covered.
- **OpenAI** (`taintwall/adapters/openai`, `openai` ^5, ^6 or ^7 and `@openai/agents` ^0.25.0; tested on `openai` 6): helpers for the Responses API and Chat Completions, plus `guardAgent`,
  `guardAgentsTools`, `agentsExecutors` and `mcpExecutors` for the Agents SDK. The guard checks the input after the
  tool's own schema has parsed it. MCP servers used by a guarded agent are locked to guarded calls. Hosted tools
  can't be guarded. Known limit: an unguarded agent run inside a guarded tool can still use its own function tools.
- **Firebase Genkit** (`taintwall/adapters/genkit`, `genkit` ^1.45.0): `genkitGuard` returns generate middleware. A call that needs approval
  becomes a Genkit interrupt. Known limit: it covers only `generate()` calls that include it in `use`.
- **Google ADK** (`taintwall/adapters/adk`, `@google/adk` ^2.7.0): a plugin. Once a call is allowed its input is
  frozen, so nothing can change it before it runs, and the plugin must come first.

## 0.1.2 (2026-12-22)

- Shorter README: the details moved to pages in [docs/](https://github.com/avinashgaurav/taintwall/tree/main/docs). Links on
  the npm page now work. No library code changes (the imports test now also checks the docs pages).

## 0.1.1 (2026-12-22)

- **Strands Agents adapter** (`taintwall/adapters/strands`): a plugin on the SDK's before and after tool-call hooks.
  A call checked while a read is still running in the same run treats the run as tainted (fail closed). Text and JSON
  results are redacted block by block; other blocks from a read taint the run. `@strands-agents/sdk` (^1.29.0) is an
  optional peer.
- README: CI, npm and license badges.
- Source comments no longer name private file paths.

## 0.1.0 (2026-12-22)

First release.

- **Taint gating**: a run is marked tainted once it reads outside text; after that, risky tools need a person's
  approval. Taint can be carried across turns and is shared with helper runs.
- **Approvals bound to the exact action**: the answer must match a hash of the tool and its arguments and carry a proof
  your approver accepts (HMAC, Ed25519 or P-256 signatures, registered devices, or several combined). The stored call
  runs at most once.
- **Injection score**: a 0 to 1 warning with plain reasons, shown on the approval card. Never unlocks anything.
- **Rate limits and run budgets**: per tool, per group, per requester and overall; limits on steps, depth, hops, tokens
  and time.
- **Path rules** for coding agents, with `../` escapes refused.
- **India-first redaction**: cards (Luhn), Aadhaar and VID (Verhoeff), PAN, UPI, IFSC, bank accounts, one-time codes
  and secrets.
- **Safe fetch** that won't reach private networks (DNS pinning, redirect checks).
- **Per-tool time limits** with an `AbortSignal`; timed-out approved calls are marked "unknown", never "failed".
- **Audit and egress logs, kill switch, field encryption (AES-256-GCM), device keys.**
- **Stores**: in memory or Postgres.
- **Adapters**: Vercel AI SDK, Claude (Tool Runner and your own loop), Gemini.
- **Benchmark**: AgentDojo, free scripted run and a real-model runner (`bench/agentdojo`).
