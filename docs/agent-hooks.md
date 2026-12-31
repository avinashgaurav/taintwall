# Codex CLI, Copilot CLI and Antigravity CLI hooks

`taintwall hook codex`, `taintwall hook copilot` and `taintwall hook antigravity` bring the
[Claude Code hook](claude-code-hook.md) to OpenAI Codex CLI, GitHub Copilot CLI and Google Antigravity CLI: the same taint (outside text, then risky calls need your OK) and the same
[secret guard](claude-code-hook.md#secret-guard) (reading secrets, secrets going out, network calls after a secret
read). Config keys, `--status`, `--clear` and `--clear-all` work the same way. Each agent has its own config file and
state folder:

| Agent | Command | Config | State and audit log |
| :- | :- | :- | :- |
| Codex CLI | `taintwall hook codex` | `~/.taintwall/codex.json` | `~/.taintwall/codex/` |
| Copilot CLI | `taintwall hook copilot` | `~/.taintwall/copilot.json` | `~/.taintwall/copilot/` |
| Antigravity CLI | `taintwall hook antigravity` | `~/.taintwall/antigravity.json` | `~/.taintwall/antigravity/` |

Install the command globally first, so each hook call starts fast: `npm install -g taintwall`. Then
`taintwall init codex`, `taintwall init copilot` or `taintwall init antigravity` (add `--project` for one repository) prints the snippet below with
the right command for your machine and the file to put it in. taintwall never writes an agent's settings for you;
you paste them yourself.

## Codex CLI

Codex hooks ([docs](https://learn.chatgpt.com/docs/hooks)) cannot ask you: per its docs a hook's `ask` is parsed but
not supported yet, and the tool runs anyway. So taintwall **blocks and holds** a call that needs your OK. Codex is told
only to ask you to look:

```
taintwall held a call. To see it and let it through, run taintwall hook codex --pending in your own terminal, then
tell me to try again.
```

In your own terminal:

```bash
taintwall hook codex --pending           # held calls in full (redacted), each with a fresh code
taintwall hook codex --approve K7Q2XM4P  # let that one call through
```

Then tell Codex to retry. That exact call (same session, tool, input and folder) goes through once, within 10
minutes. `--pending` shows the whole call (up to 4,000 characters; a longer call is refused, not held, since you could
not read it all) and makes a new code each time you run it; hold files keep only a hash of the code, and Codex is never
shown it. Holds are signed; a hold that is edited, expired or malformed is dropped. Each session can have at most 10
waiting holds, and an approved hold is never pushed out by new ones.

A Codex command that plainly reaches taintwall (`taintwall ... --approve`, `--pending` or `--clear`, or a path in
`~/.taintwall`) is denied with no hold. This is a speed bump, not a wall: a model that can run any command as you can
spell its way around a text check (see Limits). Codex's sandbox is what stops it.

Paste into `~/.codex/hooks.json` (every project) or a trusted project's `.codex/hooks.json`, merged with any hooks you
have:

```json
{
  "hooks": {
    "PreToolUse": [
      { "matcher": "", "hooks": [{ "type": "command", "command": "taintwall hook codex", "timeout": 30 }] }
    ],
    "PostToolUse": [
      { "matcher": "", "hooks": [{ "type": "command", "command": "taintwall hook codex", "timeout": 30 }] }
    ]
  }
}
```

**Codex skips a hook you have not trusted, without an error.** Found by running Codex CLI 0.180 for real:

- A new or changed hook runs only after you trust it once. `codex exec` (non-interactive) skips hooks you have not
  trusted; `--dangerously-bypass-hook-trust` runs them for one command, for automation that already checks its hooks.
  In interactive `codex`, trust it in `/hooks`: per OpenAI's hooks docs, Codex warns at startup when a hook needs
  review and points you to `/hooks`, where you review the hook and trust or disable it
  (https://learn.chatgpt.com/docs/hooks). Trust is tied to the hook's exact definition, so after the hook's
  `command` changes (for example a different path after reinstalling taintwall), trust it again. The check below is
  the proof that it runs.
- A project's `.codex/hooks.json` is project configuration, which Codex ignores in a project you have not trusted
  ("Untrusted project-local configuration is disabled"). Trust the project once (Codex's warning suggests
  `codex exec --trust`), or use `~/.codex/hooks.json`, which needs no project trust (the hook itself still needs
  trusting once).
- To check it works (the only real proof): in the same mode you use day to day (interactive `codex`, or `codex exec`),
  ask Codex to run `wc -c .env` in a folder with a `.env`. It should say taintwall held the call. If it prints the
  number, the hook did not run.

An empty matcher runs the hook for every tool. Codex's shell tool (`Bash`, also `exec_command` and the other shell
names) is covered; a tool taintwall does not know is checked as a shell command. `apply_patch` is checked file by
file (every added, changed, deleted or moved-to file, with the lines it adds), and the strictest answer wins. MCP
tools are `mcp__<server>__<tool>`. Codex reads files through the
shell, so `cat .env` is the read that gets held. Codex's hosted web search is not hooked, so it does not taint.

## Copilot CLI

Copilot hooks ([docs](https://docs.github.com/en/copilot/reference/hooks-configuration)) can ask. Copilot's
camelCase payload does not say which event it is, so each entry passes `--event`. Save this as
`.github/hooks/taintwall.json` in a repository, or in `~/.copilot/hooks/` for every repository:

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      { "type": "command", "bash": "taintwall hook copilot --event pre", "powershell": "taintwall hook copilot --event pre", "timeoutSec": 30 }
    ],
    "postToolUse": [
      { "type": "command", "bash": "taintwall hook copilot --event post", "powershell": "taintwall hook copilot --event post", "timeoutSec": 30 }
    ],
    "postToolUseFailure": [
      { "type": "command", "bash": "taintwall hook copilot --event failure", "powershell": "taintwall hook copilot --event failure", "timeoutSec": 30 }
    ]
  }
}
```

**Copilot skips repository hooks in a folder you have not trusted.** Found by running Copilot CLI 1.0.129 for real:
`.github/hooks/` is skipped, with a warning, until the folder is in `trustedFolders` in `~/.copilot/config.json`.
`~/.copilot/hooks/` works in every folder, with no trust step. To check it works: ask Copilot
to run `wc -c .env` in a folder with a `.env`; it should ask (in `copilot -p` it refuses with taintwall's reason, as seen
in testing; per Copilot's docs, autopilot does the same). If it prints the number, the hook did not run.

A payload that names its event (the PascalCase events, with Claude-style fields) is read by that name. A payload with
no event name and no `--event` counts as unreadable, which fails closed: every session counts as tainted until
`taintwall hook copilot --clear-all`. Copilot's tool names are mapped to Claude Code's: `bash` to `Bash`, `view` to
`Read`, `create` to `Write`, `edit` to `Edit`, `grep` to `Grep`, `web_fetch` to `WebFetch`, `web_search` to
`WebSearch`, `task` to `Agent`; `apply_patch` is checked file by file. A tool name taintwall does not know (such as an
MCP tool) is checked as `mcp__copilot__<name>`: its output taints, its input is checked for secrets, and once the
session is tainted it needs your OK. Prompts name Copilot.

## Antigravity CLI

Antigravity hooks ([docs](https://antigravity.google/docs/hooks?tab=cli)) can ask. The file is
`~/.gemini/config/hooks.json` for every folder, or `.agents/hooks.json` in one project. If it does not exist, save the
snippet as that file. If it does, add the `taintwall` key to it: each top-level key is one named hook, so keep the
others. (Per Google's docs, the Antigravity app blocks a project's hooks in Restricted Mode until you trust the
folder; in testing, the CLI ran a project's hooks with no trust step.)

```json
{
  "taintwall": {
    "PreToolUse": [
      { "matcher": "*", "hooks": [{ "type": "command", "command": "taintwall hook antigravity", "timeout": 30 }] }
    ],
    "PostToolUse": [
      { "matcher": "*", "hooks": [{ "type": "command", "command": "taintwall hook antigravity", "timeout": 30 }] }
    ]
  }
}
```

taintwall answers with Antigravity's `force_ask`, not `ask`, because a plain `ask` is skipped once you have picked
"Always Allow" for a tool. **Antigravity lets a call through if a hook fails, times out or prints no valid answer**,
so the taintwall hook always exits 0 with a JSON answer, and turns its own errors (including a bad option in
`hooks.json`) into an ask or a deny. `timeout` is in seconds.

**`--dangerously-skip-permissions` approves taintwall's asks too.** Found by running Antigravity CLI 1.6.7 for real:
with that flag, a `.env` read that taintwall asked about went through. A deny still holds. If you run Antigravity
that way, set `"secretReads": "deny"` and `"secretsOut": "deny"` in `~/.taintwall/antigravity.json` (tested: the read
was blocked and the model told the user). The taint check (risky calls after outside text) has no deny setting, so it
does not protect a session run with that flag; use `hardBlocks` for calls you never want, or run without it.

To check it works: ask Antigravity to read `.env` in a folder that has one; it should ask (in `agy -p` it refuses,
since headless mode cannot ask). If it shows the file, the hook did not run.

Antigravity's tool names are mapped to Claude Code's. Seen in the live test: `run_command` (`CommandLine`) to `Bash`,
`read_file` (`Path`) to `Read`, `search_web` to `WebSearch`. From Google's hooks and SDK docs, not seen live:
`view_file` and `view_file_outline` to `Read`, `write_file`, `create_file` and `write_to_file` to `Write`, `edit_file` and
`replace_file_content` to `Edit`, `read_url_content` to `WebFetch`, `grep_search` to `Grep`, `list_dir` and
`find_by_name` to `Glob`. MCP tools called through `call_mcp_tool` (`ServerName`, `ToolName`) become
`mcp__<server>__<tool>`; eagerly loaded tools, named `mcp_<server>_<tool>`, become `mcp__antigravity__<server>_<tool>`
(the server and tool cannot be told apart reliably), so trust one with `"trustedTools": ["mcp__antigravity__github_*"]`.
`read_resource` and `list_resources` count as MCP tools. A tool taintwall does not know is checked as a shell command,
so it fails closed. The model chooses the argument names, so every path argument (`Path`, `AbsolutePath`,
`TargetFile`, ...) and every command argument (`CommandLine`, `command`, ...) is checked, and every string a write tool
sends counts as written text. A failed call's error text is scored like a result. Prompts name Antigravity.

## Limits

- **Codex:** a held call is blocked, not asked about; you approve it with `--pending` and `--approve`. The hold is tied
  to the exact call, so if Codex changes the command, it is held again. Read the summary in `--pending` before you
  approve: it is what will run.
- **Same user, same machine.** A model that can run any shell command as you can, with enough effort, reach anything
  you can, including taintwall's files and the agent's hook settings. taintwall denies the direct routes and warns on
  edits to `.codex/hooks.json`, `.github/hooks/`, `~/.copilot/`, `~/.gemini/config/hooks.json` and `.agents/hooks.json`, but a sandbox is what makes it impossible: Codex's
  default workspace-write sandbox keeps writes inside the project, so keep it on.
- **Copilot:** per its docs, `ask` becomes `deny` in autopilot mode and for the cloud agent, and **a hook that times out
  lets the call through** (any other failure blocks it). Keep `timeoutSec` well above the hook's run time.
- **Antigravity:** `--dangerously-skip-permissions` approves asks (see above), and a hook that fails or times out lets
  the call through. Keep `timeout` well above the hook's run time; with npx the first call downloads taintwall, so
  install it globally.
- **MCP tool names in Copilot** are not documented. Unknown names are checked as `mcp__copilot__<name>`; set
  `trustedTools` (for example `["mcp__copilot__mydocs-*"]`) for tools you trust.
- Tested for real with `codex exec` (Codex CLI 0.180.0, hook given with `-c` and `--dangerously-bypass-hook-trust`)
  and `copilot -p` (Copilot CLI 1.0.129, `COPILOT_ALLOW_ALL=true`): a secret read, a secret going out and taint after a
  web fetch (Copilot), the hold and approve flow and Codex trying to approve itself (Codex). Interactive trust (Codex's
  `/hooks`) was not tested live. Antigravity was tested for real with `agy -p` (Antigravity CLI 1.6.7, a project's
  `.agents/hooks.json`): a secret read (`read_file`), a secret in a command, taint after `curl` and a web search, and
  `--dangerously-skip-permissions` with ask and with deny. Interactive prompts and MCP tool calls were not tested
  live. Other versions may differ. If a hook
  seems to do nothing, check the trust notes above, then `taintwall hook <agent> --status` and the audit log in its
  state folder.
- Everything in the Claude Code hook's [limits](claude-code-hook.md#limits) applies too.
