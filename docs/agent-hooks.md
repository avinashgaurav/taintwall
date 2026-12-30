# Codex CLI and Copilot CLI hooks

`taintwall hook codex` and `taintwall hook copilot` bring the [Claude Code hook](claude-code-hook.md) to OpenAI Codex
CLI and GitHub Copilot CLI: the same taint (outside text, then risky calls need your OK) and the same
[secret guard](claude-code-hook.md#secret-guard) (reading secrets, secrets going out, network calls after a secret
read). Config keys, `--status`, `--clear` and `--clear-all` work the same way. Each agent has its own config file and
state folder:

| Agent | Command | Config | State and audit log |
| :- | :- | :- | :- |
| Codex CLI | `taintwall hook codex` | `~/.taintwall/codex.json` | `~/.taintwall/codex/` |
| Copilot CLI | `taintwall hook copilot` | `~/.taintwall/copilot.json` | `~/.taintwall/copilot/` |

Install the command globally first, so each hook call starts fast: `npm install -g taintwall`. taintwall never
writes an agent's settings for you; you paste the snippets below yourself.

## Codex CLI

Codex hooks ([docs](https://learn.chatgpt.com/docs/hooks)) cannot ask you: per its docs a hook's `ask` is parsed but
not supported yet, and the tool runs anyway. So taintwall **blocks** a call that needs your OK, and gives a one-time
code:

```
taintwall held this call. If you want it, run taintwall hook codex --approve K7Q2XM4P in your own terminal, then tell
me to try again.
```

Run that in your own terminal, then tell Codex to retry. That exact call (same session, tool and input) then goes
through once, within 10 minutes. Codex itself is never let through to run `--approve` or `--clear`.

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

An empty matcher runs the hook for every tool. Codex's shell tool (`Bash`, also `exec_command`) and `apply_patch` (read
as a write of the lines it adds) are covered, and MCP tools (`mcp__<server>__<tool>`). Codex reads files through the
shell, so `cat .env` is the read that gets held. Codex's hosted web search is not hooked, so it does not taint.

## Copilot CLI

Copilot hooks ([docs](https://docs.github.com/en/copilot/reference/hooks-configuration)) can ask. Save this as
`.github/hooks/taintwall.json` in a repository, or in `~/.copilot/hooks/` for every repository:

```json
{
  "version": 1,
  "hooks": {
    "preToolUse": [
      { "type": "command", "bash": "taintwall hook copilot", "powershell": "taintwall hook copilot", "timeoutSec": 30 }
    ],
    "postToolUse": [
      { "type": "command", "bash": "taintwall hook copilot", "powershell": "taintwall hook copilot", "timeoutSec": 30 }
    ]
  }
}
```

Both the camelCase events above and the PascalCase ones (`PreToolUse`, Claude-style fields) are read. Copilot's tool
names are mapped to Claude Code's: `bash` to `Bash`, `view` to `Read`, `create` to `Write`, `edit` to `Edit`, `grep` to
`Grep`, `web_fetch` to `WebFetch`, `web_search` to `WebSearch`, `task` to `Agent`. Prompts name Copilot.

## Limits

- **Codex:** a held call is blocked, not asked about; you approve it with the code. The code is tied to the exact call,
  so if Codex changes the command, it is held again with a new code.
- **Copilot:** per its docs, `ask` becomes `deny` in autopilot mode and for the cloud agent, and **a hook that times out
  lets the call through** (any other failure blocks it). Keep `timeoutSec` well above the hook's run time.
- **MCP tool names in Copilot** are not documented; `mcp__*` patterns may not match them. Add Copilot's names to
  `taintTools` and `riskyTools` in `copilot.json` if needed.
- Everything in the Claude Code hook's [limits](claude-code-hook.md#limits) applies too.
