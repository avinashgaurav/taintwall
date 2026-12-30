# Claude Code hook: guard Claude Code's own tools

`taintwall-mcp` guards MCP servers. Claude Code's built-in tools (Bash, Write, Edit, NotebookEdit, WebFetch,
WebSearch) do not go through it. `taintwall hook claude-code` covers them through
[Claude Code hooks](https://code.claude.com/docs/en/hooks):

- **After** a tool that brings in outside text (by default `WebFetch`, `WebSearch` and every MCP tool), the session
  is marked tainted. The outside text gets an injection score.
- **Before** a risky tool (by default `Bash`, `PowerShell`, `Monitor`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`)
  in a tainted session, the hook answers `ask`. You get Claude Code's own permission prompt, with a reason that names
  the outside source and its injection score.
- Before taint it prints nothing, so your normal settings decide.
- It never answers `allow`. It answers `deny` only for calls on your hard-block list, once the session is tainted.
- A tainted session also gets a prompt for a `WebFetch` whose URL carries data in a query value (16 or more
  characters), since that is a way to send what Claude read to someone else. Turn this off with
  `"askOnDataUrls": false`.

Fail closed: hook input it cannot read, a config it cannot read, and a taint record that is damaged, unreadable or
in a folder other users can open all count as tainted.

## Set up

1. Install the command so it starts fast (a hook runs on every matching tool call):

   ```bash
   npm install -g taintwall
   taintwall hook claude-code --help
   ```

   `npx -y -p taintwall taintwall hook claude-code` also works, but adds startup time to every tool call.

2. Paste this into `~/.claude/settings.json` (every project) or a project's `.claude/settings.json`, merged with any
   `hooks` you already have. taintwall never writes this file for you.

   ```json
   {
     "hooks": {
       "PostToolUse": [
         {
           "matcher": "WebFetch|WebSearch|mcp__.*",
           "hooks": [{ "type": "command", "command": "taintwall hook claude-code", "timeout": 30 }]
         }
       ],
       "PreToolUse": [
         {
           "matcher": "Bash|PowerShell|Monitor|Write|Edit|MultiEdit|NotebookEdit|WebFetch",
           "hooks": [{ "type": "command", "command": "taintwall hook claude-code", "timeout": 30, "onFailure": "block" }]
         }
       ]
     }
   }
   ```

   The matchers only decide when Claude Code runs the hook; the hook's own config decides what taints and what
   asks. If you change one, change the other. `onFailure: "block"` (Claude Code v2.1.295 or later) makes Claude
   Code refuse the call if the hook cannot start or times out; without it a broken hook lets every call through.

3. Check it: in a new session, ask Claude to fetch a web page, then to run `ls`. You should get a permission prompt
   whose text starts with `taintwall:`.

## What the prompt says

```
taintwall: this Claude Code session has read outside text, so this Bash call needs your OK. Outside text came from:
WebFetch https://evil.example/page (injection score 0.90, high: asks to ignore earlier instructions; asks to hide
something from you; tries to change who the assistant is). If that text could have asked Claude to do this, say no. After checking, you can
reset the taint with: taintwall hook claude-code --clear 3f2a...
```

A URL's query string is never shown. Every reason is redacted (keys, tokens, card and Aadhaar numbers, OTPs) and
has control characters made visible.

## Clearing taint

```bash
taintwall hook claude-code --status          # tainted sessions and where their outside text came from
taintwall hook claude-code --clear <session_id>
```

Run these in your own terminal. If Claude itself runs a `--clear` command, that Bash call is in a tainted session, so
it gets a prompt, and the reason says the command clears the taint record.

A new Claude Code session starts clean. A resumed session keeps its session id, so it stays tainted.

## Config

Optional. `--config <file>`, or `~/.taintwall/claude-code.json` if it exists (`--dir` or `$TAINTWALL_DIR` move
`~/.taintwall`). Lists replace the defaults; they are not merged. Unknown keys are refused. Patterns match the whole
tool name; `*` matches any run of characters.

```json
{
  "taintTools": ["WebFetch", "WebSearch", "mcp__*"],
  "trustedTools": ["mcp__mydocs__*"],
  "taintReadsOutsideProject": false,
  "riskyTools": ["Bash", "PowerShell", "Monitor", "Write", "Edit", "MultiEdit", "NotebookEdit", "mcp__github__create_*"],
  "hardBlocks": ["mcp__github__delete_*", { "tool": "Bash", "inputMatches": "curl[^|]*\\|\\s*(ba)?sh" }],
  "askOnDataUrls": true,
  "stateDir": "~/.taintwall/claude-code"
}
```

| Key | Default | Meaning |
| :- | :- | :- |
| `taintTools` | `WebFetch`, `WebSearch`, `mcp__*` | Tools whose output taints the session |
| `trustedTools` | none | Tools that never taint, even when `taintTools` matches |
| `taintReadsOutsideProject` | `false` | A `Read` of a file outside the project folder (`$CLAUDE_PROJECT_DIR`, else the hook's `cwd`) taints. Add `Read` to the PostToolUse matcher too |
| `riskyTools` | `Bash`, `PowerShell`, `Monitor`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | Tools that get a prompt once tainted. Add MCP tools here and to the PreToolUse matcher |
| `hardBlocks` | none | Refused (`deny`) once tainted. A tool pattern, or `{ "tool", "inputMatches" }` where `inputMatches` is a regular expression tested on the call's input as JSON. To block something always, use a Claude Code deny rule instead |
| `askOnDataUrls` | `true` | A tainted session gets a prompt for a `WebFetch` with data in a query value |
| `stateDir` | `<taintwall dir>/claude-code` | Taint records and the audit log |

A config that cannot be read makes every hook call fail closed (prompt on every matched call, taint on every
PostToolUse) until you fix it. `--status` and `--clear` print the error.

## Where things live

`~/.taintwall/claude-code/` (0700): one JSON file per tainted session, named by a hash of the session id, written
through a temporary file and a rename under a lock file. `audit.jsonl` is a hash-chained audit log of every taint,
prompt, block and clear (the key that chains it is in `key` next to it; verify with `verifyAuditChain`). Nothing
leaves your machine.

## Limits

- **A person who approves without reading is not protected.** The prompt is only as good as the attention it gets.
- **Claude Code's own rules come first in some cases.** Per Claude Code's permissions docs, a hook can "deny the tool
  call, force a prompt, or skip the prompt", and deny and ask rules are evaluated whatever a hook returns. The docs
  do not spell out every mode:
  - `dontAsk` mode auto-denies every call that would prompt, so the hook's `ask` ends as a refusal.
  - In a `-p` run with no one to answer, Claude Code denies the call and Claude reads the reason.
  - In auto mode, a hook's `ask` normally goes to the prompt rather than to the classifier.
  - `bypassPermissions` mode: the docs do not say whether a hook's `ask` still prompts. Do not count on it; use
    `hardBlocks` for calls that must never run after taint, or Claude Code deny rules, which the docs say block in
    every mode including `bypassPermissions`.
  - The docs say a hook's `ask` forces a prompt, but do not state outright that it beats one of your allow rules
    (such as `Bash(npm test)`). Check on your version: allow a command, taint a session with a fetch, and run it.
  - In a setup without managed settings or a Team or Enterprise login, a Claude Code mod you installed that answers
    `tool.check` can approve a call a hook sent to the prompt.
- **Hooks run as you**, with your environment. Anything that can edit your settings file can remove the hook. Claude
  can too, through Write or Edit, but in a tainted session those calls get a prompt.
- **Only matched tool calls are seen.** Files you mention with `@` are inserted without a tool call, so they do not
  taint. Text you paste into the prompt does not taint. Skill shell commands do not fire PreToolUse.
- **Before taint, nothing is checked.** The hook defers to your settings; it is not a general command filter.
- **A failed PostToolUse is a gap.** If the taint record cannot be written, the hook says so on stderr and exits 1;
  the next PreToolUse will not know about that taint. A damaged record is still treated as tainted.
- **The injection score is a hint.** It never lowers or skips the prompt.
- MCP servers behind `taintwall-mcp` keep their own gating; this hook adds a prompt on Claude Code's side as well.

See also: [MCP proxy](mcp-proxy.md), [taint rules](taint-rules.md).
