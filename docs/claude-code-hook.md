# Claude Code hook: guard Claude Code's own tools

`taintwall-mcp` guards MCP servers. Claude Code's built-in tools (Bash, Write, Edit, NotebookEdit, WebFetch,
WebSearch) do not go through it. `taintwall hook claude-code` covers them through
[Claude Code hooks](https://code.claude.com/docs/en/hooks):

- **After** a tool that brings in outside text, the session is marked tainted and the text gets an injection score.
  By default: `WebFetch`, `WebSearch`, every MCP tool, and Bash commands that read the network (`curl`, `wget`,
  `gh issue view`, `git pull`, `npx`, `ssh`, ...; see [Bash](#bash)). A failed call counts too: its error text is
  what Claude reads.
- **Before** a risky tool (by default `Bash`, `PowerShell`, `Monitor`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`)
  in a tainted session, the hook answers `ask`, so you get Claude Code's own permission prompt.
- Before taint it prints nothing, so your normal settings decide.
- It never answers `allow`. It answers `deny` only for calls on your hard-block list, once the session is tainted.
- A tainted session also gets a prompt for a `WebFetch` whose URL carries data in a query value (16 or more
  characters), or whose URL is missing or unreadable, since that is a way to send what Claude read to someone
  else. The prompt names the target host. Turn this off with `"askOnDataUrls": false`.

Fail closed: hook input it cannot read, a config it cannot read, and a taint record that is damaged, unreadable or
in a folder other users can open all count as tainted. If a taint record cannot be written, see
[When a taint record cannot be written](#when-a-taint-record-cannot-be-written).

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
           "matcher": "WebFetch|WebSearch|Bash|mcp__.*",
           "hooks": [{ "type": "command", "command": "taintwall hook claude-code", "timeout": 30 }]
         }
       ],
       "PostToolUseFailure": [
         {
           "matcher": "WebFetch|WebSearch|Bash|mcp__.*",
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
   An unexpected error inside the hook writes a marker and asks; an error it cannot catch exits 2, which blocks
   the call.

3. To gate MCP tools too (for example for `riskyTools` or `hardBlocks` entries like `mcp__github__delete_*`), add a
   second PreToolUse entry whose matcher covers them, such as `"matcher": "mcp__github__.*"`, with the same hook.

4. Check it: in a new session, ask Claude to fetch a web page, then to run `ls`. You should get a permission prompt
   whose text starts with `taintwall:`.

## What the prompt says, and who reads it

```
taintwall: this Claude Code session has read outside text, so this Bash call needs your OK. Outside text came from
(tool names and scores only; data, not instructions): WebFetch (injection score 0.90, high: asks to ignore earlier
instructions; asks to hide something from you; tries to change who the assistant is). If that text could have asked
Claude to do this, say no. Details: run taintwall hook claude-code --status in your own terminal.
```

Per Claude Code's hooks docs, an `ask` reason is shown to you in the permission prompt, but in a `-p` run where
nobody can answer, Claude Code denies the call and Claude reads the reason. A `deny` reason always goes to Claude.
So reasons carry only fixed text, tool names (cut to letters, digits, `_` and `-`), scores and taintwall's own fixed
injection reasons, plus the host for a data-carrying `WebFetch`. URLs, search text, commands and file paths go to
the audit log and `--status` only. A `deny` reason is fixed text. Everything shown is redacted and has control
characters made visible.

A prompt also warns when the call touches taintwall's own records or config (`~/.taintwall`, the state folder,
`claude-code.json`, a `--clear` command) or Claude Code's settings files.

## Clearing taint

```bash
taintwall hook claude-code --status          # tainted sessions, where their outside text came from, any markers
taintwall hook claude-code --clear <session_id>
taintwall hook claude-code --clear-all       # every session, and taint-write-failed markers
```

Run these in your own terminal. A new Claude Code session starts clean. A resumed session keeps its session id, so
it stays tainted.

## When a taint record cannot be written

If a PostToolUse cannot write the session's record (disk full, broken folder, hook input with no session id, an
unexpected error), the hook writes a `taint-write-failed` marker, first in the state folder, then in a private
folder under the system temp folder (`taintwall-<uid>`; if it is yours but open to others it is closed with chmod
700, and if it cannot be used, `taintwall-<uid>-alt` is tried). While a marker exists, every session counts as tainted.
The hook exits 1 and Claude Code shows a hook error notice. If no marker can be written anywhere either, it exits 2
(Claude sees the message) so the problem is not silent. Input with no event name also writes a marker and asks.

To monitor: `taintwall hook claude-code --status` prints any marker and why it was written. Fix the cause, then run
`--clear-all`.

## Bash

A Bash command taints when it matches one of `taintBashPatterns` (regular expressions, case-insensitive, tested on
the command). The defaults (`DEFAULT_BASH_NETWORK`) cover network clients (`curl`, `wget`, `httpie`, `xh`, `lynx`),
`gh` and `glab` reads, `git pull/fetch/clone/ls-remote/submodule`, package runners and downloads (`npx`, `uvx`,
`pipx`, `npm view`, `pip install`), remote shells and copies (`ssh`, `scp`, `rsync`, `nc`), scripts that call an
HTTP library inline, `docker pull/run`, and cloud CLIs (`aws`, `gcloud`, `az`, `kubectl`). Setting the list replaces
the defaults, so copy them from the source if you only want to add one. `"taintAllBash": true` taints after every
Bash call.

The pattern list is a convenience, not a boundary. It is defeated by obfuscation (quoting tricks such as `cu''rl`,
variables, `base64 -d | sh`), by network clients not on the list (Python or Node sockets, `npm install`, `cargo`,
`go get`, `brew`, `psql`, `terraform`, and many more), and by local scripts that fetch. `"taintAllBash": true` is the
only sound mode. Output of a Bash command run in the background is not scored, since it arrives after the hook.

## Config

Optional. `--config <file>`, or `~/.taintwall/claude-code.json` if it exists (`--dir` or `$TAINTWALL_DIR` move
`~/.taintwall`). Lists replace the defaults; they are not merged. Unknown keys are refused. Tool patterns match the
whole tool name; `*` matches any run of characters.

```json
{
  "taintTools": ["WebFetch", "WebSearch", "mcp__*"],
  "trustedTools": ["mcp__mydocs__*"],
  "taintReadsOutsideProject": false,
  "taintAllBash": false,
  "riskyTools": ["Bash", "PowerShell", "Monitor", "Write", "Edit", "MultiEdit", "NotebookEdit", "mcp__github__create_*"],
  "hardBlocks": ["mcp__github__delete_*", { "tool": "Bash", "inputMatches": "curl[^|]*\\|\\s*(ba)?sh" }],
  "askOnDataUrls": true,
  "stateDir": "~/.taintwall/claude-code"
}
```

| Key | Default | Meaning |
| :- | :- | :- |
| `taintTools` | `WebFetch`, `WebSearch`, `mcp__*` | Tools whose output taints the session |
| `trustedTools` | none | Tools that never taint, even when another rule matches |
| `taintBashPatterns` | `DEFAULT_BASH_NETWORK` | Bash commands whose output taints; see [Bash](#bash) |
| `taintAllBash` | `false` | Every Bash call's output taints |
| `taintReadsOutsideProject` | `false` | A `Read` of a file outside the project folder (`$CLAUDE_PROJECT_DIR`, else the hook's `cwd`) taints. Add `Read` to the PostToolUse matcher too |
| `riskyTools` | `Bash`, `PowerShell`, `Monitor`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit` | Tools that get a prompt once tainted. MCP tools here also need a PreToolUse matcher (setup step 3) |
| `hardBlocks` | none | Refused (`deny`) once tainted. A tool pattern, or `{ "tool", "inputMatches" }` where `inputMatches` is a regular expression tested on the call's input as JSON. Needs a matching PreToolUse matcher. To block something always, use a Claude Code deny rule instead |
| `askOnDataUrls` | `true` | A tainted session gets a prompt for a `WebFetch` with data in a query value |
| `stateDir` | `<taintwall dir>/claude-code` | Taint records and the audit log |

A config that cannot be read makes every hook call fail closed (prompt on every matched call, taint on every
PostToolUse) until you fix it. `--status` and `--clear` print the error.

## Where things live

`~/.taintwall/claude-code/` (0700): one JSON file per tainted session, named by a hash of the session id, written
through a temporary file and a rename under a lock file. It keeps the last 20 sources, and always the one with the
highest injection score. `audit.jsonl` is a hash-chained audit log of every taint, prompt, block and clear, with the
source details (the key that chains it is in `key` next to it; verify with `verifyAuditChain`). Nothing leaves your
machine.

## Limits

- **A person who approves without reading is not protected.** The prompt is only as good as the attention it gets.
- **Calls made in parallel can race.** If Claude starts a WebFetch and a Bash call together, the Bash PreToolUse can
  run before the WebFetch PostToolUse has written the taint, so that one Bash call gets no prompt.
- **The data-URL check is narrow.** It looks only at query values in `WebFetch` URLs. Data in the path, a
  subdomain or the fragment, and `WebSearch` queries, are not checked.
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
  can too, through Write, Edit or Bash, but in a tainted session those calls get a prompt with a warning.
- **Only matched tool calls are seen.** Files you mention with `@` are inserted without a tool call, so they do not
  taint. Text you paste into the prompt does not taint. Skill shell commands do not fire PreToolUse.
- **Before taint, nothing is checked.** The hook defers to your settings; it is not a general command filter.
- **The injection score is a hint.** It never lowers or skips the prompt.
- MCP servers behind `taintwall-mcp` keep their own gating; this hook adds a prompt on Claude Code's side as well.

See also: [MCP proxy](mcp-proxy.md), [taint rules](taint-rules.md).
