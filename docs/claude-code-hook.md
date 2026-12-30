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
- It never answers `allow`. It answers `deny` only for calls on your hard-block list, once the session is tainted,
  and for secrets when you set the secret guard to deny.
- **Secret guard** (on from the start, taint or not): reading a secret file (`.env`, SSH keys, cloud credentials) asks
  first; a call that would send a secret out or write it into a file asks first; and once a session has read secrets,
  calls that can reach the network ask first. See [Secret guard](#secret-guard).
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

2. Run `taintwall init claude-code` (add `--project` for one repository). It prints this snippet with the right
   command for your machine and the file to put it in, and says if that file already runs taintwall. It never writes
   the file. Or paste this into `~/.claude/settings.json` (every project) or a project's `.claude/settings.json`, merged with any
   `hooks` you already have. taintwall never writes this file for you.

   ```json
   {
     "hooks": {
       "PostToolUse": [
         {
           "matcher": "WebFetch|WebSearch|Bash|Read|Grep|mcp__.*",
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
           "matcher": "Bash|PowerShell|Monitor|Write|Edit|MultiEdit|NotebookEdit|WebFetch|WebSearch|Read|Grep|mcp__.*",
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

3. The PreToolUse matcher includes `Read`, `Grep`, `WebSearch` and every MCP tool for the secret guard, which also
   lets `riskyTools` and `hardBlocks` entries like `mcp__github__delete_*` work. If you upgraded from 0.7.0, add
   `Read|Grep` to the PostToolUse matcher and `WebSearch|Read|Grep|mcp__.*` to the PreToolUse matcher.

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

## Secret guard

Separate from taint, and on from the first call of a session:

| What Claude is about to do | Default | Setting |
| :- | :- | :- |
| Read a secret file with `Read` or `Grep`, or run a shell command that reads one or prints secrets (`cat .env`, `printenv`, `echo $API_KEY`) | ask | `secretReads`: `ask`, `allow` or `deny` |
| Send a secret out or write it into a file: a tool input (Bash, WebFetch, WebSearch, MCP, Write, Edit) holding a secret value or a known key shape, or a network command that uses a secret file or variable (`curl -d @.env`, `curl -H "Bearer $TOKEN"`) | ask | `secretsOut`: `ask`, `deny` or `off` |
| Make a call that can send data out (WebFetch, WebSearch, MCP tools not in `trustedTools`, network commands in Bash, and `git push`, `npm publish`, `docker push`, `gh`, mail, raw sockets) in a session that has read secrets | ask | `askAfterSecretRead`: `true` or `false` (and `secretsOut`) |

- **Secret files:** `.env`, `.env.*` and `*.env` (not `.env.example`, `.sample`, `.template`), `.envrc`, `.dev.vars`,
  `~/.ssh/` (not `.pub`, `config`, `known_hosts` or `authorized_keys`), `/proc/<pid>/environ`, `~/.aws/credentials`, `~/.config/gcloud/`, `~/.azure/`, `~/.kube/config`, `~/.docker/config.json`,
  `~/.gnupg/`, `.pem`, `.key`, `.p12`, `.pfx`, `.netrc`, `.npmrc`, `.pypirc`, `.git-credentials`, `credentials.json`,
  `secrets.yaml`, service account and Firebase admin JSON, `.tfvars` and Terraform state. Shell globs count
  (`cat .env*`). A shell command that only names a file (`ls .env`, `echo .env >> .gitignore`, `git rm --cached .env`,
  `chmod 600 .env`) is not a read, and a bare word like `a.key` in a script counts only if that file exists. Add your own with `secretPaths`; exempt paths
  (test fixtures) with `allowSecretPaths`. Both are regular expressions tested on the path with `/` separators.
- **Secret values:** values in the top-level `.env` files of the project folder, the working folder and the
  repository root, and environment variables whose names hold secrets (`*_TOKEN`, `*_KEY`, `*_PASS`, `*PASSWORD*`,
  `*SECRET*`, `DATABASE_URL`, ...; not `PUBLIC_KEY`, `*_KEY_ID`, `GIT_AUTHOR_*`). A `.env` value whose name does not say
  it is a secret counts only if it looks random (16 or more characters, three of lower case, upper case, digits and symbols, no spaces; a shorter password or a plain passphrase under such a name is not watched), so
  `AWS_REGION=us-east-1` and `APP_NAME=My App` are skipped. Values are read fresh on each call and kept in memory
  only. A value is found as written, base64 and base64url (also inside a longer run), URL-encoded, or hex. An input
  longer than 4,000,000 characters asks, since it cannot be checked.
- **Edit and Write** are checked on what they write (`content`, `new_string`), not on what they remove.
- **Known key shapes:** private keys, AWS, Google, GitHub, GitLab, Slack, OpenAI and Stripe keys, JWTs, and a
  password in a web address (not a variable like `${DB_PASS}`, a placeholder or a stock word like `pass`).
- **A session has read secrets** after a `Read`, `Grep`, MCP or shell command on a secret file (a link to one counts),
  or a tool result that holds a known secret value or a private key (JWTs and URLs in what Claude reads do not count,
  since docs are full of them). Turn the follow-up prompts off with `"askAfterSecretRead": false`. It is recorded next to the taint record and shown by `--status`; `--clear` and `--clear-all`
  forget it. A record that cannot be read counts as read.
- **Prompts name the file, variable or kind, never the value** (for example "the value of DB_PASS in .env"). So does
  the audit log.

```json
{ "secretReads": "allow", "secretsOut": "ask", "allowSecretPaths": ["/test/fixtures/"] }
```

`secretReads: "allow"` lets Claude read secrets without a prompt; the session is still recorded as having read
secrets, so network calls ask afterwards unless `askAfterSecretRead` is `false` or `secretsOut` is `off`.

Cost: with `Read` and `Grep` in the matchers, Claude Code starts the hook for each of those calls too (about 0.04 s
each with a global install).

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
| `secretReads` | `ask` | Reading a secret file or printing secrets: `ask`, `allow` or `deny`. See [Secret guard](#secret-guard) |
| `secretsOut` | `ask` | Sending a secret out, writing it into a file, or a network call after secrets were read: `ask`, `deny` or `off` |
| `secretPaths` | none | Extra secret files (regular expressions on the path) |
| `allowSecretPaths` | none | Paths that never count as secret files |
| `secretScanTools` | `Bash`, `PowerShell`, `WebFetch`, `WebSearch`, `mcp__*`, `Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Task`, `Agent` | Tools whose input is checked for secrets |
| `askAfterSecretRead` | `true` | Once a session has read secrets, calls that can send data out ask |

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
- **The secret guard catches common cases, not every one.** It is a seat belt, not a sandbox:
  - A secret built up in pieces, compressed, encrypted, or inside a longer base64 or hex blob is not found. Nor is a
    secret only in a file that is not a top-level `.env` and not in a secret-named variable.
  - A command that reads a secret file through a path built at run time (`cat .$(echo env)`) or a script that reads it
    for you (`node print-config.js`) is not seen as a read. Its result is still checked for known secret values.
  - It works on words, so it has false alarms. Exempt a path with `allowSecretPaths` (for example
    `["/test/fixtures/"]`) rather than switching the guard off.
  - `grep -r KEY .` and other recursive reads are not seen as reads before they run; their output is checked for
    known secret values afterwards.
  - Use Claude Code deny rules (`Read(./.env)`) or a sandbox where a secret must never be read.

See also: [MCP proxy](mcp-proxy.md), [taint rules](taint-rules.md).
