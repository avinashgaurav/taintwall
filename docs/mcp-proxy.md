# MCP proxy: guard any MCP server without code

[Back to the README](../README.md)

On npm as [`taintwall-mcp`](https://www.npmjs.com/package/taintwall-mcp) and on the [official MCP Registry](https://registry.modelcontextprotocol.io/v0/servers?search=io.github.avinashgaurav/taintwall-mcp) as `io.github.avinashgaurav/taintwall-mcp`.

`taintwall-mcp` sits between an MCP client (Claude Desktop, Claude Code, Cursor) and any MCP server that runs over stdio, or a remote one over Streamable HTTP (see [Remote servers](#remote-servers)). Messages pass through unchanged, except:

- **Tool calls.** Each one goes through the guard first: it runs, waits for a person, or is blocked. Each result is checked for outside text (taint) and redacted on the way back.
- **Resource reads and prompts** (`resources/read`, `prompts/get`). Their answers count as outside text and are redacted.
- **MCP tasks.** They aren't passed on yet. A task-style tool call runs as a normal call, so its result still comes back through the guard.
- **Anything that only looks like a tool call** is refused, never passed on. That covers: no id or a null id, a method in the wrong case or with spaces or control characters in it, a raw line separator (CR, U+2028) inside the message, a request id already in use, a key in the wrong case (`METHOD`, `Name`), a key that appears twice, a nested batch, and a number too large to pass on exactly. A looser parser on the server can't read one of these as a call the guard never saw.

```
client  <->  taintwall-mcp  <->  MCP server
```

You change one line in your client's config. The server and the client don't know the proxy is there.

## Quick start

```bash
npx -y taintwall-mcp --config /abs/path/taintwall.mcp.json -- npx -y @modelcontextprotocol/server-filesystem /Users/me/notes
```

Everything after `--` is the server command, exactly as you would run it without the proxy.

For the filesystem server you can skip the config file and use the built-in preset (see [Presets](#presets)):

```bash
npx -y taintwall-mcp --preset filesystem -- npx -y @modelcontextprotocol/server-filesystem /Users/me/notes
```

Windows (experimental): the same commands work as written. The proxy runs `npx.cmd` through `cmd.exe` for you (see
[Windows batch files](#known-limits)).

### Claude Desktop

In `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "notes": {
      "command": "npx",
      "args": [
        "-y", "taintwall-mcp",
        "--config", "/Users/me/taintwall.mcp.json",
        "--",
        "npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/me/notes"
      ]
    }
  }
}
```

Use absolute paths: Claude Desktop does not start servers in your home folder.

### Claude Code

```bash
claude mcp add notes -- npx -y taintwall-mcp --config /Users/me/taintwall.mcp.json -- npx -y @modelcontextprotocol/server-filesystem /Users/me/notes
```

Cursor and other clients work the same way: put `taintwall-mcp ... --` in front of the server command.

### Gemini CLI

This repository is also a Gemini CLI extension. Install it in a terminal (not inside Gemini CLI):

```bash
gemini extensions install https://github.com/avinashgaurav/taintwall
```

Gemini CLI shows what the extension adds and asks you to confirm. Then restart Gemini CLI. What it adds:

- **An MCP server, `filesystem-guarded`:** the filesystem server for the folder you start Gemini CLI in
  (`${workspacePath}`), behind the proxy with the [filesystem preset](#presets). It runs
  `npx -y taintwall-mcp@0.8.0 --preset filesystem -- npx -y @modelcontextprotocol/server-filesystem@2.6.0 ${workspacePath}`.
  Both packages are pinned, so an update to either one reaches you only through an update of the extension.
- **A context file, `TAINTWALL.md`:** tells the model that a held call needs a person, that it must never approve a
  call itself or fake a terminal, and that it retries the exact same call after you approve.
- **Two commands:** `/taintwall:check` runs `taintwall check` on the current folder and summarizes it (see
  [check](check.md)). `/taintwall:approvals` lists waiting requests and gives you the `approve` and `deny` commands to
  run yourself; it never runs them. Gemini CLI asks you before either command runs its shell line.

When a call is held, approve it in another terminal, then tell the agent to try again:

```bash
npx -y -p taintwall@0.8.0 taintwall-mcp pending
npx -y -p taintwall@0.8.0 taintwall-mcp show <id>
npx -y -p taintwall@0.8.0 taintwall-mcp approve <id>   # or deny <id>
```

Limits:

- **Approvals happen in a terminal.** Gemini CLI does not offer MCP elicitation yet, so the proxy can't ask inside it.
- **Only `filesystem-guarded` is checked.** Gemini CLI's built-in tools (shell, file reads and edits, web fetch) and
  your other MCP servers don't go through taintwall. To guard another stdio server, put `taintwall-mcp ... --` in
  front of its command in `~/.gemini/settings.json`, as for the other clients.
- **The preset only, no config file.** For `paths` rules or your own tool levels, add a server in
  `~/.gemini/settings.json` with `--config` instead. A server there with the same name replaces the extension's.

**Send all file writes through the guard (optional).** Gemini CLI's own `write_file` and `replace` tools write files
without taintwall. To take them away from the model, deny them in a user policy file, for example
`~/.gemini/policies/taintwall.toml` (see Gemini CLI's
[policy engine](https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/policy-engine.md); policies in a
workspace's `.gemini/policies` folder don't take effect yet). The same file can refuse shell commands that answer an
approval, as defence in depth:

```toml
[[rule]]
toolName = ["write_file", "replace"]
decision = "deny"
priority = 100

[[rule]]
toolName = "run_shell_command"
commandRegex = ".*taintwall-mcp.*\\s(approve|deny)\\b.*"
decision = "deny"
priority = 100
```

MCP tools have their own names in Gemini CLI (`mcp_filesystem-guarded_write_file`), so the first rule leaves the
guarded server's tools alone. Denying `run_shell_command` as a whole also stops the extension's two commands, which
run their shell lines through the same policy check. The older `tools.exclude` setting does the same as the first
rule but is deprecated.

## Config

The config is the library's own options, written as JSON. There is no second policy language. Every setting is optional; with no config at all, the defaults below apply.

```json
{
  "name": "gmail",
  "policy": {
    "tools": {
      "search_emails": { "level": "read" },
      "read_email": { "level": "read" },
      "list_labels": { "level": "read", "taints": false },
      "create_draft": { "level": "write" },
      "add_label": { "level": "write", "safeWhenTainted": true },
      "send_email": { "level": "critical" },
      "fetch_url": { "level": "read", "urlArgs": ["url"] },
      "read_file": { "level": "read", "pathArgs": ["path"] }
    },
    "defaultLevel": "write"
  },
  "budget": { "maxSteps": 500 },
  "rateLimits": { "perTool": { "create_draft": { "n": 20, "per": "hour" } } },
  "paths": { "root": "/Users/me/notes", "deny": ["**/.env"] },
  "redactOutputs": true,
  "toolTimeoutMs": 120000,
  "approvals": { "ttlMs": 1800000, "elicitation": true }
}
```

What each part means (same as in the library, see [taint rules](taint-rules.md), [approvals](approvals.md) and [limits](limits.md)):

- `level`: `read` runs freely. `write` runs, but needs approval once the session has read outside text. `critical` always needs approval.
- `taints`: the tool's output is outside text. Read tools taint by default; set `false` for a read of your own trusted data.
- `safeWhenTainted`: a write that stays allowed after taint (it can't send data out).
- `urlArgs` and `pathArgs`: argument names that hold a web address or a file path. The proxy can't see what the user typed, so every web address in a `urlArgs` argument needs approval.
- `isTaintSource` and `sensitiveWhenTainted`: in the library these are functions. Here they also take a list of tool names, with `*` as a wildcard, for example `"isTaintSource": ["gmail_*"]`.

**Tools you don't list** are `critical`, as in the library: every call waits for a person. Their output also counts as outside text. With no config at all, every tool call waits for a person, and the proxy says so on stderr. To let unlisted tools run while the session is clean, set `"defaultLevel": "write"`. They then need approval once the session has read outside text.

Tool names must be 1 to 128 letters, digits or `_ . - : /`. Calls to other names are refused.

**Budget.** A session is one run. The proxy's defaults are 1,000 tool calls and 24 hours per session; change them with `budget`. When the budget is used up, calls are blocked until the client restarts the server.

**Functions.** A `.js` or `.mjs` config is code, and it runs when the proxy starts. Keep it where only you can write it. Settings that need a function (`alwaysApprove`, `summarize`, a `level` that depends on the arguments) work in a `.js` or `.mjs` config whose default export is the config object:

```js
export default {
  policy: {
    tools: {
      pay: { level: (args) => (args.amount > 0 ? "critical" : "read"), summarize: (a) => `Pay ${a.amount} to ${a.to}` },
    },
  },
};
```

Unknown settings are an error, so a typo never turns a rule off silently.

## Presets

A preset is a built-in tool list for a well-known server. Use it when you can't ship a config file, for example in a
shared template: `--preset filesystem`. The presets are `filesystem`, `github`, `slack` and `postgres`. An unknown
name is refused, and the message lists the presets. In every preset, a tool it doesn't list waits for a person.

You can use `--preset` and `--config` together. A tool listed in the config replaces the preset's settings for that
tool, whole. Everything else in the config (budget, paths, `defaultLevel`) applies as usual.

**`filesystem`**, for [`@modelcontextprotocol/server-filesystem`](https://www.npmjs.com/package/@modelcontextprotocol/server-filesystem):

| Tool | Level | Taints | Path arguments |
| --- | --- | --- | --- |
| `read_file` (deprecated by the server; use `read_text_file`), `read_text_file`, `read_media_file` | read | yes | `path` |
| `read_multiple_files` | read | yes | `paths` |
| `list_directory`, `list_directory_with_sizes`, `directory_tree`, `search_files` | read | yes | `path` |
| `get_file_info` | read | no | `path` |
| `list_allowed_directories` | read | no | none |
| `edit_file` | write | yes | `path` |
| `write_file`, `create_directory` | write | no | `path` |
| `move_file` | critical | no | `source`, `destination` |

What this means in use:

- Reads and listings run without asking.
- Writes run without asking until the session reads a file or lists a folder. After that, each write waits for a
  person, because what was read could have told the agent to write it.
- `edit_file` also taints: its answer is a diff, which shows the file's text.
- Moving a file always waits for a person.
- A tool the server adds later, and that the preset doesn't list, waits for a person (the safe default).

**Why reads taint.** They are your files, but they can hold outside text: a downloaded page, a saved email, a PDF from
someone else. File and folder names can too. So reading one counts as outside text. `get_file_info` returns only
size, dates and permissions, and `list_allowed_directories` returns the folders you gave the server, so those two
don't taint. If a folder holds only text you wrote yourself, you can turn taint off for its reads in a config:

```json
{ "policy": { "tools": { "read_text_file": { "level": "read", "taints": false, "pathArgs": ["path"] } } } }
```

**While the session is clean, writes don't ask.** Until the session has read something, `write_file` and `edit_file`
can overwrite any file in the folders you gave the server, and `create_directory` can add folders. That includes
files that change what runs later: `.git/hooks`, shell startup files such as `.bashrc` or `.zshrc`, and editor
settings such as `.vscode/tasks.json`. Give the server only the folders it needs, and block those files with `paths`
in a config (see [path rules](path-rules.md)). Set `root` to the folder you gave the server:

```json
{
  "paths": {
    "root": "/Users/me/notes",
    "deny": ["**/.git/**", "**/.github/**", "**/.vscode/**", "**/.idea/**", "**/.env", "**/.bashrc", "**/.zshrc", "**/.profile", "**/.bash_profile"]
  }
}
```

Use it with the preset: `taintwall-mcp --preset filesystem --config /Users/me/taintwall.mcp.json -- ...`. Calls to a
denied path are blocked. The path arguments are also shown first on approval cards.

**`github`**, for the official [`github/github-mcp-server`](https://github.com/github/github-mcp-server) (tool names
checked against v2.4.2, its default toolsets: context, repos, issues, pull_requests, users) and the archived
[`@modelcontextprotocol/server-github`](https://www.npmjs.com/package/@modelcontextprotocol/server-github) 2025.4.8.
Tools from other toolsets (actions, gists, notifications, projects and so on) are not listed, so they wait for a person.
The commands save the token, allow the server command to get it, then run the server behind the proxy:

```bash
npx -y taintwall-mcp secret set github
npx -y taintwall-mcp secret allow github -- docker run -i --rm -e GITHUB_PERSONAL_ACCESS_TOKEN ghcr.io/github/github-mcp-server
npx -y taintwall-mcp --preset github --env-secret GITHUB_PERSONAL_ACCESS_TOKEN=github -- \
  docker run -i --rm -e GITHUB_PERSONAL_ACCESS_TOKEN ghcr.io/github/github-mcp-server
```

| Tool | Level | Taints |
| --- | --- | --- |
| `get_me` | read | yes |
| `get_file_contents`, `get_commit`, `get_file_blame`, `get_latest_release`, `get_release_by_tag`, `get_tag`, `list_branches`, `list_commits`, `list_releases`, `list_repository_collaborators`, `list_tags`, `search_code`, `search_commits`, `search_repositories` | read | yes |
| `issue_read`, `list_issues`, `search_issues`, `get_label`, `list_issue_fields`, `list_issue_types`, `get_issue` (archived server) | read | yes |
| `pull_request_read`, `list_pull_requests`, `search_pull_requests`; archived server: `get_pull_request`, `get_pull_request_files`, `get_pull_request_status`, `get_pull_request_comments`, `get_pull_request_reviews` | read | yes |
| `get_teams`, `get_team_members`, `search_users`, `ui_get` | read | yes |
| `create_branch`, `fork_repository`, `create_repository` | write | no |
| `issue_write`, `sub_issue_write`, `update_issue_status`, `add_issue_comment`, `update_issue_comment`; archived server: `create_issue`, `update_issue` | write | no |
| `create_pull_request`, `update_pull_request`, `update_pull_request_branch`, `add_comment_to_pending_review`, `add_reply_to_pull_request_comment` | write | no |
| `pull_request_review_write`, `create_pull_request_review` (archived server) | write; critical when `event` mentions approve or `method` is `submit_pending` | no |
| `create_or_update_file`, `push_files`, `delete_file`, `merge_pull_request`, `delete_repository` | critical | no |

Reads run and taint: issues, pull requests, comments, code and commit messages are written by other people. `get_me`
taints too: it is your own profile, but its bio and status are free text. Once the
session has read any of them, opening an issue or pull request, commenting and branching wait for a person, because
a comment or a new repository can carry private text out. Pushing or changing files, merging, deleting and approving
a pull request always wait: they change what ships and what CI runs. The server matches argument names in any case,
so `event` and `method` are checked in any case too; a `submit_pending` review always waits, because the review it
submits may be an approval.

**`slack`**, for the archived [`@modelcontextprotocol/server-slack`](https://www.npmjs.com/package/@modelcontextprotocol/server-slack)
2025.4.25 and its maintained fork [`@zencoderai/slack-mcp-server`](https://www.npmjs.com/package/@zencoderai/slack-mcp-server)
0.0.1, which have the same eight tools. The server also needs `SLACK_TEAM_ID`, and takes an optional
`SLACK_CHANNEL_IDS`, from the AI app's environment; `--env` on `secret allow` lets them through. The commands below save and allow the key first (see
[Keep keys out of the AI app](#keep-keys-out-of-the-ai-app)).

```bash
npx -y taintwall-mcp secret set slack
npx -y taintwall-mcp secret allow slack --env SLACK_TEAM_ID --env SLACK_CHANNEL_IDS -- npx -y @zencoderai/slack-mcp-server
npx -y taintwall-mcp --preset slack --env-secret SLACK_BOT_TOKEN=slack -- \
  npx -y @zencoderai/slack-mcp-server
```

| Tool | Level | Taints |
| --- | --- | --- |
| `slack_list_channels`, `slack_get_channel_history`, `slack_get_thread_replies`, `slack_get_users`, `slack_get_user_profile` | read | yes |
| `slack_add_reaction` | write | no |
| `slack_post_message`, `slack_reply_to_thread` | critical | no |

Reading channels, messages and profiles runs and taints. Posting a message or a reply always waits for a person. A
reaction runs until the session is tainted, then waits: others see it, so it can signal.

**`postgres`**, for the archived [`@modelcontextprotocol/server-postgres`](https://www.npmjs.com/package/@modelcontextprotocol/server-postgres)
0.6.2, whose one tool is `query` (argument `sql`).

```bash
npx -y taintwall-mcp secret set postgres
npx -y taintwall-mcp secret allow postgres -- npx -y @modelcontextprotocol/server-postgres postgresql://readonly@localhost/mydb
npx -y taintwall-mcp --preset postgres --env-secret PGPASSWORD=postgres -- \
  npx -y @modelcontextprotocol/server-postgres postgresql://readonly@localhost/mydb
```

The connection string is a command argument, so it sits in the AI app's config. Leave the password out of it: the
server's Postgres driver (`pg`) reads `PGPASSWORD` when the string has none, so the proxy can hold the password as a
secret, as above. Connect as a database role that can only read.

| Tool | Level | Taints |
| --- | --- | --- |
| `query`, one read statement that passes the rules below | read | yes |
| `query`, anything else | critical | yes |

The server wraps each query in a read-only transaction, but it sends the text as is, so `COMMIT; DROP TABLE ...` ends
that transaction and writes ([Datadog Security Labs](https://securitylabs.datadoghq.com/articles/mcp-vulnerability-case-study-SQL-injection-in-the-postgresql-mcp-server/);
the archived package is not fixed). So `query` runs freely only when every rule holds; otherwise it waits for a
person:

- It starts with `SELECT`, `WITH`, `EXPLAIN`, `SHOW`, `TABLE` or `VALUES`, and has no `;` except one at the end.
- It has no double quote, `U&`, `$`, backslash or comment (`--`, `/*`), since those can spell a name the other rules
  cannot see. Single-quoted strings must be balanced.
- Outside single-quoted strings, it has none of these words: `insert`, `update`, `delete`, `merge`, `truncate`,
  `into`, `analyze`, `copy`, `grant`, `revoke`, `alter`, `create`, `drop`, `call`, `do`, `lock`, `vacuum`, `refresh`,
  `notify`, `listen`, `set`, `reset`, `discard`, `commit`, `rollback`, `begin`, `savepoint`, `prepare`, `execute`.
  That holds writes in a CTE, `EXPLAIN ANALYZE`, `SELECT ... INTO` and `FOR UPDATE`.
- Every function it calls is one of `count`, `sum`, `avg`, `min`, `max`, `lower`, `upper`, `length`, `coalesce`,
  `nullif`, `greatest`, `least`, `now`, `date_trunc`, `round`, `abs`, without a schema name. Any other call waits,
  because many functions act outside the transaction or run SQL from a string (`dblink`, `lo_*`, `pg_sleep`,
  `pg_advisory_lock`, `query_to_xml` and more). A qualified call (`schema.f(`, `t.f(`) always waits. SQL words such
  as `IN (`, `EXISTS (`, `AS (`, `CAST (`, `FILTER (` and `OVER (` are not calls. Casts such as `'x'::regclass`
  are allowed.

The check fails closed rather than parse SQL, so some harmless queries wait too. It sees only the query text:
functions called inside a view, and functions someone added to the database under those names, are not visible to
it. So connect as a role that can only read, with a `statement_timeout`, for example
`ALTER ROLE readonly SET default_transaction_read_only = on; ALTER ROLE readonly SET statement_timeout = '30s';`. The
role covers what the check cannot see. Rows can hold text other people
wrote, so results taint.

There is no email preset yet: the most used stdio Gmail server (`@gongrzhe/server-gmail-autoauth-mcp`) is archived,
and no other stdio email server is widely used. Write a config for yours.

## Keep keys out of the AI app

taintwall only checks calls that go through it. If the AI app's config holds your GitHub or Slack token, the app (or
anything that can read its config) could use the token another way and skip the proxy. So let the proxy hold the
token. It gives the token only to a server command you allowed. Your client's config doesn't have it.

**1. Save the key**, in a terminal:

```bash
npx -y taintwall-mcp secret set github     # asks for the value; what you type is not shown
npx -y taintwall-mcp secret list           # names only, never values
npx -y taintwall-mcp secret delete github
```

You can also pipe the value in: `pbpaste | npx -y taintwall-mcp secret set github`. The value is never read from the
command line, because other programs can see command lines (`ps`) and your shell keeps them in its history.
Names are 1 to 64 letters, digits or `_ . -`. Values must be at least 8 characters. Saving a new name may come from a
pipe; replacing a key that exists, or deleting one, needs a terminal and a typed `yes`.

**2. Allow the server that may get it**, in a terminal, with the exact server command from your client's config:

```bash
npx -y taintwall-mcp secret allow github -- npx -y @modelcontextprotocol/server-github
npx -y taintwall-mcp secret allow --list github
npx -y taintwall-mcp secret revoke github -- npx -y @modelcontextprotocol/server-github
```

`allow` shows the full command and the environment it will run with, and asks you to type `yes`. It refuses to run
without a terminal. What it records:

- **The program**, found on your PATH, with links followed (its real path), and **the arguments**, exactly.
- **Every argument that is a local file** (`node --enable-source-maps server.js`, `python -u server.py`,
  `deno run server.ts`, or the file in `--config=file`): its real path and a hash of its content. `allow` lists the
  files it hashed, or says that none was. If one changes, the proxy refuses to start and tells you to check it and
  allow it again. Modules a script imports, and packages `npx` downloads, are not hashed.
- **PATH and HOME** from the terminal you ran `allow` in.
- **Extra variables** you name with `--env NAME` (you can repeat it). Their values come from the AI app's environment
  each time the server starts.

The proxy gives a key only to a command allowed for it. Anything else (another server, other arguments, or
`sh -c 'echo $TOKEN'`) does not start, and the proxy prints a `secret allow` command you can run if you do trust it.
That command shows the program path the AI app's PATH found: check that path before you run it. Your client may find
programs on a different PATH than your terminal.

**The server does not get the AI app's environment.** A changed client config could otherwise run its own code inside
an allowed server: a `PATH` with its own `node` first, `npm_config_registry`, a `HOME` with a planted `.npmrc`,
`PYTHONPATH`, `NODE_OPTIONS` and many more. So a server that gets a key starts with only: PATH and HOME as recorded by
`allow`; locale, time zone, temp folder, user name, shell and terminal (`LANG`, `LC_*`, `TZ`, `TMPDIR`, `TEMP`, `TMP`,
`USER`, `LOGNAME`, `SHELL`, `TERM`, and the system folders on Windows); the names you allowed with `--env`; and its
keys. If a server needs another variable, allow it with `--env NAME`. A binding with no PATH or HOME recorded does not
start.

**3. Tell the proxy which variable gets which key**, in the config:

```json
{ "env": { "GITHUB_TOKEN": { "secret": "github" } } }
```

or on the command line: `--env-secret GITHUB_TOKEN=github` (you can repeat it). Then take the token out of your
client's config.

What the proxy does with them:

- It reads the keys when it starts and sets them only in the server's environment. If a key is missing or not
  allowed for this command, the server does not start.
- It never passes `TAINTWALL_SECRET_*` variables (in any case) to any server, and `--env` can't pass code-loading
  variables such as `NODE_OPTIONS`, `LD_PRELOAD` or `DYLD_*`.
- Exact copies of a key that the server sends back (results, errors, notifications, its own stderr) are replaced with
  `[secret]`. The proxy's own logs name keys, never their values.

**Where keys are kept** (picked for you; change it with `--secret-store` or `$TAINTWALL_SECRET_STORE`):

| Store | Where | How the value gets in |
| --- | --- | --- |
| `keychain` | macOS Keychain (default on macOS) | Sent on stdin to `/usr/bin/security -i`, never as a command line argument |
| `libsecret` | GNOME Keyring or KWallet, through `secret-tool` (default on Linux when it is installed) | On stdin to `secret-tool store` |
| `file` | `~/.taintwall/secrets.enc.json` (default anywhere else, Windows included) | Encrypted with AES-256-GCM, with a key made from your passphrase (scrypt) |

**Where the secret files live.** Secrets (the file store), their name list and the list of allowed commands
(`secret-bindings.json`) always live in `~/.taintwall` under your real home folder, read from the system's user
database. `--dir`, `approvals.dir`, `$TAINTWALL_DIR` and `$HOME` do not move them, because those come from the
client's config, and a changed config must not point the proxy at a planted list of allowed commands. `--dir` moves
approvals only. In a terminal, the `secret` commands take `--secret-dir <folder>` to work on another folder; the proxy
itself never takes it.

For tests and trial runs, `TAINTWALL_SECRET_DIR=<folder>` moves the secrets, the name list and the allowed commands to
that folder, for the proxy and the `secret` commands alike. The folder must exist, belong to you and be private
(`chmod 700`), or nothing starts. While it is set, only the encrypted file store is used
(never the Keychain or libsecret), so a config that sets it can reach only secrets saved in that folder, never your
real ones.

**macOS asks each time.** By default a Keychain item trusts no app, so macOS shows a dialog each time the proxy reads
it (each time your client starts the server). Choose **Allow**, not **Always Allow**: Always Allow lets any program
running as you read the key without asking. `secret set github --no-prompt` turns the dialog off for that key. Without
the dialog, any program running as you can read the key.

**The file store's passphrase** comes from `$TAINTWALL_SECRET_PASSPHRASE`, from a file named by
`$TAINTWALL_SECRET_PASSPHRASE_FILE`, or from a terminal prompt. The proxy has no terminal when a client starts it.
Putting the passphrase itself in the client's config puts it where the AI app can read it, which undoes most of the
point. A passphrase file (it must belong to you and be `chmod 600`) keeps it out of the config, but any program
running as you can still read that file. New passphrases must be at least 8 characters.

**Windows:** only the file store, and Windows does not enforce the `0600` / `0700` permission checks, so other
accounts with access to your profile folder may read the files. The encryption still needs the passphrase.

### What this does not do

- **The server holds the key.** It needs it to work. This keeps the key out of the AI app's config and out of what
  the proxy sends to the client. It does not keep it from the server, or from what the server does with it.
- **Programs running as you can still get it.** They can ask the Keychain (without the dialog) or the Secret Service,
  read the passphrase file, or edit `~/.taintwall/secret-bindings.json` to allow their own command. An AI
  app with a shell tool is such a program. Guard that shell tool with taintwall, or don't give the app one.
- **Scrubbing catches exact copies only.** A server that sends the key back in base64, URL-encoded, split across two
  values, or in another case is not caught. A multi-line key (a PEM file) is also scrubbed line by line, for each
  line of 8 characters or more.
- **Imported modules and packages that `npx` downloads are not hashed.** The check covers the program, its arguments
  and argument files, not what a script loads.
  `npx -y some-server` downloads whatever that name points to when it runs. Allow a pinned version
  (`some-server@1.2.3`), or install the server and allow `node /path/to/server.js`, so its script is hashed.
- **The bindings file is not signed.** A program running as you can edit `~/.taintwall/secret-bindings.json`. Signing
  it with a key from the Keychain would mean a second macOS dialog on every start, so it is not done; it is the same
  threat as that program reading the Keychain.

## Over-broad tokens and keys

An agent rarely needs a token that can delete repositories or manage your organisation, but many GitHub tokens can.
For a GitHub server (`--preset github`, the `github-mcp-server` program or image, or the
`@modelcontextprotocol/server-github` package), `taintwall-mcp` checks the token it gives the server (`GITHUB_PERSONAL_ACCESS_TOKEN`, `GITHUB_TOKEN`, `GH_TOKEN` or `GITHUB_PAT`, from the secret store or
the environment) before the server starts:

```
[taintwall-mcp] the GitHub token in GITHUB_PERSONAL_ACCESS_TOKEN can do far more than an agent needs. It can: delete
repositories (delete_repo); manage your organisations, their members and settings (admin:org).
```

| `--token-check` | What happens |
| :- | :- |
| `warn` (default) | The warning above, shown even with `--quiet` (other notes follow `--quiet`). Nothing else changes. |
| `hold` | Also: unless the check proves the token has no risky scopes, every tool the config or preset lists as not read-only waits for your OK on every call, tainted or not, and a relaxed `defaultLevel` goes back to `critical`. So a failed check, a token that reports no scopes, or no token found all hold. |
| `off` | No check. |

How: one `GET https://api.github.com/user` with the token; GitHub lists a classic token's scopes in the
`X-OAuth-Scopes` header. The token goes only to GitHub, which the server sends it to anyway, and is never printed. The
risky scopes are `delete_repo`, `delete:packages`, `admin:org`, `admin:enterprise`, `admin:repo_hook`,
`admin:org_hook`, `admin:public_key`, `admin:gpg_key`, `admin:ssh_signing_key`, `write:public_key`, `write:gpg_key`,
`write:ssh_signing_key`, `write:packages`, `workflow`, `user`, `site_admin`, `codespace`, `manage_runners:org`,
`manage_runners:enterprise` and `manage_billing:enterprise`. `repo` is not on the list: almost every agent token has
it, though it reaches every repository you can. Classic (`ghp_`) and OAuth (`gho_`, from a GitHub login in an editor)
tokens list their scopes. A fine-grained token (`github_pat_...`) or GitHub App token reports none, so it is noted,
not flagged: check its permissions at github.com/settings/tokens. If GitHub answers with an error or does not answer
in 5 seconds, the server starts and the log says the check could not be made. A server set up for GitHub Enterprise
Server (`GITHUB_HOST`, `--gh-host`) is checked against that server's own API (`https://<host>/api/v3`), so its token
never goes to github.com; a host value that is not a plain `host[:port]` skips the check. GitHub's remote MCP server
(`--remote https://api.githubcopilot.com/mcp/`) is checked too, with the token from its `Authorization` header. That
is the one exception to "a header secret goes only to the server it is allowed for": the token is also sent to
`https://api.github.com` (GitHub's own API, the same issuer), and the log says so. Use `--token-check off` to stop it.
GitHub Enterprise Cloud hosts (`*.ghe.com`) and other remote servers are not checked.

**Slack.** For a Slack server (`--preset slack`, `@modelcontextprotocol/server-slack`, `@zencoderai/slack-mcp-server`
or `slack-mcp-server`), the token in `SLACK_BOT_TOKEN`, `SLACK_USER_TOKEN`, `SLACK_TOKEN`, `SLACK_MCP_XOXP_TOKEN` or
`SLACK_MCP_XOXB_TOKEN` is checked with one `POST https://slack.com/api/auth.test` (Slack lists the scopes in a header).
Flagged: `admin` and `admin.*`, `channels:manage`, `channels:write`, `groups:write`, `users:write`,
`users.profile:write`, `usergroups:write`, `chat:write.customize` (posting as any name and picture) and the legacy
`client` scope. Reading channels, `chat:write` and `files:write` are not flagged: that is what a Slack agent is for.
Browser tokens (`SLACK_MCP_XOXC_TOKEN` with a cookie) cannot be checked. The `slack` preset's tool rules fit the
official-style servers; other Slack servers name their tools differently. `--token-check` works as for GitHub.

**Cloud keys (offline).** When taintwall gives a server, from the secret store, a long-lived AWS access key
(`AWS_ACCESS_KEY_ID` starting with `AKIA`), a Google service account key file (`GOOGLE_APPLICATION_CREDENTIALS`) or an
Azure client secret (`AZURE_CLIENT_SECRET`), the log notes it with the safer option. Nothing is sent anywhere for
this, and it does not change what runs. A server started without secrets gets your whole environment, so keys in your
shell reach it too; that is not checked.

The fix is a narrower token: a fine-grained token limited to the repositories the agent works on, with only the
permissions its tools need.

## Remote servers

For a server that runs on the web (MCP's Streamable HTTP transport), give `--remote` and its address instead of a
command (`--remote` needs taintwall-mcp 0.7.0 or later).
The client still starts `taintwall-mcp` as a local stdio server; the proxy talks HTTPS to the remote one, with
the same guard as for stdio: taint, approvals, redaction, logs and alerts.

```json
{
  "mcpServers": {
    "linear": {
      "command": "npx",
      "args": ["-y", "taintwall-mcp", "--config", "/path/to/taintwall.mcp.json",
               "--remote", "https://mcp.example.com/mcp",
               "--header", "Authorization: Bearer @secret:linear"]
    }
  }
}
```

A key for the server goes in a `--header`, and only as `@secret:<name>`. Save it and allow it for the server once, in a
terminal:

```sh
npx -y taintwall-mcp secret set linear
npx -y taintwall-mcp secret allow linear --remote https://mcp.example.com/mcp
```

The allow binds the secret to the server's origin (scheme, host and port), not to a command.

- **https only.** Plain `http://` is accepted only for `localhost`, `127.x` and `[::1]` (for testing). The certificate is
  always checked, whatever `NODE_TLS_REJECT_UNAUTHORIZED` says.
- **No raw keys on the command line.** A header whose name looks like a credential (`Authorization`, `Cookie`,
  `X-Api-Key`, anything with auth, token, key, secret, session...) must take its value from the store, and any header
  value or address query that looks like a key is refused. So is a user name or password in the address. A command line
  is kept by `ps`, shell history and the AI app's config.
- **Keys are scrubbed.** Exact copies of a header secret are hidden from everything sent to the client and from the
  logs, as for `--env-secret`. Error messages never include header values.
- **Redirects.** Only 307 and 308 on the same origin are followed (up to 5). A redirect to another origin is refused:
  the key was allowed for this origin. Put the new address in `--remote` if you trust it.
- **No private networks.** When the address is not localhost, the name must not resolve to a private, loopback,
  link-local (`169.254.0.0/16`, `fe80::/10`), metadata or other reserved address, and a private IP literal is refused.
  This is checked on every new connection against the address actually used, so a name that later rebinds to a
  private address is caught when it connects; a connection that stays open keeps the address it was checked with.
  For a server on your LAN or VPN, add `--remote-private`.
- **Time limit.** Every request (initialize and tools/list too, not only tool calls) must be fully answered within 120
  seconds, whatever the server streams meanwhile; keep-alive pings or notifications don't extend it. That is one
  overall deadline per POST answer, so a tool that runs longer needs a larger `--remote-timeout <seconds>`. Tool calls also have the guard's own time limit. Each SSE stream also
  has a byte budget (the message size limit, 64 MB), at most 10,000 events (keep-alive comments included) and at most
  8 MB per event; past any of them it is closed and its pending requests get an error. One connection of the GET
  stream lasts at most 10 minutes, then it reconnects.
- **Requests from the server.** `sampling/*` (it would spend your model on the server's prompt), `roots/*` (it reveals
  your folders) and `elicitation/*` (a form that could pose as an approval) are refused with a JSON-RPC error unless
  `--remote-allow sampling,roots,elicitation` names them. `ping` passes. Only safe notifications reach the client
  (progress, log messages, cancelled, list changed, resource updated); others are dropped. A stdio server's requests
  still pass through as before: it already runs as you on this machine.
- **Session ended.** If the server answers 404 for the session, the call fails and so does every later one, with a
  message to restart the MCP server in the client. The proxy does not start a new session on its own, since that
  would also start clean of taint.
- **Fails closed.** If the server can't be reached, answers with an HTTP error, times out, or closes the stream early,
  every request it carried gets a JSON-RPC error. A tool call the guard let through then reports an error; it never
  runs a second time on its own.
- **The protocol.** Each message is a POST that accepts JSON or an SSE stream. `Mcp-Session-Id` from the initialize
  answer is sent on every later request, `MCP-Protocol-Version` after initialize, and `DELETE` ends the session when the
  client closes. A stream that stops before its answer is resumed with GET and `Last-Event-ID` (3 tries; a server that
  can't resume, 404 or 405, fails the call with that reason). One GET
  stream carries messages the server sends on its own; a server without one answers 405.
- **Not yet:** servers that need an interactive OAuth sign-in. That needs a browser flow, a local callback and a token
  store with refresh, and the proxy runs headless under the AI app, so a 401 is passed on as an error. A server that
  accepts a fixed key or token in a header works. Legacy HTTP+SSE servers (two endpoints, MCP before 2025-03-26) and
  WebSocket servers aren't supported.

## Approvals

When a call needs a person, it doesn't run. The model gets an error result like this:

```
taintwall: this action needs a person's approval before it can run. It did not run.

Tool: send_email
Arguments:
  body: "..."
  to: "someone@example.com"
Why: this run has read outside text (read_email), so this action needs approval
Approval id: Hx3kP9QwZr2mVb8T

Ask the user to approve it in a terminal:
  npx -y -p taintwall taintwall-mcp approve Hx3kP9QwZr2mVb8T
...
Once the user says it is approved, call this tool again with exactly the same arguments.
```

In a terminal:

```bash
npx -y taintwall-mcp pending                    # what is waiting
npx -y taintwall-mcp show Hx3kP9QwZr2mVb8T      # every argument, in full
npx -y taintwall-mcp approve Hx3kP9QwZr2mVb8T   # shows the full call, then type "yes"
npx -y taintwall-mcp deny Hx3kP9QwZr2mVb8T      # shows the full call, then type "no"
```

The proxy's own message prints the longer `npx -y -p taintwall taintwall-mcp ...`. Both forms run the same commands.

Then tell the agent to try again. The identical call runs once.

How it holds:

- **Every argument is on the card.** Each argument gets its own line and its own share of the space, so a long argument (say an injected email body) can't push `to` or `url` off the card. Web address and path arguments come first. A card shows at most 20 arguments and then says how many more there are.
- **Nothing hides.** Invisible characters (zero-width, bidi, soft hyphen, BOM, Unicode tag characters, control characters) are shown as escapes like `\u{200b}` on the card, in `show` and in the client's form.
- **Cut short means the terminal.** If anything is cut short or escaped, the card says so and points to `show`, and the proxy never asks in the client. `approve` and `deny` always print the full call.

- **Bound to the exact call.** The approval carries the hash of the tool name and arguments. If the model changes one argument, it's a new request that needs a new approval.
- **Single use.** The approved call runs once. The next identical call needs a new approval.
- **Signed.** `approve` signs the answer with a key in `~/.taintwall/key`. The proxy runs it through the library's own `decide()`, which checks the signature, the hash and the time.
- **Needs a terminal.** `approve` and `deny` refuse to run without one, so a plain shell tool of the agent can't answer for you. This is defence in depth, not a wall: a tool that can fake a terminal could still do it. Don't add `taintwall-mcp approve` to your client's list of commands that run without asking.
- **Across processes.** Waiting requests live in `~/.taintwall/approvals.json`. The folder is 0700 and the file 0600. Each change is written whole through a rename, under a lock file that holds a random token, so a process only ever removes its own lock. Set another folder with `--dir`, `approvals.dir` in the config, or `$TAINTWALL_DIR`. Use the same folder for the proxy and the `approve` command. A folder, key or file that belongs to another user, or that other users can open, is refused.
- **What stays on disk.** A waiting request keeps its exact arguments in `approvals.json`, because those are what run. Once it is finished (run, declined, expired, failed), its arguments, result and card text are removed.
- Requests expire after 30 minutes (`approvals.ttlMs`). Each session can have 10 waiting at once (`approvals.maxPending`).

### Asking inside the client

If the client supports MCP elicitation (it says so when it connects), the proxy asks you in the client instead: a yes or no form that shows the call. Approve and the call runs at once. Decline and it doesn't run. The proxy falls back to the terminal flow when:

- you close the form without answering;
- the call is cancelled;
- the client doesn't support elicitation;
- any argument had to be cut short on the form.

While you decide, other tool calls keep working. Turn it off with `"approvals": { "elicitation": false }`.

### Approving from your phone

Start the proxy with `--approver telegram` and each held call is also sent to your private Telegram chat with Approve and Deny buttons. The bot token comes from the secret store (`taintwall-mcp secret set telegram-bot-token`); your chat id and user ids go in `"approvals": { "telegram": { "chatId": ..., "allowedUserIds": [...] } }`. Setup and threat notes: [Approve from your phone](approvals.md#approve-from-your-phone-telegram).

## Trust boundary

taintwall-mcp protects you from a model that has been tricked by text it read. It does not protect you from a program running as you. Any process running as your user can read `~/.taintwall/key` and write `approvals.json`, and so approve a call. That includes the MCP server behind the proxy (it runs as you, with your environment) and any shell tool the agent has. The same goes for keys in the secret store (see [Keep keys out of the AI app](#keep-keys-out-of-the-ai-app)). Use a separate user account if you need that boundary too.

## Sessions and taint

One proxy process is one session, and taint lasts for the whole session. Once the agent has read outside text through this server, risky calls keep needing approval until the client restarts the server. Taint is per server: two servers behind two proxies don't share it.

## Logs

Logs go to stderr only (stdout is the protocol). They say what happened (allowed, tainted, waiting, blocked, the approval id), never the arguments or results. `--quiet` turns them off.

Alerts on unusual tool use (many blocks, a high injection score, an unlisted tool, and so on) print as one line starting with `alert kind=`, even with `--quiet`. Turn them off with `"alerts": false` in the config, or change the rules with `"alerts": { "rules": { "blockedCalls": { "threshold": 3 } } }`. See [alerts](production.md#alerts-on-unusual-tool-use).

## Known limits

- **One server per proxy: stdio, and Streamable HTTP without interactive OAuth.** See [Remote servers](#remote-servers).
- **Resource reads and prompts aren't gated.** `resources/read` and `prompts/get` taint the session (from the moment they are sent) and their answers are redacted, but they always run. `paths`, `rateLimits`, `budget` and approvals apply to tool calls only. So a filesystem-style server can still hand over a file through `resources/read` that `paths.deny` blocks for its tools.
- **Not checked:** tool descriptions from `tools/list`, notifications from the server, and requests from the server to the client (sampling, roots, the server's own elicitation). They pass through as they are, and they don't taint the session.
- **MCP tasks** aren't passed on: `tasks/*` requests are refused and the server's tasks capability is hidden from the client.
- **Lock takeover.** When a process dies holding the approvals lock, the next one takes the lock over after 10 seconds. If three processes hit that exact moment, there is a very small window where two could both write. It needs a crashed process and three processes at once.
- **Windows batch files (experimental).** On Windows, `npx`, `npm`, `pnpm`, `yarn` and `bunx` are batch files
  (`npx.cmd`), which only run through `cmd.exe`. The proxy finds the command on PATH, like `cmd.exe` but never in the
  current folder: only absolute PATH folders count, and only `.com`, `.exe`, `.bat` and `.cmd` files. A name it can't
  find is refused with `cannot find "<name>" on PATH`. A `.exe` runs directly, with no shell. A `.cmd` or `.bat` runs
  through `cmd.exe` (by its full path) with every argument quoted and escaped, so the usual `npx -y ...` command works
  as is. The batch file gets `NoDefaultCurrentDirectoryInExePath=1`, so programs it starts are not looked up in the
  current folder either. `cmd.exe` can't pass `"`, `%`, `!`, a line break, another control character or a fullwidth
  quote through a batch file safely, so an argument with one of those is refused and the server does not start. Run
  the server's `.exe`, or `node` with its script, instead.
- **Taint is per server.** If the agent reads an email through one server and sends it through another, each proxy only sees its own side. Put both sets of tools behind one server, or make the sending tools `critical`.
- **The proxy can't see what the user typed**, so every `urlArgs` web address needs approval.
- **JSON-RPC batches** (from older MCP versions) are split, and their answers come back one by one.
- **Results are redacted per text.** Binary data (images, audio, blobs) and URIs are left as they are.
- **Approvals bind to a session.** If the client restarts the server before the retry, the old approval can't be used: the retry asks again.
