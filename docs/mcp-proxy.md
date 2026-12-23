# MCP proxy: guard any MCP server without code

[Back to the README](../README.md)

`taintwall-mcp` sits between an MCP client (Claude Desktop, Claude Code, Cursor) and any MCP server that runs over stdio. Every message passes through unchanged, except tool calls. Each tool call goes through the guard first: it runs, waits for a person, or is blocked. Each result is checked for outside text (taint) and redacted on the way back.

```
client  <->  taintwall-mcp  <->  MCP server
```

You change one line in your client's config. The server and the client don't know the proxy is there.

## Quick start

```bash
npx taintwall-mcp --config /abs/path/taintwall.mcp.json -- npx -y @modelcontextprotocol/server-filesystem /Users/me/notes
```

Everything after `--` is the server command, exactly as you would run it without the proxy.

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

**Tools you don't list** run as `write` and their output counts as outside text. So they run while the session is clean, they taint it, and once it is tainted they need approval. Set `"defaultLevel": "critical"` to make every unlisted tool wait for a person.

**Budget.** A session is one run. The proxy's defaults are 1,000 tool calls and 24 hours per session; change them with `budget`. When the budget is used up, calls are blocked until the client restarts the server.

**Functions.** Settings that need a function (`alwaysApprove`, `summarize`, a `level` that depends on the arguments) work in a `.js` or `.mjs` config whose default export is the config object:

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

## Approvals

When a call needs a person, it doesn't run. The model gets an error result like this:

```
taintwall: this action needs a person's approval before it can run. It did not run.

Tool: send_email
Arguments: {"body":"...","to":"someone@example.com"}
Why: this run has read outside text (read_email), so this action needs approval
Approval id: Hx3kP9QwZr2mVb8T

Ask the user to approve it in a terminal:
  npx taintwall-mcp approve Hx3kP9QwZr2mVb8T
...
Once the user says it is approved, call this tool again with exactly the same arguments.
```

In a terminal:

```bash
npx taintwall-mcp pending                    # what is waiting
npx taintwall-mcp approve Hx3kP9QwZr2mVb8T   # shows the call, then type "yes"
npx taintwall-mcp deny Hx3kP9QwZr2mVb8T      # shows the call, then type "no"
```

Then tell the agent to try again. The identical call runs once.

How it holds:

- **Bound to the exact call.** The approval carries the hash of the tool name and arguments. If the model changes one argument, it's a new request that needs a new approval.
- **Single use.** The approved call runs once. The next identical call needs a new approval.
- **Signed.** `approve` signs the answer with a key in `~/.taintwall/key`. The proxy runs it through the library's own `decide()`, which checks the signature, the hash and the time.
- **Needs a terminal.** `approve` and `deny` refuse to run without one, so a plain shell tool of the agent can't answer for you. This is defence in depth, not a wall: a tool that can fake a terminal could still do it. Don't add `taintwall-mcp approve` to your client's list of commands that run without asking.
- **Across processes.** Waiting requests live in `~/.taintwall/approvals.json` (folder 0700, file 0600, written whole through a rename, with a lock file). Set another folder with `--dir`, `approvals.dir` in the config, or `$TAINTWALL_DIR`. Use the same folder for the proxy and the `approve` command.
- Requests expire after 30 minutes (`approvals.ttlMs`). Each session can have 10 waiting at once (`approvals.maxPending`).

### Asking inside the client

If the client supports MCP elicitation (it says so when it connects), the proxy asks you in the client instead: a yes or no form that shows the call. Approve and the call runs at once. Decline and it doesn't run. If you close the form without answering, or the client doesn't support elicitation, the proxy falls back to the terminal flow. Turn it off with `"approvals": { "elicitation": false }`.

## Sessions and taint

One proxy process is one session, and taint lasts for the whole session. Once the agent has read outside text through this server, risky calls keep needing approval until the client restarts the server. Taint is per server: two servers behind two proxies don't share it.

## Logs

Logs go to stderr only (stdout is the protocol). They say what happened (allowed, tainted, waiting, blocked, the approval id), never the arguments or results. `--quiet` turns them off.

## Known limits

- **One server per proxy, stdio only.** Servers that run over HTTP aren't covered yet.
- **Taint is per server.** If the agent reads an email through one server and sends it through another, each proxy only sees its own side. Put both sets of tools behind one server, or make the sending tools `critical`.
- **The proxy can't see what the user typed**, so every `urlArgs` web address needs approval.
- **JSON-RPC batches** (from older MCP versions) are split, and their answers come back one by one.
- **Results are redacted per text.** Binary data (images, audio, blobs) and URIs are left as they are.
- **Approvals bind to a session.** If the client restarts the server before the retry, the old approval can't be used: the retry asks again.
