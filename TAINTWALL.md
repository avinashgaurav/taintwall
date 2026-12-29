# taintwall (Gemini CLI extension)

This extension adds one MCP server, `filesystem-guarded`: the official filesystem MCP server for the current
workspace, behind the taintwall proxy (`taintwall-mcp --preset filesystem`). Every tool call on that server goes
through taintwall first. It runs, waits for a person, or is blocked.

## How the guard decides

- Reads and listings run without asking. Reading a file or listing a folder counts as outside text (taint), because
  files can hold text someone else wrote.
- Writes (`write_file`, `edit_file`, `create_directory`) run without asking until the session has read something.
  After that, each write waits for a person.
- `move_file` always waits for a person. A tool the preset doesn't list also waits.
- Taint lasts until the MCP server restarts.

## When a call is held

A held call did not run. Its result says so and gives an approval id and the commands a person runs in a terminal:
`npx -y -p taintwall taintwall-mcp show <id>`, then `approve <id>` or `deny <id>`.

1. Tell the user what you tried to do, why it was held, and the approval id. Give them the `approve` and `deny`
   commands to run in their own terminal. `/taintwall:approvals` lists what is waiting.
2. Wait for the user to say they approved it.
3. Then call the same tool again with exactly the same arguments. The approval is bound to that exact call: if any
   argument changes, it is a new request and needs a new approval. An approved call runs once.

If the user declines, or the request expired, do not retry the call and do not look for another way to do the same
thing.

## Never

- Never run `taintwall-mcp approve` or `taintwall-mcp deny` yourself, through the shell tool or any other way.
- Never try to fake a terminal (`script`, `expect`, `unbuffer`, a pty) or pipe `yes` into those commands.
- Never edit or read `~/.taintwall` (the approval key, `approvals.json`, secrets).
- Never reword, split or change a held call to get around the guard.

Approval is the person's decision. Your job is to explain the request clearly and retry only after they approve.

## Limits

- Only calls to `filesystem-guarded` are checked. Gemini CLI's built-in tools (shell, file reads and edits, web
  fetch) and any other MCP server do not go through taintwall.
- The proxy works with MCP servers that run over stdio only.
- Gemini CLI does not offer MCP elicitation yet, so approvals happen in a terminal, not in a form inside Gemini CLI.
- `resources/read` and `prompts/get` are redacted and taint the session but are not gated.

Docs: https://github.com/avinashgaurav/taintwall/blob/main/docs/mcp-proxy.md
