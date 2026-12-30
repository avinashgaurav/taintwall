# taintwall (Gemini CLI extension)

This extension adds one MCP server, `filesystem-guarded`: the official filesystem MCP server for the current
workspace, behind the taintwall proxy (`taintwall-mcp --preset filesystem`). Every tool call on that server goes
through taintwall first. It runs, waits for a person, or is blocked.

## How the guard decides

- Reads and listings run without asking. Reading a file or listing a folder counts as outside text (taint), because
  files can hold text someone else wrote. `get_file_info` and `list_allowed_directories` don't taint.
- Writes (`write_file`, `edit_file`, `create_directory`) run without asking until the session has read something.
  After that, each write waits for a person. `edit_file` also taints, because its answer is a diff of the file.
- `move_file` always waits for a person. So does every tool the preset doesn't list, such as `append_file`,
  `copy_file`, `delete_file` and `delete_directory`.
- Taint lasts until the MCP server restarts.

## When a call is held

A held call did not run. Its result says so and gives an approval id and the commands a person runs in a terminal:
`npx -y -p taintwall@0.8.0 taintwall-mcp show <id>`, then
`npx -y -p taintwall@0.8.0 taintwall-mcp approve <id>` or `deny <id>`. The result itself prints the same commands without the version (`npx -y -p taintwall taintwall-mcp ...`); both forms work.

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
  fetch) and any other MCP server do not go through taintwall. A user can deny Gemini's built-in `write_file` and
  `replace` tools with a policy file so that file writes go through `filesystem-guarded`; see the docs.
- The proxy works with MCP servers that run over stdio, and remote ones over Streamable HTTP (`--remote`) that
  don't need an interactive OAuth sign-in.
- Gemini CLI does not offer MCP elicitation yet, so approvals happen in a terminal, not in a form inside Gemini CLI.
- `resources/read` and `prompts/get` are redacted and taint the session but are not gated.

Docs: https://github.com/avinashgaurav/taintwall/blob/main/docs/mcp-proxy.md
