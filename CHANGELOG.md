# Changelog

## Unreleased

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
