# Changelog

## Unreleased

- **MCP proxy** (`taintwall-mcp`, a new bin): put the guard in front of any stdio MCP server, for Claude Desktop,
  Claude Code, Cursor or any MCP client, without writing code. Every message passes through unchanged except
  `tools/call`, which goes through the guard. Results are checked for taint and redacted (text only; binary data is
  left alone). `resources/read` and `prompts/get` answers count as outside text too. Anything that only looks like a
  tool call (wrong case, no id, a repeated key, a nested batch) is refused, and MCP tasks aren't passed on yet. The
  config is the library's own policy, budget, rate limit and path options as JSON (or a `.js` config for functions).
  Tools you don't list are `critical` and count as outside text. Every argument gets its own line on the approval
  card, and `taintwall-mcp show <id>` prints the full call. A call that needs a person returns
  an error result with the approval id; `npx taintwall-mcp approve <id>` (in a terminal) approves it, and the
  identical retry runs once. `deny` and `pending` too. Clients that support MCP elicitation are asked in the client.
  Approvals persist in a private file store (`~/.taintwall`, 0600, owner checked, atomic writes, a token lock) and stay
  bound to the exact tool and arguments. Finished requests keep no arguments on disk. No new runtime dependency. Docs: [docs/mcp-proxy.md](https://github.com/avinashgaurav/taintwall/blob/main/docs/mcp-proxy.md).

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
