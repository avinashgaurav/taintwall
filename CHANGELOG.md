# Changelog

## Unreleased

This is a breaking change, so the next release should be 0.3.0 (package.json is not bumped yet).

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
  used for the nonce key must be at least 16 bytes. After 10 refused resume values for one pause, the request is
  cancelled and the model gets an error: that approval is lost.
- **Genkit**: `guardGenkitTools` (and `guardGenkitTool`) wrap Genkit tools so a call you make yourself, and a call from a
  `generate()`, prompt or resume without `genkitGuard` in `use`, goes through the guard too. Use both: with the
  middleware, each call is checked exactly once (the middleware gives the checked tool run a one-use pass, which tool
  arguments and nested tool calls cannot get). `genkitExecutors` runs approved calls with the original tools. If the pass does not reach the tool (a middleware
  after `genkitGuard`, or a Genkit version that copies the call), the call is refused with a "pass mismatch" reason
  and written to the audit log. `genkitExecutors` returns only a multipart tool's `output` and drops its content parts. Closes #22.

Fixes for [#25](https://github.com/avinashgaurav/taintwall/issues/25).

- Redaction: a UPI id followed by `-text` or `.digit` (`sam@ybl-SAMEER`, `sam@ybl.5`) is now hidden. Emails such as
  `sam@ybl.co.in` and `a.b@gmail.com` are still left alone.
- Redaction: a secret value that starts with `[` (`token=[hunter2xyz]`) is now hidden. Values that are already
  placeholders (`[SECRET]`, `[PRIVATE KEY]`) are still left alone, so redacting text twice changes nothing.
- Redaction: a NUL character can no longer hide a secret. Text is checked once with each NUL read as a word break
  and once with it deleted. NULs are still removed from the result.
- Injection score: look-alike senders under `.nic.in` and `.res.in` are now caught.
- Injection score: a long piece is now read whole up to 400,000 characters in all (was 60,000, head and tail
  only). A longer piece is read in windows spread over its whole length. The HTML comment check is now one pass,
  and at most 500 distinct senders are checked, so scoring stays fast.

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
