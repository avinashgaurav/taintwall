# Adapters

[Back to the README](../README.md)

```ts
// Vercel AI SDK
import { guardVercelTools } from "taintwall/adapters/vercel-ai";
await generateText({ model, tools: guardVercelTools(guard, run, tools), prompt });

// Claude Tool Runner
import { guardClaudeTools } from "taintwall/adapters/claude";
await client.beta.messages.toolRunner({ model, messages, tools: guardClaudeTools(guard, run, tools) });

// Claude, your own loop
import { claudeToolResult } from "taintwall/adapters/claude";
const result = await claudeToolResult(guard, run, toolUseBlock, handlers);

// Gemini
import { geminiFunctionResponses } from "taintwall/adapters/gemini";
const parts = await geminiFunctionResponses(guard, run, response.functionCalls ?? [], handlers);

// Strands Agents (a plugin on the SDK's before and after tool-call hooks)
import { strandsGuard } from "taintwall/adapters/strands";
const agent = new Agent({ model, tools, plugins: [strandsGuard(guard, run)] });
```

With Strands, a call that needs approval is cancelled before it runs: its tool call is closed with an error result
that tells the model it is waiting for a person. When the person approves, `guard.decide` runs the stored call
outside the agent, and its result is not sent to the agent by itself: give it back as a new message if the agent
should see it. Executors take the guard's `(args, ctx)` signature, not a Strands tool's `(input, toolContext)`. Pass
the conversation's taint, so a result that brings in outside text taints the next turn. For an agent that lives across
turns, pass `() => run` instead of `run` and start a new run each turn with that taint.

```ts
const result = await guard.decide(answer, { save_note: (args) => saveNote(args) }, { taint: convo });
if (result.ok && result.status === "executed") await agent.invoke(`The approved action finished: ${JSON.stringify(result.result)}`);
```

Text and JSON results are redacted block by block; images and other blocks are passed through, but they taint the run
when they come from a tool that reads outside text. The guard's hooks run last (order 1000): a hook of yours that
changes a call's tool or input must run before it. If your app ends up with two copies of `@strands-agents/sdk` (two
installs, or a bundler duplicate), the plugin refuses to attach instead of silently never running: pass your own
import with `strandsGuard(guard, run, { sdk: await import("@strands-agents/sdk") })`. A read that returns only blank
text does not taint, like a blank string from any other tool.

For any other framework, use `guard.check(run, call)` before the tool and `guard.observe(run, call, output)` after, or `guard.hooks(run)`.
