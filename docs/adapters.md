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

// LangChain.js and LangGraph.js (tools made with tool() or any StructuredTool)
import { guardLangChainTools } from "taintwall/adapters/langchain";
const tools = guardLangChainTools(guard, run, [searchInbox, sendEmail]);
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

## LangChain.js and LangGraph.js

`guardLangChainTools` returns guarded copies of your tools. Use them everywhere you would use the originals:
`model.bindTools(tools)` or `new ToolNode(tools)`. LangChain checks the input against the schema first, so the guard sees the exact arguments that will run. Calls in one run go one at a time, even when
ToolNode runs them at once. For an agent that lives across turns, pass `() => run` instead of `run`.

A call that needs approval or is blocked does not run. The tool returns a message that tells the model it is waiting
for a person (or why it was refused). Results are redacted: text as text, objects by key. In a list of content blocks,
text blocks are redacted and media blocks (images, audio, binary files) are kept as they are, but a read that returns
one still taints the run. A file or document block that carries text is redacted like other data. With
`responseFormat: "content_and_artifact"`, only the content is redacted: the artifact is not sent to the model, so it is
passed through, and any artifact from a read taints the run. It is still kept, unredacted, in LangGraph state,
checkpoints and traces. A tool error comes back as an error with its text redacted. The adapter does not import
LangChain, so two copies of it in one app do not matter. Needs `@langchain/core` 1.5 or later.

Not covered:

- A tool that returns a LangGraph `Command`. The tool still runs, but its result is withheld and the state update is
  not applied, because the guard cannot check it.
- A tool class that overrides `invoke` or `call` and never calls `_call`. The guard only sees calls that reach `_call`,
  as every `tool()` and plain StructuredTool does.

### Pausing a LangGraph graph for approval

Pass `onApproval: interruptApprovals(...)`. The graph pauses with `interrupt()`. Show `guard.pending()` to a person,
then resume with their signed answer. `guard.decide` runs the stored call, and its result goes back to the model as
the tool's result. Give it the original tools, not the guarded ones, or the call would wait for approval again.

```ts
import { interrupt, Command } from "@langchain/langgraph";
import { guardLangChainTools, interruptApprovals } from "taintwall/adapters/langchain";

const tools = guardLangChainTools(guard, () => run, [searchInbox, sendEmail], {
  onApproval: interruptApprovals(guard, { interrupt, executors: { send_email: (args) => sendEmail.invoke(args) }, taint: convo }),
});
// Needs a checkpointer. Later, when the person answers:
await graph.invoke(new Command({ resume: signedAnswer }), { configurable: { thread_id } });
```

If the model asks for two approvals in one turn, the graph pauses once for each: resume with one answer at a time.
LangGraph runs the tools node again on each resume, so a call approved in an earlier pass asks again; it gets back its
stored result and nothing runs twice. That replay step trusts the resume value: keep resumes server-side, since a
stale `approvalId` can repeat an earlier result for an identical call (nothing runs; tracked in #21). You can write
your own `onApproval` instead. Whatever it returns is redacted
before it reaches the model.

## Any other framework

For any other framework, use `guard.check(run, call)` before the tool and `guard.observe(run, call, output)` after, or `guard.hooks(run)`.
