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
text blocks are redacted and media blocks (images, files, audio) are kept as they are, but a read that returns one
still taints the run. With `responseFormat: "content_and_artifact"`, only the content is redacted: the artifact is not
sent to the model, so it is passed through, and any artifact from a read taints the run. A tool error comes back as an
error with its text redacted. The adapter does not import LangChain, so two copies of it in one app do not matter.

Not covered: a tool that returns a LangGraph `Command`. The tool still runs, but its result is withheld and the state
update is not applied, because the guard cannot check it.

### Pausing a LangGraph graph for approval

Pass `onApproval` and call `interrupt()` in it. The graph pauses. Show `guard.pending()` to a person, then resume with
their signed answer. `guard.decide` runs the stored call, and its result goes back to the model as the tool's result.
Give `decide` the original tool, not the guarded one, or the call would wait for approval again.

```ts
import { interrupt, Command } from "@langchain/langgraph";

const tools = guardLangChainTools(guard, () => run, [searchInbox, sendEmail], {
  onApproval: async ({ approvalId }) => {
    const answer = interrupt({ approvalId });              // the graph stops here until you resume it
    const r = await guard.decide(answer, { send_email: (args) => sendEmail.invoke(args) }, { taint: convo });
    return r.ok && r.status === "executed" ? JSON.stringify(r.result) : JSON.stringify(r);
  },
});
// Needs a checkpointer. Later, when the person answers:
await graph.invoke(new Command({ resume: signedAnswer }), { configurable: { thread_id } });
```

## Any other framework

For any other framework, use `guard.check(run, call)` before the tool and `guard.observe(run, call, output)` after, or `guard.hooks(run)`.
