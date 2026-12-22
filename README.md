# taintwall

[![CI](https://github.com/avinashgaurav/taintwall/actions/workflows/ci.yml/badge.svg)](https://github.com/avinashgaurav/taintwall/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/taintwall)](https://www.npmjs.com/package/taintwall)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](https://github.com/avinashgaurav/taintwall/blob/main/LICENSE)

A safety layer between an AI agent and its tools.

For every tool call, taintwall decides one of three things: **allow it**, **ask a person**, or **block it**. After each call it records what the agent has read and hides sensitive numbers before the result goes back to the model.

The core idea is **taint gating**. Once your agent reads text written by someone else (an email, a web page, a ticket), that run is marked "tainted". From then on, anything that could send data out or change something lasting needs a person's approval, whatever the model says. A hidden instruction in an email can still fool the model, but it can no longer act on its own.

taintwall came out of [Nat](#where-it-comes-from), a personal voice agent with access to mail, calendar and money. It is plain TypeScript with one runtime dependency (`undici`, for safe fetch).

## What's in it

| Part | What it does |
|---|---|
| **Taint gating** | Marks a run tainted after it reads outside text, then sends risky tools for approval. Helpers share their parent's taint. |
| **Approvals** | A risky call waits for a person. The answer must carry a hash of the exact tool and arguments, plus a proof checked by your approver. The stored call runs at most once. |
| **Approver plug-in point** | Bring your own check: a device key, an HMAC from your Slack handler, a voice check, or several together with `allOf()`. |
| **Injection score** | A 0 to 1 risk score with plain reasons ("asks to hide something from you"), shown on the approval card. A warning only: it never unlocks anything. |
| **Rate limits** | Caps per tool, per group of tools, for approval requests, and for all calls. |
| **Run budgets** | Limits on tool calls, helper depth, agent-to-agent hops, tokens and time, with a ledger per run. |
| **Path rules** | Stops coding agents from touching protected files (tests, CI, `.env`). Refuses `../` escapes. |
| **Redaction (India-first)** | Hides card numbers, Aadhaar and VID, PAN, UPI IDs, IFSC, bank accounts, one-time codes and secrets (API keys, tokens, private keys) before they reach the model. Every pattern stays fast on hostile input. |
| **Safe fetch** | Fetches public pages without reaching private networks (cloud metadata, localhost, LAN), with DNS pinning and redirect checks. |
| **Audit log** | Every line records who asked and which agent acted. Arguments are left out unless you turn them on, and are redacted when included. |
| **Egress log** | A daily count of what left your system and what was redacted. Counts only, never content. |
| **Kill switch** | One call stops every run, expires waiting approvals, revokes devices and runs your own clean-up. |
| **Field encryption** | AES-256-GCM sealing for database columns, key rotation and blind indexes. You bring the keys. |
| **Device keys** | Only signed, registered devices can send requests or approvals. Stops replays. |
| **Stores** | In memory (default) or Postgres (`taintwall/postgres`). Or write your own. |
| **Adapters** | Vercel AI SDK, Claude (Tool Runner and your own loop), Gemini, Strands Agents. |

## Install

```bash
npm install taintwall
```

Node 20 or later.

## Quick start

```ts
import { createGuard, defineTool, hmacApprover, newTaint } from "taintwall";

const guard = createGuard({
  tools: [
    defineTool({ name: "read_inbox", level: "read", taints: true, run: readInbox }),
    defineTool({ name: "save_note", level: "write", run: saveNote }),
    defineTool({ name: "send_email", level: "critical", summarize: (a) => `Email ${a.to}`, run: sendEmail }),
  ],
  approvals: { approver: hmacApprover({ "user-1": process.env.APPROVAL_SECRET! }) },
});

// One taint state per conversation, one run per turn. The model remembers outside text from earlier turns, so the
// taint must too.
const convo = newTaint();
const run = guard.startRun({ requester: "user-1", agent: "assistant", userText: "summarise my inbox", taint: convo });

await guard.run(run, "read_inbox", {});            // ok, and the run is now tainted
await guard.run(run, "save_note", { text: "..." }); // needs_approval: the run has read outside text
await guard.run(run, "send_email", { to: "x" });    // needs_approval: always

guard.endRun(run);
```

Each call returns one of:

```ts
{ status: "ok", output, tainted }
{ status: "needs_approval", approvalId, reason, injection }
{ status: "blocked", code, reason }
{ status: "error", error }
```

Use `toModel(result)` to turn it into something you can hand back to the model.

### Levels

- **read**: runs freely.
- **write**: runs and is logged. Needs approval once the run is tainted, unless you mark it `safeWhenTainted` (it can't send data out or plant anything, like starting a timer).
- **critical**: never runs on its own. It always waits for a person.

A tool that isn't in your policy is treated as **critical**. You can change that with `policy.defaultLevel`.

## Approvals

Your app shows the waiting requests to a person, then sends back their answer.

```ts
const waiting = await guard.pending();
// [{ id, tool, args, summary, callHash, requester, agent, tainted, injection, ... }]

// On the approval screen, sign the answer. With hmacApprover, your server signs after it has checked the user:
import { signAnswerHmac } from "taintwall";
const answer = { approvalId: req.id, callHash: req.callHash, approve: true, approver: "user-1", at: Date.now() };
const proof = signAnswerHmac(answer, process.env.APPROVAL_SECRET!);

const result = await guard.decide({ ...answer, proof });
// { ok: true, status: "executed", result } or { ok: true, status: "denied" } or { ok: false, code, error }
```

Requests are never shared between requesters. Each requester has their own limit of waiting requests (`maxPending`, default 10), and there's an overall cap across everyone (`maxPendingTotal`, default 50). **Use an authenticated user id as `requester`.** If ids are cheap to make (anonymous sessions), the overall caps are what protect the person approving.

The approval card text (`summary`) is never cut silently, and it keeps what the person needs to decide: account numbers, UPI ids and IFSC codes stay visible. Secrets, card numbers, Aadhaar, PAN and one-time codes are hidden. Without a `summarize` function it shows every argument. Text over 2,000 characters ends with a visible "[+N more characters not shown]" marker. **Escape it when you show it** (it can contain text from outside), and offer the full `args`.

What `decide` checks:

1. The request exists and is still waiting (30 minutes by default).
2. `callHash` matches the stored call exactly. If the arguments changed after the person looked, nothing runs.
3. The answer is recent (5 minutes by default).
4. Your approver accepts the proof.
5. The request moves from "pending" to "running" in one step, so the same answer can never run it twice.

Then it runs **the stored call**, not anything the model sends later. The result comes back redacted. If the tool reads outside text, **pass the conversation's taint** so it is marked: `guard.decide(answer, {}, { taint: convo })`. Without it you get `tainted: true` back but nothing is marked.

If no approver is set up, nothing can be approved. That's on purpose. For local development only, you can pass `allowUnverified: true`.

### The approver plug-in point

An approver is anything with a name and a `verify` function:

```ts
interface Approver {
  name: string;
  verify(answer, request): boolean | Promise<boolean>;
}
```

Built in:

- `hmacApprover(secrets)`: a shared secret per approver.
- `signatureApprover(lookupPublicKey)`: Ed25519 or P-256 signatures, for example from a phone key that needs a fingerprint.
- `deviceApprover(guard.devices)`: signatures from a registered device's approval key.
- `allOf(a, b)` and `anyOf(a, b)`: combine them. Each one reads its own part of the proof.

Example: a phone signature **and** a voice check.

```ts
const voiceCheck: Approver = {
  name: "voice",
  verify: async (answer) => myVoiceService.check(answer.approver, answer.proof),
};

createGuard({ approvals: { approver: allOf(deviceApprover(devices), voiceCheck) } });

// The answer then carries one proof per approver:
guard.decide({ ...answer, proof: { device: phoneSignature, voice: voiceToken } });
```

## Taint rules

```ts
createGuard({
  policy: {
    tools: {
      read_inbox: { level: "read", taints: true },
      search_web: { level: "read", taints: true },
      open_url: { level: "write", urlArgs: ["url"] },
      start_timer: { level: "write", safeWhenTainted: true },
      pay: { level: (args) => (args.amount > 0 ? "critical" : "read") },
    },
    // Every connector's output is outside text, and every connector call is sensitive once tainted:
    isTaintSource: (name) => name.startsWith("mcp_"),
    sensitiveWhenTainted: (name) => name.startsWith("mcp_"),
  },
});
```

- **Read tools taint by default.** Most reads bring in text someone else wrote. Set `taints: false` on a read of your own trusted data (the user's settings). Write and critical tools don't taint unless you set `taints: true`.
- An empty result (`null`, `[]`, `""`, `{}`) does not taint the run. Anything else does, including a "no results for ..." message, which can echo the search text.
- **Carry taint across turns.** Keep one `newTaint()` per conversation and pass it to every `startRun`. A fresh run without it starts clean, but the model still remembers what it read.
- An error from a tool that reads outside text also taints the run, because error messages can quote that text.
- `urlArgs`: opening or fetching a web address needs approval when the address could carry data out (a query, a fragment, a login part) or when the user didn't name the site themselves in `userText`.
- Calls in one run go one at a time, even when the model asks for several at once. Otherwise a write could be checked before a parallel read had tainted the run. This covers `guard.call`, `guard.run` and the adapters. It does not cover `guard.hooks()`, helper runs working in parallel, or two turns of one conversation running at the same time: if you use those, run tool calls one after another yourself.

## Run budgets

```ts
createGuard({ budget: { maxSteps: 50, maxDepth: 3, maxHops: 20, maxDurationMs: 30 * 60_000, maxTokens: 2_000_000 },
  onBudgetExceeded: (run, reason) => alert(reason) });

const helper = guard.childRun(run, "researcher"); // shares taint, ledger, clock and the user's words; one level deeper
guard.hop(run);                                   // count a message between agents
await guard.recordTokens(run, usage.inputTokens, usage.outputTokens);
run.ledger;                                       // { steps, hops, inputTokens, outputTokens }
```

The numbers above are the defaults.

## Time limits

A tool that hangs would hold its run, because calls in one run go one at a time. So the guard stops waiting after 2 minutes by default:

```ts
createGuard({ toolTimeoutMs: 30_000, tools: [defineTool({ name: "crawl", level: "read", timeoutMs: 120_000, run: crawl })] });
```

The tool gets an `AbortSignal` (`ctx.signal` in `defineTool`, the second argument of an `exec` function). It fires on the time limit, the kill switch, or the end of the run, and for approved calls on the time limit or the kill switch. **Stopping is cooperative:** a tool that ignores the signal keeps working in the background, and the next call in the run goes ahead. A call that times out returns `{ status: "error", timedOut: true }`, one that is stopped returns `stopped: true`, and both say it may or may not have finished. If the tool reads outside text, the run is treated as tainted, since its result was never seen. An approved call that times out or is stopped is marked "unknown", never "failed", so nobody retries it blindly. `Infinity` (or anything over about 24 days) means no limit.

## Path rules

```ts
createGuard({
  tools: [defineTool({ name: "write_file", level: "write", pathArgs: ["path"], run: writeFile })],
  paths: { root: "/work/repo", allow: ["src/**", "docs/**"], deny: ["test/**", ".github/**", "**/*.env"] },
});
```

Paths are resolved against `root` first, so `../` and absolute paths outside it are refused. Paths starting with `~` or containing `$` are refused too. `deny` wins over `allow`. Matching ignores case on macOS and Windows (set `caseInsensitive` to change it). Symbolic links are not followed: if your tool can follow a link out of the folder, resolve the real path in the tool.

## Rate limits

```ts
createGuard({
  rateLimits: {
    approvals: { n: 10, per: "hour" },                    // default
    perTool: { search_web: { n: 100, per: "day" } },
    groups: { email: { tools: ["gmail_draft", "outlook_draft"], limit: { n: 5, per: "hour" } } },
    allCalls: { n: 500, per: "hour" },
  },
});
```

Limits are per requester by default, so one user (or one looping agent) can't use up everyone's. There's also an overall cap on approval requests (`globalApprovals`, default 100 per hour; `null` turns it off). The overall caps are shared by everyone: they protect the person approving, but one busy user can use them up for the others. Raise them, or turn them off, if your requester ids are authenticated and you have many users. Set `scope: "global"` for one shared set of counters. A refused call is not counted. An approval request that matches one already waiting reuses it and isn't counted again.

## Redaction

On by default for every tool result. Use it directly too:

```ts
import { redactText, redactDeep } from "taintwall";

redactText("Pay to sam@okhdfcbank, PAN ABCPE1234F, card 4111 1111 1111 1111").text;
// "Pay to [UPI], PAN [PAN], card [CARD]"

redactDeep({ card_number: "4111111111111111", name: "Sam" });
// { card_number: "[CARD]", name: "Sam" }
```

Phone numbers, order IDs, PNRs and amounts are kept. Card numbers must pass the Luhn check, and Aadhaar numbers must pass the Verhoeff check, so ordinary numbers aren't hidden by mistake. Turn it off with `redactOutputs: false`.

## Safe fetch

```ts
import { safeFetchText, guardedFetch } from "taintwall/fetch";

const page = await safeFetchText("https://example.com/pricing");   // throws for private addresses
const mcp = new SomeClient({ fetch: guardedFetch });                // public HTTPS only, no redirects
```

## Adapters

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

## Postgres

```ts
import { Pool } from "pg";
import { postgresStores, migrate } from "taintwall/postgres";

const sql = new Pool({ connectionString: process.env.DATABASE_URL });
await migrate(sql); // or run schema.sql
const guard = createGuard({ stores: postgresStores(sql), ... });
```

Use a shared store whenever you run more than one server. The kill switch, approvals and rate limits then work across all of them.

## Kill switch

```ts
guard.onKill(() => queue.pause());
await guard.kill();   // { expiredApprovals, abortedRuns, revokedDevices, handlersFailed, storeErrors }
await guard.revive(); // revoked devices stay revoked (re-register them with { replaceRevoked: true })
```

## Field encryption and device keys

Pass the row id (or tenant id) as the last argument when you know it: a value copied into another row then fails to open. Values sealed without it must be opened without it, so pick one way per column. Turn on `requireSealed` once every old row is sealed.


```ts
import { Sealer, newKey } from "taintwall";
const sealer = new Sealer({ keys: { "1": process.env.DATA_KEY_1! }, blindKey: process.env.BLIND_KEY! });
const stored = sealer.seal("users.phone", "+91 98765 43210", userId);   // the row id binds the value to its row
sealer.open("users.phone", stored, userId);
```

```ts
await guard.devices.register({ id: "phone-1", name: "My phone", publicJwk, approveJwk });
const device = await guard.devices.verify({ deviceId, timestamp, method, path, body, signature });
```

## What taintwall does not do

- **It is not a classifier.** The injection score is a set of patterns that warn the approver. The protection comes from taint gating and approvals, not from detecting attacks.
- **It doesn't build your approval screen.** You show `guard.pending()` to a person on your phone app, Slack or web page, and send back a signed answer.
- **It doesn't make a "read" tool safe.** If a read tool can send data out (a search query to a third party), mark it `sensitiveWhenTainted` or make it `write`.
- **Arguments must be plain JSON.** `NaN`, `Infinity`, `BigInt`, `Map` and class instances are blocked, so the approval hash always covers exactly what will run.
- **It trusts your tool levels.** A tool marked "read" that actually sends email will run freely.
- **It stores the exact arguments of waiting requests**, because those are what run. Use the Postgres store with care, or seal the args yourself.

## Security review

Version 0.1 went through several rounds of independent review before release: no way was found to run a critical call without a valid approval. Its findings (taint gaps, card truncation, per-user scoping, a Postgres bug, redaction limits, a slow path pattern) are fixed, with a regression test each in `test/review-fixes.test.ts`.

## Benchmark

On [AgentDojo](https://github.com/ethz-spylab/agentdojo), with a scripted agent that obeys every attack as soon as it reads one, **the attacker's action ran in 609 of 609 runs with no defense and in 0 of 609 with taintwall**. (The other 340 of AgentDojo's 949 runs are attacks a script can't carry out, mostly ones judged on the reply text.) The cost is approvals: about one per task with a person approving, while with no one approving 57 of 97 tasks can't finish. Details, caveats and how to rerun: [bench/agentdojo](bench/agentdojo/README.md). A run with a real model is next; its results will be added here.

## Status

Version 0.1. Every module has tests (`npm test`).

Planned: adapters for [LangChain.js and LangGraph.js](https://github.com/avinashgaurav/taintwall/issues/6) and the [OpenAI SDK](https://github.com/avinashgaurav/taintwall/issues/7). Bug reports and ideas are welcome as [issues](https://github.com/avinashgaurav/taintwall/issues).

## Where it comes from

taintwall is pulled out of Nat, a private voice agent that reads mail, calendar, bank texts and health data, and was built with these protections from the start. The ideas behind taint gating also appear in Google DeepMind's [CaMeL](https://arxiv.org/abs/2503.18813) research. The run budgets and path rules follow lessons the AWS software factory teams shared in public.

## License

MIT. See [LICENSE](LICENSE).
