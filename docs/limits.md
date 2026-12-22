# Run budgets, time limits and rate limits

[Back to the README](../README.md)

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
