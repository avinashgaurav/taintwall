# Taint rules

[Back to the README](../README.md)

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
