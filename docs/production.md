# Running in production: Postgres, kill switch, alerts, encryption and device keys

[Back to the README](../README.md)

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

## Alerts on unusual tool use

Opt in with `alerts`. The guard counts what it sees for each requester and calls `onAlert` when something looks off.

```ts
const guard = createGuard({
  alerts: {
    onAlert: (a) => pager.send(`${a.kind} for ${a.requester}: ${a.detail}`),
    rules: { blockedCalls: { threshold: 3, windowMs: 30_000 }, unlistedTool: false },   // optional
  },
});
```

| Rule | Kind | Default |
| --- | --- | --- |
| `blockedCalls` | `blocked_calls` | 5 blocked calls in 60 seconds (kill switch blocks don't count) |
| `approvalRequests` | `approval_requests` | 10 new approval requests in 10 minutes (reused, rate limited or refused ones don't count) |
| `injection` | `injection` | a tool result scores 0.6 or more (the "high" label). Once per run in 10 minutes, and again if a later result scores higher |
| `budget` | `budget` | a run at 80% of its hops, helper depth or time, and again when over any budget. Once each per run in 10 minutes |
| `unlistedTool` | `unlisted_tool` | a tool not in the policy is called. At most one alert per requester per hour, naming up to 5 new tools and a count |
| `deniedRetry` | `denied_retry` | the exact call a person denied (same approval hash) is asked for again 3 times in 1 hour. Changed arguments make a new hash and start over |

Each rule takes its own numbers (`threshold`, `windowMs`, `minScore`, `nearRatio`), or `false` to turn it off.

An alert is `{ kind, requester, runId?, tool?, count, windowMs, at, detail, droppedSince? }`. The text is redacted and capped. It is built from fixed text, tool names and counts, never from arguments or results.

- Debounce: the count rules alert at most once per requester per window. The per-run rules work as the table says.
- Across all requesters, each count rule also alerts (with requester `"*"`) at 10 times its threshold, so a flood spread over many requesters is still seen.
- `onAlert` runs after the call has moved on. Its errors are caught, and the guard stops waiting for it after `timeoutMs` (default 5 seconds). It never changes a decision and is not waited for. Keep it fast: slow synchronous code in it still blocks the event loop.
- At most 100 `onAlert` calls run at once (plus one per kind). Past that an alert is dropped, written to the audit log as `alert_dropped`, and counted in the next alert's `droppedSince`. A dropped alert does not mute its kind.
- Counters live in memory, per server, each dropped once its own window has passed. At most `maxKeys` (default 10,000) are kept. If live keys pass the cap, about 10% are dropped, from the requesters with the most keys first, and one `tracker_saturated` alert fires.
- With an audit sink, each alert is also written as an audit event with the new outcome `"alert"`, in order with the other audit events (`guard.hop` is synchronous, so its budget alert is not awaited).
- Windows use the guard's clock (`now`). If it steps back, time since an event counts as zero, so existing counters and debounce marks last longer by the size of the step.
- Thresholds above 10,000 are refused when the guard is created.
- Before a process exits, `await guard.flushAlerts()`: an alert raised just before exit may otherwise not reach `onAlert`.
- The MCP proxy prints each alert to stderr on one line, even with `--quiet`, and prints any still pending when it shuts down. Set `"alerts": false` in its config to turn them off, or `"alerts": { "rules": { ... } }` to change them.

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
