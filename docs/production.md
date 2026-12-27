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
| `approvalRequests` | `approval_requests` | 10 approval requests in 10 minutes |
| `injection` | `injection` | a tool result scores 0.6 or more (the "high" label), per run |
| `budget` | `budget` | a run at 80% of its hops, helper depth or time, and again when over any budget, per run |
| `unlistedTool` | `unlisted_tool` | a tool not in the policy is called, once per tool per run |
| `deniedRetry` | `denied_retry` | a call a person denied is asked for again 3 times in 1 hour |

Each rule takes its own numbers (`threshold`, `windowMs`, `minScore`, `nearRatio`), or `false` to turn it off.

An alert is `{ kind, requester, runId?, tool?, count, windowMs, at, detail }`. The text is redacted and capped. It never holds arguments, results or secrets.

- The same kind for the same requester alerts at most once per window.
- `onAlert` runs after the call has moved on. Its errors are caught, and the guard stops waiting for it after `timeoutMs` (default 5 seconds). It can never change or delay a decision.
- Counters live in memory, per server. Old ones are dropped, and at most `maxKeys` (default 10,000) are kept.
- With an audit sink, each alert is also written as an audit event with outcome `"alert"`.
- The MCP proxy prints each alert to stderr on one line, even with `--quiet`. Set `"alerts": false` in its config to turn them off, or `"alerts": { "rules": { ... } }` to change them.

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
