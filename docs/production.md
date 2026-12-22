# Running in production: Postgres, kill switch, encryption and device keys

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
