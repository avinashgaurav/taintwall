# Egress guard

[Back to the README](../README.md)

taintwall checks tool calls that go through it. If part of your app sends data out some other way (its own `fetch`, an email client, a webhook call), the guard never sees it. The egress guard closes that gap for one Node process: it checks every outgoing request, and ties each one to the run that made it.

It is opt in. Nothing changes until you call `installEgressGuard`.

## Setup

```ts
import { createGuard } from "taintwall";
import { installEgressGuard } from "taintwall/egress-guard";

const guard = createGuard({ /* your tools and approvals */ });

const uninstall = installEgressGuard(guard, {
  allow: ["api.openai.com", "*.anthropic.com", "db.internal:5432"],  // always allowed
  onAsk: (card) => notifyMe(card),                                     // send the approval card to a person
});

// Wrap each agent turn, so traffic outside tool calls is tied to its run.
await guard.withRun(run, () => agentLoop(run));

uninstall();   // restores the original fetch, http, https and sockets
```

Guarded tool calls set the current run by themselves. `guard.withRun` covers everything else in the turn.

## The rule

| Where the request comes from | What happens |
|---|---|
| Outside any run | Allowed. With `outsideRun: "allowlist"`, only hosts on the allow list. |
| A run that has not read outside text | Allowed. |
| A tainted run, host on the allow list | Allowed. |
| A tainted run, private or local address not on the list | Refused, no approval offered (set `privateAddresses: "ask"` to treat it like any host). |
| A tainted run, any other host | Needs a person's approval of that exact request. |

Put every service your app itself needs in `allow`: your model API, your database, your queue, your approval channel. A tainted run that talks to an unlisted database is held like any other request.

## Two modes

**"ask" (default).** The request waits. taintwall creates an approval request, calls your `onAsk(card)`, and waits up to `waitMs` (default 5 minutes). If a person approves, the request goes on by itself. If they decline, nobody answers in time, or the run is stopped, it fails with an `EgressBlockedError` that carries the `approvalId`. A request that timed out is expired, so a late answer does nothing.

**"block".** For servers nobody watches. The request fails at once with an `EgressBlockedError` that carries the `approvalId`. After a person approves, the identical request passes once (within `grantTtlMs`, default 10 minutes).

Either way, the approval is for that exact request only, and only once:

- It is bound to a hash (keyed with `approvals.hashKey`) of the method, host, port, path and query. A different path, query, method or port needs a new approval.
- The query string is never shown or stored, only its hash. The card shows the path with sensitive values hidden.
- The body is not part of the hash. An approval lets that request through with whatever body the app sends.
- Two identical requests waiting at once share a card, but one approval lets only one of them through; the other asks again.

Approvals go through the usual machinery: `guard.pending()`, `guard.decide()`, the same approver check, rate limits, the cap on waiting requests, and audit events with the tool name `taintwall.egress`. With a shared store (Postgres), you can approve from another process: give its `decide` the executors from `egressExecutors`.

```ts
import { egressExecutors } from "taintwall/egress-guard";
await guard.decide(answer, egressExecutors);
```

## What it hooks

- `globalThis.fetch`: full detail (method, host, port, path, query).
- `node:http` and `node:https` `request` and `get`: full detail.
- `net.Socket.prototype.connect`, which every TCP connection goes through: `net.connect`, `tls.connect`, SMTP and database clients, the `undici` package, HTTP/2. Here it sees only host and port, so the card says "tcp connection to host:port".

A request already let through at the fetch or http level is not checked again at the socket.

Errors: `fetch` throws `EgressBlockedError`. `http.request` and sockets emit it as an `"error"` event. Clients that wrap errors (the `undici` package) put it in `error.cause`. Nothing is sent before the request is let through: writes made while waiting are held, and dropped if it is refused.

## Options

| Option | Default | What it does |
|---|---|---|
| `allow` | `[]` | `"host"`, `"*.example.com"` (any subdomain), `"host:port"`, `"[::1]:8080"`, `"unix:/path.sock"` |
| `mode` | `"ask"` | `"ask"` holds the request, `"block"` fails it at once |
| `outsideRun` | `"allow"` | `"allowlist"` allows only listed hosts when no run is current |
| `privateAddresses` | `"block"` | `"ask"` lets private and local addresses be approved |
| `trustGuardedTools` | `false` | `true` skips checks inside a guarded tool call (the guard already decided it) |
| `waitMs` | 5 minutes | ask mode: how long to wait for an answer |
| `pollMs` | 1 second | ask mode: how often to read the store while waiting (an approval in this process wakes it at once) |
| `grantTtlMs` | 10 minutes | block mode: how long an approval can be used by the retry |
| `onAsk` | none | called once per new approval request with the card |

## Limits

Be clear about what this does not cover:

- **Only this Node process.** Child processes (`child_process`, `curl`), worker threads, other processes and other machines are not checked.
- **Native addons** that open their own sockets in C or C++ are not seen.
- **DNS and UDP.** A lookup of `secret.attacker.example` can carry data out; DNS lookups and `dgram` are not checked.
- **Connections opened earlier.** A pooled connection (keep-alive HTTP, an SMTP or database pool) opened before the run was tainted, or by an allowed request, is not checked again at the socket. `fetch` and `http` requests are still checked one by one; raw writes on an open socket are not.
- **Lost run context.** The run comes from `AsyncLocalStorage`. Code that drops it (some job queues, callbacks stored and run later) looks like it is outside any run, and gets the `outsideRun` rule. Use `outsideRun: "allowlist"` if that matters.
- **Proxies.** With an HTTP proxy, the socket goes to the proxy. List the proxy host, or the request is held.
- **Other code can undo it.** Anything in the process can patch `fetch` or sockets again. This is a guard against an agent being talked into sending data out, not a sandbox against hostile code. For that, use network rules outside the process (a firewall, an egress proxy).
- **Grants live in memory.** In block mode, the retry must come to the process that asked.
