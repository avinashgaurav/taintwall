# Egress guard

[Back to the README](../README.md)

taintwall checks tool calls that go through it. If part of your app sends data out some other way (its own `fetch`, an email client, a webhook call), the guard never sees it. The egress guard narrows that gap: it checks fetch, http/https and TCP connections made in this Node process, and ties each one to the run that made it.

It is opt in. Nothing changes until you call `installEgressGuard`.

## Setup

```ts
import { createGuard } from "taintwall";
import { installEgressGuard } from "taintwall/egress-guard";

const guard = createGuard({ /* your tools and approvals */ });

// Install it first, before you create SDK clients: a library that saved its own copy of fetch or http.request
// before this line is not checked.
const uninstall = installEgressGuard(guard, {
  allow: ["api.openai.com", "db.internal:5432"],                    // always allowed
  onAsk: (card) => notifyMe(card),                                  // send the approval card to a person
});

// Wrap each agent turn, so traffic outside tool calls is tied to its run. End runs when the turn is over.
await guard.withRun(run, () => agentLoop(run));
guard.endRun(run);

uninstall();   // restores fetch, http, https and sockets (only those not wrapped again by other code since)
```

Guarded tool calls set the current run by themselves. `guard.withRun` covers everything else in the turn.

## The rule

| Where the request comes from | What happens |
|---|---|
| A run that has not read outside text | Allowed. |
| A tainted run, host on the allow list | Allowed. |
| A tainted run, private or local address not on the list | Refused, no approval offered (set `privateAddresses: "ask"` to treat it like any host). |
| A tainted run, any other host | Needs a person's approval of that exact request. |
| No run context, while some run of this guard is tainted, not ended and used in the last `taintedRunIdleMs` | Same as a tainted run (default `outsideRun: "tainted-process"`). The request is not pinned on any one run: the card says "unattributed (no run context)", and rate limits and approvals use the fixed requester `"unattributed"`. |
| No run context, no tainted run | Allowed. |

Other choices for `outsideRun`: `"allowlist"` allows only listed hosts whenever there is no run context; `"allow"` always lets it through. `"allow"` is weaker: work started from an older timer, event emitter or connection pool has no run context and would escape the guard.

End every run with `guard.endRun(run)`; it stops counting at once. A tainted run that is never ended stops counting after `taintedRunIdleMs` (default 30 minutes) without use, and `onWarn` (default `console.warn`) is told once.

Put every service your app itself needs in `allow`: your model API, your database, your queue, your approval channel. A tainted run that talks to an unlisted database is held like any other request.

## Two modes

**"ask" (default).** The request waits. taintwall creates an approval request, calls your `onAsk(card)`, and waits up to `waitMs` (default 5 minutes). If a person approves, the request goes on by itself. If they decline, nobody answers in time, or the run is stopped, it fails with an `EgressBlockedError` that carries the `approvalId`. If the caller aborts it (a fetch `signal`, `req.destroy()`), the caller gets its usual abort, and the approval request is withdrawn. A request that timed out or was withdrawn is expired, so a late answer does nothing.

**"block".** For servers nobody watches. The request fails at once with an `EgressBlockedError` that carries the `approvalId`. After a person approves, the identical request from the same run passes once (within `grantTtlMs`, default 10 minutes).

Either way, the approval is for that exact request only, and only once:

- It is bound to a hash (keyed with `approvals.hashKey`) of the method, host, port, path and query. A different path, query, method or port needs a new approval.
- Query values are never shown or stored, only the query's hash. The card shows the path and the query names, with sensitive values hidden.
- The body is not part of the hash. The card shows its size when known; an approval lets that request through with whatever body the app sends.
- Two identical requests waiting at once share a card, but one approval lets only one of them through; the other asks again.

The card (`onAsk`) also lists the tools whose output tainted the run. For a raw TCP connection only the host and port are known, and the card says so: the approval covers anything sent on that connection.

Approvals go through the usual machinery: `guard.pending()`, `guard.decide()`, the same approver check, rate limits, the cap on waiting requests, and audit events with the tool name `taintwall.egress`. With a shared store (Postgres), you can approve from another process: give its `decide` the executors from `egressExecutors`.

```ts
import { egressExecutors } from "taintwall/egress-guard";
await guard.decide(answer, egressExecutors);
```

The guard's own store and audit calls (a Postgres or Redis connection opened while a tainted run is going) are never held.

`onAsk` is not waited for past `onAskTimeoutMs` (default 10 seconds), and its errors are ignored. Network traffic it makes (your Slack call) is not checked, and neither is anything it starts that keeps running (a timer, a socket).

## What it hooks

- `globalThis.fetch`: full detail (method, host, port, path, query).
- `node:http` and `node:https` `request` and `get`: full detail. Your own `agent` is kept, so proxies, CA and TLS options and keep-alive work the same for held and allowed requests.
- `net.Socket.prototype.connect`, which every TCP connection goes through: `net.connect`, `tls.connect`, SMTP and database clients, the `undici` package, HTTP/2. Here it sees only host and port.

A request already let through at the fetch or http level is not checked again at the socket. Host names are read the way the connection will read them, so `127.1` and `0x7f.1` count as `127.0.0.1`. After an approval, the name is checked again once it resolves: if it points at a private address, the connection is refused.

A connect with no host and port it can read (a file descriptor, a handle, a missing port) is refused while a run is tainted.

Errors: `fetch` throws `EgressBlockedError`. `http.request` and sockets emit it as an `"error"` event. Clients that wrap errors (the `undici` package) put it in `error.cause`. Nothing is sent before the request is let through: writes made while waiting are held, and dropped if it is refused.

## Options

| Option | Default | What it does |
|---|---|---|
| `allow` | `[]` | `"host"`, `"host:port"`, `"[::1]:8080"`, `"unix:/path.sock"` (case kept), or a wildcard spelled out (see below) |
| `mode` | `"ask"` | `"ask"` holds the request, `"block"` fails it at once |
| `outsideRun` | `"tainted-process"` | `"allowlist"` or `"allow"`, see above |
| `privateAddresses` | `"block"` | `"ask"` lets private and local addresses be approved |
| `trustGuardedTools` | `false` | `true` skips checks inside a guarded tool call (the guard already decided it) |
| `waitMs` | 5 minutes | ask mode: how long to wait for an answer |
| `pollMs` | 1 second | ask mode: how often to read the store at first; it slows to 5 times this. An approval in this process wakes it at once |
| `grantTtlMs` | 10 minutes | block mode: how long an approval can be used by the retry |
| `onAsk` | none | called once per new approval request with the card |
| `onAskTimeoutMs` | 10 seconds | how long to wait for `onAsk` |
| `taintedRunIdleMs` | 30 minutes | a tainted run unused this long stops counting for traffic with no run context |
| `onWarn` | `console.warn` | told once when a tainted run is left idle |

## Choosing allow entries

- **Prefer exact hosts.** A wildcard trusts every subdomain, and on many platforms other people can create subdomains: anyone can host a site under `*.vercel.app`, `*.run.app`, `*.supabase.co`, an S3 bucket name or a public suffix like `*.co.uk`. So a plain `"*.example.com"` string throws. If you really control every subdomain, spell it out:

  ```ts
  allow: [{ host: "*.example.com", wildcard: "i-control-every-subdomain" }]
  ```

  Even then, a wildcard is refused under known shared platforms (cloud storage, serverless and preview hosts, tunnels), under two-level public suffixes (`co.uk`, `com.au`, `ac.in`), and when it is too short (`*.com`, or `*.example.in` for a two-letter country ending). taintwall has no full public suffix list, so the check is a short built-in list: it cannot know every shared platform.
- **An allowed host passes everything sent to it.** If it has an open redirect, a page that echoes data to a third party, or it is a proxy, data can go further. An allowed proxy host lets every request through it, and redirects the proxy follows are not seen at all.
- **Shared front doors.** On a CDN, many sites share one address. A request to an allowed name can carry another site's name in its `Host` header or TLS server name. The guard checks the name you connect to, not the headers.

## Limits

Be clear about what this does not cover:

- **Only this Node process.** Child processes (`child_process`, `curl`), worker threads, other processes and other machines are not checked.
- **Native addons** that open their own sockets in C or C++ are not seen.
- **DNS and UDP.** A lookup of `secret.attacker.example` can carry data out; DNS lookups and `dgram` are not checked.
- **References taken before install.** A library that saved `fetch`, `http.request` or `net.connect` before `installEgressGuard` still reaches the socket hook, but gets only the host and port check. Install it first.
- **Connections opened earlier.** A pooled connection (keep-alive HTTP, an SMTP or database pool) opened before the run was tainted, or by an allowed request, is not checked again at the socket. `fetch` and `http` requests are still checked one by one; raw writes on an open socket are not.
- **Redirects.** `fetch` follows redirects by itself. The first request is checked; later hops on a new connection are checked at the socket (host and port only), and hops on a reused connection are not.
- **DNS rebinding.** After an approval, a name that resolves to a private address is refused. Without an approval (an allowed host), the guard trusts DNS.
- **Lost run context.** The run comes from `AsyncLocalStorage`. Code that drops it looks like it has no run context and gets the `outsideRun` rule.
- **Other code can undo it.** Anything in the process can patch `fetch` or sockets again. This is a guard against an agent being talked into sending data out, not a sandbox against hostile code. For that, use network rules outside the process (a firewall, an egress proxy).
- **Grants live in memory.** In block mode, the retry must come to the process that asked.
