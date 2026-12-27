// Egress guard: checks the network traffic of the whole Node process, not only the tool calls that go through
// taintwall. Opt in with installEgressGuard(guard, { allow: [...] }).
//
// It hooks three places:
//   1. globalThis.fetch (full detail: method, host, port, path, query)
//   2. node:http and node:https request() and get() (full detail)
//   3. net.Socket.prototype.connect, which every TCP connection goes through: net.connect, tls.connect, SMTP and
//      database clients, the undici package, http2 (host and port only)
// A request that a higher layer already let through is not checked again at the socket.
//
// The rule: outside a run, allow (or only allow listed hosts, if you choose). In a run that has not read outside text,
// allow. In a tainted run, a host that is not on the allow list needs a person's approval of that exact request
// (method, host, port, path and query). In "ask" mode the request waits for the answer; in "block" mode it fails at
// once with the approval id, and the identical request passes once after approval.
import { AsyncLocalStorage } from "node:async_hooks";
import http from "node:http";
import https from "node:https";
import { syncBuiltinESMExports } from "node:module";
import net, { isIP } from "node:net";
import tls from "node:tls";
import { urlToHttpOptions } from "node:url";
import type { Guard } from "./guard.js";
import { isPrivateIp } from "./netguard.js";
import { redactText } from "./redact.js";
import type { Run, ToolCall } from "./types.js";

/** The tool name egress approvals use. Approval requests show this name. */
export const EGRESS_TOOL = "taintwall.egress";

/** Executors for guard.decide in a process that did not install the egress guard (an approval server, say). With a
 *  shared store, approving there releases the request waiting here. */
export const egressExecutors: Record<string, () => { approved: true }> = { [EGRESS_TOOL]: () => ({ approved: true }) };

export type EgressReason = "outside_run" | "private" | "bad_request" | "needs_approval" | "denied" | "timed_out" | "stopped" | "approvals";

/** Thrown (fetch), emitted as an "error" event (http, sockets) when a request is not let through. */
export class EgressBlockedError extends Error {
  readonly code = "egress_blocked";
  constructor(readonly reason: EgressReason, message: string, readonly approvalId?: string, readonly host?: string, readonly port?: number) {
    super(`taintwall egress guard: ${message}`);
    this.name = "EgressBlockedError";
  }
}

/** What the approval card shows. The query string is never shown or stored, only its hash. */
export interface EgressCard {
  approvalId: string;
  callHash: string;
  summary: string;
  method: string;
  scheme: string;
  host: string;
  port: number;
  /** The path without its query, redacted. */
  path: string;
  requester: string;
  agent: string;
  runId: string;
}

export interface EgressGuardOptions {
  /** Hosts always allowed: your model API, your database, your own services. "api.openai.com", "*.example.com"
   *  (any subdomain), "db.internal:5432" (one port only), "unix:/var/run/app.sock". */
  allow?: string[];
  /** "ask" (default): a request from a tainted run to an unlisted host waits for a person's answer, then goes on or
   *  fails. "block": it fails at once with the approval id; after approval the identical request passes once. */
  mode?: "ask" | "block";
  /** Outside any run: "allow" (default) lets everything through; "allowlist" lets only listed hosts through. */
  outsideRun?: "allow" | "allowlist";
  /** In a tainted run, an unlisted private or local address (localhost, 10.x, 169.254.169.254, a unix socket, a name
   *  with no dot): "block" (default) fails it with no approval offered; "ask" treats it like any other host. */
  privateAddresses?: "block" | "ask";
  /** Let traffic from inside a guarded tool call through without checks (the guard already decided the call). Default
   *  false: tools are checked too. */
  trustGuardedTools?: boolean;
  /** Ask mode: how long a request waits for an answer. Default 5 minutes. */
  waitMs?: number;
  /** Ask mode: how often to read the approval store while waiting. Default 1 second. An approval made in this process
   *  wakes the request at once. */
  pollMs?: number;
  /** Block mode: how long an approval can be used by the retry. Default 10 minutes. */
  grantTtlMs?: number;
  /** Called once for each new approval request: send the card to a person (Slack, phone). Errors are ignored. */
  onAsk?: (card: EgressCard) => unknown;
}

interface Target { method: string; scheme: "http" | "https" | "tcp" | "unix"; host: string; port: number; path: string }
type Judged = { kind: "allow" } | { kind: "deny"; err: EgressBlockedError } | { kind: "hold"; run: Run; target: Target };

let installed = false;

/** Turns the egress guard on for this process. Returns a function that turns it off and restores the originals.
 *  Only one can be on at a time. Wrap each agent turn in guard.withRun(run, ...) so traffic outside tool calls is
 *  tied to its run. */
export function installEgressGuard(guard: Guard, opts: EgressGuardOptions = {}): () => void {
  if (installed) throw new Error("taintwall: the egress guard is already installed; uninstall it first");
  const mode = opts.mode ?? "ask";
  if (mode !== "ask" && mode !== "block") throw new Error(`taintwall: egress guard mode must be "ask" or "block"`);
  const allow = (opts.allow ?? []).map(parseAllow);
  const waitMs = opts.waitMs ?? 5 * 60_000;
  const pollMs = Math.max(10, opts.pollMs ?? 1000);
  const grantTtl = opts.grantTtlMs ?? 10 * 60_000;
  const bypass = new AsyncLocalStorage<true>();                         // taintwall's own store and audit calls
  const passed = new AsyncLocalStorage<{ host: string; port: number }>(); // a higher layer already let this through
  const claimed = new Map<string, number>();                            // approval id -> when it was used
  const remembered = new Map<string, string>();                         // block mode: requester+hash -> approval id
  const wakers = new Map<string, Set<() => void>>();

  const isAllowed = (t: Target) => allow.some((a) => (a.port === null || a.port === t.port) && (a.wildcard ? t.host.endsWith(`.${a.host}`) : t.host === a.host));

  const describe = (t: Target) => {
    const q = t.path.indexOf("?");
    const pathname = redactText(q < 0 ? t.path : t.path.slice(0, q)).text;
    const hidden = q < 0 ? "" : ` (query hidden: ${new URLSearchParams(t.path.slice(q + 1)).size} values)`;
    return t.scheme === "tcp" || t.scheme === "unix" ? `${t.scheme} connection to ${t.host}${t.port ? `:${t.port}` : ""}` : `${t.method} ${t.scheme}://${t.host}:${t.port}${pathname}${hidden}`;
  };

  const audit = (run: Run, outcome: "blocked" | "allowed", reason: string, approvalId?: string) =>
    void bypass.run(true, () => guard.recordEvent(run, { tool: EGRESS_TOOL, outcome, reason, ...(approvalId ? { approvalId } : {}) })).catch(() => {});

  function judge(t: Target | null): Judged {
    if (bypass.getStore()) return { kind: "allow" };
    const p = passed.getStore();
    if (p && t && p.host === t.host && p.port === t.port) return { kind: "allow" };
    const ctx = guard.runContext();
    if (!ctx) {
      if (opts.outsideRun !== "allowlist" || (t && isAllowed(t))) return { kind: "allow" };
      return { kind: "deny", err: new EgressBlockedError(t ? "outside_run" : "bad_request", t ? `${describe(t)} is not on the allow list (outside a run, only listed hosts are allowed)` : "could not read where this request goes, so it was refused", undefined, t?.host, t?.port) };
    }
    if (ctx.tool && opts.trustGuardedTools) return { kind: "allow" };
    const run = ctx.run;
    if (!run.taint.tainted) return { kind: "allow" };
    if (!t) { audit(run, "blocked", "egress: could not read where a request goes"); return { kind: "deny", err: new EgressBlockedError("bad_request", "could not read where this request goes, so it was refused") }; }
    if (isAllowed(t)) return { kind: "allow" };
    if (run.signal.aborted) return { kind: "deny", err: new EgressBlockedError("stopped", "this run was stopped", undefined, t.host, t.port) };
    if (opts.privateAddresses !== "ask" && isPrivateHost(t.host)) {
      audit(run, "blocked", `egress private: ${describe(t)}`);
      return { kind: "deny", err: new EgressBlockedError("private", `${describe(t)} is a private or local address and is not on the allow list; this run has read outside text`, undefined, t.host, t.port) };
    }
    return { kind: "hold", run, target: t };
  }

  const argsOf = (t: Target) => {
    const q = t.path.indexOf("?");
    const search = q < 0 ? "" : t.path.slice(q);
    // The query is bound by its keyed hash, so the exact query is approved but never stored.
    return { method: t.method, scheme: t.scheme, host: t.host, port: t.port, path: q < 0 ? t.path : t.path.slice(0, q), query: search ? guard.approvals.hashOf(`${EGRESS_TOOL}.query`, search) : "" };
  };

  const pruneClaimed = () => { const old = Date.now() - 24 * 3_600_000; for (const [id, at] of claimed) if (at < old) claimed.delete(id); };

  async function waitFor(id: string, signals: AbortSignal[]): Promise<"approved" | "denied" | "expired" | "timed_out" | "stopped"> {
    const deadline = Date.now() + waitMs;
    for (;;) {
      if (signals.some((s) => s.aborted)) return "stopped";
      const rec = await bypass.run(true, () => guard.stores.approvals.get(id)).catch(() => null);
      const st = rec?.status;
      if (st === "executed") return "approved";
      if (st === "denied") return "denied";
      if (st !== "pending" && st !== "running") return "expired";
      const left = deadline - Date.now();
      if (left <= 0) {
        // No one else here is waiting on it: expire it, so a late approval does nothing.
        if (!wakers.get(id)?.size) await bypass.run(true, () => guard.stores.approvals.transition(id, ["pending"], "expired")).catch(() => null);
        return "timed_out";
      }
      await new Promise<void>((resolve) => {
        const done = () => { clearTimeout(timer); for (const s of signals) s.removeEventListener("abort", done); wakers.get(id)?.delete(done); resolve(); };
        const timer = setTimeout(done, Math.min(st === "running" ? 20 : pollMs, left));
        for (const s of signals) s.addEventListener("abort", done, { once: true });
        if (!wakers.has(id)) wakers.set(id, new Set());
        wakers.get(id)!.add(done);
      });
      if (!wakers.get(id)?.size) wakers.delete(id);
    }
  }

  /** Resolves when the request may go on; rejects with EgressBlockedError. */
  async function approve(run: Run, t: Target, extra?: AbortSignal | null): Promise<void> {
    let args: ReturnType<typeof argsOf>, hash: string;
    try { args = argsOf(t); hash = guard.approvals.hashOf(EGRESS_TOOL, args); } catch { throw new EgressBlockedError("bad_request", "could not read this request, so it was refused", undefined, t.host, t.port); }
    const call: ToolCall = { tool: EGRESS_TOOL, args };
    const key = `${run.requester}\n${hash}`;
    const what = describe(t);
    pruneClaimed();
    if (mode === "block") {
      const id = remembered.get(key);
      if (id && !claimed.has(id)) {
        const rec = await bypass.run(true, () => guard.stores.approvals.get(id)).catch(() => null);
        if (rec && rec.status === "executed" && rec.callHash === hash && rec.requester === run.requester && (rec.decidedAt ?? 0) >= Date.now() - grantTtl) {
          claimed.set(id, Date.now());
          remembered.delete(key);
          audit(run, "allowed", `egress approved once: ${what}`, id);
          return;
        }
      }
    }
    const signals = [run.signal, ...(extra ? [extra] : [])];
    for (;;) {
      const r = await bypass.run(true, () => guard.askApproval(run, call, `Network request from a run that has read outside text: ${what}`, `egress: ${what}`));
      if (!r.ok) throw new EgressBlockedError("approvals", `${what} needs approval, but ${r.reason}`, undefined, t.host, t.port);
      if (!r.reused && opts.onAsk) {
        const rec = await bypass.run(true, () => guard.stores.approvals.get(r.approvalId)).catch(() => null);
        const q = t.path.indexOf("?");
        const card: EgressCard = { approvalId: r.approvalId, callHash: hash, summary: rec?.summary ?? what, method: t.method, scheme: t.scheme, host: t.host, port: t.port, path: redactText(q < 0 ? t.path : t.path.slice(0, q)).text, requester: run.requester, agent: run.agent, runId: run.id };
        try { await bypass.run(true, () => opts.onAsk!(card)); } catch { /* a failed notice must not change the decision */ }
      }
      if (mode === "block") {
        remembered.set(key, r.approvalId);
        throw new EgressBlockedError("needs_approval", `${what} needs a person's approval (approval id ${r.approvalId}); once approved, the identical request passes once`, r.approvalId, t.host, t.port);
      }
      const outcome = await waitFor(r.approvalId, signals);
      if (outcome === "approved") {
        if (claimed.has(r.approvalId)) continue;   // another identical request used this approval: ask again
        claimed.set(r.approvalId, Date.now());
        audit(run, "allowed", `egress approved once: ${what}`, r.approvalId);
        return;
      }
      const msg = { denied: "a person declined", expired: "the approval request expired or was cancelled", timed_out: `no answer within ${Math.round(waitMs / 1000)} seconds`, stopped: "the run or the request was stopped while waiting" }[outcome];
      throw new EgressBlockedError(outcome === "expired" ? "denied" : outcome, `${what} was not sent: ${msg} (approval id ${r.approvalId})`, r.approvalId, t.host, t.port);
    }
  }

  // ---------- fetch ----------
  const origFetch = globalThis.fetch;
  const guardedFetch = async function fetch(input: string | URL | Request, init?: RequestInit): Promise<Response> {
    let t: Target | "local" | null = null;
    try { t = fetchTarget(input, init); } catch { t = null; }
    if (t === "local") return origFetch(input, init);
    const j = judge(t);
    if (j.kind === "deny") throw j.err;
    if (j.kind === "hold") await approve(j.run, j.target, init?.signal ?? (typeof input === "object" && "signal" in input ? input.signal : null));
    return t ? passed.run({ host: t.host, port: t.port }, () => origFetch(input, init)) : origFetch(input, init);
  };

  // ---------- http and https ----------
  const orig = { httpRequest: http.request, httpGet: http.get, httpsRequest: https.request, httpsGet: https.get };
  const wrapRequest = (scheme: "http" | "https", original: typeof http.request) => function request(this: unknown, ...a: unknown[]): http.ClientRequest {
    let o: Record<string, any> | null = null, cb: unknown;
    try { [o, cb] = normalizeRequestArgs(a); } catch { o = null; }
    let t: Target | null = null;
    if (o) { try { t = httpTarget(o, scheme); } catch { t = null; } }
    const j = judge(t);
    if (j.kind === "allow") return t && o ? passed.run({ host: t.host, port: t.port }, () => (original as any)(o, cb)) : (original as any)(...a);
    const gate = j.kind === "deny" ? Promise.reject(j.err) : approve(j.run, j.target);
    gate.catch(() => {});
    const held: Record<string, any> = { ...(o ?? {}), createConnection: (co: Record<string, any>, oncreate: (err: Error | null, s?: net.Socket) => void) => {
      gate.then(() => {
        const tt = t!;
        passed.run({ host: tt.host, port: tt.port }, () => {
          let s: net.Socket;
          try {
            const c: Record<string, any> = { ...co };
            delete c.path;
            if (o!.socketPath) s = net.createConnection({ path: o!.socketPath });
            else {
              c.host = rawHost(o!); c.port = tt.port;
              if (scheme === "https" && !c.servername && !isIP(c.host)) c.servername = c.host;
              s = scheme === "https" ? tls.connect(c as tls.ConnectionOptions) : net.createConnection(c as net.NetConnectOpts);
            }
          } catch (e) { oncreate(e as Error); return; }
          oncreate(null, s);
        });
      }, (e) => oncreate(e as Error));
      return undefined;
    } };
    delete held.agent;
    return (original as any)(held, cb);
  };
  const wrapGet = (req: (...a: unknown[]) => http.ClientRequest) => function get(...a: unknown[]): http.ClientRequest { const r = req(...a); r.end(); return r; };
  const httpRequest = wrapRequest("http", orig.httpRequest), httpsRequest = wrapRequest("https", orig.httpsRequest as typeof http.request);

  // ---------- raw sockets ----------
  const proto = net.Socket.prototype as any;
  const origConnect = proto.connect;
  const guardedConnect = function connect(this: net.Socket & { connecting: boolean }, ...a: unknown[]) {
    let t: Target | null = null;
    try { t = socketTarget(a); } catch { t = null; }
    const j = judge(t);
    if (j.kind === "allow") return origConnect.apply(this, a);
    this.connecting = true;   // writes made while waiting are queued, and dropped if it is refused
    const gate = j.kind === "deny" ? Promise.reject(j.err) : approve(j.run, j.target);
    gate.then(() => {
      if (this.destroyed) return;
      passed.run({ host: t!.host, port: t!.port }, () => origConnect.apply(this, a));
    }, (e) => { this.destroy(e as Error); });
    return this;
  };

  const unregister = guard.registerExecutor(EGRESS_TOOL, (_args, ctx) => {
    const id = ctx.approvalId;
    // Wake the waiting request soon: decide marks the record executed right after this returns.
    if (id) setTimeout(() => { for (const w of [...(wakers.get(id) ?? [])]) w(); }, 5);
    return { approved: true };
  });
  globalThis.fetch = guardedFetch as typeof fetch;
  http.request = httpRequest as typeof http.request; http.get = wrapGet(httpRequest) as typeof http.get;
  https.request = httpsRequest as typeof https.request; https.get = wrapGet(httpsRequest) as typeof https.get;
  proto.connect = guardedConnect;
  syncBuiltinESMExports();
  installed = true;

  let done = false;
  return () => {
    if (done) return;
    done = true;
    unregister();
    if (globalThis.fetch === (guardedFetch as unknown)) globalThis.fetch = origFetch;
    http.request = orig.httpRequest; http.get = orig.httpGet; https.request = orig.httpsRequest; https.get = orig.httpsGet;
    proto.connect = origConnect;
    syncBuiltinESMExports();
    installed = false;
  };
}

// ---------- reading where a request goes ----------

function normHost(h: string): string {
  return String(h).toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

function parsePort(p: unknown): number {
  const n = typeof p === "number" ? p : typeof p === "string" && /^\d{1,5}$/.test(p) ? Number(p) : NaN;
  if (!Number.isInteger(n) || n < 0 || n > 65535) throw new Error("bad port");
  return n;
}

function parseAllow(raw: string): { host: string; wildcard: boolean; port: number | null } {
  let e = String(raw).trim().toLowerCase();
  if (!e) throw new Error("taintwall: an empty egress allow entry");
  if (e.startsWith("unix:")) return { host: e, wildcard: false, port: null };
  let port: number | null = null;
  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(e);
  if (v6) { e = v6[1]!; port = v6[2] ? parsePort(v6[2]) : null; }
  else if ((e.match(/:/g) ?? []).length === 1) { const [h, p] = e.split(":"); e = h!; port = parsePort(p); }
  const wildcard = e.startsWith("*.");
  const host = normHost(wildcard ? e.slice(2) : e);
  if (!host || /[\s/*]/.test(host)) throw new Error(`taintwall: bad egress allow entry ${JSON.stringify(raw)}`);
  return { host, wildcard, port };
}

/** Local or private: localhost names, private IPs, unix sockets, and names with no dot (internal DNS). */
function isPrivateHost(h: string): boolean {
  if (h.startsWith("unix:")) return true;
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".lan") || h.endsWith(".home.arpa")) return true;
  if (isIP(h)) return isPrivateIp(h);
  return !h.includes(".");
}

function fetchTarget(input: string | URL | Request, init?: RequestInit): Target | "local" {
  const href = typeof input === "string" ? input : input instanceof URL ? input.href : (input as Request).url;
  const u = new URL(href);
  if (u.protocol === "data:" || u.protocol === "blob:") return "local";
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("scheme");
  const scheme = u.protocol === "https:" ? "https" : "http";
  const method = String(init?.method ?? (typeof input === "object" && "method" in input ? input.method : "GET")).toUpperCase();
  return { method, scheme, host: normHost(u.hostname), port: u.port ? parsePort(u.port) : scheme === "https" ? 443 : 80, path: `${u.pathname}${u.search}` };
}

function normalizeRequestArgs(a: unknown[]): [Record<string, any>, unknown] {
  const [first, second, third] = a;
  if (typeof first === "string" || first instanceof URL) {
    const base = urlToHttpOptions(typeof first === "string" ? new URL(first) : first) as Record<string, any>;
    if (typeof second === "function" || second === undefined) return [base, second];
    if (typeof second !== "object" || second === null) throw new Error("options");
    return [{ ...base, ...second }, third];
  }
  if (typeof first !== "object" || first === null) throw new Error("options");
  return [{ ...(first as object) }, second];
}

function rawHost(o: Record<string, any>): string {
  return String(o.hostname ?? o.host ?? "localhost").replace(/^\[|\]$/g, "");
}

function httpTarget(o: Record<string, any>, scheme: "http" | "https"): Target {
  const method = String(o.method ?? "GET").toUpperCase();
  const path = String(o.path ?? "/");
  if (o.socketPath) return { method, scheme: "unix", host: `unix:${String(o.socketPath)}`, port: 0, path };
  const port = parsePort(o.port ?? o.defaultPort ?? o.agent?.defaultPort ?? (scheme === "https" ? 443 : 80));
  return { method, scheme, host: normHost(rawHost(o)), port, path };
}

function socketTarget(a: unknown[]): Target {
  let first = a[0];
  if (Array.isArray(first)) first = first[0];   // Node's own callers pass [options, callback]
  if (first !== null && typeof first === "object") {
    const o = first as Record<string, unknown>;
    if (o.path !== undefined) return { method: "CONNECT", scheme: "unix", host: `unix:${String(o.path)}`, port: 0, path: "" };
    return { method: "CONNECT", scheme: "tcp", host: normHost(String(o.host ?? "localhost")), port: parsePort(o.port), path: "" };
  }
  if (typeof first === "string" && !/^\d+$/.test(first)) return { method: "CONNECT", scheme: "unix", host: `unix:${first}`, port: 0, path: "" };
  return { method: "CONNECT", scheme: "tcp", host: normHost(typeof a[1] === "string" ? a[1] : "localhost"), port: parsePort(first), path: "" };
}
