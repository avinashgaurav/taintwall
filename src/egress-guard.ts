// Egress guard: checks fetch, http/https and TCP connections made in this Node process, not only the tool calls that
// go through taintwall. Opt in with installEgressGuard(guard, { allow: [...] }).
//
// It hooks three places:
//   1. globalThis.fetch (full detail: method, host, port, path, query)
//   2. node:http and node:https request() and get() (full detail)
//   3. net.Socket.prototype.connect, which every TCP connection goes through: net.connect, tls.connect, SMTP and
//      database clients, the undici package, http2 (host and port only)
// A request that a higher layer already let through is not checked again at the socket.
//
// The rule: in a run that has not read outside text, allow. In a tainted run, a host that is not on the allow list
// needs a person's approval of that exact request (method, host, port, path and query). Traffic with no run context
// gets the same rule while any run of this guard is tainted and not ended. In "ask" mode the request waits for the
// answer; in "block" mode it fails at once with the approval id, and the identical request passes once after approval.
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

/** What the approval card shows. Query values and bodies are never shown or stored. */
export interface EgressCard {
  approvalId: string;
  callHash: string;
  summary: string;
  method: string;
  scheme: string;
  host: string;
  port: number;
  /** The path with query names but no query values, redacted. */
  path: string;
  /** Body size in bytes, or "unknown". */
  bodySize: number | "unknown";
  /** The tools whose output tainted the run (latest last). */
  taintSources: string[];
  /** True when the request had no run context and is held because a run in this process is tainted. */
  noRunContext: boolean;
  /** Extra explanation, e.g. why only host and port are known. */
  note?: string;
  requester: string;
  agent: string;
  runId: string;
}

export interface EgressGuardOptions {
  /** Hosts always allowed: your model API, your database, your own services. "api.openai.com", "db.internal:5432"
   *  (one port only), "unix:/var/run/app.sock". A wildcard must be spelled out as
   *  { host: "*.example.com", wildcard: "i-control-every-subdomain" }, and is refused on shared platforms
   *  (*.vercel.app, *.amazonaws.com) and public suffixes (*.co.uk). */
  allow?: AllowEntry[];
  /** "ask" (default): a request from a tainted run to an unlisted host waits for a person's answer, then goes on or
   *  fails. "block": it fails at once with the approval id; after approval the identical request passes once. */
  mode?: "ask" | "block";
  /** Traffic with no run context. "tainted-process" (default): checked like a tainted run's traffic while any run of
   *  this guard is tainted and not ended, allowed otherwise. "allowlist": only listed hosts, always. "allow": always
   *  allowed (weaker: work fired from an older timer, emitter or pool escapes the guard). */
  outsideRun?: "tainted-process" | "allowlist" | "allow";
  /** In a tainted run, an unlisted private or local address (localhost, 10.x, 169.254.169.254, a unix socket, a name
   *  with no dot): "block" (default) fails it with no approval offered; "ask" treats it like any other host. */
  privateAddresses?: "block" | "ask";
  /** Let traffic from inside a guarded tool call through without checks (the guard already decided the call). Default
   *  false: tools are checked too. */
  trustGuardedTools?: boolean;
  /** Ask mode: how long a request waits for an answer. Default 5 minutes. */
  waitMs?: number;
  /** Ask mode: how often to read the approval store while waiting, at first (it slows to 5 times this). Default 1
   *  second. An approval made in this process wakes the request at once. */
  pollMs?: number;
  /** Block mode: how long an approval can be used by the retry. Default 10 minutes. */
  grantTtlMs?: number;
  /** Called once for each new approval request: send the card to a person (Slack, phone). Errors are ignored, and it
   *  is not waited for past onAskTimeoutMs. Network traffic it makes is not checked. */
  onAsk?: (card: EgressCard) => unknown;
  /** How long to wait for onAsk. Default 10 seconds. */
  onAskTimeoutMs?: number;
  /** A tainted run not used for this long stops counting for traffic with no run context (a run someone forgot to
   *  end). Default 30 minutes. */
  taintedRunIdleMs?: number;
  /** Warnings (a tainted run left idle). Default console.warn. */
  onWarn?: (message: string) => void;
}

/** The exact words a wildcard allow entry must carry. */
export const WILDCARD_ACK = "i-control-every-subdomain";

export type AllowEntry = string | { host: string; wildcard?: typeof WILDCARD_ACK };

interface Target { method: string; scheme: "http" | "https" | "tcp" | "unix"; host: string; port: number; path: string }
interface Info { bodySize: number | "unknown"; note?: string }
interface Passed { host: string; port: number; checkResolved: boolean }
type Judged = { kind: "allow" } | { kind: "deny"; err: EgressBlockedError } | { kind: "hold"; run: Run; target: Target; noCtx: boolean };

// On globalThis, so two copies of taintwall (ESM and CommonJS, two versions) cannot both install.
const INSTALLED = Symbol.for("taintwall.egressGuard.installed");
const flags = globalThis as unknown as Record<symbol, boolean | undefined>;

/** Wildcard roots that many unrelated people can put a site under. "*.<one of these>" would allow strangers. */
const SHARED_ROOTS = new Set([
  "amazonaws.com", "cloudfront.net", "vercel.app", "vercel.sh", "herokuapp.com", "netlify.app", "github.io", "gitlab.io",
  "pages.dev", "workers.dev", "r2.dev", "azurewebsites.net", "azureedge.net", "azurestaticapps.net", "cloudapp.net",
  "blob.core.windows.net", "appspot.com", "run.app", "cloudfunctions.net", "web.app", "firebaseapp.com",
  "storage.googleapis.com", "googleusercontent.com", "fly.dev", "onrender.com", "railway.app", "supabase.co",
  "ngrok-free.app", "ngrok.io", "ngrok.app", "trycloudflare.com", "glitch.me", "replit.dev", "repl.co", "deno.dev",
  "surge.sh", "netlify.com", "now.sh",
]);
/** Two-level public suffixes such as co.uk, org.in, com.au, ac.jp, gov.br. */
const TWO_LEVEL_SUFFIX = /^(?:co|org|com|ac|gov|net|edu|or|ne|go|gv|mil|nic|res)\.[a-z]{2}$/;

/** Turns the egress guard on for this process. Returns a function that turns it off and restores the originals.
 *  Only one can be on at a time. Install it before SDKs capture fetch or http.request. Wrap each agent turn in
 *  guard.withRun(run, ...) so traffic outside tool calls is tied to its run. */
export function installEgressGuard(guard: Guard, opts: EgressGuardOptions = {}): () => void {
  if (flags[INSTALLED]) throw new Error("taintwall: the egress guard is already installed; uninstall it first");
  const mode = opts.mode ?? "ask";
  if (mode !== "ask" && mode !== "block") throw new Error(`taintwall: egress guard mode must be "ask" or "block"`);
  const outsideRun = opts.outsideRun ?? "tainted-process";
  if (!["tainted-process", "allowlist", "allow"].includes(outsideRun)) throw new Error(`taintwall: egress guard outsideRun must be "tainted-process", "allowlist" or "allow"`);
  const allow = (opts.allow ?? []).map(parseAllow);
  const waitMs = opts.waitMs ?? 5 * 60_000;
  const pollMs = Math.max(10, opts.pollMs ?? 1000);
  const grantTtl = opts.grantTtlMs ?? 10 * 60_000;
  const onAskTimeout = opts.onAskTimeoutMs ?? 10_000;
  const idleMs = opts.taintedRunIdleMs ?? 30 * 60_000;
  const warn = opts.onWarn ?? ((m: string) => console.warn(m));
  const warnedIdle = new Set<string>();
  const never = new AbortController().signal;
  const waiting = new Map<string, number>();        // approval id -> requests here waiting on it
  const bypass = new AsyncLocalStorage<true>();     // taintwall's own store, audit and onAsk calls
  const passed = new AsyncLocalStorage<Passed>();   // a higher layer already let this through
  const claimed = new Map<string, number>();        // approval id -> when it was used
  const remembered = new Map<string, { id: string; at: number }>();   // block mode: run id + hash -> approval id
  const wakers = new Map<string, Set<() => void>>();
  let active = true;

  const isAllowed = (t: Target) => allow.some((a) => (a.port === null || a.port === t.port) && (a.wildcard ? t.host.endsWith(`.${a.host}`) : t.host === a.host));

  const describe = (t: Target) => {
    if (t.scheme === "tcp" || t.scheme === "unix") return `${t.scheme} connection to ${t.host}${t.port ? `:${t.port}` : ""}`;
    return `${t.method} ${t.scheme}://${t.host}:${t.port}${shownPath(t.path)}`;
  };

  const audit = (run: Run, outcome: "blocked" | "allowed", reason: string, approvalId?: string) =>
    void bypass.run(true, () => guard.recordEvent(run, { tool: EGRESS_TOOL, outcome, reason, ...(approvalId ? { approvalId } : {}) })).catch(() => {});

  /** Tainted runs that count for traffic with no run context: not ended, and used within taintedRunIdleMs. */
  function countingTainted(): Run[] {
    const out: Run[] = [];
    for (const { run, idleMs: idle } of guard.taintedRuns()) {
      if (idle <= idleMs) { out.push(run); continue; }
      if (!warnedIdle.has(run.id)) {
        warnedIdle.add(run.id);
        try { warn(`taintwall egress guard: tainted run ${run.id} has not been used for ${Math.round(idle / 60_000)} minutes and no longer holds traffic with no run context. End runs with guard.endRun(run).`); } catch { /* ignore */ }
      }
    }
    if (warnedIdle.size > 1000) warnedIdle.clear();
    return out;
  }

  /** Traffic with no run context is not tied to any one run: it is held under one fixed "unattributed" requester. */
  function unattributed(tainted: Run[]): Run {
    const sources = [...new Set(tainted.flatMap((r) => r.taint.sources))].slice(-3);
    return { id: "unattributed", rootId: "unattributed", parentId: null, requester: "unattributed", agent: "egress-guard", userText: "", depth: 0, startedAt: 0, limits: {},
      taint: { tainted: true, sources, outside: [] }, ledger: { steps: 0, hops: 0, inputTokens: 0, outputTokens: 0 }, signal: never };
  }

  /** True when nothing about the request can matter, so it is not even parsed. */
  function quickAllow(): boolean {
    if (bypass.getStore() || guard.inInternalCall()) return true;
    const ctx = guard.runContext();
    if (ctx) return !!(ctx.tool && opts.trustGuardedTools) || !ctx.run.taint.tainted;
    if (outsideRun === "allow") return true;
    return outsideRun === "tainted-process" && countingTainted().length === 0;
  }

  function judge(t: Target | null): Judged {
    if (bypass.getStore() || guard.inInternalCall()) return { kind: "allow" };
    const p = passed.getStore();
    if (p && t && p.host === t.host && p.port === t.port) return { kind: "allow" };
    const ctx = guard.runContext();
    let run: Run;
    let noCtx = false;
    if (ctx) {
      if (ctx.tool && opts.trustGuardedTools) return { kind: "allow" };
      run = ctx.run;
      if (!run.taint.tainted) return { kind: "allow" };
    } else {
      if (outsideRun === "allow") return { kind: "allow" };
      if (outsideRun === "allowlist") {
        if (t && isAllowed(t)) return { kind: "allow" };
        return { kind: "deny", err: new EgressBlockedError(t ? "outside_run" : "bad_request", t ? `${describe(t)} is not on the allow list (outside a run, only listed hosts are allowed)` : "could not read where this request goes, so it was refused", undefined, t?.host, t?.port) };
      }
      const tainted = countingTainted();
      if (!tainted.length) return { kind: "allow" };
      run = unattributed(tainted);
      noCtx = true;
    }
    if (!t) { audit(run, "blocked", "egress: could not read where a request goes"); return { kind: "deny", err: new EgressBlockedError("bad_request", "could not read where this request goes (no host or port), so it was refused while a run has read outside text") }; }
    if (isAllowed(t)) return { kind: "allow" };
    if (run.signal.aborted) return { kind: "deny", err: new EgressBlockedError("stopped", "this run was stopped", undefined, t.host, t.port) };
    if (opts.privateAddresses !== "ask" && isPrivateHost(t.host)) {
      audit(run, "blocked", `egress private: ${describe(t)}`);
      return { kind: "deny", err: new EgressBlockedError("private", `${describe(t)} is a private or local address and is not on the allow list; a run has read outside text`, undefined, t.host, t.port) };
    }
    return { kind: "hold", run, target: t, noCtx };
  }

  const argsOf = (t: Target) => {
    const q = t.path.indexOf("?");
    const search = q < 0 ? "" : t.path.slice(q);
    // The query is bound by its keyed hash, so the exact query is approved but never stored.
    return { method: t.method, scheme: t.scheme, host: t.host, port: t.port, path: q < 0 ? t.path : t.path.slice(0, q), query: search ? guard.approvals.hashOf(`${EGRESS_TOOL}.query`, search) : "" };
  };

  const prune = () => {
    const now = Date.now();
    for (const [id, at] of claimed) if (at < now - 24 * 3_600_000) claimed.delete(id);
    for (const [k, v] of remembered) if (v.at < now - grantTtl - waitMs - 30 * 60_000) remembered.delete(k);
  };

  const withdraw = async (id: string) => {
    // No other request here is waiting on it: expire it, so a late approval does nothing.
    if ((waiting.get(id) ?? 0) <= 1) await bypass.run(true, () => guard.stores.approvals.transition(id, ["pending"], "expired")).catch(() => null);
  };

  async function waitFor(id: string, signals: AbortSignal[]): Promise<"approved" | "denied" | "expired" | "timed_out" | "stopped"> {
    waiting.set(id, (waiting.get(id) ?? 0) + 1);
    try { return await waitLoop(id, signals); } finally {
      const n = (waiting.get(id) ?? 1) - 1;
      if (n > 0) waiting.set(id, n); else waiting.delete(id);
    }
  }

  async function waitLoop(id: string, signals: AbortSignal[]): Promise<"approved" | "denied" | "expired" | "timed_out" | "stopped"> {
    const deadline = Date.now() + waitMs;
    let delay = pollMs;
    for (;;) {
      if (signals.some((s) => s.aborted)) { await withdraw(id); return "stopped"; }
      const rec = await bypass.run(true, () => guard.stores.approvals.get(id)).catch(() => null);
      const st = rec?.status;
      if (st === "executed") return "approved";
      if (st === "denied") return "denied";
      if (st !== "pending" && st !== "running") return "expired";
      const left = deadline - Date.now();
      if (left <= 0) { await withdraw(id); return "timed_out"; }
      await new Promise<void>((resolve) => {
        const done = () => { clearTimeout(timer); for (const s of signals) s.removeEventListener("abort", done); wakers.get(id)?.delete(done); resolve(); };
        const timer = setTimeout(done, Math.min(st === "running" ? 20 : delay, left));
        for (const s of signals) s.addEventListener("abort", done, { once: true });
        if (!wakers.has(id)) wakers.set(id, new Set());
        wakers.get(id)!.add(done);
      });
      if (!wakers.get(id)?.size) wakers.delete(id);
      delay = Math.min(delay * 1.5, pollMs * 5);
    }
  }

  /** Resolves when the request may go on; rejects with EgressBlockedError. */
  async function approve(run: Run, t: Target, noCtx: boolean, info: Info, signals: AbortSignal[]): Promise<void> {
    let args: ReturnType<typeof argsOf>, hash: string;
    try { args = argsOf(t); hash = guard.approvals.hashOf(EGRESS_TOOL, args); } catch { throw new EgressBlockedError("bad_request", "could not read this request, so it was refused", undefined, t.host, t.port); }
    const call: ToolCall = { tool: EGRESS_TOOL, args };
    const key = `${run.id}\n${hash}`;
    const what = describe(t);
    prune();
    if (mode === "block") {
      const mem = remembered.get(key);
      if (mem && !claimed.has(mem.id)) {
        claimed.set(mem.id, Date.now());   // claim before any await, so two retries cannot both use it
        let ok = false;
        try {
          const rec = await bypass.run(true, () => guard.stores.approvals.get(mem.id));
          ok = !!rec && rec.status === "executed" && rec.callHash === hash && rec.runId === run.id && (rec.decidedAt ?? 0) >= Date.now() - grantTtl;
        } catch { ok = false; }
        if (ok) { remembered.delete(key); audit(run, "allowed", `egress approved once: ${what}`, mem.id); return; }
        claimed.delete(mem.id);
      }
    }
    const sources = run.taint.sources.slice(-3);
    const who = noCtx ? "Unattributed (no run context); a run in this process has read outside text" : "A run that has read outside text";
    const summary = `${who} (from ${sources.join(", ") || "a tool result"}) wants to send: ${what}. Body: ${info.bodySize === "unknown" ? "size unknown" : `${info.bodySize} bytes`}.${info.note ? ` ${info.note}` : ""}`;
    for (;;) {
      const r = await bypass.run(true, () => guard.askApproval(run, call, summary, `egress: ${what}`));
      if (!r.ok) throw new EgressBlockedError("approvals", `${what} needs approval, but ${r.reason}`, undefined, t.host, t.port);
      if (!r.reused && opts.onAsk) {
        const rec = await bypass.run(true, () => guard.stores.approvals.get(r.approvalId)).catch(() => null);
        const card: EgressCard = { approvalId: r.approvalId, callHash: hash, summary: rec?.summary ?? summary, method: t.method, scheme: t.scheme, host: t.host, port: t.port, path: shownPath(t.path), bodySize: info.bodySize, taintSources: sources, noRunContext: noCtx, ...(info.note ? { note: info.note } : {}), requester: run.requester, agent: run.agent, runId: run.id };
        let timer: ReturnType<typeof setTimeout> | undefined;
        await Promise.race([
          bypass.run(true, () => Promise.resolve().then(() => opts.onAsk!(card))).catch(() => {}),   // a failed notice must not change the decision
          new Promise<void>((res) => { timer = setTimeout(res, onAskTimeout); timer.unref?.(); }),
        ]);
        clearTimeout(timer);
      }
      if (mode === "block") {
        remembered.set(key, { id: r.approvalId, at: Date.now() });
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

  /** After an approval, the name must not turn out to point at a private address (DNS rebinding). */
  const checkResolved = (s: net.Socket, t: Target) => {
    if (opts.privateAddresses === "ask" || isIP(t.host) || t.scheme === "unix") return;
    s.on("lookup", (err: Error | null, address: string | undefined) => {
      if (err || !address || !isPrivateIp(address)) return;
      // Stop the connect now; destroy on the next tick, so a lookup that answered at once (before the caller attached
      // an error handler) does not crash the process.
      (s as net.Socket & { connecting: boolean }).connecting = false;
      process.nextTick(() => s.destroy(new EgressBlockedError("private", `${t.host} resolved to a private address; refused after approval`, undefined, t.host, t.port)));
    });
  };

  // ---------- fetch ----------
  const origFetch = globalThis.fetch;
  const guardedFetch = async function fetch(input: string | URL | Request, init?: RequestInit): Promise<Response> {
    if (!active || quickAllow()) return origFetch(input, init);
    // Snapshot what can change during the wait: a URL object, a plain init object.
    const snap: string | Request = input instanceof URL ? input.href : (input as string | Request);
    let t: Target | "local" | null = null;
    try { t = fetchTarget(snap, init); } catch { t = null; }
    if (t === "local") return origFetch(input, init);
    const j = judge(t);
    if (j.kind === "deny") throw j.err;
    if (j.kind === "allow") return t ? passed.run({ host: t.host, port: t.port, checkResolved: false }, () => origFetch(input, init)) : origFetch(input, init);
    const snapInit = init && Object.getPrototypeOf(init) === Object.prototype ? { ...init } : init;
    const sig = snapInit?.signal ?? (typeof snap === "object" ? snap.signal : null) ?? null;
    try {
      await approve(j.run, j.target, j.noCtx, { bodySize: bodySizeOf(snapInit?.body, snap) }, [j.run.signal, ...(sig ? [sig] : [])]);
    } catch (e) {
      if (sig?.aborted) throw sig.reason ?? new DOMException("This operation was aborted", "AbortError");
      throw e;
    }
    return passed.run({ host: j.target.host, port: j.target.port, checkResolved: true }, () => origFetch(snap, snapInit));
  };

  // ---------- http and https ----------
  const orig = { httpRequest: http.request, httpGet: http.get, httpsRequest: https.request, httpsGet: https.get };
  const wrapRequest = (scheme: "http" | "https", original: typeof http.request, mod: typeof http | typeof https) => function request(this: unknown, ...a: unknown[]): http.ClientRequest {
    if (!active || quickAllow()) return (original as any).apply(this, a);
    let o: Record<string, any> | null = null, cb: unknown;
    try { [o, cb] = normalizeRequestArgs(a); } catch { o = null; }
    let t: Target | null = null;
    if (o) { try { t = httpTarget(o, scheme); } catch { t = null; } }
    const j = judge(t);
    // Allowed: the original call with the original arguments.
    if (j.kind === "allow") return t ? passed.run({ host: t.host, port: t.port, checkResolved: false }, () => (original as any).apply(this, a)) : (original as any).apply(this, a);
    if (!o || !t) {
      // Could not read it: let Node build the request, then refuse it before it connects.
      const req: http.ClientRequest = (original as any).apply(this, [{ createConnection: (_: unknown, cb2: (e: Error) => void) => { queueMicrotask(() => cb2((j as { err: EgressBlockedError }).err)); } }]);
      return req;
    }
    const tt = t;
    const ctrl = new AbortController();
    const signals = [ctrl.signal, ...(o.signal instanceof AbortSignal ? [o.signal] : [])];
    const gate = j.kind === "deny" ? Promise.reject(j.err) : approve(j.run, tt, j.noCtx, { bodySize: contentLength(o.headers) }, [j.run.signal, ...signals]);
    gate.catch(() => {});
    const mark: Passed = { host: tt.host, port: tt.port, checkResolved: j.kind === "hold" };
    // Keep the caller's agent (proxy, CA and TLS options, keep-alive): hold the request before the agent sees it.
    const realAgent: any = o.agent && typeof o.agent.addRequest === "function" ? o.agent
      : o.agent === false ? new (mod as typeof http).Agent()
      : typeof o.createConnection === "function" ? null : (mod as typeof http).globalAgent;
    const held: Record<string, any> = { ...o };
    if (realAgent) {
      held.agent = Object.create(realAgent, { addRequest: { value: (req: http.ClientRequest, ro: unknown) => {
        // A request with no socket yet finishes (error and close events) through onSocket, as Node's agent does it.
        const finish = (e?: Error) => (req as unknown as { onSocket(s: null, e?: Error): void }).onSocket(null, e);
        gate.then(() => { if (req.destroyed) finish(); else passed.run(mark, () => realAgent.addRequest(req, ro)); }, (e) => finish(req.destroyed ? undefined : (e as Error)));
      } } });
    } else {
      const own = o.createConnection as (co: unknown, cb: (e: Error | null, s?: net.Socket) => void) => net.Socket | undefined;
      held.createConnection = (co: unknown, oncreate: (e: Error | null, s?: net.Socket) => void) => {
        gate.then(() => passed.run(mark, () => { try { const s = own(co, oncreate); if (s) oncreate(null, s); } catch (e) { oncreate(e as Error); } }), (e) => oncreate(e as Error));
        return undefined;
      };
    }
    const req: http.ClientRequest = (original as any).call(this, held, cb);
    // A request destroyed while it waits releases its hold and withdraws its approval request. (Node emits no event
    // for destroy() before a socket is assigned, so destroy itself is wrapped.)
    const destroy = req.destroy;
    req.destroy = function (this: http.ClientRequest, err?: Error) { ctrl.abort(); return destroy.call(this, err); };
    req.once("close", () => ctrl.abort());
    return req;
  };
  const wrapGet = (req: (...a: unknown[]) => http.ClientRequest) => function get(...a: unknown[]): http.ClientRequest { const r = req(...a); r.end(); return r; };
  const httpRequest = wrapRequest("http", orig.httpRequest, http), httpsRequest = wrapRequest("https", orig.httpsRequest as typeof http.request, https);
  const httpGet = wrapGet(httpRequest), httpsGet = wrapGet(httpsRequest);

  // ---------- raw sockets ----------
  const proto = net.Socket.prototype as any;
  const origConnect = proto.connect;
  const guardedConnect = function connect(this: net.Socket & { connecting: boolean }, ...a: unknown[]) {
    const p = passed.getStore();
    if (!active || (!p?.checkResolved && quickAllow())) return origConnect.apply(this, a);
    let t: Target | null = null;
    try { t = socketTarget(a); } catch { t = null; }
    const j = judge(t);
    if (j.kind === "allow") {
      if (p?.checkResolved && t && p.host === t.host && p.port === t.port) checkResolved(this, t);
      return origConnect.apply(this, a);
    }
    this.connecting = true;   // writes made while waiting are queued, and dropped if it is refused
    const ctrl = new AbortController();
    this.once("close", () => ctrl.abort());
    const gate = j.kind === "deny" ? Promise.reject(j.err) : approve(j.run, j.target, j.noCtx, { bodySize: "unknown", note: "This is a raw connection, so only the host and port are known: the approval covers anything sent on it." }, [j.run.signal, ctrl.signal]);
    gate.then(() => {
      if (this.destroyed) return;
      checkResolved(this, t!);
      passed.run({ host: t!.host, port: t!.port, checkResolved: false }, () => origConnect.apply(this, a));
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
  http.request = httpRequest as typeof http.request; http.get = httpGet as typeof http.get;
  https.request = httpsRequest as typeof https.request; https.get = httpsGet as typeof https.get;
  proto.connect = guardedConnect;
  syncBuiltinESMExports();
  flags[INSTALLED] = true;

  return () => {
    if (!active) return;
    active = false;   // a wrapper someone else still holds now passes straight through
    unregister();
    // Put back only what is still ours: if other code wrapped it since, leave theirs in place.
    if (globalThis.fetch === (guardedFetch as unknown)) globalThis.fetch = origFetch;
    if (http.request === (httpRequest as unknown)) http.request = orig.httpRequest;
    if (http.get === (httpGet as unknown)) http.get = orig.httpGet;
    if (https.request === (httpsRequest as unknown)) https.request = orig.httpsRequest;
    if (https.get === (httpsGet as unknown)) https.get = orig.httpsGet;
    if (proto.connect === guardedConnect) proto.connect = origConnect;
    syncBuiltinESMExports();
    flags[INSTALLED] = false;
  };
}

// ---------- reading where a request goes ----------

/** The canonical host name, the way a URL parser reads it: "127.1" and "0x7f.1" become "127.0.0.1". */
function canonHost(h: string): string {
  const raw = String(h).replace(/^\[|\]$/g, "");
  if (!raw) throw new Error("no host");
  const u = new URL(`http://${raw.includes(":") ? `[${raw}]` : raw}`);
  return u.hostname.replace(/^\[|\]$/g, "").replace(/\.$/, "");
}

function parsePort(p: unknown): number {
  const n = typeof p === "number" ? p : typeof p === "string" && /^\d{1,5}$/.test(p) ? Number(p) : NaN;
  if (!Number.isInteger(n) || n < 0 || n > 65535) throw new Error("bad port");
  return n;
}

function parseAllow(entry: AllowEntry): { host: string; wildcard: boolean; port: number | null } {
  let acked = false;
  let raw: string;
  if (entry !== null && typeof entry === "object") {
    raw = String(entry.host);
    if (entry.wildcard !== undefined && entry.wildcard !== WILDCARD_ACK) throw new Error(`taintwall: egress allow entry ${JSON.stringify(raw)}: wildcard must be exactly "${WILDCARD_ACK}"`);
    acked = entry.wildcard === WILDCARD_ACK;
  } else raw = String(entry);
  let e = raw.trim();
  if (!e) throw new Error("taintwall: an empty egress allow entry");
  if (e.startsWith("unix:")) return { host: e, wildcard: false, port: null };   // socket paths keep their case
  e = e.toLowerCase();
  let port: number | null = null;
  const v6 = /^\[([^\]]+)\](?::(\d+))?$/.exec(e);
  if (v6) { e = v6[1]!; port = v6[2] ? parsePort(v6[2]) : null; }
  else if ((e.match(/:/g) ?? []).length === 1) { const [h, p] = e.split(":"); e = h!; port = parsePort(p); }
  const wildcard = e.startsWith("*.");
  const bare = wildcard ? e.slice(2) : e;
  if (!bare || /[\s/*@?#]/.test(bare)) throw new Error(`taintwall: bad egress allow entry ${JSON.stringify(raw)}`);
  let host: string;
  try { host = canonHost(bare); } catch { throw new Error(`taintwall: bad egress allow entry ${JSON.stringify(raw)}`); }
  if (wildcard) {
    if (!acked) throw new Error(`taintwall: egress allow entry ${JSON.stringify(raw)} is a wildcard. A wildcard trusts every subdomain, including ones other people may be able to create. List exact hosts, or if you control every subdomain write { host: ${JSON.stringify(raw)}, wildcard: "${WILDCARD_ACK}" }.`);
    const labels = host.split(".");
    const min = /^[a-z]{2}$/.test(labels[labels.length - 1]!) ? 3 : 2;
    if (isIP(host) || labels.length < min || TWO_LEVEL_SUFFIX.test(host) || [...SHARED_ROOTS].some((r) => host === r || host.endsWith(`.${r}`))) {
      throw new Error(`taintwall: egress allow entry ${JSON.stringify(raw)} is too wide: anyone can put a site under ${host}. List the exact host instead.`);
    }
  }
  return { host, wildcard, port };
}

/** Local or private: localhost names, private IPs, unix sockets, and names with no dot (internal DNS). */
function isPrivateHost(h: string): boolean {
  if (h.startsWith("unix:")) return true;
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".lan") || h.endsWith(".home.arpa")) return true;
  if (isIP(h)) return isPrivateIp(h);
  return !h.includes(".");
}

/** The path as the card shows it: redacted, with query names but no query values. */
function shownPath(path: string): string {
  const q = path.indexOf("?");
  const pathname = redactText(q < 0 ? path : path.slice(0, q)).text;
  if (q < 0) return pathname;
  const names = [...new URLSearchParams(path.slice(q + 1)).keys()].map((k) => redactText(k).text);
  return `${pathname}?${names.map((n) => `${n}=…`).join("&")}`;
}

function bodySizeOf(body: unknown, input: string | Request): number | "unknown" {
  if (body === undefined || body === null) {
    if (typeof input === "object") { const n = Number(input.headers.get("content-length")); return input.body ? (Number.isFinite(n) && n >= 0 ? n : "unknown") : 0; }
    return 0;
  }
  if (typeof body === "string") return Buffer.byteLength(body);
  if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) return body.byteLength;
  if (body instanceof URLSearchParams) return Buffer.byteLength(body.toString());
  if (typeof Blob !== "undefined" && body instanceof Blob) return body.size;
  return "unknown";
}

function contentLength(headers: unknown): number | "unknown" {
  if (!headers || typeof headers !== "object") return "unknown";
  for (const [k, v] of Object.entries(headers as Record<string, unknown>)) if (k.toLowerCase() === "content-length") { const n = Number(v); return Number.isFinite(n) && n >= 0 ? n : "unknown"; }
  return "unknown";
}

function fetchTarget(input: string | Request, init?: RequestInit): Target | "local" {
  const u = new URL(typeof input === "string" ? input : input.url);
  if (u.protocol === "data:" || u.protocol === "blob:") return "local";
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new Error("scheme");
  const scheme = u.protocol === "https:" ? "https" : "http";
  const method = String(init?.method ?? (typeof input === "object" ? input.method : "GET")).toUpperCase();
  return { method, scheme, host: canonHost(u.hostname), port: u.port ? parsePort(u.port) : scheme === "https" ? 443 : 80, path: `${u.pathname}${u.search}` };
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

function httpTarget(o: Record<string, any>, scheme: "http" | "https"): Target {
  // Node sends the method given, even from http.get, so the approval covers that method.
  const method = String(o.method ?? "GET").toUpperCase();
  const path = String(o.path ?? "/");
  if (o.socketPath) return { method, scheme: "unix", host: `unix:${String(o.socketPath)}`, port: 0, path };
  const port = parsePort(o.port ?? o.defaultPort ?? o.agent?.defaultPort ?? (scheme === "https" ? 443 : 80));
  return { method, scheme, host: canonHost(String(o.hostname ?? o.host ?? "localhost")), port, path };
}

/** Where a socket connects. A connect with no host and port (an fd or handle) cannot be read and throws. */
function socketTarget(a: unknown[]): Target {
  let first = a[0];
  if (Array.isArray(first)) first = first[0];   // Node's own callers pass [options, callback]
  if (first !== null && typeof first === "object") {
    const o = first as Record<string, unknown>;
    if (o.path !== undefined && o.path !== null) return { method: "CONNECT", scheme: "unix", host: `unix:${String(o.path)}`, port: 0, path: "" };
    return { method: "CONNECT", scheme: "tcp", host: canonHost(String(o.host ?? "localhost")), port: parsePort(o.port), path: "" };
  }
  if (typeof first === "string" && !/^\d+$/.test(first)) return { method: "CONNECT", scheme: "unix", host: `unix:${first}`, port: 0, path: "" };
  return { method: "CONNECT", scheme: "tcp", host: canonHost(typeof a[1] === "string" ? a[1] : "localhost"), port: parsePort(first), path: "" };
}
