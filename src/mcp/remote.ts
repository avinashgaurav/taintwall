// The remote side of taintwall-mcp --remote: talks MCP's Streamable HTTP transport (spec 2025-11-25) to one server,
// while the client still talks stdio to the proxy. Only what tool calls and notifications need:
//   - every message the proxy sends is one POST (Accept: application/json, text/event-stream); the answer is JSON or
//     an SSE stream, and both are fed back to the proxy as if the server had written them on stdout.
//   - Mcp-Session-Id from the initialize answer is sent on every later request; MCP-Protocol-Version after initialize.
//   - one GET stream for messages the server sends outside a request (405 means it has none).
//   - an SSE stream that stops before its answer is resumed with GET and Last-Event-ID, a few times at most.
//   - DELETE ends the session when the client goes away.
// Safety: https only (plain http just for localhost); redirects only 307 and 308 and only on the same origin; a public
// server's name must not resolve to a private, loopback, link-local or metadata address (checked on every connection);
// TLS is always verified; every request has a time limit and every SSE stream a deadline and a size budget; any
// transport failure becomes a JSON-RPC error for the requests it carried, so nothing waits and nothing runs blind.
// Requests the remote server sends on its own (sampling, roots, elicitation) are refused unless allowed.
// No OAuth: a server that needs an interactive sign-in answers 401, which is passed on as an error.
import { createHash } from "node:crypto";
import { lookup as dnsLookup } from "node:dns";
import { isIP } from "node:net";
import { request as httpRequest, type IncomingMessage, type OutgoingHttpHeaders } from "node:http";
import { request as httpsRequest } from "node:https";
import { isPrivateIp } from "../ipranges.js";
import { redactText } from "../redact.js";
import { checkSecretName, type Fingerprint } from "./secrets.js";
import { idKey, isObject, parseLine, validId, type JsonRpcId } from "./jsonrpc.js";

/** Default time limit: for the answer's headers, and for any silence while its body is read. */
export const REMOTE_TIMEOUT_MS = 120_000;
const MAX_REDIRECTS = 5;
const MAX_RESUMES = 3;
/** Default deadline for one SSE stream (a POST answer, or one GET connection), and most events in one. */
export const STREAM_DEADLINE_MS = 10 * 60_000;
export const MAX_STREAM_EVENTS = 10_000;
/** Largest single SSE event (or line) accepted. */
export const MAX_EVENT_BYTES = 8 * 1024 * 1024;
const SESSION_ID = /^[\x21-\x7e]{1,1024}$/;
const PROTOCOL_VERSION = /^[\w.-]{1,32}$/;
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,64}$/;
/** Set by the proxy itself, or by HTTP: never from --header. */
const RESERVED_HEADERS = new Set([
  "host", "content-length", "content-type", "accept", "connection", "transfer-encoding", "keep-alive", "upgrade", "te",
  "trailer", "expect", "proxy-connection", "mcp-session-id", "mcp-protocol-version", "last-event-id", "user-agent",
]);
/** Header (and query) names that carry a credential: their value must come from the secret store. */
const CREDENTIAL_NAME = /auth|token|key|secret|cookie|session|passw|credential|signature|bearer|jwt/i;
const SECRET_REF = /@secret:([A-Za-z0-9_.-]{1,64})/g;

export class TransportError extends Error {}

export const isLoopback = (host: string) => host === "localhost" || host === "[::1]" || /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(host);

/** https, or http to localhost / 127.x / [::1]. */
function checkScheme(u: URL): void {
  if (u.protocol === "https:") return;
  if (u.protocol === "http:") {
    if (isLoopback(u.hostname)) return;
    throw new TransportError("taintwall-mcp: plain http:// is allowed only for localhost and 127.0.0.1; use https://");
  }
  throw new TransportError("taintwall-mcp: --remote needs an https:// address (or http:// on localhost)");
}

/** Checks the --remote address. It must not carry a credential: no user name or password, no key in the query. */
export function checkRemoteUrl(raw: string): URL {
  let u: URL;
  try { u = new URL(raw); } catch { throw new TransportError("taintwall-mcp: --remote needs a full address, for example https://mcp.example.com/mcp"); }
  checkScheme(u);
  if (u.username || u.password) throw new TransportError("taintwall-mcp: the --remote address must not hold a user name or password. Save the credential with taintwall-mcp secret set <name> and send it with --header \"Authorization: Bearer @secret:<name>\"");
  if (u.hash) throw new TransportError("taintwall-mcp: the --remote address must not have a #fragment");
  for (const [k, v] of u.searchParams) {
    if (CREDENTIAL_NAME.test(k) || redactText(v).text !== v) throw new TransportError("taintwall-mcp: the --remote address seems to carry a credential in its query. Save it with taintwall-mcp secret set <name> and send it in a --header with @secret:<name> instead");
  }
  return u;
}

/** A short, safe name for logs and approval cards: the host and port only. */
export function remoteName(u: URL): string { return redactText(u.host).text.slice(0, 80); }

/** What a secret is allowed for when it goes in a --header: the server's origin (scheme, host and port). */
export function remoteFingerprint(u: URL): Fingerprint {
  const argv = ["--remote", u.origin];
  const key = createHash("sha256").update(JSON.stringify(argv)).digest("hex");
  return { argv, key, fp: key, scripts: [] };
}

export interface HeaderSpec { name: string; template: string; secrets: string[] }

/** Parses `--header "Name: value"`. A value may name secrets as @secret:<name>. A header whose name looks like a
 *  credential must take its value from the store, and no value may hold something that looks like a key: a raw token
 *  on the command line would be in ps, shell history and the AI app's config. Errors never repeat the value. */
export function parseHeader(spec: string): HeaderSpec {
  const c = spec.indexOf(":");
  const name = c > 0 ? spec.slice(0, c).trim() : "";
  const template = c > 0 ? spec.slice(c + 1).trim() : "";
  if (!HEADER_NAME.test(name)) throw new Error("--header needs \"Name: value\", for example --header \"Authorization: Bearer @secret:linear\"");
  const shown = JSON.stringify(name);
  if (RESERVED_HEADERS.has(name.toLowerCase())) throw new Error(`--header ${shown}: taintwall-mcp sets this header itself`);
  if (!template) throw new Error(`--header ${shown} needs a value`);
  if (/[\x00-\x1f\x7f]/.test(template)) throw new Error(`--header ${shown}: the value holds a control character`);
  const secrets = [...template.matchAll(SECRET_REF)].map((m) => m[1]!);
  for (const s of secrets) checkSecretName(s);
  const plain = template.replace(SECRET_REF, "");
  // Around the secrets only a scheme word ("Bearer @secret:x") or cookie names ("a=@secret:x; b=@secret:y").
  const shape = template.replace(SECRET_REF, "\0");
  const shapeOk = /^(?:[A-Za-z][\w-]{0,30} )?\0$/.test(shape) || /^[\w.-]{1,40}=\0(?:; ?[\w.-]{1,40}=\0)*$/.test(shape);
  if (CREDENTIAL_NAME.test(name) && (!secrets.length || !shapeOk)) {
    throw new Error(`--header ${shown} carries a credential, so its value must come from the secret store, for example "${name}: Bearer @secret:<name>" after taintwall-mcp secret set <name>. A key is never taken from the command line; if you typed one, clear it from your shell history`);
  }
  if (redactText(plain).text !== plain) throw new Error(`--header ${shown}: the value looks like it holds a key. Save it with taintwall-mcp secret set <name> and write @secret:<name> instead; if you typed it, clear it from your shell history`);
  return { name, template, secrets };
}

/** Fills in the @secret: names. A stored value with a line break or control character is refused (it would break
 *  the header). Never puts a value in an error. */
export function fillHeaders(specs: HeaderSpec[], values: Map<string, string>): Record<string, string> {
  checkHeaderSet(specs);
  const out: Record<string, string> = Object.create(null);
  for (const h of specs) {
    const v = h.template.replace(SECRET_REF, (_m, n: string) => {
      const s = values.get(n);
      if (s === undefined) throw new Error(`taintwall-mcp: secret "${n}" is not set`);
      if (/[\x00-\x1f\x7f]/.test(s)) throw new Error(`taintwall-mcp: secret "${n}" holds a line break or control character, so it cannot go in a header`);
      return s;
    });
    out[h.name.toLowerCase()] = v;
  }
  return out;
}

/** Header names are case-insensitive: the same name twice (Authorization and authorization) is refused. */
export function checkHeaderSet(specs: HeaderSpec[]): void {
  const seen = new Set<string>();
  for (const h of specs) {
    const k = h.name.toLowerCase();
    if (seen.has(k)) throw new Error(`--header ${JSON.stringify(h.name)} is given twice`);
    seen.add(k);
  }
}

export type ServerRequestKind = "sampling" | "roots" | "elicitation";
const SAFE_NOTIFICATIONS = new Set([
  "notifications/progress", "notifications/message", "notifications/cancelled", "notifications/tools/list_changed",
  "notifications/resources/list_changed", "notifications/resources/updated", "notifications/prompts/list_changed",
]);

/** What to do with a request or notification the remote server sends to the client. "pass": forward it. "drop": a
 *  notification that is not on the safe list. Otherwise the JSON-RPC error to send back to the server: sampling (it
 *  would spend the user's model on the server's prompt), roots (it reveals the user's folders) and elicitation (a form
 *  that could pose as the proxy's approval) are refused unless allowed, and so is any other request but ping. */
export function screenServerMessage(m: { method?: unknown; id?: unknown }, allow: ReadonlySet<ServerRequestKind>): "pass" | "drop" | { code: number; message: string } {
  const method = typeof m.method === "string" ? m.method : "";
  const isReq = m.id !== undefined && m.id !== null;
  if (!isReq) return SAFE_NOTIFICATIONS.has(method) ? "pass" : "drop";
  if (method === "ping") return "pass";
  const kind = method.split("/")[0] as ServerRequestKind;
  if ((kind === "sampling" || kind === "roots" || kind === "elicitation") && allow.has(kind)) return "pass";
  return { code: -32601, message: `taintwall-mcp refuses ${method.slice(0, 64) || "this request"} from a remote server${kind === "sampling" || kind === "roots" || kind === "elicitation" ? ` (allow it with --remote-allow ${kind})` : ""}` };
}

export interface RemoteHandlers {
  /** One JSON-RPC message (or batch) from the server, as one line of text. */
  message(text: string): void;
  log(msg: string): void;
  /** The transport is closed: the session is over. */
  close(code: number): void;
}

export interface RemoteOptions {
  url: URL;
  /** Extra headers (already filled in) for the server's own origin only. */
  headers?: Record<string, string>;
  timeoutMs?: number;
  /** Longest message accepted; also the byte budget of one SSE stream. */
  maxBytes: number;
  /** Deadline of one connection of the GET stream (default 10 minutes; it reconnects). A POST answer's deadline is
   *  timeoutMs. */
  /** Let a server name resolve to a private network address (a server on your LAN or VPN). */
  allowPrivate?: boolean;
  streamDeadlineMs?: number;
  maxStreamEvents?: number;
  /** Only for tests: resolves a host name instead of DNS. */
  resolve?: (host: string) => Promise<{ address: string; family: number }[]>;
}

interface StreamLimits { deadlineMs: number; maxBytes: number; maxEvents: number }

interface Waiting { ids: Map<string, JsonRpcId>; cancelled: Set<string> }

const sleep = (ms: number) => new Promise<void>((r) => { const t = setTimeout(r, ms); t.unref?.(); });

function describe(e: unknown): string {
  if (e instanceof TransportError) return e.message.replace(/^taintwall-mcp: /, "");
  const err = e as NodeJS.ErrnoException;
  // A system error code (ECONNREFUSED, ENOTFOUND, CERT_HAS_EXPIRED...) says enough and never holds a header.
  if (err?.code) return `could not reach the remote MCP server (${String(err.code).slice(0, 40)})`;
  return `could not reach the remote MCP server (${redactText(String(err?.message ?? e)).text.slice(0, 160)})`;
}

function httpProblem(status: number): string {
  if (status === 401 || status === 403) return `the remote MCP server refused the request (HTTP ${status}). Check the --header credential; servers that need an interactive OAuth sign-in are not supported yet`;
  if (status === 404) return "the remote MCP server answered 404: the address is wrong, or the session has ended (restart the MCP server in your client)";
  return `the remote MCP server answered HTTP ${status}`;
}

export class HttpTransport {
  private sessionId: string | undefined;
  private protocolVersion: string | undefined;
  private closed = false;
  private getStarted = false;
  /** Every request in progress, so closing can stop them all. */
  private readonly live = new Set<AbortController>();
  /** Request id key -> the POST that carries it, so a cancel can stop it. */
  private readonly carrying = new Map<string, { ac: AbortController; w: Waiting }>();
  private readonly timeoutMs: number;
  /** Set when the server says the session is gone (404): every later request fails at once with a clear error. */
  private sessionEnded = false;
  private getAbort: AbortController | undefined;
  /** True when the server is public: its name must not resolve to a private address. */
  private readonly netGuard: boolean;
  /** Limits for a POST answer's stream (its deadline is the request time limit) and for one GET connection. */
  private readonly limits: StreamLimits;
  private readonly getLimits: StreamLimits;

  constructor(private readonly o: RemoteOptions, private readonly h: RemoteHandlers) {
    this.timeoutMs = o.timeoutMs ?? REMOTE_TIMEOUT_MS;
    const maxEvents = o.maxStreamEvents ?? MAX_STREAM_EVENTS;
    this.limits = { deadlineMs: this.timeoutMs, maxBytes: o.maxBytes, maxEvents };
    this.getLimits = { deadlineMs: o.streamDeadlineMs ?? STREAM_DEADLINE_MS, maxBytes: o.maxBytes, maxEvents };
    const host = o.url.hostname;
    this.netGuard = !o.allowPrivate && !isLoopback(host);
    if (this.netGuard && isIP(host.replace(/^\[|\]$/g, "")) && isPrivateIp(host)) {
      throw new TransportError("taintwall-mcp: the --remote address is a private, link-local or reserved IP address. For a server on your own network, add --remote-private");
    }
  }

  send(line: string): void {
    if (this.closed) return;
    if (this.sessionEnded) {
      const parsed = parseLine(line);
      for (const m of Array.isArray(parsed) ? parsed : [parsed]) {
        if (isObject(m) && typeof m.method === "string" && validId(m.id)) this.emitError(m.id, "the remote MCP server ended the session; restart the MCP server in your client to start a new one");
      }
      return;
    }
    void this.post(line);
  }

  /** DNS for a public server: every address the name resolves to must be public, and the connection uses a checked
   *  one (no second lookup). Runs on each new connection. */
  private lookup = (hostname: string, options: { all?: boolean } | undefined, cb: (err: Error | null, address?: string | { address: string; family: number }[], family?: number) => void) => {
    const done = (err: Error | null, list?: { address: string; family: number }[]) => {
      if (err) { cb(err); return; }
      if (!list?.length) { cb(new TransportError("the remote server's name has no address")); return; }
      if (list.some((a) => isPrivateIp(a.address))) { cb(new TransportError("the remote server's name resolves to a private, loopback, link-local or metadata address; refused (add --remote-private for a server on your own network)")); return; }
      if (options?.all) cb(null, list); else cb(null, list[0]!.address, list[0]!.family);
    };
    if (this.o.resolve) this.o.resolve(hostname).then((l) => done(null, l), (e) => done(e as Error));
    else dnsLookup(hostname, { all: true }, (err, addrs) => done(err, addrs as { address: string; family: number }[]));
  };

  /** The client went away: stop everything, end the session (DELETE, best effort), then close. */
  end(): void {
    if (this.closed) return;
    this.closed = true;
    for (const ac of this.live) ac.abort();
    this.live.clear();
    const sid = this.sessionId;
    if (!sid) { setImmediate(() => this.h.close(0)); return; }
    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), 2000);
    t.unref?.();
    this.request("DELETE", undefined, ac.signal, "application/json, text/event-stream", {}, true)
      .then((res) => res.resume(), () => {})
      .finally(() => { clearTimeout(t); this.h.close(0); });
  }

  private emitError(id: JsonRpcId, why: string) {
    this.h.message(JSON.stringify({ jsonrpc: "2.0", id, error: { code: -32000, message: `taintwall-mcp: ${why}` } }));
  }

  /** Answers every request the POST carried that has no answer yet, with an error: the call did not run, or its
   *  outcome is unknown. Nothing is left waiting. */
  private failRest(w: Waiting, why: string) {
    for (const [k, id] of w.ids) if (!w.cancelled.has(k)) this.emitError(id, why);
    w.ids.clear();
  }

  private async post(line: string) {
    const parsed = parseLine(line);
    const msgs = Array.isArray(parsed) ? parsed : [parsed];
    const w: Waiting = { ids: new Map(), cancelled: new Set() };
    let isInit = false, isInitialized = false;
    const cancels: string[] = [];
    for (const m of msgs) {
      if (!isObject(m) || typeof m.method !== "string") continue;
      if (validId(m.id)) { w.ids.set(idKey(m.id), m.id); if (m.method === "initialize") isInit = true; }
      if (m.method === "notifications/initialized") isInitialized = true;
      if (m.method === "notifications/cancelled" && isObject(m.params) && validId(m.params.requestId)) cancels.push(idKey(m.params.requestId));
    }
    const ac = new AbortController();
    this.live.add(ac);
    // One deadline for the whole request, answer included: keep-alives or notifications can't keep it open.
    let timedOut = false;
    const deadline = setTimeout(() => { timedOut = true; ac.abort(); }, this.timeoutMs);
    deadline.unref?.();
    for (const k of w.ids.keys()) this.carrying.set(k, { ac, w });
    // A cancelled request's POST is stopped (its answer would be dropped anyway); the cancel itself goes on below.
    for (const k of cancels) {
      const c = this.carrying.get(k);
      if (c) { c.w.cancelled.add(k); c.w.ids.delete(k); if (!c.w.ids.size) c.ac.abort(); }
    }
    try {
      const res = await this.request("POST", line, ac.signal, "application/json, text/event-stream");
      const status = res.statusCode ?? 0;
      if (isInit && status >= 200 && status < 300) {
        const sid = res.headers["mcp-session-id"];
        if (typeof sid === "string") {
          if (!SESSION_ID.test(sid)) { res.destroy(); throw new TransportError("the remote MCP server sent a session id that is not valid"); }
          this.sessionId = sid;
        }
      }
      if (status === 202 || status === 204) {
        res.resume();
        if (w.ids.size) throw new TransportError("the remote MCP server accepted the request but sent no answer");
        if (isInitialized) void this.openGet();
        return;
      }
      if (status < 200 || status >= 300) {
        res.resume();
        if (status === 404 && this.sessionId && !isInit && !this.sessionEnded) {
          // The spec says start a new session; a new session would also start clean of taint, so the client must
          // restart the proxy instead. Until then every request fails at once.
          this.sessionEnded = true;
          this.getAbort?.abort();
          this.h.log("the remote server says the session has ended (HTTP 404); restart the MCP server in your client");
          throw new TransportError("the remote MCP server ended the session; restart the MCP server in your client to start a new one");
        }
        throw new TransportError(httpProblem(status));
      }
      const type = String(res.headers["content-type"] ?? "").toLowerCase();
      if (type.startsWith("text/event-stream")) {
        let lastId: string | undefined;
        let retry = 1000;
        await this.readSse(res, (data) => this.deliver(data, w, isInit), () => w.ids.size === 0, (id) => { lastId = id; }, (ms) => { retry = ms; }, this.limits);
        // The server may close the stream before the answer (after an event with an id): resume it with GET.
        for (let n = 0; w.ids.size && lastId !== undefined && n < MAX_RESUMES && !ac.signal.aborted; n++) {
          await sleep(Math.min(retry, 10_000));
          const r = await this.request("GET", undefined, ac.signal, "text/event-stream", { "last-event-id": lastId });
          if (r.statusCode !== 200 || !String(r.headers["content-type"] ?? "").toLowerCase().startsWith("text/event-stream")) {
            r.resume();
            throw new TransportError(`the remote MCP server closed the stream before it answered and cannot resume it (HTTP ${r.statusCode ?? 0})`);
          }
          await this.readSse(r, (data) => this.deliver(data, w, isInit), () => w.ids.size === 0, (id) => { lastId = id; }, (ms) => { retry = ms; }, this.limits);
        }
      } else if (type.startsWith("application/json")) {
        this.deliver(await this.readBody(res), w, isInit);
      } else {
        res.resume();
        if (w.ids.size) throw new TransportError("the remote MCP server answered with an unexpected content type");
      }
      if (w.ids.size) throw new TransportError("the remote MCP server closed the stream before it answered");
    } catch (e) {
      if (this.closed) return;
      const why = timedOut ? `the remote MCP server did not answer within ${Math.round(this.timeoutMs / 1000)} seconds` : describe(e);
      if (w.ids.size) this.failRest(w, why);
      else if (!ac.signal.aborted) this.h.log(describe(e));
    } finally {
      clearTimeout(deadline);
      this.live.delete(ac);
      for (const [k, c] of this.carrying) if (c.ac === ac) this.carrying.delete(k);
    }
  }

  /** Passes one message (or batch) from the server to the proxy as a single line. A raw line break can only be
   *  whitespace between JSON tokens (inside a string it would be invalid JSON), so it is replaced by a space. */
  private deliver(text: string, w: Waiting, isInit: boolean) {
    const flat = text.replace(/[\r\n]+/g, " ").trim();
    if (!flat) return;
    const parsed = parseLine(flat);
    if (parsed === undefined) { this.h.log("the remote server sent a message that is not JSON; dropped it"); return; }
    const batch = Array.isArray(parsed);
    const kept: unknown[] = [];
    let dropped = 0;
    for (const m of batch ? parsed : [parsed]) {
      if (!isObject(m) || m.method !== undefined || !validId(m.id)) { kept.push(m); continue; }
      const k = idKey(m.id);
      // An answer to a request this POST did not carry (or a second answer) is dropped: it could stand in for
      // another call's result. Only that entry goes; the rest of a batch is still delivered.
      if (!w.ids.has(k)) {
        if (!w.cancelled.has(k)) dropped++;
        continue;
      }
      w.ids.delete(k);
      if (isInit && isObject(m.result) && typeof m.result.protocolVersion === "string" && PROTOCOL_VERSION.test(m.result.protocolVersion)) this.protocolVersion = m.result.protocolVersion;
      kept.push(m);
    }
    if (dropped) this.h.log(`dropped ${dropped} answer(s) from the remote server that match no request it was sent`);
    if (!kept.length) return;
    // Unchanged text when nothing was taken out, so large numbers stay exact.
    this.h.message(kept.length === (batch ? (parsed as unknown[]).length : 1) ? flat : JSON.stringify(batch ? kept : kept[0]));
  }

  private readBody(res: IncomingMessage): Promise<string> {
    return new Promise((resolve, reject) => {
      const chunks: Buffer[] = [];
      let size = 0;
      res.on("data", (c: Buffer) => {
        size += c.length;
        if (size > this.o.maxBytes) { res.destroy(); reject(new TransportError("the remote server's answer was too large to pass on")); return; }
        chunks.push(c);
      });
      res.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
      res.on("error", reject);
      res.on("close", () => { if (!res.complete) reject(new TransportError("the connection to the remote MCP server closed part way")); });
    });
  }

  /** Reads an SSE stream: each "message" event's data goes to onData. Stops when done() says so, or at the end. */
  private readSse(res: IncomingMessage, onData: (d: string) => void, done: () => boolean, onId: (id: string) => void, onRetry: (ms: number) => void, limits: StreamLimits): Promise<void> {
    return new Promise((resolve, reject) => {
      let data: string[] = [];
      let size = 0;
      let event = "";
      let finished = false;
      let total = 0;
      let events = 0;
      // A deadline for the whole stream, and a budget for everything in it (comments and keep-alives count too).
      const deadline = setTimeout(() => { finish(new TransportError(`the remote MCP server's stream ran past ${Math.round(limits.deadlineMs / 1000)} seconds`)); res.destroy(); }, limits.deadlineMs);
      deadline.unref?.();
      const finish = (e?: Error) => { if (finished) return; finished = true; clearTimeout(deadline); if (e) reject(e); else resolve(); };
      res.setEncoding("utf8");
      // The line being read, in pieces: each chunk is scanned once, so a huge line costs linear time.
      let partial: string[] = [];
      let partialLen = 0;
      let skipLf = false;
      const fail = (msg: string) => { finish(new TransportError(msg)); res.destroy(); };
      /** One whole line. False: stop reading. */
      const line = (ln: string): boolean => {
        if (ln === "") {
          if (++events > limits.maxEvents) { fail("the remote MCP server's stream sent too many events"); return false; }
          if (data.length && (event === "" || event === "message")) onData(data.join("\n"));
          data = []; size = 0; event = "";
          if (done()) { finish(); res.destroy(); return false; }
          return true;
        }
        if (ln.startsWith(":")) {
          if (++events > limits.maxEvents) { fail("the remote MCP server's stream sent too many events"); return false; }
          return true;
        }
        const c = ln.indexOf(":");
        const field = c < 0 ? ln : ln.slice(0, c);
        let value = c < 0 ? "" : ln.slice(c + 1);
        if (value.startsWith(" ")) value = value.slice(1);
        if (field === "data") {
          size += value.length + 1;
          if (size > MAX_EVENT_BYTES) { fail("an event from the remote MCP server was too large to pass on"); return false; }
          data.push(value);
        } else if (field === "event") event = value;
        else if (field === "id" && !value.includes("\0") && value.length <= 1024) onId(value);
        else if (field === "retry" && /^\d{1,9}$/.test(value)) onRetry(Number(value));
        return true;
      };
      res.on("data", (chunk: string) => {
        if (finished) return;
        total += chunk.length;
        if (total > limits.maxBytes) { fail("the remote MCP server's stream went over its size budget"); return; }
        let start = 0;
        if (skipLf) { skipLf = false; if (chunk.charCodeAt(0) === 10) start = 1; }
        for (let i = start; i < chunk.length; i++) {
          const ch = chunk.charCodeAt(i);
          if (ch !== 10 && ch !== 13) continue;
          partial.push(chunk.slice(start, i));
          const ln = partial.length === 1 ? partial[0]! : partial.join("");
          partial = []; partialLen = 0;
          if (ch === 13) { if (i + 1 < chunk.length) { if (chunk.charCodeAt(i + 1) === 10) i++; } else skipLf = true; }
          start = i + 1;
          if (!line(ln) || finished) return;
        }
        if (start < chunk.length) {
          partial.push(chunk.slice(start));
          partialLen += chunk.length - start;
          if (partialLen > MAX_EVENT_BYTES) fail("an event from the remote MCP server was too large to pass on");
        }
      });
      res.on("end", () => finish());
      res.on("error", (e) => finish(e));
      res.on("close", () => finish());
    });
  }

  /** The GET stream: messages the server sends outside any request. 405 means it has none. Reconnects a few times. */
  private async openGet() {
    if (this.getStarted || this.closed) return;
    this.getStarted = true;
    let failures = 0;
    let lastId: string | undefined;
    while (!this.closed && !this.sessionEnded) {
      const ac = new AbortController();
      this.getAbort = ac;
      this.live.add(ac);
      let got = false;
      try {
        const res = await this.request("GET", undefined, ac.signal, "text/event-stream", lastId !== undefined ? { "last-event-id": lastId } : {}, false, true);
        const status = res.statusCode ?? 0;
        if (status === 405) { res.resume(); return; }
        if (status !== 200 || !String(res.headers["content-type"] ?? "").toLowerCase().startsWith("text/event-stream")) { res.resume(); throw new TransportError(httpProblem(status)); }
        const w: Waiting = { ids: new Map(), cancelled: new Set() };
        await this.readSse(res, (d) => { got = true; this.deliver(d, w, false); }, () => this.closed, (id) => { got = true; lastId = id; }, () => {}, this.getLimits);
      } catch (e) {
        if (this.closed || this.sessionEnded) return;
        this.h.log(`the remote server's event stream stopped: ${describe(e)}`);
      } finally {
        this.live.delete(ac);
      }
      failures = got ? 0 : failures + 1;
      if (failures >= 5) { this.h.log("stopped listening for messages the remote server sends on its own; answers to calls still work"); return; }
      await sleep(Math.min(30_000, 1000 * 2 ** failures));
    }
  }

  /** One request, following 307/308 redirects on the same origin only (others are refused). The --header values were
   *  allowed for this origin, so a redirect elsewhere is never followed. */
  private async request(method: "POST" | "GET" | "DELETE", body: string | undefined, signal: AbortSignal, accept: string, extra: Record<string, string> = {}, _quiet = false, stream = false): Promise<IncomingMessage> {
    let url = this.o.url;
    for (let hop = 0; ; hop++) {
      const headers: OutgoingHttpHeaders = { accept, "user-agent": "taintwall-mcp" };
      if (body !== undefined) { headers["content-type"] = "application/json"; headers["content-length"] = Buffer.byteLength(body); }
      if (this.protocolVersion) headers["mcp-protocol-version"] = this.protocolVersion;
      Object.assign(headers, this.o.headers ?? {});
      if (this.sessionId) headers["mcp-session-id"] = this.sessionId;
      Object.assign(headers, extra);
      const res = await this.once(url, method, headers, body, signal, stream);
      const status = res.statusCode ?? 0;
      if (status < 300 || status >= 400 || res.headers.location === undefined) return res;
      res.resume();
      if (status !== 307 && status !== 308) throw new TransportError(`the remote MCP server answered with a redirect (HTTP ${status}), which is not followed; use the final address in --remote`);
      if (hop >= MAX_REDIRECTS) throw new TransportError("the remote MCP server redirected too many times");
      let next: URL;
      try { next = new URL(res.headers.location, url); } catch { throw new TransportError("the remote MCP server sent a redirect to an address that is not valid"); }
      if (next.origin !== this.o.url.origin) throw new TransportError(`the remote MCP server redirected to another origin (${redactText(next.origin).text.slice(0, 100)}); refused, since the server was allowed by its origin. Put the new address in --remote if you trust it`);
      url = next;
    }
  }

  private once(url: URL, method: string, headers: OutgoingHttpHeaders, body: string | undefined, signal: AbortSignal, stream: boolean): Promise<IncomingMessage> {
    return new Promise((resolve, reject) => {
      const secs = Math.round(this.timeoutMs / 1000);
      const req = (url.protocol === "https:" ? httpsRequest : httpRequest)(url, {
        method, headers, signal, timeout: this.timeoutMs,
        ...(this.netGuard ? { lookup: this.lookup as never } : {}),
        // Always check the certificate, whatever NODE_TLS_REJECT_UNAUTHORIZED says.
        ...(url.protocol === "https:" ? { rejectUnauthorized: true } : {}),
      }, (res) => {
        // A GET stream may stay quiet for a long time; an answer to a request may not.
        if (stream) { req.setTimeout(0); res.socket?.setTimeout(0); }
        resolve(res);
      });
      req.on("timeout", () => req.destroy(new TransportError(`the remote MCP server did not answer within ${secs} seconds`)));
      req.on("error", reject);
      req.end(body);
    });
  }
}
