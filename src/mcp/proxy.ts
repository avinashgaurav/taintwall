// The MCP proxy: sits between an MCP client (Claude Desktop, Claude Code, Cursor) and one MCP server that speaks
// stdio, or a remote one that speaks Streamable HTTP (remote.ts). Messages pass through unchanged, except:
//   - tools/call: each one goes through the guard first; its result is recorded (taint) and redacted on the way back.
//   - resources/read and prompts/get answers: they count as outside text (taint) and are redacted.
//   - MCP tasks: not passed on yet (a task would run a tool and hand back its result outside the guard).
//   - anything that could be read as a tools/call by a looser parser is refused, never passed on (fail closed).
//
//   client  <-- stdin/stdout -->  taintwall-mcp  <-- child stdin/stdout -->  MCP server
//   client  <-- stdin/stdout -->  taintwall-mcp  <-- HTTPS (Streamable HTTP) -->  remote MCP server
//
// One proxy process is one session, and one session is one run: taint read in one call gates every later call until
// the client restarts the server.
import { spawn, type ChildProcess } from "node:child_process";
import { basename, isAbsolute } from "node:path";
import type { Readable, Writable } from "node:stream";
import type { Alert } from "../alerts.js";
import { hmacApprover, signAnswerHmac, type ApprovalAnswer } from "../approvals.js";
import { createGuard, type Guard } from "../guard.js";
import { Policy } from "../policy.js";
import { redactDeep, redactText } from "../redact.js";
import { FileApprovalStore, loadOrCreateKey } from "../stores/file.js";
import type { ApprovalRecord } from "../stores/types.js";
import type { AuditEvent, Run, ToolCall } from "../types.js";
import { randomId } from "../util.js";
import { PROXY_DEFAULT_BUDGET, toPolicy, type ProxyConfig } from "./config.js";
import { childEnv, SecretScrubber } from "./secrets.js";
import { telegramApprover, type TelegramApprover } from "../telegram.js";
import { FileTelegramTokens } from "./telegram.js";
import { launchSpec } from "./launch.js";
import { HttpTransport, remoteName, screenServerMessage, type ServerRequestKind } from "./remote.js";
import { argsCard, cleanForDisplay, redactLong } from "./display.js";
import {
  caseVariantKey, duplicateKey, hasUnsafeInteger, idFromHead, idKey, isObject, isNotification, isRequest, isResponse,
  MAX_LINE_BYTES, parseLine, readLines, validId, type JsonRpcId, type JsonRpcMessage,
} from "./jsonrpc.js";

export { cleanForDisplay } from "./display.js";

export interface ProxyOptions {
  config: ProxyConfig;
  /** Folder for approvals and the key (already resolved). */
  dir: string;
  /** True when dir is not the default, so the approve commands we print carry --dir. */
  customDir?: boolean;
  /** The stdio server to start. Not used with `remote`. */
  command?: string;
  args?: string[];
  /** A remote server (Streamable HTTP) instead of a command. */
  remote?: {
    url: URL;
    /** Extra headers, already filled in from the secret store; sent to the server's own origin only. */
    headers?: Record<string, string>;
    /** The secret values in those headers: scrubbed from everything sent to the client and the logs. */
    secretValues?: string[];
    timeoutMs?: number;
    /** Requests the remote server may send to the client: none by default. */
    allow?: ServerRequestKind[];
    /** Let the server's name resolve to a private network address. */
    allowPrivate?: boolean;
    /** Only for tests: see RemoteOptions. */
    streamDeadlineMs?: number;
    maxStreamEvents?: number;
    resolve?: (host: string) => Promise<{ address: string; family: number }[]>;
  };
  stdin?: Readable;
  stdout?: Writable;
  log?: (msg: string) => void;
  /** Where alert lines go. Default: log. The bin passes one that prints even with --quiet. */
  alertLog?: (msg: string) => void;
  env?: NodeJS.ProcessEnv;
  /** Secrets for the server, already read from the secret store: environment variable name to value. They are set
   *  only in the server's environment, and exact copies of a value are scrubbed from what is sent to the client and
   *  from the logs. */
  secretEnv?: Map<string, string>;
  /** Where the server's own stderr goes when it is scrubbed (when there are secrets). Default process.stderr. */
  stderr?: Writable;
  /** Longest message accepted either way. Default 64 MB. */
  maxLineBytes?: number;
  /** Also send held calls to Telegram, with Approve and Deny buttons. The bot token comes from the secret store; it
   *  is scrubbed from every log line. */
  telegram?: { token: string; chatId: number | string; allowedUserIds: Array<number | string>; apiBase?: string; fetch?: typeof fetch; pollTimeoutSec?: number; retryMs?: number };
}

/** A JSON-RPC error from the MCP server, kept so the client sees the server's own code. */
class RpcError extends Error {
  constructor(readonly code: number, message: string, readonly data?: unknown) { super(message); }
}

interface CallState { upstreamId: string | null; cancelled: boolean; abort: AbortController }

const ELICIT_TIMEOUT_MS = 10 * 60_000;
/** Tool names the proxy accepts (the MCP spec's recommended characters, plus ":" and "/"). */
export const TOOL_NAME = /^[\w.\-:/]{1,128}$/;
/** Most tools/call requests in progress or waiting at once. */
const MAX_CALLS = 64;
/** Most other client requests remembered while waiting for the server's answer. */
const MAX_TRACKED = 10_000;
const TOP_KEYS = ["jsonrpc", "id", "method", "params", "result", "error"] as const;
const CALL_PARAM_KEYS = ["name", "arguments", "task", "_meta"] as const;
const BINARY_KEYS = new Set(["type", "data", "blob", "uri", "mimeType", "_meta", "annotations"]);

/** Redacts an MCP tool result: text, resource text and structured content. Binary data (images, audio, blobs) and
 *  URIs are left alone, so they still work. */
export function redactToolResult(result: unknown): unknown {
  if (!isObject(result)) return typeof result === "string" ? redactLong(result) : redactDeep(result);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(result)) {
    if (k === "content" && Array.isArray(v)) out[k] = v.map(redactContent);
    else if (k === "isError" || k === "_meta") out[k] = v;
    else out[k] = redactDeep(v);
  }
  return out;
}

function redactContent(item: unknown): unknown {
  if (Array.isArray(item)) return item.map(redactContent);
  if (!isObject(item)) return typeof item === "string" ? redactLong(item) : redactDeep(item);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(item)) {
    if (BINARY_KEYS.has(k)) out[k] = v;
    else if (k === "text" && typeof v === "string") out[k] = redactLong(v);
    else if ((k === "resource" || k === "content") && (isObject(v) || Array.isArray(v))) out[k] = redactContent(v);
    else out[k] = redactDeep(v);
  }
  return out;
}

/** Redacts a resources/read or prompts/get answer the same way as a tool result. */
function redactReadResult(method: string, result: unknown): unknown {
  if (!isObject(result)) return redactDeep(result);
  const out: Record<string, unknown> = { ...result };
  if (method === "resources/read" && Array.isArray(result.contents)) out.contents = result.contents.map(redactContent);
  if (method === "prompts/get") {
    if (Array.isArray(result.messages)) out.messages = result.messages.map(redactContent);
    if (typeof result.description === "string") out.description = redactText(result.description).text;
  }
  return out;
}

const textResult = (text: string, isError = true) => ({ content: [{ type: "text", text }], isError });

/** One line for stderr: alert kind=... count=... window=...s tool="..." detail="...". Free text is JSON-quoted, so a
 *  tool name can't add fake fields. The alert is already redacted. */
export function formatAlert(a: Alert): string {
  const bits = [`alert kind=${a.kind}`, `count=${a.count}`, `window=${Math.round(a.windowMs / 1000)}s`];
  if (a.requester === "*") bits.push("requester=*");
  if (a.tool) bits.push(`tool=${JSON.stringify(cleanForDisplay(a.tool, 128))}`);
  if (a.droppedSince) bits.push(`dropped=${a.droppedSince}`);
  bits.push(`detail=${JSON.stringify(cleanForDisplay(a.detail, 300))}`);
  return bits.join(" ");
}

/** A short name for the server, for approval cards: the command and its first argument, with any secret hidden. */
export function serverName(command: string, args: string[]): string {
  const first = args.find((a) => !a.startsWith("-"));
  return redactText([basename(command), first && isAbsolute(first) ? basename(first) : first].filter(Boolean).join(" ")).text.slice(0, 80);
}

export class McpProxy {
  readonly guard: Guard;
  readonly run: Run;
  readonly store: FileApprovalStore;
  private readonly key: string;
  private readonly child?: ChildProcess;
  private readonly http?: HttpTransport;
  private remoteAllow: ReadonlySet<ServerRequestKind> = new Set();
  private readonly out: Writable;
  private readonly log: (msg: string) => void;
  /** Hides any copy of a secret value (from secretEnv) in what goes to the client and to the logs. */
  private readonly scrub: SecretScrubber;
  /** Records taint from resources/read and prompts/get answers. */
  private readonly readTaint: Policy;
  private seq = 0;
  /** Prefix of every id the proxy itself sends (to the server or the client). Random per session, so it never
   *  matches an id the client or the server chose. */
  private readonly idPrefix = `taintwall-${randomId(6).replace(/[^A-Za-z0-9]/g, "x")}-`;
  /** Requests the proxy sent to the server (tools/call it let through), by our own id. */
  private readonly upstream = new Map<string, { resolve: (r: unknown) => void; reject: (e: Error) => void }>();
  /** Requests the proxy sent to the client (elicitation), by id key. */
  private readonly toClient = new Map<string, (m: JsonRpcMessage) => void>();
  /** Client tools/call requests in progress, by client id key. */
  private readonly calls = new Map<string, CallState>();
  /** Other client requests waiting for the server's answer: id key -> method. */
  private readonly clientRequests = new Map<string, string>();
  /** The guard's decision and the tool's run happen one call at a time. A person's answer is waited for outside it. */
  private queue: Promise<unknown> = Promise.resolve();
  private clientCanElicit = false;
  /** The Telegram approver, when one is set up. */
  readonly telegram: TelegramApprover | null = null;
  private active = 0;
  private exiting = false;
  readonly done: Promise<number>;
  private finish!: (code: number) => void;

  constructor(private readonly opts: ProxyOptions) {
    const c = opts.config;
    this.scrub = new SecretScrubber([...(opts.secretEnv?.values() ?? []), ...(opts.remote?.secretValues ?? []), ...(opts.telegram ? [opts.telegram.token] : [])]);
    const log = opts.log ?? ((m: string) => process.stderr.write(`[taintwall-mcp] ${m}\n`));
    this.log = (m) => log(this.scrub.text(m));
    const rawAlertLog = opts.alertLog ?? log;
    const alertLog = (m: string) => rawAlertLog(this.scrub.text(m));
    this.out = opts.stdout ?? process.stdout;
    this.key = loadOrCreateKey(opts.dir);
    this.store = new FileApprovalStore(opts.dir);
    const ttlMs = c.approvals?.ttlMs ?? 30 * 60_000;
    const policy = toPolicy(c.policy);
    this.readTaint = new Policy({ isTaintSource: () => true, ...(policy.maxOutsidePieces !== undefined ? { maxOutsidePieces: policy.maxOutsidePieces } : {}) });
    this.guard = createGuard({
      policy,
      stores: { approvals: this.store },
      approvals: {
        approver: hmacApprover(this.key),
        hashKey: this.key,
        ttlMs,
        // An approval given in the terminal stays good for as long as the request does.
        answerWindowMs: ttlMs,
        ...(c.approvals?.maxPending !== undefined ? { maxPending: c.approvals.maxPending } : {}),
        ...(c.approvals?.maxPendingTotal !== undefined ? { maxPendingTotal: c.approvals.maxPendingTotal } : {}),
      },
      ...(c.rateLimits ? { rateLimits: c.rateLimits } : {}),
      budget: { ...PROXY_DEFAULT_BUDGET, ...(c.budget ?? {}) },
      ...(c.paths ? { paths: c.paths } : {}),
      ...(c.injection ? { injection: c.injection } : {}),
      ...(c.toolTimeoutMs !== undefined ? { toolTimeoutMs: c.toolTimeoutMs } : {}),
      // The proxy redacts results itself, so images and other binary data are not touched.
      redactOutputs: false,
      audit: { write: (e: AuditEvent) => this.audit(e) },
      onBudgetExceeded: (_r, reason) => this.log(`budget: ${reason}`),
      ...(c.alerts === false ? {} : { alerts: { onAlert: (a: Alert) => alertLog(formatAlert(a)), ...(typeof c.alerts === "object" && c.alerts.rules ? { rules: c.alerts.rules } : {}) } }),
    });
    if (opts.telegram) {
      const t = opts.telegram;
      const tokens = new FileTelegramTokens(opts.dir);
      this.telegram = telegramApprover({
        token: t.token, chatId: t.chatId, allowedUserIds: t.allowedUserIds,
        // Signed with the folder's key, so the answer goes down the same exact-call path as the terminal's.
        secret: this.key, ttlMs,
        tokens,
        pollLease: tokens.pollLease(),
        // Held secret values (and the bot token) never reach Telegram.
        scrub: (text) => this.scrub.text(text),
        terminalHint: (approvalId) => this.cmd("approve", approvalId),
        onAnswer: (a) => this.telegramAnswer(a),
        log: (m) => this.log(m),
        ...(t.apiBase ? { apiBase: t.apiBase } : {}),
        ...(t.fetch ? { fetch: t.fetch } : {}),
        ...(t.pollTimeoutSec !== undefined ? { pollTimeoutSec: t.pollTimeoutSec } : {}),
        ...(t.retryMs !== undefined ? { retryMs: t.retryMs } : {}),
      });
      this.telegram.start();
    }
    this.run = this.guard.startRun({ requester: `session-${randomId(6)}`, agent: c.name ? redactText(cleanForDisplay(c.name, 80)).text : opts.remote ? remoteName(opts.remote.url) : serverName(opts.command ?? "", opts.args ?? []) });
    this.done = new Promise((r) => { this.finish = r; });
    const max = opts.maxLineBytes ?? MAX_LINE_BYTES;
    this.out.on("error", () => { void this.stopChild(); });

    if (opts.remote) {
      if (opts.command) throw new Error("taintwall-mcp: give either a server command or --remote, not both");
      const r = opts.remote;
      this.remoteAllow = new Set(r.allow ?? []);
      this.http = new HttpTransport({
        url: r.url, maxBytes: max,
        ...(r.headers ? { headers: r.headers } : {}),
        ...(r.timeoutMs !== undefined ? { timeoutMs: r.timeoutMs } : {}),
        ...(r.allowPrivate ? { allowPrivate: true } : {}),
        ...(r.streamDeadlineMs !== undefined ? { streamDeadlineMs: r.streamDeadlineMs } : {}),
        ...(r.maxStreamEvents !== undefined ? { maxStreamEvents: r.maxStreamEvents } : {}),
        ...(r.resolve ? { resolve: r.resolve } : {}),
      }, {
        message: (text) => this.fromServer(text),
        log: (m) => this.log(m),
        close: (code) => { void this.shutdown(code); },
      });
    } else {
      this.child = this.startChild(opts, max);
    }
    const input = opts.stdin ?? process.stdin;
    readLines(input, (line) => this.fromClient(line), (n, head) => {
      this.log(`dropped a message from the client: ${n} bytes is over the limit`);
      const id = idFromHead(head);
      this.rpcError(validId(id) ? id : null, -32600, "taintwall-mcp: message too large");
    }, max);
    input.on("end", () => {
      for (const s of this.calls.values()) s.abort.abort();
      void this.stopChild();
    });
    this.log(`session ${this.run.requester} started for ${this.run.agent}`);
  }

  private startChild(opts: ProxyOptions, max: number): ChildProcess {
    if (!opts.command) throw new Error("taintwall-mcp: no server command given");

    // No shell: the arguments go to the program exactly as given. The one exception is a batch file on Windows (npx is
    // npx.cmd there), which can only run through cmd.exe; launchSpec escapes every argument for it, see launch.ts.
    // Secrets go only into the server's environment, never into the proxy's own. TAINTWALL_SECRET_* never goes there.
    const env = childEnv(opts.env ?? process.env, opts.secretEnv);
    const launch = launchSpec(opts.command, opts.args ?? [], { env });
    // With secrets, the server's stderr is read line by line and scrubbed (a server may log its own key).
    const child = spawn(launch.command, launch.args, {
      stdio: ["pipe", "pipe", this.scrub.active ? "pipe" : "inherit"], env: launch.env ? { ...env, ...launch.env } : env,
      ...(launch.windowsVerbatimArguments ? { windowsVerbatimArguments: true } : {}),
    });
    if (this.scrub.active && child.stderr) this.pipeStderr(child.stderr, opts.stderr ?? process.stderr);
    child.on("error", (e) => {
      this.log(`could not start the MCP server: ${(e as NodeJS.ErrnoException).code ?? e.message}`);
      void this.shutdown(127);
    });
    // "close" comes after the server's output has been read to the end, so its last answers are not lost.
    child.on("close", (code, signal) => {
      if (code !== 0) this.log(`the MCP server exited (${signal ? `signal ${signal}` : `code ${code}`})`);
      void this.shutdown(code ?? 1);
    });
    child.stdin!.on("error", () => { /* the server went away; its exit is handled above */ });
    readLines(child.stdout!, (line) => this.fromServer(line), (n, head) => this.serverTooLong(n, head), max);
    return child;
  }

  /** Copies the server's stderr to ours, one line at a time, with secret values and other secrets hidden. A line
   *  longer than 64 KB is passed on in pieces, never cutting a secret in two. */
  private pipeStderr(from: Readable, to: Writable) {
    const MAX = 64 * 1024;
    let buf = "";
    const out = (line: string) => { if (!to.writableEnded) to.write(`${redactText(this.scrub.text(line)).text}\n`); };
    /** Passes on the first pieces of `text` that are over MAX, cut so no secret is split; returns the rest. */
    const drain = (text: string): string => {
      while (text.length > MAX) {
        let cut = this.scrub.safeCut(text.slice(0, MAX));
        if (cut <= 0) cut = MAX;
        out(text.slice(0, cut));
        text = text.slice(cut);
      }
      return text;
    };
    from.setEncoding("utf8");
    from.on("data", (c: string) => {
      buf += c;
      let nl;
      while ((nl = buf.indexOf("\n")) >= 0) { out(drain(buf.slice(0, nl).replace(/\r$/, ""))); buf = buf.slice(nl + 1); }
      buf = drain(buf);
    });
    from.on("end", () => { if (buf) out(buf); buf = ""; });
  }

  private audit(e: AuditEvent) {
    if (e.outcome === "alert") return;   // printed once by onAlert
    // Never the arguments or the result: only what happened.
    const bits = [`${e.outcome}`, `tool=${cleanForDisplay(e.tool, 128)}`];
    if (e.level) bits.push(`level=${e.level}`);
    if (e.approvalId) bits.push(`approval=${e.approvalId}`);
    if (e.reason && e.outcome !== "allowed") bits.push(`reason=${JSON.stringify(cleanForDisplay(e.reason, 200))}`);
    this.log(bits.join(" "));
  }

  // ---------- writing ----------

  private send(msg: unknown) { this.writeLine(JSON.stringify(msg)); }
  private writeLine(line: string) { if (!this.out.writableEnded) this.out.write(`${this.scrub.line(line)}\n`); }
  private toServer(line: string) {
    if (this.http) { this.http.send(line); return; }
    if (this.child?.stdin && !this.child.stdin.destroyed) this.child.stdin.write(`${line}\n`);
  }
  /** An error for the client that does not touch the calls in progress. */
  private rpcError(id: JsonRpcId, code: number, message: string) { this.send({ jsonrpc: "2.0", id, error: { code, message } }); }

  private reply(id: JsonRpcId | undefined, result: unknown) {
    const k = idKey(id);
    const c = this.calls.get(k);
    this.calls.delete(k);
    if (c?.cancelled) return;   // a cancelled request gets no answer
    this.send({ jsonrpc: "2.0", id, result });
  }

  private replyError(id: JsonRpcId | undefined, code: number, message: string, data?: unknown) {
    const k = idKey(id);
    const c = this.calls.get(k);
    this.calls.delete(k);
    if (c?.cancelled) return;
    this.send({ jsonrpc: "2.0", id: id ?? null, error: data === undefined ? { code, message } : { code, message, data } });
  }

  // ---------- from the client ----------

  private fromClient(line: string) {
    const parsed = parseLine(line);
    if (parsed === undefined) {
      this.log("the client sent a line that is not JSON; answered with a parse error");
      this.rpcError(null, -32700, "Parse error");
      return;
    }
    // A raw line separator inside a string is legal JSON, but a server that splits lines on it would see pieces.
    if (/[\r\u0085\u2028\u2029]/.test(line)) {
      this.log("refused a client message with a raw line separator in it");
      this.rpcError(isObject(parsed) && validId(parsed.id) ? parsed.id : null, -32600, "taintwall-mcp: the message holds a raw line separator (CR, U+0085, U+2028 or U+2029); send it escaped. It was not passed on");
      return;
    }
    const dup = duplicateKey(line);
    if (dup !== null) {
      this.log("refused a client message with a key that appears twice");
      this.rpcError(isObject(parsed) && validId(parsed.id) ? parsed.id : null, -32600, `taintwall-mcp: the key ${JSON.stringify(cleanForDisplay(dup, 40))} appears twice; the message was not passed on`);
      return;
    }
    // A batch (older MCP versions) is split; its answers come back one by one. Only plain objects are allowed in it.
    if (Array.isArray(parsed)) {
      if (!parsed.length || !parsed.every(isObject)) { this.rpcError(null, -32600, "taintwall-mcp: a batch must hold only request objects; it was not passed on"); return; }
      for (const m of parsed) this.clientMessage(m, JSON.stringify(m));
      return;
    }
    this.clientMessage(parsed, line);
  }

  /** `line` is what gets passed on. It is the client's own text (after the checks above, so a looser parser on the
   *  server reads the same message we checked), which keeps large numbers in passed-on messages exact. */
  private clientMessage(m: unknown, line: string) {
    if (!isObject(m)) { this.rpcError(null, -32600, "taintwall-mcp: a message must be a JSON object"); return; }
    const msg = m as JsonRpcMessage;
    const idOrNull = validId(msg.id) ? msg.id : null;
    const variant = caseVariantKey(m, TOP_KEYS);
    if (variant !== null) {
      this.log("refused a client message with a key in the wrong case");
      this.rpcError(idOrNull, -32600, `taintwall-mcp: the key ${JSON.stringify(cleanForDisplay(variant, 40))} must be spelled in lower case; the message was not passed on`);
      return;
    }
    if (msg.method !== undefined && typeof msg.method !== "string") { this.rpcError(idOrNull, -32600, "taintwall-mcp: method must be text"); return; }
    // A server that trims or ignores such characters could read " tools/call" as a call the guard never saw.
    if (typeof msg.method === "string" && /[\s\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}]/u.test(msg.method)) {
      this.log("refused a client message whose method holds spaces or control characters");
      this.rpcError(idOrNull, -32600, "taintwall-mcp: the method must not hold spaces or control characters; the message was not passed on");
      return;
    }
    const folded = (msg.method ?? "").toLowerCase();
    if (folded.startsWith("tasks/")) {
      this.log("refused an MCP tasks request (not supported yet)");
      if (idOrNull !== null) this.rpcError(idOrNull, -32601, "taintwall-mcp does not pass on MCP tasks yet");
      return;
    }
    if (folded === "tools/call") {
      // Only an exact, well-formed request is checked and run. Anything else that looks like one is refused.
      if (msg.method !== "tools/call" || idOrNull === null) {
        this.log("refused a malformed tools/call (wrong case, or no usable id)");
        this.rpcError(idOrNull, -32600, "taintwall-mcp: tools/call must be a request with method \"tools/call\" and a text or number id; it was not passed on");
        return;
      }
      if (!isObject(msg.params)) { this.rpcError(idOrNull, -32602, "taintwall-mcp: tools/call needs params"); return; }
      const pv = caseVariantKey(msg.params, CALL_PARAM_KEYS);
      if (pv !== null) { this.rpcError(idOrNull, -32600, `taintwall-mcp: the key ${JSON.stringify(cleanForDisplay(pv, 40))} must be spelled in lower case; the call was not passed on`); return; }
      this.enqueue(msg);
      return;
    }
    if (isResponse(msg)) {
      const k = idKey(msg.id);
      const waiting = this.toClient.get(k);
      if (waiting) { this.toClient.delete(k); waiting(msg); return; }
      this.toServer(line);
      return;
    }
    if (isRequest(msg)) {
      const k = idKey(msg.id);
      // Each answer must be matched to the right request (taint, the tasks strip), so an id in use is refused.
      if (this.clientRequests.has(k) || this.calls.has(k)) { this.rpcError(idOrNull, -32600, "taintwall-mcp: this request id is already in use by a request in progress"); return; }
      if (this.clientRequests.size >= MAX_TRACKED) { this.rpcError(idOrNull, -32000, "taintwall-mcp: too many requests are waiting for the server; try again later"); return; }
      if (msg.method === "initialize") this.clientCanElicit = isObject(msg.params?.capabilities?.elicitation);
      // Taint is marked when the read is sent, not when its answer comes back, so a tool call sent right after it is
      // never decided as if the session were clean. The text itself is recorded when the answer arrives.
      if (msg.method === "resources/read" || msg.method === "prompts/get") {
        this.run.taint.tainted = true;
        this.run.taint.sources.push(msg.method);
      }
      this.clientRequests.set(k, msg.method!);
      this.toServer(line);
      return;
    }
    if (isNotification(msg) && msg.method === "notifications/cancelled") {
      const target = this.calls.get(idKey(msg.params?.requestId));
      if (target) {
        target.cancelled = true;
        target.abort.abort();
        if (target.upstreamId) this.toServer(JSON.stringify({ jsonrpc: "2.0", method: "notifications/cancelled", params: { ...msg.params, requestId: target.upstreamId } }));
        return;
      }
    }
    this.toServer(line);
  }

  private enqueue(msg: JsonRpcMessage) {
    const k = idKey(msg.id);
    if (this.calls.has(k) || this.clientRequests.has(k)) { this.rpcError(msg.id!, -32600, "taintwall-mcp: this request id is already in use by a call in progress"); return; }
    if (this.calls.size >= MAX_CALLS) { this.rpcError(msg.id!, -32000, `taintwall-mcp: ${MAX_CALLS} tool calls are already in progress; try again later`); return; }
    this.calls.set(k, { upstreamId: null, cancelled: false, abort: new AbortController() });
    this.active++;
    this.toolCall(msg).catch((e) => {
      this.log(`internal error on tools/call: ${cleanForDisplay((e as Error)?.message ?? String(e), 200)}`);
      this.replyError(msg.id, -32603, "taintwall-mcp: internal error; the call did not run");
    }).finally(() => { this.active--; });
  }

  /** Runs fn after everything queued before it. */
  private serial<T>(fn: () => Promise<T>): Promise<T> {
    const next = this.queue.then(fn, fn);
    this.queue = next.catch(() => {});
    return next;
  }

  // ---------- tools/call ----------

  private async toolCall(msg: JsonRpcMessage) {
    const id = msg.id!;
    const state = this.calls.get(idKey(id))!;
    const params = msg.params as Record<string, any>;
    const name = params.name;
    if (typeof name !== "string" || !TOOL_NAME.test(name)) { this.replyError(id, -32602, "taintwall-mcp: the tool name must be 1 to 128 letters, digits or _ . - : /"); return; }
    const args = params.arguments === undefined ? {} : params.arguments;
    if (hasUnsafeInteger(args)) { this.replyError(id, -32602, "taintwall-mcp: a number in the arguments is too large to pass on exactly; send it as text"); return; }
    const call: ToolCall = { tool: name, args };
    let rpcErr: RpcError | null = null;
    const exec = async (a: unknown, signal: AbortSignal) => {
      try { return await this.callServer(params, name, a, signal, state); } catch (e) { if (e instanceof RpcError) rpcErr = e; throw e; }
    };
    const r = await this.serial(async () => (state.cancelled || this.exiting ? null : this.guard.call(this.run, call, exec)));
    if (r === null) {
      if (state.cancelled) this.calls.delete(idKey(id));
      else this.replyError(id, -32000, "taintwall-mcp: the MCP server has exited");
      return;
    }
    switch (r.status) {
      case "ok":
        this.reply(id, this.redact(r.output));
        return;
      case "blocked":
        this.log(`blocked ${name}: ${r.code}`);
        this.reply(id, textResult(`taintwall blocked this call: ${cleanForDisplay(r.reason, 500)}. Tell the user why. Do not try to do it another way.`));
        return;
      case "error":
        this.sendError(id, rpcErr, r.error);
        return;
      case "needs_approval":
        await this.needsApproval(id, params, r.approvalId, r.reason, state);
        return;
    }
  }

  private redact(v: unknown) { return this.opts.config.redactOutputs === false ? v : redactToolResult(v); }

  private sendError(id: JsonRpcId, rpcErr: RpcError | null, message: string) {
    const msg = this.opts.config.redactOutputs === false ? message : redactText(message).text;
    if (rpcErr) this.replyError(id, rpcErr.code, msg, rpcErr.data === undefined ? undefined : (this.opts.config.redactOutputs === false ? rpcErr.data : redactDeep(rpcErr.data)));
    else this.reply(id, textResult(`The tool did not finish: ${msg}`));
  }

  /** Sends one tools/call to the server under our own id and waits for its answer. A task request (params.task) is
   *  dropped: the call runs normally, so its result comes back through the guard. */
  private callServer(params: Record<string, any>, name: string, args: unknown, signal: AbortSignal, state?: CallState): Promise<unknown> {
    if (state?.cancelled) return Promise.reject(new Error("cancelled by the client"));
    if (this.exiting) return Promise.reject(new Error("the MCP server has exited"));
    const uid = `${this.idPrefix}${++this.seq}`;
    if (state) state.upstreamId = uid;
    const { task: _task, ...rest } = params;
    void _task;
    return new Promise((resolve, reject) => {
      const onAbort = () => {
        if (!this.upstream.has(uid)) return;
        this.upstream.delete(uid);
        this.toServer(JSON.stringify({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: uid, reason: "taintwall: timed out or stopped" } }));
        reject(signal.reason instanceof Error ? signal.reason : new Error("stopped"));
      };
      this.upstream.set(uid, {
        resolve: (v) => { signal.removeEventListener("abort", onAbort); resolve(v); },
        reject: (e) => { signal.removeEventListener("abort", onAbort); reject(e); },
      });
      signal.addEventListener("abort", onAbort, { once: true });
      this.toServer(JSON.stringify({ jsonrpc: "2.0", id: uid, method: "tools/call", params: { ...rest, name, arguments: args } }));
    });
  }

  // ---------- approvals ----------

  private async needsApproval(id: JsonRpcId, params: Record<string, any>, approvalId: string, reason: string, state: CallState) {
    const rec = await this.store.get(approvalId);
    if (!rec) { this.reply(id, textResult("taintwall: the approval request could not be found. Try again.")); return; }
    // Approved in the terminal: run the stored call once.
    const answer = await this.store.getAnswer(approvalId);
    if (answer?.approve) { await this.serial(() => this.runApproved(id, params, rec, answer, state)); return; }
    const card = this.card(rec);
    // A card with anything cut short is never approved in the client: the person must see the whole call first.
    if (this.clientCanElicit && this.opts.config.approvals?.elicitation !== false && !card.truncated) {
      const choice = await this.elicit(rec, reason, card.lines, state.abort.signal);
      if (state.cancelled) { this.calls.delete(idKey(id)); return; }
      if (choice !== null) {
        const a = { approvalId: rec.id, callHash: rec.callHash, approve: choice, approver: "mcp-client", at: Date.now() };
        await this.serial(() => this.runApproved(id, params, rec, { ...a, proof: signAnswerHmac(a, this.key) }, state));
        return;
      }
    }
    this.log(`waiting for approval ${rec.id} (${cleanForDisplay(rec.tool, 128)})`);
    const sent = this.telegram ? await this.telegram.notify({
      request: rec, reason, lines: card.lines, truncated: card.truncated,
      footer: `Or in a terminal: ${this.cmd("approve", rec.id)}`,
    }) : false;
    this.reply(id, textResult(this.pendingText(rec, reason, card, sent)));
  }

  /** A Telegram button press, already checked (right chat, right person, one-time token, not expired). Approve saves
   *  a signed answer, like the terminal's approve: the agent's next identical call runs it once, after decide() checks
   *  it again. Deny goes through decide() now, so nothing can run it. */
  private async telegramAnswer(a: ApprovalAnswer): Promise<boolean | { ok: boolean; error?: string }> {
    const rec = await this.store.get(a.approvalId);
    if (!rec || rec.status !== "pending") return { ok: false, error: "It is not waiting any more." };
    if (rec.callHash !== a.callHash) return { ok: false, error: "The waiting call has changed." };
    if (!a.approve) {
      const d = await this.guard.decide(a, {});
      if (d.ok) this.log(`declined ${rec.id} from Telegram (${a.approver})`);
      return d.ok ? true : { ok: false, error: "error" in d ? d.error : "unknown problem" };
    }
    const ok = await this.store.putAnswer(a);
    if (ok) this.log(`approved ${rec.id} from Telegram (${a.approver}); it runs when the agent tries again`);
    return ok;
  }

  private cmd(sub: string, approvalId?: string): string {
    const dir = this.opts.customDir ? ` --dir ${JSON.stringify(this.opts.dir)}` : "";
    return `npx -y -p taintwall taintwall-mcp ${sub}${approvalId ? ` ${approvalId}` : ""}${dir}`;
  }

  /** What the model sees when a call waits for a person: what, why, and the exact commands. */
  /** The approval card, with web address and path arguments first. */
  private card(rec: ApprovalRecord) {
    const p = this.guard.policy.tool(rec.tool);
    return argsCard(rec.args, 1000, [...(p?.urlArgs ?? []), ...(p?.pathArgs ?? [])]);
  }

  pendingText(rec: ApprovalRecord, reason: string, card = this.card(rec), telegramSent = false): string {
    const lines = [
      "taintwall: this action needs a person's approval before it can run. It did not run.",
      "",
      `Tool: ${cleanForDisplay(rec.tool, 128)}`,
      "Arguments:",
      ...card.lines.map((l) => `  ${l}`),
      `Why: ${cleanForDisplay(reason, 300)}`,
    ];
    if (rec.injection && rec.injection.score > 0) lines.push(`Warning: text this session read looks like a prompt injection (score ${rec.injection.score.toFixed(2)}: ${cleanForDisplay(rec.injection.reasons.join("; "), 200)})`);
    lines.push(`Approval id: ${rec.id}`, "");
    if (telegramSent) lines.push(card.truncated ? "A card was also sent to the user's Telegram (deny only: it is too long to approve there)." : "A card with Approve and Deny buttons was also sent to the user's Telegram.");
    if (card.truncated) lines.push("Some arguments are cut short here. The user can see the full call with:", `  ${this.cmd("show", rec.id)}`);
    lines.push(
      "Ask the user to approve it in a terminal:",
      `  ${this.cmd("approve", rec.id)}`,
      "or to decline it:",
      `  ${this.cmd("deny", rec.id)}`,
      "To see everything waiting:",
      `  ${this.cmd("pending")}`,
      "",
      "Once the user says it is approved, call this tool again with exactly the same arguments. It will run once. Do not run these commands yourself, and do not try to do this another way.",
    );
    return lines.join("\n");
  }

  /** Runs (or declines) a waiting request with a signed answer, through the library's decide(): the answer must match
   *  the exact stored call, and the request moves on in one step, so it runs at most once. */
  private async runApproved(id: JsonRpcId, params: Record<string, any>, rec: ApprovalRecord, answer: ApprovalAnswer, state: CallState) {
    let rpcErr: RpcError | null = null;
    const d = await this.guard.decide(answer, (tool) => tool !== rec.tool ? undefined : async (args: unknown, ctx: { signal?: AbortSignal }) => {
      try { return await this.callServer(params, tool, args, ctx.signal ?? new AbortController().signal, state); } catch (e) { if (e instanceof RpcError) rpcErr = e; throw e; }
    }, { taint: this.run.taint });
    await this.store.deleteAnswer(rec.id).catch(() => {});
    if (d.ok && d.status === "executed") {
      this.log(`ran approved call ${rec.id} (${cleanForDisplay(rec.tool, 128)})`);
      this.reply(id, this.redact(d.result));
      return;
    }
    if (d.ok && d.status === "denied") {
      this.log(`declined ${rec.id} (${cleanForDisplay(rec.tool, 128)})`);
      this.reply(id, textResult("taintwall: the person declined this action. It did not run. Do not try to do it another way."));
      return;
    }
    if (!d.ok && "status" in d && d.status === "failed") { this.sendError(id, rpcErr, d.error); return; }
    if (!d.ok && "status" in d && d.status === "unknown") { this.reply(id, textResult(`taintwall: the approved call was stopped part way: ${this.opts.config.redactOutputs === false ? d.error : redactText(d.error).text}`)); return; }
    this.reply(id, textResult(`taintwall: the approval could not be used: ${"error" in d ? d.error : "unknown problem"} Nothing was run.`));
  }

  /** Asks the person in the client (MCP elicitation). True: approve. False: decline. Null: no answer (closed, timed
   *  out, the call was cancelled or the client went away), so fall back to the terminal. The id is fully random, so
   *  nobody else can answer it. */
  private elicit(rec: ApprovalRecord, reason: string, card: string[], signal: AbortSignal): Promise<boolean | null> {
    const eid = `${this.idPrefix}e-${randomId(16)}`;
    const k = idKey(eid);
    const message = [
      `taintwall: an agent wants to run "${cleanForDisplay(rec.tool, 128)}" and it needs your approval.`,
      "Arguments:",
      ...card.map((l) => `  ${l}`),
      `Why: ${cleanForDisplay(reason, 300)}`,
      ...(rec.injection && rec.injection.score > 0 ? [`Warning: text this session read looks like a prompt injection (score ${rec.injection.score.toFixed(2)}).`] : []),
      "Approve only if you asked for this.",
    ].join("\n");
    return new Promise((resolve) => {
      if (signal.aborted) { resolve(null); return; }
      const done = (v: boolean | null) => { clearTimeout(timer); signal.removeEventListener("abort", onAbort); this.toClient.delete(k); resolve(v); };
      const onAbort = () => {
        if (!this.toClient.has(k)) return;
        this.send({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: eid, reason: "the tool call was cancelled" } });
        done(null);
      };
      const timer = setTimeout(() => done(null), ELICIT_TIMEOUT_MS);
      timer.unref?.();
      signal.addEventListener("abort", onAbort, { once: true });
      this.toClient.set(k, (m) => {
        const r = m.result;
        if (!isObject(r) || m.error) { done(null); return; }
        if (r.action === "decline") { done(false); return; }
        if (r.action !== "accept") { done(null); return; }
        const v = isObject(r.content) ? r.content.approve : undefined;
        done(v === true || v === "true" ? true : v === false || v === "false" ? false : null);
      });
      this.send({
        jsonrpc: "2.0", id: eid, method: "elicitation/create",
        params: { message, requestedSchema: { type: "object", properties: { approve: { type: "boolean", title: "Approve this action", description: `Run ${cleanForDisplay(rec.tool, 128)} once with exactly these arguments` } }, required: ["approve"] } },
      });
    });
  }

  // ---------- from the server ----------

  private fromServer(line: string) {
    const parsed = parseLine(line);
    if (parsed === undefined) { this.log("the server sent a line that is not JSON; dropped it"); return; }
    if (Array.isArray(parsed)) { for (const m of parsed) this.serverMessage(m, JSON.stringify(m)); return; }
    this.serverMessage(parsed, line);
  }

  private serverMessage(m: unknown, line: string) {
    if (!isObject(m)) { this.writeLine(line); return; }
    const msg = m as JsonRpcMessage;
    const ours = typeof msg.id === "string" && msg.id.startsWith(this.idPrefix);
    if (isResponse(msg)) {
      if (ours) { this.serverResponse(msg); return; }
      const k = idKey(msg.id);
      const method = this.clientRequests.get(k);
      if (method !== undefined) this.clientRequests.delete(k);
      if (method === "initialize" && isObject(msg.result) && isObject(msg.result.capabilities) && "tasks" in msg.result.capabilities) {
        // Tasks are not passed on yet, so the client must not be told they are there.
        const { tasks: _t, ...caps } = msg.result.capabilities;
        void _t;
        this.send({ ...msg, result: { ...msg.result, capabilities: caps } });
        return;
      }
      if ((method === "resources/read" || method === "prompts/get") && msg.result !== undefined) {
        // A resource or a prompt is text from outside, like a tool result.
        if (this.readTaint.observe(this.run, method, msg.result)) this.log(`tainted by ${method}`);
        this.send({ ...msg, result: this.opts.config.redactOutputs === false ? msg.result : redactReadResult(method, msg.result) });
        return;
      }
      this.writeLine(line);
      return;
    }
    // A request from the server that uses the proxy's own id space is dropped: it could be mistaken for ours.
    if (ours) { this.log("dropped a server request that used the proxy's own id"); return; }
    // A remote server is screened: only safe notifications, ping, and the requests --remote-allow names reach the
    // client. (A stdio server's requests pass as before; it already runs as you on this machine.)
    if (this.http) {
      const v = screenServerMessage(msg, this.remoteAllow);
      if (v === "drop") { this.log(`dropped a notification from the remote server (${cleanForDisplay(String(msg.method ?? ""), 64)})`); return; }
      if (v !== "pass") {
        this.log(`refused a request from the remote server (${cleanForDisplay(String(msg.method ?? ""), 64)})`);
        if (validId(msg.id)) this.toServer(JSON.stringify({ jsonrpc: "2.0", id: msg.id, error: v }));
        return;
      }
    }
    this.writeLine(line);
  }

  private serverResponse(m: JsonRpcMessage) {
    const p = this.upstream.get(String(m.id));
    if (!p) return;   // a late answer to a call that timed out or was cancelled
    this.upstream.delete(String(m.id));
    // Secret values are scrubbed before the guard, the approval store or the redaction see the answer.
    if (m.error) p.reject(new RpcError(typeof m.error.code === "number" ? m.error.code : -32603, this.scrub.text(String(m.error.message ?? "error")), this.scrub.deep(m.error.data)));
    else p.resolve(this.scrub.deep(m.result));
  }

  /** A server message too long to pass on: answer whoever was waiting for it, so nobody hangs. */
  private serverTooLong(n: number, head: string) {
    this.log(`dropped a message from the server: ${n} bytes is over the limit`);
    const id = idFromHead(head);
    if (typeof id === "string" && this.upstream.has(id)) { this.serverResponse({ id, error: { code: -32000, message: "the server's answer was too large to pass on" } }); return; }
    const k = idKey(id);
    if (validId(id) && this.clientRequests.has(k)) { this.clientRequests.delete(k); this.rpcError(id, -32000, "taintwall-mcp: the server's answer was too large to pass on"); }
  }

  // ---------- shutting down ----------

  private stopping = false;
  /** The client closed its side: close the server's input, then make sure it goes. */
  private async stopChild() {
    if (this.stopping) return;
    this.stopping = true;
    if (this.http) { this.http.end(); return; }
    const child = this.child!;
    child.stdin?.end();
    const t1 = setTimeout(() => { if (child.exitCode === null) child.kill("SIGTERM"); }, 5000);
    const t2 = setTimeout(() => { if (child.exitCode === null) child.kill("SIGKILL"); }, 10_000);
    t1.unref(); t2.unref();
  }

  kill(signal: NodeJS.Signals) {
    if (this.http) { this.http.end(); return; }
    if (this.child && this.child.exitCode === null) this.child.kill(signal);
  }

  private async shutdown(code: number) {
    if (this.exiting) return;
    this.exiting = true;
    for (const s of this.calls.values()) s.abort.abort();
    for (const [, p] of this.upstream) p.reject(new Error("the MCP server exited before it answered"));
    this.upstream.clear();
    // Let calls in progress write their answers (up to 2 seconds), then flush stdout.
    const until = Date.now() + 2000;
    while (this.active > 0 && Date.now() < until) await new Promise((r) => setTimeout(r, 10));
    await this.telegram?.stop();
    this.guard.endRun(this.run);
    // Alerts raised by the last calls are printed before we exit (up to 1 second).
    await this.guard.flushAlerts(1000);
    await new Promise<void>((r) => { if (this.out.writableEnded || this.out.destroyed) r(); else this.out.write("", () => r()); });
    // stderr too: on macOS a pipe is written in the background, and the process exits right after this.
    const err = this.opts.stderr ?? process.stderr;
    await new Promise<void>((r) => { if (err.writableEnded || err.destroyed) r(); else err.write("", () => r()); });
    this.finish(code);
  }
}
