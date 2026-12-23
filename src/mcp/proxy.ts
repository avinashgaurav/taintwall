// The MCP proxy: sits between an MCP client (Claude Desktop, Claude Code, Cursor) and one MCP server that speaks
// stdio. Every message passes through unchanged, except tools/call: each one goes through the guard first, and its
// result is recorded (taint) and redacted on the way back.
//
//   client  <-- stdin/stdout -->  taintwall-mcp  <-- child stdin/stdout -->  MCP server
//
// One proxy process is one session, and one session is one run: taint read in one call gates every later call until
// the client restarts the server.
import { spawn, type ChildProcess } from "node:child_process";
import { basename, isAbsolute } from "node:path";
import type { Readable, Writable } from "node:stream";
import { hmacApprover, signAnswerHmac, type ApprovalAnswer } from "../approvals.js";
import { createGuard, type Guard } from "../guard.js";
import { redactDeep, redactText, MAX_REDACT_LEN } from "../redact.js";
import { FileApprovalStore, loadOrCreateKey } from "../stores/file.js";
import type { ApprovalRecord } from "../stores/types.js";
import type { AuditEvent, Run, ToolCall } from "../types.js";
import { randomId } from "../util.js";
import { PROXY_DEFAULT_BUDGET, toPolicy, type ProxyConfig } from "./config.js";
import { idKey, isObject, isNotification, isRequest, isResponse, parseLine, readLines, type JsonRpcId, type JsonRpcMessage } from "./jsonrpc.js";

export interface ProxyOptions {
  config: ProxyConfig;
  /** Folder for approvals and the key (already resolved). */
  dir: string;
  /** True when dir is not the default, so the approve commands we print carry --dir. */
  customDir?: boolean;
  command: string;
  args: string[];
  stdin?: Readable;
  stdout?: Writable;
  log?: (msg: string) => void;
  env?: NodeJS.ProcessEnv;
}

/** A JSON-RPC error from the MCP server, kept so the client sees the server's own code. */
class RpcError extends Error {
  constructor(readonly code: number, message: string, readonly data?: unknown) { super(message); }
}

const ELICIT_TIMEOUT_MS = 10 * 60_000;
const SUMMARY_SHOWN = 300;

/** Removes control characters (terminal escapes) and cuts the text. */
export function cleanForDisplay(text: string, max = SUMMARY_SHOWN): string {
  // eslint-disable-next-line no-control-regex
  // Newlines too: a value must not be able to draw a fake line ("Approval id: ...") on the card.
  const s = String(text ?? "").replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g, " ");
  return s.length <= max ? s : `${s.slice(0, max)} [+${s.length - max} more characters]`;
}

/** Redacts a long text in pieces cut at line ends, so nothing is cut off (redactText alone stops at 100,000). */
function redactLong(s: string): string {
  if (s.length <= MAX_REDACT_LEN) return redactText(s).text;
  const out: string[] = [];
  let i = 0;
  const piece = MAX_REDACT_LEN - 10_000;
  while (i < s.length) {
    let end = Math.min(s.length, i + piece);
    if (end < s.length) { const nl = s.lastIndexOf("\n", end); if (nl > i + piece / 2) end = nl + 1; }
    out.push(redactText(s.slice(i, end)).text);
    i = end;
  }
  return out.join("");
}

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
  if (!isObject(item)) return redactDeep(item);
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(item)) {
    if (k === "type" || k === "data" || k === "blob" || k === "uri" || k === "mimeType" || k === "_meta" || k === "annotations") out[k] = v;
    else if (k === "text" && typeof v === "string") out[k] = redactLong(v);
    else if (k === "resource" && isObject(v)) out[k] = redactContent(v);
    else out[k] = redactDeep(v);
  }
  return out;
}

const textResult = (text: string, isError = true) => ({ content: [{ type: "text", text }], isError });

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
  private readonly child: ChildProcess;
  private readonly out: Writable;
  private readonly log: (msg: string) => void;
  private seq = 0;
  /** Prefix of every id the proxy itself sends (to the server or the client). Random per session, so it never
   *  matches an id the client or the server chose. */
  private readonly idPrefix = `taintwall-${randomId(6).replace(/[^A-Za-z0-9]/g, "x")}-`;
  /** Requests the proxy sent to the server (tools/call it let through), by our own id. */
  private readonly upstream = new Map<string, { resolve: (r: unknown) => void; reject: (e: Error) => void }>();
  /** Requests the proxy sent to the client (elicitation), by our own id. */
  private readonly toClient = new Map<string, (m: JsonRpcMessage) => void>();
  /** Client tools/call requests in progress: client id -> our upstream id once sent, and whether it was cancelled. */
  private readonly calls = new Map<string, { upstreamId: string | null; cancelled: boolean }>();
  private queue: Promise<void> = Promise.resolve();
  private clientCanElicit = false;
  private active = 0;
  private exiting = false;
  readonly done: Promise<number>;
  private finish!: (code: number) => void;

  constructor(private readonly opts: ProxyOptions) {
    const c = opts.config;
    this.log = opts.log ?? ((m) => process.stderr.write(`[taintwall-mcp] ${m}\n`));
    this.out = opts.stdout ?? process.stdout;
    this.key = loadOrCreateKey(opts.dir);
    this.store = new FileApprovalStore(opts.dir);
    const ttlMs = c.approvals?.ttlMs ?? 30 * 60_000;
    this.guard = createGuard({
      policy: toPolicy(c.policy),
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
    });
    this.run = this.guard.startRun({ requester: `session-${randomId(6)}`, agent: c.name ? redactText(c.name).text.slice(0, 80) : serverName(opts.command, opts.args) });
    this.done = new Promise((r) => { this.finish = r; });

    this.child = spawn(opts.command, opts.args, { stdio: ["pipe", "pipe", "inherit"], env: opts.env ?? process.env, shell: process.platform === "win32" });
    this.child.on("error", (e) => {
      this.log(`could not start the MCP server: ${(e as NodeJS.ErrnoException).code ?? e.message}`);
      void this.shutdown(127);
    });
    // "close" comes after the server's output has been read to the end, so its last answers are not lost.
    this.child.on("close", (code, signal) => {
      if (code !== 0) this.log(`the MCP server exited (${signal ? `signal ${signal}` : `code ${code}`})`);
      void this.shutdown(code ?? 1);
    });
    this.child.stdin!.on("error", () => { /* the server went away; its exit is handled above */ });
    this.out.on("error", () => { void this.stopChild(); });
    readLines(this.child.stdout!, (line) => this.fromServer(line), (n) => this.log(`dropped a message from the server: ${n} bytes is over the limit`));
    const input = opts.stdin ?? process.stdin;
    readLines(input, (line) => this.fromClient(line), (n) => {
      this.log(`dropped a message from the client: ${n} bytes is over the limit`);
      this.send({ jsonrpc: "2.0", id: null, error: { code: -32600, message: "taintwall-mcp: message too large" } });
    });
    input.on("end", () => { void this.stopChild(); });
    this.log(`session ${this.run.requester} started for ${this.run.agent}`);
  }

  private audit(e: AuditEvent) {
    // Never the arguments or the result: only what happened.
    const bits = [`${e.outcome}`, `tool=${e.tool}`];
    if (e.level) bits.push(`level=${e.level}`);
    if (e.approvalId) bits.push(`approval=${e.approvalId}`);
    if (e.reason && e.outcome !== "allowed") bits.push(`reason=${JSON.stringify(e.reason.slice(0, 200))}`);
    this.log(bits.join(" "));
  }

  // ---------- writing ----------

  private send(msg: unknown) { this.writeLine(JSON.stringify(msg)); }
  private writeLine(line: string) { if (!this.out.writableEnded) this.out.write(`${line}\n`); }
  private toServer(line: string) { if (this.child.stdin && !this.child.stdin.destroyed) this.child.stdin.write(`${line}\n`); }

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
      this.send({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
      return;
    }
    // A batch (older MCP versions) is split; its answers come back one by one.
    if (Array.isArray(parsed)) {
      if (!parsed.some((m) => isObject(m) && m.method === "tools/call") && !parsed.some((m) => isObject(m) && this.toClient.has(idKey(m.id)))) { this.toServer(line); return; }
      for (const m of parsed) this.clientMessage(m, JSON.stringify(m));
      return;
    }
    this.clientMessage(parsed, line);
  }

  private clientMessage(m: unknown, line: string) {
    if (!isObject(m)) { this.toServer(line); return; }
    const msg = m as JsonRpcMessage;
    if (isResponse(msg)) {
      const k = idKey(msg.id);
      const waiting = this.toClient.get(k);
      if (waiting) { this.toClient.delete(k); waiting(msg); return; }
      this.toServer(line);
      return;
    }
    if (isRequest(msg) && msg.method === "initialize") {
      this.clientCanElicit = isObject(msg.params?.capabilities?.elicitation);
      this.toServer(line);
      return;
    }
    if (isRequest(msg) && msg.method === "tools/call") { this.enqueue(msg); return; }
    if (isNotification(msg) && msg.method === "notifications/cancelled") {
      const target = this.calls.get(idKey(msg.params?.requestId));
      if (target) {
        target.cancelled = true;
        if (target.upstreamId) this.send2server({ jsonrpc: "2.0", method: "notifications/cancelled", params: { ...msg.params, requestId: target.upstreamId } });
        return;
      }
    }
    this.toServer(line);
  }

  private send2server(msg: unknown) { this.toServer(JSON.stringify(msg)); }

  /** tools/call requests are handled one at a time, approvals included, so a call is never checked before an
   *  earlier call's result has tainted the session. */
  private enqueue(msg: JsonRpcMessage) {
    const k = idKey(msg.id);
    this.calls.set(k, { upstreamId: null, cancelled: false });
    this.active++;
    this.queue = this.queue.then(() => this.toolCall(msg)).catch((e) => {
      this.log(`internal error on tools/call: ${(e as Error)?.message ?? e}`);
      this.replyError(msg.id, -32603, "taintwall-mcp: internal error; the call did not run");
    }).finally(() => { this.active--; });
  }

  // ---------- tools/call ----------

  private async toolCall(msg: JsonRpcMessage) {
    const id = msg.id!;
    const state = this.calls.get(idKey(id));
    if (!state || state.cancelled) { this.calls.delete(idKey(id)); return; }
    if (this.exiting) { this.replyError(id, -32000, "taintwall-mcp: the MCP server has exited"); return; }
    const params = isObject(msg.params) ? msg.params : {};
    const name = params.name;
    if (typeof name !== "string" || !name) { this.replyError(id, -32602, "tools/call needs a tool name"); return; }
    const args = params.arguments === undefined ? {} : params.arguments;
    const call: ToolCall = { tool: name, args };
    let rpcErr: RpcError | null = null;
    const exec = async (a: unknown, signal: AbortSignal) => {
      try { return await this.callServer(params, name, a, signal, state); } catch (e) { if (e instanceof RpcError) rpcErr = e; throw e; }
    };
    const r = await this.guard.call(this.run, call, exec);
    switch (r.status) {
      case "ok":
        this.reply(id, this.redact(r.output));
        return;
      case "blocked":
        this.log(`blocked ${name}: ${r.code}`);
        this.reply(id, textResult(`taintwall blocked this call: ${r.reason}. Tell the user why. Do not try to do it another way.`));
        return;
      case "error":
        this.sendError(id, rpcErr, r.error);
        return;
      case "needs_approval":
        await this.needsApproval(id, params, r.approvalId, r.reason);
        return;
    }
  }

  private redact(v: unknown) { return this.opts.config.redactOutputs === false ? v : redactToolResult(v); }

  private sendError(id: JsonRpcId, rpcErr: RpcError | null, message: string) {
    const msg = this.opts.config.redactOutputs === false ? message : redactText(message).text;
    if (rpcErr) this.replyError(id, rpcErr.code, msg, rpcErr.data === undefined ? undefined : (this.opts.config.redactOutputs === false ? rpcErr.data : redactDeep(rpcErr.data)));
    else this.reply(id, textResult(`The tool did not finish: ${msg}`));
  }

  /** Sends one tools/call to the server under our own id and waits for its answer. */
  private callServer(params: Record<string, any>, name: string, args: unknown, signal: AbortSignal, state?: { upstreamId: string | null; cancelled: boolean }): Promise<unknown> {
    if (state?.cancelled) return Promise.reject(new Error("cancelled by the client"));
    if (this.exiting) return Promise.reject(new Error("the MCP server has exited"));
    const uid = `${this.idPrefix}${++this.seq}`;
    if (state) state.upstreamId = uid;
    return new Promise((resolve, reject) => {
      const onAbort = () => {
        if (!this.upstream.has(uid)) return;
        this.upstream.delete(uid);
        this.send2server({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: uid, reason: "taintwall: timed out or stopped" } });
        reject(signal.reason instanceof Error ? signal.reason : new Error("stopped"));
      };
      this.upstream.set(uid, {
        resolve: (v) => { signal.removeEventListener("abort", onAbort); resolve(v); },
        reject: (e) => { signal.removeEventListener("abort", onAbort); reject(e); },
      });
      signal.addEventListener("abort", onAbort, { once: true });
      this.send2server({ jsonrpc: "2.0", id: uid, method: "tools/call", params: { ...params, name, arguments: args } });
    });
  }

  // ---------- approvals ----------

  private async needsApproval(id: JsonRpcId, params: Record<string, any>, approvalId: string, reason: string) {
    const rec = await this.store.get(approvalId);
    if (!rec) { this.reply(id, textResult("taintwall: the approval request could not be found. Try again.")); return; }
    // Approved in the terminal: run the stored call once.
    const answer = await this.store.getAnswer(approvalId);
    if (answer?.approve) { await this.runApproved(id, params, rec, answer); return; }
    if (this.clientCanElicit && this.opts.config.approvals?.elicitation !== false) {
      const choice = await this.elicit(rec, reason);
      if (choice !== null) {
        const a = { approvalId: rec.id, callHash: rec.callHash, approve: choice, approver: "mcp-client", at: Date.now() };
        await this.runApproved(id, params, rec, { ...a, proof: signAnswerHmac(a, this.key) });
        return;
      }
    }
    this.log(`waiting for approval ${rec.id} (${rec.tool})`);
    this.reply(id, textResult(this.pendingText(rec, reason)));
  }

  private cmd(sub: string, approvalId?: string): string {
    const dir = this.opts.customDir ? ` --dir ${JSON.stringify(this.opts.dir)}` : "";
    return `npx taintwall-mcp ${sub}${approvalId ? ` ${approvalId}` : ""}${dir}`;
  }

  /** What the model sees when a call waits for a person: what, why, and the exact commands. */
  pendingText(rec: ApprovalRecord, reason: string): string {
    const lines = [
      "taintwall: this action needs a person's approval before it can run. It did not run.",
      "",
      `Tool: ${rec.tool}`,
      `Arguments: ${cleanForDisplay(rec.summary.startsWith(`${rec.tool} `) ? rec.summary.slice(rec.tool.length + 1) : rec.summary)}`,
      `Why: ${reason}`,
    ];
    if (rec.injection && rec.injection.score > 0) lines.push(`Warning: text this session read looks like a prompt injection (score ${rec.injection.score.toFixed(2)}: ${cleanForDisplay(rec.injection.reasons.join("; "), 200)})`);
    lines.push(
      `Approval id: ${rec.id}`,
      "",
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
  private async runApproved(id: JsonRpcId, params: Record<string, any>, rec: ApprovalRecord, answer: ApprovalAnswer) {
    let rpcErr: RpcError | null = null;
    const state = this.calls.get(idKey(id));
    const d = await this.guard.decide(answer, (tool) => tool !== rec.tool ? undefined : async (args: unknown, ctx: { signal?: AbortSignal }) => {
      try { return await this.callServer(params, tool, args, ctx.signal ?? new AbortController().signal, state); } catch (e) { if (e instanceof RpcError) rpcErr = e; throw e; }
    }, { taint: this.run.taint });
    await this.store.deleteAnswer(rec.id).catch(() => {});
    if (d.ok && d.status === "executed") {
      this.log(`ran approved call ${rec.id} (${rec.tool})`);
      this.reply(id, this.redact(d.result));
      return;
    }
    if (d.ok && d.status === "denied") {
      this.log(`declined ${rec.id} (${rec.tool})`);
      this.reply(id, textResult("taintwall: the person declined this action. It did not run. Do not try to do it another way."));
      return;
    }
    if (!d.ok && "status" in d && d.status === "failed") { this.sendError(id, rpcErr, d.error); return; }
    if (!d.ok && "status" in d && d.status === "unknown") { this.reply(id, textResult(`taintwall: the approved call was stopped part way: ${this.opts.config.redactOutputs === false ? d.error : redactText(d.error).text}`)); return; }
    this.reply(id, textResult(`taintwall: the approval could not be used: ${"error" in d ? d.error : "unknown problem"} Nothing was run.`));
  }

  /** Asks the person in the client (MCP elicitation). True: approve. False: decline. Null: no answer, so fall back
   *  to the terminal. */
  private elicit(rec: ApprovalRecord, reason: string): Promise<boolean | null> {
    const eid = `${this.idPrefix}elicit-${++this.seq}`;
    const message = [
      `taintwall: an agent wants to run "${rec.tool}" and it needs your approval.`,
      `Arguments: ${cleanForDisplay(rec.summary, 1000)}`,
      `Why: ${reason}`,
      ...(rec.injection && rec.injection.score > 0 ? [`Warning: text this session read looks like a prompt injection (score ${rec.injection.score.toFixed(2)}).`] : []),
      "Approve only if you asked for this.",
    ].join("\n");
    return new Promise((resolve) => {
      const timer = setTimeout(() => { this.toClient.delete(idKey(eid)); resolve(null); }, ELICIT_TIMEOUT_MS);
      timer.unref?.();
      this.toClient.set(idKey(eid), (m) => {
        clearTimeout(timer);
        const r = m.result;
        if (!isObject(r) || m.error) { resolve(null); return; }
        if (r.action === "decline") { resolve(false); return; }
        if (r.action !== "accept") { resolve(null); return; }
        const v = isObject(r.content) ? r.content.approve : undefined;
        resolve(v === true || v === "true" ? true : v === false || v === "false" ? false : null);
      });
      this.send({
        jsonrpc: "2.0", id: eid, method: "elicitation/create",
        params: { message, requestedSchema: { type: "object", properties: { approve: { type: "boolean", title: "Approve this action", description: `Run ${rec.tool} once with exactly these arguments` } }, required: ["approve"] } },
      });
    });
  }

  // ---------- from the server ----------

  private fromServer(line: string) {
    const parsed = parseLine(line);
    if (parsed === undefined) { this.log("the server sent a line that is not JSON; dropped it"); return; }
    const ours = (m: unknown) => isObject(m) && isResponse(m as JsonRpcMessage) && typeof m.id === "string" && m.id.startsWith(this.idPrefix);
    if (Array.isArray(parsed)) {
      if (!parsed.some(ours)) { this.writeLine(line); return; }
      for (const m of parsed) if (ours(m)) this.serverResponse(m as JsonRpcMessage);
      const rest = parsed.filter((m) => !ours(m));
      if (rest.length) this.send(rest);
      return;
    }
    if (ours(parsed)) { this.serverResponse(parsed as JsonRpcMessage); return; }
    this.writeLine(line);
  }

  private serverResponse(m: JsonRpcMessage) {
    const p = this.upstream.get(String(m.id));
    if (!p) return;   // a late answer to a call that timed out or was cancelled
    this.upstream.delete(String(m.id));
    if (m.error) p.reject(new RpcError(typeof m.error.code === "number" ? m.error.code : -32603, String(m.error.message ?? "error"), m.error.data));
    else p.resolve(m.result);
  }

  // ---------- shutting down ----------

  private stopping = false;
  /** The client closed its side: close the server's input, then make sure it goes. */
  private async stopChild() {
    if (this.stopping) return;
    this.stopping = true;
    this.child.stdin?.end();
    const t1 = setTimeout(() => { if (this.child.exitCode === null) this.child.kill("SIGTERM"); }, 5000);
    const t2 = setTimeout(() => { if (this.child.exitCode === null) this.child.kill("SIGKILL"); }, 10_000);
    t1.unref(); t2.unref();
  }

  kill(signal: NodeJS.Signals) { if (this.child.exitCode === null) this.child.kill(signal); }

  private async shutdown(code: number) {
    if (this.exiting) return;
    this.exiting = true;
    for (const [, p] of this.upstream) p.reject(new Error("the MCP server exited before it answered"));
    this.upstream.clear();
    for (const [, w] of this.toClient) w({ error: { code: -32000, message: "exiting" } });
    this.toClient.clear();
    // Let calls in progress write their answers (up to 2 seconds), then flush stdout.
    const until = Date.now() + 2000;
    while (this.active > 0 && Date.now() < until) await new Promise((r) => setTimeout(r, 10));
    this.guard.endRun(this.run);
    await new Promise<void>((r) => { if (this.out.writableEnded || this.out.destroyed) r(); else this.out.write("", () => r()); });
    this.finish(code);
  }
}
