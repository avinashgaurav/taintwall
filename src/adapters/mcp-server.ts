// MCP server adapter (`@modelcontextprotocol/server` 2.6 or later, the official MCP TypeScript SDK v2). A request
// middleware for `tools/call`, so every tool call your MCP server answers goes through the guard: allow, ask a person,
// or block, then taint and redact the result.
//
//   import { mcpServerGuard, mcpSessionRuns } from "taintwall/adapters/mcp-server";
//   const runs = mcpSessionRuns(guard, (ctx) => ({ requester: ctx.http?.authInfo?.clientId ?? "local", agent: "my-server" }));
//   mcp.server.use("tools/call", mcpServerGuard(guard, runs.get));
//
// A stdio server is one session per process: pass one run instead, `mcpServerGuard(guard, run)`.
//
// The SDK marks request middleware as experimental: it may change in a minor release. This adapter is tested against
// 2.6.0.
//
// A call that needs approval or is blocked does not run: the client gets a tool result with `isError: true` whose text
// is the same JSON the other adapters hand the model ("waiting_for_approval" or "blocked"), not a protocol error, so
// the model reads it and tells the user. Approvals are answered by a person outside the model. With the `answers`
// option, the model calls the tool again with the same arguments once the person has answered, and the approved call
// runs once, through guard.decide (the answer must match the exact stored call).
//
// Results from tools that read outside text taint the run. Text and structured content are redacted; image and audio
// data and resource blobs are passed through as they are, but still taint. A result with nothing in it (no content, or
// only blank text) does not taint.
//
// Only tools/call is covered. resources/read and prompts/get are not checked by mcpServerGuard: a poisoned resource or
// prompt would come back unredacted and not taint the run. Add mcpServerReadGuard on those methods: it redacts their
// results and taints the run (it does not ask for approval or block).
//   mcp.server.use("resources/read", mcpServerReadGuard(guard, runs.get));
//   mcp.server.use("prompts/get", mcpServerReadGuard(guard, runs.get));
//
// Order: the SDK runs middleware in the order it was installed, the first outermost. Install this one last among your
// `use()` middleware, so no middleware sits between the check and the tool: one after it could change the call or see
// the raw result. Extension middleware (`ctx.use` in a server extension) always runs outside it. Do not enable the
// Tasks extension with this adapter: a task's result is fetched with tasks/result, outside this middleware.
//
// Nothing is imported from @modelcontextprotocol/server, not even types, so the package stays an optional peer.
import type { Guard } from "../guard.js";
import { toModel } from "../guard.js";
import { Policy } from "../policy.js";
import { redactDeep, redactText } from "../redact.js";
import type { BudgetLimits, Run, TaintState, ToolCall } from "../types.js";
import { anySignal } from "../util.js";

/** The parts of the SDK's `ServerContext` the adapter and your run getter can read. */
export interface McpServerCallContext {
  sessionId?: string;
  mcpReq: { id: string | number; method: string; signal: AbortSignal };
  http?: { authInfo?: { token?: string; clientId?: string; scopes?: string[]; extra?: Record<string, unknown> } };
}

/** The parts of a JSON-RPC request the adapter reads. */
export interface McpServerRequest { method: string; params?: { [key: string]: unknown } }

/** A tool result as MCP sends it. What the adapter returns for a call that did not run. */
export interface McpToolResult { content: Array<{ type: "text"; text: string }>; isError: true; [key: string]: unknown }

/** What mcpServerGuard returns: pass it to `mcp.server.use("tools/call", ...)`. Generic, so it fits the SDK's
 *  `RequestMiddleware<ServerContext>` without importing it. */
export type McpServerMiddleware = <Req extends McpServerRequest, Ctx extends McpServerCallContext, Res>(
  request: Req, ctx: Ctx, next: (request: Req, ctx: Ctx) => Promise<Res>,
) => Promise<Res | McpToolResult>;

/** A signed answer from the person (see docs/approvals.md). */
type Answer = Parameters<Guard["decide"]>[0];

export interface McpServerGuardOptions {
  /** Looks up the person's signed answer for a waiting request. Called when the model calls the tool again with the
   *  exact same arguments while the request still waits. Return nothing while the person has not answered. With an
   *  answer, guard.decide checks it against the stored call and runs that call once; the client gets its result (or
   *  the refusal). Without this option, a waiting call always gets the waiting answer, and you run approved calls
   *  yourself with guard.decide. */
  answers?: (approvalId: string) => Answer | null | undefined | Promise<Answer | null | undefined>;
}

const NON_TEXT = "[non-text content]";
const WITHHELD = "[result withheld: it could not be checked]";

const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const text = (v: unknown): McpToolResult => ({ content: [{ type: "text", text: JSON.stringify(v) }], isError: true });
const blocked = (reason: string) => text(toModel({ status: "blocked", code: "policy", reason }));
const failed = { status: "blocked", message: "The safety check failed, so this action did not run." };

const MAX_DEPTH = 64;
/** True when a value nests deeper than MAX_DEPTH. Such arguments are blocked, so the frozen copy is frozen all the way. */
function tooDeep(v: unknown, depth = 0): boolean {
  if (v === null || typeof v !== "object") return false;
  if (depth >= MAX_DEPTH) return true;
  for (const x of Object.values(v)) if (tooDeep(x, depth + 1)) return true;
  return false;
}

// Freezes plain objects and arrays all the way down (arguments deeper than MAX_DEPTH never get here). The copy handed
// on is frozen, so a middleware or handler after this one cannot change the input the check saw.
function deepFreeze<T>(v: T): T {
  if (v === null || typeof v !== "object" || Object.isFrozen(v)) return v;
  for (const x of Object.values(v)) deepFreeze(x);
  return Object.freeze(v);
}

type Path = (string | number)[];
/** Swaps media for a marker, anywhere in a result: `data` of an image or audio block and any string `blob` (base64
 *  can look like a card number, and redacting it would break it). Returns where they were, to put them back. */
function maskMedia(v: unknown, path: Path = [], found: { path: Path; value: unknown }[] = [], depth = 0): unknown {
  if (depth > MAX_DEPTH || v === null || typeof v !== "object") return v;
  if (Array.isArray(v)) return v.map((x, i) => maskMedia(x, [...path, i], found, depth + 1));
  const out: Record<string, unknown> = {};
  const media = (v as Record<string, unknown>).type === "image" || (v as Record<string, unknown>).type === "audio";
  for (const [k, x] of Object.entries(v)) {
    if (typeof x === "string" && (k === "blob" || (k === "data" && media))) { found.push({ path: [...path, k], value: x }); out[k] = NON_TEXT; }
    else out[k] = maskMedia(x, [...path, k], found, depth + 1);
  }
  return out;
}

/** Puts masked media back into a (redacted) copy. Throws if the shape changed, so the raw result is never guessed. */
function unmaskMedia(out: unknown, found: { path: Path; value: unknown }[]): unknown {
  if (!found.length) return out;
  const root = { v: structuredClone(out) };
  for (const f of found) {
    let at: any = root;
    const keys: Path = ["v", ...f.path];
    for (const k of keys.slice(0, -1)) at = at?.[k];
    const last = keys[keys.length - 1]!;
    if (!at || typeof at !== "object" || at[last] !== NON_TEXT) throw new Error("result shape changed");
    at[last] = f.value;
  }
  return root.v;
}

/** A view of a result with its media masked, and how to put the media back. */
function masked(raw: unknown): { view: unknown; restore: (out: unknown) => unknown } {
  const found: { path: Path; value: unknown }[] = [];
  const view = maskMedia(raw, [], found);
  return found.length ? { view, restore: (out) => unmaskMedia(out, found) } : { view: raw, restore: (out) => out };
}

const BLANK_KEYS = new Set(["content", "isError", "resultType"]);

/** How the guard sees a tool result, and how to put the real one back after redaction. */
interface View { view: unknown; restore: (out: unknown) => unknown; withheld?: boolean }

/** How the guard sees a result, and how to put the real one back. Media is masked (see maskMedia). A result with only
 *  blank text (and nothing else but isError) is seen as empty, so it does not taint. An `input_required` round is seen
 *  as its input requests: they are redacted and taint a tool that reads outside text, and the rest (requestState) is
 *  passed on as it was. Any other kind of result (a task) is withheld. */
function viewOf(raw: unknown): View {
  if (!isObject(raw)) return { view: raw, restore: (out) => out };
  const kind = raw.resultType;
  if (kind === "input_required") {
    if (raw.inputRequests === undefined) return { view: "", restore: () => raw };
    const m = masked(raw.inputRequests);
    return { view: m.view, restore: (out) => ({ ...raw, inputRequests: m.restore(out) }) };
  }
  if (kind !== undefined && kind !== "complete") return { view: NON_TEXT, restore: () => raw, withheld: true };
  const content = Array.isArray(raw.content) ? raw.content : [];
  const blank = Object.keys(raw).every((k) => BLANK_KEYS.has(k))
    && content.every((c) => isObject(c) && c.type === "text" && typeof c.text === "string" && c.text.trim() === "");
  if (blank) return { view: "", restore: () => raw };
  return masked(raw);
}

/** A protocol error from the SDK (tool not found, bad input, a URL elicitation), passed on with its code and with the
 *  message and data redacted. */
function protocolError(e: unknown, message: string): Error | null {
  const code = (e as { code?: unknown } | null)?.code;
  if (!Number.isSafeInteger(code)) return null;
  const data = (e as { data?: unknown }).data;
  return Object.assign(new Error(message), { code, ...(data === undefined ? {} : { data: redactDeep(data) }) });
}

/** Builds the middleware. Pass the run, or a function that returns the run for a call from the SDK's context (see
 *  mcpSessionRuns for one run per session). A call with no run is blocked. Tool levels come from the guard's policy:
 *  a tool it does not list gets the policy's default level (critical unless you set defaultLevel). */
export function mcpServerGuard(guard: Guard, runOrGet: Run | ((ctx: McpServerCallContext) => Run | undefined), o: McpServerGuardOptions = {}): McpServerMiddleware {
  const current = typeof runOrGet === "function" ? runOrGet : () => runOrGet;
  // guard.call already runs the calls of one run one at a time. This queue puts the approved calls (guard.decide,
  // which runs outside guard.call) in the same line, so their outside text taints the run before the next check.
  const queues = new Map<string, Promise<unknown>>();
  const serial = <T>(run: Run, fn: () => Promise<T>): Promise<T> => {
    const prev = queues.get(run.id) ?? Promise.resolve();
    const mine = prev.then(fn, fn);
    const tail = mine.catch(() => {});
    queues.set(run.id, tail);
    void tail.then(() => { if (queues.get(run.id) === tail) queues.delete(run.id); });
    return mine;
  };

  const middleware = async (request: McpServerRequest, ctx: McpServerCallContext, next: (request: McpServerRequest, ctx: McpServerCallContext) => Promise<unknown>): Promise<unknown> => {
    let run: Run | undefined;
    try { run = current(ctx); } catch { run = undefined; }
    if (!run) return blocked("no run was found for this call, so the safety check could not run");
    const params = isObject(request.params) ? request.params : {};
    const args = params.arguments === undefined ? {} : params.arguments;
    const call: ToolCall = { tool: typeof params.name === "string" ? params.name : String(params.name), args };
    if (typeof params.name !== "string" || params.name === "") {
      await guard.recordRefusal(run, call, "the tool name is not text");
      return blocked("the tool name must be text");
    }
    if (tooDeep(args)) {
      await guard.recordRefusal(run, call, "the arguments nest too deep");
      return blocked(`the arguments nest more than ${MAX_DEPTH} levels deep`);
    }
    // A task request would hand back the result later, outside this middleware: it is dropped, so the call runs
    // normally and its result comes back through the guard.
    const { task: _task, ...rest } = params;
    void _task;

    // Runs the tool through the rest of the chain with exactly these arguments (a frozen copy), and with a signal that
    // also stops when the guard gives up on the call (its timeout, the kill switch).
    const runTool = async (a: unknown, signal: AbortSignal | undefined): Promise<View> => {
      const req = { ...request, params: { ...rest, name: call.tool, arguments: deepFreeze(structuredClone(a)) } };
      const c = signal ? { ...ctx, mcpReq: { ...ctx.mcpReq, signal: anySignal([ctx.mcpReq.signal, signal]) } } : ctx;
      return viewOf(await next(req, c));
    };

    const taint = () => { run.taint.tainted = true; run.taint.sources.push(call.tool); };
    // Puts the real result back after redaction. If that fails, the raw result is never handed back.
    const finish = (v: View, out: unknown) => {
      if (v.withheld) { taint(); return text({ status: "error", error: "this kind of result (a task) is not supported, so it was withheld" }); }
      try { return v.restore(out); } catch { taint(); return text({ status: "error", error: WITHHELD }); }
    };

    return serial(run, async () => {
      let v: View = { view: undefined, restore: (out) => out };
      let thrown: unknown;
      let r: Awaited<ReturnType<Guard["call"]>>;
      try {
        r = await guard.call(run, call, async (a, signal) => {
          try { v = await runTool(a, signal); } catch (e) { thrown = e; throw e; }
          return v.view;
        });
      } catch {
        // guard.call does not throw for tool errors; this is a failure in the guard itself. Fail closed.
        return text(failed);
      }
      switch (r.status) {
        case "ok": return finish(v, r.output);
        case "blocked": return text(toModel(r));
        case "error": {
          // The SDK's own protocol errors (unknown tool, bad input) keep their code. The message is already redacted.
          const pe = r.timedOut || r.stopped ? null : protocolError(thrown, r.error);
          if (pe) throw pe;
          return text(toModel(r));
        }
        case "needs_approval": {
          const waiting = text(toModel(r));
          if (!o.answers) return waiting;
          let answer: Answer | null | undefined;
          try { answer = await o.answers(r.approvalId); } catch { answer = null; }
          // Only an answer for this exact request can run it.
          if (!answer || answer.approvalId !== r.approvalId) return waiting;
          let ran: View = { view: undefined, restore: (out) => out };
          let d: Awaited<ReturnType<Guard["decide"]>>;
          try {
            d = await guard.decide(answer, (tool) => (tool !== call.tool ? undefined : async (a: unknown, tc: { signal?: AbortSignal }) => {
              ran = await runTool(a, tc.signal);
              return ran.view;
            }), { taint: run.taint });
          } catch {
            return text(failed);
          }
          if (d.ok && d.status === "executed") return finish(ran, d.result);
          if (d.ok && d.status === "denied") return text({ status: "denied", message: "A person declined this action. It did not run. Do not try to do it another way." });
          if (!d.ok && "status" in d) return text({ status: "error", error: redactText(String(d.error).slice(0, 2000)).text });
          // The answer could not be used (a bad proof, too old): the request is still waiting.
          return text({ ...(toModel(r) as object), answer_refused: d.error });
        }
      }
    });
  };
  return middleware as unknown as McpServerMiddleware;
}

/** Builds a middleware for resources/read and prompts/get (install it on each). It does not gate: the read runs, then
 *  its result taints the run (when it carries any content) and is redacted: resource text, prompt messages and the
 *  prompt description (unless the guard has redactOutputs off). Media and blobs pass through as they are. The taint is
 *  set when the read returns, so a tool call already running in parallel with it is not ordered against it. Use the same run getter as mcpServerGuard, so taint
 *  from a read gates the session's later tool calls. A read with no run is still redacted. Other methods pass
 *  through unchanged. */
export function mcpServerReadGuard(guard: Guard, runOrGet: Run | ((ctx: McpServerCallContext) => Run | undefined)): McpServerMiddleware {
  const current = typeof runOrGet === "function" ? runOrGet : () => runOrGet;
  // Every read counts as outside text, whatever the guard's policy says about tools.
  const reads = new Policy({ isTaintSource: () => true, ...(guard.policy.config.maxOutsidePieces !== undefined ? { maxOutsidePieces: guard.policy.config.maxOutsidePieces } : {}) });
  const middleware = async (request: McpServerRequest, ctx: McpServerCallContext, next: (request: McpServerRequest, ctx: McpServerCallContext) => Promise<unknown>): Promise<unknown> => {
    const method = request.method;
    const raw = await next(request, ctx);
    if ((method !== "resources/read" && method !== "prompts/get") || !isObject(raw)) return raw;
    const part = method === "resources/read" ? { contents: raw.contents } : { messages: raw.messages, description: raw.description };
    const m = masked(part);
    let run: Run | undefined;
    try { run = current(ctx); } catch { run = undefined; }
    const items = method === "resources/read" ? raw.contents : raw.messages;
    const tainting = Array.isArray(items) && items.length > 0;
    if (run && tainting && reads.observe(run, method, m.view)) await guard.recordEvent(run, { tool: method, outcome: "tainted", reason: "the result is outside text" });
    try {
      const clean = m.restore(await guard.redactOutput(m.view)) as Record<string, unknown>;
      const out: Record<string, unknown> = { ...raw };
      for (const k of Object.keys(part)) if (raw[k] !== undefined) out[k] = clean[k];
      return out;
    } catch {
      if (run) { run.taint.tainted = true; run.taint.sources.push(method); }
      throw Object.assign(new Error(WITHHELD), { code: -32603 });
    }
  };
  return middleware as unknown as McpServerMiddleware;
}

/** What to start a session's run with (see guard.startRun). */
export interface McpSessionRunStart { requester: string; agent: string; userText?: string; limits?: BudgetLimits; taint?: TaintState }

export interface McpSessionRunsOptions {
  /** The key for a call's session. Default: `ctx.sessionId`. A call with no key gets no run, so it is blocked. */
  key?: (ctx: McpServerCallContext) => string | undefined;
  /** Most sessions kept at once. Past it, a new session gets no run (its calls are blocked) until you end one: an old
   *  session is never dropped by itself, since its taint would be lost. Default 10,000. */
  maxSessions?: number;
}

/** One run per MCP session, started on the session's first tool call, so taint read in one call gates every later
 *  call in that session. `get` is the run getter for mcpServerGuard. Call `end(sessionId)` when a session closes (for
 *  example from the transport's onsessionclosed); it ends the run. The run's budget (by default 50 tool calls and 30
 *  minutes) covers the whole session: raise it with `limits` for long sessions. */
export function mcpSessionRuns(guard: Guard, start: (ctx: McpServerCallContext) => McpSessionRunStart | undefined, o: McpSessionRunsOptions = {}) {
  const runs = new Map<string, Run>();
  const max = o.maxSessions ?? 10_000;
  const keyOf = o.key ?? ((ctx: McpServerCallContext) => ctx.sessionId);
  return {
    get: (ctx: McpServerCallContext): Run | undefined => {
      const key = keyOf(ctx);
      if (typeof key !== "string" || key === "") return undefined;
      const had = runs.get(key);
      if (had) return had;
      if (runs.size >= max) return undefined;
      const s = start(ctx);
      if (!s) return undefined;
      const run = guard.startRun(s);
      runs.set(key, run);
      return run;
    },
    end: (sessionId: string): void => {
      const run = runs.get(sessionId);
      if (!run) return;
      runs.delete(sessionId);
      guard.endRun(run);
    },
    get size() { return runs.size; },
  };
}
