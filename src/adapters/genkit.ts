// Firebase Genkit adapter (`genkit`, JavaScript and TypeScript). A generate middleware whose `tool` hook sends every
// tool call through the guard: check before, record and redact after.
//
//   import { genkitGuard } from "taintwall/adapters/genkit";
//   const res = await ai.generate({ prompt, tools, use: [genkitGuard(guard, run)] });
//
// Only calls that have it in `use` are checked. For the rest (a generate(), prompt or resume call without it,
// and a tool you call yourself), wrap the tools too, and use the wrapped ones everywhere:
//
//   const tools = guardGenkitTools(guard, run, [readInbox, saveNote]);
//   const res = await ai.generate({ prompt, tools, use: [genkitGuard(guard, run)] });
//
// With both, each call is checked once: the middleware checks it and gives the wrapped tool a one-use pass, so the
// wrapper does not check it again. See docs/adapters.md, "Not covered".
//
// A call that needs approval does not run: it becomes a Genkit interrupt, so generate() stops with finishReason
// "interrupted" and `res.interrupts` holds the call. Its metadata has `interrupt.taintwall.approvalId`. When a person
// approves, `guard.decide` runs the stored call, and you resume with its result (see docs/adapters.md).
// A blocked call does not run either: the model gets a tool result that says it was refused.
//
// Parallel calls: Genkit runs a turn's tool calls at once. The hook uses guard.call, which runs calls of one run one at
// a time, so a write is checked only after a read before it has tainted the run.
//
// Put it last in `use`. A middleware after it can change a call after the check, and that is not covered. A middleware
// before it must not change a call's tool name: Genkit runs the tool the model named, so the check would cover the
// wrong tool.
//
// The middleware is plain data (no class from genkit is needed), so a second copy of genkit in your app does not turn
// it off. Each call of genkitGuard gets its own name, so a middleware another run registered can never stand in for it.
import { AsyncLocalStorage } from "node:async_hooks";
import type { Guard, GuardedResult } from "../guard.js";
import { toModel } from "../guard.js";
import { emptyResult } from "../policy.js";
import { redactDeep } from "../redact.js";
import type { Run, ToolCall } from "../types.js";
import { anySignal, randomId } from "../util.js";

interface ToolRequestPart { toolRequest: { name: string; ref?: string; input?: unknown }; metadata?: Record<string, unknown> }
interface Part { text?: string; data?: unknown; [k: string]: unknown }
interface ToolResponsePart { toolResponse: { name: string; ref?: string; output?: unknown; content?: Part[] }; metadata?: Record<string, unknown> }
interface Ctx { abortSignal?: AbortSignal; [k: string]: unknown }
type Next = (req?: ToolRequestPart, ctx?: Ctx) => Promise<ToolResponsePart | undefined>;

/** The parts of `genkit` the adapter uses. Pass your own import to skip the dynamic import. */
export interface GenkitSdk {
  ToolInterruptError: new (metadata?: Record<string, any>) => Error;
}

export interface GenkitGuardOptions {
  genkit?: GenkitSdk;
}

/** What `interrupt.taintwall` holds on a call that waits for a person. */
export interface GenkitApprovalInterrupt {
  status: "waiting_for_approval";
  approvalId: string;
  reason: string;
}

const NON_TEXT = "[non-text content]";
const WITHHELD = "[result withheld: it could not be checked]";

const isText = (p: Part) => typeof p.text === "string";
const isData = (p: Part) => !isText(p) && p.data !== undefined;
const isInterrupt = (e: unknown) => e instanceof Error && e.name === "ToolInterruptError";

// Only a successful import is kept: a failed one is tried again on the next call.
let loaded: Promise<GenkitSdk | null> | null = null;
const loadGenkit = () => (loaded ??= import("genkit").then((m) => m as unknown as GenkitSdk, () => { loaded = null; return null; }));

/** The interrupt error genkit expects. Genkit knows it by class, or by its name when the class comes from another copy. */
async function interruptError(o: GenkitGuardOptions, metadata: Record<string, unknown>): Promise<Error> {
  const sdk = o.genkit ?? (await loadGenkit());
  if (sdk?.ToolInterruptError) return new sdk.ToolInterruptError(metadata);
  const e = new Error("taintwall: waiting for approval") as Error & { metadata?: unknown };
  e.name = "ToolInterruptError";
  e.metadata = metadata;
  return e;
}

/** A one-use pass the middleware sets around the one tool run it has just checked. The wrapped tool (see
 *  guardGenkitTools) skips its own check only when the pass matches it exactly: same guard, same run, same tool name,
 *  the same input object, and the very context object genkit hands the tool. Nothing the model sends can set it, and
 *  a tool called from inside another tool does not get it (other name, or a context object it never saw). */
interface GenkitPass { guard: Guard; runId: string; tool: string; input: unknown; ctx: Ctx; used: boolean }
const passes = new AsyncLocalStorage<GenkitPass>();

export function genkitGuard(guard: Guard, runOrGet: Run | (() => Run), o: GenkitGuardOptions = {}) {
  const current = typeof runOrGet === "function" ? runOrGet : () => runOrGet;
  const name = `taintwall-${randomId(6)}`;

  const tool = async (req: ToolRequestPart, ctx: Ctx, next: Next): Promise<ToolResponsePart | undefined> => {
    const { name: tool, ref } = req.toolRequest;
    const reply = (output: unknown): ToolResponsePart => ({ toolResponse: { name: tool, ref, output } });
    const run = current();
    // Genkit (1.45) checks a tool's input against its schema but runs the tool on the input as given: no defaults
    // filled in, no coercion. So the guard checks, and the approval hash covers, exactly what the tool receives.
    // test/genkit.real.test.ts has a regression test for this.
    const call: ToolCall = { tool, args: req.toolRequest.input };
    // Genkit stopped this generate() (its abort signal): let it see that, instead of a result for the model.
    const stopped = () => { if (ctx?.abortSignal?.aborted) throw ctx.abortSignal.reason ?? new Error("generation stopped"); };

    let ran = false;
    let response: ToolResponsePart | undefined;
    let interrupted: unknown;
    let values: unknown[] = [];

    try {
      const r = await guard.call(run, call, async (args, signal) => {
        ran = true;
        const own = ctx?.abortSignal;
        const toolCtx: Ctx = { ...ctx, abortSignal: own ? anySignal([own, signal]) : signal };
        const pass: GenkitPass = { guard, runId: run.id, tool, input: args, ctx: toolCtx, used: false };
        try {
          response = await passes.run(pass, () => next({ ...req, toolRequest: { ...req.toolRequest, input: args } }, toolCtx));
        } catch (e) {
          // The tool raised its own interrupt (an ask-the-user tool, say). Nothing reached the model: pass it on.
          if (isInterrupt(e)) { interrupted = e; return undefined; }
          throw e;
        }
        const tr = response?.toolResponse;
        if (!tr) return undefined;
        const content = Array.isArray(tr.content) ? tr.content : [];
        // A plain tool: the guard sees its output as it is. With content parts: one value per part, so text and data
        // are redacted by the guard, and anything else (an image can carry text too) counts as outside content.
        if (!content.length) return tr.output;
        values = [tr.output, ...content.map((p) => (isText(p) ? p.text : isData(p) ? p.data : NON_TEXT))];
        return values.every((v) => emptyResult(v)) ? "" : values;
      });

      if (interrupted) throw interrupted;
      if (r.status === "needs_approval") {
        const info: GenkitApprovalInterrupt = { status: "waiting_for_approval", approvalId: r.approvalId, reason: r.reason };
        throw await interruptError(o, { taintwall: info });
      }
      if (r.status !== "ok") { stopped(); return reply(toModel(r)); }
      if (!response?.toolResponse) return response;
      return rebuild(response, r.output, values);
    } catch (e) {
      if (isInterrupt(e)) throw e;
      stopped();
      if (!ran) return reply({ status: "blocked", message: "The safety check failed, so this action did not run." });
      // The tool ran but its result could not be checked: fail safe. Taint the run, and redact the result here; if
      // even that fails, withhold it.
      run.taint.tainted = true;
      run.taint.sources.push(tool);
      try {
        const tr = response?.toolResponse;
        if (!tr) return reply(WITHHELD);
        const v = values.length ? values : null;
        return rebuild(response!, redactDeep(v ?? tr.output), v ?? []);
      } catch {
        return reply(WITHHELD);
      }
    }
  };

  // The same shape genkit's generateMiddleware() builds. Passed in `use`, genkit registers it by its name for this
  // generate call and calls instantiate().
  const def = Object.assign(function config(c?: unknown) { return { name, config: c, __def: def }; }, {
    configSchema: undefined,
    description: "taintwall: checks every tool call before it runs, then records and redacts its result",
    metadata: undefined,
    instantiate: () => ({ tool }),
    toJson: () => ({ name, description: def.description }),
  });
  Object.defineProperty(def, "name", { value: name });
  return def();
}

/** A Genkit tool: what `ai.defineTool`, `tool()` and `dynamicTool()` return. */
export interface GenkitToolLike {
  (input?: any, options?: any): Promise<any>;
  __action: { name: string; actionType?: string; metadata?: Record<string, any> };
}

const ORIGINAL = Symbol.for("taintwall.genkit.originalTool");
const shortName = (name: string) => name.substring(name.lastIndexOf("/") + 1);

/** Wraps Genkit tools so every call goes through the guard: a call you make yourself, and a call from a generate(),
 *  prompt, chat or resume that has no genkitGuard in `use`. Use the returned tools everywhere, and pass them as
 *  objects: a tool given by name resolves to the original. Use genkitGuard as well: with both, each call is checked
 *  once (the middleware checks it, and the wrapped tool skips its own check for that one call).
 *  A wrapped tool keeps the original's type, but it can also return a refusal object (`{ status: "blocked" }` or
 *  `{ status: "error" }`, when the tool threw or its schema check failed) instead of throwing, and its data comes back
 *  redacted. Wrapping a wrapped tool again (with this or another guard) wraps the original, so it replaces the first. */
export function guardGenkitTools<const T extends readonly GenkitToolLike[]>(guard: Guard, runOrGet: Run | (() => Run), tools: T, o: GenkitGuardOptions = {}): { -readonly [K in keyof T]: T[K] } {
  return tools.map((t) => guardGenkitTool(guard, runOrGet, t, o)) as { -readonly [K in keyof T]: T[K] };
}

/** Wraps one Genkit tool. See guardGenkitTools. */
export function guardGenkitTool<T extends GenkitToolLike>(guard: Guard, runOrGet: Run | (() => Run), t: T, o: GenkitGuardOptions = {}): T {
  const current = typeof runOrGet === "function" ? runOrGet : () => runOrGet;
  // Wrapping a wrapped tool would check each call twice, and the second check would be refused as a call inside the
  // first: wrap the original instead.
  const original = unwrapTool(t);
  const name = shortName(original.__action.name);
  const multipart = original.__action.actionType === "tool.v2";

  const wrapped = async function (input?: unknown, opts?: Ctx): Promise<unknown> {
    const run = current();
    const pass = passes.getStore();
    // genkitGuard has just checked this exact call: run it as is. The middleware records and redacts the result.
    // (AsyncLocalStorage.exit is marked experimental in the docs of some Node versions; it has been in Node since 13.10.)
    if (pass && !pass.used && pass.guard === guard && pass.runId === run.id && pass.tool === name) {
      if (pass.input === input && opts === pass.ctx) {
        pass.used = true;
        return passes.exit(() => original(input, opts));
      }
      // The middleware checked a call to this tool, but what reached the tool is not the input and context it handed
      // on: a middleware after genkitGuard, a genkit version that copies them, or a tool calling its own copy. Refuse,
      // and say why, rather than check it again inside the same run (which the guard refuses as a nested call).
      const reason = "taintwall pass mismatch: the call genkitGuard checked is not the one that reached the tool. Check that genkitGuard is the last middleware in use, and that your genkit version is supported.";
      await guard.recordRefusal(run, { tool: name, args: input }, reason).catch(() => {});
      const refusal = toModel({ status: "blocked", code: "policy", reason });
      return multipart ? { output: refusal } : refusal;
    }
    const stopped = () => { if (opts?.abortSignal?.aborted) throw opts.abortSignal.reason ?? new Error("generation stopped"); };
    let ran = false;
    let raw: any;
    let interrupted: unknown;
    let values: unknown[] = [];
    let r: GuardedResult;
    try {
      r = await guard.call(run, { tool: name, args: input }, async (args, signal) => {
        ran = true;
        const own = opts?.abortSignal;
        try {
          // The tool runs with no pass in scope, so a wrapped tool it calls is checked (and refused: same run).
          raw = await passes.exit(() => original(args, { ...(opts ?? {}), abortSignal: own ? anySignal([own, signal]) : signal }));
        } catch (e) {
          // The tool raised its own interrupt (an ask-the-user tool, say): pass it on.
          if (isInterrupt(e)) { interrupted = e; return undefined; }
          throw e;
        }
        if (!multipart) return raw;
        const content: Part[] = Array.isArray(raw?.content) ? raw.content : [];
        if (!content.length) return raw?.output;
        values = [raw.output, ...content.map((p) => (isText(p) ? p.text : isData(p) ? p.data : NON_TEXT))];
        return values.every((v) => emptyResult(v)) ? "" : values;
      });
    } catch (e) {
      stopped();
      if (!ran) return toModel({ status: "blocked", code: "policy", reason: "The safety check failed, so this action did not run." });
      // The tool ran but its result could not be checked: taint the run and redact here; if that fails, withhold it.
      run.taint.tainted = true;
      run.taint.sources.push(name);
      try {
        if (!multipart) return redactDeep(raw);
        const v = values.length ? values : null;
        return fromPart(rebuild(toPart(name, raw), redactDeep(v ?? raw?.output), v ?? []));
      } catch {
        return multipart ? { output: WITHHELD } : WITHHELD;
      }
    }
    if (interrupted) throw interrupted;
    if (r.status === "needs_approval") {
      const info: GenkitApprovalInterrupt = { status: "waiting_for_approval", approvalId: r.approvalId, reason: r.reason };
      throw await interruptError(o, { taintwall: info });
    }
    if (r.status !== "ok") { stopped(); return multipart ? { output: toModel(r) } : toModel(r); }
    if (!multipart) return r.output;
    if (raw === undefined || raw === null) return raw;
    return fromPart(rebuild(toPart(name, raw), r.output, values));
  };

  const w = wrapped as unknown as GenkitToolLike & Record<PropertyKey, unknown>;
  // The same action description, marked dynamic: genkit then registers the wrapped tool for each generate() it is
  // passed to, in that call's own registry, where it stands in for the original of the same name.
  w.__action = { ...original.__action, metadata: { ...(original.__action.metadata ?? {}), dynamic: true } };
  // genkit sets __registry on each registration and logs an error when it is set already. The wrapped tool needs none
  // (the original keeps its own), so ignore it.
  Object.defineProperty(w, "__registry", { get: () => undefined, set: () => {}, configurable: true });
  const src = original as unknown as Record<string, unknown>;
  for (const k of ["respond", "restart"]) if (typeof src[k] === "function") w[k] = src[k];
  if (typeof src.attach === "function") w.attach = () => w;
  w.run = async (input?: unknown, opts?: Ctx) => ({ result: await wrapped(input, opts), telemetry: { traceId: "", spanId: "" } });
  w.stream = (input?: unknown, opts?: Ctx) => {
    const output = wrapped(input, opts);
    return { output, stream: (async function* () { return await output; })() };
  };
  Object.defineProperty(w, ORIGINAL, { value: original });
  Object.defineProperty(w, "name", { value: original.name, configurable: true });
  return w as unknown as T;
}

/** Executors for guard.decide that run approved calls with the original tools (a wrapped tool would ask again).
 *  Accepts the wrapped tools or the originals. The tool runs outside any generate(), so it gets no request context
 *  (`ctx.context` is empty). For a multipart tool the executor returns only its `output`, since that is all
 *  `respondTool` carries back to the model; its content parts are dropped. */
export function genkitExecutors(tools: GenkitToolLike[]): Record<string, (args: unknown) => Promise<unknown>> {
  const out: Record<string, (args: unknown) => Promise<unknown>> = {};
  for (const t of tools) {
    const original = unwrapTool(t);
    const multipart = original.__action.actionType === "tool.v2";
    out[shortName(original.__action.name)] = async (args) => {
      const raw = await original(args);
      return multipart ? raw?.output : raw;
    };
  }
  return out;
}

/** The original tool behind a wrapped one (or the tool itself), checked to be a Genkit tool. */
function unwrapTool(t: GenkitToolLike): GenkitToolLike {
  const original = ((t as unknown as Record<symbol, unknown>)?.[ORIGINAL] ?? t) as GenkitToolLike;
  if (typeof original !== "function" || typeof original.__action?.name !== "string") {
    throw new Error(`taintwall: cannot guard ${JSON.stringify((t as { name?: unknown })?.name ?? "this tool")}: it is not a Genkit tool (no __action).`);
  }
  return original;
}

const toPart = (name: string, raw: any): ToolResponsePart => ({ toolResponse: { name, output: raw?.output, ...(raw?.content === undefined ? {} : { content: raw.content }) }, ...(raw?.metadata === undefined ? {} : { metadata: raw.metadata }) });
const fromPart = (p: ToolResponsePart) => ({ output: p.toolResponse.output, ...(p.toolResponse.content === undefined ? {} : { content: p.toolResponse.content }), ...(p.metadata === undefined ? {} : { metadata: p.metadata }) });

/** Puts the guard's redacted values back into the response: output, then text and data parts. Other parts (media)
 *  are kept. The response's metadata and each part's metadata and custom fields are redacted too: they can hold text
 *  from the tool. */
function rebuild(response: ToolResponsePart, out: unknown, values: unknown[]): ToolResponsePart {
  const tr = response.toolResponse;
  const content = Array.isArray(tr.content) ? tr.content : [];
  const meta = response.metadata === undefined ? {} : { metadata: redactDeep(response.metadata) };
  if (!content.length || !values.length) return { ...response, ...meta, toolResponse: { ...tr, output: out } };
  const empty = !Array.isArray(out);                 // recorded as empty: the output and parts have nothing to redact
  return {
    ...response,
    ...meta,
    toolResponse: {
      ...tr,
      output: empty ? tr.output : out[0],
      content: content.map((p, i) => scrub(empty ? p : isText(p) ? { ...p, text: String(out[i + 1]) } : isData(p) ? { ...p, data: out[i + 1] } : p)),
    },
  };
}

function scrub(p: Part): Part {
  if (p.metadata === undefined && p.custom === undefined) return p;
  return { ...p, ...(p.metadata === undefined ? {} : { metadata: redactDeep(p.metadata) }), ...(p.custom === undefined ? {} : { custom: redactDeep(p.custom) }) };
}
