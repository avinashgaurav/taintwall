// OpenAI adapter. Three shapes:
//
// 1. Responses API (`openai`): turn the response's `function_call` items into `function_call_output` items.
//      const outputs = await openaiFunctionCallOutputs(guard, run, response.output, handlers);
//      input.push(...response.output, ...outputs);
//
// 2. Chat Completions (`openai`): turn a message's `tool_calls` into `tool` messages.
//      const messages = await openaiChatToolMessages(guard, run, message.tool_calls ?? [], handlers);
//
// 3. Agents SDK (`@openai/agents`): guard an agent's function tools and MCP tools.
//      const agent = guardAgent(guard, run, new Agent({ name, instructions, tools, mcpServers }));
//    or wrap a list of function tools: guardAgentsTools(guard, run, tools).
//
// A call that needs approval or is blocked does not run: the model gets a short message saying it is waiting for a
// person (or was refused), as with the other adapters. The person answers through guard.decide, outside the model.
//
// Neither package is imported for the Responses API and Chat Completions helpers. For the Agents SDK, the guard needs
// the tool's own input parser (so it checks the same value the tool will run with, after the schema's defaults and
// coercion). That comes from `@openai/agents-core/utils/internal`, loaded on first use, or pass it yourself with
// `{ sdk }`. If the parser cannot be found for a tool, its calls are blocked rather than checked on the raw input.
//
// Why the Agents SDK wrapper does not use the SDK's own `needsApproval` or tool guardrails:
// - An SDK approval is a yes/no flag on the run state. A taintwall approval is bound to the exact call (a hash of the
//   arguments) and to a signed answer, and it runs the stored call. Mapping one onto the other would let an SDK
//   approval run a call the guard never approved.
// - Tool guardrails can allow or reject, but cannot change a tool's output, so they cannot redact it. And a check in
//   an input guardrail is separate from the run, so it would not get the guard's one-call-at-a-time order per run.
// Wrapping `invoke` keeps check, run and record in one `guard.call`.
import { AsyncLocalStorage } from "node:async_hooks";
import type { Guard, GuardedResult, ToolContext } from "../guard.js";
import { toModel } from "../guard.js";
import { anySignal } from "../util.js";
import type { Run } from "../types.js";

type Handler = (args: any, signal: AbortSignal) => unknown;
type Handlers = Record<string, Handler>;

const NON_TEXT = "[non-text content]";
const WITHHELD = "[result withheld: it could not be checked]";
const NOT_JSON = { status: "error", error: "the arguments are not valid JSON, so the tool did not run" };

/** A blocked reply for a failure in the guard or the adapter. The reason is safe to show; the error goes to the log. */
function failed(reason: string, err?: unknown) {
  console.warn(`taintwall: ${reason}`, err ?? "");
  return { status: "blocked", reason, message: "The safety check failed, so this action did not run." };
}

const own = (handlers: Handlers, name: string) => (Object.prototype.hasOwnProperty.call(handlers, name) ? handlers[name] : undefined);
const asString = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v) ?? "null");
const typeOf = (v: unknown) => (v !== null && typeof v === "object" ? (v as { type?: unknown }).type : undefined);

/** Parses a call's `arguments` string. A blank string means no arguments. */
function parseArgs(raw: unknown): { ok: true; args: unknown } | { ok: false } {
  if (raw === undefined || raw === null || (typeof raw === "string" && raw.trim() === "")) return { ok: true, args: {} };
  if (typeof raw !== "string") return { ok: true, args: raw };
  try { return { ok: true, args: JSON.parse(raw) }; } catch { return { ok: false }; }
}

/** Swaps media parts (images, files) for a marker before the guard sees a result, and puts them back after.
 *  The guard then redacts the text and JSON parts by structure, and a read that returns only media still taints
 *  (the marker is not empty). Media is passed through as it was: an image can carry text, but it is not changed. */
function splitMedia(raw: unknown, isMedia: (v: unknown) => boolean): { view: unknown; restore: (out: unknown) => unknown } {
  if (isMedia(raw)) return { view: NON_TEXT, restore: () => raw };
  if (!Array.isArray(raw) || !raw.some(isMedia)) return { view: raw, restore: (out) => out };
  const view = raw.map((p) => (isMedia(p) ? NON_TEXT : p));
  return {
    view,
    restore: (out) => {
      if (!Array.isArray(out) || out.length !== raw.length) throw new Error("result shape changed");
      return out.map((p, i) => (isMedia(raw[i]) ? raw[i] : p));
    },
  };
}

/** Runs one call through the guard, keeping media parts as they were. Never throws. */
async function guarded(guard: Guard, run: Run, tool: string, args: unknown, exec: (args: unknown, signal: AbortSignal) => unknown, isMedia: (v: unknown) => boolean): Promise<{ r: GuardedResult | null; out: unknown }> {
  let restore: (out: unknown) => unknown = (o) => o;
  try {
    const r = await guard.call(run, { tool, args }, async (a, signal) => {
      const s = splitMedia(await exec(a, signal), isMedia);
      restore = s.restore;
      return s.view;
    });
    if (r.status !== "ok") return { r, out: toModel(r) };
    try {
      return { r, out: restore(r.output) };
    } catch {
      // Never hand back the raw result if it could not be put back together after redaction.
      run.taint.tainted = true;
      run.taint.sources.push(tool);
      return { r, out: WITHHELD };
    }
  } catch (e) {
    // guard.call does not throw for tool errors; this is a failure in the guard itself. Fail closed.
    return { r: null, out: failed("the safety check threw an error", e) };
  }
}

/** The shared path of the Responses API and Chat Completions helpers: find the handler, parse, run through the guard.
 *  Returns what the model should see. */
async function runHandler(guard: Guard, run: Run, name: string, rawArgs: unknown, handlers: Handlers, isMedia: (v: unknown) => boolean): Promise<unknown> {
  const handler = own(handlers, name);
  if (!handler) return { status: "error", error: `unknown tool ${name}` };
  const parsed = parseArgs(rawArgs);
  if (!parsed.ok) return NOT_JSON;
  return (await guarded(guard, run, name, parsed.args, (a, signal) => handler(a, signal), isMedia)).out;
}

// ---------- Responses API ----------

/** A `function_call` output item from the Responses API (`response.output`). */
export interface ResponsesFunctionCall {
  type: "function_call";
  call_id: string;
  name: string;
  arguments: string;
  id?: string;
}

/** What goes back in the next request's `input`. `output` is a string, or a list of parts when a tool returned
 *  `input_image` or `input_file` parts. */
export interface ResponsesFunctionCallOutput {
  type: "function_call_output";
  call_id: string;
  // `any[]` so the item can go straight into the SDK's typed `input` list.
  output: string | any[];
}

/** The reply to a `custom_tool_call` item: custom tools are not supported, so it is always an error. */
export interface ResponsesCustomToolCallOutput {
  type: "custom_tool_call_output";
  call_id: string;
  output: string;
}

const isResponsesMedia = (v: unknown) => typeOf(v) === "input_image" || typeOf(v) === "input_file";

/** Runs one `function_call` item through the guard and returns its `function_call_output` item. */
export async function openaiFunctionCallOutput(guard: Guard, run: Run, item: ResponsesFunctionCall, handlers: Handlers): Promise<ResponsesFunctionCallOutput> {
  const out = await runHandler(guard, run, String(item.name ?? ""), item.arguments, handlers, isResponsesMedia);
  return { type: "function_call_output", call_id: item.call_id, output: Array.isArray(out) && out.some(isResponsesMedia) ? out : asString(out) };
}

/** All of a response's function calls, one after another (so taint from one is seen by the next). Pass
 *  `response.output` as it is. A `custom_tool_call` gets an error reply (the next request needs one for every call).
 *  Other items, including other tool calls (`computer_call`, `shell_call`, `apply_patch_call`, `mcp_call`), are
 *  skipped: they are not checked by the guard, and replying to them is up to you. */
export async function openaiFunctionCallOutputs(guard: Guard, run: Run, items: readonly unknown[], handlers: Handlers): Promise<Array<ResponsesFunctionCallOutput | ResponsesCustomToolCallOutput>> {
  const out: Array<ResponsesFunctionCallOutput | ResponsesCustomToolCallOutput> = [];
  for (const it of items) {
    if (typeOf(it) === "function_call") out.push(await openaiFunctionCallOutput(guard, run, it as ResponsesFunctionCall, handlers));
    else if (typeOf(it) === "custom_tool_call") {
      const c = it as { call_id: string; name?: string };
      out.push({ type: "custom_tool_call_output", call_id: c.call_id, output: asString({ status: "error", error: `custom tools are not supported, so ${String(c.name ?? "this tool")} did not run` }) });
    }
  }
  return out;
}

// ---------- Chat Completions ----------

/** One entry of a Chat Completions message's `tool_calls`. */
export interface ChatToolCall {
  id: string;
  type?: string;
  /** Missing for custom tool calls, which are not supported (they get an error reply). */
  function?: { name: string; arguments: string };
}

/** Runs one Chat Completions tool call through the guard and returns the `tool` message for it. */
export async function openaiChatToolMessage(guard: Guard, run: Run, call: ChatToolCall, handlers: Handlers) {
  const out = (call.type !== undefined && call.type !== "function") || !call.function
    ? { status: "error", error: `unsupported tool call type ${String(call.type)}` }
    // Tool messages carry text only, so nothing is treated as media here.
    : await runHandler(guard, run, String(call.function.name ?? ""), call.function.arguments, handlers, () => false);
  return { role: "tool" as const, tool_call_id: call.id, content: asString(out) };
}

/** All of a message's tool calls, one after another. */
export async function openaiChatToolMessages(guard: Guard, run: Run, calls: readonly ChatToolCall[], handlers: Handlers) {
  const out = [];
  for (const c of calls) out.push(await openaiChatToolMessage(guard, run, c, handlers));
  return out;
}

// ---------- Agents SDK ----------

type Invoke = (runContext: any, input: string, details?: any) => Promise<unknown>;
type NeedsApproval = (runContext: any, input: any, callId?: string) => Promise<boolean>;

/** The part of an Agents SDK FunctionTool the wrapper uses. */
interface AgentsFunctionTool {
  type: "function";
  name: string;
  invoke: Invoke;
  needsApproval?: NeedsApproval;
  deferLoading?: boolean;
}

/** The parts of `@openai/agents-core/utils/internal` the wrapper uses. Pass it yourself (`{ sdk }`) to skip the
 *  dynamic import, for example if your app loads the SDK through `require` or your package manager does not let
 *  taintwall reach `@openai/agents-core`. */
export interface AgentsSdkInternals {
  prepareFunctionToolInput: (tool: { invoke: Invoke; needsApproval?: NeedsApproval }, input: string) =>
    { result: { success: true; value: unknown } | { success: false; error: unknown } } | undefined;
  hasDynamicFunctionToolApprovalPolicy?: (tool: { needsApproval?: NeedsApproval }) => boolean;
}

export interface GuardAgentsOptions {
  sdk?: AgentsSdkInternals;
  /** Check a tool on its raw JSON input when the SDK has no parser for it. Only for tools whose `invoke` uses the
   *  JSON exactly as sent (hand-written tools that call JSON.parse). guardAgent sets it for MCP tools. Default false:
   *  such calls are blocked. */
  allowUnparsed?: boolean;
}

const GUARDED = Symbol.for("taintwall.openai.guarded");
const ORIGINAL = Symbol.for("taintwall.openai.original");
const GUARDED_AGENT = Symbol.for("taintwall.openai.guardedAgent");
const isAgentsMedia = (v: unknown) => typeOf(v) === "image" || typeOf(v) === "file";

let internals: Promise<AgentsSdkInternals | null> | undefined;
const loadInternals = (o: GuardAgentsOptions) => (o.sdk ? Promise.resolve(o.sdk) : (internals ??= import("@openai/agents-core/utils/internal").then((m) => m as unknown as AgentsSdkInternals, () => null)));

/** Parses a call's input the way the tool itself will. */
async function parseForTool(tool: AgentsFunctionTool, original: Invoke, input: string, o: GuardAgentsOptions):
  Promise<{ ok: true; args: unknown; input: string } | { ok: false; out: unknown }> {
  let prepared: ReturnType<AgentsSdkInternals["prepareFunctionToolInput"]>;
  try {
    const sdk = await loadInternals(o);
    prepared = sdk?.prepareFunctionToolInput({ invoke: original, needsApproval: tool.needsApproval }, input);
  } catch (e) {
    return { ok: false, out: failed("the tool's input could not be checked", e) };
  }
  if (prepared) {
    if (!prepared.result.success) return { ok: false, out: { status: "error", error: "the arguments do not match the tool's schema, so the tool did not run" } };
    const args = prepared.result.value;
    // The tool runs with the parsed value, so the guard checked exactly what runs (defaults filled in, values coerced).
    let json: string | undefined;
    try { json = JSON.stringify(args); } catch { json = undefined; }
    if (json === undefined) return { ok: false, out: failed("the tool's parsed input is not plain JSON") };
    return { ok: true, args, input: json };
  }
  if (!o.allowUnparsed) {
    return { ok: false, out: failed(`no input parser was found for ${tool.name}, so the guard cannot check the value it would run with. Is it from another copy of @openai/agents? Pass { sdk: await import("@openai/agents-core/utils/internal") }`) };
  }
  const p = parseArgs(input);
  return p.ok ? { ok: true, args: p.args, input } : { ok: false, out: NOT_JSON };
}

function wrapTool<T extends { type: string; name: string }>(guard: Guard, current: (runContext: any) => Run, t: T, o: GuardAgentsOptions): T {
  if (t?.type !== "function" || typeof (t as unknown as AgentsFunctionTool).invoke !== "function") {
    throw new Error(`taintwall: ${t?.name} is a ${t?.type} tool; only function tools can be guarded (the guard cannot see the calls of hosted tools). Leave it out, or use it in an agent without guarded tools.`);
  }
  if ((t as Record<PropertyKey, unknown>)[GUARDED]) throw new Error(`taintwall: ${t.name} is already guarded`);
  const tool = t as unknown as AgentsFunctionTool;
  if (tool.deferLoading) throw new Error(`taintwall: ${t.name} uses deferLoading; tool search loads tools outside the guard, so it is not supported`);
  const original = tool.invoke;
  // The SDK puts an MCP tool's server and definition on its invoke, under a global symbol.
  const source = (original as unknown as Record<PropertyKey, unknown>)[MCP_SOURCE] as { server?: unknown; definition?: { name?: unknown } } | undefined;
  const mcp = source?.server ? { server: source.server, tool: String(source.definition?.name ?? tool.name) } : null;
  const invoke = async (runContext: unknown, input: string, details?: { signal?: AbortSignal } & Record<PropertyKey, unknown>) => {
    let run: Run;
    try { run = current(runContext); } catch (e) { return asString(failed("could not get the run for this call", e)); }
    const parsed = await parseForTool(tool, original, input, o);
    if (!parsed.ok) return asString(parsed.out);
    const { r, out } = await guarded(guard, run, tool.name, parsed.args, (_a, signal) => {
      const sdkSignal = details?.signal;
      const d = details ? { ...details, signal: sdkSignal ? anySignal([sdkSignal, signal]) : signal } : { signal };
      // An MCP tool gets a one-use pass for its own server and tool name, so the locked server (see guardAgent) lets
      // this one call through. Other guarded tools get no pass: an unguarded agent run inside them stays locked out.
      if (!mcp) return original.call(tool, runContext, parsed.input, d);
      return mcpGate.run({ server: mcp.server, tool: mcp.tool, used: false }, () => original.call(tool, runContext, parsed.input, d));
    }, isAgentsMedia);
    // The SDK cancelled the call (its own signal): keep its behaviour and throw, without handing back any result.
    if (r?.status === "error" && details?.signal?.aborted) throw details.signal.reason ?? new Error("tool call cancelled");
    return r?.status === "ok" ? out : asString(out);
  };
  // Keep the SDK's metadata on the original invoke (MCP tools carry their source and approval binding there).
  for (const key of Reflect.ownKeys(original)) {
    if (key === "length" || key === "name" || key === "prototype") continue;
    Object.defineProperty(invoke, key, Object.getOwnPropertyDescriptor(original, key)!);
  }
  // Copy every own property (symbols too), so SDK metadata on the tool is kept; invoke changes, and so does a
  // conditional needsApproval, which then gets the parsed input (as it would without the wrapper).
  const copy = Object.create(Object.getPrototypeOf(t), Object.getOwnPropertyDescriptors(t)) as T;
  Object.defineProperty(copy, "invoke", { value: invoke, enumerable: true, writable: true, configurable: true });
  const na = tool.needsApproval;
  if (typeof na === "function") {
    const needsApproval: NeedsApproval = async (runContext, input, callId) => {
      const sdk = await loadInternals(o);
      if (sdk?.hasDynamicFunctionToolApprovalPolicy && !sdk.hasDynamicFunctionToolApprovalPolicy({ needsApproval: na })) return na.call(tool, runContext, input, callId);
      let value = input;
      if (typeof input === "object" && input !== null) {
        const p = sdk?.prepareFunctionToolInput({ invoke: original, needsApproval: na }, JSON.stringify(input));
        if (p?.result.success) value = p.result.value;
      }
      return na.call(tool, runContext, value, callId);
    };
    Object.defineProperty(copy, "needsApproval", { value: needsApproval, enumerable: true, writable: true, configurable: true });
  }
  Object.defineProperty(copy, GUARDED, { value: true });
  Object.defineProperty(copy, ORIGINAL, { value: { tool, invoke: original } });
  return copy;
}

/** Wraps Agents SDK function tools (from `tool()`) so every call goes through the guard. Pass the run, or a function
 *  that returns it from the SDK's run context (for an agent that lives across turns). Returns copies; your tools are
 *  not changed. Throws for any tool that is not a function tool (hosted tools like web search run on OpenAI's side,
 *  so the guard cannot see their calls or results), for a tool that is already wrapped, and for a deferred tool.
 *  MCP tools from an agent's `mcpServers` are not in this list: use guardAgent for them. */
export function guardAgentsTools<T extends { type: string; name: string }>(guard: Guard, runOrGet: Run | ((runContext: any) => Run), tools: T[], o: GuardAgentsOptions = {}): T[] {
  const current = typeof runOrGet === "function" ? runOrGet : () => runOrGet;
  return tools.map((t) => wrapTool(guard, current, t, o));
}

interface AgentLike {
  name?: string;
  tools: Array<{ type: string; name: string }>;
  mcpServers?: unknown[];
  handoffs?: unknown[];
  getMcpTools?: (...args: any[]) => Promise<Array<{ type: string; name: string }>>;
  getEnabledHandoffs?: (...args: any[]) => Promise<unknown[]>;
  clone?: (config: any) => unknown;
}

const isGuarded = (t: unknown) => !!(t as Record<PropertyKey, unknown> | null)?.[GUARDED];

/** A one-use pass for one MCP server and tool, set only around a guarded MCP tool's own call (or an approved call
 *  run by mcpExecutors). The locked server uses it up on the first call it lets through. */
interface McpTicket { server: unknown; tool: string; used: boolean }
const mcpGate = new AsyncLocalStorage<McpTicket>();
const MCP_SOURCE = Symbol.for("openai.agents.core.mcpToolSource");
const LOCKED = Symbol.for("taintwall.openai.lockedMcpServer");

/** Locks an MCP server object in place: its callTool and callToolResult refuse any call that did not come through a
 *  guarded tool. So a copy of a guarded agent (clone, spread, Agent.create with the same servers), or any other agent
 *  that shares the server, fails closed instead of calling the server unguarded. */
function lockMcpServer(server: unknown) {
  const srv = server as Record<PropertyKey, unknown>;
  if (!srv || typeof srv !== "object" || srv[LOCKED]) return;
  for (const key of ["callTool", "callToolResult"]) {
    const fn = srv[key];
    if (typeof fn !== "function") continue;
    Object.defineProperty(srv, key, {
      configurable: true, enumerable: false, writable: true,
      value: function (this: unknown, ...args: unknown[]) {
        const ticket = mcpGate.getStore();
        if (ticket && !ticket.used && ticket.server === srv && ticket.tool === args[0]) ticket.used = true;
        else {
          return Promise.reject(new Error(`taintwall: MCP server ${String(srv.name)} is locked by guardAgent, and this call did not go through a guarded agent, so it did not run. Call guardAgent on the agent that uses it.`));
        }
        return (fn as (...a: unknown[]) => unknown).apply(this === undefined ? srv : this, args);
      },
    });
  }
  Object.defineProperty(srv, LOCKED, { value: true });
}

const handoffTarget = (h: unknown) => ((h as { agent?: unknown })?.agent ?? h) as AgentLike & Record<PropertyKey, unknown>;
function checkHandoff(agent: AgentLike, h: unknown) {
  const target = handoffTarget(h);
  if (target && typeof target === "object" && !target[GUARDED_AGENT] && ((target.tools?.length ?? 0) > 0 || (target.mcpServers?.length ?? 0) > 0)) {
    throw new Error(`taintwall: agent ${String(agent.name)} hands off to ${String(target.name)}, which has tools but is not guarded. Call guardAgent on it first.`);
  }
}

const setHidden = (o: object, key: PropertyKey, value: unknown) => Object.defineProperty(o, key, { value, configurable: true, enumerable: false, writable: true });

/** Guards an Agents SDK agent in place and returns it: its function tools (tools already wrapped are kept), and the
 *  MCP tools its `mcpServers` list for each run. Its MCP servers are locked, so they refuse calls that skip the guard.
 *  `agent.clone()` returns a guarded clone. Throws for hosted tools, and for a handoff to an agent with tools that is
 *  not guarded (checked now and again on every turn, so a handoff added later is caught too). */
export function guardAgent<A extends AgentLike>(guard: Guard, runOrGet: Run | ((runContext: any) => Run), agent: A, o: GuardAgentsOptions = {}): A {
  const a = agent as A & Record<PropertyKey, unknown>;
  if (a[GUARDED_AGENT]) throw new Error(`taintwall: agent ${String(agent.name)} is already guarded`);
  for (const h of agent.handoffs ?? []) checkHandoff(agent, h);
  const current = typeof runOrGet === "function" ? runOrGet : () => runOrGet;
  agent.tools = agent.tools.map((t) => (isGuarded(t) ? t : wrapTool(guard, current, t, o)));
  if ((agent.mcpServers?.length ?? 0) > 0) {
    if (typeof agent.getMcpTools !== "function") throw new Error("taintwall: this agent has mcpServers but no getMcpTools method, so its MCP tools cannot be guarded");
    for (const srv of agent.mcpServers!) lockMcpServer(srv);
  }
  if (typeof agent.getMcpTools === "function") {
    const getMcpTools = agent.getMcpTools;
    // Servers added after guardAgent are locked on first use too. MCP tools send the JSON as it came from the model,
    // so checking the raw input is exact for them.
    setHidden(agent, "getMcpTools", async function (this: AgentLike, ...args: unknown[]) {
      for (const srv of this.mcpServers ?? []) lockMcpServer(srv);
      return (await getMcpTools.apply(this, args)).map((t) => (isGuarded(t) ? t : wrapTool(guard, current, t, { ...o, allowUnparsed: true })));
    });
  }
  if (typeof agent.getEnabledHandoffs === "function") {
    const getEnabledHandoffs = agent.getEnabledHandoffs;
    setHidden(agent, "getEnabledHandoffs", async function (this: AgentLike, ...args: unknown[]) {
      const list = await getEnabledHandoffs.apply(this, args);
      for (const h of list) checkHandoff(this, h);
      return list;
    });
  }
  if (typeof agent.clone === "function") {
    const clone = agent.clone;
    setHidden(agent, "clone", function (this: AgentLike, config: unknown) {
      return guardAgent(guard, runOrGet, clone.call(this, config) as AgentLike, o);
    });
  }
  Object.defineProperty(a, GUARDED_AGENT, { value: true });
  return agent;
}

/** Executors for guard.decide that run approved calls with the Agents SDK tools themselves, so the tool's schema is
 *  applied as usual. `makeRunContext` builds the SDK run context the tool gets, e.g. `() => new RunContext(myContext)`.
 *  Accepts the original tools or the wrapped ones. Only function tools; MCP tools need their own executor. */
export function agentsExecutors(tools: Array<{ type: string; name: string }>, makeRunContext: (ctx: ToolContext) => unknown): Record<string, (args: unknown, ctx: ToolContext) => Promise<unknown>> {
  const out: Record<string, (args: unknown, ctx: ToolContext) => Promise<unknown>> = {};
  for (const t of tools) {
    const orig = (t as Record<PropertyKey, unknown>)[ORIGINAL] as { tool: AgentsFunctionTool; invoke: Invoke } | undefined;
    const tool = orig?.tool ?? (t as unknown as AgentsFunctionTool);
    const invoke = orig?.invoke ?? tool.invoke;
    if (t.type !== "function" || typeof invoke !== "function") throw new Error(`taintwall: ${t.name} is not a function tool`);
    out[t.name] = (args, ctx) => invoke.call(tool, makeRunContext(ctx), JSON.stringify(args ?? {}), { signal: ctx.signal });
  }
  return out;
}

/** Executors for guard.decide that run approved MCP calls on a server that guardAgent locked. Each opens the lock for
 *  exactly the approved call. Pass the tool names as the guard sees them; if the agent uses `includeServerInToolNames`,
 *  pass a map from that name to the server's own tool name. */
export function mcpExecutors(server: { callTool: (name: string, args: Record<string, unknown> | null) => Promise<unknown> }, tools: string[] | Record<string, string>): Record<string, (args: unknown, ctx: ToolContext) => Promise<unknown>> {
  const names: Record<string, string> = Array.isArray(tools) ? Object.fromEntries(tools.map((t) => [t, t])) : tools;
  const out: Record<string, (args: unknown, ctx: ToolContext) => Promise<unknown>> = {};
  for (const [guardName, raw] of Object.entries(names)) {
    out[guardName] = (args) => mcpGate.run({ server, tool: raw, used: false }, () => server.callTool(raw, (args ?? {}) as Record<string, unknown>));
  }
  return out;
}
