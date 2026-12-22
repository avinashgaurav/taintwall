// Google ADK adapter (`@google/adk`, ADK for TypeScript). A plugin that checks every tool call before it runs and
// records its result after, using the plugin's beforeToolCallback and afterToolCallback.
//
//   import { adkGuard } from "taintwall/adapters/adk";
//   const runner = new InMemoryRunner({ agent, plugins: [await adkGuard(guard, run)] });
//
// One Runner often serves many sessions. Pass a function that returns the run for a call instead: it gets the tool's
// context (session id, user id, invocation id). A call with no run is blocked.
//   const plugin = await adkGuard(guard, (ctx) => runs.get(ctx.sessionId));
//
// A call that needs approval or is blocked does not run: the plugin returns a result that tells the model it is
// waiting for a person (or was refused), and ADK uses it in place of the tool's result. Results from tools that read
// outside text taint the run, and results are redacted by key and by text.
//
// Parallel calls: ADK runs a turn's tool calls at once. So when a call is checked while a call that reads outside text
// is being checked or is still running in the same run, the run is treated as tainted right away. That fails closed:
// the result is the same as checking them one after another.
//
// Order: ADK stops at the first plugin that returns a value, and runs plugins before the agent's own callbacks. This
// plugin must be first in `plugins`, so it sees every call and every raw result: a run where it is not first fails.
//
// Input is frozen once a call is allowed. ADK hands the same input object to later plugins, the agent's own
// callbacks and the tool, so a change made after the check would run unchecked. Frozen, a change throws (in strict
// code, which ES modules and classes always are) and the call fails instead. A callback that adds to the input must
// run before this plugin, or copy it.
//
// Nothing is imported from @google/adk until adkGuard runs, not even types, so the package stays an optional peer.
import type { Guard } from "../guard.js";
import { toModel } from "../guard.js";
import { emptyResult } from "../policy.js";
import { redactDeep } from "../redact.js";
import type { Run, ToolCall } from "../types.js";

/** The parts of an ADK tool the plugin reads. */
export interface AdkTool { name: string; isLongRunning?: boolean }
/** The parts of an ADK tool context the plugin reads (it is ADK's `Context`). */
export interface AdkToolContext { invocationId: string; sessionId?: string; userId?: string; agentName?: string; functionCallId?: string }
interface InvocationContext { invocationId: string; pluginManager?: { getPlugins?(): readonly unknown[] } }
type Result = Record<string, unknown>;

/** The parts of `@google/adk` the plugin uses. Pass it yourself to skip the dynamic import (or in tests). */
export interface AdkSdk {
  BasePlugin: abstract new (name: string) => object;
}

export interface AdkGuardOptions {
  sdk?: AdkSdk;
  /** Plugin name. ADK needs names to be unique in one Runner. Default "taintwall". */
  name?: string;
}

/** What adkGuard returns: an ADK BasePlugin. Written out here (not imported from @google/adk) so that the types work
 *  without the package installed; it has every BasePlugin callback, so it fits ADK's `plugins: BasePlugin[]`. */
export interface AdkGuardPlugin {
  readonly name: string;
  beforeRunCallback(p: { invocationContext: InvocationContext }): Promise<undefined>;
  afterRunCallback(p: { invocationContext: InvocationContext }): Promise<void>;
  onRunErrorCallback(p: { invocationContext: InvocationContext; error: Error }): Promise<void>;
  beforeToolCallback(p: { tool: AdkTool; toolArgs: Record<string, unknown>; toolContext: AdkToolContext }): Promise<Result | undefined>;
  afterToolCallback(p: { tool: AdkTool; toolArgs: Record<string, unknown>; toolContext: AdkToolContext; result: Result }): Promise<Result | undefined>;
  // The other BasePlugin callbacks. The plugin does not change what they do.
  onUserMessageCallback(p: any): Promise<any>;
  onEventCallback(p: any): Promise<any>;
  close(): Promise<void>;
  onAgentErrorCallback(p: any): Promise<void>;
  beforeAgentCallback(p: any): Promise<any>;
  afterAgentCallback(p: any): Promise<any>;
  beforeNodeCallback(p: any): Promise<unknown>;
  afterNodeCallback(p: any): Promise<unknown>;
  beforeModelCallback(p: any): Promise<any>;
  afterModelCallback(p: any): Promise<any>;
  onModelErrorCallback(p: any): Promise<any>;
  beforeToolSelection(p: any): Promise<any>;
  beforeContextCompaction(p: any): Promise<void>;
  afterContextCompaction(p: any): Promise<void>;
  onToolErrorCallback(p: any): Promise<any>;
}

const NON_TEXT = "[non-text content]";
const WITHHELD = "[result withheld: it could not be checked]";
const CHANGED = "[result withheld: the tool's input changed after the safety check]";

type Found = { path: (string | number)[]; value: unknown }[];
interface Entry { call: ToolCall; run: Run; args: string; invocation: string; checking: boolean }

// Freezes plain objects and arrays all the way down. Other objects (dates, buffers) are left as they are: guard.check
// already blocks input that is not plain JSON.
function deepFreeze(v: unknown, depth = 0): void {
  if (depth > 64 || v === null || typeof v !== "object" || Object.isFrozen(v)) return;
  if (!Array.isArray(v)) { const proto = Object.getPrototypeOf(v); if (proto !== Object.prototype && proto !== null) return; }
  for (const x of Object.values(v)) deepFreeze(x, depth + 1);
  Object.freeze(v);
}

const isBinary = (v: unknown) => v instanceof ArrayBuffer || ArrayBuffer.isView(v);

// Swaps binary values and `inlineData` (images, audio, files) for a placeholder, so they are not redacted as text (a
// base64 image can look like a card number) and still count as outside content. Returns where they were.
function maskBinary(v: unknown, path: (string | number)[] = [], found: Found = [], depth = 0): { masked: unknown; found: Found } {
  if (depth > 64 || v === null || typeof v !== "object") return { masked: v, found };
  if (isBinary(v)) { found.push({ path, value: v }); return { masked: NON_TEXT, found }; }
  if (Array.isArray(v)) return { masked: v.map((x, i) => maskBinary(x, [...path, i], found, depth + 1).masked), found };
  const proto = Object.getPrototypeOf(v);
  if (proto !== Object.prototype && proto !== null) return { masked: v, found };
  const out: Record<string, unknown> = {};
  for (const [k, x] of Object.entries(v)) {
    if (k === "inlineData" && x !== null && typeof x === "object") { found.push({ path: [...path, k], value: x }); out[k] = NON_TEXT; }
    else out[k] = maskBinary(x, [...path, k], found, depth + 1).masked;
  }
  return { masked: out, found };
}

function unmask(v: unknown, found: Found): unknown {
  if (!found.length) return v;
  const root = { v };
  for (const f of found) {
    let at: any = root;
    const keys: (string | number)[] = ["v", ...f.path];
    for (const k of keys.slice(0, -1)) at = at?.[k];
    if (at && typeof at === "object" && at[keys[keys.length - 1]!] === NON_TEXT) at[keys[keys.length - 1]!] = f.value;
  }
  return root.v;
}

export async function adkGuard(guard: Guard, runOrGet: Run | ((ctx: AdkToolContext) => Run | undefined), o: AdkGuardOptions = {}): Promise<AdkGuardPlugin> {
  const sdk = o.sdk ?? ((await import("@google/adk")) as unknown as AdkSdk);
  const current = typeof runOrGet === "function" ? runOrGet : () => runOrGet;
  // Calls being checked or running, keyed by their tool context (ADK passes the same object to both callbacks).
  const running = new Map<object, Entry>();
  // Calls this plugin answered (approval or block): their after callback carries our own answer.
  const answered = new WeakSet<object>();

  const taint = (run: Run, tool: string) => { run.taint.tainted = true; run.taint.sources.push(tool); };
  const blocked = (reason: string) => toModel({ status: "blocked", code: "policy", reason }) as Result;

  // Calls of this invocation that never reported back (it ended or failed first): a read among them may have brought
  // outside text in, so its run is treated as tainted.
  const prune = (invocation: string) => {
    for (const [key, { call, run, checking, invocation: of }] of running) {
      if (of !== invocation) continue;
      if (!checking && guard.policy.isTaintSource(call.tool)) taint(run, call.tool);
      running.delete(key);
    }
  };

  class TaintwallPlugin extends sdk.BasePlugin {
    declare readonly name: string;

    async beforeRunCallback({ invocationContext }: { invocationContext: InvocationContext }) {
      prune(invocationContext.invocationId);
      // A plugin before this one could answer for a call or a result, and this plugin would never see it.
      const plugins = invocationContext.pluginManager?.getPlugins?.();
      if (plugins && plugins[0] !== this) {
        throw new Error(`taintwall: the ${this.name} plugin must be first in the Runner's plugins, so that it sees every tool call and result.`);
      }
      return undefined;
    }

    async afterRunCallback({ invocationContext }: { invocationContext: InvocationContext }) {
      prune(invocationContext.invocationId);
    }

    // afterRunCallback does not run when the run fails.
    async onRunErrorCallback({ invocationContext }: { invocationContext: InvocationContext; error: Error }) {
      prune(invocationContext.invocationId);
    }

    async beforeToolCallback({ tool, toolArgs, toolContext }: { tool: AdkTool; toolArgs: Record<string, unknown>; toolContext: AdkToolContext }) {
      const call: ToolCall = { tool: tool.name, args: toolArgs };
      let run: Run | undefined;
      try { run = current(toolContext); } catch { run = undefined; }
      if (!run) { answered.add(toolContext); return blocked("no run was found for this call, so the safety check could not run"); }
      for (const other of running.values()) {
        // A read is being checked or still running in this run: its text may come back before this call's effects.
        if (other.run.taint === run.taint && guard.policy.isTaintSource(other.call.tool) && !run.taint.tainted) taint(run, other.call.tool);
      }
      // Registered before guard.check is awaited: ADK starts all of a turn's calls together, and the calls checked
      // while this one waits must see it.
      const entry: Entry = { call, run, args: "", invocation: toolContext.invocationId, checking: true };
      running.set(toolContext, entry);
      try {
        entry.args = JSON.stringify(toolArgs);
        const d = await guard.check(run, call);
        if (d.action === "allow") {
          entry.checking = false;
          deepFreeze(toolArgs);
          return undefined;
        }
        running.delete(toolContext);
        answered.add(toolContext);
        const r = d.action === "approve"
          ? { status: "needs_approval" as const, approvalId: d.approvalId, reason: d.reason, injection: d.injection }
          : { status: "blocked" as const, code: d.code, reason: d.reason };
        return toModel(r) as Result;
      } catch {
        running.delete(toolContext);
        answered.add(toolContext);
        return { status: "blocked", message: "The safety check failed, so this action did not run." };
      }
    }

    async afterToolCallback({ tool, toolArgs, toolContext, result }: { tool: AdkTool; toolArgs: Record<string, unknown>; toolContext: AdkToolContext; result: Result }) {
      if (answered.has(toolContext)) return undefined;   // our own approval or block answer
      let entry = running.get(toolContext);
      running.delete(toolContext);
      if (!entry || entry.checking) {
        // A result this plugin did not see the call for (a run that was pruned, say). Record it all the same, so a
        // read still taints and is redacted.
        let run: Run | undefined;
        try { run = current(toolContext); } catch { run = undefined; }
        const call: ToolCall = { tool: tool.name, args: toolArgs };
        if (!run) return guard.policy.isTaintSource(tool.name) ? { error: WITHHELD } : undefined;
        let args = "";
        try { args = JSON.stringify(toolArgs); } catch { /* compared below, and fails safe */ }
        entry = { call, run, args, invocation: toolContext.invocationId, checking: false };
      }
      const { call, run } = entry;
      let masked: unknown = result;
      let found: Found = [];
      try {
        // Something after this plugin changed the input in place: the tool ran with input the check did not see.
        if (JSON.stringify(toolArgs) !== entry.args) {
          taint(run, call.tool);
          return { error: CHANGED };
        }
        // A long-running tool's real result comes back later as a new message, which no plugin sees. Fail closed.
        if (tool.isLongRunning && guard.policy.isTaintSource(call.tool)) taint(run, call.tool);
        ({ masked, found } = maskBinary(result));
        // ADK wraps a plain value as { result }. A result with nothing in it is recorded as empty, so it does not taint.
        const keys = masked !== null && typeof masked === "object" ? Object.keys(masked) : [];
        const inner = keys.length === 1 && keys[0] === "result" ? (masked as Result).result : masked;
        const empty = emptyResult(inner);
        // Errors are recorded the same way: an error from a tool that reads outside text can quote it.
        const seen = await guard.observe(run, call, empty ? "" : masked);
        if (empty || JSON.stringify(seen.output) === JSON.stringify(masked)) return undefined;
        return unmask(seen.output, found) as Result;
      } catch {
        // Could not record it: fail safe, as the guard does for its own calls. Taint the run, and redact the result
        // here; if even that fails, withhold it.
        taint(run, call.tool);
        try {
          return unmask(redactDeep(found.length ? masked : result), found) as Result;
        } catch {
          return { error: WITHHELD };
        }
      }
    }
  }

  return new TaintwallPlugin(o.name ?? "taintwall") as unknown as AdkGuardPlugin;
}
