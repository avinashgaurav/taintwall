// LangChain.js and LangGraph.js adapter (`@langchain/core`). Wraps tools made with `tool()` or any StructuredTool, so
// every call goes through the guard. No import of `@langchain/core`: tools are matched by shape, so two copies of
// LangChain in one app cannot switch the guard off.
//
//   import { guardLangChainTools } from "taintwall/adapters/langchain";
//   const tools = guardLangChainTools(guard, run, [searchInbox, sendEmail]);
//   const model = llm.bindTools(tools);            // or new ToolNode(tools), or createAgent({ model, tools })
//
// An agent that lives across turns: pass a function that returns the current run, and start one run per turn with the
// conversation's taint, as usual.
//
// How it works: each tool is copied (the copy keeps the original as its prototype, so name, schema and description are
// the same) and its `_call` is replaced. LangChain checks the input against the schema first and then calls `_call`
// with the parsed input, so the guard sees exactly the arguments that will run. Calls go through guard.call: calls in
// one run go one at a time, reads taint the run, and results are redacted.
//
// A call that needs approval or is blocked does not run: the tool returns a message that tells the model it is waiting
// for a person (or was refused). Pass `onApproval` to do something else instead, such as pausing a LangGraph graph
// with interrupt() (see docs/adapters.md).
import type { Guard, GuardedResult } from "../guard.js";
import { toModel } from "../guard.js";
import { redactDeep } from "../redact.js";
import type { InjectionScore, Run } from "../types.js";
import { anySignal } from "../util.js";

/** The parts of a LangChain tool the adapter needs. Every StructuredTool (and so every `tool()`) has them. */
export interface LangChainToolLike {
  name: string;
  responseFormat?: string;
  invoke: (...args: any[]) => unknown;
}

export interface ApprovalInfo {
  tool: string;
  args: unknown;
  approvalId: string;
  reason: string;
  injection: InjectionScore | null;
}

export interface LangChainGuardOptions {
  /** Called instead of returning the "waiting for approval" message. What it returns goes back as the tool's result.
   *  With LangGraph, call interrupt() here to pause the graph until a person answers. */
  onApproval?: (info: ApprovalInfo, config: unknown) => unknown;
}

type CallFn = (arg: unknown, runManager?: unknown, config?: Record<string, unknown>) => unknown;

const NON_TEXT = "[non-text content]";
const WITHHELD = "[result withheld: it could not be checked]";
const COMMAND_WITHHELD = "[result withheld: taintwall cannot check a LangGraph Command result, so it was not applied]";
const FAILED = JSON.stringify({ status: "blocked", message: "The safety check failed, so this action did not run." });
// Content blocks that carry media. They are passed through as they are (redacting base64 would break them), but a
// read that returns one still taints the run.
const MEDIA = new Set(["image", "image_url", "file", "audio", "video", "input_audio", "document"]);

const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object";
const isGen = (v: unknown): v is AsyncGenerator<unknown, unknown> =>
  isObj(v) && typeof (v as any)[Symbol.asyncIterator] === "function" && typeof (v as any).next === "function";
const isBlocks = (v: unknown): v is Record<string, unknown>[] => Array.isArray(v) && v.length > 0 && v.every((b) => isObj(b) && "type" in b);
const isTextBlock = (b: Record<string, unknown>) => b.type === "text" && typeof b.text === "string";
const isMedia = (b: Record<string, unknown>) => typeof b.type === "string" && MEDIA.has(b.type);
// A ToolMessage a tool returns itself (LangChain's own isDirectToolOutput check).
const isMessage = (v: unknown): v is Record<string, any> => isObj(v) && (v as any).lc_direct_tool_output === true;
// A LangGraph Command (LangGraph's own isCommand check).
const isCommand = (v: unknown) => isObj(v) && (v as any).lg_name === "Command";
// LangGraph's interrupt() and similar signals are errors that must reach the graph untouched.
const isBubbleUp = (e: unknown) => isObj(e) && (e as any).is_bubble_up === true;

interface View { values: unknown; rebuild: (redacted: unknown) => unknown }

/** Splits tool content into what the guard checks (`values`) and a way to put the redacted values back. */
function viewContent(content: unknown): View {
  if (!isBlocks(content)) return { values: content, rebuild: (r) => r };     // a string or plain data: the guard's structured path
  // One value per block: text as text, media as a marker (it still counts as outside content), any other block as
  // data, so its keys guide redaction.
  const values = content.map((b) => (isTextBlock(b) ? b.text : isMedia(b) ? NON_TEXT : b));
  if (values.every((v) => typeof v === "string" && v.trim() === "")) return { values: "", rebuild: () => content };
  return {
    values,
    rebuild: (r) => {
      const out = r as unknown[];
      if (!Array.isArray(out) || out.length !== content.length) throw new Error("redacted blocks do not line up");
      return content.map((b, i) => (isTextBlock(b) ? { ...b, text: String(out[i]) } : isMedia(b) ? b : out[i]));
    },
  };
}

/** The same for a whole tool output, which may be a ToolMessage or a [content, artifact] pair. */
function viewOutput(out: unknown, pair: boolean): View {
  if (pair && Array.isArray(out) && out.length === 2) {
    // The artifact is not sent to the model, so it is passed through; but any artifact from a read taints the run.
    const [content, artifact] = out;
    const inner = viewContent(content);
    const hasArtifact = artifact !== undefined && artifact !== null;
    return {
      values: hasArtifact ? [inner.values, NON_TEXT] : inner.values,
      rebuild: (r) => [inner.rebuild(hasArtifact ? (r as unknown[])[0] : r), artifact],
    };
  }
  if (isMessage(out)) {
    const inner = viewContent(out.content);
    const hasArtifact = out.artifact !== undefined && out.artifact !== null;
    return {
      values: hasArtifact ? [inner.values, NON_TEXT] : inner.values,
      rebuild: (r) => {
        // Built with the message's own class, so no LangChain import is needed.
        const Ctor = out.constructor as new (f: Record<string, unknown>) => unknown;
        return new Ctor({
          content: inner.rebuild(hasArtifact ? (r as unknown[])[0] : r), artifact: out.artifact, tool_call_id: out.tool_call_id,
          name: out.name, status: out.status, id: out.id, metadata: out.metadata,
        });
      },
    };
  }
  return viewContent(out);
}

/** Wraps LangChain tools so every call goes through the guard. Use the returned tools, not the originals. */
export function guardLangChainTools<T extends LangChainToolLike>(guard: Guard, runOrGet: Run | (() => Run), tools: T[], o: LangChainGuardOptions = {}): T[] {
  return tools.map((t) => guardLangChainTool(guard, runOrGet, t, o));
}

/** Wraps one LangChain tool. */
export function guardLangChainTool<T extends LangChainToolLike>(guard: Guard, runOrGet: Run | (() => Run), t: T, o: LangChainGuardOptions = {}): T {
  const current = typeof runOrGet === "function" ? runOrGet : () => runOrGet;
  const original = (t as unknown as { _call?: CallFn })._call;
  // Fail closed: a tool without _call (a runnable turned into a tool, say) would not go through the check.
  if (typeof original !== "function" || typeof t.name !== "string") {
    throw new Error(`taintwall: cannot guard ${JSON.stringify((t as { name?: unknown })?.name ?? "this tool")}: it is not a LangChain StructuredTool (no _call method).`);
  }
  const name = t.name;
  const exec: CallFn = original;
  const wrapped = Object.create(t) as T;

  async function guardedCall(this: T, arg: unknown, runManager?: any, config?: Record<string, unknown>): Promise<unknown> {
    const self = this ?? wrapped;
    const pair = self.responseFormat === "content_and_artifact";
    const asOutput = (content: unknown) => (pair ? [content, undefined] : content);
    let view: View | undefined;
    let ran = false;
    let bubble: unknown;
    let r: GuardedResult;
    try {
      const run = current();
      r = await guard.call(run, { tool: name, args: arg }, async (a, signal) => {
        // Stop the tool when either LangChain's signal or the guard's (time limit, kill switch) fires.
        const own = config?.signal as AbortSignal | undefined;
        const cfg = { ...(config ?? {}), signal: own ? anySignal([own, signal]) : signal };
        ran = true;
        try {
          let out = await exec.call(self, a, runManager, cfg);
          if (isGen(out)) out = await consume(out, runManager);
          if (isCommand(out)) return COMMAND_WITHHELD;
          view = viewOutput(out, pair);
          return view.values;
        } catch (e) {
          if (isBubbleUp(e)) bubble = e;
          throw e;
        }
      });
    } catch {
      // The guard itself failed. If the tool already ran, its result was never checked: withhold it.
      if (ran) { try { const run = current(); run.taint.tainted = true; run.taint.sources.push(name); } catch { /* nothing more to do */ } }
      return asOutput(ran ? WITHHELD : FAILED);
    }

    if (bubble !== undefined) throw bubble;                     // LangGraph interrupt(): let the graph pause
    if (r.status === "ok") {
      if (r.output === COMMAND_WITHHELD) return asOutput(COMMAND_WITHHELD);
      if (!view) return asOutput(WITHHELD);
      try { return view.rebuild(r.output); } catch { return asOutput(WITHHELD); }
    }
    if (r.status === "error") throw new Error(r.error);        // already redacted; LangChain turns it into an error message
    if (r.status === "needs_approval" && o.onApproval) {
      return asOutput(await o.onApproval({ tool: name, args: arg, approvalId: r.approvalId, reason: r.reason, injection: r.injection }, config));
    }
    return asOutput(JSON.stringify(toModel(r)));
  }

  Object.defineProperty(wrapped, "_call", { value: guardedCall, writable: true, configurable: true, enumerable: false });
  return wrapped;
}

/** Reads a streamed tool result the way LangChain does: chunks go to the callbacks (redacted here), the generator's
 *  return value is the result. */
async function consume(gen: AsyncGenerator<unknown, unknown>, runManager: any): Promise<unknown> {
  try {
    let step = await gen.next();
    while (!step.done) {
      try { await runManager?.handleToolEvent?.(redactDeep(step.value)); } catch (e) { await runManager?.handleToolError?.(e); }
      step = await gen.next();
    }
    return step.value;
  } finally {
    await gen.return?.(undefined);
  }
}
