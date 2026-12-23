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
// for a person (or was refused). Pass `onApproval` to do something else instead, such as interruptApprovals (below) to
// pause a LangGraph graph with interrupt() (see docs/adapters.md). What onApproval returns is redacted too.
import { createHmac, randomBytes } from "node:crypto";
import type { ApprovalAnswer } from "../approvals.js";
import type { Guard, GuardedResult, ToolContext } from "../guard.js";
import { toModel } from "../guard.js";
import { redactDeep } from "../redact.js";
import type { InjectionScore, Run, TaintState } from "../types.js";
import { anySignal, safeEqual } from "../util.js";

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
// read that returns one still taints the run. A file or document block can carry plain text instead (a string
// `text`, or source_type "text"): that one is redacted like any other data.
const MEDIA = new Set(["image", "image_url", "file", "audio", "video", "input_audio", "document"]);

const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object";
const isGen = (v: unknown): v is AsyncGenerator<unknown, unknown> =>
  isObj(v) && typeof (v as any)[Symbol.asyncIterator] === "function" && typeof (v as any).next === "function";
const isBlocks = (v: unknown): v is Record<string, unknown>[] => Array.isArray(v) && v.length > 0 && v.every((b) => isObj(b) && "type" in b);
const isTextBlock = (b: Record<string, unknown>) => b.type === "text" && typeof b.text === "string";
const carriesText = (b: Record<string, unknown>) =>
  typeof b.text === "string" || b.source_type === "text" || (isObj(b.source) && (b.source as Record<string, unknown>).type === "text");
const isMedia = (b: Record<string, unknown>) => typeof b.type === "string" && MEDIA.has(b.type) && !carriesText(b);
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
          additional_kwargs: redactDeep(out.additional_kwargs), response_metadata: redactDeep(out.response_metadata),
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
      // An interrupt() thrown here reaches the graph untouched. What comes back goes to the model, so it is redacted
      // too (guard.decide already redacts its result, but onApproval can return anything).
      const back = await o.onApproval({ tool: name, args: arg, approvalId: r.approvalId, reason: r.reason, injection: r.injection }, config);
      try {
        const v = viewOutput(back, false);
        return asOutput(v.rebuild(redactDeep(v.values)));
      } catch {
        return asOutput(WITHHELD);
      }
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

export interface InterruptApprovalsOptions {
  /** LangGraph's interrupt, passed in so this module does not import LangGraph. */
  interrupt: (value: any) => any;
  /** How to run an approved call (as for guard.decide). Give the original tools here, not the guarded ones. */
  executors?: Record<string, (args: any, ctx: ToolContext) => unknown> | ((tool: string) => ((args: any, ctx: ToolContext) => unknown) | undefined);
  /** The conversation's taint, so an approved read taints the next turn. */
  taint?: TaintState;
  /** Key for the nonce in each pause (at least 16 bytes). Without it, the key is derived from the guard's
   *  `approvals.hashKey` when one is set (it must then be at least 16 bytes), and otherwise made randomly when interruptApprovals is called (so a resume
   *  only works in that process). Set one of the two for serverless, several servers, or a restart with a persistent
   *  checkpointer. Keep it secret. */
  secret?: string | Buffer;
}

/** What interruptApprovals pauses the graph with. Show it to the person; send back `{ ...signedAnswer, nonce }`. */
export interface ApprovalInterrupt {
  approvalId: string;
  tool: string;
  args: unknown;
  reason: string;
  /** Copy it into the resume value as it is. It ties the answer to this pause. */
  nonce: string;
  /** Set when the graph paused again because the last resume value was refused: why it was refused. */
  rejected?: string;
}

/** The resume value interruptApprovals expects: the signed answer plus the pause's nonce. */
export type ApprovalResume = ApprovalAnswer & { nonce: string };

/** How many refused resume values one pause takes before it gives up with an error. */
const MAX_REPAUSES = 10;
const NONCE_LABEL = "taintwall-langgraph-interrupt-nonce-v1";
const DECLINED = JSON.stringify({ status: "denied", message: "The person declined this action. Do not try to do it another way." });
const refuse = (error: string) => JSON.stringify({ status: "error", error });

/** The LangGraph task a tool call runs in: the thread and the task's namespace. Both stay the same while LangGraph
 *  runs a paused tools node again on each resume, and the namespace changes with every new step (a new turn). Null
 *  when either is missing: then there is nothing to bind an answer to. */
function pauseScope(config: unknown): { thread: string; ns: string } | null {
  const c = isObj(config) && isObj(config.configurable) ? config.configurable : {};
  const part = (v: unknown) => (typeof v === "string" ? v : typeof v === "number" && Number.isFinite(v) ? String(v) : "");
  const thread = part(c.thread_id), ns = part(c.checkpoint_ns);
  return thread && ns ? { thread, ns } : null;
}

/** An onApproval for LangGraph: pauses the graph with interrupt(), and when it is resumed with the person's signed
 *  answer, runs the stored call with guard.decide and returns its result to the model.
 *
 *  Each pause carries a nonce: an HMAC of the request id and the LangGraph task (thread and namespace). The resume
 *  value must carry it back (`{ ...signedAnswer, nonce }`), and it is checked in constant time. A resume value without
 *  it, or with one made for another request or another step, is refused: the graph pauses again with the same request
 *  and nonce (and a `rejected` reason), nothing runs and nothing expires.
 *
 *  LangGraph runs the whole tools node again on each resume. With two approvals in one turn, the call approved first
 *  asks again on the next pass and gets its old answer back. If that answer's nonce was made for the same task, and its
 *  request is for the same call and requester and has already run (or was declined), its stored result is returned
 *  and the new duplicate request is expired: nothing runs twice. An old answer from another step does not fit. */
export function interruptApprovals(guard: Guard, o: InterruptApprovalsOptions): NonNullable<LangChainGuardOptions["onApproval"]> {
  if ("secret" in o && o.secret === undefined) throw new Error("taintwall: interruptApprovals secret is undefined (is its environment variable set?). Pass a key of at least 16 bytes, or leave the option out.");
  if (o.secret !== undefined && (typeof o.secret === "string" ? Buffer.byteLength(o.secret) : o.secret.length) < 16) throw new Error("taintwall: interruptApprovals secret must be at least 16 bytes");
  const key = o.secret ?? guard.approvals.derivedKey(NONCE_LABEL) ?? randomBytes(32);
  const mint = (approvalId: string, s: { thread: string; ns: string }) =>
    createHmac("sha256", key).update(JSON.stringify(["v1", approvalId, s.thread, s.ns])).digest("base64url");

  return async (info, config) => {
    const scope = pauseScope(config);
    if (!scope) return refuse("interruptApprovals must run inside a LangGraph graph with a checkpointer (no thread_id or checkpoint_ns). Nothing was run.");
    const pause: ApprovalInterrupt = { approvalId: info.approvalId, tool: info.tool, args: info.args, reason: info.reason, nonce: mint(info.approvalId, scope) };
    // Each interrupt() in this node either returns a resume value LangGraph has stored, or pauses the graph. A refused
    // value is skipped by pausing again; the stored values are finite, so this ends, and the cap guards against an
    // interrupt that never pauses.
    let answer: ApprovalResume | undefined;
    let rejected: string | undefined;
    for (let i = 0; i <= MAX_REPAUSES && !answer; i++) {
      const got = o.interrupt(rejected ? { ...pause, rejected } : pause) as unknown;
      rejected = checkResume(got, (id) => mint(id, scope));
      if (!rejected) answer = got as ApprovalResume;
    }
    if (!answer) {
      // Give up, and cancel the request too: no pause is left that could answer it, so it must not sit in
      // guard.pending() as a card nobody can act on.
      await guard.stores.approvals.transition(info.approvalId, ["pending"], "expired").catch(() => null);
      return refuse(`Too many refused answers for this pause, so the request was cancelled. Last reason: ${rejected ?? "unknown"} Nothing was run.`);
    }
    const { nonce: _nonce, ...signed } = answer;

    if (signed.approvalId !== info.approvalId) {
      // The answer is for an earlier request in this same task: LangGraph is running the tools node again.
      const [prev, now] = await Promise.all([guard.stores.approvals.get(signed.approvalId), guard.stores.approvals.get(info.approvalId)]);
      // Only an answer to an earlier request for this exact call, by the same requester, is accepted here.
      if (!prev || !now || prev.callHash !== now.callHash || prev.requester !== now.requester || prev.status === "pending") {
        return refuse("This answer is for a different request. Nothing was run.");
      }
      if (prev.status === "executed" || prev.status === "denied") {
        // The duplicate made on this pass is expired only now, when the earlier request's outcome stands for it.
        await guard.stores.approvals.transition(info.approvalId, ["pending"], "expired").catch(() => null);
        return prev.status === "executed" ? prev.result : DECLINED;
      }
      return refuse(`This request is ${prev.status}. Nothing more was run.`);
    }
    const r = await guard.decide(signed, o.executors ?? {}, { taint: o.taint });
    if (r.ok && r.status === "executed") return r.result;
    if (r.ok && r.status === "denied") return DECLINED;
    return refuse(r.ok ? "not run" : r.error);
  };
}

/** Why a resume value is refused, or undefined when its nonce fits its request and this pause. */
function checkResume(v: unknown, expected: (approvalId: string) => string): string | undefined {
  if (!isObj(v)) return "The resume value is not an approval answer.";
  if (typeof v.nonce !== "string" || !v.nonce) return "The resume value has no nonce. Resume with the signed answer plus the nonce from the interrupt: { ...answer, nonce }.";
  if (typeof v.approvalId !== "string" || !v.approvalId || !safeEqual(v.nonce, expected(v.approvalId))) {
    return "This answer does not belong to this pause (wrong nonce, another request, or an earlier step).";
  }
  return undefined;
}
