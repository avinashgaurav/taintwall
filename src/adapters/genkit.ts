// Firebase Genkit adapter (`genkit`, JavaScript and TypeScript). A generate middleware whose `tool` hook sends every
// tool call through the guard: check before, record and redact after.
//
//   import { genkitGuard } from "taintwall/adapters/genkit";
//   const res = await ai.generate({ prompt, tools, use: [genkitGuard(guard, run)] });
//
// Only calls that have it in `use` are checked. A generate(), prompt, chat or resume call without it runs tools with
// no check, and so does a tool you call yourself. See docs/adapters.md, "Not covered".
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
import type { Guard } from "../guard.js";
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
        try {
          response = await next({ ...req, toolRequest: { ...req.toolRequest, input: args } }, { ...ctx, abortSignal: own ? anySignal([own, signal]) : signal });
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
