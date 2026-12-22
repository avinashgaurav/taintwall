// Strands Agents adapter (`@strands-agents/sdk`, TypeScript). A plugin that checks every tool call before it runs and
// records its result after, using the SDK's BeforeToolCallEvent and AfterToolCallEvent hooks.
//
//   import { strandsGuard } from "taintwall/adapters/strands";
//   const agent = new Agent({ model, tools, plugins: [strandsGuard(guard, run)] });
//
// An agent that lives across turns: pass a function that returns the current run, and start one run per turn with the
// conversation's taint, as usual.
//   let run = guard.startRun({ requester, agent: "assistant", userText, taint: convo });
//   const agent = new Agent({ model, tools, plugins: [strandsGuard(guard, () => run)] });
//
// A call that needs approval or is blocked does not run: the SDK's `cancel` turns it into an error result that tells
// the model it is waiting for a person (or was refused). Results from tools that read outside text taint the run, and
// text and JSON results are redacted block by block (other blocks, like images, are kept as they are).
//
// Parallel calls: the SDK's default executor runs a turn's tool calls at once, and a hook must not wait for another
// call (the agent waits for each hook). So when a call is checked while a call that reads outside text is still
// running in the same run, the run is treated as tainted right away. That fails closed: the result is the same as
// checking them one after another.
//
// The guard must be the last hook to change a call: its hooks run at order 1000, after the SDK's own (SDK_LAST is
// 100). A hook with a higher order that changes the tool name or input after the check is not covered. A call whose
// `selectedTool` does not match its tool name is blocked, since the check would not cover the tool that runs.
import type { Guard } from "../guard.js";
import { toModel } from "../guard.js";
import { redactDeep } from "../redact.js";
import type { Run, ToolCall } from "../types.js";

type EventClass = abstract new (...args: any[]) => unknown;
interface ToolUse { name: string; toolUseId: string; input: unknown }
interface Block { type?: string; text?: string; json?: unknown }
interface ResultBlock { toolUseId: string; status: "success" | "error"; content: Block[]; with(o: { content: unknown[] }): ResultBlock }
interface BeforeEvent { toolUse: ToolUse; cancel: boolean | string; selectedTool?: { name?: string } }
interface AfterEvent { toolUse: ToolUse; result: ResultBlock }
interface StrandsAgent { addHook(event: EventClass, callback: (e: any) => void | Promise<void>, options?: { order?: number }): unknown }

/** The parts of `@strands-agents/sdk` the plugin uses. Pass it yourself to skip the dynamic import (or in tests). */
export interface StrandsSdk {
  /** Used to check that the agent comes from this same copy of the SDK (see initAgent). */
  Agent?: EventClass;
  BeforeToolCallEvent: EventClass;
  AfterToolCallEvent: EventClass;
  BeforeInvocationEvent?: EventClass;
  AfterInvocationEvent?: EventClass;
  TextBlock: new (text: string) => unknown;
  JsonBlock: new (data: { json: any }) => unknown;
  ToolResultBlock: new (data: { toolUseId: string; status: "success" | "error"; content: any[] }) => unknown;
}

export interface StrandsGuardOptions {
  sdk?: StrandsSdk;
}

const ORDER = 1000;
const NON_TEXT = "[non-text content]";
const WITHHELD = "[result withheld: it could not be checked]";

const isText = (b: Block) => typeof b.text === "string";
const isJson = (b: Block) => !isText(b) && b.json !== undefined;

export function strandsGuard(guard: Guard, runOrGet: Run | (() => Run), o: StrandsGuardOptions = {}) {
  const current = typeof runOrGet === "function" ? runOrGet : () => runOrGet;
  const running = new Map<string, { call: ToolCall; run: Run }>();     // allowed calls whose result is not recorded yet

  const taint = (run: Run, tool: string) => { run.taint.tainted = true; run.taint.sources.push(tool); };

  // Calls that never reported back (the invocation ended or was interrupted first): a read among them may have brought
  // outside text in, so its run is treated as tainted.
  const prune = () => {
    for (const { call, run } of running.values()) if (guard.policy.isTaintSource(call.tool)) taint(run, call.tool);
    running.clear();
  };

  return {
    name: "taintwall",
    async initAgent(agent: StrandsAgent) {
      const sdk = o.sdk ?? ((await import("@strands-agents/sdk")) as unknown as StrandsSdk);
      // Hooks are keyed by event class. If the agent comes from another copy of the SDK (two installs, a bundler
      // duplicate), it never emits these classes: the hooks would not run and every tool would run unguarded. Only
      // the SDK's Agent (or a subclass) hands itself to plugins, so this check does not trip on a normal install.
      if (sdk.Agent && !(agent instanceof sdk.Agent)) {
        throw new Error("taintwall: this agent comes from a different copy of @strands-agents/sdk than the one the guard loaded, so its hooks would never run. Pass your own import: strandsGuard(guard, run, { sdk: await import(\"@strands-agents/sdk\") }).");
      }

      // Rebuilds a result's blocks: text and JSON blocks from `values`, every other block as it was.
      const rebuild = (blocks: Block[], values: unknown[]) => blocks.map((b, i) =>
        isText(b) ? new sdk.TextBlock(String(values[i])) : isJson(b) ? new sdk.JsonBlock({ json: values[i] }) : b);

      if (sdk.BeforeInvocationEvent) agent.addHook(sdk.BeforeInvocationEvent, prune);
      if (sdk.AfterInvocationEvent) agent.addHook(sdk.AfterInvocationEvent, prune);

      agent.addHook(sdk.BeforeToolCallEvent, async (e: BeforeEvent) => {
        if (e.cancel) return;                        // another hook already stopped it
        const call: ToolCall = { tool: e.toolUse.name, args: e.toolUse.input };
        const run = current();
        for (const other of running.values()) {
          // A read is still running in this run: its text may come back before this call's effects.
          if (other.run.taint === run.taint && guard.policy.isTaintSource(other.call.tool) && !run.taint.tainted) taint(run, other.call.tool);
        }
        if (e.selectedTool && e.selectedTool.name !== e.toolUse.name) {
          e.cancel = JSON.stringify(toModel({ status: "blocked", code: "policy", reason: "another hook swapped the tool, so the safety check does not cover it" }));
          return;
        }
        try {
          const d = await guard.check(run, call);
          if (d.action === "allow") {
            running.set(e.toolUse.toolUseId, { call, run });
            return;
          }
          const r = d.action === "approve"
            ? { status: "needs_approval" as const, approvalId: d.approvalId, reason: d.reason, injection: d.injection }
            : { status: "blocked" as const, code: d.code, reason: d.reason };
          e.cancel = JSON.stringify(toModel(r));
        } catch {
          e.cancel = JSON.stringify({ status: "blocked", message: "The safety check failed, so this action did not run." });
        }
      }, { order: ORDER });

      agent.addHook(sdk.AfterToolCallEvent, async (e: AfterEvent) => {
        const entry = running.get(e.toolUse.toolUseId);
        if (!entry) return;                          // cancelled above, or not ours
        running.delete(e.toolUse.toolUseId);
        const { call, run } = entry;
        const blocks = e.result.content ?? [];
        try {
          // One value per block, so the guard sees structure (JSON keys) and anything that is not text (an image can
          // carry text too) counts as outside content. Errors are recorded the same way: an error from a tool that
          // reads outside text can quote it. Other tools never taint.
          const values = blocks.map((b) => (isText(b) ? b.text : isJson(b) ? b.json : NON_TEXT));
          // A result with nothing in it (no blocks, or only blank text) is recorded as empty, so it does not taint.
          const empty = values.every((v) => typeof v === "string" && v.trim() === "");
          const seen = await guard.observe(run, call, empty ? "" : values);
          const out = seen.output;
          if (Array.isArray(out) && blocks.some((b, i) => (isText(b) || isJson(b)) && JSON.stringify(out[i]) !== JSON.stringify(values[i]))) {
            e.result = e.result.with({ content: rebuild(blocks, out) });
          }
        } catch {
          // Could not record it: fail safe, as the guard does for its own calls. Taint the run, and redact the result
          // here; if even that fails, withhold it.
          taint(run, call.tool);
          try {
            e.result = e.result.with({ content: rebuild(blocks, redactDeep(blocks.map((b) => (isText(b) ? b.text : isJson(b) ? b.json : null))) as unknown[]) });
          } catch {
            e.result = new sdk.ToolResultBlock({ toolUseId: e.result.toolUseId, status: "error", content: [new sdk.TextBlock(WITHHELD)] }) as ResultBlock;
          }
        }
      }, { order: ORDER });
    },
  };
}
