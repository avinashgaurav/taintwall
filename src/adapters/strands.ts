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
// the model it is waiting for a person (or was refused). Reads taint the run, and results are redacted.
//
// No import of the SDK at build time: it is loaded when the plugin attaches, so it stays an optional peer.
//
// Parallel calls: the SDK's default executor runs a turn's tool calls at once, and a hook must not wait for another
// call (the agent waits for each hook). So when a call is checked while a call that reads outside text is still
// running in the same run, the run is treated as tainted right away. That fails closed: the result is the same as
// checking them one after another.
import type { Guard } from "../guard.js";
import { toModel } from "../guard.js";
import type { Run, ToolCall } from "../types.js";

type EventClass = abstract new (...args: any[]) => unknown;
interface ToolUse { name: string; toolUseId: string; input: unknown }
interface ResultContent { type?: string; text?: string; json?: unknown }
interface ResultBlock { status: "success" | "error"; content: ResultContent[]; with(o: { content: unknown[] }): ResultBlock }
interface BeforeEvent { toolUse: ToolUse; cancel: boolean | string }
interface AfterEvent { toolUse: ToolUse; result: ResultBlock }
interface StrandsAgent { addHook(event: EventClass, callback: (e: any) => void | Promise<void>, options?: { order?: number }): unknown }

/** The parts of `@strands-agents/sdk` the plugin uses. Pass it yourself to skip the dynamic import (or in tests). */
export interface StrandsSdk {
  BeforeToolCallEvent: EventClass;
  AfterToolCallEvent: EventClass;
  TextBlock: new (text: string) => unknown;
}

export interface StrandsGuardOptions {
  sdk?: StrandsSdk;
}

// Runs after the SDK's own hooks (SDK_LAST is 100), so the guard checks the final tool name and input, and its
// redaction is the last change to a result.
const ORDER = 1000;
const SDK = "@strands-agents/sdk";

export function strandsGuard(guard: Guard, runOrGet: Run | (() => Run), o: StrandsGuardOptions = {}) {
  const current = typeof runOrGet === "function" ? runOrGet : () => runOrGet;
  const running = new Map<string, { call: ToolCall; run: Run }>();     // allowed calls whose result is not recorded yet

  return {
    name: "taintwall",
    async initAgent(agent: StrandsAgent) {
      const sdk = o.sdk ?? ((await import(SDK)) as StrandsSdk);

      agent.addHook(sdk.BeforeToolCallEvent, async (e: BeforeEvent) => {
        const call: ToolCall = { tool: e.toolUse.name, args: e.toolUse.input };
        const run = current();
        for (const other of running.values()) {
          if (other.run.taint === run.taint && guard.policy.isTaintSource(other.call.tool) && !run.taint.tainted) {
            run.taint.tainted = true;                // a read is still running: its text may come back first
            run.taint.sources.push(other.call.tool);
          }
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
        if (!entry) return;                  // cancelled above, or not ours
        running.delete(e.toolUse.toolUseId);
        const { call, run } = entry;
        try {
          const blocks = e.result.content ?? [];
          const text = blocks.map((b) => (typeof b.text === "string" ? b.text : b.json !== undefined ? JSON.stringify(b.json) : "")).join("\n");
          // Errors are recorded too: an error from a tool that reads outside text can quote that text, so it taints
          // like a result (other tools never taint), and both are redacted.
          const seen = await guard.observe(run, call, text);
          // Replace the result with its redacted text when it is all text or JSON. Other content (images, documents)
          // is left as it is.
          const plain = blocks.every((b) => typeof b.text === "string" || b.json !== undefined);
          if (plain && typeof seen.output === "string" && seen.output !== text) {
            e.result = e.result.with({ content: [new sdk.TextBlock(seen.output)] });
          }
        } catch {
          run.taint.tainted = true;          // could not record it: fail closed
          run.taint.sources.push(call.tool);
        }
      }, { order: ORDER });
    },
  };
}
