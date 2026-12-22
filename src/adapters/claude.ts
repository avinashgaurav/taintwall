// Claude adapter (Anthropic SDK). Two shapes:
//
// 1. Tool Runner tools (`betaTool({ name, input_schema, run })` or `betaZodTool({ name, inputSchema, run })`): wrap
//    them so every `run` goes through the guard.
//      const tools = guardClaudeTools(guard, run, [sendEmail, searchInbox]);
//      await client.beta.messages.toolRunner({ model, messages, tools });
//
// 2. Your own loop: turn each `tool_use` block into a `tool_result` block.
//      const result = await claudeToolResult(guard, run, block, handlers);
import type { Guard } from "../guard.js";
import { toModel } from "../guard.js";
import type { Run } from "../types.js";

type RunnerTool = { name: string; run: (input: any, ...rest: any[]) => unknown } & Record<string, unknown>;

export function guardClaudeTools<T extends RunnerTool>(guard: Guard, run: Run, tools: T[]): T[] {
  return tools.map((t) => {
    const original = t.run.bind(t);
    const wrapped = async (input: unknown, ...rest: unknown[]) => {
      const out = toModel(await guard.call(run, { tool: t.name, args: input }, (a) => original(a, ...rest)));
      return typeof out === "string" ? out : JSON.stringify(out);
    };
    return { ...t, run: wrapped } as T;
  });
}

export interface ToolUseBlock {
  type: "tool_use";
  id: string;
  name: string;
  input: unknown;
}

/** Runs one tool_use block through the guard and returns the matching tool_result block. */
export async function claudeToolResult(guard: Guard, run: Run, block: ToolUseBlock, handlers: Record<string, (input: any) => unknown>) {
  const handler = Object.prototype.hasOwnProperty.call(handlers, block.name) ? handlers[block.name] : undefined;
  if (!handler) return { type: "tool_result" as const, tool_use_id: block.id, content: JSON.stringify({ status: "error", error: `unknown tool ${block.name}` }), is_error: true };
  const r = await guard.call(run, { tool: block.name, args: block.input }, handler);
  const out = toModel(r);
  return { type: "tool_result" as const, tool_use_id: block.id, content: typeof out === "string" ? out : JSON.stringify(out), is_error: r.status === "error" || r.status === "blocked" };
}
