// Vercel AI SDK adapter. Wraps a tools object (`{ name: tool({ ..., execute }) }`) so every execute goes through the
// guard. No import of the `ai` package: the shapes are matched structurally, so this works across SDK versions that
// use `execute(input, options)`.
//
//   const tools = guardVercelTools(guard, run, { sendEmail, searchInbox });
//   await generateText({ model, tools, prompt });
import type { Guard } from "../guard.js";
import { toModel } from "../guard.js";
import { anySignal } from "../util.js";
import type { Run } from "../types.js";

type AnyTool = { execute?: (input: any, options?: any) => unknown } & Record<string, unknown>;

export function guardVercelTools<T extends Record<string, AnyTool>>(guard: Guard, run: Run, tools: T): T {
  const out: Record<string, AnyTool> = {};
  for (const [name, t] of Object.entries(tools)) {
    if (typeof t.execute !== "function") { out[name] = t; continue; }
    const execute = t.execute.bind(t);
    out[name] = {
      ...t,
      execute: async (input: unknown, options?: unknown) => toModel(await guard.call(run, { tool: name, args: input }, (a, signal) => {
        // Abort when either the SDK's own signal or the guard's (time limit, kill switch) fires.
        const own = (options as { abortSignal?: AbortSignal } | undefined)?.abortSignal;
        return execute(a, { ...(options as object), abortSignal: own ? anySignal([own, signal]) : signal });
      })),
    };
  }
  return out as T;
}
