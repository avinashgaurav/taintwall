// Gemini adapter (@google/genai). Turns each functionCall part into a functionResponse part, through the guard.
//
//   const parts = await geminiFunctionResponses(guard, run, response.functionCalls ?? [], handlers);
//   contents.push({ role: "user", parts });
import type { Guard } from "../guard.js";
import { toModel } from "../guard.js";
import type { Run } from "../types.js";

export interface FunctionCall {
  id?: string;
  name?: string;
  args?: Record<string, unknown>;
}

export async function geminiFunctionResponse(guard: Guard, run: Run, call: FunctionCall, handlers: Record<string, (args: any) => unknown>) {
  const name = String(call.name ?? "");
  const handler = Object.prototype.hasOwnProperty.call(handlers, name) ? handlers[name] : undefined;
  const raw = handler ? toModel(await guard.call(run, { tool: name, args: call.args ?? {} }, handler)) : { status: "error", error: `unknown tool ${name}` };
  // Gemini wants an object as the response.
  const response = raw !== null && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : { result: raw };
  return { functionResponse: { ...(call.id ? { id: call.id } : {}), name, response } };
}

/** All of a turn's function calls, one after another (so taint from one is seen by the next). */
export async function geminiFunctionResponses(guard: Guard, run: Run, calls: FunctionCall[], handlers: Record<string, (args: any) => unknown>) {
  const parts = [];
  for (const c of calls) parts.push(await geminiFunctionResponse(guard, run, c, handlers));
  return parts;
}
