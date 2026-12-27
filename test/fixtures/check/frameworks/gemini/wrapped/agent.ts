import { GoogleGenAI } from "@google/genai";
import { geminiFunctionResponses } from "taintwall/adapters/gemini";

const ai = new GoogleGenAI({});
export async function turn(guard: any, run: any, handlers: Record<string, (a: unknown) => unknown>) {
  const res = await ai.models.generateContent({
    model: "gemini",
    contents: "hi",
    config: { tools: [{ functionDeclarations: [{ name: "send_email", parameters: { type: "object" } }] }] },
  });
  return geminiFunctionResponses(guard, run, res.functionCalls ?? [], handlers);
}
