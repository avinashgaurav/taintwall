import { GoogleGenAI } from "@google/genai";

const ai = new GoogleGenAI({});
export async function turn(handlers: Record<string, (a: unknown) => unknown>) {
  const res = await ai.models.generateContent({
    model: "gemini",
    contents: "hi",
    config: { tools: [{ functionDeclarations: [{ name: "send_email", parameters: { type: "object" } }] }] },
  });
  for (const c of res.functionCalls ?? []) await handlers[c.name!]!(c.args);
}
