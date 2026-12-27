import { genkit, z } from "genkit";
import { genkitGuard } from "taintwall/adapters/genkit";

const ai = genkit({ plugins: [] });

const saveNote = ai.defineTool(
  { name: "save_note", description: "Save a note", inputSchema: z.object({ text: z.string() }) },
  async ({ text }) => `saved ${text}`,
);

export const ask = (guard: any, run: any) => ai.generate({ prompt: "hi", tools: [saveNote], use: [genkitGuard(guard, run)] });
