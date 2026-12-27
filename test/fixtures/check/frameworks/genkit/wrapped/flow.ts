import { genkit, z } from "genkit";
import { defineTool } from "taintwall";
import { genkitGuard, guardGenkitTools } from "taintwall/adapters/genkit";

const ai = genkit({ plugins: [] });

const saveNote = ai.defineTool(
  { name: "save_note", description: "Save a note", inputSchema: z.object({ text: z.string() }) },
  async ({ text }) => `saved ${text}`,
);

// taintwall's own defineTool is a policy entry, not a Genkit tool.
export const policyTool = defineTool({ name: "save_note", level: "write", run: async () => "ok" });

export const ask = (guard: any, run: any) => ai.generate({ prompt: "hi", tools: guardGenkitTools(guard, run, [saveNote]), use: [genkitGuard(guard, run)] });
