import { genkit, z } from "genkit";

const ai = genkit({ plugins: [] });

const saveNote = ai.defineTool(
  { name: "save_note", description: "Save a note", inputSchema: z.object({ text: z.string() }) },
  async ({ text }) => `saved ${text}`,
);

export const ask = () => ai.generate({ prompt: "hi", tools: [saveNote] });
