import { generateText, tool } from "ai";
import { guardVercelTools } from "taintwall/adapters/vercel-ai";
import { z } from "zod";

const sendEmail = tool({
  description: "Send an email",
  inputSchema: z.object({ to: z.string() }),
  execute: async ({ to }) => `sent to ${to}`,
});

export const run = (guard: any, r: any) => generateText({ model: "m", tools: guardVercelTools(guard, r, { sendEmail }), prompt: "hi" });
