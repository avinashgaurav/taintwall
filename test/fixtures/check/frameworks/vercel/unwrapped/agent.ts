import { generateText, tool } from "ai";
import { z } from "zod";

const sendEmail = tool({
  description: "Send an email",
  inputSchema: z.object({ to: z.string() }),
  execute: async ({ to }) => `sent to ${to}`,
});

export const run = () => generateText({ model: "m", tools: { sendEmail }, prompt: "hi" });
