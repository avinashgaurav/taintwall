import { Agent, tool, webSearchTool } from "@openai/agents";
import { z } from "zod";

const sendEmail = tool({
  name: "send_email",
  description: "Send an email",
  parameters: z.object({ to: z.string() }),
  execute: async ({ to }) => `sent to ${to}`,
});

export const agent = new Agent({ name: "a", instructions: "help", tools: [sendEmail, webSearchTool()] });
