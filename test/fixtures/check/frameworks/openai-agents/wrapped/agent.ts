import { Agent, tool } from "@openai/agents";
import { guardAgent } from "taintwall/adapters/openai";
import { z } from "zod";

const sendEmail = tool({
  name: "send_email",
  description: "Send an email",
  parameters: z.object({ to: z.string() }),
  execute: async ({ to }) => `sent to ${to}`,
});

export const make = (guard: any, run: any) => guardAgent(guard, run, new Agent({ name: "a", instructions: "help", tools: [sendEmail] }));
