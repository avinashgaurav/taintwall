import Anthropic from "@anthropic-ai/sdk";
import { claudeToolResult } from "taintwall/adapters/claude";

const client = new Anthropic();
const tools = [
  {
    name: "send_email",
    description: "Send an email",
    input_schema: { type: "object", properties: { to: { type: "string" } } },
  },
];

export async function turn(guard, run, messages, handlers) {
  const res = await client.messages.create({ model: "claude", max_tokens: 1024, tools, messages });
  for (const block of res.content) if (block.type === "tool_use") await claudeToolResult(guard, run, block, handlers);
}
