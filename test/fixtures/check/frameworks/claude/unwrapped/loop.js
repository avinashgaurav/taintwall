import Anthropic from "@anthropic-ai/sdk";

const client = new Anthropic();
const tools = [
  {
    name: "send_email",
    description: "Send an email",
    input_schema: { type: "object", properties: { to: { type: "string" } } },
  },
];

export async function turn(messages, handlers) {
  const res = await client.messages.create({ model: "claude", max_tokens: 1024, tools, messages });
  for (const block of res.content) if (block.type === "tool_use") await handlers[block.name](block.input);
}
