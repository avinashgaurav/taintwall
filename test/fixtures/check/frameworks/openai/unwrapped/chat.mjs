import OpenAI from "openai";

const client = new OpenAI();
const tools = [
  { type: "function", function: { name: "send_email", description: "Send", parameters: { type: "object" } } },
];

export async function turn(messages) {
  const res = await client.chat.completions.create({ model: "gpt", messages, tools, tool_choice: { type: "function", function: { name: "send_email" } } });
  return res.choices[0].message.tool_calls;
}
