import OpenAI from "openai";
import { openaiChatToolMessages } from "taintwall/adapters/openai";

const client = new OpenAI();
const tools = [
  { type: "function", function: { name: "send_email", description: "Send", parameters: { type: "object" } } },
];

export async function turn(guard, run, messages, handlers) {
  const res = await client.chat.completions.create({ model: "gpt", messages, tools });
  const message = res.choices[0].message;
  messages.push(message, ...(await openaiChatToolMessages(guard, run, message.tool_calls ?? [], handlers)));
}
