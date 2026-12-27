import { generateText } from "ai";
import { guardVercelTools } from "taintwall/adapters/vercel-ai";
import { sendEmail } from "./tools.js";

export const run = (guard: any, r: any) => generateText({ model: "m", tools: guardVercelTools(guard, r, { sendEmail }), prompt: "hi" });
