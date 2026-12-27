import { FunctionTool, InMemoryRunner, LlmAgent } from "@google/adk";
import { adkGuard } from "taintwall/adapters/adk";
import { z } from "zod";

const saveNote = new FunctionTool({ name: "save_note", description: "Save", parameters: z.object({ text: z.string() }), execute: async () => "ok" });
const agent = new LlmAgent({ name: "a", model: "gemini", tools: [saveNote] });
export const make = async (guard: any, run: any) => new InMemoryRunner({ agent, plugins: [await adkGuard(guard, run)] });
