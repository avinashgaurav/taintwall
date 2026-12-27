import { tool } from "ai";
import { z } from "zod";

// taintwall-check: ignore (guarded by our own guard.check loop)
export const one = tool({ description: "One", inputSchema: z.object({}), execute: async () => "ok" });
export const two = tool({ description: "Two", inputSchema: z.object({}), execute: async () => "ok" }); // taintwall-check: ignore
