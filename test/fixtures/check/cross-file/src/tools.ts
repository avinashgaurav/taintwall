import { tool } from "ai";
import { z } from "zod";

export const sendEmail = tool({ description: "Send", inputSchema: z.object({ to: z.string() }), execute: async () => "ok" });
