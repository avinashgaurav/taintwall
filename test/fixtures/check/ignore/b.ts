// taintwall-check: ignore-file
import { tool } from "ai";
import { z } from "zod";

export const three = tool({ description: "Three", inputSchema: z.object({}), execute: async () => "ok" });
