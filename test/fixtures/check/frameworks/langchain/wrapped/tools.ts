import { tool, DynamicStructuredTool, StructuredTool } from "@langchain/core/tools";
import { guardLangChainTools } from "taintwall/adapters/langchain";
import { z } from "zod";

const searchInbox = tool(async ({ q }) => `results for ${q}`, {
  name: "search_inbox",
  description: "Search",
  schema: z.object({ q: z.string() }),
});

const sendEmail = new DynamicStructuredTool({
  name: "send_email",
  description: "Send",
  schema: z.object({ to: z.string() }),
  func: async ({ to }) => `sent to ${to}`,
});

class DeleteFile extends StructuredTool {
  name = "delete_file";
  description = "Delete";
  schema = z.object({ path: z.string() });
  async _call() { return "deleted"; }
}

export const make = (guard: any, run: any) => guardLangChainTools(guard, run, [searchInbox, sendEmail, new DeleteFile()]);
