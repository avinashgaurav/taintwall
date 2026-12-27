const { Agent, tool } = require("@strands-agents/sdk");
const { strandsGuard } = require("taintwall/adapters/strands");
const { z } = require("zod");

const saveNote = tool({ name: "save_note", description: "Save", inputSchema: z.object({ text: z.string() }), callback: async () => "ok" });
module.exports = (guard, run) => new Agent({ tools: [saveNote], plugins: [strandsGuard(guard, run)] });
