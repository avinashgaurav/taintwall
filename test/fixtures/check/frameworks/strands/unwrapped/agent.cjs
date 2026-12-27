const { Agent, tool } = require("@strands-agents/sdk");
const { z } = require("zod");

const saveNote = tool({ name: "save_note", description: "Save", inputSchema: z.object({ text: z.string() }), callback: async () => "ok" });
module.exports = new Agent({ tools: [saveNote] });
