#!/usr/bin/env node
// taintwall-mcp: runs the MCP proxy that ships in the taintwall package.
// All the code lives in taintwall; this package only gives it a short npx name.
const entry = new URL("./mcp/bin.js", import.meta.resolve("taintwall"));
await import(entry.href);
