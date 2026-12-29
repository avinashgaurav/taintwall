// Every name the README and docs/ import must be exported, so the examples work as written.
import { describe, it, expect } from "vitest";
import { readdirSync, readFileSync } from "node:fs";
import * as main from "../src/index.js";
import * as postgres from "../src/stores/postgres.js";
import * as fetchMod from "../src/netguard.js";
import * as egressGuard from "../src/egress-guard.js";
import * as vercel from "../src/adapters/vercel-ai.js";
import * as claude from "../src/adapters/claude.js";
import * as gemini from "../src/adapters/gemini.js";
import * as strands from "../src/adapters/strands.js";
import * as langchain from "../src/adapters/langchain.js";
import * as genkitAdapter from "../src/adapters/genkit.js";
import * as adk from "../src/adapters/adk.js";
import * as openai from "../src/adapters/openai.js";
import * as mcpServer from "../src/adapters/mcp-server.js";

const modules: Record<string, Record<string, unknown>> = {
  taintwall: main, "taintwall/postgres": postgres, "taintwall/fetch": fetchMod, "taintwall/egress-guard": egressGuard,
  "taintwall/adapters/vercel-ai": vercel, "taintwall/adapters/claude": claude, "taintwall/adapters/gemini": gemini, "taintwall/adapters/strands": strands, "taintwall/adapters/langchain": langchain,
  "taintwall/adapters/genkit": genkitAdapter,
  "taintwall/adapters/adk": adk,
  "taintwall/adapters/openai": openai,
  "taintwall/adapters/mcp-server": mcpServer,
};

describe("README and docs imports", () => {
  it("every imported name exists", () => {
    const docs = readdirSync(new URL("../docs/", import.meta.url)).filter((f) => f.endsWith(".md"));
    const readme = [new URL("../README.md", import.meta.url), ...docs.map((f) => new URL(`../docs/${f}`, import.meta.url))]
      .map((u) => readFileSync(u, "utf8")).join("\n");
    const imports = [...readme.matchAll(/import \{([^}]+)\} from "(taintwall[^"]*)"/g)];
    expect(imports.length).toBeGreaterThan(5);
    for (const [, names, from] of imports) {
      for (const n of names!.split(",").map((x) => x.trim()).filter(Boolean)) expect(modules[from!]?.[n], `${n} from ${from}`).toBeDefined();
    }
  });
});
