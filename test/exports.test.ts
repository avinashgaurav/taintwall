// Every name the README imports must be exported, so the examples work as written.
import { describe, it, expect } from "vitest";
import { readFileSync } from "node:fs";
import * as main from "../src/index.js";
import * as postgres from "../src/stores/postgres.js";
import * as fetchMod from "../src/netguard.js";
import * as vercel from "../src/adapters/vercel-ai.js";
import * as claude from "../src/adapters/claude.js";
import * as gemini from "../src/adapters/gemini.js";
import * as strands from "../src/adapters/strands.js";

const modules: Record<string, Record<string, unknown>> = {
  taintwall: main, "taintwall/postgres": postgres, "taintwall/fetch": fetchMod,
  "taintwall/adapters/vercel-ai": vercel, "taintwall/adapters/claude": claude, "taintwall/adapters/gemini": gemini, "taintwall/adapters/strands": strands,
};

describe("README imports", () => {
  it("every imported name exists", () => {
    const readme = readFileSync(new URL("../README.md", import.meta.url), "utf8");
    const imports = [...readme.matchAll(/import \{([^}]+)\} from "(taintwall[^"]*)"/g)];
    expect(imports.length).toBeGreaterThan(5);
    for (const [, names, from] of imports) {
      for (const n of names!.split(",").map((x) => x.trim()).filter(Boolean)) expect(modules[from!]?.[n], `${n} from ${from}`).toBeDefined();
    }
  });
});
