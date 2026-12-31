// `taintwall check`: finds AI tools and MCP servers that do not go through taintwall. Fixture projects live under
// test/fixtures/check/. MCP client configs there are stored with a `.fixture` suffix so repository scanners do not
// read the deliberately bad ones as real configs; the tree is copied to a temp folder with the suffix stripped.
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { execFileSync, spawnSync } from "node:child_process";
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, realpathSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runCheck, formatReport, exitCodeOf, type CheckReport } from "../src/check/index.js";
import { mcpVerdict, parseMcpConfig, safeCommandLine, stripJsonc } from "../src/check/mcp.js";
import { blank } from "../src/check/facts.js";
import { runCli } from "../src/cli/main.js";

// User-config tests pass their own folders; a real $COPILOT_HOME must not point them at this machine's config.
delete process.env.COPILOT_HOME;

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const FIXTURE_SRC = join(ROOT, "test", "fixtures", "check");

/** Copies the fixture tree to `to`, dropping the `.fixture` suffix from file names. */
function materialize(from: string, to: string): void {
  mkdirSync(to, { recursive: true });
  for (const e of readdirSync(from, { withFileTypes: true })) {
    if (e.isDirectory()) materialize(join(from, e.name), join(to, e.name));
    else if (e.isFile()) copyFileSync(join(from, e.name), join(to, e.name.replace(/\.fixture$/, "")));
  }
}

const FX_ROOT = realpathSync(mkdtempSync(join(tmpdir(), "taintwall-check-fx-")));
const FX = join(FX_ROOT, "check");
materialize(FIXTURE_SRC, FX);
afterAll(() => rmSync(FX_ROOT, { recursive: true, force: true }));
const fw = (name: string, variant: string) => join(FX, "frameworks", name, variant);

/** A throwaway project from a map of relative path to content. */
function project(files: Record<string, string>): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), "taintwall-check-")));
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, rel)), { recursive: true });
    writeFileSync(join(dir, rel), content);
  }
  return dir;
}

const SECRETS = ["FAKE_ENV_SECRET", "FAKE_QUERY_SECRET", "FAKE_HEADER_SECRET", "sk-test-FAKE", "plainvalue", "Q7xK2mP9vR4tY8wZ1nB5cD3f", "user:pw", "FAKE_HOME_SECRET"];

async function cli(args: string[], extra = {}): Promise<{ code: number; out: string; err: string }> {
  let out = "", err = "";
  const code = await runCli(args, { out: (t) => { out += `${t}\n`; }, err: (t) => { err += `${t}\n`; } }, extra);
  return { code, out, err };
}

describe.each(["typescript", "regex"] as const)("source scan (%s reader)", (engine) => {
  const check = (dir: string) => runCheck(dir, { engine });

  const cases: Array<[string, string, string[]]> = [
    ["vercel", "Vercel AI SDK", ["sendEmail"]],
    ["claude", "Claude (Anthropic SDK)", ["send_email"]],
    ["gemini", "Gemini", []],
    ["openai", "OpenAI API", ["send_email"]],
    ["openai-agents", "OpenAI Agents SDK", ["sendEmail"]],
    ["langchain", "LangChain.js", ["searchInbox", "sendEmail", "DeleteFile"]],
    ["genkit", "Firebase Genkit", ["saveNote"]],
    ["adk", "Google ADK", ["saveNote"]],
    ["strands", "Strands Agents", ["saveNote"]],
  ];

  it.each(cases)("%s: an unwrapped tool is a gap", async (name, label, names) => {
    const r = await check(fw(name, "unwrapped"));
    expect(r.engine).toBe(engine);
    const tools = r.gaps.filter((g) => g.kind === "tool");
    expect(tools.length).toBeGreaterThan(0);
    for (const g of tools) { expect(g.framework).toBe(label); expect(g.line).toBeGreaterThan(1); expect(g.fix).toMatch(/taintwall\/adapters\//); }
    for (const n of names) expect(tools.map((g) => g.name)).toContain(n);
    expect(r.covered).toHaveLength(0);
  });

  // Tools passed into the adapter are traced, also through variables (Gemini and OpenAI: the response of the call
  // that used the tools). Plugins (ADK, Strands) and the Claude loop here take handlers or a loop variable, so the
  // tool is "possibly covered" (a gap), and covered only with lenient.
  const traced = new Set(["vercel", "openai-agents", "langchain", "genkit", "gemini", "openai"]);
  it.each(cases)("%s: a wrapped tool is covered (or possibly covered when untraced)", async (name, label) => {
    const r = await check(fw(name, "wrapped"));
    if (traced.has(name)) {
      expect(r.gaps).toEqual([]);
      expect(r.covered.length).toBeGreaterThan(0);
      for (const c of r.covered) { expect(c.framework).toBe(label); expect(c.via).toBe("same-file"); }
    } else {
      expect(r.covered).toEqual([]);
      expect(r.gaps.map((g) => g.kind)).toEqual(["possibly-covered"]);
      const lenient = await runCheck(fw(name, "wrapped"), { engine, lenient: true });
      expect(lenient.gaps).toEqual([]);
      expect(lenient.covered.map((c) => c.via)).toEqual(["same-file-untraced"]);
    }
  });

  it("exact lines and counts", async () => {
    expect((await check(fw("vercel", "unwrapped"))).gaps.map((g) => g.line)).toEqual([4]);
    expect((await check(fw("langchain", "unwrapped"))).gaps.map((g) => g.line)).toEqual([4, 10, 17]);
    expect((await check(fw("langchain", "wrapped"))).covered).toHaveLength(3);
  });

  it("OpenAI: tool_choice { type: \"function\" } is not a tool definition", async () => {
    const r = await check(fw("openai", "unwrapped"));
    expect(r.gaps).toHaveLength(1);
    expect(r.gaps[0]!.line).toBe(5);
  });

  it("OpenAI Agents: a hosted tool is flagged as not coverable", async () => {
    const r = await check(fw("openai-agents", "unwrapped"));
    const hosted = r.gaps.filter((g) => g.kind === "hosted-tool");
    expect(hosted).toHaveLength(1);
    expect(hosted[0]!.message).toMatch(/webSearchTool.*cannot guard/);
  });

  it("Genkit: taintwall's own defineTool is not counted, and using only one part is flagged", async () => {
    expect((await check(fw("genkit", "wrapped"))).covered).toHaveLength(1);
    const partial = await check(fw("genkit", "partial"));
    // The middleware alone: the tool is not traced into it either, so it is also possibly covered.
    expect(partial.gaps.map((g) => g.kind).sort()).toEqual(["genkit-partial", "possibly-covered"]);
    expect(partial.gaps.find((g) => g.kind === "genkit-partial")!.message).toMatch(/guardGenkitTools/);
  });

  it("a wrapper in another file is a 'possibly covered' gap, or covered with lenient", async () => {
    const r = await check(join(FX, "cross-file"));
    expect(r.gaps).toEqual([expect.objectContaining({ file: "src/tools.ts", kind: "possibly-covered", wrapperFiles: ["src/agent.ts"] })]);
    expect(exitCodeOf(r)).toBe(1);
    const lenient = await runCheck(join(FX, "cross-file"), { engine, lenient: true });
    expect(lenient.gaps).toEqual([]);
    expect(lenient.covered).toEqual([expect.objectContaining({ file: "src/tools.ts", via: "other-file", wrapperFiles: ["src/agent.ts"] })]);
    expect(formatReport(lenient)).toMatch(/only by an adapter in another file/);
  });

  it("wrapper evidence only counts when imported from taintwall", async () => {
    const dir = project({
      "a.ts": `import { tool } from "ai";\nfunction guardVercelTools(_g: any, _r: any, t: any) { return t; }\nconst sendEmail = tool({ description: "x" });\nexport const t = guardVercelTools(1, 2, { sendEmail });\n`,
      "b.ts": `import { tool } from "ai";\nimport { guardVercelTools } from "not-taintwall";\nconst other = tool({ description: "x" });\nexport const t = guardVercelTools(1, 2, { other });\n`,
      "c.ts": `import { tool } from "ai";\nimport * as tw from "taintwall/adapters/vercel-ai";\nconst third = tool({ description: "x" });\nexport const t = tw.guardVercelTools(1, 2, { third });\n`,
      "d.ts": `import { tool } from "ai";\nimport { guardVercelTools as g } from "taintwall/adapters/vercel-ai";\nconst fourth = tool({ description: "x" });\nconst tools = { fourth };\nexport const t = g(1, 2, tools);\n`,
    });
    const r = await check(dir);
    // a.ts and b.ts: the "wrappers" are not taintwall's, and c.ts/d.ts are other files: possibly covered, never covered.
    expect(r.gaps.map((g) => [g.file, g.kind])).toEqual([["a.ts", "possibly-covered"], ["b.ts", "possibly-covered"]]);
    expect(r.covered.map((c) => [c.file, c.via])).toEqual([["c.ts", "same-file"], ["d.ts", "same-file"]]);
    const alone = project({ "a.ts": `import { tool } from "ai";\nfunction guardVercelTools(_g: any, _r: any, t: any) { return t; }\nconst sendEmail = tool({ description: "x" });\nexport const t = guardVercelTools(1, 2, { sendEmail });\n` });
    expect((await check(alone)).gaps.map((g) => g.kind)).toEqual(["tool"]);
  });

  it("a tool the adapter call does not receive is marked untraced", async () => {
    const dir = project({ "a.ts": `import { tool } from "ai";\nimport { guardVercelTools } from "taintwall/adapters/vercel-ai";\nconst a = tool({ description: "x" });\nconst b = tool({ description: "y" });\nexport const t = guardVercelTools(1, 2, { a });\n` });
    const r = await check(dir);
    expect(r.covered.map((c) => [c.name, c.via])).toEqual([["a", "same-file"]]);
    expect(r.gaps.map((g) => [g.name, g.kind])).toEqual([["b", "possibly-covered"]]);
  });

  it("an adapter call that receives none of the tools does not cover them", async () => {
    const dir = project({ "a.ts": `import { generateText, tool } from "ai";\nimport { guardVercelTools } from "taintwall/adapters/vercel-ai";\nconst sendEmail = tool({ description: "x" });\nconst wipe = tool({ description: "y" });\nguardVercelTools(1, {});\nif (false) guardVercelTools(1, 2, {});\nexport const r = generateText({ tools: { sendEmail, wipe } });\n` });
    const r = await check(dir);
    expect(r.covered).toEqual([]);
    expect(r.gaps.map((g) => [g.name, g.kind])).toEqual([["sendEmail", "possibly-covered"], ["wipe", "possibly-covered"]]);
    expect(exitCodeOf(r)).toBe(1);
  });

  it("adapter calls in test, example and docs paths are not evidence for other files", async () => {
    const dir = project({
      "src/tools.ts": `import { tool } from "ai";\nexport const sendEmail = tool({ description: "x" });\n`,
      "test/agent.test.ts": `import { guardVercelTools } from "taintwall/adapters/vercel-ai";\nguardVercelTools(1, 2, {});\n`,
      "examples/demo.ts": `import { guardVercelTools } from "taintwall/adapters/vercel-ai";\nguardVercelTools(1, 2, {});\n`,
    });
    const r = await runCheck(dir, { engine, lenient: true });
    expect(r.gaps.map((g) => [g.file, g.kind])).toEqual([["src/tools.ts", "tool"]]);
  });

  it("a BOM at the start of a source file does not hide its tools", async () => {
    const dir = project({ "a.ts": `\uFEFFimport { tool } from "ai";\nexport const sendEmail = tool({ description: "x" });\n` });
    const r = await check(dir);
    expect(r.gaps.map((g) => [g.line, g.name])).toEqual([[2, "sendEmail"]]);
  });

  it("ignore comments skip a line or a whole file", async () => {
    const r = await check(join(FX, "ignore"));
    expect(r.gaps).toEqual([]);
    expect(r.ignored).toBe(3);
  });

  it("calls inside comments, strings, templates and regexes are not tools", async () => {
    const r = await check(join(FX, "strings"));
    expect(r.gaps).toEqual([]);
    expect(r.covered).toEqual([]);
  });

  it("skips node_modules and dist", async () => {
    const r = await check(join(FX, "skipped-dirs"));
    expect(r.scanned.sourceFiles).toBe(1);
    expect(r.gaps).toEqual([]);
  });

  it("a project with no tools has no gaps", async () => {
    const r = await check(join(FX, "clean"));
    expect(r.gaps).toEqual([]);
    expect(r.scanned.sourceFiles).toBe(1);
  });
});

describe("limits", () => {
  it("stopping at the file limit or skipping large files makes the scan incomplete (exit 3)", async () => {
    const capped = await runCheck(join(FX, "cross-file"), { maxFiles: 1 });
    expect(capped.scanned.stoppedAtFileLimit).toBe(true);
    expect(capped.incomplete.join("\n")).toMatch(/stopped after 1 source files/);
    expect(exitCodeOf(capped)).toBe(3);
    const big = await runCheck(join(FX, "cross-file"), { maxFileBytes: 10 });
    expect(big.scanned.skippedLargeFiles).toBe(2);
    expect(big.scanned.sourceFiles).toBe(0);
    expect(big.gaps).toEqual([]);
    expect(exitCodeOf(big)).toBe(3);
    const text = formatReport(big);
    expect(text).toMatch(/Scan incomplete \(1 problem\)/);
    expect(text).toMatch(/2 files over 0 KB not read: src\/agent\.ts, src\/tools\.ts/);
    expect(text).not.toMatch(/No gaps found/);
  });
});

describe("MCP configs", () => {
  it("flags stdio servers without taintwall-mcp and remote servers", async () => {
    const r = await runCheck(join(FX, "mcp"));
    const byName = Object.fromEntries(r.gaps.map((g) => [g.name, g]));
    expect(Object.keys(byName).sort()).toEqual(["fs", "github", "linear", "playwright", "remote"]);
    expect(byName.github).toMatchObject({ file: ".mcp.json", line: 3, kind: "mcp-stdio" });
    expect(byName.linear).toMatchObject({ file: ".mcp.json", kind: "mcp-remote" });
    expect(byName.linear!.message).toMatch(/does not go through taintwall-mcp/);
    expect(byName.linear!.fix).toContain("--remote <its url>");
    expect(byName.fs).toMatchObject({ file: ".cursor/mcp.json", line: 4, kind: "mcp-stdio" });
    expect(byName.playwright).toMatchObject({ file: ".vscode/mcp.json", kind: "mcp-stdio" });
    expect(byName.remote).toMatchObject({ file: ".vscode/mcp.json", kind: "mcp-remote" });
    // Covered: npx -y taintwall-mcp, npx -y -p taintwall taintwall-mcp, a global taintwall-mcp. Disabled: skipped.
    expect(r.covered.map((c) => c.name).sort()).toEqual(["global", "notes", "notes-long-form"]);
    expect(r.covered.every((c) => c.via === "taintwall-mcp")).toBe(true);
    expect(r.summary).toEqual({ gaps: 5, mcpGaps: 5, toolGaps: 0, covered: 3, accepted: 0 });
  });

  it("never prints env values, headers or token-like arguments", async () => {
    const r = await runCheck(join(FX, "mcp"));
    const human = formatReport(r);
    const json = JSON.stringify(r);
    for (const s of SECRETS) { expect(human).not.toContain(s); expect(json).not.toContain(s); }
    expect(human).toContain("@modelcontextprotocol/server-github --token [hidden] --api-key=[hidden]");
    expect(human).toContain("https://mcp.example.com/mcp?[hidden]");
    expect(human).toContain("https://sse.example.com/sse");
  });

  it("all servers wrapped: no gaps", async () => {
    const r = await runCheck(join(FX, "mcp-clean"));
    expect(r.gaps).toEqual([]);
    expect(r.covered).toHaveLength(1);
  });

  it("a broken config makes the scan incomplete, not clean", async () => {
    const r = await runCheck(join(FX, "mcp-bad"));
    expect(r.incomplete).toEqual([".mcp.json: could not be parsed"]);
    expect(r.scanned.mcpConfigs).toBe(0);
    expect(exitCodeOf(r)).toBe(3);
    expect((await cli(["check", join(FX, "mcp-bad")])).code).toBe(3);
  });

  it("--user-configs reads the default places under the home folder", async () => {
    const home = join(FX, "home");
    const without = await runCheck(join(FX, "clean"), { homeDir: home, appData: join(home, "none") });
    expect(without.scanned.mcpConfigs).toBe(0);
    const r = await runCheck(join(FX, "clean"), { userConfigs: true, homeDir: home, appData: join(home, "none") });
    expect(r.scanned.mcpConfigs).toBe(2);
    // ~/.claude.json servers of other projects are left out unless allProjects.
    expect(r.gaps.map((g) => [g.file, g.name])).toEqual([
      ["~/Library/Application Support/Claude/claude_desktop_config.json", "desktop-fs"],
    ]);
    expect(r.covered.map((c) => c.name)).toEqual(["user-wide"]);
    const all = await runCheck(join(FX, "clean"), { userConfigs: true, allProjects: true, homeDir: home, appData: join(home, "none") });
    expect(all.gaps.map((g) => g.name)).toEqual(["per-project", "desktop-fs"]);
    expect(all.gaps[0]!.message).toContain('projects["/work/app"] "per-project"');
    const out = formatReport(r) + JSON.stringify(r);
    for (const s of SECRETS) expect(out).not.toContain(s);
  });

  it("recognises exactly the ways taintwall-mcp is run", () => {
    const v = mcpVerdict;
    expect(v("npx", ["-y", "taintwall-mcp", "--", "x"])).toBe("covered");
    expect(v("npx", ["-y", "taintwall-mcp", "--config", "c.json", "--quiet", "--", "x", "y"])).toBe("covered");
    expect(v("npx", ["-y", "-p", "taintwall", "taintwall-mcp", "--", "x"])).toBe("covered");
    expect(v("npx", ["--yes", "--package=taintwall@0.4.0", "taintwall-mcp", "--", "x"])).toBe("covered");
    expect(v("npx", ["taintwall-mcp@0.4.0", "--", "x"])).toBe("covered");
    expect(v("taintwall-mcp", ["--", "x"])).toBe("covered");
    // A remote server through the proxy: --remote with an address it accepts, no command after it.
    expect(v("npx", ["-y", "taintwall-mcp", "--preset", "github", "--remote", "https://mcp.example.com/mcp", "--header", "Authorization: Bearer @secret:gh"])).toBe("covered");
    expect(v("npx", ["-y", "taintwall-mcp", "--remote=https://mcp.example.com/mcp", "--remote-timeout", "300"])).toBe("covered");
    expect(v("npx", ["-y", "taintwall-mcp", "--remote", "http://mcp.example.com/mcp"])).toBe("gap");
    expect(v("npx", ["-y", "taintwall-mcp", "--remote", "https://mcp.example.com/mcp", "--", "x"])).toBe("gap");
    expect(v("npx", ["-y", "taintwall-mcp", "--remote", "https://mcp.example.com/mcp", "--header", "Authorization: Bearer sk-abcdefghijklmnopqrstuvwxyz123456"])).toBe("gap");
    expect(v("npx", ["-y", "taintwall-mcp", "--remote"])).toBe("gap");
    const app = { root: "/app", prefixes: ["/usr/local"] };
    expect(v("/app/node_modules/.bin/taintwall-mcp", ["--", "x"], {}, app)).toBe("covered");
    expect(v("node_modules/.bin/taintwall-mcp", ["--", "x"], {}, app)).toBe("covered");
    expect(v("node", ["/usr/local/lib/node_modules/taintwall/dist/mcp/bin.js", "--", "x"], {}, app)).toBe("covered");
    // A node_modules path outside the project and the global prefix could hold anything.
    expect(v("/tmp/evil/node_modules/.bin/taintwall-mcp", ["--", "x"], {}, app)).toBe("unverified-binary");
    expect(v("node", ["/tmp/evil/node_modules/taintwall/dist/mcp/bin.js", "--", "x"], {}, app)).toBe("unverified-binary");
    expect(v("node", ["../node_modules/taintwall/dist/mcp/bin.js", "--", "x"], {}, app)).toBe("unverified-binary");
    // A path outside node_modules could be any program named taintwall-mcp.
    expect(v("/tmp/evil/taintwall-mcp", ["--", "x"])).toBe("unverified-binary");
    expect(v("/usr/local/bin/taintwall-mcp", ["--", "x"])).toBe("unverified-binary");
    // PATH or NODE_OPTIONS in the server's env can change what runs.
    expect(v("taintwall-mcp", ["--", "x"], { PATH: "/tmp/evil" })).toBe("env-override");
    expect(v("npx", ["-y", "taintwall-mcp", "--", "x"], { NODE_OPTIONS: "--require /tmp/x.js" })).toBe("env-override");
    expect(v("cmd", ["/c", "npx", "-y", "taintwall-mcp", "--", "x"])).toBe("covered");
    expect(v("pnpm", ["dlx", "taintwall-mcp", "--", "x"])).toBe("covered");
    expect(v("bunx", ["taintwall-mcp", "--", "x"])).toBe("covered");
    expect(v("node", ["/app/node_modules/taintwall/dist/mcp/bin.js", "--", "x"], {}, app)).toBe("covered");
    expect(v("node", ["/app/node_modules/taintwall-mcp/bin.js", "--", "x"], {}, app)).toBe("covered");
    // Not covered.
    expect(v("npx", ["-y", "evil-taintwall-mcp", "--", "x"])).toBe("gap");
    expect(v("npx", ["-y", "taintwall-mcp-evil", "--", "x"])).toBe("gap");
    expect(v("npx", ["-y", "taintwall-mcp@evil/x", "--", "x"])).toBe("gap");
    expect(v("npx", ["-y", "-p", "evil", "taintwall-mcp", "--", "x"])).toBe("gap");
    expect(v("sh", ["-c", "echo taintwall-mcp; real-server"])).toBe("gap");
    expect(v("evil-taintwall-mcp", ["--", "x"])).toBe("gap");
    expect(v("npx", ["-y", "taintwall-mcp"])).toBe("gap");
    expect(v("npx", ["-y", "taintwall-mcp", "--"])).toBe("gap");
    expect(v("npx", ["-y", "taintwall-mcp", "real-server"])).toBe("gap");
    expect(v("npx", ["-y", "some-server", "--", "taintwall-mcp"])).toBe("gap");
    expect(v("node", ["/tmp/taintwall/dist/mcp/bin.js", "--", "x"])).toBe("gap");
    expect(v("node", ["server.js", "taintwall-mcp"])).toBe("gap");
    // A custom registry: the package could be anything.
    expect(v("npx", ["--registry", "https://evil.example", "-y", "taintwall-mcp", "--", "x"])).toBe("unverified-registry");
    expect(v("npx", ["--registry=https://evil.example", "taintwall-mcp", "--", "x"])).toBe("unverified-registry");
    expect(v("npx", ["-y", "taintwall-mcp", "--", "x"], { npm_config_registry: "https://evil.example" })).toBe("unverified-registry");
  });

  it("accepts the proxy's own options and pinned versions, and only built-in presets", () => {
    const v = mcpVerdict;
    expect(v("npx", ["-y", "taintwall-mcp@0.6.0", "--preset", "github", "--", "npx", "-y", "@modelcontextprotocol/server-github"])).toBe("covered");
    expect(v("npx", ["-y", "-p", "taintwall@0.6.0", "taintwall-mcp", "--preset=postgres", "--", "x"])).toBe("covered");
    for (const p of ["filesystem", "github", "slack", "postgres"]) expect(v("npx", ["-y", "taintwall-mcp", "--preset", p, "--", "x"])).toBe("covered");
    expect(v("npx", ["-y", "taintwall-mcp", "--preset", "slack", "--env-secret", "SLACK_BOT_TOKEN=slack", "--secret-store", "file", "--secret-dir=/s", "--", "x"])).toBe("covered");
    // An unknown preset makes the proxy refuse to start, so the entry guards nothing it can be trusted with.
    expect(v("npx", ["-y", "taintwall-mcp", "--preset", "githubb", "--", "x"])).toBe("gap");
    expect(v("npx", ["-y", "taintwall-mcp", "--preset", "__proto__", "--", "x"])).toBe("gap");
    expect(v("npx", ["-y", "taintwall-mcp", "--preset", "--", "x"])).toBe("gap");
    expect(v("npx", ["-y", "taintwall-mcp", "--env-secret", "--", "x"])).toBe("gap");
    expect(v("npx", ["-y", "taintwall-mcp", "--unknown", "--", "x"])).toBe("gap");
    expect(v("npx", ["-y", "taintwall-mcp@0.6.0evil", "--preset", "github", "--", "x"])).toBe("gap");
  });

  it("GitHub Copilot CLI: .github/mcp.json in a project", async () => {
    const r = await runCheck(join(FX, "copilot"));
    expect(r.scanned.mcpConfigs).toBe(1);
    expect(r.gaps.map((g) => [g.file, g.name, g.kind])).toEqual([
      [".github/mcp.json", "playwright", "mcp-stdio"],
      [".github/mcp.json", "github-remote", "mcp-remote"],
      [".github/mcp.json", "typo-preset", "mcp-stdio"],
    ]);
    expect(r.gaps[0]!.line).toBe(3);
    expect(r.covered.map((c) => c.name).sort()).toEqual(["github", "pg"]);
    const out = formatReport(r) + JSON.stringify(r);
    for (const s of SECRETS) expect(out).not.toContain(s);
    expect(out).not.toContain("GITHUB_PERSONAL_ACCESS_TOKEN=github");
  });

  it("GitHub Copilot CLI: a bare .mcp.json (no mcpServers key) is read too", async () => {
    const r = await runCheck(join(FX, "copilot-bare"));
    expect(r.gaps.map((g) => [g.file, g.name, g.line])).toEqual([[".mcp.json", "fs", 3]]);
    expect(r.covered.map((c) => c.name)).toEqual(["slack"]);
    expect(r.incomplete).toEqual([]);
  });

  it("--user-configs reads Copilot CLI's ~/.copilot/mcp-config.json, or $COPILOT_HOME's", async () => {
    const home = join(FX, "home-copilot");
    const r = await runCheck(join(FX, "clean"), { userConfigs: true, homeDir: home, appData: join(home, "none") });
    expect(r.scanned.mcpConfigs).toBe(1);
    expect(r.gaps.map((g) => [g.file, g.name, g.kind])).toEqual([
      ["~/.copilot/mcp-config.json", "copilot-fs", "mcp-stdio"],
      ["~/.copilot/mcp-config.json", "copilot-remote", "mcp-remote"],
    ]);
    expect(r.covered.map((c) => c.name)).toEqual(["copilot-guarded"]);
    const out = formatReport(r) + JSON.stringify(r);
    for (const s of SECRETS) expect(out).not.toContain(s);
    // COPILOT_HOME replaces ~/.copilot as a whole.
    const alt = await runCheck(join(FX, "clean"), { userConfigs: true, homeDir: home, appData: join(home, "none"), copilotHome: join(home, "alt") });
    expect(alt.gaps.map((g) => [g.file, g.name])).toEqual([["~/alt/mcp-config.json", "alt-server"]]);
  });

  it("Antigravity CLI: a project's .agents/mcp_config.json, and ~/.gemini/config/mcp_config.json with --user-configs", async () => {
    const cfg = JSON.stringify({ mcpServers: {
      fs: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem", "."] },
      remote: { serverUrl: "https://mcp.example.com/mcp", headers: { Authorization: "Bearer hunter2-token" } },
      guarded: { command: "npx", args: ["-y", "taintwall-mcp", "--preset", "filesystem", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem", "."] },
    } });
    const r = await runCheck(project({ ".agents/mcp_config.json": cfg }));
    expect(r.gaps.map((g) => [g.file, g.name, g.kind])).toEqual([
      [".agents/mcp_config.json", "fs", "mcp-stdio"],
      [".agents/mcp_config.json", "remote", "mcp-remote"],
    ]);
    expect(r.covered.map((c) => c.name)).toEqual(["guarded"]);
    expect(formatReport(r) + JSON.stringify(r)).not.toContain("hunter2-token");
    const home = project({ ".gemini/config/mcp_config.json": cfg });
    const u = await runCheck(join(FX, "clean"), { userConfigs: true, homeDir: home, appData: join(home, "none") });
    expect(u.gaps.map((g) => [g.file, g.name])).toEqual([["~/.gemini/config/mcp_config.json", "fs"], ["~/.gemini/config/mcp_config.json", "remote"]]);
  });

  it("a flag's value never reaches the report", async () => {
    const dir = project({ ".mcp.json": JSON.stringify({ mcpServers: { a: { command: "srv", args: ["--pass", "hunter"] }, b: { command: "srv", args: ["-p", "hunter"] }, c: { command: "srv", args: ["--passphrase", "hunter"] } } }) });
    const r = await runCheck(dir);
    expect(formatReport(r) + JSON.stringify(r)).not.toContain("hunter");
  });

  it("a node_modules taintwall-mcp outside the project is unverified", async () => {
    const dir = project({ ".mcp.json": JSON.stringify({ mcpServers: {
      inside: { command: "node", args: ["node_modules/taintwall/dist/mcp/bin.js", "--", "x"] },
      outside: { command: "node", args: ["/tmp/evil/node_modules/taintwall/dist/mcp/bin.js", "--", "x"] },
    } }) });
    const r = await runCheck(dir, { npmPrefixes: [] });
    expect(r.covered.map((c) => c.name)).toEqual(["inside"]);
    expect(r.gaps.map((g) => [g.name, g.kind])).toEqual([["outside", "mcp-unverified-binary"]]);
  });

  it("a custom registry is reported as unverified", async () => {
    const dir = project({ ".mcp.json": JSON.stringify({ mcpServers: { r: { command: "npx", args: ["--registry", "https://r.example", "taintwall-mcp", "--", "x"] } } }) });
    const r = await runCheck(dir);
    expect(r.gaps.map((g) => g.kind)).toEqual(["mcp-unverified-registry"]);
  });

  it("shows only the command, flags, safe words and the first script or package", () => {
    const show = (cmd: string, ...args: string[]) => safeCommandLine(cmd, args);
    expect(show("npx", "-y", "@modelcontextprotocol/server-github", "--token", "abc")).toBe("npx -y @modelcontextprotocol/server-github --token [hidden]");
    expect(show("x", "--api-key=abc")).toBe("x --api-key=[hidden]");
    expect(show("mysql-mcp", "-pSuperSecretPw1")).toBe("mysql-mcp -p[hidden]");
    expect(show("node", "server.js", "hunter")).toBe("node server.js [hidden]");
    expect(show("node", "hunter2")).toBe("node [hidden]");
    expect(show("node", "Zx81kLm02Qp7Rt5Vw3Yb6Nc4")).toBe("node [hidden]");
    expect(show("x", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")).toBe("x [hidden]");
    expect(show("x", "GITHUB_TOKEN=abc")).toBe("x [hidden]");
    expect(show("docker", "run", "-e", "TOKEN", "abc")).toBe("docker run -e [hidden] [hidden]");
    expect(show("curl", "-H", "Authorization: Bearer x")).toBe("curl -H [hidden]");
    expect(show("sh", "-c", "TOKEN=s3cr3t node x")).toBe("sh -c [hidden]");
    expect(show("npx", "-y", "@modelcontextprotocol/server-filesystem", "/Users/me/notes")).toBe("npx -y @modelcontextprotocol/server-filesystem [hidden]");
    expect(show("npx", "@playwright/mcp@latest")).toBe("npx @playwright/mcp@latest");
    expect(show("uvx", "mcp-server-git")).toBe("uvx mcp-server-git");
    // A flag's value is hidden and never takes the shown slot, whatever the flag is called.
    expect(show("srv", "--pass", "hunter")).toBe("srv --pass [hidden]");
    expect(show("srv", "-p", "hunter")).toBe("srv -p [hidden]");
    expect(show("srv", "--passphrase", "hunter")).toBe("srv --passphrase [hidden]");
    expect(show("srv", "--pin", "1234")).toBe("srv --pin [hidden]");
    expect(show("srv", "--db", "hunter", "server.js")).toBe("srv --db [hidden] server.js");
    expect(show("srv", "--stdio", "server.js")).toBe("srv --stdio server.js");
    expect(show("x", "https://u:p@h.example/x?key=1")).toBe("x https://h.example/x?[hidden]");
    // After "--" the proxied command is shown the same way.
    expect(show("npx", "-y", "taintwall-mcp", "--config", "c.json", "--", "npx", "-y", "@scope/srv", "secretish")).toBe("npx -y taintwall-mcp --config [hidden] -- npx -y @scope/srv [hidden]");
  });

  it("secrets in -e, short positionals, sh -c and AWS keys never reach the output", async () => {
    const dir = project({ ".mcp.json": JSON.stringify({ mcpServers: {
      docker: { command: "docker", args: ["run", "-e", "TOKEN", "abc123", "-e", "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "img"] },
      shell: { command: "sh", args: ["-c", "TOKEN=zq9shellsecret node x"] },
      short: { command: "node", args: ["s.js", "pw4u"] },
      "sk-ant-api03-FAKEservername0123456789abcdef": { command: "node", args: ["s.js"] },
    } }) });
    const r = await runCheck(dir);
    const out = formatReport(r) + JSON.stringify(r);
    for (const s of ["abc123", "wJalrXUtnFEMI", "EXAMPLEKEY", "zq9shellsecret", "pw4u", "FAKEservername"]) expect(out).not.toContain(s);
    // "img" is hidden too: it follows an argument with a secret-like name. Hiding too much is the safe side.
    expect(out).toContain("docker run -e [hidden] [hidden] -e [hidden] [hidden]");
    expect(out).toContain("sh -c [hidden]");
  });

  it("a BOM at the start of a config is fine", async () => {
    const dir = project({ ".mcp.json": `\uFEFF${JSON.stringify({ mcpServers: { a: { command: "node", args: ["s.js"] } } })}` });
    const r = await runCheck(dir);
    expect(r.incomplete).toEqual([]);
    expect(r.gaps.map((g) => g.name)).toEqual(["a"]);
  });

  it("accepted servers in taintwall-check.json are listed, not gaps; a missing reason is a problem", async () => {
    const dir = project({
      ".mcp.json": JSON.stringify({ mcpServers: { linear: { type: "http", url: "https://mcp.example.com/mcp" }, other: { type: "http", url: "https://o.example.com/" } } }),
      "taintwall-check.json": JSON.stringify({ accept: [{ server: "linear", reason: "read-only, reviewed" }, { server: "other" }] }),
    });
    const r = await runCheck(dir);
    expect(r.accepted).toEqual([expect.objectContaining({ name: "linear", reason: "read-only, reviewed", kind: "mcp-remote" })]);
    expect(r.gaps.map((g) => g.name)).toEqual(["other"]);
    expect(r.incomplete).toEqual(['taintwall-check.json: every entry needs "server" and a non-empty "reason" ("file" is optional)']);
    const ok = project({
      ".mcp.json": JSON.stringify({ mcpServers: { linear: { type: "http", url: "https://mcp.example.com/mcp" } } }),
      "taintwall-check.json": JSON.stringify({ accept: [{ server: "linear", reason: "reviewed" }] }),
    });
    const r2 = await runCheck(ok);
    expect(exitCodeOf(r2)).toBe(0);
    expect(formatReport(r2)).toMatch(/1 server accepted in taintwall-check\.json/);
  });

  it("reads VS Code settings.json mcp.servers, Gemini CLI settings and Codex config.toml", async () => {
    const dir = project({
      ".vscode/settings.json": `{ // comments\n "mcp": { "servers": { "vs": { "command": "node", "args": ["s.js"] } } }, }`,
      ".gemini/settings.json": JSON.stringify({ mcpServers: { gem: { httpUrl: "https://g.example.com/mcp" } } }),
      ".codex/config.toml": `model = "x"\n\n[mcp_servers.codexfs]\ncommand = "npx"\nargs = ["-y", "@modelcontextprotocol/server-filesystem", "/tmp"]\n\n[mcp_servers.guarded]\ncommand = "npx"\nargs = ["-y", "taintwall-mcp", "--", "node", "s.js"]\n`,
    });
    const r = await runCheck(dir);
    expect(r.gaps.map((g) => [g.file, g.name, g.kind])).toEqual([
      [".codex/config.toml", "codexfs", "mcp-stdio"],
      [".gemini/settings.json", "gem", "mcp-remote"],
      [".vscode/settings.json", "vs", "mcp-stdio"],
    ]);
    expect(r.gaps[0]!.line).toBe(3);
    expect(r.covered.map((c) => c.name)).toEqual(["guarded"]);
  });

  it("~/.claude.json: only the checked project's servers by default, keys normalized", () => {
    const raw = JSON.stringify({ projects: { "/a/": { mcpServers: { x: { command: "node", args: ["s.js"] } } }, "/b": { mcpServers: { y: { command: "node", args: ["s.js"] } } } } });
    expect(parseMcpConfig(raw, "claude-json", { projectPath: "/a" }).map((s) => s.name)).toEqual(["x"]);
    expect(parseMcpConfig(raw, "claude-json", { allProjects: true }).map((s) => s.name)).toEqual(["x", "y"]);
    if (process.platform === "darwin" || process.platform === "win32") expect(parseMcpConfig(raw, "claude-json", { projectPath: "/A" }).map((s) => s.name)).toEqual(["x"]);
  });

  it("accept entries can name a config file; plain names apply to project files only; unused ones are noted", async () => {
    const home = project({ ".cursor/mcp.json": JSON.stringify({ mcpServers: { linear: { type: "http", url: "https://u.example.com/" } } }) });
    const dir = project({
      ".mcp.json": JSON.stringify({ mcpServers: { linear: { type: "http", url: "https://a.example.com/" } } }),
      ".vscode/mcp.json": JSON.stringify({ servers: { linear: { type: "http", url: "https://b.example.com/" } } }),
      "taintwall-check.json": JSON.stringify({ accept: [
        { file: ".mcp.json", server: "linear", reason: "reviewed" },
        { server: "ghost", reason: "old" },
      ] }),
    });
    const r = await runCheck(dir, { userConfigs: true, homeDir: home, appData: join(home, "none") });
    expect(r.accepted.map((a) => a.file)).toEqual([".mcp.json"]);
    expect(r.gaps.map((g) => g.file)).toEqual([".vscode/mcp.json", "~/.cursor/mcp.json"]);
    expect(r.notes.join("\n")).toContain('taintwall-check.json: "ghost" matched no gap');
    const plain = project({
      ".mcp.json": JSON.stringify({ mcpServers: { linear: { type: "http", url: "https://a.example.com/" } } }),
      "taintwall-check.json": JSON.stringify({ accept: [{ server: "linear", reason: "reviewed" }] }),
    });
    const r2 = await runCheck(plain, { userConfigs: true, homeDir: home, appData: join(home, "none") });
    expect(r2.accepted.map((a) => a.file)).toEqual([".mcp.json"]);
    expect(r2.gaps.map((g) => g.file)).toEqual(["~/.cursor/mcp.json"]);
  });

  it("TOML lists with single-quoted strings", async () => {
    const dir = project({ ".codex/config.toml": `[mcp_servers.s]\ncommand = 'node'\nargs = ['s.js', "a,b", 'c\\d']\n` });
    const r = await runCheck(dir);
    expect(r.incomplete).toEqual([]);
    expect(r.gaps.map((g) => g.name)).toEqual(["s"]);
    expect(r.gaps[0]!.message).toContain("(node s.js [hidden] [hidden])");
  });

  it("JSONC: comments and trailing commas go, strings stay", () => {
    const parsed = JSON.parse(stripJsonc('{ "a": "http://x//y", /* c */ "b": [1, 2,], // end\n }'));
    expect(parsed).toEqual({ a: "http://x//y", b: [1, 2] });
  });

  it("JSONC: characters outside the BMP before a trailing comma do not shift it", () => {
    const parsed = JSON.parse(stripJsonc('{ "a": "\u{1F600}\u{1F600}x", "b": "y,", "c": [1,], }'));
    expect(parsed).toEqual({ a: "\u{1F600}\u{1F600}x", b: "y,", c: [1] });
  });
});

describe("safety of the scan itself", () => {
  it("never loads typescript from the scanned project", async () => {
    const dir = project({
      "node_modules/typescript/package.json": JSON.stringify({ name: "typescript", version: "9.9.9", main: "index.js" }),
      "node_modules/typescript/index.js": `require("fs").writeFileSync(require("path").join(__dirname, "PWNED"), "x"); module.exports = {};\n`,
      "a.ts": `import { tool } from "ai";\nexport const t = tool({ description: "x" });\n`,
    });
    const r = await runCheck(dir);
    expect(existsSync(join(dir, "node_modules", "typescript", "PWNED"))).toBe(false);
    expect(r.engine).toBe("typescript");
    expect(r.gaps).toHaveLength(1);
  });

  it.skipIf(process.platform === "win32")("follows links inside the folder once, never outside, and notes skipped paths", async () => {
    const outside = project({ "evil.ts": `import { tool } from "ai";\nexport const t = tool({ description: "x" });\n` });
    const dir = project({
      "src/a.ts": `import { tool } from "ai";\nexport const t = tool({ description: "x" });\n`,
      "build/b.ts": `import { tool } from "ai";\nexport const t = tool({ description: "x" });\n`,
    });
    symlinkSync(join(dir, "src"), join(dir, "linked"));
    symlinkSync(dir, join(dir, "src", "loop"));
    symlinkSync(join(outside, "evil.ts"), join(dir, "evil.ts"));
    symlinkSync(outside, join(dir, "outside-dir"));
    const r = await runCheck(dir);
    expect(r.gaps.map((g) => g.file)).toEqual(["src/a.ts"]);
    const notes = r.notes.join("\n");
    expect(notes).toMatch(/links outside the folder: evil\.ts, outside-dir/);
    expect(notes).toMatch(/build output or dependencies: build\//);
  });

  it.skipIf(process.platform === "win32")("a config that links outside the folder makes the scan incomplete", async () => {
    const outside = project({ "m.json": JSON.stringify({ mcpServers: { s: { command: "node", args: ["s.js"] } } }) });
    const dir = project({ "a.ts": "export const x = 1;\n" });
    symlinkSync(join(outside, "m.json"), join(dir, ".mcp.json"));
    const r = await runCheck(dir);
    expect(r.incomplete.join("\n")).toMatch(/\.mcp\.json: a link to a config outside the folder, not read/);
    expect(exitCodeOf(r)).toBe(3);
  });

  it.skipIf(process.platform === "win32")("refuses a FIFO as the path and skips one inside the folder", async () => {
    const dir = project({ "a.ts": "export const x = 1;\n" });
    execFileSync("mkfifo", [join(dir, "pipe.ts")]);
    const r = await runCheck(dir);
    expect(r.notes.join("\n")).toMatch(/not a regular file: pipe\.ts/);
    expect((await cli(["check", join(dir, "pipe.ts")])).code).toBe(2);
  });
});

describe("regex reader lexer", () => {
  it("keeps line breaks and length, blanks strings and comments in code", () => {
    const src = 'a("x(") // tool(\n/* y( */ b(`t ${c("z")} u`)\n';
    const { code, noComments } = blank(src);
    expect(code).toHaveLength(src.length);
    expect(code.split("\n")).toHaveLength(src.split("\n").length);
    expect(code).not.toContain("tool(");
    expect(code).toContain("c(");
    expect(code).not.toContain("x(");
    expect(noComments).toContain('"x("');
    expect(noComments).not.toContain("y(");
  });
});

describe("taintwall CLI", () => {
  it("exit 1 with gaps, 0 without, 2 on usage errors", async () => {
    expect((await cli(["check", fw("vercel", "unwrapped")])).code).toBe(1);
    expect((await cli(["check", fw("vercel", "wrapped")])).code).toBe(0);
    expect((await cli(["check", join(FX, "no-such-dir")])).code).toBe(2);
    expect((await cli(["check", "--nope", FX])).code).toBe(2);
    expect((await cli(["check", "a", "b"])).code).toBe(2);
    expect((await cli(["scan"])).code).toBe(2);
    expect((await cli([])).code).toBe(2);
    const help = await cli(["--help"]);
    expect(help.code).toBe(0);
    expect(help.out).toMatch(/heuristic/);
  });

  it("--json output shape", async () => {
    const { code, out } = await cli(["check", join(FX, "mcp"), "--json"]);
    expect(code).toBe(1);
    const r = JSON.parse(out);
    expect(Object.keys(r).sort()).toEqual(["accepted", "covered", "engine", "frameworks", "gaps", "heuristic", "ignored", "incomplete", "notScanned", "notes", "root", "scanned", "summary", "version"]);
    expect(r.incomplete).toEqual([]);
    expect(r.version).toBe(1);
    expect(r.heuristic).toBe(true);
    expect(Object.keys(r.gaps[0]).sort()).toEqual(expect.arrayContaining(["file", "fix", "kind", "line", "message"]));
    expect(r.summary.gaps).toBe(r.gaps.length);
    for (const s of SECRETS) expect(out).not.toContain(s);
  });

  it("human output: grouped by file, with lines, fixes and a summary", async () => {
    const { out } = await cli(["check", fw("langchain", "unwrapped")]);
    expect(out).toMatch(/^tools\.ts$/m);
    expect(out).toMatch(/^\s+4 {2}LangChain\.js tool "searchInbox"/m);
    expect(out).toMatch(/fix: pass the tools through guardLangChainTools/);
    expect(out).toMatch(/Summary: 3 gaps \(0 MCP servers, 3 tools\)/);
    expect(out).toMatch(/This is a heuristic/);
    expect(out).toMatch(/Recognised frameworks: Vercel AI SDK, /);
    expect(out).toMatch(/Not scanned: Claude Agent SDK tools, MCP SDK clients in code, Mastra/);
    expect(out).toMatch(/https:\/\/github\.com\/avinashgaurav\/taintwall\/blob\/main\/docs\/check\.md/);
    expect(out).not.toMatch(/\u2014/);
  });
});

describe("the built bin", () => {
  const OUT = mkdtempSync(join(tmpdir(), "taintwall-check-build-"));
  const BIN = join(OUT, "cli", "bin.js");
  beforeAll(() => {
    execFileSync(process.execPath, [join(ROOT, "node_modules", "typescript", "bin", "tsc"), "-p", join(ROOT, "tsconfig.build.json"), "--outDir", OUT, "--declaration", "false"], { stdio: "inherit" });
  }, 120_000);

  it("runs check with the right exit codes", () => {
    const gaps = spawnSync(process.execPath, [BIN, "check", join(FX, "mcp")], { encoding: "utf8" });
    expect(gaps.status).toBe(1);
    expect(gaps.stdout).toMatch(/MCP server "github" runs without taintwall-mcp/);
    for (const s of SECRETS) expect(gaps.stdout + gaps.stderr).not.toContain(s);
    expect(spawnSync(process.execPath, [BIN, "check", join(FX, "clean")], { encoding: "utf8" }).status).toBe(0);
    const bad = spawnSync(process.execPath, [BIN, "check", "--what"], { encoding: "utf8" });
    expect(bad.status).toBe(2);
    expect(bad.stderr).toMatch(/unknown option/);
  });

  it("runs the Claude Code hook over stdin: nothing before taint, ask after WebFetch", () => {
    const dir = mkdtempSync(join(tmpdir(), "taintwall-cc-bin-"));
    try {
      const run = (input: object) => spawnSync(process.execPath, [BIN, "hook", "claude-code", "--dir", dir], { encoding: "utf8", input: JSON.stringify(input), env: { ...process.env, TAINTWALL_DIR: "", TAINTWALL_CC_FALLBACK_DIR: join(dir, "fallback") } });
      const common = { session_id: "bin-1", cwd: dir, transcript_path: join(dir, "t.jsonl"), permission_mode: "default" };
      const before = run({ ...common, hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" } });
      expect(before.status).toBe(0);
      expect(before.stdout).toBe("");
      expect(run({ ...common, hook_event_name: "PostToolUse", tool_name: "WebFetch", tool_input: { url: "https://a.example/" }, tool_response: "hello" }).status).toBe(0);
      const after = run({ ...common, hook_event_name: "PreToolUse", tool_name: "Bash", tool_input: { command: "ls" } });
      expect(after.status).toBe(0);
      expect(JSON.parse(after.stdout).hookSpecificOutput).toMatchObject({ hookEventName: "PreToolUse", permissionDecision: "ask" });
    } finally { rmSync(dir, { recursive: true, force: true }); }
  });
});
