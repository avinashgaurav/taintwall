// `taintwall check`: finds AI tools and MCP servers that do not go through taintwall. Fixture projects live under
// test/fixtures/check/.
import { describe, it, expect, beforeAll } from "vitest";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, realpathSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { runCheck, formatReport, exitCodeOf, type CheckReport } from "../src/check/index.js";
import { mcpVerdict, parseMcpConfig, safeArg, stripJsonc } from "../src/check/mcp.js";
import { blank } from "../src/check/facts.js";
import { runCli } from "../src/cli/main.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const FX = join(ROOT, "test", "fixtures", "check");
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
  // tool is covered but marked untraced.
  const traced = new Set(["vercel", "openai-agents", "langchain", "genkit", "gemini", "openai"]);
  it.each(cases)("%s: a wrapped tool is covered", async (name, label) => {
    const r = await check(fw(name, "wrapped"));
    expect(r.gaps).toEqual([]);
    expect(r.covered.length).toBeGreaterThan(0);
    for (const c of r.covered) { expect(c.framework).toBe(label); expect(c.via).toBe(traced.has(name) ? "same-file" : "same-file-untraced"); }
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
    expect(partial.gaps.map((g) => g.kind)).toEqual(["genkit-partial"]);
    expect(partial.gaps[0]!.message).toMatch(/guardGenkitTools/);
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
    expect(r.covered.map((c) => [c.name, c.via])).toEqual([["a", "same-file"], ["b", "same-file-untraced"]]);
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
    expect(byName.linear!.message).toMatch(/not cover|cannot cover/);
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
    expect(v("/usr/local/bin/taintwall-mcp", ["--", "x"])).toBe("covered");
    expect(v("C:\\npm\\taintwall-mcp.cmd", ["--", "x"])).toBe("covered");
    expect(v("cmd", ["/c", "npx", "-y", "taintwall-mcp", "--", "x"])).toBe("covered");
    expect(v("pnpm", ["dlx", "taintwall-mcp", "--", "x"])).toBe("covered");
    expect(v("bunx", ["taintwall-mcp", "--", "x"])).toBe("covered");
    expect(v("node", ["/app/node_modules/taintwall/dist/mcp/bin.js", "--", "x"])).toBe("covered");
    expect(v("node", ["/app/node_modules/taintwall-mcp/bin.js", "--", "x"])).toBe("covered");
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

  it("a custom registry is reported as unverified", async () => {
    const dir = project({ ".mcp.json": JSON.stringify({ mcpServers: { r: { command: "npx", args: ["--registry", "https://r.example", "taintwall-mcp", "--", "x"] } } }) });
    const r = await runCheck(dir);
    expect(r.gaps.map((g) => g.kind)).toEqual(["mcp-unverified-registry"]);
  });

  it("shows only arguments that pass a strict check", () => {
    expect(safeArg("abc", "--password")).toBe("[hidden]");
    expect(safeArg("GITHUB_TOKEN=abc")).toBe("[hidden]");
    expect(safeArg("--api-key=abc")).toBe("--api-key=[hidden]");
    expect(safeArg("Zx81kLm02Qp7Rt5Vw3Yb6Nc4")).toBe("[hidden]");
    expect(safeArg("wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")).toBe("[hidden]");
    expect(safeArg("aB3+dE6/gH9=")).toBe("[hidden]");
    expect(safeArg("hunter2")).toBe("[hidden]");
    expect(safeArg("TOKEN", "-e")).toBe("[hidden]");
    expect(safeArg("abc", "TOKEN")).toBe("[hidden]");
    expect(safeArg("Authorization: Bearer x", "-H")).toBe("[hidden]");
    expect(safeArg("TOKEN=s3cr3t node x")).toBe("[hidden]");
    expect(safeArg("/Users/me/notes")).toBe("/Users/me/notes");
    expect(safeArg("server.js")).toBe("server.js");
    expect(safeArg("@modelcontextprotocol/server-filesystem")).toBe("@modelcontextprotocol/server-filesystem");
    expect(safeArg("@playwright/mcp@latest")).toBe("@playwright/mcp@latest");
    expect(safeArg("mcp-server-git")).toBe("mcp-server-git");
    expect(safeArg("https://u:p@h.example/x?key=1")).toBe("https://h.example/x?[hidden]");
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
    expect(r.incomplete).toEqual(['taintwall-check.json: every entry needs "server" and a non-empty "reason"']);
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

  it("~/.claude.json: only the checked project's servers by default", () => {
    const raw = JSON.stringify({ projects: { "/a": { mcpServers: { x: { command: "node", args: ["s.js"] } } }, "/b": { mcpServers: { y: { command: "node", args: ["s.js"] } } } } });
    expect(parseMcpConfig(raw, "claude-json", { projectPath: "/a" }).map((s) => s.name)).toEqual(["x"]);
    expect(parseMcpConfig(raw, "claude-json", { allProjects: true }).map((s) => s.name)).toEqual(["x", "y"]);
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
});
