// `taintwall check`: finds AI tools and MCP servers that do not go through taintwall. Fixture projects live under
// test/fixtures/check/.
import { describe, it, expect, beforeAll } from "vitest";
import { execFileSync, spawnSync } from "node:child_process";
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { runCheck, formatReport, type CheckReport } from "../src/check/index.js";
import { runsTaintwallMcp, safeArg, stripJsonc } from "../src/check/mcp.js";
import { blank } from "../src/check/facts.js";
import { runCli } from "../src/cli/main.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const FX = join(ROOT, "test", "fixtures", "check");
const fw = (name: string, variant: string) => join(FX, "frameworks", name, variant);

const toolGaps = (r: CheckReport) => r.gaps.filter((g) => g.kind === "tool" || g.kind === "hosted-tool");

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

  it.each(cases)("%s: a wrapped tool is covered", async (name, label) => {
    const r = await check(fw(name, "wrapped"));
    expect(r.gaps).toEqual([]);
    expect(r.covered.length).toBeGreaterThan(0);
    for (const c of r.covered) { expect(c.framework).toBe(label); expect(c.via).toBe("same-file"); }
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

  it("a wrapper in another file counts as covered, marked as such", async () => {
    const r = await check(join(FX, "cross-file"));
    expect(r.gaps).toEqual([]);
    expect(r.covered).toEqual([expect.objectContaining({ file: "src/tools.ts", via: "other-file", wrapperFiles: ["src/agent.ts"] })]);
    expect(formatReport(r)).toMatch(/only by an adapter in another file/);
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
  it("stops at the file limit and skips large files, and says so", async () => {
    const capped = await runCheck(join(FX, "cross-file"), { maxFiles: 1 });
    expect(capped.scanned.stoppedAtFileLimit).toBe(true);
    expect(capped.notes.join("\n")).toMatch(/stopped after 1 source files/);
    const big = await runCheck(join(FX, "cross-file"), { maxFileBytes: 10 });
    expect(big.scanned.skippedLargeFiles).toBe(2);
    expect(big.scanned.sourceFiles).toBe(0);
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
    expect(r.summary).toEqual({ gaps: 5, mcpGaps: 5, toolGaps: 0, covered: 3 });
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

  it("a broken config is a note, not a crash", async () => {
    const r = await runCheck(join(FX, "mcp-bad"));
    expect(r.notes).toEqual([".mcp.json: not valid JSON, skipped"]);
    expect(r.scanned.mcpConfigs).toBe(0);
  });

  it("--user-configs reads the default places under the home folder", async () => {
    const home = join(FX, "home");
    const without = await runCheck(join(FX, "clean"), { homeDir: home, appData: join(home, "none") });
    expect(without.scanned.mcpConfigs).toBe(0);
    const r = await runCheck(join(FX, "clean"), { userConfigs: true, homeDir: home, appData: join(home, "none") });
    expect(r.scanned.mcpConfigs).toBe(2);
    expect(r.gaps.map((g) => [g.file, g.name])).toEqual([
      ["~/.claude.json", "per-project"],
      ["~/Library/Application Support/Claude/claude_desktop_config.json", "desktop-fs"],
    ]);
    expect(r.gaps[0]!.message).toContain('projects["/work/app"] "per-project"');
    expect(r.covered.map((c) => c.name)).toEqual(["user-wide"]);
    const out = formatReport(r) + JSON.stringify(r);
    for (const s of SECRETS) expect(out).not.toContain(s);
  });

  it("recognises the ways taintwall-mcp is run", () => {
    expect(runsTaintwallMcp("npx", ["-y", "taintwall-mcp", "--", "x"])).toBe(true);
    expect(runsTaintwallMcp("npx", ["-y", "-p", "taintwall", "taintwall-mcp", "--", "x"])).toBe(true);
    expect(runsTaintwallMcp("npx", ["--yes", "--package=taintwall", "taintwall-mcp"])).toBe(true);
    expect(runsTaintwallMcp("npx", ["taintwall-mcp@0.4.0", "--", "x"])).toBe(true);
    expect(runsTaintwallMcp("taintwall-mcp", ["--", "x"])).toBe(true);
    expect(runsTaintwallMcp("/usr/local/bin/taintwall-mcp", [])).toBe(true);
    expect(runsTaintwallMcp("C:\\npm\\taintwall-mcp.cmd", [])).toBe(true);
    expect(runsTaintwallMcp("cmd", ["/c", "npx", "-y", "taintwall-mcp", "--", "x"])).toBe(true);
    expect(runsTaintwallMcp("pnpm", ["dlx", "taintwall-mcp", "--", "x"])).toBe(true);
    expect(runsTaintwallMcp("bunx", ["taintwall-mcp"])).toBe(true);
    expect(runsTaintwallMcp("node", ["/app/node_modules/taintwall/dist/mcp/bin.js", "--", "x"])).toBe(true);
    expect(runsTaintwallMcp("npx", ["-y", "some-server", "--", "taintwall-mcp"])).toBe(false);
    expect(runsTaintwallMcp("node", ["server.js", "taintwall-mcp"])).toBe(false);
    expect(runsTaintwallMcp("uvx", ["taintwall-mcp-lookalike"])).toBe(false);
  });

  it("hides secret-looking arguments", () => {
    expect(safeArg("abc", "--password")).toBe("[hidden]");
    expect(safeArg("GITHUB_TOKEN=abc")).toBe("GITHUB_TOKEN=[hidden]");
    expect(safeArg("Zx81kLm02Qp7Rt5Vw3Yb6Nc4")).toBe("[hidden]");
    expect(safeArg("/Users/me/notes")).toBe("/Users/me/notes");
    expect(safeArg("@modelcontextprotocol/server-filesystem")).toBe("@modelcontextprotocol/server-filesystem");
    expect(safeArg("https://u:p@h.example/x?key=1")).toBe("https://h.example/x?[hidden]");
  });

  it("JSONC: comments and trailing commas go, strings stay", () => {
    const parsed = JSON.parse(stripJsonc('{ "a": "http://x//y", /* c */ "b": [1, 2,], // end\n }'));
    expect(parsed).toEqual({ a: "http://x//y", b: [1, 2] });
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
    expect(Object.keys(r).sort()).toEqual(["covered", "engine", "gaps", "heuristic", "ignored", "notes", "root", "scanned", "summary", "version"]);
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
