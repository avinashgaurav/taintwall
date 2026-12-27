// Windows only (the windows-latest CI job): real round trips through cmd.exe. A batch file gets tricky arguments and
// prints what it received; npx runs; the proxy starts an MCP server that is a .cmd and answers through it.
// Skipped on other platforms; test/mcp-launch.test.ts covers the same logic with Windows stubbed.
import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { launchSpec } from "../src/mcp/launch.js";

const WIN = process.platform === "win32";
const ROOT = fileURLToPath(new URL("..", import.meta.url));
const OUT = join(ROOT, "node_modules", ".taintwall-mcp-wintest");
const BIN = join(OUT, "mcp", "bin.js");
const SERVER = join(ROOT, "test", "fixtures", "fake-mcp-server.mjs");
let dir = "";

function run(command: string, args: string[], env: NodeJS.ProcessEnv = process.env) {
  const s = launchSpec(command, args, { env });
  return spawnSync(s.command, s.args, { encoding: "utf8", env: s.env ? { ...env, ...s.env } : env, ...(s.windowsVerbatimArguments ? { windowsVerbatimArguments: true } : {}) });
}

describe.skipIf(!WIN)("mcp launch: real cmd.exe on Windows", () => {
  beforeAll(() => {
    // A folder with a space in its name, like "C:\Program Files".
    dir = mkdtempSync(join(tmpdir(), "tw launch "));
    writeFileSync(join(dir, "echo.js"), "process.stdout.write(JSON.stringify(process.argv.slice(2)));\n");
    writeFileSync(join(dir, "tw-echo.cmd"), `@"${process.execPath}" "%~dp0echo.js" %*\r\n`);
    writeFileSync(join(dir, "fake-mcp.cmd"), `@"${process.execPath}" "${SERVER}" %*\r\n`);
    execFileSync(process.execPath, [join(ROOT, "node_modules", "typescript", "bin", "tsc"), "-p", join(ROOT, "tsconfig.build.json"), "--outDir", OUT, "--declaration", "false"], { stdio: "inherit" });
  }, 120_000);
  afterAll(() => { if (dir) rmSync(dir, { recursive: true, force: true }); });

  it("a .cmd gets every tricky argument back exactly", () => {
    const args = ["two words", "a&calc", "a|b", "<in >out", "caret^x", "(p)", "C:\\dir\\", "C:\\a\\\\", "semi;comma,", "", "&& echo pwned ||", "@scope/pkg@1.2.3", "*?[]`"];
    const r = run(join(dir, "tw-echo.cmd"), args);
    expect(r.stderr).toBe("");
    expect(r.status).toBe(0);
    expect(JSON.parse(r.stdout)).toEqual(args);
  });

  it("a .cmd found on PATH by its bare name works the same", () => {
    const env = { ...process.env, PATH: `${dir};${process.env.PATH ?? process.env.Path ?? ""}` };
    const r = run("tw-echo", ["x & y", "z\\"], env);
    expect(JSON.parse(r.stdout)).toEqual(["x & y", "z\\"]);
  });

  it("npx runs through cmd.exe", () => {
    const r = run("npx", ["--version"]);
    expect(r.status).toBe(0);
    expect(r.stdout.trim()).toMatch(/^\d+\.\d+\.\d+/);
  });

  it("the proxy starts a .cmd MCP server and answers through it", async () => {
    const p = spawn(process.execPath, [BIN, "--preset", "filesystem", "--dir", join(dir, "approvals"), "--", join(dir, "fake-mcp.cmd")], { env: { ...process.env, FAKE_LOG: join(dir, "server.log") } });
    let out = "";
    let err = "";
    p.stdout.setEncoding("utf8").on("data", (c: string) => { out += c; });
    p.stderr.setEncoding("utf8").on("data", (c: string) => { err += c; });
    p.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: 0, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } })}\n`);
    const end = Date.now() + 15_000;
    while (!out.includes("\n") && Date.now() < end) await new Promise((r) => setTimeout(r, 50));
    p.kill();
    expect(err).not.toContain("could not start");
    expect(JSON.parse(out.split("\n")[0]!).result.serverInfo.name).toBe("fake");
  }, 30_000);

  it("a bare name that isn't on PATH is refused before anything starts", () => {
    const r = spawnSync(process.execPath, [BIN, "--dir", join(dir, "approvals2"), "--", "no-such-cmd-xyz"], { encoding: "utf8", input: "" });
    expect(r.status).not.toBe(0);
    expect(r.stderr).toContain('cannot find "no-such-cmd-xyz" on PATH');
  });
});
