// The Gemini CLI extension files at the repo root. A release must bump the extension's version and every taintwall
// pin with package.json, or this fails.
import { describe, it, expect } from "vitest";
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";

const root = join(import.meta.dirname, "..");
const read = (p: string) => readFileSync(join(root, p), "utf8");
const pkg = JSON.parse(read("package.json")) as { version: string; files: string[] };
const manifestText = read("gemini-extension.json");
const manifest = JSON.parse(manifestText) as {
  name: string;
  version: string;
  contextFileName: string;
  mcpServers: Record<string, { command: string; args: string[] }>;
};
const extensionFiles = ["gemini-extension.json", "TAINTWALL.md", "commands/taintwall/check.toml", "commands/taintwall/approvals.toml"];

describe("Gemini CLI extension", () => {
  it("has the same version as package.json", () => {
    expect(manifest.name).toBe("taintwall");
    expect(manifest.version).toBe(pkg.version);
  });

  it("pins every taintwall package to the package.json version", () => {
    let pins = 0;
    for (const f of [...extensionFiles, "docs/mcp-proxy.md"]) {
      for (const m of read(f).matchAll(/\btaintwall(?:-mcp)?@([0-9A-Za-z.+-]+)/g)) {
        pins++;
        expect(`${f}: ${m[0]}`).toBe(`${f}: ${m[0].split("@")[0]}@${pkg.version}`);
      }
    }
    expect(pins).toBeGreaterThan(5);
  });

  it("runs only pinned packages", () => {
    // Commands the extension itself runs: the MCP server and the shell lines of the custom commands.
    const commands = [
      [manifest.mcpServers["filesystem-guarded"]!.command, ...manifest.mcpServers["filesystem-guarded"]!.args].join(" "),
      ...["commands/taintwall/check.toml", "commands/taintwall/approvals.toml"].flatMap((f) =>
        [...read(f).matchAll(/!\{([^}]*)\}/g)].map((m) => m[1]!),
      ),
    ];
    expect(commands.length).toBe(3);
    for (const c of commands) {
      expect(c).toMatch(/taintwall(?:-mcp)?@\d/);
      expect(c).not.toMatch(/-p taintwall\s/);
      expect(c).not.toMatch(/-y taintwall-mcp\s/);
    }
    const fsArg = manifest.mcpServers["filesystem-guarded"]!.args.find((a) => a.startsWith("@modelcontextprotocol/server-filesystem"));
    expect(fsArg).toMatch(/^@modelcontextprotocol\/server-filesystem@\d+\.\d+\.\d+$/);
  });

  it("ships its context file and commands, and keeps them out of the npm package", () => {
    expect(existsSync(join(root, manifest.contextFileName))).toBe(true);
    for (const f of extensionFiles) expect(existsSync(join(root, f))).toBe(true);
    for (const f of pkg.files) expect(extensionFiles.some((e) => e === f || e.startsWith(`${f}/`))).toBe(false);
  });
});
