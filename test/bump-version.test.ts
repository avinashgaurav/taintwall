// scripts/bump-version.mjs, run against a temp copy of the files it edits.
import { describe, it, expect, beforeEach, afterEach } from "vitest";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { spawnSync } from "node:child_process";

const repo = join(import.meta.dirname, "..");
const script = join(repo, "scripts/bump-version.mjs");
const files = [
  "package.json",
  "package-lock.json",
  "CHANGELOG.md",
  "gemini-extension.json",
  "TAINTWALL.md",
  "commands/taintwall/check.toml",
  "commands/taintwall/approvals.toml",
  "docs/mcp-proxy.md",
  "packages/taintwall-mcp/package.json",
  "packages/taintwall-mcp/server.json",
];
const current = (JSON.parse(readFileSync(join(repo, "package.json"), "utf8")) as { version: string }).version;
const next = current.replace(/^(\d+)\.(\d+)\.\d+.*$/, (_, a: string, b: string) => `${a}.${Number(b) + 1}.0`);

let dir: string;
const read = (f: string) => readFileSync(join(dir, f), "utf8");
const json = (f: string) => JSON.parse(read(f));
const run = (...args: string[]) => spawnSync(process.execPath, [script, ...args, "--root", dir], { encoding: "utf8" });

beforeEach(() => {
  dir = mkdtempSync(join(tmpdir(), "taintwall-bump-"));
  for (const f of files) {
    mkdirSync(dirname(join(dir, f)), { recursive: true });
    cpSync(join(repo, f), join(dir, f));
  }
  // Start from a known CHANGELOG with an Unreleased section, whatever the repo's state.
  writeFileSync(join(dir, "CHANGELOG.md"), `# Changelog\n\n## Unreleased\n\n- A change.\n\n## ${current} (2026-01-01)\n\n- Older.\n`);
});
afterEach(() => rmSync(dir, { recursive: true, force: true }));

describe("bump-version", () => {
  it("updates every version field and pin, and the CHANGELOG heading", () => {
    const r = run(next, "--date", "2027-01-05");
    expect(r.stderr).toBe("");
    expect(r.status).toBe(0);
    expect(json("package.json").version).toBe(next);
    const lock = json("package-lock.json");
    expect(lock.version).toBe(next);
    expect(lock.packages[""].version).toBe(next);
    const mcp = json("packages/taintwall-mcp/package.json");
    expect(mcp.version).toBe(next);
    expect(mcp.dependencies.taintwall).toBe(`^${next}`);
    const server = json("packages/taintwall-mcp/server.json");
    expect(server.version).toBe(next);
    expect(server.packages[0].version).toBe(next);
    expect(json("gemini-extension.json").version).toBe(next);
    for (const f of ["gemini-extension.json", "TAINTWALL.md", "commands/taintwall/check.toml", "commands/taintwall/approvals.toml", "docs/mcp-proxy.md"]) {
      const pins = [...read(f).matchAll(/\btaintwall(?:-mcp)?@([0-9A-Za-z.+-]+)/g)].map((m) => m[1]);
      expect(pins.length, f).toBeGreaterThan(0);
      expect(new Set(pins), f).toEqual(new Set([next]));
    }
    expect(read("CHANGELOG.md")).toContain(`\n## ${next} (2027-01-05)\n\n- A change.`);
    expect(read("CHANGELOG.md")).not.toContain("## Unreleased");
    expect(run("--check", `v${next}`).status).toBe(0);
  });

  it("keeps formatting: only lines that carry the version change", () => {
    expect(run(next).status).toBe(0);
    for (const f of files.filter((f) => f !== "CHANGELOG.md")) {
      const before = readFileSync(join(repo, f), "utf8").split("\n");
      const after = read(f).split("\n");
      expect(after.length, f).toBe(before.length);
      before.forEach((line, i) => {
        if (line !== after[i]) expect(after[i], `${f}:${i + 1}`).toBe(line.split(current).join(next));
      });
    }
    // The lockfile changes in exactly two lines.
    const lockBefore = readFileSync(join(repo, "package-lock.json"), "utf8").split("\n");
    expect(read("package-lock.json").split("\n").filter((l, i) => l !== lockBefore[i]).length).toBe(2);
  });

  it("--dry-run prints the diff and writes nothing", () => {
    const before = files.map(read);
    const r = run(next, "--dry-run");
    expect(r.status).toBe(0);
    expect(r.stdout).toContain(`+  "version": "${next}",`);
    expect(r.stdout).toContain("nothing written");
    expect(files.map(read)).toEqual(before);
  });

  it("fails without an Unreleased section, writing nothing", () => {
    writeFileSync(join(dir, "CHANGELOG.md"), `# Changelog\n\n## ${current} (2026-01-01)\n`);
    const r = run(next);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("CHANGELOG.md");
    expect(json("package.json").version).toBe(current);
  });

  it("fails on a pin that is not at the current version", () => {
    writeFileSync(join(dir, "TAINTWALL.md"), read("TAINTWALL.md") + "\nnpx -y -p taintwall@0.0.1 taintwall check\n");
    const r = run(next);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("taintwall@0.0.1");
    expect(json("package.json").version).toBe(current);
  });

  it("rejects a bad version and the current version", () => {
    expect(run("1.2").status).toBe(2);
    expect(run(current).status).toBe(2);
  });

  it("fails when taintwall-mcp is not at the current version, writing nothing", () => {
    const f = "packages/taintwall-mcp/package.json";
    writeFileSync(join(dir, f), read(f).replace(`"version": "${current}"`, `"version": "0.0.1"`));
    const r = run(next);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("taintwall-mcp/package.json version: 0.0.1");
    expect(json("package.json").version).toBe(current);
  });

  it("refuses a downgrade", () => {
    const r = run("0.0.1");
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("downgrade");
  });

  it("refuses a pre-release unless --allow-prerelease is passed", () => {
    const r = run(`${next}-rc.1`);
    expect(r.status).toBe(2);
    expect(r.stderr).toContain("--allow-prerelease");
    expect(json("package.json").version).toBe(current);
    expect(run(`${next}-rc.1`, "--allow-prerelease").status).toBe(0);
    expect(json("package.json").version).toBe(`${next}-rc.1`);
  });

  it("leaves no temp files behind", () => {
    expect(run(next).status).toBe(0);
    for (const f of files) expect(existsSync(join(dir, `${f}.bump-tmp`)), f).toBe(false);
  });

  it("--check lists every field that disagrees with the tag", () => {
    const r = run("--check", `v${next}`);
    expect(r.status).toBe(1);
    expect(r.stderr).toContain("package.json version");
    expect(r.stderr).toContain("server.json packages[0].version");
    expect(r.stderr).toContain("CHANGELOG.md");
  });
});
