// `taintwall init`: prints the hook settings for an agent and the file to paste them into. Never writes it.
// Every test uses a temp home folder and its own PATH; nothing touches the real ~/.claude, ~/.codex or ~/.copilot.
import { describe, it, expect, afterAll } from "vitest";
import { chmodSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli } from "../src/cli/main.js";
import { hookCommand, olderThan, settingsPath, snippet } from "../src/cli/init.js";

const roots: string[] = [];
afterAll(() => { for (const r of roots) rmSync(r, { recursive: true, force: true }); });
const tmp = () => { const d = mkdtempSync(join(tmpdir(), "taintwall-init-")); roots.push(d); return d; };

async function init(args: string[], home: string, env: NodeJS.ProcessEnv = { PATH: "" }) {
  let out = "", err = "";
  const code = await runCli(["init", ...args], { out: (t) => { out += `${t}\n`; }, err: (t) => { err += `${t}\n`; } }, { homeDir: home, env });
  return { code, out, err };
}

describe("taintwall init", () => {
  it("prints the Claude Code snippet and the user settings path, and writes nothing", async () => {
    const home = tmp();
    const r = await init(["claude-code"], home);
    expect(r.code).toBe(0);
    expect(r.out).toContain(join(home, ".claude", "settings.json"));
    expect(r.out).toMatch(/does not exist yet/);
    expect(r.out).toMatch(/"matcher": "Bash\|PowerShell\|Monitor\|Write\|Edit\|MultiEdit\|NotebookEdit\|WebFetch\|WebSearch\|Read\|Grep\|mcp__\.\*"/);
    expect(r.out).toMatch(/npx -y -p taintwall@\S+ taintwall hook claude-code/);   // not installed: npx, pinned
    expect(readdirSync(home)).toEqual([]);   // nothing written
  });

  it("uses the plain command when taintwall is on PATH", () => {
    const bin = tmp();
    const exe = join(bin, process.platform === "win32" ? "taintwall.CMD" : "taintwall");
    writeFileSync(exe, "");
    chmodSync(exe, 0o755);
    expect(hookCommand("codex", { PATH: bin, PATHEXT: ".CMD" }, "0.8.0", () => "0.8.0")).toEqual({ command: "taintwall hook codex", installed: true });
    // An older or broken install falls back to the pinned npx form, and says why.
    const old = hookCommand("codex", { PATH: bin, PATHEXT: ".CMD" }, "0.8.0", () => "0.7.0");
    expect(old.command).toBe("npx -y -p taintwall@0.8.0 taintwall hook codex");
    expect(old.note).toMatch(/0\.7\.0, older than 0\.8\.0/);
    expect(hookCommand("codex", { PATH: bin, PATHEXT: ".CMD" }, "0.8.0", () => null).note).toMatch(/did not answer/);
    expect(olderThan("0.9.0", "0.10.0")).toBe(true);
    expect(olderThan("1.0.0", "0.10.0")).toBe(false);
    expect(olderThan("0.8.0-beta.1", "0.8.0")).toBe(true);
    expect(olderThan("0.8.0", "0.8.0")).toBe(false);
  });

  it("matches the docs' matchers for every Claude Code event", () => {
    const s = snippet("claude-code", "x") as { hooks: Record<string, { matcher: string }[]> };
    expect(s.hooks.PostToolUse![0]!.matcher).toBe("WebFetch|WebSearch|Bash|Read|Grep|mcp__.*");
    expect(s.hooks.PostToolUseFailure![0]!.matcher).toBe("WebFetch|WebSearch|Bash|mcp__.*");
  });

  it("says to append to lists in a settings file that has other hooks", async () => {
    const home = tmp();
    mkdirSync(join(home, ".claude"));
    writeFileSync(join(home, ".claude", "settings.json"), '{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"my-lint"}]}]}}');
    const out = (await init(["claude-code"], home)).out;
    expect(out).toMatch(/append to a list you already have, do not replace it/);
    expect((await init(["claude-code", "--project"], home)).out).toMatch(/\.claude[\\/]settings\.json/);
  });

  it("notices a settings file that already runs taintwall", async () => {
    const home = tmp();
    mkdirSync(join(home, ".codex"));
    writeFileSync(join(home, ".codex", "hooks.json"), '{"hooks":{"PreToolUse":[{"hooks":[{"command":"taintwall hook codex"}]}]}}');
    const out = (await init(["codex"], home)).out;
    expect(out).toMatch(/already runs taintwall/);
    expect(out).toMatch(/Codex skips a hook you have not trusted/);
    expect(out).toMatch(/ask it to run wc -c \.env; taintwall should hold it\. If it prints the number, the hook did not run\./);
    expect((await init(["codex", "--project"], home)).out).toMatch(/codex exec --trust/);
    const cp = (await init(["copilot", "--project"], home)).out;
    expect(cp).toMatch(/Copilot skips \.github\/hooks in a folder you have not trusted \(trustedFolders/);
    const cu = (await init(["copilot"], home)).out;
    expect(cu).toMatch(/~\/\.copilot\/hooks works in every folder, with no trust step/);
    expect(cu).not.toMatch(/trustedFolders/);
  });

  it("gives Copilot entries their --event flags, and project paths with --project", async () => {
    const s = snippet("copilot", "taintwall hook copilot") as { hooks: Record<string, { bash: string }[]> };
    expect(s.hooks.preToolUse![0]!.bash).toBe("taintwall hook copilot --event pre");
    expect(s.hooks.postToolUseFailure![0]!.bash).toBe("taintwall hook copilot --event failure");
    expect(settingsPath("copilot", { project: true, cwd: "/repo" })).toBe(join("/repo", ".github", "hooks", "taintwall.json"));
    expect(settingsPath("codex", { home: "/h", env: { CODEX_HOME: "/c" } })).toBe(join("/c", "hooks.json"));
  });

  it("Antigravity: a named hook for every tool in ~/.gemini/config/hooks.json, or .agents/hooks.json with --project", async () => {
    const home = tmp();
    const r = await init(["antigravity"], home);
    expect(r.code).toBe(0);
    expect(r.out).toContain(join(home, ".gemini", "config", "hooks.json"));
    expect(r.out).toMatch(/lets a call through if the hook fails/);
    const s = snippet("antigravity", "taintwall hook antigravity") as { taintwall: Record<string, Array<{ matcher: string; hooks: Array<{ command: string }> }>> };
    expect(Object.keys(s.taintwall)).toEqual(["PreToolUse", "PostToolUse"]);
    for (const ev of Object.values(s.taintwall)) {
      expect(ev[0]!.matcher).toBe("*");
      expect(ev[0]!.hooks[0]!.command).toBe("taintwall hook antigravity");
    }
    const p = (await init(["antigravity", "--project"], home)).out;
    expect(p).toMatch(/\.agents[\\/]hooks\.json/);
    expect(p).toMatch(/Restricted Mode/);
    expect(p).toMatch(/CLI ran them with no trust step/);
    expect(settingsPath("antigravity", { home, cwd: "/w" })).toBe(join(home, ".gemini", "config", "hooks.json"));
    expect(readdirSync(home)).toEqual([]);
  });

  it("taintwall --version prints the package version", async () => {
    let out = "";
    expect(await runCli(["--version"], { out: (t) => { out += t; }, err: () => {} })).toBe(0);
    expect(out).toMatch(/^\d+\.\d+\.\d+/);
  });

  it("--json prints only valid JSON, and bad input is refused", async () => {
    const home = tmp();
    expect(JSON.parse((await init(["copilot", "--json"], home)).out).version).toBe(1);
    expect((await init(["cursor"], home)).code).toBe(2);
    expect((await init(["codex", "--nope"], home)).code).toBe(2);
  });
});
