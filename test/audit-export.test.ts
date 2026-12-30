// `taintwall audit export`: reads the hook audit logs, checks their chains, writes one readable report. Read-only.
import { describe, it, expect, afterAll } from "vitest";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runCli } from "../src/cli/main.js";

const roots: string[] = [];
afterAll(() => { for (const r of roots) rmSync(r, { recursive: true, force: true }); });
const tmp = () => { const d = mkdtempSync(join(tmpdir(), "taintwall-audit-")); roots.push(d); return d; };

async function cli(args: string[], env: NodeJS.ProcessEnv) {
  let out = "", err = "", raw = "";
  const code = await runCli(args, { out: (t) => { out += `${t}\n`; }, err: (t) => { err += `${t}\n`; }, raw: (t) => { raw += t; }, stdin: async () => "" }, { env });
  return { code, out, err, raw };
}

/** Makes a real hook audit log by running the Claude Code hook on a secret read. */
async function makeLog(dir: string) {
  const project = tmp();
  writeFileSync(join(project, ".env"), "DB_PASS=Zq9-very-secret-db-pass\n");
  const env = { TAINTWALL_CC_FALLBACK_DIR: join(dir, "fallback") };
  let raw = "";
  await runCli(["hook", "claude-code", "--dir", dir], { out: () => {}, err: () => {}, raw: (t) => { raw += t; }, stdin: async () => JSON.stringify({ session_id: "s1", cwd: project, hook_event_name: "PreToolUse", tool_name: "Read", tool_input: { file_path: join(project, ".env") } }) }, { env });
  expect(raw).toMatch(/"ask"/);
}

describe("taintwall audit export", () => {
  it("reports each log, its chain status, counts and events, without secret values", async () => {
    const dir = tmp();
    await makeLog(dir);
    const r = await cli(["audit", "export", "--dir", dir], {});
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/# taintwall audit export/);
    expect(r.out).toMatch(/checks out \(1 entries\)/);
    expect(r.out).toMatch(/not\s+independent proof/);
    expect(r.out).toMatch(/- needs\\_approval: a call needed a person's OK/);
    expect(r.out).toMatch(/\| claude-code \| .*needs\\_approval/s);
    expect(r.out).not.toContain("Zq9-very-secret-db-pass");
  });

  it("flags a changed entry and exits 1", async () => {
    const dir = tmp();
    await makeLog(dir);
    const log = join(dir, "claude-code", "audit.jsonl");
    writeFileSync(log, readFileSync(log, "utf8").replace("needs_approval", "approved"), { mode: 0o600 });
    const r = await cli(["audit", "export", "--dir", dir], {});
    expect(r.code).toBe(1);
    expect(r.out).toMatch(/NOT intact: entry 1 was changed/);
  });

  it("writes CSV and JSON files, keeps an existing file unless --force, and neutralises formula cells", async () => {
    const dir = tmp();
    await makeLog(dir);
    const out = join(tmp(), "audit.csv");
    expect((await cli(["audit", "export", "--dir", dir, "--format", "csv", "--out", out], {})).code).toBe(0);
    const csv = readFileSync(out, "utf8");
    expect(csv.split("\n")[0]).toBe("time,agent,session,tool,outcome,level,reason,source,seq,chain_checks_out");
    expect(csv).toMatch(/,yes\n/);
    expect((await cli(["audit", "export", "--dir", dir, "--format", "csv", "--out", out], {})).code).toBe(2);
    expect((await cli(["audit", "export", "--dir", dir, "--format", "json", "--out", out, "--force"], {})).code).toBe(0);
    expect(JSON.parse(readFileSync(out, "utf8")).sources[0].ok).toBe(true);
    const { formatExport } = await import("../src/cli/audit-export.js");
    expect(formatExport([], [{ at: 1, agent: "a", session: "s", tool: "=HYPERLINK(1)", outcome: "o", source: "x", seq: 0 }], "csv")).toContain("'=HYPERLINK(1)");
  });

  it("filters by --since, and says when there are no logs", async () => {
    const dir = tmp();
    await makeLog(dir);
    expect((await cli(["audit", "export", "--dir", dir, "--since", "2999-01-01"], {})).out).toMatch(/0 event\(s\)/);
    const empty = tmp();
    const r = await cli(["audit", "export", "--dir", empty], {});
    expect(r.code).toBe(1);
    expect(r.err).toMatch(/no audit logs found/);
    expect(existsSync(join(empty, "claude-code"))).toBe(false);   // nothing created
    expect((await cli(["audit", "export", "--format", "pdf", "--dir", dir], {})).code).toBe(2);
    expect((await cli(["audit", "export", "--since", "2026-02-31", "--dir", dir], {})).code).toBe(2);
  });

  it("handles very large logs, caps the Markdown list, and escapes agent-written text", async () => {
    const { formatExport, readLog } = await import("../src/cli/audit-export.js");
    const d = tmp();
    const lines = Array.from({ length: 200_000 }, (_, i) => JSON.stringify({ at: 1_700_000_000_000 + i, runId: "s", requester: "x", agent: "x", tool: "t", outcome: "tainted" })).join("\n");
    writeFileSync(join(d, "audit.jsonl"), lines, { mode: 0o600 });
    const r = readLog(join(d, "audit.jsonl"), "x");   // no stack overflow
    expect(r.source.entries).toBe(200_000);
    const md = formatExport([r.source], r.rows, "md", 0, 10);
    expect(md).toMatch(/Showing the first 10 of 200000 events/);
    const esc = formatExport([], [{ at: 1, agent: "a", session: "s", tool: "![x](http://evil) | `c`", outcome: "o", source: "x", seq: 0 }], "md");
    expect(esc).toContain("\\!\\[x\\](http://evil) \\| \\`c\\`");
  });
});
