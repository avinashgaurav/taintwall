// Over-broad GitHub token check for taintwall-mcp. GitHub is never called: fetch is replaced in every test.
import { describe, it, expect } from "vitest";
import { checkGithubToken, describeFinding, enterpriseHost, findGithubToken, holdWrites, isGithubServer, provenClean, riskyScopes, tokenKind } from "../src/mcp/token-scope.js";
import type { ProxyConfig } from "../src/mcp/config.js";

const answer = (status: number, scopes: string | null) => (async () => new Response("{}", { status, headers: scopes === null ? {} : { "x-oauth-scopes": scopes } })) as unknown as typeof fetch;
const CLASSIC = "ghp_" + "A".repeat(36);

describe("token scope check", () => {
  it("reads a classic token's scopes and names the risky ones in plain words", async () => {
    let seen = "";
    const f = (async (url: string, init: RequestInit) => { seen = `${url} ${(init.headers as Record<string, string>).authorization!.slice(0, 11)}`; return new Response("{}", { status: 200, headers: { "x-oauth-scopes": "repo, delete_repo, admin:org, workflow" } }); }) as unknown as typeof fetch;
    const r = await checkGithubToken("GITHUB_TOKEN", CLASSIC, { fetch: f });
    expect(seen).toBe("https://api.github.com/user Bearer ghp_");
    expect(r.kind).toBe("classic");
    expect(r.risky.map((x) => x.scope)).toEqual(["delete_repo", "admin:org", "workflow"]);
    const d = describeFinding(r, "warn");
    expect(d.warning).toBe(true);
    expect(provenClean(r)).toBe(false);
    const lines = d.lines.join(" ");
    expect(lines).toMatch(/delete repositories \(delete_repo\)/);
    expect(lines).toMatch(/--token-check hold/);
    expect(lines).not.toContain(CLASSIC);
  });

  it("says nothing alarming for a narrow token, and notes fine-grained tokens", async () => {
    const narrow = await checkGithubToken("GH_TOKEN", CLASSIC, { fetch: answer(200, "repo, read:org") });
    expect(describeFinding(narrow, "warn")).toMatchObject({ warning: false, lines: [expect.stringMatching(/no high-risk scopes/)] });
    expect(provenClean(narrow)).toBe(true);
    const fg = await checkGithubToken("GH_TOKEN", "github_pat_" + "B".repeat(40), { fetch: answer(200, null) });
    expect(describeFinding(fg, "warn").lines[0]).toMatch(/fine-grained/);
    expect(provenClean(fg)).toBe(false);   // unknown scopes: hold holds
    const oauth = await checkGithubToken("GH_TOKEN", "gho_" + "C".repeat(36), { fetch: answer(200, "repo, delete_repo") });
    expect(oauth.kind).toBe("oauth");
    expect(oauth.risky.map((x) => x.scope)).toEqual(["delete_repo"]);
  });

  it("reports failures without throwing", async () => {
    expect((await checkGithubToken("X", CLASSIC, { fetch: answer(401, null) })).error).toMatch(/not valid/);
    for (const status of [403, 502]) {
      const r = await checkGithubToken("X", CLASSIC, { fetch: answer(status, null) });
      expect(r.error).toMatch(new RegExp(`answered ${status}`));
      expect(describeFinding(r, "warn").lines[0]).not.toMatch(/no high-risk/);
    }
    expect((await checkGithubToken("X", CLASSIC, { fetch: answer(200, null) })).error).toMatch(/did not list/);
    const boom = (async () => { throw new Error("offline"); }) as unknown as typeof fetch;
    expect((await checkGithubToken("X", CLASSIC, { fetch: boom })).error).toMatch(/could not reach GitHub/);
    const slow = ((_u: string, init: RequestInit) => new Promise((_r, rej) => init.signal!.addEventListener("abort", () => rej(new Error("aborted"))))) as unknown as typeof fetch;
    expect((await checkGithubToken("X", CLASSIC, { fetch: slow, timeoutMs: 20 })).error).toMatch(/did not answer in time/);
  });

  it("finds the token in the server's secrets first, then its environment", () => {
    expect(findGithubToken(new Map([["GITHUB_PERSONAL_ACCESS_TOKEN", CLASSIC]]), { GH_TOKEN: "x".repeat(30) })?.variable).toBe("GITHUB_PERSONAL_ACCESS_TOKEN");
    expect(findGithubToken(undefined, { GH_TOKEN: "y".repeat(30) })?.variable).toBe("GH_TOKEN");
    expect(findGithubToken(undefined, { GH_TOKEN: "short" })).toBeNull();
  });

  it("only checks real GitHub servers, and never GitHub Enterprise Server", () => {
    expect(isGithubServer("github", "npx", [])).toBe(true);
    expect(isGithubServer(undefined, "/usr/local/bin/github-mcp-server", ["stdio"])).toBe(true);
    expect(isGithubServer(undefined, "npx", ["-y", "@modelcontextprotocol/server-github"])).toBe(true);
    expect(isGithubServer(undefined, "docker", ["run", "-i", "ghcr.io/github/github-mcp-server"])).toBe(true);
    expect(isGithubServer(undefined, "npx", ["-y", "@modelcontextprotocol/server-filesystem", "/Users/me/github/repo"])).toBe(false);
    expect(isGithubServer(undefined, "/Users/me/github/tools/srv", ["--repo", "https://github.com/x/y"])).toBe(false);
    expect(enterpriseHost(["stdio", "--gh-host", "https://ghe.corp.example"])).toBe("ghe.corp.example");
    expect(enterpriseHost([], { GITHUB_HOST: "ghe.corp.example" })).toBe("ghe.corp.example");
    expect(enterpriseHost([], { GITHUB_HOST: "github.com" })).toBeNull();
    for (const bad of ["evil.com#.github.com", "evil.com?x", "u:p@evil.com", "ghe.example/path"]) expect(enterpriseHost([], { GITHUB_HOST: bad }), bad).toBe("(invalid)");
    expect(enterpriseHost([], { GITHUB_HOST: "ghe.example:8443" })).toBe("ghe.example:8443");
    expect(enterpriseHost([], { GITHUB_HOST: "https://GHE.example:443/" })).toBe("ghe.example");
  });

  it("knows token kinds and risky scopes", () => {
    expect(tokenKind("ghs_x")).toBe("app");
    expect(riskyScopes(["repo", "read:org", "write:org"])).toEqual([]);
  });

  it("hold makes every listed tool that is not read-only always ask", () => {
    const c: ProxyConfig = { policy: { tools: { get_issue: { level: "read" }, create_issue: { level: "write" }, delete_file: { level: "critical" } } } } as ProxyConfig;
    const tools = holdWrites(c).policy!.tools as Record<string, { alwaysApprove?: (a: unknown) => boolean }>;
    expect(tools.get_issue!.alwaysApprove).toBeUndefined();
    expect(tools.create_issue!.alwaysApprove!({})).toBe(true);
    expect(tools.delete_file!.alwaysApprove!({})).toBe(true);
    const relaxed = holdWrites({ policy: { defaultLevel: "write", tools: {} } } as unknown as ProxyConfig);
    expect((relaxed.policy as { defaultLevel?: string }).defaultLevel).toBe("critical");
  });
});

describe("Slack, GitHub Enterprise and cloud keys", () => {
  it("reads a Slack token's scopes from auth.test and flags admin and impersonation scopes", async () => {
    const { checkSlackToken, describeSlack, slackProvenClean } = await import("../src/mcp/token-scope.js");
    const f = (async (url: string) => { expect(url).toBe("https://slack.com/api/auth.test"); return new Response('{"ok":true}', { status: 200, headers: { "x-oauth-scopes": "channels:read,chat:write,files:write,chat:write.customize,admin.users:write" } }); }) as unknown as typeof fetch;
    const r = await checkSlackToken("SLACK_BOT_TOKEN", "xoxb-" + "1".repeat(30), { fetch: f });
    expect(r.kind).toBe("bot");
    expect(r.risky.map((x) => x.scope)).toEqual(["chat:write.customize", "admin.users:write"]);
    expect(describeSlack(r, "warn").lines[0]).toMatch(/post as any name and picture/);
    expect(slackProvenClean(r)).toBe(false);
    const bad = (async () => new Response('{"ok":false,"error":"invalid_auth"}', { status: 200 })) as unknown as typeof fetch;
    expect((await checkSlackToken("SLACK_BOT_TOKEN", "xoxb-x", { fetch: bad })).error).toMatch(/did not accept the token \(invalid_auth\)/);
  });

  it("knows Slack servers", async () => {
    const { isSlackServer } = await import("../src/mcp/token-scope.js");
    expect(isSlackServer("slack", "npx", [])).toBe(true);
    expect(isSlackServer(undefined, "npx", ["-y", "@modelcontextprotocol/server-slack"])).toBe(true);
    expect(isSlackServer(undefined, "npx", ["-y", "server-filesystem", "/Users/me/slack-notes"])).toBe(false);
  });

  it("checks a GitHub Enterprise token against that server's own API", async () => {
    let seen = "";
    const f = (async (url: string) => { seen = url; return new Response("{}", { status: 200, headers: { "x-oauth-scopes": "repo" } }); }) as unknown as typeof fetch;
    await checkGithubToken("GITHUB_TOKEN", CLASSIC, { fetch: f, apiBase: "https://ghe.corp.example/api/v3" });
    expect(seen).toBe("https://ghe.corp.example/api/v3/user");
  });

  it("notes long-lived cloud keys offline", async () => {
    const { cloudKeyNotes } = await import("../src/mcp/token-scope.js");
    const { mkdtempSync, writeFileSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const d = mkdtempSync(join(tmpdir(), "tw-cloud-"));
    writeFileSync(join(d, "sa.json"), '{"type":"service_account"}');
    const notes = cloudKeyNotes(new Map([["AWS_ACCESS_KEY_ID", "AKIA" + "A".repeat(16)]]), { GOOGLE_APPLICATION_CREDENTIALS: join(d, "sa.json"), AZURE_CLIENT_SECRET: "x" });
    expect(notes.join(" ")).toMatch(/long-lived AWS access key/);
    expect(notes.join(" ")).toMatch(/service account key file/);
    expect(notes.join(" ")).toMatch(/Azure client secret/);
    expect(cloudKeyNotes({ AWS_ACCESS_KEY_ID: "ASIA" + "A".repeat(16) })).toEqual([]);   // temporary keys are fine
  });
});
