// Over-broad GitHub token check for taintwall-mcp. GitHub is never called: fetch is replaced in every test.
import { describe, it, expect } from "vitest";
import { checkGithubToken, describeFinding, findGithubToken, holdWrites, riskyScopes, tokenKind } from "../src/mcp/token-scope.js";
import type { ProxyConfig } from "../src/mcp/config.js";

const answer = (status: number, scopes: string | null) => (async () => new Response("{}", { status, headers: scopes === null ? {} : { "x-oauth-scopes": scopes } })) as unknown as typeof fetch;
const CLASSIC = "ghp_" + "A".repeat(36);

describe("token scope check", () => {
  it("reads a classic token's scopes and names the risky ones in plain words", async () => {
    let seen = "";
    const f = (async (url: string, init: RequestInit) => { seen = `${url} ${(init.headers as Record<string, string>).authorization.slice(0, 11)}`; return new Response("{}", { status: 200, headers: { "x-oauth-scopes": "repo, delete_repo, admin:org, workflow" } }); }) as unknown as typeof fetch;
    const r = await checkGithubToken("GITHUB_TOKEN", CLASSIC, { fetch: f });
    expect(seen).toBe("https://api.github.com/user Bearer ghp_");
    expect(r.kind).toBe("classic");
    expect(r.risky.map((x) => x.scope)).toEqual(["delete_repo", "admin:org", "workflow"]);
    const lines = describeFinding(r, "warn").join(" ");
    expect(lines).toMatch(/delete repositories \(delete_repo\)/);
    expect(lines).toMatch(/--token-check hold/);
    expect(lines).not.toContain(CLASSIC);
  });

  it("says nothing alarming for a narrow token, and notes fine-grained tokens", async () => {
    expect(describeFinding(await checkGithubToken("GH_TOKEN", CLASSIC, { fetch: answer(200, "repo, read:org") }), "warn")[0]).toMatch(/no high-risk scopes/);
    const fg = await checkGithubToken("GH_TOKEN", "github_pat_" + "B".repeat(40), { fetch: answer(200, null) });
    expect(describeFinding(fg, "warn")[0]).toMatch(/fine-grained/);
  });

  it("reports failures without throwing", async () => {
    expect((await checkGithubToken("X", CLASSIC, { fetch: answer(401, null) })).error).toMatch(/not valid/);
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
  });
});
