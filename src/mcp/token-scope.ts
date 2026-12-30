// Over-broad key check: before an MCP server starts, see whether the GitHub token it is given can do far more than an
// agent needs (delete repositories, manage organisations, change Actions workflows, ...), and warn or hold.
//
// A classic GitHub token reports its scopes in the X-OAuth-Scopes header of any API answer, so one GET /user with the
// token tells us. The token goes only to GitHub, which the server will send it to anyway. A fine-grained token
// (github_pat_...) reports no scopes; its permissions are set per repository when it is made, so it is noted, not
// flagged. No other service is contacted.
import { readFileSync, statSync } from "node:fs";
import type { ProxyConfig } from "./config.js";

/** Environment variable names that hold a GitHub token for an MCP server. */
export const GITHUB_TOKEN_VARS = ["GITHUB_PERSONAL_ACCESS_TOKEN", "GITHUB_TOKEN", "GH_TOKEN", "GITHUB_PAT"];

/** Scopes an agent almost never needs, with what they allow, in plain words. */
export const RISKY_GITHUB_SCOPES: Record<string, string> = {
  delete_repo: "delete repositories",
  "delete:packages": "delete packages",
  "admin:org": "manage your organisations, their members and settings",
  "admin:enterprise": "manage your enterprise",
  "admin:repo_hook": "add and remove repository webhooks",
  "admin:org_hook": "add and remove organisation webhooks",
  "admin:public_key": "add and remove SSH keys on your account",
  "admin:gpg_key": "add and remove GPG keys on your account",
  "admin:ssh_signing_key": "add and remove signing keys on your account",
  workflow: "change GitHub Actions workflows (code that runs with your repository's secrets)",
  user: "change your profile and email addresses",
  site_admin: "administer a GitHub Enterprise server",
  codespace: "create and manage codespaces",
  "write:public_key": "add SSH keys to your account",
  "write:gpg_key": "add GPG keys to your account",
  "write:ssh_signing_key": "add signing keys to your account",
  "write:packages": "publish packages under your name",
  "manage_runners:org": "manage your organisation's Actions runners",
  "manage_runners:enterprise": "manage your enterprise's Actions runners",
  "manage_billing:enterprise": "manage your enterprise's billing",
};

export type TokenCheckMode = "warn" | "hold" | "off";

export interface TokenFinding {
  /** Where the token came from (the variable name). */
  variable: string;
  kind: "classic" | "oauth" | "fine-grained" | "app" | "unknown";
  /** Scopes the token has (classic tokens only). */
  scopes: string[];
  /** Risky scopes, each with what it allows. */
  risky: { scope: string; allows: string }[];
  /** Set when the check could not be made. */
  error?: string;
  /** GitHub listed the token's scopes (classic and OAuth tokens). */
  scopesListed?: boolean;
}

/** True when the check proved the token has no risky scopes. Anything else (an error, a token that reports no
 *  scopes, risky scopes) counts as not clean, so `hold` holds. */
export const provenClean = (f: TokenFinding): boolean => !f.error && f.scopesListed === true && f.risky.length === 0;

/** The token kind from its prefix. */
export function tokenKind(token: string): TokenFinding["kind"] {
  if (/^ghp_/.test(token)) return "classic";
  if (/^gho_/.test(token)) return "oauth";   // an OAuth app's user token (VS Code's GitHub login); reports scopes
  if (/^github_pat_/.test(token)) return "fine-grained";
  if (/^gh[su]_/.test(token)) return "app";
  return "unknown";
}

/** The risky scopes in a scope list. "admin:org" also covers the narrower "write:org" and "read:org", so only the
 *  scope names in RISKY_GITHUB_SCOPES count. */
export function riskyScopes(scopes: readonly string[]): { scope: string; allows: string }[] {
  return scopes.filter((s) => RISKY_GITHUB_SCOPES[s]).map((s) => ({ scope: s, allows: RISKY_GITHUB_SCOPES[s]! }));
}

export interface CheckOptions {
  fetch?: typeof fetch;
  timeoutMs?: number;
  /** API base. Default https://api.github.com. */
  apiBase?: string;
}

/** Asks GitHub which scopes a token has. Never throws; a failure is returned in `error`. */
export async function checkGithubToken(variable: string, token: string, o: CheckOptions = {}): Promise<TokenFinding> {
  const kind = tokenKind(token);
  const base: TokenFinding = { variable, kind, scopes: [], risky: [] };
  const f = o.fetch ?? fetch;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), o.timeoutMs ?? 5000);
  try {
    const r = await f(`${o.apiBase ?? "https://api.github.com"}/user`, {
      headers: { authorization: `Bearer ${token}`, accept: "application/vnd.github+json", "user-agent": "taintwall-token-check" },
      signal: ctrl.signal,
      redirect: "error",
    });
    const header = r.headers.get("x-oauth-scopes");
    await r.body?.cancel().catch(() => {});
    if (r.status === 401) return { ...base, error: "GitHub says the token is not valid" };
    // 403 (rate limit, SSO not authorised, an installation token) and 5xx: the scopes are unknown, not empty.
    if (!r.ok) return { ...base, error: `GitHub answered ${r.status}, so the token's scopes are unknown` };
    if (header === null) {
      if (kind === "classic" || kind === "oauth") return { ...base, error: "GitHub did not list this token's scopes" };
      return base;   // fine-grained and app tokens report no scopes
    }
    const scopes = header.split(",").map((s) => s.trim()).filter(Boolean);
    return { ...base, scopes, risky: riskyScopes(scopes), scopesListed: true };
  } catch (e) {
    return { ...base, error: ctrl.signal.aborted ? "GitHub did not answer in time" : `could not reach GitHub (${String((e as Error)?.message ?? e).slice(0, 120)})` };
  } finally {
    clearTimeout(timer);
  }
}

/** The first GitHub token among the given environments, and the variable it is in. */
export function findGithubToken(...envs: (Map<string, string> | NodeJS.ProcessEnv | undefined)[]): { variable: string; token: string } | null {
  return findToken(GITHUB_TOKEN_VARS, ...envs);
}

/** The first token in one of `names` among the given environments. */
export function findToken(names: readonly string[], ...envs: (Map<string, string> | NodeJS.ProcessEnv | undefined)[]): { variable: string; token: string } | null {
  for (const env of envs) {
    if (!env) continue;
    for (const name of names) {
      const v = env instanceof Map ? env.get(name) : env[name];
      if (typeof v === "string" && v.trim().length >= 20) return { variable: name, token: v.trim() };
    }
  }
  return null;
}

/** Plain-language lines about a finding, for the proxy's log. Never includes the token. `warning` is true for lines
 *  that must be shown even with --quiet. */
export function describeFinding(f: TokenFinding, mode: TokenCheckMode): { warning: boolean; lines: string[] } {
  const held = mode === "hold" ? " With --token-check hold, every tool that is not read-only waits for your OK anyway." : "";
  if (f.error) return { warning: mode === "hold", lines: [`could not check the GitHub token in ${f.variable}: ${f.error}.${held}`] };
  if (!f.scopesListed) return { warning: mode === "hold", lines: [`GitHub does not report the permissions of the ${f.kind === "fine-grained" ? "fine-grained" : f.kind === "app" ? "GitHub App" : ""} token in ${f.variable}, so check them at github.com/settings/tokens.${held}`.replace("the  token", "the token")] };
  if (!f.risky.length) return { warning: false, lines: [`the GitHub token in ${f.variable} has no high-risk scopes (${f.scopes.join(", ") || "none"}).`] };
  return { warning: true, lines: [
    `the GitHub token in ${f.variable} can do far more than an agent needs. It can: ${f.risky.map((r) => `${r.allows} (${r.scope})`).join("; ")}.`,
    mode === "hold"
      ? "Because of that, every tool that writes or sends now waits for your OK (--token-check hold)."
      : "Make a narrower token (a fine-grained token limited to the repositories it needs) at github.com/settings/tokens, or run with --token-check hold to make every write wait for your OK.",
  ] };
}

/** A GitHub MCP server: the github preset, the github-mcp-server program, or the server-github npm package. Paths
 *  and URLs that only contain "github" do not count. */
export function isGithubServer(preset: string | undefined, command: string, args: readonly string[]): boolean {
  if (preset === "github") return true;
  const base = command.split(/[\\/]/).pop()!.toLowerCase();
  if (/^github-mcp-server(\.exe)?$/.test(base)) return true;
  return args.some((a) => /^@modelcontextprotocol\/server-github(@[^/]*)?$|^(ghcr\.io\/)?github\/github-mcp-server(:[^/]*)?$|^github-mcp-server$/.test(a));
}

/** Returned by enterpriseHost for a host value that is not a plain host[:port]; the check is then skipped. */
export const INVALID_HOST = "(invalid)";

/** A GitHub Enterprise Server host the server is set up for, null for github.com, or INVALID_HOST. */
export function enterpriseHost(args: readonly string[], ...envs: (NodeJS.ProcessEnv | Map<string, string> | undefined)[]): string | null {
  const i = args.findIndex((a) => a === "--gh-host" || a.startsWith("--gh-host="));
  const fromArg = i < 0 ? undefined : args[i]!.includes("=") ? args[i]!.split("=")[1] : args[i + 1];
  const fromEnv = envs.map((e) => (e instanceof Map ? e.get("GITHUB_HOST") : e?.GITHUB_HOST)).find((v) => typeof v === "string" && v.trim());
  const raw = (fromArg ?? fromEnv ?? "").trim().replace(/^https?:\/\//i, "").replace(/\/+$/, "").replace(/:443$/, "").toLowerCase();
  if (!raw) return null;
  // A plain host[:port] only: no user, path, query or fragment, so "evil.com#.github.com" cannot steer the token.
  let u: URL;
  try { u = new URL(`https://${raw}`); } catch { return INVALID_HOST; }
  if (u.username || u.password || u.pathname !== "/" || u.search || u.hash || u.host !== raw) return INVALID_HOST;
  return u.host !== "github.com" && u.host !== "api.github.com" ? u.host : null;
}

/** With "hold": every listed tool that is not read-only needs a person's OK on every call. Unlisted tools already
 *  default to the critical level. */
export function holdWrites(config: ProxyConfig): ProxyConfig {
  const tools = { ...(config.policy?.tools ?? {}) } as Record<string, Record<string, unknown>>;
  for (const [name, t] of Object.entries(tools)) {
    // A level that is a function (read for some arguments, write for others) is held too: safe, if noisier.
    const level = (t as { level?: unknown }).level;
    if (level !== "read") tools[name] = { ...t, alwaysApprove: () => true };
  }
  const policy = { ...(config.policy ?? {}), tools } as NonNullable<ProxyConfig["policy"]>;
  if (policy.defaultLevel !== undefined && policy.defaultLevel !== "critical") (policy as { defaultLevel?: string }).defaultLevel = "critical";
  return { ...config, policy };
}

// ---------- Slack ----------

/** Environment variable names that hold a Slack token for an MCP server. */
export const SLACK_TOKEN_VARS = ["SLACK_BOT_TOKEN", "SLACK_USER_TOKEN", "SLACK_TOKEN", "SLACK_MCP_XOXP_TOKEN", "SLACK_MCP_XOXB_TOKEN"];

/** Slack scopes an agent rarely needs, with what they allow. Reading and posting in channels (channels:read,
 *  chat:write, ...) are not listed: that is what a Slack agent is for. */
export const RISKY_SLACK_SCOPES: Record<string, string> = {
  admin: "administer your Slack workspace",
  "channels:manage": "create, archive and rename public channels",
  "groups:write": "manage private channels",
  "users:write": "change people's presence",
  "users.profile:write": "edit people's profiles",
  "usergroups:write": "change user groups",
  "chat:write.customize": "post as any name and picture (impersonation)",
  "channels:write": "manage public channels and invite people (legacy user scope)",
  client: "act as you in every channel, the full legacy client scope",
};

export interface SlackFinding { variable: string; kind: "bot" | "user" | "other"; scopes: string[]; risky: { scope: string; allows: string }[]; error?: string; scopesListed?: boolean }

/** Asks Slack which scopes a token has (auth.test lists them in the x-oauth-scopes header). Never throws. */
export async function checkSlackToken(variable: string, token: string, o: CheckOptions = {}): Promise<SlackFinding> {
  const kind = /^xoxb-/.test(token) ? "bot" : /^xoxp-/.test(token) ? "user" : "other";
  const base: SlackFinding = { variable, kind, scopes: [], risky: [] };
  const f = o.fetch ?? fetch;
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), o.timeoutMs ?? 5000);
  try {
    const r = await f(o.apiBase ?? "https://slack.com/api/auth.test", {
      method: "POST", headers: { authorization: `Bearer ${token}`, "user-agent": "taintwall-token-check" }, signal: ctrl.signal, redirect: "error",
    });
    const header = r.headers.get("x-oauth-scopes");
    let ok = false, slackError = "";
    try { const j = (await r.json()) as { ok?: boolean; error?: string }; ok = j.ok === true; slackError = String(j.error ?? "").replace(/[^a-z_]/g, "").slice(0, 40); } catch { /* not JSON */ }
    if (!r.ok || !ok) return { ...base, error: `Slack did not accept the token (${slackError || `HTTP ${r.status}`})` };
    if (header === null) return { ...base, error: "Slack did not list this token's scopes" };
    const scopes = header.split(",").map((s) => s.trim()).filter(Boolean);
    return { ...base, scopes, scopesListed: true, risky: scopes.filter((s) => RISKY_SLACK_SCOPES[s] || /^admin\./.test(s)).map((s) => ({ scope: s, allows: RISKY_SLACK_SCOPES[s] ?? "use a Slack admin API" })) };
  } catch (e) {
    return { ...base, error: ctrl.signal.aborted ? "Slack did not answer in time" : `could not reach Slack (${String((e as Error)?.message ?? e).slice(0, 120)})` };
  } finally {
    clearTimeout(timer);
  }
}

/** A Slack MCP server: the slack preset or a known Slack server package. */
export function isSlackServer(preset: string | undefined, command: string, args: readonly string[]): boolean {
  if (preset === "slack") return true;
  const base = command.split(/[\\/]/).pop()!.toLowerCase();
  if (/^slack-mcp-server(\.exe)?$/.test(base)) return true;
  return args.some((a) => /^@modelcontextprotocol\/server-slack(@[^/]*)?$|^@zencoderai\/slack-mcp-server(@[^/]*)?$|^slack-mcp-server(@[^/]*)?$|korotovsky\/slack-mcp-server/.test(a));
}

export function describeSlack(f: SlackFinding, mode: TokenCheckMode): { warning: boolean; lines: string[] } {
  const held = mode === "hold" ? " With --token-check hold, every tool that is not read-only waits for your OK anyway." : "";
  if (f.error) return { warning: mode === "hold", lines: [`could not check the Slack token in ${f.variable}: ${f.error}.${held}`] };
  if (!f.risky.length) return { warning: false, lines: [`the Slack token in ${f.variable} has no high-risk scopes.`] };
  return { warning: true, lines: [
    `the Slack token in ${f.variable} can do more than an agent needs. It can: ${f.risky.map((r) => `${r.allows} (${r.scope})`).join("; ")}.`,
    mode === "hold" ? "Because of that, every tool that writes or sends now waits for your OK (--token-check hold)." : "Remove those scopes from the Slack app at api.slack.com/apps, or run with --token-check hold.",
  ] };
}

export const slackProvenClean = (f: SlackFinding): boolean => !f.error && f.scopesListed === true && f.risky.length === 0;

// ---------- cloud keys (offline) ----------

/** Notes about long-lived cloud keys a server is given. Offline: nothing is sent anywhere. */
export function cloudKeyNotes(...envs: (Map<string, string> | NodeJS.ProcessEnv | undefined)[]): string[] {
  const get = (k: string) => { for (const e of envs) { const v = e instanceof Map ? e.get(k) : e?.[k]; if (typeof v === "string" && v) return v; } return undefined; };
  const out: string[] = [];
  const aws = get("AWS_ACCESS_KEY_ID");
  if (aws && /^AKIA/.test(aws)) out.push("the server is given a long-lived AWS access key (AKIA...). Prefer short-lived role credentials (aws sso login, or a role with only the permissions it needs).");
  const gcp = get("GOOGLE_APPLICATION_CREDENTIALS");
  if (gcp) {
    try {
      const st = statSync(gcp);
      if (!st.isFile() || st.size > 64 * 1024) throw new Error("not a small file");
      const j = JSON.parse(readFileSync(gcp, "utf8")) as { type?: string };
      if (j.type === "service_account") out.push("the server is given a Google service account key file, which never expires. Prefer workload identity or gcloud user credentials, and give the account only the roles it needs.");
    } catch { /* not readable here */ }
  }
  if (get("AZURE_CLIENT_SECRET")) out.push("the server is given an Azure client secret. Prefer a managed identity or a certificate, and give the app only the roles it needs.");
  return out;
}
