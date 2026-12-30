// Over-broad key check: before an MCP server starts, see whether the GitHub token it is given can do far more than an
// agent needs (delete repositories, manage organisations, change Actions workflows, ...), and warn or hold.
//
// A classic GitHub token reports its scopes in the X-OAuth-Scopes header of any API answer, so one GET /user with the
// token tells us. The token goes only to GitHub, which the server will send it to anyway. A fine-grained token
// (github_pat_...) reports no scopes; its permissions are set per repository when it is made, so it is noted, not
// flagged. No other service is contacted.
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
};

export type TokenCheckMode = "warn" | "hold" | "off";

export interface TokenFinding {
  /** Where the token came from (the variable name). */
  variable: string;
  kind: "classic" | "fine-grained" | "app" | "unknown";
  /** Scopes the token has (classic tokens only). */
  scopes: string[];
  /** Risky scopes, each with what it allows. */
  risky: { scope: string; allows: string }[];
  /** Set when the check could not be made. */
  error?: string;
}

/** The token kind from its prefix. */
export function tokenKind(token: string): TokenFinding["kind"] {
  if (/^ghp_/.test(token)) return "classic";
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
    if (r.status === 401) return { ...base, error: "GitHub says the token is not valid" };
    const header = r.headers.get("x-oauth-scopes");
    if (header === null) return base;   // fine-grained or app tokens report no scopes
    const scopes = header.split(",").map((s) => s.trim()).filter(Boolean);
    return { ...base, scopes, risky: riskyScopes(scopes) };
  } catch (e) {
    return { ...base, error: ctrl.signal.aborted ? "GitHub did not answer in time" : `could not reach GitHub (${String((e as Error)?.message ?? e).slice(0, 120)})` };
  } finally {
    clearTimeout(timer);
  }
}

/** The first GitHub token among the given environments, and the variable it is in. */
export function findGithubToken(...envs: (Map<string, string> | NodeJS.ProcessEnv | undefined)[]): { variable: string; token: string } | null {
  for (const env of envs) {
    if (!env) continue;
    for (const name of GITHUB_TOKEN_VARS) {
      const v = env instanceof Map ? env.get(name) : env[name];
      if (typeof v === "string" && v.trim().length >= 20) return { variable: name, token: v.trim() };
    }
  }
  return null;
}

/** Plain-language lines about a finding, for the proxy's log. Never includes the token. */
export function describeFinding(f: TokenFinding, mode: TokenCheckMode): string[] {
  if (f.error) return [`could not check the GitHub token in ${f.variable}: ${f.error}.`];
  if (f.kind === "fine-grained") return [`the GitHub token in ${f.variable} is fine-grained; GitHub does not report its permissions, so check them at github.com/settings/tokens.`];
  if (!f.risky.length) return f.kind === "classic" ? [`the GitHub token in ${f.variable} has no high-risk scopes (${f.scopes.join(", ") || "none"}).`] : [];
  return [
    `the GitHub token in ${f.variable} can do far more than an agent needs. It can: ${f.risky.map((r) => `${r.allows} (${r.scope})`).join("; ")}.`,
    mode === "hold"
      ? "Because of that, every tool that writes or sends now waits for your OK (--token-check hold)."
      : "Make a narrower token (a fine-grained token limited to the repositories it needs) at github.com/settings/tokens, or run with --token-check hold to make every write wait for your OK.",
  ];
}

/** With "hold": every listed tool that is not read-only needs a person's OK on every call. Unlisted tools already
 *  default to the critical level. */
export function holdWrites(config: ProxyConfig): ProxyConfig {
  const tools = { ...(config.policy?.tools ?? {}) } as Record<string, Record<string, unknown>>;
  for (const [name, t] of Object.entries(tools)) {
    const level = (t as { level?: string }).level;
    if (level !== "read") tools[name] = { ...t, alwaysApprove: () => true };
  }
  return { ...config, policy: { ...(config.policy ?? {}), tools } as ProxyConfig["policy"] };
}
