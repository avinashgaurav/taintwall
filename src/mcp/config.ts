// The MCP proxy's config. It is the library's own options (policy, budget, rateLimits, paths, approvals), written as
// JSON. Options that take a function in the library (isTaintSource, sensitiveWhenTainted) also take a list of tool
// names here, with * as a wildcard. A .js or .mjs config can use the functions themselves.
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, isAbsolute, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import type { BudgetLimits, Level } from "../types.js";
import type { PolicyConfig, ToolPolicy } from "../policy.js";
import type { RateLimitConfig } from "../ratelimit.js";
import { validateRateLimits } from "../ratelimit.js";
import type { PathRules } from "../paths.js";
import type { InjectionOptions } from "../injection.js";
import type { AlertRules } from "../alerts.js";
import { checkEnvName, checkSecretName } from "./secrets.js";

export interface ProxyConfig {
  /** Name shown on approval requests. Default: taken from the server command. */
  name?: string;
  policy?: PolicyConfig & {
    isTaintSource?: PolicyConfig["isTaintSource"] | string[];
    sensitiveWhenTainted?: PolicyConfig["sensitiveWhenTainted"] | string[];
  };
  /** Limits for the whole session (one session = one run). Default here: 1,000 tool calls and 24 hours. */
  budget?: BudgetLimits;
  rateLimits?: RateLimitConfig;
  paths?: PathRules;
  /** Hide cards, Aadhaar, PAN, UPI ids, secrets and the like in tool results. Default true. */
  redactOutputs?: boolean;
  /** Stop waiting for a tool after this long. Default 2 minutes. */
  toolTimeoutMs?: number;
  injection?: InjectionOptions;
  /** Environment variables for the server, read from the secret store when the proxy starts:
   *  `{ "GITHUB_TOKEN": { "secret": "github" } }`. They are set only in the server's environment. If one is missing,
   *  the server is not started. */
  env?: Record<string, { secret: string }>;
  /** Print alerts on unusual tool use to stderr, one line each (shown even with --quiet). Default true. `false` turns
   *  them off; `{ "rules": { ... } }` changes thresholds (a rule set to false is off). */
  alerts?: boolean | { rules?: AlertRules };
  approvals?: {
    /** Folder for waiting approvals and the signing key. Default ~/.taintwall (or $TAINTWALL_DIR). */
    dir?: string;
    /** A request expires after this long. Default 30 minutes. */
    ttlMs?: number;
    maxPending?: number;
    maxPendingTotal?: number;
    /** Ask in the client (MCP elicitation) when the client supports it. Default true. */
    elicitation?: boolean;
  };
}

export const PROXY_DEFAULT_BUDGET: BudgetLimits = { maxSteps: 1000, maxDurationMs: 24 * 60 * 60_000 };

const LEVELS = new Set(["read", "write", "critical"]);
const TOOL_KEYS = new Set(["level", "taints", "safeWhenTainted", "alwaysApprove", "urlArgs", "pathArgs", "summarize", "timeoutMs"]);
const TOP_KEYS = new Set(["$schema", "name", "policy", "budget", "rateLimits", "paths", "redactOutputs", "toolTimeoutMs", "injection", "approvals", "env", "alerts"]);
const POLICY_KEYS = new Set(["tools", "defaultLevel", "isTaintSource", "sensitiveWhenTainted", "maxOutsidePieces", "readsTaintByDefault"]);
const BUDGET_KEYS = new Set(["maxSteps", "maxDepth", "maxHops", "maxDurationMs", "maxTokens"]);
const PATH_KEYS = new Set(["root", "allow", "deny", "tools", "caseInsensitive"]);
const ALERT_RULE_FIELDS = {
  blockedCalls: ["threshold", "windowMs"], approvalRequests: ["threshold", "windowMs"], injection: ["minScore", "windowMs"],
  budget: ["nearRatio", "windowMs"], unlistedTool: ["windowMs"], deniedRetry: ["threshold", "windowMs"],
} as const;
const ALERT_RULE_KEYS = new Set(Object.keys(ALERT_RULE_FIELDS));
const APPROVAL_KEYS = new Set(["dir", "ttlMs", "maxPending", "maxPendingTotal", "elicitation"]);

const fail = (where: string, msg: string): never => { throw new Error(`taintwall-mcp config: ${where}: ${msg}`); };
const isObj = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);
const strList = (v: unknown) => Array.isArray(v) && v.every((x) => typeof x === "string");

function checkKeys(where: string, o: Record<string, unknown>, allowed: Set<string>) {
  for (const k of Object.keys(o)) if (!allowed.has(k)) fail(where, `unknown setting "${k}" (allowed: ${[...allowed].join(", ")})`);
}

function checkNumber(where: string, v: unknown) {
  if (v !== undefined && (typeof v !== "number" || !(v >= 0))) fail(where, "must be a number, 0 or more");
}

/** Checks a config and throws a plain error naming the first problem. Unknown settings are errors, so a typo never
 *  silently turns a rule off. */
export function validateConfig(c: unknown): ProxyConfig {
  if (!isObj(c)) return fail("top level", "must be an object");
  checkKeys("top level", c, TOP_KEYS);
  if (c.name !== undefined && typeof c.name !== "string") fail("name", "must be text");
  if (c.redactOutputs !== undefined && typeof c.redactOutputs !== "boolean") fail("redactOutputs", "must be true or false");
  checkNumber("toolTimeoutMs", c.toolTimeoutMs);
  if (c.policy !== undefined) {
    const p = c.policy;
    if (!isObj(p)) return fail("policy", "must be an object");
    checkKeys("policy", p, POLICY_KEYS);
    if (p.defaultLevel !== undefined && !LEVELS.has(p.defaultLevel as string)) fail("policy.defaultLevel", "must be read, write or critical");
    for (const k of ["isTaintSource", "sensitiveWhenTainted"]) if (p[k] !== undefined && typeof p[k] !== "function" && !strList(p[k])) fail(`policy.${k}`, "must be a list of tool names (* is a wildcard)");
    checkNumber("policy.maxOutsidePieces", p.maxOutsidePieces);
    if (p.readsTaintByDefault !== undefined && typeof p.readsTaintByDefault !== "boolean") fail("policy.readsTaintByDefault", "must be true or false");
    if (p.tools !== undefined) {
      if (!isObj(p.tools)) return fail("policy.tools", "must be an object of tool name to settings");
      for (const [name, t] of Object.entries(p.tools)) {
        const w = `policy.tools.${name}`;
        if (!isObj(t)) return fail(w, "must be an object");
        checkKeys(w, t, TOOL_KEYS);
        if (t.level !== undefined && typeof t.level !== "function" && !LEVELS.has(t.level as string)) fail(`${w}.level`, "must be read, write or critical");
        for (const k of ["taints", "safeWhenTainted"]) if (t[k] !== undefined && typeof t[k] !== "boolean" && typeof t[k] !== "function") fail(`${w}.${k}`, "must be true or false");
        for (const k of ["alwaysApprove", "summarize"]) if (t[k] !== undefined && typeof t[k] !== "function") fail(`${w}.${k}`, "needs a function: use a .js or .mjs config for it");
        for (const k of ["urlArgs", "pathArgs"]) if (t[k] !== undefined && !strList(t[k])) fail(`${w}.${k}`, "must be a list of argument names");
        checkNumber(`${w}.timeoutMs`, t.timeoutMs);
      }
    }
  }
  if (c.budget !== undefined) {
    if (!isObj(c.budget)) return fail("budget", "must be an object");
    checkKeys("budget", c.budget, BUDGET_KEYS);
    for (const [k, v] of Object.entries(c.budget)) checkNumber(`budget.${k}`, v);
  }
  if (c.rateLimits !== undefined) {
    if (!isObj(c.rateLimits)) return fail("rateLimits", "must be an object");
    try { validateRateLimits(c.rateLimits as RateLimitConfig); } catch (e) { fail("rateLimits", (e as Error).message.replace(/^taintwall: /, "")); }
  }
  if (c.paths !== undefined) {
    if (!isObj(c.paths)) return fail("paths", "must be an object");
    checkKeys("paths", c.paths, PATH_KEYS);
    if (c.paths.root !== undefined && typeof c.paths.root !== "string") fail("paths.root", "must be text");
    for (const k of ["allow", "deny", "tools"]) if (c.paths[k] !== undefined && !strList(c.paths[k])) fail(`paths.${k}`, "must be a list of text");
  }
  if (c.injection !== undefined && !isObj(c.injection)) fail("injection", "must be an object");
  if (c.env !== undefined) {
    if (!isObj(c.env)) return fail("env", "must be an object of variable name to { \"secret\": \"name\" }");
    for (const [k, v] of Object.entries(c.env)) {
      try { checkEnvName(k); } catch (e) { fail(`env.${k.slice(0, 70)}`, (e as Error).message.replace(/^taintwall-mcp: /, "")); }
      // A plain value here would put the key back in a file next to the client's config: only secret names.
      if (!isObj(v)) return fail(`env.${k}`, "must be { \"secret\": \"name\" }; put the value in the secret store with: taintwall-mcp secret set <name>");
      checkKeys(`env.${k}`, v, new Set(["secret"]));
      try { checkSecretName(v.secret as string); } catch { fail(`env.${k}.secret`, "must be a secret name: 1 to 64 letters, digits or _ . -"); }
    }
  }
  if (c.alerts !== undefined && typeof c.alerts !== "boolean") {
    if (!isObj(c.alerts)) return fail("alerts", "must be true, false or { \"rules\": { ... } }");
    checkKeys("alerts", c.alerts, new Set(["rules"]));
    const rules = c.alerts.rules;
    if (rules !== undefined) {
      if (!isObj(rules)) return fail("alerts.rules", "must be an object");
      checkKeys("alerts.rules", rules, ALERT_RULE_KEYS);
      for (const [k, v] of Object.entries(rules)) {
        if (v === false) continue;
        if (!isObj(v)) return fail(`alerts.rules.${k}`, "must be false or an object");
        checkKeys(`alerts.rules.${k}`, v, new Set<string>(ALERT_RULE_FIELDS[k as keyof typeof ALERT_RULE_FIELDS]));
        for (const [f, n] of Object.entries(v)) checkNumber(`alerts.rules.${k}.${f}`, n);
      }
    }
  }
  if (c.approvals !== undefined) {
    const a = c.approvals;
    if (!isObj(a)) return fail("approvals", "must be an object");
    checkKeys("approvals", a, APPROVAL_KEYS);
    if (a.dir !== undefined && typeof a.dir !== "string") fail("approvals.dir", "must be text");
    for (const k of ["ttlMs", "maxPending", "maxPendingTotal"]) checkNumber(`approvals.${k}`, a[k]);
    if (a.elicitation !== undefined && typeof a.elicitation !== "boolean") fail("approvals.elicitation", "must be true or false");
  }
  return c as ProxyConfig;
}

/** Built-in tool lists for well-known servers, for setups that can't ship a config file (`--preset filesystem`).
 *  Tools a preset doesn't list keep the proxy's default: critical, and their output is outside text. */
export const PRESETS: Record<string, Record<string, ToolPolicy>> = {
  // @modelcontextprotocol/server-filesystem. Reads run freely and taint the session: the files are yours, but they can
  // hold outside text (a downloaded page, an email saved to disk), and file names can too. Writes run until the session
  // is tainted, then need approval. edit_file also taints: its answer is a diff, which shows the file's text. Moving a
  // file always needs approval. get_file_info and list_allowed_directories return only metadata and the server's own
  // folder list, so they don't taint. read_file is deprecated upstream in favour of read_text_file; it is listed for
  // older versions of the server.
  filesystem: {
    read_file: { level: "read", taints: true, pathArgs: ["path"] },
    read_text_file: { level: "read", taints: true, pathArgs: ["path"] },
    read_media_file: { level: "read", taints: true, pathArgs: ["path"] },
    read_multiple_files: { level: "read", taints: true, pathArgs: ["paths"] },
    list_directory: { level: "read", taints: true, pathArgs: ["path"] },
    list_directory_with_sizes: { level: "read", taints: true, pathArgs: ["path"] },
    directory_tree: { level: "read", taints: true, pathArgs: ["path"] },
    search_files: { level: "read", taints: true, pathArgs: ["path"] },
    get_file_info: { level: "read", taints: false, pathArgs: ["path"] },
    list_allowed_directories: { level: "read", taints: false },
    write_file: { level: "write", pathArgs: ["path"] },
    edit_file: { level: "write", taints: true, pathArgs: ["path"] },
    create_directory: { level: "write", pathArgs: ["path"] },
    move_file: { level: "critical", pathArgs: ["source", "destination"] },
  },
};

/** Puts a preset's tools under the config. A tool the config lists replaces the preset's settings for that tool
 *  whole; everything else in the config is kept. An unknown name is an error that lists the presets. */
export function applyPreset(config: ProxyConfig, name: string): ProxyConfig {
  const tools = Object.prototype.hasOwnProperty.call(PRESETS, name) ? PRESETS[name] : undefined;
  if (!tools) throw new Error(`taintwall-mcp: unknown preset ${JSON.stringify(name.slice(0, 40))} (presets: ${Object.keys(PRESETS).join(", ")})`);
  const copy: Record<string, ToolPolicy> = {};
  for (const [k, v] of Object.entries(tools)) copy[k] = { ...v, ...(v.pathArgs ? { pathArgs: [...v.pathArgs] } : {}) };
  return { ...config, policy: { ...(config.policy ?? {}), tools: { ...copy, ...(config.policy?.tools ?? {}) } } };
}

/** Expands a leading ~ and makes a path absolute against `base`. */
export function resolvePath(p: string, base: string): string {
  const expanded = p === "~" ? homedir() : p.startsWith("~/") ? resolve(homedir(), p.slice(2)) : p;
  return isAbsolute(expanded) ? expanded : resolve(base, expanded);
}

/** Loads a config file: JSON, or a .js / .mjs module whose default export is the config. Paths in it (approvals.dir,
 *  paths.root) are relative to the config file's folder. A .js or .mjs config is code, and it runs: keep it where only
 *  you can write it. */
export async function loadConfig(file: string): Promise<{ config: ProxyConfig; base: string }> {
  const path = resolve(file);
  let raw: unknown;
  if (/\.(m?js)$/i.test(path)) {
    const mod = await import(pathToFileURL(path).href) as { default?: unknown };
    raw = mod.default ?? mod;
  } else {
    let text: string;
    try { text = readFileSync(path, "utf8"); } catch (e) { throw new Error(`taintwall-mcp: cannot read config ${path}: ${(e as NodeJS.ErrnoException).code ?? (e as Error).message}`); }
    try { raw = JSON.parse(text); } catch (e) { throw new Error(`taintwall-mcp: config ${path} is not valid JSON: ${(e as Error).message}`); }
  }
  return { config: validateConfig(raw), base: dirname(path) };
}

/** A simple wildcard match: * matches anything (tool names only, no folders). */
export function nameMatcher(patterns: string[]): (name: string) => boolean {
  const res = patterns.map((p) => new RegExp(`^${p.replace(/[.+?^${}()|[\]\\]/g, "\\$&").replace(/\*/g, ".*")}$`));
  return (name) => res.some((r) => r.test(name));
}

/** Turns the proxy config's policy into the library's PolicyConfig. As in the library, a tool that is not listed is
 *  "critical" (it always waits for a person) unless policy.defaultLevel says otherwise. The proxy adds one default:
 *  a tool that is not listed is a taint source, so its output counts as outside text. */
export function toPolicy(p: ProxyConfig["policy"] = {}): PolicyConfig {
  const tools: Record<string, ToolPolicy> = { ...(p.tools ?? {}) };
  const listed = (name: string) => Object.prototype.hasOwnProperty.call(tools, name);
  const src = p.isTaintSource;
  const isTaintSource = typeof src === "function" ? src : Array.isArray(src) ? nameMatcher(src) : (name: string) => !listed(name);
  const sens = p.sensitiveWhenTainted;
  const sensitiveWhenTainted = typeof sens === "function" ? sens : Array.isArray(sens) ? ((m) => (name: string) => m(name))(nameMatcher(sens)) : undefined;
  const out: PolicyConfig = { ...p, tools, defaultLevel: (p.defaultLevel ?? "critical") as Level, isTaintSource };
  if (sensitiveWhenTainted) out.sensitiveWhenTainted = sensitiveWhenTainted; else delete out.sensitiveWhenTainted;
  return out;
}
