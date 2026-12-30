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
    /** Also send held calls somewhere a person can answer: "telegram" (needs `telegram`). Default "terminal" (the
     *  terminal commands only). `--approver` on the command line wins. */
    approver?: "terminal" | "telegram";
    /** Approve from your phone. The bot token is read from the secret store (`taintwall-mcp secret set
     *  telegram-bot-token`), never from this file. */
    telegram?: {
      /** Your private chat with the bot. */
      chatId: number | string;
      /** Telegram user ids allowed to press Approve or Deny. */
      allowedUserIds: Array<number | string>;
      /** Secret store name of the bot token. Default "telegram-bot-token". */
      tokenSecret?: string;
    };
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
const APPROVAL_KEYS = new Set(["dir", "ttlMs", "maxPending", "maxPendingTotal", "elicitation", "approver", "telegram"]);
const TELEGRAM_KEYS = new Set(["chatId", "allowedUserIds", "tokenSecret"]);
const TG_ID = (v: unknown) => (typeof v === "number" && Number.isSafeInteger(v)) || (typeof v === "string" && /^-?\d{1,20}$/.test(v));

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
    if (a.approver !== undefined && a.approver !== "terminal" && a.approver !== "telegram") fail("approvals.approver", "must be \"terminal\" or \"telegram\"");
    if (a.telegram !== undefined) {
      const t = a.telegram;
      if (!isObj(t)) return fail("approvals.telegram", "must be an object");
      checkKeys("approvals.telegram", t, TELEGRAM_KEYS);
      if (!TG_ID(t.chatId)) fail("approvals.telegram.chatId", "must be a Telegram chat id (a number)");
      if (!Array.isArray(t.allowedUserIds) || !t.allowedUserIds.length || !t.allowedUserIds.every(TG_ID)) fail("approvals.telegram.allowedUserIds", "must list at least one Telegram user id (numbers)");
      if (t.tokenSecret !== undefined && (typeof t.tokenSecret !== "string" || !/^[A-Za-z0-9_.-]{1,64}$/.test(t.tokenSecret))) fail("approvals.telegram.tokenSecret", "must be a secret name (letters, digits, _ . -)");
    }
    if (a.approver === "telegram" && a.telegram === undefined) fail("approvals.approver", "\"telegram\" needs approvals.telegram with chatId and allowedUserIds");
  }
  return c as ProxyConfig;
}

/** Built-in tool lists for well-known servers, for setups that can't ship a config file (`--preset filesystem`,
 *  `github`, `slack`, `postgres`).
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
  // github/github-mcp-server v2.4.2, its default toolsets (context, repos, issues, pull_requests, users), plus the
  // archived @modelcontextprotocol/server-github 2025.4.8 (get_issue, create_issue, update_issue, the get_pull_request_*
  // tools, create_pull_request_review); names both share mean the same thing. Every read taints: issues, pull
  // requests, comments, code, commit messages and user names are written by other people. get_me taints too: it is
  // your own profile, but its bio and status are free text. Opening, editing and commenting run until the session is tainted, then need approval, because a
  // comment or a new public repo can carry private text out. Changing code directly (push_files,
  // create_or_update_file, delete_file), merging, deleting a repository and approving a pull request always need
  // approval: they change what ships and what CI runs, and approval can satisfy branch protection.
  github: {
    get_me: { level: "read", taints: true },
    get_teams: { level: "read", taints: true },
    get_team_members: { level: "read", taints: true },
    ui_get: { level: "read", taints: true },
    get_file_contents: { level: "read", taints: true },
    get_commit: { level: "read", taints: true },
    get_file_blame: { level: "read", taints: true },
    get_latest_release: { level: "read", taints: true },
    get_release_by_tag: { level: "read", taints: true },
    get_tag: { level: "read", taints: true },
    list_branches: { level: "read", taints: true },
    list_commits: { level: "read", taints: true },
    list_releases: { level: "read", taints: true },
    list_repository_collaborators: { level: "read", taints: true },
    list_tags: { level: "read", taints: true },
    search_code: { level: "read", taints: true },
    search_commits: { level: "read", taints: true },
    search_repositories: { level: "read", taints: true },
    get_label: { level: "read", taints: true },
    issue_read: { level: "read", taints: true },
    list_issue_fields: { level: "read", taints: true },
    list_issue_types: { level: "read", taints: true },
    list_issues: { level: "read", taints: true },
    search_issues: { level: "read", taints: true },
    get_issue: { level: "read", taints: true },
    list_pull_requests: { level: "read", taints: true },
    pull_request_read: { level: "read", taints: true },
    search_pull_requests: { level: "read", taints: true },
    get_pull_request: { level: "read", taints: true },
    get_pull_request_files: { level: "read", taints: true },
    get_pull_request_status: { level: "read", taints: true },
    get_pull_request_comments: { level: "read", taints: true },
    get_pull_request_reviews: { level: "read", taints: true },
    search_users: { level: "read", taints: true },
    create_branch: { level: "write" },
    fork_repository: { level: "write" },
    create_repository: { level: "write" },
    issue_write: { level: "write" },
    create_issue: { level: "write" },
    update_issue: { level: "write" },
    sub_issue_write: { level: "write" },
    update_issue_status: { level: "write" },
    add_issue_comment: { level: "write" },
    update_issue_comment: { level: "write" },
    create_pull_request: { level: "write" },
    update_pull_request: { level: "write" },
    update_pull_request_branch: { level: "write" },
    add_comment_to_pending_review: { level: "write" },
    add_reply_to_pull_request_comment: { level: "write" },
    pull_request_review_write: { level: reviewLevel, taints: false },
    create_pull_request_review: { level: reviewLevel, taints: false },
    create_or_update_file: { level: "critical" },
    push_files: { level: "critical" },
    delete_file: { level: "critical" },
    merge_pull_request: { level: "critical" },
    delete_repository: { level: "critical" },
  },
  // @modelcontextprotocol/server-slack 2025.4.25 (archived) and its maintained fork @zencoderai/slack-mcp-server 0.0.1,
  // which have the same eight tools. Channel names and topics, messages, user names and profiles are written by
  // other people, so every read taints. Posting a message or a thread reply always needs approval: anyone in the
  // channel reads it. A reaction is visible to others and can signal, so it needs approval once the session is
  // tainted.
  slack: {
    slack_list_channels: { level: "read", taints: true },
    slack_get_channel_history: { level: "read", taints: true },
    slack_get_thread_replies: { level: "read", taints: true },
    slack_get_users: { level: "read", taints: true },
    slack_get_user_profile: { level: "read", taints: true },
    slack_add_reaction: { level: "write" },
    slack_post_message: { level: "critical" },
    slack_reply_to_thread: { level: "critical" },
  },
  // @modelcontextprotocol/server-postgres 0.6.2 (archived). Its one tool, query, wraps the SQL in a read-only
  // transaction, but it sends the text as is, so "COMMIT; DROP TABLE ..." ends that transaction and writes (reported
  // by Datadog Security Labs in 2025; the archived package is not fixed). So query runs freely only for a single
  // read statement that writes nothing and calls only a few known-safe functions (see sqlLevel); anything else
  // always needs approval. Rows can hold text other people wrote, so results taint.
  postgres: {
    query: { level: sqlLevel, taints: true },
  },
};

/** Approving a pull request always needs a person: it can satisfy branch protection. Other review actions are
 *  writes. github-mcp-server decodes arguments with mapstructure, which matches key names in any case, so every key
 *  that is "event" or "method" in any case is checked. Held: an event that mentions approve or is not text, and
 *  method submit_pending (it submits a review that was created earlier, possibly as an approval) or a method that is
 *  not text. */
export function reviewLevel(args: unknown): Level {
  if (args === null || typeof args !== "object" || Array.isArray(args)) return "critical";
  for (const [k, v] of Object.entries(args)) {
    if (/^event$/i.test(k) && v !== undefined && v !== null && (typeof v !== "string" || /approve/i.test(v))) return "critical";
    if (/^method$/i.test(k) && v !== undefined && v !== null && (typeof v !== "string" || /submit/i.test(v))) return "critical";
  }
  return "write";
}

const READ_START = /^(select|with|explain|show|table|values)\b/i;
// Words that write, run other code or change the session. Held wherever they appear outside a string literal, even
// inside a CTE or after EXPLAIN (EXPLAIN ANALYZE runs the statement).
const SQL_WRITE_WORDS = /\b(insert|update|delete|merge|truncate|into|analyze|analyse|copy|grant|revoke|alter|create|drop|call|do|lock|vacuum|refresh|notify|listen|set|reset|discard|commit|rollback|begin|savepoint|prepare|execute)\b/i;
// A few built-in functions that only compute a value. Any other call needs a person: many functions act outside the
// read-only transaction (dblink, large objects, server files, locks, WAL, replication slots, sleeping) or run SQL
// held in a string (query_to_xml).
const SQL_SAFE_FUNCTIONS = new Set(["count", "sum", "avg", "min", "max", "lower", "upper", "length", "coalesce", "nullif", "greatest", "least", "now", "date_trunc", "round", "abs"]);
// Words that can come before "(" without being a function call: subqueries, lists, casts, window clauses.
const SQL_PAREN_KEYWORDS = new Set(["select", "with", "as", "from", "join", "lateral", "on", "using", "where", "and", "or", "not", "in", "exists",
  "any", "all", "some", "values", "over", "filter", "group", "cast", "case", "when", "then", "else", "is", "between", "like", "ilike", "distinct",
  "union", "except", "intersect", "having", "by", "array", "explain", "limit", "offset"]);

/** "read" for one statement that passes every rule below; "critical" otherwise. It fails closed rather than parse
 *  SQL, so some harmless queries are held.
 *  - It starts with SELECT, WITH, EXPLAIN, SHOW, TABLE or VALUES, and has no ; except one at the end.
 *  - No double quote (quoted names), U& (escaped names), $ (dollar quoting), backslash, or comment (-- or slash-star):
 *    those can spell a name the checks below cannot see. Single-quoted strings must be balanced.
 *  - Outside single-quoted strings: no word from SQL_WRITE_WORDS, and every "name(" is a keyword from
 *    SQL_PAREN_KEYWORDS or a function from SQL_SAFE_FUNCTIONS, not schema-qualified. */
export function sqlLevel(args: unknown): Level {
  const sql = (args as Record<string, unknown> | null)?.sql;
  if (typeof sql !== "string") return "critical";
  const s = sql.trim().replace(/;\s*$/, "");
  if (s === "" || s.includes(";") || !READ_START.test(s)) return "critical";
  if (/["$\\]|u&|--|\/\*/i.test(s)) return "critical";
  // Blank out string literals ('it''s' included). A quote left over means the text is not what it seems.
  const code = s.replace(/'(?:[^']|'')*'/g, " ");
  if (code.includes("'")) return "critical";
  if (SQL_WRITE_WORDS.test(code)) return "critical";
  for (const m of code.matchAll(/([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)) {
    // A qualified call (schema.f, table.f, alias.f, with or without spaces) can reach a function outside the safe list.
    if (/\.\s*$/.test(code.slice(0, m.index ?? 0))) return "critical";
    const name = m[1]!.toLowerCase();
    if (!SQL_SAFE_FUNCTIONS.has(name) && !SQL_PAREN_KEYWORDS.has(name)) return "critical";
  }
  return "read";
}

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
