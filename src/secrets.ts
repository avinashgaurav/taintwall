// Secret guard: what counts as a secret file, which shell commands read or print secrets, which secret values this
// machine holds (from .env files and secret-named environment variables), and whether a piece of outgoing text carries
// one of them. Agent-neutral: the Claude Code hook uses it, and hooks for other coding agents can reuse it.
//
// Secret values are read fresh on each call and kept in memory only. Nothing here writes a value anywhere; callers
// name what was found by its variable name or kind, never by the value.
import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { homedir } from "node:os";
import { basename, isAbsolute, join, resolve } from "node:path";
import { secretShapes } from "./redact.js";

// ---------- secret files ----------

/** File names that hold secrets. Tested on the last part of the path. */
const SECRET_NAMES: RegExp[] = [
  /^\.env(\..+)?$/i,                       // .env, .env.local, .env.production
  /^\.envrc$/i,                            // direnv
  /^\.?(credentials|secrets?)(\.(json|ya?ml|toml|ini|txt|env))?$/i,
  /\.(pem|key|p12|pfx|jks|keystore|ppk)$/i,
  /^id_(rsa|dsa|ecdsa|ed25519)(_sk)?$/i,
  /^\.(netrc|_netrc|npmrc|pypirc|git-credentials|pgpass|htpasswd)$/i,
  /^\.my\.cnf$/i,
  /service[-_]?account[^/]*\.json$/i,
  /^application_default_credentials\.json$/i,
  /\.tfvars$/i,
  /^terraform\.tfstate(\.backup)?$/i,
];
/** Look-alike names that are templates, not secrets. */
const NOT_SECRET_NAMES: RegExp[] = [
  /^\.env\.(example|sample|template|dist|defaults?|schema)$/i,
  /\.pub$/i,
  /^known_hosts(\.old)?$/i,
];
/** Folders whose files hold secrets (the path, with "/" separators, contains one of these). */
const SECRET_DIRS: RegExp[] = [
  /(^|\/)\.ssh\//,
  /(^|\/)\.aws\/(credentials|sso\/cache\/)/,
  /(^|\/)\.config\/gcloud\//,
  /(^|\/)\.azure\//,
  /(^|\/)\.kube\/config$/,
  /(^|\/)\.docker\/config\.json$/,
  /(^|\/)\.gnupg\//,
  /(^|\/)\.config\/gh\/hosts\.ya?ml$/,
  /(^|\/)\.claude\/\.credentials\.json$/,
  /(^|\/)\.taintwall\/secrets\.enc\.json$/,
];

export interface SecretPathOptions {
  /** Extra regular expressions (tested on the path with "/" separators) that count as secret files. */
  extra?: readonly string[];
  /** Regular expressions for paths that never count, even if they look like a secret file. */
  allow?: readonly string[];
  home?: string;
}

/** The path with "~" and $HOME expanded and "\" turned into "/". Relative paths stay relative. */
export function normalizePath(p: string, home = homedir()): string {
  let s = String(p).trim().replace(/^["']|["']$/g, "");
  s = s.replace(/^(~|\$HOME|\$\{HOME\})(?=$|[\\/])/, home);
  return s.replace(/\\/g, "/");
}

/** True when the path names a file that holds secrets. */
export function isSecretPath(p: unknown, o: SecretPathOptions = {}): boolean {
  if (typeof p !== "string" || !p.trim()) return false;
  const s = normalizePath(p, o.home);
  if (o.allow?.some((r) => new RegExp(r).test(s))) return false;
  if (o.extra?.some((r) => new RegExp(r).test(s))) return true;
  const name = s.split("/").filter(Boolean).pop() ?? "";
  if (NOT_SECRET_NAMES.some((r) => r.test(name))) return false;
  return SECRET_NAMES.some((r) => r.test(name)) || SECRET_DIRS.some((r) => r.test(s));
}

/** A short, safe name for a secret file, for a prompt: the last part only, cut to plain characters. */
export const secretFileLabel = (p: string): string => basename(normalizePath(p)).replace(/[^A-Za-z0-9._-]/g, "").slice(0, 60) || "a secret file";

// ---------- secret-named variables ----------

/** Environment variable names that hold secrets. PWD and OLDPWD (folders) and *_PATH/_DIR/_FILE names are not. */
const SECRET_VAR = /(SECRET|TOKEN|PASSW(OR)?D|PASSPHRASE|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTH|_KEY$|^KEY$|_DSN$|^DSN$|DATABASE_URL|CONN(ECTION)?_?STR(ING)?|WEBHOOK|COOKIE|SESSION)/i;
const NOT_SECRET_VAR = /^(OLD)?PWD$|_(PATH|DIR|FILE|HOME|URL_PATH)$|^(SSH_AUTH_SOCK|GPG_AGENT_INFO|XAUTHORITY|TERM_SESSION_ID|.*_SESSION_TYPE|DBUS_SESSION_BUS_ADDRESS)$/i;
export const isSecretVarName = (name: string): boolean => SECRET_VAR.test(name) && !NOT_SECRET_VAR.test(name);

// ---------- shell commands ----------

export interface CommandSecretUse {
  /** Secret files the command names. */
  files: string[];
  /** Secret-named variables the command expands ($API_KEY, ${TOKEN}). */
  vars: string[];
  /** The command prints the whole environment (env, printenv, set, export -p, /proc/<pid>/environ). */
  dumpsEnv: boolean;
}

const MAX_COMMAND = 20_000;
const DUMP_ENV = [
  /(^|[;&|(`]|\$\()\s*(env|printenv|set|export\s+-p|declare\s+-x|declare\s+-p)\s*($|[;&|)`>])/m,
  /(^|[;&|(`]|\$\()\s*(env|printenv)\s+\|/m,
  /\/proc\/(self|\d+|\$\$)\/environ\b/,
  /\b(Get-ChildItem|gci|dir|ls)\s+env:/i,
  /\[(System\.)?Environment\]::GetEnvironmentVariables\(/i,
];

/** The secret files, secret variables and environment dumps in a shell command. Splits on spaces, quotes and shell
 *  punctuation, so `cat .env`, `source ./.env.local`, `grep KEY ~/.aws/credentials` and `curl -d @.env` are all found.
 *  A command that builds a path some other way ("." + "env") is not. */
export function commandSecretUse(command: unknown, o: SecretPathOptions = {}): CommandSecretUse {
  if (typeof command !== "string") return { files: [], vars: [], dumpsEnv: false };
  const text = command.slice(0, MAX_COMMAND);
  const files = new Set<string>();
  for (const raw of text.split(/[\s"'`;&|<>()=,]+/)) {
    const tok = raw.replace(/^@/, "");   // curl -d @file
    if (tok && isSecretPath(tok, o)) files.add(tok);
  }
  const vars = new Set<string>();
  for (const m of text.matchAll(/\$\{?([A-Za-z_][A-Za-z0-9_]{0,80})/g)) if (isSecretVarName(m[1]!)) vars.add(m[1]!);
  for (const m of text.matchAll(/\$env:([A-Za-z_][A-Za-z0-9_]{0,80})/gi)) if (isSecretVarName(m[1]!)) vars.add(m[1]!);
  for (const m of text.matchAll(/\bprintenv\s+([A-Za-z_][A-Za-z0-9_]{0,80})/g)) if (isSecretVarName(m[1]!)) vars.add(m[1]!);
  return { files: [...files], vars: [...vars], dumpsEnv: DUMP_ENV.some((r) => r.test(text)) };
}

export const usesSecrets = (u: CommandSecretUse): boolean => u.files.length > 0 || u.vars.length > 0 || u.dumpsEnv;

// ---------- secret values ----------

export interface SecretValue {
  /** Where it came from, for messages: the variable name and, for a file, the file name ("DB_PASSWORD in .env"). */
  label: string;
  value: string;
}

const MIN_VALUE = 8;
const MAX_VALUES = 300;
const MAX_ENV_FILE = 256 * 1024;
const SKIP_VALUES = /^(true|false|yes|no|null|none|undefined|localhost|development|production|staging|test|debug|info|warn|error|enabled|disabled|changeme|password|secret|example|xxxxxxxx+|\*+)$/i;

/** A value worth looking for: long enough, not a common word, a number, a folder or a web address without a password. */
export function isSecretValue(v: string): boolean {
  if (v.length < MIN_VALUE || v.length > 10_000 || SKIP_VALUES.test(v)) return false;
  if (/^\d{1,11}$/.test(v)) return false;                                    // ports, counts, ids
  if (/^(\/|\.{1,2}\/|~\/|[A-Za-z]:\\)/.test(v) && !/\s/.test(v)) return false;   // a path
  if (/^[a-z][a-z0-9+.-]*:\/\/[^\s/@]*$|^[a-z][a-z0-9+.-]*:\/\/[^@\s]*$/i.test(v) && !/:\/\/[^/\s]*:[^/\s]*@/.test(v)) return false;   // a URL, no password
  const kinds = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(v)).length;
  return kinds >= 2 || v.length >= 20;
}

/** KEY=VALUE lines of a .env-style file. Handles `export`, quotes and trailing comments on unquoted values. */
export function parseEnvFile(text: string): [string, string][] {
  const out: [string, string][] = [];
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.-]{0,100})\s*[=:]\s*(.*)$/);
    if (!m) continue;
    let v = m[2]!.trim();
    const q = v[0];
    if ((q === '"' || q === "'" || q === "`") && v.lastIndexOf(q) > 0) v = v.slice(1, v.lastIndexOf(q));
    else v = v.replace(/\s+#.*$/, "");
    out.push([m[1]!, v]);
  }
  return out;
}

export interface LoadSecretsOptions {
  /** Folder whose top-level .env files are read. */
  projectDir?: string;
  env?: NodeJS.ProcessEnv;
  paths?: SecretPathOptions;
}

/** The secret values to look for: secret-named environment variables, and every value in the project folder's
 *  top-level .env files (a file that fails isSecretPath, such as .env.example, is skipped). Unreadable files are
 *  skipped quietly. At most 300 values, longest first. */
export function loadSecretValues(o: LoadSecretsOptions = {}): SecretValue[] {
  const seen = new Map<string, string>();
  const add = (label: string, v: string | undefined) => {
    if (typeof v === "string" && isSecretValue(v) && !seen.has(v)) seen.set(v, label);
  };
  for (const [k, v] of Object.entries(o.env ?? process.env)) if (isSecretVarName(k)) add(k, v);
  const dir = o.projectDir && isAbsolute(o.projectDir) ? o.projectDir : o.projectDir ? resolve(o.projectDir) : "";
  if (dir && existsSync(dir)) {
    let names: string[] = [];
    try { names = readdirSync(dir).filter((n) => /^\.env(\..+)?$|^\.envrc$/i.test(n)).slice(0, 50); } catch { /* unreadable folder */ }
    for (const n of names.sort()) {
      const p = join(dir, n);
      try {
        if (!isSecretPath(p, o.paths)) continue;
        const st = lstatSync(p);
        if (!st.isFile() || st.size > MAX_ENV_FILE) continue;
        for (const [k, v] of parseEnvFile(readFileSync(p, "utf8"))) add(`${k} in ${n}`, v);
      } catch { /* unreadable file */ }
    }
  }
  return [...seen].map(([value, label]) => ({ label, value })).sort((a, b) => b.value.length - a.value.length).slice(0, MAX_VALUES);
}

// ---------- finding secrets in outgoing text ----------

/** The ways a value is looked for: as written, base64, base64url, URL-encoded and hex. A value inside a longer
 *  base64 or hex blob that does not start at the value is not found. */
export function encodings(v: string): string[] {
  const b = Buffer.from(v, "utf8");
  const b64 = b.toString("base64");
  const forms = new Set([v, b64, b64.replace(/=+$/, ""), b.toString("base64url"), encodeURIComponent(v), b.toString("hex")]);
  return [...forms].filter((f) => f.length >= MIN_VALUE);
}

export interface SecretFinding {
  /** "the value of DB_PASSWORD in .env", "an API key". Never the value. */
  what: string[];
}

const MAX_SCAN = 200_000;

/** Every string in a JSON value, joined with new lines (keys too), cut to 200,000 characters. */
export function stringsOf(v: unknown, max = MAX_SCAN): string {
  const out: string[] = [];
  let size = 0;
  const walk = (x: unknown, depth: number) => {
    if (size >= max || depth > 32) return;
    if (typeof x === "string") { out.push(x); size += x.length + 1; }
    else if (Array.isArray(x)) for (const y of x) walk(y, depth + 1);
    else if (x && typeof x === "object") for (const [k, y] of Object.entries(x)) { out.push(k); walk(y, depth + 1); }
    else if (x !== null && x !== undefined) out.push(String(x));
  };
  walk(v, 0);
  return out.join("\n").slice(0, max);
}

/** The secrets in a text: known values (in any of their encodings) and high-confidence secret shapes. */
export function findSecrets(text: string, values: readonly SecretValue[]): SecretFinding {
  const s = text.slice(0, MAX_SCAN);
  const what: string[] = [];
  for (const sv of values) {
    if (what.length >= 5) break;
    if (encodings(sv.value).some((f) => s.includes(f))) what.push(`the value of ${sv.label.replace(/[^A-Za-z0-9_. -]/g, "").slice(0, 80)}`);
  }
  for (const shape of secretShapes(s)) if (what.length < 6) what.push(shape);
  return { what };
}
