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

/** Key and keystore files. A stem is needed: ".key" alone is a jq filter, not a file. */
const KEY_FILE = /^[^.][^/]*\.(pem|key|p12|pfx|jks|keystore|ppk)$/i;

/** File names that hold secrets. Tested on the last part of the path. */
const SECRET_NAMES: RegExp[] = [
  /^\.env(\..+)?$/i,                       // .env, .env.local, .env.production
  /\.env$/i,                               // prod.env, app.env
  /^\.dev\.vars$/i,                         // Cloudflare Workers
  /^local\.settings\.json$/i,               // Azure Functions
  /-adminsdk-[^/]*\.json$/i,                // Firebase
  /^\.(boto|s3cfg|dockercfg)$/i,
  /\.kdbx$/i,
  /^\.vault[-_]pass(word)?(\.txt)?$/i,
  /^\.envrc$/i,                            // direnv
  /^\.?(credentials|secrets?)\.(json|ya?ml|toml|ini|txt|env)$/i,   // bare "secrets" is a word, not a file
  /^\.credentials$/i,
  KEY_FILE,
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
  /\.(example|sample|template)$/i,          // prod.tfvars.example, secrets.yaml.sample
  /\.pub$/i,
  /^known_hosts(\.old)?$/i,
  /^authorized_keys2?$/i,
];
/** Folders whose files hold secrets (the path, with "/" separators, contains one of these). */
const SECRET_DIRS: RegExp[] = [
  /(^|\/)\.ssh\/(?!config$|known_hosts|authorized_keys|[^/]*\.pub$)./,
  /(^|\/)\.aws\/(credentials|sso\/cache\/)/,
  /(^|\/)\.config\/gcloud\//,
  /(^|\/)\.azure\//,
  /(^|\/)\.kube\/config$/,
  /(^|\/)\.docker\/config\.json$/,
  /(^|\/)\.gnupg\//,
  /(^|\/)\.config\/gh\/hosts\.ya?ml$/,
  /(^|\/)\.claude\/\.credentials\.json$/,
  /(^|\/)\.taintwall\/secrets\.enc\.json$/,
  /^\/proc\/[^/]+\/environ$/,
];

export interface SecretPathOptions {
  /** Extra regular expressions (tested on the path with "/" separators) that count as secret files. */
  extra?: readonly string[];
  /** Regular expressions for paths that never count, even if they look like a secret file. */
  allow?: readonly string[];
  home?: string;
  /** The working folder. In a shell command, a bare word that looks like a key file ("a.key" in `node -e`) counts only
   *  if it is a path or the file exists here. */
  cwd?: string;
}

/** The path with "~" and $HOME expanded and "\" turned into "/". Relative paths stay relative. */
export function normalizePath(p: string, home = homedir()): string {
  let s = String(p).trim().replace(/^["']|["']$/g, "");
  s = s.replace(/^(~|\$HOME|\$\{HOME\})(?=$|[\\/])/, home);
  return s.replace(/\\/g, "/");
}

const MAX_PATH = 4096;

/** The path with shell wildcards removed: "*", "?" and bracket sets ("[ab]"). One pass, linear. */
function stripGlob(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const c = s[i]!;
    if (c === "*" || c === "?" || c === "]") continue;
    if (c === "[") {
      const end = s.indexOf("]", i + 1);
      if (end > i) i = end;   // a set; a "[" with no "]" is dropped alone
      continue;
    }
    out += c;
  }
  return out;
}

/** Removes trailing "=" padding. A loop, not a regular expression. */
function unpad(s: string): string {
  let n = s.length;
  while (n > 0 && s[n - 1] === "=") n--;
  return s.slice(0, n);
}

const compiled = new Map<string, RegExp>();
const re = (src: string): RegExp => { let r = compiled.get(src); if (!r) { r = new RegExp(src); compiled.set(src, r); } return r; };

/** True when the path names a file that holds secrets. A shell glob (".env*", "*.env", "id_?sa") counts when the
 *  name without its wildcards is a secret file. */
export function isSecretPath(p: unknown, o: SecretPathOptions = {}): boolean {
  if (typeof p !== "string" || !p.trim()) return false;
  const s = normalizePath(p, o.home);
  if (s.length > MAX_PATH) return false;
  if (/[*?[\]]/.test(s)) {
    const plain = stripGlob(s);   // has no wildcards left, so this recurses once at most
    if (plain && isSecretPath(plain, o)) return true;
  }
  if (o.allow?.some((r) => re(r).test(s))) return false;
  if (o.extra?.some((r) => re(r).test(s))) return true;
  const name = s.split("/").filter(Boolean).pop() ?? "";
  if (NOT_SECRET_NAMES.some((r) => r.test(name))) return false;
  return SECRET_NAMES.some((r) => r.test(name)) || SECRET_DIRS.some((r) => r.test(s));
}

/** A short, safe name for a secret file, for a prompt: the last part only, cut to plain characters. */
export const secretFileLabel = (p: string): string => basename(normalizePath(p)).replace(/[^A-Za-z0-9._-]/g, "").slice(0, 60) || "a secret file";

// ---------- secret-named variables ----------

/** Environment variable names that hold secrets. PWD and OLDPWD (folders) and *_PATH/_DIR/_FILE names are not. */
const SECRET_VAR = /(SECRET|TOKEN|PASSW(OR)?D|PASSPHRASE|(^|_)PASS(_|$)|PWD$|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|CREDENTIAL|AUTH(?!OR)|_KEY$|^KEY$|_DSN$|^DSN$|DATABASE_URL|CONN(ECTION)?_?STR(ING)?|WEBHOOK|COOKIE_SECRET|SESSION_(SECRET|KEY|TOKEN))/i;
const NOT_SECRET_VAR = /^(OLD)?PWD$|_(PATH|DIR|FILE|HOME|URL_PATH|KEY_ID|KEY_NAME)$|^(PUBLIC|PRIMARY|SORT|PARTITION|FOREIGN|CACHE|IDEMPOTENCY)_KEY$|_PUBLIC_KEY$|^(SSH_AUTH_SOCK|GPG_AGENT_INFO|XAUTHORITY|TERM_SESSION_ID|.*_SESSION_TYPE|DBUS_SESSION_BUS_ADDRESS)$/i;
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

/** Longest command read in full; a longer one counts as using secrets (it cannot be checked). */
const MAX_COMMAND = 1_000_000;
const DUMP_ENV = [
  // An optional sudo or leading VAR=value assignments first: `sudo env`, `FOO=1 env`.
  /(^|[;&|(`]|\$\()\s*(?:sudo\s+|[A-Za-z_][A-Za-z0-9_]{0,60}=[^\s;&|]{0,200}\s+){0,8}(env|printenv|set|export\s+-p|declare\s+-x|declare\s+-p)\s*($|[;&|)`>])/m,
  /(^|[;&|(`]|\$\()\s*(?:sudo\s+|[A-Za-z_][A-Za-z0-9_]{0,60}=[^\s;&|]{0,200}\s+){0,8}(env|printenv)\s+\|/m,
  /\/proc\/(self|\d+|\$\$)\/environ\b/,
  /\b(Get-ChildItem|gci|dir|ls)\s+env:/i,
  /\[(System\.)?Environment\]::GetEnvironmentVariables\(/i,
  /\bos\.environ\b(?!\.get\b|\[)/,                 // Python: print(os.environ), dict(os.environ)
  /\bprocess\.env\b(?![.[])/,                       // Node: console.log(process.env)
  /\bENV\.(to_h|to_a|each|inspect)\b|\bp\s+ENV\b/,  // Ruby
  /%ENV\b/,                                         // Perl
  /\bcompgen\s+-e\b|\benv\s+-0\b/,
  /(^|[;&|(`]|\$\()\s*export\s*($|[;&|)`>])/m,       // bare export lists every exported variable
];

/** Commands that name a file without reading what is in it. */
const NAMES_ONLY = /^\s*(?:sudo\s+)?(?:ls|stat|file|test|\[|\[\[|rm|rmdir|touch|chmod|chown|mkdir|echo|printf|which|realpath|basename|dirname|git\s+(?:add|rm|check-ignore|status|mv|update-index))\b/;

/** The secret files, secret variables and environment dumps in a shell command. Splits on spaces, quotes and shell
 *  punctuation, so `cat .env`, `source ./.env.local`, `grep KEY ~/.aws/credentials` and `curl -d @.env` are all found.
 *  A command that builds a path some other way ("." + "env") is not. */
export function commandSecretUse(command: unknown, o: SecretPathOptions = {}): CommandSecretUse {
  if (typeof command !== "string") return { files: [], vars: [], dumpsEnv: false };
  if (command.length > MAX_COMMAND) return { files: [], vars: [], dumpsEnv: true };   // too long to check: assume the worst
  const text = command;
  const files = new Set<string>();
  // Each simple command on its own: one that only names a file without reading it (ls .env, echo .env >> .gitignore,
  // git rm --cached .env, chmod 600 .env) is skipped.
  // `$(...)` and backticks split too, so the command inside `echo $(cat .env)` is checked on its own.
  for (const segment of text.split(/\|\||&&|[;|&\n`()]|\$\(/)) {
    if (NAMES_ONLY.test(segment)) continue;
    // ":" too, so `git show HEAD:.env` and `scp host:.env .` are seen.
    for (const raw of segment.split(/[\s"'`<>()=,:]+/)) {
      const tok = raw.replace(/^@/, "");   // curl -d @file
      if (!tok || !isSecretPath(tok, o)) continue;
      if (!/[\\/]/.test(tok) && KEY_FILE.test(tok) && !(o.cwd && existsSync(resolve(o.cwd, tok)))) continue;   // obj.key, not a file
      files.add(tok);
    }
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

/** A value worth looking for: long enough, not a common word, a number, a folder or a web address without a password.
 *  With `strict` (a value whose name does not say it is a secret) it must also look random: 16 or more characters,
 *  three kinds of character, no spaces. */
export function isSecretValue(v: string, strict = false): boolean {
  if (v.length < MIN_VALUE || v.length > 10_000 || SKIP_VALUES.test(v)) return false;
  if (/\s/.test(v) && v.length < 24) return false;                          // names and phrases, not keys
  if (/^\d{1,11}$/.test(v)) return false;                                    // ports, counts, ids
  if (/^(\/|\.{1,2}\/|~\/|[A-Za-z]:\\)/.test(v) && !/\s/.test(v)) return false;   // a path
  if (/^[a-z][a-z0-9+.-]*:\/\/[^\s/@]*$|^[a-z][a-z0-9+.-]*:\/\/[^@\s]*$/i.test(v) && !/:\/\/[^/\s]*:[^/\s]*@/.test(v)) return false;   // a URL, no password
  const kinds = [/[a-z]/, /[A-Z]/, /[0-9]/, /[^A-Za-z0-9]/].filter((r) => r.test(v)).length;
  if (strict) return v.length >= 16 && kinds >= 3 && !/\s/.test(v);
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
  /** More folders whose top-level .env files are read (the working folder, the repository root). */
  moreDirs?: readonly string[];
  env?: NodeJS.ProcessEnv;
  paths?: SecretPathOptions;
}

/** The secret values to look for: secret-named environment variables, and every value in the project folder's
 *  top-level .env files (a file that fails isSecretPath, such as .env.example, is skipped). Unreadable files are
 *  skipped quietly. At most 300 values, longest first. */
export function loadSecretValues(o: LoadSecretsOptions = {}): SecretValue[] {
  const seen = new Map<string, string>();
  const add = (label: string, v: string | undefined, strict: boolean) => {
    if (typeof v === "string" && isSecretValue(v, strict) && !seen.has(v)) seen.set(v, label);
  };
  for (const [k, v] of Object.entries(o.env ?? process.env)) if (isSecretVarName(k)) add(k, v, false);
  const dirs = [...new Set([o.projectDir, ...(o.moreDirs ?? [])].filter((d): d is string => !!d).map((d) => isAbsolute(d) ? d : resolve(d)))];
  for (const dir of dirs) {
    if (!existsSync(dir)) continue;
    let names: string[] = [];
    try { names = readdirSync(dir).filter((n) => /^\.env(\..+)?$|^\.envrc$/i.test(n)).slice(0, 50); } catch { /* unreadable folder */ }
    for (const n of names.sort()) {
      const p = join(dir, n);
      try {
        if (!isSecretPath(p, o.paths)) continue;
        const st = lstatSync(p);
        if (!st.isFile() || st.size > MAX_ENV_FILE) continue;
        for (const [k, v] of parseEnvFile(readFileSync(p, "utf8"))) add(`${k} in ${n}`, v, !isSecretVarName(k));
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
  const hex = b.toString("hex");
  const forms = new Set([v, unpad(b64), unpad(b.toString("base64url")), encodeURIComponent(v), encodeURIComponent(v).replace(/%20/g, "+"), hex, hex.toUpperCase()]);
  // The value may start anywhere inside a longer base64 run ("token=" + value): encode it after 1 and 2 leading
  // bytes, drop the first and last block (they mix with the neighbours), and look for the stable middle.
  for (const lead of [0, 1, 2]) {
    const e = unpad(Buffer.concat([Buffer.alloc(lead), b]).toString("base64"));
    const core = e.slice(lead ? 4 : 0, -4);
    if (core.length >= 12) { forms.add(core); forms.add(core.replace(/\+/g, "-").replace(/\//g, "_")); }
  }
  return [...forms].filter((f) => f.length >= MIN_VALUE);
}

export interface SecretFinding {
  /** "the value of DB_PASSWORD in .env", "an API key". Never the value. */
  what: string[];
}

/** Most text checked for secrets; a longer input is reported as too long to check. */
export const MAX_SCAN = 4_000_000;

/** Every string in a JSON value, joined with new lines (keys too), cut to `max` characters. */
export function stringsOf(v: unknown, max = MAX_SCAN + 1): string {
  const out: string[] = [];
  let size = 0;
  const walk = (x: unknown, depth: number) => {
    if (size >= max || depth > 64) return;
    if (typeof x === "string") { out.push(x); size += x.length + 1; }
    else if (Array.isArray(x)) for (const y of x) walk(y, depth + 1);
    else if (x && typeof x === "object") for (const [k, y] of Object.entries(x)) { out.push(k); walk(y, depth + 1); }
    else if (x !== null && x !== undefined) out.push(String(x));
  };
  walk(v, 0);
  return out.join("\n").slice(0, max);
}

export interface FindOptions {
  /** Which secret shapes count: all (default), or only private keys (for text Claude read, where docs and examples
   *  are full of JWTs and user:pass@host URLs). */
  shapes?: "all" | "keys";
}

/** The secrets in a text: known values (in any of their encodings) and high-confidence secret shapes. A text longer
 *  than MAX_SCAN is reported as too long to check. One pass over the text, indexed by each form's first 8 characters. */
export function findSecrets(text: string, values: readonly SecretValue[], o: FindOptions = {}): SecretFinding {
  const what: string[] = [];
  if (text.length > MAX_SCAN) what.push("an input too long for taintwall to check");
  const s = text.slice(0, MAX_SCAN);
  const byPrefix = new Map<string, { form: string; label: string }[]>();
  for (const sv of values) for (const form of encodings(sv.value)) {
    const k = form.slice(0, MIN_VALUE);
    const list = byPrefix.get(k) ?? [];
    list.push({ form, label: sv.label });
    byPrefix.set(k, list);
  }
  const hit = new Set<string>();
  if (byPrefix.size) {
    for (let i = 0; i + MIN_VALUE <= s.length && hit.size < 5; i++) {
      const list = byPrefix.get(s.substr(i, MIN_VALUE));
      if (list) for (const c of list) if (!hit.has(c.label) && s.startsWith(c.form, i)) hit.add(c.label);
    }
  }
  for (const label of hit) what.push(`the value of ${label.replace(/[^A-Za-z0-9_. -]/g, "").slice(0, 80)}`);
  for (const shape of secretShapes(s)) if (o.shapes !== "keys" || shape === "a private key") what.push(shape);
  return { what: what.slice(0, 7) };
}
