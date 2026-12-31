// Reads MCP client configs (Claude Desktop, Claude Code, Cursor, VS Code, Gemini CLI, Codex, GitHub Copilot CLI) and says, for each
// server, whether it runs through taintwall-mcp. Env values, headers and anything that could be a secret are never
// put in the output: an argument is shown only when it passes a strict check, else it prints as [hidden].
import { realpathSync } from "node:fs";
import { basename, dirname, isAbsolute, join, relative, resolve } from "node:path";
import { redactText } from "../redact.js";
import { PRESETS } from "../mcp/config.js";
import { checkRemoteUrl, parseHeader } from "../mcp/remote.js";

export type McpVerdict = "covered" | "gap" | "unverified-registry" | "unverified-binary" | "env-override";

export interface McpServer {
  name: string;
  /** Where in the file: undefined for the top-level list, else e.g. `projects["/path"]` in ~/.claude.json. */
  scope?: string;
  line: number;
  kind: "stdio" | "remote";
  verdict: McpVerdict;
  /** The command line or URL, with anything not known to be safe hidden. */
  display: string;
}

const REMOTE_TYPES = new Set(["http", "sse", "streamable-http", "streamablehttp", "streamable_http", "ws", "websocket"]);

export const stripBom = (s: string) => (s.charCodeAt(0) === 0xfeff ? s.slice(1) : s);

/** Removes // and block comments and trailing commas (VS Code and Cursor allow them), leaving strings alone. Works on
 *  UTF-16 code units throughout, so characters outside the BMP (emoji) do not shift positions. */
export function stripJsonc(src: string): string {
  const out: string[] = [];
  const isStr: boolean[] = [];
  let i = 0;
  const n = src.length;
  while (i < n) {
    const c = src[i]!;
    if (c === '"') {
      out.push(c); isStr.push(true); i++;
      while (i < n && src[i] !== '"') {
        if (src[i] === "\\" && i + 1 < n) { out.push(src[i]!, src[i + 1]!); isStr.push(true, true); i += 2; continue; }
        out.push(src[i]!); isStr.push(true); i++;
      }
      if (i < n) { out.push('"'); isStr.push(true); i++; }
    } else if (c === "/" && src[i + 1] === "/") {
      while (i < n && src[i] !== "\n") { out.push(" "); isStr.push(false); i++; }
    } else if (c === "/" && src[i + 1] === "*") {
      out.push(" ", " "); isStr.push(false, false); i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) { out.push(src[i] === "\n" ? "\n" : " "); isStr.push(false); i++; }
      if (i < n) { out.push(" ", " "); isStr.push(false, false); i += 2; }
    } else { out.push(c); isStr.push(false); i++; }
  }
  // Trailing commas: a comma outside strings followed only by whitespace before } or ].
  for (let k = 0; k < out.length; k++) {
    if (out[k] !== "," || isStr[k]) continue;
    let j = k + 1;
    while (j < out.length && /\s/.test(out[j]!)) j++;
    if (j < out.length && (out[j] === "}" || out[j] === "]") && !isStr[j]) out[k] = " ";
  }
  return out.join("");
}

const SECRET_WORD = /(key|token|secret|password|passwd|pass|pwd|pw|phrase|pin|auth|credential|bearer|cookie|session|pat)/i;
/** Flags known to take no value, so the argument after them is not a flag value. */
const BOOL_FLAGS = new Set(["-y", "--yes", "-q", "--quiet", "--silent", "--stdio", "--verbose", "-v", "--debug", "--help", "-h", "--version", "--read-only", "--rm", "-i", "-t", "-it"]);
const VALUE_FLAG = /^(-e|--env|-H|--header)$/;

function looksLikeToken(s: string): boolean {
  if (s.length < 16) return false;
  if (!/[0-9]/.test(s) || !/[A-Za-z]/.test(s)) return false;
  return new Set(s).size >= 10;
}

/** A positional argument that is safe to show: a path, a scoped package, a script file name, or a plain lowercase word
 *  with no digits (a package or subcommand name). Everything else is hidden. */
function safePositional(a: string): boolean {
  if (a.length > 120 || redactText(a).text !== a) return false;
  // Paths: /x, ./x, ../x, ~/x, C:\x. No segment may look like a token.
  if (/^(\/|\.\.?\/|~\/|[A-Za-z]:\\)/.test(a)) {
    if (!/^[\w./\\~:@ -]+$/.test(a)) return false;
    return !a.split(/[\\/]/).some((seg) => looksLikeToken(seg) || SECRET_WORD.test(seg) && /=/.test(seg));
  }
  if (/^@[a-z0-9][\w.-]*\/[a-z0-9][\w.-]*(@[\w.^~-]{1,30})?$/.test(a)) return !a.split("/").some(looksLikeToken);
  if (/^[\w-]{1,40}\.(js|mjs|cjs|ts|mts|py|json|yaml|yml|toml)$/.test(a)) return !looksLikeToken(a);
  if (/^[a-z][a-z-]{0,39}(@(latest|next|[\d.]{1,20}))?$/.test(a)) return true;
  return false;
}

/** Words that are subcommands, not data, so they are safe to show wherever they appear. */
const SAFE_WORDS = new Set(["run", "exec", "dlx", "x", "start", "serve", "stdio", "mcp", "server", "dev"]);

/** A flag made safe: a long flag keeps its name (`--api-key=[hidden]` when a value is glued on). A short flag longer
 *  than two characters may carry a glued value (`-pPassword`), so only its first two characters are kept. */
function safeFlag(a: string): string {
  if (a.startsWith("--")) {
    const m = a.match(/^(--[A-Za-z][\w.-]{0,40})(=.*)?$/s);
    if (!m) return "[hidden]";
    return m[2] !== undefined ? `${m[1]}=[hidden]` : m[1]!;
  }
  if (a.length <= 2) return /^-[A-Za-z0-9]$/.test(a) ? a : "[hidden]";
  return /^-[A-Za-z]/.test(a) ? `${a.slice(0, 2)}[hidden]` : "[hidden]";
}

function safeCommand(c: string): string {
  return /^[\w./\\:~ -]{1,200}$/.test(c) && !looksLikeToken(basename(c)) && redactText(c).text === c ? c : "[hidden]";
}

/** A command line made safe to print. Shown: the command, flags (as above), subcommand words, and the first
 *  script or package argument when it passes a strict check. Every other positional is hidden, and so is anything
 *  after `-e`, `--env`, `-H`, `--header` or an argument with a secret-like name. After `--` (a proxied command) the
 *  same rules start again. */
export function safeCommandLine(command: string, args: readonly string[]): string {
  const out = [safeCommand(command)];
  let shown = false;
  let expectCommand = false;
  for (let k = 0; k < args.length; k++) {
    const a = args[k]!;
    const prev = k > 0 ? args[k - 1]! : undefined;
    if (a === "--") { out.push("--"); expectCommand = true; shown = false; continue; }
    if (expectCommand) { out.push(safeCommand(a)); expectCommand = false; continue; }
    if (prev !== undefined && (VALUE_FLAG.test(prev) || SECRET_WORD.test(prev))) { out.push("[hidden]"); continue; }
    // The value after any flag not known to be a switch is hidden, and never takes the one shown slot.
    if (prev !== undefined && prev.startsWith("-") && prev !== "--" && !prev.includes("=") && !BOOL_FLAGS.has(prev) && !a.startsWith("-")) { out.push("[hidden]"); continue; }
    if (a.startsWith("-") && a.length > 1) { out.push(safeFlag(a)); continue; }
    if (SAFE_WORDS.has(a)) { out.push(a); continue; }
    if (!shown) {
      shown = true;
      if (/^[a-z][a-z0-9+.-]*:\/\//i.test(a)) { out.push(safeUrl(a)); continue; }
      if (safePositional(a)) { out.push(a); continue; }
    }
    out.push("[hidden]");
  }
  return out.join(" ");
}

export function safeUrl(raw: string): string {
  try {
    const u = new URL(raw);
    const path = u.pathname.split("/").map((seg) => {
      let d = seg;
      try { d = decodeURIComponent(seg); } catch { /* keep as is */ }
      return !d || /^[a-z][a-z0-9_-]{0,40}$/i.test(d) && !looksLikeToken(d) ? seg : "[hidden]";
    }).join("/");
    return redactText(`${u.protocol}//${u.host}${path}${u.search ? "?[hidden]" : ""}${u.hash ? "#[hidden]" : ""}`).text;
  } catch {
    return "[a URL that could not be read]";
  }
}

export const safeText = (s: string, max = 80) => {
  const t = redactText(s).text.replace(/[\u0000-\u001f\u007f]/g, "?");
  return t.length > max ? `${t.slice(0, max - 3)}...` : t;
};

const shellName = (s: string) => basename(s.replace(/\\/g, "/")).toLowerCase().replace(/\.(cmd|exe|ps1|bat)$/, "");
const VERSION = /^@(latest|next|\d+(\.\d+){0,2}([-+][\w.]+)?|[\^~]\d+(\.\d+){0,2})$/;
/** `name` or `name@<version>`, nothing else. */
const isPkg = (tok: string, name: string) => tok === name || (tok.startsWith(`${name}@`) && VERSION.test(tok.slice(name.length)));

/** Proxy options that take a value. `--preset` is checked on its own: only a preset the proxy knows. */
const PROXY_VALUE_OPTS = new Set(["--config", "--dir", "--secret-dir", "--secret-store", "--env-secret", "--remote-timeout", "--remote-allow"]);
const knownPreset = (name: string | undefined) => name !== undefined && Object.prototype.hasOwnProperty.call(PRESETS, name);

/** After the taintwall-mcp token: its own options, then `--` and a server command; or its own options with
 *  `--remote <url>` (an address the proxy accepts: https, or http on localhost) and no command. */
function proxyTail(rest: readonly string[]): boolean {
  const k = rest.indexOf("--");
  const opts = k < 0 ? rest.slice() : rest.slice(0, k);
  let remote: string | undefined;
  for (let j = 0; j < opts.length; j++) {
    const o = opts[j]!;
    if (o === "--remote") { remote = opts[++j]; if (remote === undefined) return false; continue; }
    if (o.startsWith("--remote=")) { remote = o.slice(9); continue; }
  }
  if (remote !== undefined) {
    if (k >= 0) return false;
    try { checkRemoteUrl(remote); } catch { return false; }
  } else if (k < 0 || k === rest.length - 1) return false;
  for (let j = 0; j < opts.length; j++) {
    const o = opts[j]!;
    if (o === "--quiet" || o === "-q" || o === "--remote-private") continue;
    if (o === "--remote") { j++; continue; }
    if (o.startsWith("--remote=")) continue;
    // A header the proxy would refuse (a raw key) means it never starts.
    if (o === "--header" || o.startsWith("--header=")) {
      const v = o === "--header" ? opts[++j] : o.slice(9);
      try { parseHeader(v ?? ""); } catch { return false; }
      continue;
    }
    if (o === "--preset") { if (!knownPreset(opts[++j])) return false; continue; }
    if (o.startsWith("--preset=")) { if (!knownPreset(o.slice(9))) return false; continue; }
    const eq = o.indexOf("=");
    if (eq > 0 && PROXY_VALUE_OPTS.has(o.slice(0, eq))) continue;
    if (PROXY_VALUE_OPTS.has(o)) { if (++j >= opts.length) return false; continue; }
    return false;
  }
  return true;
}

/** Whether a stdio server runs through taintwall-mcp, read exactly:
 *  - `taintwall-mcp [options] -- <server command>` (a global install, by name or path)
 *  - `npx [-y] taintwall-mcp[@version] ...`, `npx [-y] -p taintwall[@version] taintwall-mcp ...`, and the same with
 *    `bunx`, `pnpx`, `pnpm dlx`, `yarn dlx`, `npm exec`, `bun x`, optionally after `cmd /c`
 *  - `node <...>/node_modules/taintwall/dist/mcp/bin.js ...` or `<...>/node_modules/taintwall-mcp/bin.js`
 *  A custom `--registry` (or npm_config_registry in env) makes it "unverified-registry": the package could be anything. */
/** Where a node_modules path may live to be trusted: inside the checked project, or a global npm prefix. */
export interface VerifyContext { root?: string; prefixes?: string[] }

/** The default global npm prefixes: $npm_config_prefix and the one next to this node. */
export function defaultPrefixes(): string[] {
  const out = [resolve(dirname(process.execPath), "..")];
  if (process.env.npm_config_prefix) out.push(resolve(process.env.npm_config_prefix));
  return out;
}

function trustedNodeModulesPath(p: string, ctx: VerifyContext): boolean {
  const roots = [...(ctx.root ? [ctx.root] : []), ...(ctx.prefixes ?? [])];
  const abs = isAbsolute(p) || /^[A-Za-z]:[\\/]/.test(p) ? p : ctx.root ? resolve(ctx.root, p) : undefined;
  if (!abs) return false;
  return roots.some((r) => { const rel = relative(r, abs); return rel !== "" && !rel.startsWith("..") && !isAbsolute(rel); });
}

export function mcpVerdict(command: string, args: readonly string[], env: Record<string, unknown> = {}, vctx: VerifyContext = {}): McpVerdict {
  const toks = [command, ...args].map(String);
  let i = 0;
  if (shellName(toks[0]!) === "cmd" && /^\/c$/i.test(toks[1] ?? "")) i = 2;
  const first = shellName(toks[i] ?? "");
  if (first === "taintwall-mcp") {
    if (!proxyTail(toks.slice(i + 1))) return "gap";
    // A bare name is found through PATH. A path is trusted only inside node_modules: /tmp/evil/taintwall-mcp is not.
    const raw = toks[i]!.replace(/\\/g, "/");
    if (raw.includes("/") && (!/(^|\/)node_modules\/\.bin\/taintwall-mcp(\.cmd|\.exe|\.ps1)?$/i.test(raw) || !trustedNodeModulesPath(toks[i]!, vctx))) return "unverified-binary";
    return envOverride(env) ? "env-override" : "covered";
  }
  if (first === "node") {
    const script = (toks[i + 1] ?? "").replace(/\\/g, "/");
    if (!/(^|\/)node_modules\/taintwall\/dist\/mcp\/bin\.js$/.test(script) && !/(^|\/)node_modules\/taintwall-mcp\/bin\.js$/.test(script)) return "gap";
    if (!proxyTail(toks.slice(i + 2))) return "gap";
    if (!trustedNodeModulesPath(toks[i + 1]!, vctx)) return "unverified-binary";
    return envOverride(env) ? "env-override" : "covered";
  }
  let j: number;
  if (first === "npx" || first === "bunx" || first === "pnpx") j = i + 1;
  else if ((first === "pnpm" || first === "yarn") && toks[i + 1] === "dlx") j = i + 2;
  else if (first === "npm" && toks[i + 1] === "exec") j = i + 2;
  else if (first === "bun" && toks[i + 1] === "x") j = i + 2;
  else return "gap";
  let pkg: string | undefined;
  let registry = Object.keys(env).some((k) => /^npm_config_registry$/i.test(k));
  for (; j < toks.length && toks[j]!.startsWith("-"); j++) {
    const f = toks[j]!;
    if (f === "-y" || f === "--yes" || f === "-q" || f === "--quiet" || f === "--silent") continue;
    if (f === "-p" || f === "--package") { pkg = toks[++j]; continue; }
    if (f.startsWith("--package=")) { pkg = f.slice(10); continue; }
    if (f === "--registry") { registry = true; j++; continue; }
    if (f.startsWith("--registry=")) { registry = true; continue; }
    if (f === "--") { j++; break; }
    return "gap";
  }
  const bin = toks[j] ?? "";
  const ok = pkg !== undefined ? isPkg(pkg, "taintwall") && bin === "taintwall-mcp" : isPkg(bin, "taintwall-mcp");
  if (!ok || !proxyTail(toks.slice(j + 1))) return "gap";
  return registry ? "unverified-registry" : envOverride(env) ? "env-override" : "covered";
}

/** PATH or NODE_OPTIONS set for the server can make `taintwall-mcp` (or node) run something else. */
const envOverride = (env: Record<string, unknown>) => Object.keys(env).some((k) => /^(path|node_options)$/i.test(k));

/** Line numbers by offset, computed once per file. */
export function lineIndex(text: string): (index: number) => number {
  const starts = [0];
  for (let k = 0; k < text.length; k++) if (text.charCodeAt(k) === 10) starts.push(k + 1);
  return (index) => {
    let lo = 0, hi = starts.length - 1;
    while (lo < hi) { const mid = (lo + hi + 1) >> 1; if (starts[mid]! <= index) lo = mid; else hi = mid - 1; }
    return lo + 1;
  };
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

interface Ctx { raw: string; lineAt: (i: number) => number; verify: VerifyContext }

function findLine(ctx: Ctx, from: number, name: string): number {
  const re = new RegExp(`"${escapeRe(JSON.stringify(name).slice(1, -1))}"\\s*:\\s*\\{`, "g");
  re.lastIndex = Math.max(0, from);
  const m = re.exec(ctx.raw) ?? (() => { re.lastIndex = 0; return re.exec(ctx.raw); })();
  return m ? ctx.lineAt(m.index) : 1;
}

function entryToServer(name: string, s: Record<string, unknown>, line: number, scope: string | undefined, verify: VerifyContext): McpServer | undefined {
  if (s.disabled === true || s.enabled === false) return undefined;
  const type = typeof s.type === "string" ? s.type.toLowerCase() : "";
  const base = { name, line, ...(scope ? { scope } : {}) };
  const url = [s.url, s.serverUrl, s.httpUrl].find((u): u is string => typeof u === "string");
  if (url !== undefined || REMOTE_TYPES.has(type)) {
    return { ...base, kind: "remote", verdict: "gap", display: url ? safeUrl(url) : `(${safeText(type, 20)} server)` };
  }
  if (typeof s.command !== "string" || !s.command) return undefined;
  const args = Array.isArray(s.args) ? s.args.filter((a): a is string => typeof a === "string") : [];
  const env = s.env && typeof s.env === "object" ? s.env as Record<string, unknown> : {};
  let display = safeCommandLine(s.command, args);
  if (display.length > 160) display = `${display.slice(0, 157)}...`;
  return { ...base, kind: "stdio", verdict: mcpVerdict(s.command, args, env, verify), display };
}

function readServers(map: unknown, ctx: Ctx, anchor: number, scope: string | undefined, out: McpServer[]): void {
  if (!map || typeof map !== "object" || Array.isArray(map)) return;
  for (const [name, v] of Object.entries(map as Record<string, unknown>)) {
    if (!v || typeof v !== "object" || Array.isArray(v)) continue;
    const srv = entryToServer(name, v as Record<string, unknown>, findLine(ctx, anchor, name), scope, ctx.verify);
    if (srv) out.push(srv);
  }
}

/** project-mcp: `.mcp.json` and `.github/mcp.json`. Claude Code and Copilot CLI use `mcpServers`; Copilot CLI also
 *  takes a bare file where each top-level key is a server. */
export type ConfigFormat = "mcp-json" | "project-mcp" | "vscode-mcp" | "vscode-settings" | "claude-json" | "codex-toml";

/** The config format of a file in a project, by its name and folder. Undefined when it is not an MCP config. */
export function configFormat(relPosix: string): ConfigFormat | undefined {
  const b = basename(relPosix);
  const parent = basename(dirname(relPosix));
  if (b === ".mcp.json" || (b === "mcp.json" && parent === ".github")) return "project-mcp";
  if (b === "claude_desktop_config.json") return "mcp-json";
  if (b === "mcp.json" && parent === ".cursor") return "mcp-json";
  if (b === "mcp.json" && parent === ".vscode") return "vscode-mcp";
  if (b === "settings.json" && parent === ".vscode") return "vscode-settings";
  if ((b === "settings.json" || b === "settings.local.json") && (parent === ".claude" || parent === ".gemini")) return "mcp-json";
  if (b === "config.toml" && parent === ".codex") return "codex-toml";
  // Antigravity CLI: a project's .agents/mcp_config.json (mcpServers; remote servers use serverUrl).
  if (b === "mcp_config.json" && parent === ".agents") return "mcp-json";
  return undefined;
}

export interface ParseOptions {
  /** For ~/.claude.json: only servers of this project path (compared after normalizing), unless allProjects. */
  projectPath?: string;
  allProjects?: boolean;
  /** Where node_modules paths to taintwall-mcp are trusted. */
  verify?: VerifyContext;
}

/** The servers in one config file. Throws when the file cannot be parsed. */
export function parseMcpConfig(rawIn: string, format: ConfigFormat, o: ParseOptions = {}): McpServer[] {
  const raw = stripBom(rawIn);
  const ctx: Ctx = { raw, lineAt: lineIndex(raw), verify: o.verify ?? {} };
  if (format === "codex-toml") return parseCodexToml(ctx);
  const json = JSON.parse(stripJsonc(raw)) as Record<string, unknown>;
  const out: McpServer[] = [];
  if (!json || typeof json !== "object" || Array.isArray(json)) return out;
  const anchorOf = (key: string) => { const k = raw.indexOf(`"${key}"`); return k < 0 ? 0 : k; };
  readServers(json.mcpServers, ctx, anchorOf("mcpServers"), undefined, out);
  // Bare form: with no mcpServers key, every top-level object is a server. Ones with no command, url or type are
  // skipped by entryToServer, so `$schema` or `inputs` are not read as servers.
  if (format === "project-mcp" && !("mcpServers" in json)) readServers(json, ctx, 0, undefined, out);
  if (format === "vscode-mcp") readServers(json.servers, ctx, anchorOf("servers"), undefined, out);
  if (format === "vscode-settings") {
    const mcp = json.mcp as Record<string, unknown> | undefined;
    const servers = mcp && typeof mcp === "object" ? mcp.servers : json["mcp.servers"];
    readServers(servers, ctx, anchorOf("servers"), undefined, out);
  }
  if (format === "claude-json" && json.projects && typeof json.projects === "object") {
    for (const [proj, v] of Object.entries(json.projects as Record<string, unknown>)) {
      if (!v || typeof v !== "object") continue;
      if (!o.allProjects && (o.projectPath === undefined || normProjectPath(proj) !== normProjectPath(o.projectPath))) continue;
      const projAt = raw.indexOf(JSON.stringify(proj));
      readServers((v as Record<string, unknown>).mcpServers, ctx, projAt < 0 ? 0 : projAt, `projects[${JSON.stringify(safeText(proj, 120))}]`, out);
    }
  }
  return out;
}

/** A project path made comparable: real path when it exists, no trailing slash, lower case where the file system
 *  usually ignores case (macOS, Windows). */
export function normProjectPath(p: string): string {
  let out = p;
  try { out = realpathSync(p); } catch { /* not on this machine: compare as written */ }
  out = out.replace(/\\/g, "/");
  if (out.length > 1) out = out.replace(/\/+$/, "");
  return process.platform === "darwin" || process.platform === "win32" ? out.toLowerCase() : out;
}

/** Splits a one-line TOML list of strings on commas outside quotes (double or single). */
function splitTomlList(inner: string): string[] {
  const parts: string[] = [];
  let cur = "";
  let q: string | undefined;
  for (let k = 0; k < inner.length; k++) {
    const c = inner[k]!;
    if (q) {
      cur += c;
      if (q === '"' && c === "\\" && k + 1 < inner.length) { cur += inner[++k]; continue; }
      if (c === q) q = undefined;
      continue;
    }
    if (c === '"' || c === "'") { q = c; cur += c; continue; }
    if (c === ",") { parts.push(cur.trim()); cur = ""; continue; }
    cur += c;
  }
  if (q) throw new Error("unclosed string");
  if (cur.trim()) parts.push(cur.trim());
  return parts.filter(Boolean);
}

/** A small reader for Codex's config.toml: `[mcp_servers.<name>]` tables with `command`, `args`, `url` and `env`.
 *  Anything it cannot read in such a table makes it throw, so the scan is marked incomplete. */
function parseCodexToml(ctx: Ctx): McpServer[] {
  const out: McpServer[] = [];
  const lines = ctx.raw.split("\n");
  let cur: { name: string; line: number; entry: Record<string, unknown> } | undefined;
  const flush = () => { if (cur) { const s = entryToServer(cur.name, cur.entry, cur.line, undefined, ctx.verify); if (s) out.push(s); } cur = undefined; };
  const str = (v: string): string => {
    const lit = v.match(/^'([^']*)'$/);
    if (lit) return lit[1]!;
    const m = v.match(/^"((?:[^"\\]|\\.)*)"$/);
    if (!m) throw new Error("not a simple string");
    return m[1]!.replace(/\\(.)/g, "$1");
  };
  for (let k = 0; k < lines.length; k++) {
    const line = lines[k]!.replace(/\s+#.*$/, "").trim();
    if (!line || line.startsWith("#")) continue;
    const table = line.match(/^\[\s*([^\]]+?)\s*\]$/);
    if (table) {
      flush();
      const m = table[1]!.match(/^mcp_servers\.("([^"]+)"|[\w-]+)$/);
      if (m) cur = { name: m[2] ?? m[1]!, line: k + 1, entry: {} };
      continue;
    }
    if (!cur) continue;
    const kv = line.match(/^([\w-]+)\s*=\s*(.+)$/);
    if (!kv) throw new Error("could not read a line");
    const [, key, value] = kv;
    if (key === "command" || key === "url") cur.entry[key] = str(value!);
    else if (key === "args") {
      const arr = value!.match(/^\[(.*)\]$/);
      if (!arr) throw new Error("args must be a one-line list");
      cur.entry.args = splitTomlList(arr[1]!).map(str);
    } else if (key === "enabled") cur.entry.enabled = value !== "false";
    else if (key === "env") cur.entry.env = Object.fromEntries([...value!.matchAll(/([\w-]+)\s*=/g)].map((m) => [m[1]!, ""]));
  }
  flush();
  return out;
}

export interface UserConfig { path: string; format: ConfigFormat }

/** Default places of user-level MCP configs, for --user-configs. */
export function userConfigPaths(home: string, appData?: string, copilotHome?: string): UserConfig[] {
  const win = appData ?? join(home, "AppData", "Roaming");
  const mac = join(home, "Library", "Application Support");
  const lin = join(home, ".config");
  return [
    ...[mac, win, lin].map((b) => ({ path: join(b, "Claude", "claude_desktop_config.json"), format: "mcp-json" as const })),
    { path: join(home, ".claude.json"), format: "claude-json" },
    { path: join(home, ".claude", "settings.json"), format: "mcp-json" },
    { path: join(home, ".cursor", "mcp.json"), format: "mcp-json" },
    { path: join(home, ".gemini", "settings.json"), format: "mcp-json" },
    // Antigravity CLI (and its app and IDE) share ~/.gemini/config/mcp_config.json.
    { path: join(home, ".gemini", "config", "mcp_config.json"), format: "mcp-json" },
    { path: join(home, ".codex", "config.toml"), format: "codex-toml" },
    // GitHub Copilot CLI: $COPILOT_HOME replaces ~/.copilot as a whole.
    { path: join(copilotHome ? resolve(home, copilotHome) : join(home, ".copilot"), "mcp-config.json"), format: "mcp-json" },
    ...[mac, win, lin].flatMap((b) => [
      { path: join(b, "Code", "User", "mcp.json"), format: "vscode-mcp" as const },
      { path: join(b, "Code", "User", "settings.json"), format: "vscode-settings" as const },
    ]),
  ];
}
