// Reads MCP client configs (Claude Desktop, Claude Code, Cursor, VS Code) and says, for each server, whether it runs
// through taintwall-mcp. Env values, headers and anything that looks like a token are never put in the output.
import { basename, dirname, join } from "node:path";
import { redactText } from "../redact.js";

export interface McpServer {
  name: string;
  /** Where in the file: undefined for the top-level list, else e.g. `projects["/path"]` in ~/.claude.json. */
  scope?: string;
  line: number;
  kind: "stdio" | "remote";
  covered: boolean;
  /** The command line or URL, with secrets hidden. */
  display: string;
}

const REMOTE_TYPES = new Set(["http", "sse", "streamable-http", "streamablehttp", "streamable_http", "ws", "websocket"]);

/** Removes // and block comments and trailing commas (VS Code and Cursor allow them), leaving strings alone. */
export function stripJsonc(src: string): string {
  let out = "";
  let i = 0;
  while (i < src.length) {
    const c = src[i]!;
    if (c === '"') {
      let j = i + 1;
      while (j < src.length && src[j] !== '"') j += src[j] === "\\" ? 2 : 1;
      out += src.slice(i, j + 1);
      i = j + 1;
    } else if (c === "/" && src[i + 1] === "/") {
      while (i < src.length && src[i] !== "\n") { out += " "; i++; }
    } else if (c === "/" && src[i + 1] === "*") {
      out += "  "; i += 2;
      while (i < src.length && !(src[i] === "*" && src[i + 1] === "/")) { out += src[i] === "\n" ? "\n" : " "; i++; }
      out += "  "; i += 2;
    } else { out += c; i++; }
  }
  // Trailing commas: a comma followed only by space before } or ]. Strings were copied as they are, so do this on a
  // copy with strings blanked to find the commas, then drop those positions.
  const blanked = out.replace(/"(?:[^"\\]|\\.)*"/g, (m) => `"${" ".repeat(Math.max(0, m.length - 2))}"`);
  const drop = new Set<number>();
  for (const m of blanked.matchAll(/,(\s*[}\]])/g)) drop.add(m.index);
  return drop.size ? [...out].filter((_, k) => !drop.has(k)).join("") : out;
}

const SECRET_NAME = /(token|key|secret|password|passwd|pwd|auth|credential|bearer|cookie|session|pat)$/i;
const SECRET_FLAG = /^--?[\w.-]*(token|key|secret|password|passwd|pwd|auth|credential|bearer|cookie|session|pat)$/i;

function looksLikeToken(s: string): boolean {
  if (s.length < 20 || s.startsWith("-") || /[\/@\\:]/.test(s)) return false;
  if (!/^[A-Za-z0-9_\-+=.~]+$/.test(s)) return false;
  if (!/[0-9]/.test(s) || !/[A-Za-z]/.test(s)) return false;
  return new Set(s).size >= 10;
}

/** One argument, made safe to print. */
export function safeArg(arg: string, prev?: string): string {
  if (prev && SECRET_FLAG.test(prev)) return "[hidden]";
  const kv = arg.match(/^(--?[\w.-]+|[A-Za-z_][\w.-]*)=(.*)$/s);
  if (kv && SECRET_NAME.test(kv[1]!)) return `${kv[1]}=[hidden]`;
  if (looksLikeToken(arg)) return "[hidden]";
  // URLs: keep scheme, host and path; drop user info and query.
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(arg)) return safeUrl(arg);
  return redactText(arg).text;
}

export function safeUrl(raw: string): string {
  try {
    const u = new URL(raw);
    const path = u.pathname.split("/").map((seg) => (looksLikeToken(decodeURIComponent(seg)) ? "[hidden]" : seg)).join("/");
    return redactText(`${u.protocol}//${u.host}${path}${u.search ? "?[hidden]" : ""}`).text;
  } catch {
    return "[a URL that could not be read]";
  }
}

const shellName = (s: string) => basename(s.replace(/\\/g, "/")).toLowerCase().replace(/\.(cmd|exe|ps1|bat)$/, "");
const stripVersion = (s: string) => s.replace(/(?<=.)@[^/]*$/, "");

/** True when the command runs taintwall-mcp: `taintwall-mcp ...`, `npx -y taintwall-mcp`, `npx -y -p taintwall
 *  taintwall-mcp`, `pnpm dlx` / `bunx` / `yarn dlx` the same, `cmd /c npx ...` on Windows, or `node .../taintwall/dist/mcp/bin.js`. */
export function runsTaintwallMcp(command: string, args: readonly string[]): boolean {
  const toks = [command, ...args].map(String);
  let i = 0;
  while (i < toks.length) {
    const t = stripVersion(shellName(toks[i]!));
    if (t === "taintwall-mcp") return true;
    if (t === "npx" || t === "bunx" || t === "pnpx") {
      i++;
      while (i < toks.length && toks[i]!.startsWith("-")) {
        const f = toks[i]!;
        i += f === "-p" || f === "--package" ? 2 : 1;
      }
      continue;
    }
    if ((t === "pnpm" || t === "yarn" || t === "bun" || t === "npm") && /^(dlx|x|exec)$/.test(toks[i + 1] ?? "")) {
      i += 2;
      while (i < toks.length && toks[i]!.startsWith("-")) {
        const f = toks[i]!;
        i += f === "-p" || f === "--package" ? 2 : 1;
      }
      if (toks[i] === "--") i++;
      continue;
    }
    if (t === "cmd" && /^\/c$/i.test(toks[i + 1] ?? "")) { i += 2; continue; }
    if (t === "node") {
      const next = toks[i + 1] ?? "";
      return /taintwall[\\/]dist[\\/]mcp[\\/]bin\.js$/.test(next);
    }
    return false;
  }
  return false;
}

function lineOf(text: string, index: number): number {
  let line = 1;
  for (let k = 0; k < index && k < text.length; k++) if (text.charCodeAt(k) === 10) line++;
  return line;
}

const escapeRe = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

function findLine(raw: string, from: number, name: string): number {
  const re = new RegExp(`"${escapeRe(JSON.stringify(name).slice(1, -1))}"\\s*:\\s*\\{`, "g");
  re.lastIndex = Math.max(0, from);
  const m = re.exec(raw) ?? (() => { re.lastIndex = 0; return re.exec(raw); })();
  return m ? lineOf(raw, m.index) : 1;
}

function readServers(map: unknown, raw: string, anchor: number, scope: string | undefined, out: McpServer[]): void {
  if (!map || typeof map !== "object" || Array.isArray(map)) return;
  for (const [name, v] of Object.entries(map as Record<string, unknown>)) {
    if (!v || typeof v !== "object" || Array.isArray(v)) continue;
    const s = v as Record<string, unknown>;
    if (s.disabled === true) continue;
    const type = typeof s.type === "string" ? s.type.toLowerCase() : "";
    const line = findLine(raw, anchor, name);
    const base = { name, line, ...(scope ? { scope } : {}) };
    if (typeof s.url === "string" || typeof s.serverUrl === "string" || REMOTE_TYPES.has(type)) {
      const url = typeof s.url === "string" ? s.url : typeof s.serverUrl === "string" ? s.serverUrl : "";
      out.push({ ...base, kind: "remote", covered: false, display: url ? safeUrl(url) : `(${type} server)` });
      continue;
    }
    if (typeof s.command !== "string" || !s.command) continue;
    const args = Array.isArray(s.args) ? s.args.filter((a): a is string => typeof a === "string") : [];
    const parts = [s.command, ...args].map((a, k, all) => safeArg(a, k > 0 ? all[k - 1] : undefined));
    let display = parts.join(" ");
    if (display.length > 160) display = `${display.slice(0, 157)}...`;
    out.push({ ...base, kind: "stdio", covered: runsTaintwallMcp(s.command, args), display });
  }
}

/** File names that hold MCP server lists, relative to a project. */
export function isMcpConfigPath(relPosix: string): boolean {
  const b = basename(relPosix);
  const parent = basename(dirname(relPosix));
  if (b === ".mcp.json" || b === "claude_desktop_config.json") return true;
  if (b === "mcp.json" && (parent === ".cursor" || parent === ".vscode")) return true;
  if ((b === "settings.json" || b === "settings.local.json") && parent === ".claude") return true;
  return false;
}

/** The servers in one config file. Throws when the file is not valid JSON. */
export function parseMcpConfig(raw: string, pathHint: string): McpServer[] {
  const json = JSON.parse(stripJsonc(raw)) as Record<string, unknown>;
  const out: McpServer[] = [];
  if (!json || typeof json !== "object") return out;
  const anchorOf = (key: string) => { const k = raw.indexOf(`"${key}"`); return k < 0 ? 0 : k; };
  readServers(json.mcpServers, raw, anchorOf("mcpServers"), undefined, out);
  const p = pathHint.replace(/\\/g, "/");
  if (/(^|\/)mcp\.json$/.test(p) && !p.endsWith(".mcp.json")) readServers(json.servers, raw, anchorOf("servers"), undefined, out);
  // ~/.claude.json: servers per project too.
  if (json.projects && typeof json.projects === "object") {
    for (const [proj, v] of Object.entries(json.projects as Record<string, unknown>)) {
      if (!v || typeof v !== "object") continue;
      const projAt = raw.indexOf(JSON.stringify(proj));
      readServers((v as Record<string, unknown>).mcpServers, raw, projAt < 0 ? 0 : projAt, `projects[${JSON.stringify(redactText(proj).text)}]`, out);
    }
  }
  return out;
}

/** Default places of user-level MCP configs, for --user-configs. */
export function userConfigPaths(home: string, appData?: string): string[] {
  const win = appData ?? join(home, "AppData", "Roaming");
  return [
    join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"),
    join(win, "Claude", "claude_desktop_config.json"),
    join(home, ".config", "Claude", "claude_desktop_config.json"),
    join(home, ".claude.json"),
    join(home, ".claude", "settings.json"),
    join(home, ".cursor", "mcp.json"),
    join(home, "Library", "Application Support", "Code", "User", "mcp.json"),
    join(win, "Code", "User", "mcp.json"),
    join(home, ".config", "Code", "User", "mcp.json"),
  ];
}
