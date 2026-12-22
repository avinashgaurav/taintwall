// Path rules: stop an agent from touching files it must not change, such as the tests it is graded against, CI
// config or secrets. Paths are resolved against a root folder first, so "../" tricks and absolute paths outside the
// root are refused before any rule is checked.
import { posix } from "node:path";

export interface PathRules {
  /** The folder paths are relative to. Default: the process's working directory. */
  root?: string;
  /** If set, only paths matching one of these globs are allowed. */
  allow?: string[];
  /** Paths matching any of these globs are refused, even if allowed. Checked first. */
  deny?: string[];
  /** Tools these rules apply to (by name). Default: every tool with pathArgs in the policy. */
  tools?: string[];
  /** Match without regard to case (".ENV" matches "**\/.env"). Default: true on macOS and Windows, whose file systems
   *  usually ignore case. */
  caseInsensitive?: boolean;
}

/** Longest path checked; anything longer is refused (and keeps the matcher fast). */
export const MAX_PATH_LEN = 4096;

const cache = new Map<string, RegExp>();

/** Turns a glob into a RegExp. `**` matches across folders, `*` within one, `?` one character. */
export function globToRegExp(glob: string, caseInsensitive = false): RegExp {
  const key = `${caseInsensitive ? "i" : "s"}:${glob}`;
  const hit = cache.get(key);
  if (hit) return hit;
  // "**/**/" means the same as "**/": collapse repeats so the pattern cannot backtrack on them.
  glob = glob.replace(/(?:\*\*\/){2,}/g, "**/").replace(/\*{3,}/g, "**");
  if ((glob.match(/\*+/g) ?? []).length > 6) throw new Error(`taintwall: the glob ${JSON.stringify(glob)} has more than six wildcards; split it into simpler rules`);
  if ((glob.match(/\*\*/g) ?? []).length > 3) throw new Error(`taintwall: the glob ${JSON.stringify(glob)} has more than three "**"; split it into simpler rules`);
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    const c = glob[i]!;
    if (c === "*") {
      if (glob[i + 1] === "*") {
        const slashAfter = glob[i + 2] === "/";
        re += slashAfter ? "(?:.*/)?" : ".*";
        i += slashAfter ? 2 : 1;
      } else re += "[^/]*";
    } else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  const out = new RegExp(`^${re}$`, caseInsensitive ? "i" : "");
  if (cache.size > 500) cache.clear();
  cache.set(key, out);
  return out;
}

const toPosix = (p: string) => p.replace(/\\/g, "/");

/** The path relative to root, or null if it escapes root. */
export function relativeInside(path: string, root: string): string | null {
  const r = posix.resolve("/", toPosix(root));
  const p = toPosix(String(path ?? ""));
  if (!p || p.includes("\0")) return null;
  const abs = p.startsWith("/") || /^[A-Za-z]:\//.test(p) ? posix.resolve(p.replace(/^[A-Za-z]:/, "")) : posix.resolve(r, p);
  if (abs !== r && !abs.startsWith(r.endsWith("/") ? r : `${r}/`)) return null;
  return abs === r ? "." : abs.slice(r.length + (r.endsWith("/") ? 0 : 1));
}

/** Null when allowed, or a plain reason. */
export function checkPath(path: string, rules: PathRules): string | null {
  const root = rules.root ?? process.cwd();
  const raw = String(path ?? "");
  if (raw.length > MAX_PATH_LEN) return "the path is too long";
  // Home and variable expansion is done by shells and some tools, not by this check: refuse rather than guess.
  if (raw.startsWith("~") || raw.includes("$") || /^file:/i.test(raw)) return `the path ${JSON.stringify(raw.slice(0, 200))} uses ~, $ or file:, which is not allowed`;
  const rel = relativeInside(raw, root);
  if (rel === null) return `the path ${JSON.stringify(raw.slice(0, 200))} is outside the allowed folder`;
  const ci = rules.caseInsensitive ?? (process.platform === "darwin" || process.platform === "win32");
  const matches = (globs: string[] | undefined) => (globs ?? []).some((g) => globToRegExp(g, ci).test(rel));
  if (matches(rules.deny)) return `the path ${rel} is protected`;
  if (rules.allow && !matches(rules.allow)) return `the path ${rel} is not in the allowed list`;
  return null;
}
