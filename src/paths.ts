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
}

/** Turns a glob into a RegExp. `**` matches across folders, `*` within one, `?` one character. */
export function globToRegExp(glob: string): RegExp {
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
  return new RegExp(`^${re}$`);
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
  const rel = relativeInside(path, root);
  if (rel === null) return `the path ${JSON.stringify(String(path).slice(0, 200))} is outside the allowed folder`;
  const matches = (globs: string[] | undefined) => (globs ?? []).some((g) => globToRegExp(g).test(rel));
  if (matches(rules.deny)) return `the path ${rel} is protected`;
  if (rules.allow && !matches(rules.allow)) return `the path ${rel} is not in the allowed list`;
  return null;
}
