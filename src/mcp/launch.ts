// How the proxy starts the MCP server. Everywhere but Windows, and for a .exe or .com on Windows, the program runs
// directly with no shell, so the arguments reach it exactly as given.
//
// On Windows, npx, npm, pnpm, yarn and bunx are batch files (npx.cmd), and a batch file can only run through cmd.exe.
// So there the command is found on PATH first (like cmd.exe, but never in the current folder, and only as .com, .exe,
// .bat or .cmd), and a .cmd or .bat runs as
//   cmd.exe /d /s /v:off /c "<escaped command line>"
// Every argument is quoted for the program's own parser and then every cmd.exe special character is escaped with ^,
// the way cross-spawn does it. Characters that cmd.exe can't pass on safely through a batch file (" % ! and line
// breaks, other control characters, fullwidth quotes) are refused before anything starts. A command that is not found
// on PATH is refused too, so Windows never falls back to a program of that name in the current folder.
import { statSync } from "node:fs";
import { win32 } from "node:path";

export interface LaunchSpec {
  command: string;
  args: string[];
  /** Set for cmd.exe: the command line is already quoted, so Node must not quote it again. */
  windowsVerbatimArguments?: boolean;
  /** Variables to add to the server's environment (for cmd.exe: NoDefaultCurrentDirectoryInExePath=1, so programs the
   *  batch file starts are not looked up in the current folder first). */
  env?: Record<string, string>;
}

export interface LaunchOptions {
  platform?: NodeJS.Platform;
  /** The server's environment: PATH, PATHEXT and ComSpec are read from it (any case, as Windows does). */
  env?: NodeJS.ProcessEnv;
  cwd?: string;
  /** Tests swap this to fake the file system. */
  isFile?: (path: string) => boolean;
}

const defaultIsFile = (p: string) => { try { return statSync(p).isFile(); } catch { return false; } };

/** Reads an environment variable the way Windows does: the name in any case. */
function winEnv(env: NodeJS.ProcessEnv, name: string): string | undefined {
  const up = name.toUpperCase();
  for (const [k, v] of Object.entries(env)) if (k.toUpperCase() === up && v !== undefined) return v;
  return undefined;
}

/** The only kinds of file Windows can start for the proxy. */
const RUNNABLE = new Set([".com", ".exe", ".bat", ".cmd"]);

/** Finds a command on Windows like cmd.exe does, but never in the current folder: as given if it names a folder,
 *  else each absolute PATH folder (relative entries such as "." are skipped), trying the name with each PATHEXT
 *  extension that is .com, .exe, .bat or .cmd. Returns undefined when nothing matches. */
export function resolveWindowsCommand(command: string, env: NodeJS.ProcessEnv, cwd: string, isFile = defaultIsFile): string | undefined {
  const exts = (winEnv(env, "PATHEXT") ?? ".COM;.EXE;.BAT;.CMD").split(";").map((e) => e.trim()).filter((e) => RUNNABLE.has(e.toLowerCase()));
  const hasExt = RUNNABLE.has(win32.extname(command).toLowerCase());
  const tryPath = (base: string) => {
    if (hasExt && isFile(base)) return base;
    for (const e of exts) if (isFile(base + e)) return base + e;
    return undefined;
  };
  if (/[\\/]/.test(command) || win32.isAbsolute(command)) return tryPath(win32.resolve(cwd, command));
  for (const entry of (winEnv(env, "PATH") ?? "").split(";")) {
    const d = entry.trim().replace(/^"(.*)"$/, "$1").trim();
    // "C:" alone or "C:dir" is relative to that drive's current folder, so it needs a slash after the colon.
    if (!d || !/^(?:[A-Za-z]:[\\/]|[\\/]{2}[^\\/])/.test(d)) continue;
    const hit = tryPath(win32.join(d, command));
    if (hit) return hit;
  }
  return undefined;
}

// cmd.exe special characters, escaped with ^ (the list cross-spawn uses).
const CMD_META = /([()\][%!^"`<>&|;, *?])/g;
// Not passed on safely through a batch file even when escaped: a quote can end the quoting inside the batch file's
// own %* line, % and ! can expand there, and a line break ends the command. Other control characters and fullwidth
// quotes (which some code pages turn into ASCII quotes) are refused too.
const CMD_UNSAFE = /["%!\x00-\x1f\uFF02\uFF07]/;

/** Escapes one argument for a .cmd or .bat run through cmd.exe: quoted for the program's parser (backslashes before
 *  the closing quote doubled), then every cmd.exe special character escaped with ^. Throws on characters that can't be
 *  passed on safely. */
export function escapeCmdArg(arg: string): string {
  if (CMD_UNSAFE.test(arg)) throw new Error(unsafeMessage(arg));
  const quoted = `"${arg.replace(/(\\*)$/, "$1$1")}"`;
  return quoted.replace(CMD_META, "^$1");
}

/** Escapes the batch file's own path the same way, without quotes (cmd.exe reads ^ before a space as part of the
 *  name). */
export function escapeCmdCommand(command: string): string {
  if (CMD_UNSAFE.test(command)) throw new Error(unsafeMessage(command));
  return command.replace(CMD_META, "^$1");
}

function unsafeMessage(arg: string): string {
  return `taintwall-mcp: on Windows the server command is a batch file (.cmd or .bat), which runs through cmd.exe, and cmd.exe can't pass ${JSON.stringify(arg.slice(0, 60))} on safely (it has " % ! a line break or another control character). Run the server's .exe, or node with its script, directly.`;
}

/** How to start `command args` on this platform. On Windows a batch file goes through cmd.exe, escaped; anything
 *  else runs directly. */
export function launchSpec(command: string, args: string[], o: LaunchOptions = {}): LaunchSpec {
  const platform = o.platform ?? process.platform;
  if (platform !== "win32") return { command, args };
  const env = o.env ?? process.env;
  const found = resolveWindowsCommand(command, env, o.cwd ?? process.cwd(), o.isFile);
  // A bare name that PATH doesn't have is refused: spawn would look in the current folder first.
  if (!found && !/[\\/]/.test(command) && !win32.isAbsolute(command)) throw new Error(`taintwall-mcp: cannot find ${JSON.stringify(command.slice(0, 60))} on PATH`);
  const resolved = found ?? command;
  const ext = win32.extname(resolved).toLowerCase();
  if (ext !== ".cmd" && ext !== ".bat") return { command: resolved, args };
  const line = [escapeCmdCommand(resolved), ...args.map(escapeCmdArg)].join(" ");
  // /d skips AutoRun commands from the registry, /v:off keeps ! literal, /s with the outer quotes keeps the line as is.
  // cmd.exe by a full path, never a bare name (that too would be looked up in the current folder first).
  const spec = winEnv(env, "ComSpec");
  const root = winEnv(env, "SystemRoot");
  const shell = spec && win32.isAbsolute(spec) && /^(?:[A-Za-z]:|[\\/]{2})/.test(spec) ? spec : win32.join(root && win32.isAbsolute(root) ? root : "C:\\Windows", "System32", "cmd.exe");
  return { command: shell, args: ["/d", "/s", "/v:off", "/c", `"${line}"`], windowsVerbatimArguments: true, env: { NoDefaultCurrentDirectoryInExePath: "1" } };
}
