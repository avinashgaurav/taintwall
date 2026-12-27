// How the proxy starts the MCP server. Everywhere but Windows, and for a .exe or .com on Windows, the program runs
// directly with no shell, so the arguments reach it exactly as given.
//
// On Windows, npx, npm, pnpm, yarn and bunx are batch files (npx.cmd), and a batch file can only run through cmd.exe.
// So there the command is found on PATH (with PATHEXT) first, and a .cmd or .bat runs as
//   cmd.exe /d /s /v:off /c "<escaped command line>"
// Every argument is quoted for the program's own parser and then every cmd.exe special character is escaped with ^,
// the way cross-spawn does it. Characters that cmd.exe can't pass on safely through a batch file (" % ! and line
// breaks) are refused before anything starts.
import { statSync } from "node:fs";
import { win32 } from "node:path";

export interface LaunchSpec {
  command: string;
  args: string[];
  /** Set for cmd.exe: the command line is already quoted, so Node must not quote it again. */
  windowsVerbatimArguments?: boolean;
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

/** Finds a command on Windows the way cmd.exe does: as given if it has a folder, else each PATH folder, trying the
 *  name with each PATHEXT extension. Returns undefined when nothing matches. */
export function resolveWindowsCommand(command: string, env: NodeJS.ProcessEnv, cwd: string, isFile = defaultIsFile): string | undefined {
  const exts = (winEnv(env, "PATHEXT") ?? ".COM;.EXE;.BAT;.CMD").split(";").map((e) => e.trim()).filter(Boolean);
  const hasExt = win32.extname(command) !== "";
  const tryPath = (base: string) => {
    if (hasExt && isFile(base)) return base;
    for (const e of exts) if (isFile(base + e)) return base + e;
    return undefined;
  };
  if (/[\\/]/.test(command) || win32.isAbsolute(command)) return tryPath(win32.resolve(cwd, command));
  for (const d of (winEnv(env, "PATH") ?? "").split(";")) {
    if (!d.trim()) continue;
    const hit = tryPath(win32.join(d.trim().replace(/^"(.*)"$/, "$1"), command));
    if (hit) return hit;
  }
  return undefined;
}

// cmd.exe special characters, escaped with ^ (the list cross-spawn uses).
const CMD_META = /([()\][%!^"`<>&|;, *?])/g;
// Not passed on safely through a batch file even when escaped: a quote can end the quoting inside the batch file's
// own %* line, % and ! can expand there, and a line break ends the command.
const CMD_UNSAFE = /["%!\r\n\0]/;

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
  return `taintwall-mcp: on Windows the server command is a batch file (.cmd or .bat), which runs through cmd.exe, and cmd.exe can't pass ${JSON.stringify(arg.slice(0, 60))} on safely (it has " % ! or a line break). Run the server's .exe, or node with its script, directly.`;
}

/** How to start `command args` on this platform. On Windows a batch file goes through cmd.exe, escaped; anything
 *  else runs directly. */
export function launchSpec(command: string, args: string[], o: LaunchOptions = {}): LaunchSpec {
  const platform = o.platform ?? process.platform;
  if (platform !== "win32") return { command, args };
  const env = o.env ?? process.env;
  const resolved = resolveWindowsCommand(command, env, o.cwd ?? process.cwd(), o.isFile) ?? command;
  const ext = win32.extname(resolved).toLowerCase();
  if (ext !== ".cmd" && ext !== ".bat") return { command: resolved, args };
  const line = [escapeCmdCommand(resolved), ...args.map(escapeCmdArg)].join(" ");
  // /d skips AutoRun commands from the registry, /v:off keeps ! literal, /s with the outer quotes keeps the line as is.
  const root = winEnv(env, "SystemRoot");
  const shell = winEnv(env, "ComSpec") ?? (root ? win32.join(root, "System32", "cmd.exe") : "cmd.exe");
  return { command: shell, args: ["/d", "/s", "/v:off", "/c", `"${line}"`], windowsVerbatimArguments: true };
}
