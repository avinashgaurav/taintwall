// How the MCP proxy starts the server: directly everywhere, and through cmd.exe for a Windows batch file (npx.cmd),
// with every argument escaped. Windows is stubbed: these tests run on any platform.
import { describe, it, expect } from "vitest";
import { escapeCmdArg, escapeCmdCommand, launchSpec, resolveWindowsCommand } from "../src/mcp/launch.js";

const NODE_DIR = "C:\\Program Files\\nodejs";
const files = new Set([
  `${NODE_DIR}\\npx.cmd`, `${NODE_DIR}\\npm.cmd`, `${NODE_DIR}\\node.exe`,
  "C:\\tools\\server.bat", "C:\\tools\\uvx.exe", "C:\\proj\\bin\\run.cmd",
  // Planted in the current folder: must never be picked.
  "C:\\proj\\npx.cmd", "C:\\proj\\evil.cmd", "C:\\proj\\cmd.exe", "C:\\tools\\script.js", "C:\\tools\\script.ps1",
]);
// Windows file names ignore case, so PATHEXT's ".CMD" finds npx.cmd.
const lower = new Set([...files].map((f) => f.toLowerCase()));
const isFile = (p: string) => lower.has(p.toLowerCase());
const env = { Path: `C:\\Windows\\System32;${NODE_DIR};"C:\\tools"`, PATHEXT: ".COM;.EXE;.BAT;.CMD", ComSpec: "C:\\Windows\\System32\\cmd.exe" };
const win = { platform: "win32" as const, env, cwd: "C:\\proj", isFile };

/** cmd.exe's caret pass over a /c line: outside quotes, ^ makes the next character literal. Fails if any special
 *  character is left unescaped (it would run as an operator) or a quote opens quoting. */
function cmdUnescape(line: string): string {
  let out = "";
  for (let i = 0; i < line.length; i++) {
    const c = line[i]!;
    if (c === "^") { out += line[++i] ?? ""; continue; }
    if ('&|<>()"%!'.includes(c)) throw new Error(`unescaped ${c} at ${i} in ${line}`);
    out += c;
  }
  return out;
}

/** The program's own parser (MSVCRT rules) for a line of "quoted" arguments with no quotes inside. */
function msvcrtSplit(line: string): string[] {
  const args: string[] = [];
  const re = /"((?:[^"\\]|\\(?!\\*"))*)((?:\\\\)*)"/g;
  let m: RegExpExecArray | null;
  while ((m = re.exec(line))) args.push(m[1]! + m[2]!.slice(m[2]!.length / 2));
  return args;
}

describe("mcp launch: not Windows", () => {
  it("runs the command directly, unchanged", () => {
    expect(launchSpec("npx", ["-y", "a&b"], { platform: "darwin" })).toEqual({ command: "npx", args: ["-y", "a&b"] });
    expect(launchSpec("npx", ['"%PATH%"'], { platform: "linux" })).toEqual({ command: "npx", args: ['"%PATH%"'] });
  });
});

describe("mcp launch: Windows", () => {
  // The name comes back with PATHEXT's own case (npx.CMD), as on Windows; file names there ignore case.
  it("finds npx on PATH with PATHEXT and runs npx.cmd through cmd.exe", () => {
    const s = launchSpec("npx", ["-y", "@modelcontextprotocol/server-filesystem", "C:\\Users\\me\\notes"], win);
    expect(s.command).toBe("C:\\Windows\\System32\\cmd.exe");
    expect(s.windowsVerbatimArguments).toBe(true);
    expect(s.env).toEqual({ NoDefaultCurrentDirectoryInExePath: "1" });
    expect(s.args.slice(0, 4)).toEqual(["/d", "/s", "/v:off", "/c"]);
    const line = s.args[4]!;
    expect(line.startsWith('"') && line.endsWith('"')).toBe(true);
    expect(line).toBe('"C:\\Program^ Files\\nodejs\\npx.CMD ^"-y^" ^"@modelcontextprotocol/server-filesystem^" ^"C:\\Users\\me\\notes^""');
  });

  it("runs a .exe directly, by its full path, with no shell", () => {
    expect(launchSpec("uvx", ["mcp-server-fetch"], win)).toEqual({ command: "C:\\tools\\uvx.EXE", args: ["mcp-server-fetch"] });
    expect(launchSpec("node", ["s.js"], win)).toEqual({ command: `${NODE_DIR}\\node.EXE`, args: ["s.js"] });
  });

  it("handles a .bat on PATH, a relative .cmd and an absolute .cmd (the path a secret allow records)", () => {
    expect(launchSpec("server", ["x"], win).args[4]).toBe('"C:\\tools\\server.BAT ^"x^""');
    expect(launchSpec("bin\\run", [], win).args[4]).toBe('"C:\\proj\\bin\\run.CMD"');
    expect(launchSpec(`${NODE_DIR}\\npx.cmd`, ["-y"], win).args[4]).toBe('"C:\\Program^ Files\\nodejs\\npx.cmd ^"-y^""');
  });

  it("a bare name PATH doesn't have is refused, so the current folder is never searched", () => {
    expect(() => launchSpec("nope", ["a"], win)).toThrow('taintwall-mcp: cannot find "nope" on PATH');
    expect(() => launchSpec("evil", [], win)).toThrow(/cannot find "evil" on PATH/);
    // A path is passed on as given; spawn then says it can't start.
    expect(launchSpec("C:\\nowhere\\x.exe", ["a"], win)).toEqual({ command: "C:\\nowhere\\x.exe", args: ["a"] });
  });

  it("skips relative PATH entries (\".\", \"bin\", \"C:dir\"), quoted or not", () => {
    for (const path of [".;C:\\Windows", '".";C:\\Windows', " . ;C:\\Windows", "bin;C:proj;C:\\Windows", '"";C:\\Windows']) {
      expect(resolveWindowsCommand("npx", { PATH: path }, "C:\\proj", isFile), path).toBeUndefined();
      expect(() => launchSpec("npx", [], { ...win, env: { PATH: path } }), path).toThrow(/cannot find "npx" on PATH/);
    }
    expect(resolveWindowsCommand("npx", { PATH: `.;"${NODE_DIR}"` }, "C:\\proj", isFile)).toBe(`${NODE_DIR}\\npx.CMD`);
  });

  it("only finds .com, .exe, .bat and .cmd, whatever PATHEXT says", () => {
    expect(resolveWindowsCommand("script", { PATH: "C:\\tools", PATHEXT: ".JS;.PS1" }, "C:\\", isFile)).toBeUndefined();
    expect(resolveWindowsCommand("script", { PATH: "C:\\tools", PATHEXT: ".JS;.PS1;.BAT" }, "C:\\", isFile)).toBeUndefined();
    expect(resolveWindowsCommand("server", { PATH: "C:\\tools", PATHEXT: ".JS;.BAT" }, "C:\\", isFile)).toBe("C:\\tools\\server.BAT");
  });

  it("reads PATH, PATHEXT and ComSpec in any case, and falls back to SystemRoot's cmd.exe", () => {
    expect(resolveWindowsCommand("npx", { PATH: NODE_DIR }, "C:\\", isFile)).toBe(`${NODE_DIR}\\npx.CMD`);
    const s = launchSpec("npx", [], { ...win, env: { path: NODE_DIR, SYSTEMROOT: "D:\\Win" } });
    expect(s.command).toBe("D:\\Win\\System32\\cmd.exe");
    // Never a bare or relative cmd.exe, which would be looked up in the current folder.
    expect(launchSpec("npx", [], { ...win, env: { PATH: NODE_DIR } }).command).toBe("C:\\Windows\\System32\\cmd.exe");
    expect(launchSpec("npx", [], { ...win, env: { PATH: NODE_DIR, ComSpec: "cmd.exe" } }).command).toBe("C:\\Windows\\System32\\cmd.exe");
    expect(launchSpec("npx", [], { ...win, env: { PATH: NODE_DIR, ComSpec: "\\cmd.exe" } }).command).toBe("C:\\Windows\\System32\\cmd.exe");
  });

  it("refuses arguments cmd.exe can't pass on safely, before anything starts", () => {
    for (const bad of ['a"b', '"', "50%", "%PATH%", "hi!", "!x!", "a\nb", "a\rb", "a\0b", "tab\there", "esc\x1b[0m", "unit\x1fsep", "full\uFF02width", "full\uFF07quote"]) {
      expect(() => launchSpec("npx", ["-y", bad], win)).toThrow(/can't pass .* on safely/);
    }
    // A .exe gets its arguments with no shell, so they are fine there.
    expect(launchSpec("uvx", ['a"b', "50%"], win)).toEqual({ command: "C:\\tools\\uvx.EXE", args: ['a"b', "50%"] });
  });
});

describe("mcp launch: escaping for cmd.exe", () => {
  const table: [string, string][] = [
    ["plain", '^"plain^"'],
    ["", '^"^"'],
    ["two words", '^"two^ words^"'],
    ["a&calc", '^"a^&calc^"'],
    ["a|b", '^"a^|b^"'],
    ["<in >out", '^"^<in^ ^>out^"'],
    ["caret^x", '^"caret^^x^"'],
    ["(x)", '^"^(x^)^"'],
    ["a;b,c", '^"a^;b^,c^"'],
    ["*?[]`", '^"^*^?^[^]^`^"'],
    ["C:\\dir\\", '^"C:\\dir\\\\^"'],
    ["C:\\a\\\\", '^"C:\\a\\\\\\\\^"'],
    ["a\\b", '^"a\\b^"'],
    ["&& del /q C:\\ ||", '^"^&^&^ del^ /q^ C:\\^ ^|^|^"'],
  ];

  it.each(table)("escapes %j", (arg, want) => {
    expect(escapeCmdArg(arg)).toBe(want);
  });

  it("every escaped argument leaves no live cmd.exe operator and comes back exact", () => {
    const args = table.map(([a]) => a).concat(["@scope/pkg@1.2.3", "--flag=value with spaces", "é ü 漢字", "\\\\server\\share\\"]);
    const line = args.map(escapeCmdArg).join(" ");
    expect(msvcrtSplit(cmdUnescape(line))).toEqual(args);
  });

  it("the command path is escaped without quotes and refused if unsafe", () => {
    expect(escapeCmdCommand("C:\\Program Files (x86)\\x\\npx.cmd")).toBe("C:\\Program^ Files^ ^(x86^)\\x\\npx.cmd");
    expect(() => escapeCmdCommand("C:\\100%\\npx.cmd")).toThrow(/on safely/);
  });
});
