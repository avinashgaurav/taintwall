// Key custody in the MCP proxy: the secret stores, the CLI, the bindings of secrets to server commands, and the
// proxy giving a secret only to an allowed server. Nothing here touches the real Keychain or Secret Service: those
// stores run against a fake `security` / `secret-tool` (the Runner), and the end-to-end tests use the encrypted file
// store in a temp folder.
import { describe, it, expect, beforeAll, afterEach } from "vitest";
import { spawn, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, symlinkSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import { fileURLToPath } from "node:url";
import { hiddenInput, readPipedStdin, secretCommand, type CliIO, type SecretContext } from "../src/mcp/cli.js";
import { validateConfig } from "../src/mcp/config.js";
import {
  checkSecretName, childEnv, commandFingerprint, KEYCHAIN_STAGING, recordEnv, serverEnv, FileSecretStore, KeychainStore, LibsecretStore, openSecretStore,
  parseEnvSecret, readPassphraseFile, resolveEnvSecrets, SCRYPT_N, SecretBindings, SecretScrubber, type Runner,
} from "../src/mcp/secrets.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
// Its own build folder, so it never races the other proxy test's build.
const OUT = join(ROOT, "node_modules", ".taintwall-mcp-secrets-test");
const BIN = join(OUT, "mcp", "bin.js");
const SERVER = join(ROOT, "test", "fixtures", "fake-mcp-server.mjs");
/** Test only: makes os.userInfo().homedir a temp folder, so the fixed secrets folder is one too. */
const FAKE_HOME = join(ROOT, "test", "fixtures", "fake-home.mjs");
const VALUE = "ghp_Secr3tValue-for-tests_0123456789";
const PASS = "correct horse battery staple";
const FAST_N = 2 ** 10;
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

beforeAll(() => {
  execFileSync(process.execPath, [join(ROOT, "node_modules", "typescript", "bin", "tsc"), "-p", join(ROOT, "tsconfig.build.json"), "--outDir", OUT, "--declaration", "false"], { stdio: "inherit" });
}, 120_000);

const temps: string[] = [];
const tmp = () => { const d = mkdtempSync(join(tmpdir(), "tw-sec-")); temps.push(d); return d; };
afterEach(() => { for (const d of temps.splice(0)) rmSync(d, { recursive: true, force: true }); });

const pass = (p: string) => async () => p;
/** A file store with a cheap scrypt cost (the default cost is tested once, below). */
const fstore = (dir: string, p = PASS) => new FileSecretStore(dir, { passphrase: pass(p), scryptN: FAST_N });

function memIO(stdin: string | null = null, answer: string | null = null) {
  const out: string[] = [];
  const err: string[] = [];
  const io: CliIO = { out: (t) => out.push(t), err: (t) => err.push(t), ask: async () => answer, askHidden: async () => null, readStdin: async () => stdin };
  return { io, out, err, all: () => [...out, ...err].join("\n") };
}

const ctx = (dir: string, store = fstore(dir), command: string[] = []): SecretContext => ({ store: () => store, bindings: new SecretBindings(dir), command });

/** Lets the fake server (run as `node SERVER [extra...]`) get `name`, as `secret allow` would. */
async function allow(dir: string, name: string, extra: string[] = [], pass: string[] = [], server = SERVER) {
  await new SecretBindings(dir).allow(name, commandFingerprint(process.execPath, [server, ...extra]), recordEnv(), pass);
}

/** A fake runner that records every call and answers like `security` / `secret-tool` would. */
function fakeRunner(kind: "security" | "secret-tool", opts: { failAdd?: boolean; failMainAdd?: boolean; failDelete?: boolean; lookupStderr?: string } = {}) {
  // name -> copies (the Keychain can hold duplicates). Items of the staging service are keyed "staging:<name>".
  const items = new Map<string, string[]>();
  const key = (svc: string, acct: string) => svc === "taintwall-mcp" ? acct : `staging:${acct}`;
  const calls: { cmd: string; args: string[]; input?: string }[] = [];
  const run: Runner = async (cmd, args, input) => {
    calls.push({ cmd, args, ...(input !== undefined ? { input } : {}) });
    if (kind === "security") {
      if (args[0] === "-i") {
        const m = /add-generic-password -s (\S+) -a (\S+) .* -X ([0-9a-f]+)/.exec(input ?? "");
        if (!m) return { code: 1, stdout: "", stderr: "bad command" };
        // like security -i: exit 0, nothing saved
        if (opts.failAdd || (opts.failMainAdd && m[1] === "taintwall-mcp")) return { code: 0, stdout: "", stderr: "" };
        const k = key(m[1]!, m[2]!);
        items.set(k, [...(items.get(k) ?? []), Buffer.from(m[3]!, "hex").toString("utf8")]);
        return { code: 0, stdout: "", stderr: "" };
      }
      const acct = key(args[args.indexOf("-s") + 1]!, args[args.indexOf("-a") + 1]!);
      const copies = items.get(acct) ?? [];
      if (args[0] === "find-generic-password") {
        if (!copies.length) return { code: 44, stdout: "", stderr: "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain." };
        return { code: 0, stdout: args.includes("-w") ? `${copies[0]}\n` : `keychain: "x"\nattributes: ...\n`, stderr: "" };
      }
      if (args[0] === "delete-generic-password") {
        if (opts.failDelete) return { code: 1, stdout: "", stderr: "security: SecKeychainItemDelete: denied" };
        if (!copies.length) return { code: 44, stdout: "", stderr: "not found" };
        copies.shift();
        items.set(acct, copies);
        return { code: 0, stdout: "password has been deleted.\n", stderr: "" };
      }
    } else {
      const name = args[args.indexOf("name") + 1]!;
      if (args[0] === "store") {
        if (opts.failAdd) return { code: 1, stdout: "", stderr: "secret-tool: Prompt dismissed" };
        items.set(name, [input ?? ""]);
        return { code: 0, stdout: "", stderr: "" };
      }
      if (args[0] === "lookup") {
        if (opts.lookupStderr) return { code: 1, stdout: "", stderr: opts.lookupStderr };
        return items.get(name)?.length ? { code: 0, stdout: items.get(name)![0]!, stderr: "" } : { code: 1, stdout: "", stderr: "" };
      }
      if (args[0] === "clear") { items.delete(name); return { code: 0, stdout: "", stderr: "" }; }
    }
    return { code: 2, stdout: "", stderr: "unknown" };
  };
  return { run, calls, items };
}

describe("names, values and config", () => {
  it("secret names: 1 to 64 letters, digits and _ . - only, and no prototype names", () => {
    for (const ok of ["github", "a", "GITHUB_TOKEN", "slack.bot-1", "x".repeat(64)]) expect(() => checkSecretName(ok)).not.toThrow();
    for (const bad of ["", "x".repeat(65), "with space", "a/b", "a;b", "$(id)", "__proto__", "constructor", "prototype", "ключ", "a\nb"]) expect(() => checkSecretName(bad)).toThrow(/secret name/);
  });

  it("refuses values shorter than 8 characters", async () => {
    const s = fstore(tmp());
    for (const v of ["", "abc", "1234567"]) await expect(s.set("k", v)).rejects.toThrow(/shorter than 8/);
    await s.set("k", "12345678");
  });

  it("parses --env-secret and refuses bad or reserved names", () => {
    expect(parseEnvSecret("GITHUB_TOKEN=github")).toEqual(["GITHUB_TOKEN", "github"]);
    for (const bad of ["GITHUB_TOKEN", "=github", "1BAD=github", "OK=bad name", "OK=", "__proto__=github", "constructor=github", "OK=prototype"]) expect(() => parseEnvSecret(bad)).toThrow(/ENV_NAME=secret-name/);
  });

  it("config env takes only secret names, and no reserved or TAINTWALL_SECRET_ variables", () => {
    expect(validateConfig({ env: { GITHUB_TOKEN: { secret: "github" } } }).env).toEqual({ GITHUB_TOKEN: { secret: "github" } });
    expect(() => validateConfig({ env: { GITHUB_TOKEN: "ghp_plainvalue" } })).toThrow(/secret set/);
    expect(() => validateConfig({ env: { GITHUB_TOKEN: { secret: "bad name" } } })).toThrow(/secret name/);
    expect(() => validateConfig({ env: { GITHUB_TOKEN: { secret: "__proto__" } } })).toThrow(/secret name/);
    expect(() => validateConfig({ env: { "BAD-NAME": { secret: "github" } } })).toThrow(/environment variable/);
    expect(() => validateConfig(JSON.parse('{"env":{"__proto__":{"secret":"github"}}}'))).toThrow(/environment variable/);
    expect(() => validateConfig({ env: { constructor: { secret: "github" } } })).toThrow(/environment variable/);
    expect(() => validateConfig({ env: { TAINTWALL_SECRET_PASSPHRASE: { secret: "github" } } })).toThrow(/never passed/);
    expect(() => validateConfig({ env: { T: { secret: "github", value: "x" } } })).toThrow(/unknown setting/);
  });
});

describe("encrypted file store", () => {
  it("round trips, keeps the file private and the value out of it, and fails on a wrong passphrase", async () => {
    const dir = tmp();
    const s = fstore(dir);
    await s.set("github", VALUE);
    await s.set("slack", "xoxb-another-value-1234");
    expect(await s.get("github")).toBe(VALUE);
    expect(await s.get("missing")).toBeUndefined();
    expect(await new FileSecretStore(dir).list()).toEqual(["github", "slack"]);   // names need no passphrase
    const raw = readFileSync(s.path, "utf8");
    expect(raw).not.toContain(VALUE);
    expect(raw).not.toContain(Buffer.from(VALUE).toString("base64"));
    if (process.platform !== "win32") expect(statSync(s.path).mode & 0o777).toBe(0o600);

    expect(await fstore(dir).get("github")).toBe(VALUE);
    const wrong = fstore(dir, "wrong passphrase");
    await expect(wrong.get("github")).rejects.toThrow(/wrong passphrase/);
    await expect(wrong.set("other", "value-12345")).rejects.toThrow(/wrong passphrase/);
    await expect(wrong.delete("github")).rejects.toThrow(/wrong passphrase/);
    expect(await fstore(dir).get("github")).toBe(VALUE);
  });

  it("new files use scrypt N=2^17; a file asking for too much memory is refused", async () => {
    const dir = tmp();
    const s = new FileSecretStore(dir, pass(PASS));
    await s.set("k", "value-12345");
    const f = JSON.parse(readFileSync(s.path, "utf8"));
    expect(f.kdf.N).toBe(SCRYPT_N);
    expect(SCRYPT_N).toBe(2 ** 17);
    f.kdf.N = 2 ** 24;
    writeFileSync(s.path, JSON.stringify(f), { mode: 0o600 });
    await expect(fstore(dir).get("k")).rejects.toThrow(/unsafe scrypt/);
  }, 20_000);

  it("needs a passphrase of at least 8 characters to make a file", async () => {
    await expect(new FileSecretStore(tmp(), { passphrase: async () => null, scryptN: FAST_N }).set("k", "value-12345")).rejects.toThrow(/passphrase/);
    await expect(fstore(tmp(), "short").set("k", "value-12345")).rejects.toThrow(/at least 8/);
  });

  it("detects a value moved to another name (each value is bound to its name)", async () => {
    const dir = tmp();
    const s = fstore(dir);
    await s.set("a", "value-a-1234");
    await s.set("b", "value-b-1234");
    const f = JSON.parse(readFileSync(s.path, "utf8"));
    f.entries.b = f.entries.a;
    writeFileSync(s.path, JSON.stringify(f), { mode: 0o600 });
    await expect(fstore(dir).get("b")).rejects.toThrow(/damaged/);
  });

  it("does not read inherited names (no prototype fall-through)", async () => {
    const s = fstore(tmp());
    await s.set("k", "value-12345");
    expect(await s.get("toString")).toBeUndefined();
    expect(await s.get("hasOwnProperty")).toBeUndefined();
  });

  it("parallel writers under the lock lose nothing", async () => {
    const dir = tmp();
    await Promise.all(Array.from({ length: 8 }, (_, i) => fstore(dir).set(`k${i}`, `value-${i}-12345`)));
    expect(await fstore(dir).list()).toEqual(Array.from({ length: 8 }, (_, i) => `k${i}`).sort());
    for (let i = 0; i < 8; i++) expect(await fstore(dir).get(`k${i}`)).toBe(`value-${i}-12345`);
  });

  it("deletes", async () => {
    const s = fstore(tmp());
    await s.set("k", "value-12345");
    expect(await s.delete("k")).toBe(true);
    expect(await s.delete("k")).toBe(false);
    expect(await s.get("k")).toBeUndefined();
  });

  it("passphrase file: must be private to you", () => {
    const d = tmp();
    const f = join(d, "pass");
    writeFileSync(f, `${PASS}\n`, { mode: 0o600 });
    expect(readPassphraseFile(f)).toBe(PASS);
    if (process.platform !== "win32") {
      chmodSync(f, 0o644);
      expect(() => readPassphraseFile(f)).toThrow(/other users can open/);
    }
    expect(() => readPassphraseFile(join(d, "missing"))).toThrow(/cannot read/);
  });
});

describe("keychain and libsecret stores (faked, never the real ones)", () => {
  it("macOS: the value goes to `security -i` on stdin, hex-encoded, never in argv; items ask on read by default", async () => {
    const f = fakeRunner("security");
    const s = new KeychainStore(tmp(), f.run);
    const value = `${VALUE} with "quotes" and é`;
    await s.set("github", value);
    expect(await s.get("github")).toBe(value);
    expect(await s.list()).toEqual(["github"]);
    const add = f.calls.find((c) => c.args[0] === "-i")!;
    expect(add.cmd).toBe("/usr/bin/security");
    expect(add.args).toEqual(["-i"]);
    expect(add.input).toContain(' -T "" ');   // trusts no app: macOS asks on each read
    expect(add.input).not.toContain(VALUE);   // only a hex copy on stdin
    for (const c of f.calls) {
      const argv = c.args.join(" ");
      expect(argv).not.toContain(VALUE);
      expect(argv).not.toContain(Buffer.from(value).toString("base64"));
      expect(argv).not.toMatch(/[0-9a-f]{40}/);
    }
    expect(await s.get("nope")).toBeUndefined();
  });

  it("macOS: --no-prompt leaves out -T, and set replaces the old item", async () => {
    const f = fakeRunner("security");
    const s = new KeychainStore(tmp(), f.run);
    await s.set("github", VALUE, { promptOnRead: false });
    await s.set("github", `${VALUE}-2`, { promptOnRead: false });
    expect(f.calls.filter((c) => c.args[0] === "-i").every((c) => !c.input!.includes("-T"))).toBe(true);
    expect(f.items.get("github")).toHaveLength(1);
    expect(await s.get("github")).toBe(`${VALUE}-2`);
  });

  it("macOS: delete removes every copy, and the index only after it worked", async () => {
    const f = fakeRunner("security");
    const dir = tmp();
    const s = new KeychainStore(dir, f.run);
    await s.set("github", VALUE);
    f.items.get("github")!.push("tw1:ZHVw", "tw1:ZHVw");   // two duplicates
    expect(await s.delete("github")).toBe(true);
    expect(f.items.get("github")).toEqual([]);
    expect(await s.list()).toEqual([]);

    const g = fakeRunner("security", { failDelete: true });
    const s2 = new KeychainStore(dir, g.run);
    g.items.set("kept", ["tw1:a2VwdA=="]);
    await new KeychainStore(dir, fakeRunner("security").run).set("kept", "value-12345");   // put it in the index
    await expect(s2.delete("kept")).rejects.toThrow(/could not delete/);
    expect(await s2.list()).toContain("kept");
  });

  it("macOS: a failed save leaves no name in the index", async () => {
    const f = fakeRunner("security", { failAdd: true });
    const s = new KeychainStore(tmp(), f.run);
    await expect(s.set("github", VALUE)).rejects.toThrow(/did not save/);
    expect(await s.list()).toEqual([]);
  });

  it("macOS: refuses a Keychain item that taintwall did not write", async () => {
    const f = fakeRunner("security");
    f.items.set("other", ["plain"]);
    await expect(new KeychainStore(tmp(), f.run).get("other")).rejects.toThrow(/not saved by taintwall/);
  });

  it("Linux: the value goes to secret-tool on stdin, never in argv", async () => {
    const f = fakeRunner("secret-tool");
    const s = new LibsecretStore(tmp(), f.run);
    await s.set("github", VALUE);
    expect(await s.get("github")).toBe(VALUE);
    expect(f.calls[0]).toMatchObject({ cmd: "secret-tool", input: VALUE });
    for (const c of f.calls) expect(c.args.join(" ")).not.toContain(VALUE);
    expect(await s.list()).toEqual(["github"]);
    expect(await s.delete("github")).toBe(true);
    expect(await s.get("github")).toBeUndefined();
    expect(await s.list()).toEqual([]);
  });

  it("Linux: tells a locked keyring and a dismissed prompt apart from not found", async () => {
    await expect(new LibsecretStore(tmp(), fakeRunner("secret-tool", { lookupStderr: "secret-tool: Cannot get secret of a locked object" }).run).get("k")).rejects.toThrow(/keyring is locked/);
    await expect(new LibsecretStore(tmp(), fakeRunner("secret-tool", { lookupStderr: "Prompt dismissed" }).run).get("k")).rejects.toThrow(/prompt was dismissed/);
    expect(await new LibsecretStore(tmp(), fakeRunner("secret-tool").run).get("k")).toBeUndefined();
    const failing = new LibsecretStore(tmp(), fakeRunner("secret-tool", { failAdd: true }).run);
    await expect(failing.set("k", "value-12345")).rejects.toThrow(/dismissed/);
    expect(await failing.list()).toEqual([]);
  });

  it("picks a store by name, and refuses an unknown one", () => {
    const dir = tmp();
    expect(openSecretStore({ dir, kind: "file" }).kind).toBe("file");
    expect(openSecretStore({ dir, kind: "keychain", run: fakeRunner("security").run }).kind).toBe("keychain");
    expect(openSecretStore({ dir, kind: "libsecret", run: fakeRunner("secret-tool").run }).kind).toBe("libsecret");
    expect(() => openSecretStore({ dir, kind: "vault" })).toThrow(/unknown secret store/);
  });
});

describe("resolving, child env and scrubbing", () => {
  it("fails closed when a referenced secret is missing, naming it but never a value", async () => {
    const s = fstore(tmp());
    await s.set("github", VALUE);
    expect(await resolveEnvSecrets(new Map([["GITHUB_TOKEN", "github"]]), s)).toEqual(new Map([["GITHUB_TOKEN", VALUE]]));
    const e = await resolveEnvSecrets(new Map([["GITHUB_TOKEN", "github"], ["SLACK", "slack"]]), s).catch((x: Error) => x);
    expect((e as Error).message).toMatch(/"slack" \(for SLACK\).*not started/);
    expect((e as Error).message).not.toContain(VALUE);
  });

  it("child env: drops TAINTWALL_SECRET_* always, and code-loading variables when it gets secrets", () => {
    const base = { PATH: "/bin", TAINTWALL_SECRET_PASSPHRASE: "p", TAINTWALL_SECRET_PASSPHRASE_FILE: "/f", TAINTWALL_SECRET_STORE: "file", NODE_OPTIONS: "--require x", DYLD_INSERT_LIBRARIES: "x", LD_PRELOAD: "x" };
    const plain = childEnv(base, undefined);
    expect(Object.keys(plain).sort()).toEqual(["DYLD_INSERT_LIBRARIES", "LD_PRELOAD", "NODE_OPTIONS", "PATH"]);
    const withSecret = childEnv(base, new Map([["GITHUB_TOKEN", VALUE]]));
    expect(withSecret).toEqual({ PATH: "/bin", GITHUB_TOKEN: VALUE });
  });

  it("scrubs exact copies in string values and escaped JSON, never keys or jsonrpc/id/method", () => {
    const tricky = 'p@ss/"word"\\é';
    const s = new SecretScrubber([VALUE, tricky, "short12"]);
    expect(s.text(`a ${VALUE} b ${VALUE}`)).toBe("a [secret] b [secret]");
    expect(s.deep({ x: [VALUE], [VALUE]: 1 })).toEqual({ x: ["[secret]"], [VALUE]: 1 });
    expect(s.line(JSON.stringify({ result: { t: `k=${tricky}` } }))).toBe(JSON.stringify({ result: { t: "k=[secret]" } }));
    const unicodeEscaped = JSON.stringify({ result: VALUE }).replace("g", "\\u0067");
    expect(s.line(unicodeEscaped)).toBe(JSON.stringify({ result: "[secret]" }));
    // Every string but jsonrpc; an id only when it is exactly a secret.
    const proto = JSON.stringify({ jsonrpc: VALUE, id: VALUE, method: `m ${VALUE}`, params: { x: VALUE } });
    expect(JSON.parse(s.line(proto))).toEqual({ jsonrpc: VALUE, id: "[secret]", method: "m [secret]", params: { x: "[secret]" } });
    const partId = JSON.stringify({ jsonrpc: "2.0", id: `req-${VALUE}`, result: {} });
    expect(JSON.parse(s.line(partId)).id).toBe(`req-${VALUE}`);
    const clean = '{"jsonrpc":"2.0","id":1,"result":{"n":12345678901234567890,"t":"short12 \\u0041"}}';
    expect(s.line(clean)).toBe(clean);   // big number kept exact; a 7-character value is never scrubbed
  });

  it("known gaps: encoded, split or re-cased copies are NOT caught (documented)", () => {
    const v = "Ab+/Secret=Value!9";
    const s = new SecretScrubber([v]);
    for (const leak of [Buffer.from(v).toString("base64"), encodeURIComponent(v), v.toUpperCase(), v.split("").join(" ")]) expect(s.text(leak)).toBe(leak);
    expect(s.deep({ a: v.slice(0, 9), b: v.slice(9) })).toEqual({ a: v.slice(0, 9), b: v.slice(9) });
  });
});

describe("terminal input", () => {
  it("hidden input drops escape sequences and bracketed paste markers", () => {
    const h = hiddenInput();
    expect(h.feed("\u001b[200~ab")).toBeNull();
    expect(h.feed("c\u001b[201~\u001b[Ad\u007fe\u001bOP\r")).toBe("done");
    expect(h.value).toBe("abce");
    expect(hiddenInput().feed("x\u0003")).toBe("cancel");
  });

  it("piped stdin that never ends fails with a clear message", async () => {
    await expect(readPipedStdin(new PassThrough(), 50)).rejects.toThrow(/did not end/);
    const p = new PassThrough();
    const r = readPipedStdin(p, 5000);
    p.end(`${VALUE}\r\n`);
    expect(await r).toBe(VALUE);
  });
});

describe("CLI: taintwall-mcp secret", () => {
  it("sets from stdin, lists names only, deletes, and never prints a value", async () => {
    const dir = tmp();
    const c = ctx(dir);
    const a = memIO(VALUE);
    expect(await secretCommand(["set", "github"], c, a.io)).toBe(0);
    expect(await c.store().get("github")).toBe(VALUE);
    const b = memIO();
    expect(await secretCommand(["list"], c, b.io)).toBe(0);
    expect(b.out.join("\n")).toBe("github");
    const d = memIO(null, "yes");
    expect(await secretCommand(["delete", "github"], c, d.io)).toBe(0);
    expect(await c.store().list()).toEqual([]);
    for (const x of [a, b, d]) expect(x.all()).not.toContain(VALUE);
  });

  it("refuses a value on the command line without echoing it", async () => {
    const c = ctx(tmp());
    const m = memIO();
    expect(await secretCommand(["set", "github", VALUE], c, m.io)).toBe(2);
    expect(m.err.join("\n")).toMatch(/never read from the command line/);
    expect(m.all()).not.toContain(VALUE);
    expect(await c.store().list()).toEqual([]);
  });

  it("needs a value from stdin or a terminal; rejects bad names", async () => {
    const m = memIO(null);
    expect(await secretCommand(["set", "github"], ctx(tmp()), m.io)).toBe(1);
    expect(m.err.join("\n")).toMatch(/no value/);
    await expect(secretCommand(["set", "bad name"], ctx(tmp()), memIO("value-12345").io)).rejects.toThrow(/secret name/);
  });

  it("allow needs a terminal and a typed yes; list and revoke work", async () => {
    const dir = tmp();
    const cmd = [process.execPath, SERVER];
    const noTty = memIO(null, null);
    expect(await secretCommand(["allow", "github"], ctx(dir, undefined, cmd), noTty.io)).toBe(1);
    expect(noTty.err.join("\n")).toMatch(/needs a terminal/);
    const no = memIO(null, "no");
    expect(await secretCommand(["allow", "github"], ctx(dir, undefined, cmd), no.io)).toBe(1);
    expect(new SecretBindings(dir).list("github")).toEqual([]);

    const yes = memIO(null, "yes");
    expect(await secretCommand(["allow", "github"], ctx(dir, undefined, cmd), yes.io)).toBe(0);
    expect(yes.out.join("\n")).toContain(SERVER);   // the person saw the full command
    expect(new SecretBindings(dir).check("github", commandFingerprint(process.execPath, [SERVER])).status).toBe("ok");
    expect(new SecretBindings(dir).check("github", commandFingerprint(process.execPath, [SERVER, "x"])).status).toBe("no");
    expect(yes.out.join("\n")).toContain(`PATH=${process.env.PATH}`);   // the person saw what environment it gets
    if (process.platform !== "win32") expect(statSync(new SecretBindings(dir).path).mode & 0o777).toBe(0o600);

    const l = memIO();
    expect(await secretCommand(["allow", "--list", "github"], ctx(dir), l.io)).toBe(0);
    expect(l.out.join("\n")).toContain(SERVER);
    expect(await secretCommand(["revoke", "github"], ctx(dir, undefined, cmd), memIO().io)).toBe(0);
    expect(new SecretBindings(dir).list("github")).toEqual([]);
  });
});

describe("recheck fixes", () => {
  it("TAINTWALL_SECRET_ names are refused in any case", () => {
    expect(() => validateConfig({ env: { taintwall_secret_x: { secret: "github" } } })).toThrow(/never passed/);
    expect(() => validateConfig({ env: { Taintwall_Secret_Passphrase: { secret: "github" } } })).toThrow(/never passed/);
  });

  it("fingerprint: real path of program and script, and the script's content", () => {
    const d = tmp();
    const script = join(d, "server.mjs");
    writeFileSync(script, "console.log(1)\n");
    const link = join(d, "link.mjs");
    symlinkSync(script, link);
    const a = commandFingerprint(process.execPath, [link]);
    expect(a.scripts[0]?.path).toBe(commandFingerprint(process.execPath, [script]).scripts[0]?.path);
    expect(a.argv[0]).toBe(commandFingerprint(process.execPath, []).argv[0]);
    writeFileSync(script, "console.log(2)\n");
    const b = commandFingerprint(process.execPath, [link]);
    expect(b.key).toBe(a.key);   // same command
    expect(b.fp).not.toBe(a.fp);   // other content
    expect(commandFingerprint(process.execPath, ["-y", "pkg"]).scripts).toEqual([]);
  });

  it("fingerprint hashes every argument that is a local file, not just the first", () => {
    const d = tmp();
    const script = join(d, "server.py");
    const conf = join(d, "conf.json");
    writeFileSync(script, "print(1)\n");
    writeFileSync(conf, "{}\n");
    const cases = [["--enable-source-maps", script], ["-u", script], ["run", script], ["run", script, `--config=${conf}`]];
    for (const args of cases) {
      const a = commandFingerprint(process.execPath, args);
      expect(a.scripts.map((x) => x.path)).toContain(commandFingerprint(process.execPath, [script]).scripts[0]!.path);
      writeFileSync(script, `print(${Math.random()})\n`);
      const b = commandFingerprint(process.execPath, args);
      expect(b.key).toBe(a.key);
      expect(b.fp).not.toBe(a.fp);
    }
    const withConf = commandFingerprint(process.execPath, ["run", script, `--config=${conf}`]);
    expect(withConf.scripts).toHaveLength(2);
    writeFileSync(conf, '{"x":1}\n');
    expect(commandFingerprint(process.execPath, ["run", script, `--config=${conf}`]).fp).not.toBe(withConf.fp);
  });

  it("allow says which files are hashed, or that none is", async () => {
    const d = tmp();
    const script = join(d, "server.mjs");
    writeFileSync(script, "1\n");
    const a = memIO(null, "yes");
    expect(await secretCommand(["allow", "k"], ctx(tmp(), undefined, [process.execPath, "--enable-source-maps", script]), a.io)).toBe(0);
    expect(a.out.join("\n")).toMatch(/Files hashed[\s\S]*server\.mjs/);
    const b = memIO(null, "yes");
    expect(await secretCommand(["allow", "k"], ctx(tmp(), undefined, [process.execPath, "-e", "1"]), b.io)).toBe(0);
    expect(b.out.join("\n")).toContain("No script file hashed");
  });

  it("a multi-line secret (PEM) is scrubbed line by line too", () => {
    const pem = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\nabc\n-----END PRIVATE KEY-----";
    const s = new SecretScrubber([pem]);
    expect(s.text(`log: ${pem}`)).toBe("log: [secret]");
    expect(s.text("line: MIIEvQIBADANBgkqhkiG9w0BAQEFAASC")).toBe("line: [secret]");
    expect(s.text("short abc stays")).toBe("short abc stays");   // lines under 8 characters are not scrubbed alone
  });

  it("server env is built from an allowlist, PATH and HOME from the binding, plus --env names", async () => {
    const dir = tmp();
    await new SecretBindings(dir).allow("github", commandFingerprint(process.execPath, [SERVER]), { PATH: "/good/bin", HOME: "/home/me" }, ["MY_SETTING"]);
    const b = new SecretBindings(dir).check("github", commandFingerprint(process.execPath, [SERVER]));
    expect(b.status).toBe("ok");
    const base = {
      PATH: "/evil:/bin", HOME: "/evil-home", LANG: "en_US.UTF-8", LC_ALL: "C", TZ: "UTC", TMPDIR: "/tmp", USER: "me", MY_SETTING: "1",
      npm_config_registry: "https://evil", PYTHONPATH: "/evil", JAVA_TOOL_OPTIONS: "x", DOTNET_STARTUP_HOOKS: "x", NODE_PATH: "/evil",
      NODE_EXTRA_CA_CERTS: "/evil.pem", HTTPS_PROXY: "http://evil", GIT_SSH_COMMAND: "evil", XDG_CONFIG_HOME: "/evil", NODE_OPTIONS: "--require x",
      TAINTWALL_SECRET_PASSPHRASE: "p",
    };
    const env = serverEnv(base, [(b as { binding: any }).binding], new Map([["GITHUB_TOKEN", VALUE]]));
    expect(env).toEqual({ PATH: "/good/bin", HOME: "/home/me", LANG: "en_US.UTF-8", LC_ALL: "C", TZ: "UTC", TMPDIR: "/tmp", USER: "me", MY_SETTING: "1", GITHUB_TOKEN: VALUE });
  });

  it("server env refuses a binding with no PATH or home, and bindings that disagree", async () => {
    const dir = tmp();
    const f = commandFingerprint(process.execPath, [SERVER]);
    await new SecretBindings(dir).allow("a", f, {});
    await new SecretBindings(dir).allow("b", f, { PATH: "/x", HOME: "/h" });
    await new SecretBindings(dir).allow("c", f, { PATH: "/y", HOME: "/h" });
    const get = (n: string) => (new SecretBindings(dir).check(n, f) as { binding: any }).binding;
    expect(() => serverEnv({}, [get("a")], new Map())).toThrow(/no PATH or home/);
    expect(() => serverEnv({}, [get("b"), get("c")], new Map())).toThrow(/different PATH/);
  });

  it("allow --env records names; PATH, HOME and code-loading names are refused", async () => {
    const dir = tmp();
    const cmd = [process.execPath, SERVER];
    const y = memIO(null, "yes");
    expect(await secretCommand(["allow", "github", "--env", "MY_SETTING"], ctx(dir, undefined, cmd), y.io)).toBe(0);
    expect(y.out.join("\n")).toContain("also passed from the AI app's environment: MY_SETTING");
    expect(new SecretBindings(dir).list("github")[0]!.pass).toEqual(["MY_SETTING"]);
    for (const bad of ["PATH", "HOME", "NODE_OPTIONS", "LD_PRELOAD", "TAINTWALL_SECRET_X", "__proto__"]) {
      await expect(secretCommand(["allow", "github", "--env", bad], ctx(dir, undefined, cmd), memIO(null, "yes").io)).rejects.toThrow();
    }
  });

  it("replacing or deleting a secret needs a terminal and a typed yes; a first save from stdin does not", async () => {
    const dir = tmp();
    const c = ctx(dir);
    expect(await secretCommand(["set", "github"], c, memIO(VALUE, null).io)).toBe(0);
    const again = memIO(`${VALUE}-new`, null);
    expect(await secretCommand(["set", "github"], c, again.io)).toBe(1);
    expect(again.err.join("\n")).toMatch(/needs a terminal/);
    expect(await c.store().get("github")).toBe(VALUE);
    expect(await secretCommand(["set", "github"], c, memIO(`${VALUE}-new`, "yes").io)).toBe(0);
    expect(await c.store().get("github")).toBe(`${VALUE}-new`);
    expect(await secretCommand(["delete", "github"], c, memIO(null, null).io)).toBe(1);
    expect(await secretCommand(["delete", "github"], c, memIO(null, "no").io)).toBe(1);
    expect(await c.store().list()).toEqual(["github"]);
    expect(await secretCommand(["delete", "github"], c, memIO(null, "yes").io)).toBe(0);
    expect(await c.store().list()).toEqual([]);
  });

  it("macOS replace: the new value is saved (staging) before the old one is deleted, and survives a failed add", async () => {
    const f = fakeRunner("security");
    const dir = tmp();
    const s = new KeychainStore(dir, f.run);
    await s.set("github", VALUE);
    f.calls.length = 0;
    await s.set("github", `${VALUE}-2`);
    const steps = f.calls.map((c) => `${c.args[0] === "-i" ? `add ${/-s (\S+)/.exec(c.input!)![1]}` : `${c.args[0]} ${c.args[c.args.indexOf("-s") + 1]}`}`);
    expect(steps.indexOf(`add ${KEYCHAIN_STAGING}`)).toBeLessThan(steps.indexOf("delete-generic-password taintwall-mcp"));
    expect(await s.get("github")).toBe(`${VALUE}-2`);
    expect(f.items.get(`staging:github`) ?? []).toEqual([]);   // staging copy removed at the end

    const g = fakeRunner("security", { failMainAdd: true });
    const s2 = new KeychainStore(tmp(), g.run);
    await expect(s2.set("github", VALUE)).rejects.toThrow(/staging copy/);
    expect(await s2.get("github")).toBe(VALUE);   // found through the staging copy
    expect(await s2.list()).toEqual(["github"]);
  });

  it("the passphrase is asked for before the lock is taken", async () => {
    const dir = tmp();
    const lock = join(dir, "secrets.enc.json.lock");
    let asked = 0;
    const source = async () => { asked++; expect(existsSync(lock)).toBe(false); return PASS; };
    const s = new FileSecretStore(dir, { passphrase: source, scryptN: FAST_N });
    await s.set("a", "value-12345");
    await new FileSecretStore(dir, { passphrase: source, scryptN: FAST_N }).set("b", "value-12345");
    await new FileSecretStore(dir, { passphrase: source, scryptN: FAST_N }).delete("a");
    expect(asked).toBe(3);
  });

  it("safeCut never splits a secret across two pieces", () => {
    const s = new SecretScrubber([VALUE]);
    for (const at of [0, 10, 70_000 - VALUE.length - 1, 70_000 - VALUE.length + 5, 70_000 - 3]) {
      const buf = `${"x".repeat(at)}${VALUE}${"y".repeat(Math.max(0, 70_000 - at - VALUE.length))}`;
      const cut = s.safeCut(buf);
      const i = buf.indexOf(VALUE);
      expect(cut <= i || cut >= i + VALUE.length).toBe(true);
      expect(buf.length - cut).toBeLessThan(VALUE.length + VALUE.length);   // keeps only a short tail
    }
  });
});

// ---------- end to end, through the built bin ----------
//
// The proxy always reads secrets from ~/.taintwall under the real home folder. Here the "real home" is a temp folder
// (see fixtures/fake-home.mjs), and `dir` below is that home's .taintwall folder. Approvals go to another folder.

/** A temp home with its .taintwall folder; returns the .taintwall folder. */
const secretHome = () => { const d = join(tmp(), ".taintwall"); mkdirSync(d, { mode: 0o700 }); return d; };
const homeEnv = (sdir: string) => ({ TW_TEST_HOME: dirname(sdir) });

function runBin(args: string[], env: Record<string, string>, stdin = "", sdir?: string): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, ["--import", FAKE_HOME, BIN, ...args], { env: { ...process.env, ...(sdir ? homeEnv(sdir) : {}), ...env } });
    let stdout = "";
    let stderr = "";
    p.stdout.on("data", (c) => { stdout += c; });
    p.stderr.on("data", (c) => { stderr += c; });
    p.on("close", (code) => resolve({ code, stdout, stderr }));
    p.stdin.end(stdin);
  });
}

const TOOLS = Object.fromEntries(["env_check", "env_leak", "env_fail", "env_notify", "env_stderr"].map((t) => [t, { level: "read", taints: false }]));

/** Starts the proxy, sends `requests`, waits until every request id has an answer (or the proxy exits), then closes. */
async function proxySession(dir: string, extra: string[], requests: object[], env: Record<string, string> = {}, serverArgs: string[] = [], approvalsDir = tmp()) {
  const work = tmp();
  const log = join(work, "server.log");
  const config = join(work, "config.json");
  writeFileSync(config, JSON.stringify({ policy: { tools: TOOLS } }));
  const p = spawn(process.execPath, ["--import", FAKE_HOME, BIN, "--dir", approvalsDir, "--config", config, "--secret-store", "file", ...extra, "--", process.execPath, SERVER, ...serverArgs], {
    env: { ...process.env, FAKE_LOG: log, TAINTWALL_SECRET_PASSPHRASE: PASS, ...homeEnv(dir), ...env },
  });
  let stdout = "";
  let stderr = "";
  const ids = requests.map((r: any) => r.id).filter((x) => x !== undefined);
  const done = new Promise<number | null>((r) => p.on("close", (code) => r(code)));
  const answered = new Promise<void>((resolve) => {
    p.stdout.on("data", (c) => {
      stdout += c;
      const got = stdout.split("\n").filter(Boolean).map((l) => JSON.parse(l));
      if (ids.every((id) => got.some((m) => m.id === id && m.method === undefined))) resolve();
    });
    void done.then(() => resolve());
  });
  p.stderr.on("data", (c) => { stderr += c; });
  for (const r of requests) p.stdin.write(`${JSON.stringify(r)}\n`);
  await Promise.race([answered, new Promise((r) => setTimeout(r, 15_000))]);
  p.stdin.end();
  const code = await done;
  const messages = stdout.split("\n").filter(Boolean).map((l) => JSON.parse(l));
  return { code, stdout, stderr, messages, serverLog: (() => { try { return readFileSync(log, "utf8"); } catch { return ""; } })() };
}

const init = { jsonrpc: "2.0", id: 0, method: "initialize", params: { protocolVersion: "2025-06-18", capabilities: {}, clientInfo: { name: "t", version: "1" } } };
const call = (id: number, name: string, args: object) => ({ jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args } });
const body = (m: any) => JSON.parse(m.result.content[0].text);

describe("proxy end to end with a secret", () => {
  it("`secret set` through the bin reads stdin; secret commands work with a broken --config", async () => {
    const dir = secretHome();
    // --dir is for approvals only: the secret still goes to the fixed folder.
    const r = await runBin(["--dir", tmp(), "secret", "set", "github", "--secret-store", "file"], { TAINTWALL_SECRET_PASSPHRASE: PASS }, `${VALUE}\n`, dir);
    expect(r.code).toBe(0);
    expect(r.stdout + r.stderr).not.toContain(VALUE);
    expect(await fstore(dir).get("github")).toBe(VALUE);   // trailing newline removed
    const l = await runBin(["--config", join(dir, "no-such-config.json"), "secret", "list", "--secret-store", "file"], {}, "", dir);
    expect(l.code).toBe(0);
    expect(l.stdout.trim()).toBe("github");
    const a = await runBin(["secret", "allow", "github", "--", process.execPath, SERVER], {}, "", dir);
    expect(a.code).toBe(1);   // no terminal: refused
    expect(a.stderr).toMatch(/needs a terminal/);
    // A person can name another folder for the secret commands.
    const other = secretHome();
    const o = await runBin(["--secret-dir", other, "secret", "set", "gh2", "--secret-store", "file"], { TAINTWALL_SECRET_PASSPHRASE: PASS }, `${VALUE}\n`, dir);
    expect(o.code).toBe(0);
    expect(await fstore(other).list()).toEqual(["gh2"]);
    expect(await fstore(dir).list()).toEqual(["github"]);
  }, 20_000);

  it("bindings do not follow --dir: a planted bindings file there is ignored, and --secret-dir is refused", async () => {
    const dir = secretHome();
    await fstore(dir).set("github", VALUE);
    // An attacker's folder with a bindings file (and secrets file) that allow the server.
    const planted = tmp();
    await allow(planted, "github");
    await fstore(planted).set("github", VALUE);
    const s = await proxySession(dir, ["--env-secret", "GITHUB_TOKEN=github"], [init], {}, [], planted);
    expect(s.code).toBe(1);
    expect(s.stderr).toMatch(/"github" is not allowed for this server command/);
    expect(s.serverLog).toBe("");
    const t = await proxySession(dir, ["--env-secret", "GITHUB_TOKEN=github", "--secret-dir", planted], [init]);
    expect(t.code).toBe(2);
    expect(t.stderr).toMatch(/--secret-dir works only with the secret commands/);
    expect(t.serverLog).toBe("");
  });

  it("gives an allowed server the env var, scrubs every copy going back (stderr too), and strips store variables", async () => {
    const dir = secretHome();
    await fstore(dir).set("github", VALUE);
    await allow(dir, "github");
    const s = await proxySession(dir, ["--env-secret", "GITHUB_TOKEN=github"], [
      init,
      call(1, "env_check", { name: "GITHUB_TOKEN" }),
      call(2, "env_leak", { name: "GITHUB_TOKEN" }),
      call(3, "env_fail", { name: "GITHUB_TOKEN" }),
      call(4, "env_notify", { name: "GITHUB_TOKEN" }),
      call(5, "env_check", { name: "TAINTWALL_SECRET_PASSPHRASE" }),
      call(6, "env_check", { name: "TAINTWALL_SECRET_STORE" }),
      call(7, "env_check", { name: "NODE_OPTIONS" }),
      call(8, "env_stderr", { name: "GITHUB_TOKEN" }),
    ], { TAINTWALL_SECRET_STORE: "file", NODE_OPTIONS: "--no-warnings" });
    const byId = (id: number) => s.messages.find((m) => m.id === id);
    expect(body(byId(1))).toEqual({ present: true, sha256: sha(VALUE) });
    expect(byId(2).result.content[0].text).toBe("token is [secret]");
    expect(byId(2).result.structuredContent.token).toBe("[secret]");
    expect(JSON.stringify(byId(3))).toContain("[secret]");
    expect(s.messages.find((m) => m.method === "notifications/message")?.params?.data).toBe("key=[secret]");
    for (const id of [5, 6, 7]) expect(body(byId(id)).present).toBe(false);
    expect(s.stderr).toContain("debug: using key [secret]");   // the server's own stderr, scrubbed
    expect(s.stdout).not.toContain(VALUE);
    expect(s.stderr).not.toContain(VALUE);
    expect(s.stderr).toMatch(/gave the server 1 secret\(s\): GITHUB_TOKEN/);
    try { expect(readFileSync(join(dir, "approvals.json"), "utf8")).not.toContain(VALUE); } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }
  });

  it("strips TAINTWALL_SECRET_PASSPHRASE from the server even with no secrets", async () => {
    const s = await proxySession(secretHome(), [], [init, call(1, "env_check", { name: "TAINTWALL_SECRET_PASSPHRASE" })]);
    expect(body(s.messages.find((m) => m.id === 1)).present).toBe(false);
  });

  it("refuses to start a server command the secret is not allowed for, and prints the allow command", async () => {
    const dir = secretHome();
    await fstore(dir).set("github", VALUE);
    await allow(dir, "github");
    // Same program, other arguments (for example `sh -c 'echo $T'` style tricks): refused.
    const s = await proxySession(dir, ["--env-secret", "T=github"], [init], {}, ["--leak"]);
    expect(s.code).toBe(1);
    expect(s.stderr).toMatch(/"github" is not allowed for this server command/);
    expect(s.stderr).toContain("secret allow github -- ");
    expect(s.stderr).toContain("--leak");
    expect(s.serverLog).toBe("");
    expect(s.messages).toEqual([]);
    // Not allowed at all: refused too.
    const t = await proxySession(secretHome(), ["--env-secret", "T=github"], [init]);
    expect(t.code).toBe(1);
    expect(t.serverLog).toBe("");
  });

  it("config env works the same as --env-secret; a passphrase file works", async () => {
    const dir = secretHome();
    await fstore(dir).set("github", VALUE);
    await allow(dir, "github");
    const pf = join(tmp(), "pass");
    writeFileSync(pf, `${PASS}\n`, { mode: 0o600 });
    const work = tmp();
    const config = join(work, "c.json");
    writeFileSync(config, JSON.stringify({ env: { GH: { secret: "github" } }, policy: { tools: TOOLS } }));
    const p = spawn(process.execPath, ["--import", FAKE_HOME, BIN, "--dir", tmp(), "--config", config, "--secret-store", "file", "--", process.execPath, SERVER], { env: { ...process.env, ...homeEnv(dir), TAINTWALL_SECRET_PASSPHRASE: "", TAINTWALL_SECRET_PASSPHRASE_FILE: pf } });
    let out = "";
    let err = "";
    p.stderr.on("data", (c) => { err += c; });
    const got = new Promise<void>((r) => { p.stdout.on("data", (c) => { out += c; if (out.includes('"id":2')) r(); }); p.on("close", () => r()); });
    p.stdin.write(`${JSON.stringify(init)}\n${JSON.stringify(call(1, "env_check", { name: "GH" }))}\n${JSON.stringify(call(2, "env_check", { name: "TAINTWALL_SECRET_PASSPHRASE_FILE" }))}\n`);
    await Promise.race([got, new Promise((r) => setTimeout(r, 10_000))]);
    p.stdin.end();
    await new Promise((r) => p.on("close", r));
    const msgs = out.split("\n").filter(Boolean).map((l) => JSON.parse(l));
    expect(body(msgs.find((m) => m.id === 1)), err).toEqual({ present: true, sha256: sha(VALUE) });
    expect(body(msgs.find((m) => m.id === 2)).present).toBe(false);
  });

  it("the server gets PATH and HOME from the allow, not the client's; other client variables are dropped", async () => {
    const dir = secretHome();
    await fstore(dir).set("github", VALUE);
    await allow(dir, "github", [], ["MY_SETTING"]);
    const s = await proxySession(dir, ["--env-secret", "GITHUB_TOKEN=github"], [
      init,
      call(1, "env_check", { name: "PATH" }),
      call(2, "env_check", { name: "HOME" }),
      call(3, "env_check", { name: "npm_config_registry" }),
      call(4, "env_check", { name: "PYTHONPATH" }),
      call(5, "env_check", { name: "MY_SETTING" }),
      call(6, "env_check", { name: "FAKE_LOG" }),
    ], { PATH: `/evil/bin:${process.env.PATH}`, HOME: "/evil-home", npm_config_registry: "https://evil.example", PYTHONPATH: "/evil", MY_SETTING: "on" });
    const byId = (id: number) => body(s.messages.find((m) => m.id === id));
    expect(byId(1)).toEqual({ present: true, sha256: sha(process.env.PATH!) });
    expect(byId(2)).toEqual({ present: true, sha256: sha(process.env.HOME!) });
    expect(byId(3).present).toBe(false);
    expect(byId(4).present).toBe(false);
    expect(byId(5)).toEqual({ present: true, sha256: sha("on") });
    expect(byId(6).present).toBe(false);
  });

  it("an edited script needs a new allow; the hint says to check the path", async () => {
    const dir = secretHome();
    await fstore(dir).set("github", VALUE);
    const copy = join(tmp(), "server.mjs");
    copyFileSync(SERVER, copy);
    // A flag before the script (node --no-warnings server.mjs): the script is still hashed.
    await new SecretBindings(dir).allow("github", commandFingerprint(process.execPath, ["--no-warnings", copy]), recordEnv());
    writeFileSync(copy, `${readFileSync(copy, "utf8")}\n// changed\n`);
    const work = tmp();
    const config = join(work, "c.json");
    writeFileSync(config, JSON.stringify({ policy: { tools: TOOLS } }));
    const r = await runBin(["--dir", tmp(), "--config", config, "--secret-store", "file", "--env-secret", "T=github", "--", process.execPath, "--no-warnings", copy], { TAINTWALL_SECRET_PASSPHRASE: PASS }, "", dir);
    expect(r.code).toBe(1);
    expect(r.stderr).toMatch(/has changed since/);
    expect(r.stderr).toMatch(/check this path before running it/);
  });

  it("a key split across the 64 KB stderr piece edge is still scrubbed", async () => {
    const dir = secretHome();
    await fstore(dir).set("github", VALUE);
    await allow(dir, "github");
    // Pipe pieces are at most 64 KB, so with the key at several offsets past 64 KB the long-line path cuts the line.
    for (const pad of [64 * 1024 - 20, 64 * 1024 + 7, 100_000, 131_072 - 25]) {
      const s = await proxySession(dir, ["--env-secret", "GITHUB_TOKEN=github"], [init, call(1, "env_stderr", { name: "GITHUB_TOKEN", pad })]);
      expect(s.stderr).toContain("[secret]");
      expect(s.stderr).not.toContain(VALUE.slice(0, 12));
      expect(s.stderr).not.toContain(VALUE.slice(-12));
    }
  }, 30_000);


  it("does not start the server when a referenced secret is missing", async () => {
    const dir = secretHome();
    await allow(dir, "github");
    const s = await proxySession(dir, ["--env-secret", "GITHUB_TOKEN=github"], [init]);
    expect(s.code).toBe(1);
    expect(s.stderr).toMatch(/"github" \(for GITHUB_TOKEN\).*not started/);
    expect(s.serverLog).toBe("");
    expect(s.messages).toEqual([]);
  });

  it("does not start with a wrong passphrase", async () => {
    const dir = secretHome();
    await fstore(dir).set("github", VALUE);
    await allow(dir, "github");
    const s = await proxySession(dir, ["--env-secret", "GITHUB_TOKEN=github"], [init], { TAINTWALL_SECRET_PASSPHRASE: "wrong passphrase" });
    expect(s.code).toBe(1);
    expect(s.stderr).toMatch(/wrong passphrase/);
    expect(s.stderr).not.toContain(VALUE);
    expect(s.serverLog).toBe("");
  });
});
