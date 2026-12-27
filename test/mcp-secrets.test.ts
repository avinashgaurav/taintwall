// Key custody in the MCP proxy: the secret stores, the CLI, and the proxy giving a secret only to its server.
// Nothing here touches the real Keychain or Secret Service: those stores run against a fake `security` /
// `secret-tool` (the Runner), and the end-to-end tests use the encrypted file store in a temp folder.
import { describe, it, expect, beforeAll, afterEach } from "vitest";
import { spawn, execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { secretCommand, type CliIO } from "../src/mcp/cli.js";
import { validateConfig } from "../src/mcp/config.js";
import {
  checkSecretName, FileSecretStore, KeychainStore, LibsecretStore, openSecretStore, parseEnvSecret, resolveEnvSecrets,
  SecretScrubber, type Runner,
} from "../src/mcp/secrets.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
// Its own build folder, so it never races the other proxy test's build.
const OUT = join(ROOT, "node_modules", ".taintwall-mcp-secrets-test");
const BIN = join(OUT, "mcp", "bin.js");
const SERVER = join(ROOT, "test", "fixtures", "fake-mcp-server.mjs");
const VALUE = "ghp_Secr3tValue-for-tests_0123456789";
const PASS = "correct horse battery staple";
const sha = (s: string) => createHash("sha256").update(s).digest("hex");

beforeAll(() => {
  execFileSync(process.execPath, [join(ROOT, "node_modules", "typescript", "bin", "tsc"), "-p", join(ROOT, "tsconfig.build.json"), "--outDir", OUT, "--declaration", "false"], { stdio: "inherit" });
}, 120_000);

const temps: string[] = [];
const tmp = () => { const d = mkdtempSync(join(tmpdir(), "tw-sec-")); temps.push(d); return d; };
afterEach(() => { for (const d of temps.splice(0)) rmSync(d, { recursive: true, force: true }); });

const pass = (p: string) => async () => p;

function memIO(stdin: string | null = null) {
  const out: string[] = [];
  const err: string[] = [];
  const io: CliIO = { out: (t) => out.push(t), err: (t) => err.push(t), ask: async () => null, askHidden: async () => null, readStdin: async () => stdin };
  return { io, out, err };
}

/** A fake runner that records every call and answers like `security` / `secret-tool` would, from a map. */
function fakeRunner(kind: "security" | "secret-tool") {
  const items = new Map<string, string>();
  const calls: { cmd: string; args: string[]; input?: string }[] = [];
  const run: Runner = async (cmd, args, input) => {
    calls.push({ cmd, args, ...(input !== undefined ? { input } : {}) });
    if (kind === "security") {
      if (args[0] === "-i") {
        const m = /add-generic-password -U -s (\S+) -a (\S+) .* -X ([0-9a-f]+)/.exec(input ?? "");
        if (!m) return { code: 1, stdout: "", stderr: "bad command" };
        items.set(m[2]!, Buffer.from(m[3]!, "hex").toString("utf8"));
        return { code: 0, stdout: "", stderr: "" };
      }
      const acct = args[args.indexOf("-a") + 1]!;
      if (args[0] === "find-generic-password") return items.has(acct) ? { code: 0, stdout: `${items.get(acct)}\n`, stderr: "" } : { code: 44, stdout: "", stderr: "security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain." };
      if (args[0] === "delete-generic-password") return items.delete(acct) ? { code: 0, stdout: "password has been deleted.\n", stderr: "" } : { code: 44, stdout: "", stderr: "not found" };
    } else {
      const name = args[args.indexOf("name") + 1]!;
      if (args[0] === "store") { items.set(name, input ?? ""); return { code: 0, stdout: "", stderr: "" }; }
      if (args[0] === "lookup") return items.has(name) ? { code: 0, stdout: items.get(name)!, stderr: "" } : { code: 1, stdout: "", stderr: "" };
      if (args[0] === "clear") { items.delete(name); return { code: 0, stdout: "", stderr: "" }; }
    }
    return { code: 2, stdout: "", stderr: "unknown" };
  };
  return { run, calls, items };
}

describe("secret names and values", () => {
  it("accepts 1 to 64 letters, digits and _ . - only", () => {
    for (const ok of ["github", "a", "GITHUB_TOKEN", "slack.bot-1", "x".repeat(64)]) expect(() => checkSecretName(ok)).not.toThrow();
    for (const bad of ["", "x".repeat(65), "with space", "a/b", "a;b", "$(id)", "__proto__", "ключ", "a\nb"]) expect(() => checkSecretName(bad)).toThrow(/secret name/);
  });

  it("refuses empty and very short values", async () => {
    const s = new FileSecretStore(tmp(), pass(PASS));
    await expect(s.set("k", "")).rejects.toThrow(/shorter/);
    await expect(s.set("k", "abc")).rejects.toThrow(/shorter/);
  });

  it("parses --env-secret and refuses bad specs", () => {
    expect(parseEnvSecret("GITHUB_TOKEN=github")).toEqual(["GITHUB_TOKEN", "github"]);
    for (const bad of ["GITHUB_TOKEN", "=github", "1BAD=github", "OK=bad name", "OK="]) expect(() => parseEnvSecret(bad)).toThrow(/ENV_NAME=secret-name/);
  });

  it("config env takes only secret names, never plain values", () => {
    expect(validateConfig({ env: { GITHUB_TOKEN: { secret: "github" } } }).env).toEqual({ GITHUB_TOKEN: { secret: "github" } });
    expect(() => validateConfig({ env: { GITHUB_TOKEN: "ghp_plainvalue" } })).toThrow(/secret set/);
    expect(() => validateConfig({ env: { GITHUB_TOKEN: { secret: "bad name" } } })).toThrow(/secret name/);
    expect(() => validateConfig({ env: { "BAD-NAME": { secret: "github" } } })).toThrow(/environment variable/);
    expect(() => validateConfig({ env: { T: { secret: "github", value: "x" } } })).toThrow(/unknown setting/);
  });
});

describe("encrypted file store", () => {
  it("round trips, keeps the file private and the value out of it, and fails on a wrong passphrase", async () => {
    const dir = tmp();
    const s = new FileSecretStore(dir, pass(PASS));
    await s.set("github", VALUE);
    await s.set("slack", "xoxb-another-value-1234");
    expect(await s.get("github")).toBe(VALUE);
    expect(await s.get("missing")).toBeUndefined();
    expect(await new FileSecretStore(dir).list()).toEqual(["github", "slack"]);   // names need no passphrase
    const raw = readFileSync(s.path, "utf8");
    expect(raw).not.toContain(VALUE);
    expect(raw).not.toContain(Buffer.from(VALUE).toString("base64"));
    if (process.platform !== "win32") expect(statSync(s.path).mode & 0o777).toBe(0o600);

    const again = new FileSecretStore(dir, pass(PASS));
    expect(await again.get("github")).toBe(VALUE);
    const wrong = new FileSecretStore(dir, pass("wrong passphrase"));
    await expect(wrong.get("github")).rejects.toThrow(/wrong passphrase/);
    await expect(wrong.set("other", "value-1234")).rejects.toThrow(/wrong passphrase/);
    await expect(wrong.delete("github")).rejects.toThrow(/wrong passphrase/);
    expect(await again.get("github")).toBe(VALUE);
  });

  it("detects a value moved to another name (each value is bound to its name)", async () => {
    const dir = tmp();
    const s = new FileSecretStore(dir, pass(PASS));
    await s.set("a", "value-a-1234");
    await s.set("b", "value-b-1234");
    const f = JSON.parse(readFileSync(s.path, "utf8"));
    f.entries.b = f.entries.a;
    writeFileSync(s.path, JSON.stringify(f), { mode: 0o600 });
    await expect(new FileSecretStore(dir, pass(PASS)).get("b")).rejects.toThrow(/damaged/);
  });

  it("needs a passphrase", async () => {
    await expect(new FileSecretStore(tmp(), async () => null).set("k", "value-1234")).rejects.toThrow(/passphrase/);
  });

  it("deletes", async () => {
    const s = new FileSecretStore(tmp(), pass(PASS));
    await s.set("k", "value-1234");
    expect(await s.delete("k")).toBe(true);
    expect(await s.delete("k")).toBe(false);
    expect(await s.get("k")).toBeUndefined();
  });
});

describe("keychain and libsecret stores (faked, never the real ones)", () => {
  it("macOS: the value goes to `security -i` on stdin, hex-encoded, and is never in argv", async () => {
    const f = fakeRunner("security");
    const s = new KeychainStore(tmp(), f.run);
    const value = `${VALUE} with "quotes" and é`;
    await s.set("github", value);
    expect(await s.get("github")).toBe(value);
    expect(await s.list()).toEqual(["github"]);
    const set = f.calls[0]!;
    expect(set.cmd).toBe("/usr/bin/security");
    expect(set.args).toEqual(["-i"]);
    for (const c of f.calls) {
      const argv = c.args.join(" ");
      expect(argv).not.toContain(VALUE);
      expect(argv).not.toContain(Buffer.from(value).toString("base64"));
      expect(argv).not.toMatch(/[0-9a-f]{40}/);   // no hex copy either
    }
    expect(set.input).not.toContain(VALUE);   // only a hex copy on stdin
    expect(await s.get("nope")).toBeUndefined();
    expect(await s.delete("github")).toBe(true);
    expect(await s.list()).toEqual([]);
  });

  it("macOS: refuses a Keychain item that taintwall did not write", async () => {
    const f = fakeRunner("security");
    f.items.set("other", "plain");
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
  });

  it("picks a store by name, and refuses an unknown one", () => {
    const dir = tmp();
    expect(openSecretStore({ dir, kind: "file" }).kind).toBe("file");
    expect(openSecretStore({ dir, kind: "keychain", run: fakeRunner("security").run }).kind).toBe("keychain");
    expect(openSecretStore({ dir, kind: "libsecret", run: fakeRunner("secret-tool").run }).kind).toBe("libsecret");
    expect(() => openSecretStore({ dir, kind: "vault" })).toThrow(/unknown secret store/);
  });
});

describe("resolving and scrubbing", () => {
  it("fails closed when a referenced secret is missing, naming it but never a value", async () => {
    const s = new FileSecretStore(tmp(), pass(PASS));
    await s.set("github", VALUE);
    expect(await resolveEnvSecrets({ GITHUB_TOKEN: "github" }, s)).toEqual({ GITHUB_TOKEN: VALUE });
    const e = await resolveEnvSecrets({ GITHUB_TOKEN: "github", SLACK: "slack" }, s).catch((x: Error) => x);
    expect(e).toBeInstanceOf(Error);
    expect((e as Error).message).toMatch(/"slack" \(for SLACK\).*not started/);
    expect((e as Error).message).not.toContain(VALUE);
  });

  it("scrubs exact copies in text, objects and JSON lines (escaped too), and leaves clean lines byte for byte", () => {
    const tricky = 'p@ss/"word"\\é';
    const s = new SecretScrubber([VALUE, tricky, "ab"]);
    expect(s.text(`a ${VALUE} b ${VALUE}`)).toBe("a [secret] b [secret]");
    expect(s.deep({ x: [VALUE], [VALUE]: 1 })).toEqual({ x: ["[secret]"], "[secret]": 1 });
    expect(s.line(JSON.stringify({ t: `k=${tricky}` }))).toBe(JSON.stringify({ t: "k=[secret]" }));
    const unicodeEscaped = JSON.stringify({ t: VALUE }).replace("g", "\\u0067");
    expect(s.line(unicodeEscaped)).toBe(JSON.stringify({ t: "[secret]" }));
    const clean = '{"jsonrpc":"2.0","id":1,"result":{"n":12345678901234567890,"t":"ab \\u0041"}}';
    expect(s.line(clean)).toBe(clean);   // big number kept exact; "ab" is too short to scrub
  });
});

describe("CLI: taintwall-mcp secret", () => {
  it("sets from stdin, lists names only, deletes, and never prints a value", async () => {
    const store = new FileSecretStore(tmp(), pass(PASS));
    const a = memIO(VALUE);
    expect(await secretCommand(["set", "github"], store, a.io)).toBe(0);
    expect(await store.get("github")).toBe(VALUE);
    const b = memIO();
    expect(await secretCommand(["list"], store, b.io)).toBe(0);
    expect(b.out.join("\n")).toBe("github");
    const c = memIO();
    expect(await secretCommand(["delete", "github"], store, c.io)).toBe(0);
    expect(await store.list()).toEqual([]);
    for (const x of [a, b, c]) expect([...x.out, ...x.err].join("\n")).not.toContain(VALUE);
  });

  it("refuses a value on the command line without echoing it", async () => {
    const store = new FileSecretStore(tmp(), pass(PASS));
    const m = memIO();
    expect(await secretCommand(["set", "github", VALUE], store, m.io)).toBe(2);
    expect(m.err.join("\n")).toMatch(/never read from the command line/);
    expect([...m.out, ...m.err].join("\n")).not.toContain(VALUE);
    expect(await store.list()).toEqual([]);
  });

  it("needs a value from stdin or a terminal", async () => {
    const m = memIO(null);
    expect(await secretCommand(["set", "github"], new FileSecretStore(tmp(), pass(PASS)), m.io)).toBe(1);
    expect(m.err.join("\n")).toMatch(/no value/);
  });

  it("rejects bad names", async () => {
    await expect(secretCommand(["set", "bad name"], new FileSecretStore(tmp(), pass(PASS)), memIO("value-1234").io)).rejects.toThrow(/secret name/);
  });
});

// ---------- end to end, through the built bin ----------

function runBin(args: string[], env: Record<string, string>, stdin = ""): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve) => {
    const p = spawn(process.execPath, [BIN, ...args], { env: { ...process.env, ...env } });
    let stdout = "";
    let stderr = "";
    p.stdout.on("data", (c) => { stdout += c; });
    p.stderr.on("data", (c) => { stderr += c; });
    p.on("close", (code) => resolve({ code, stdout, stderr }));
    p.stdin.end(stdin);
  });
}

/** Starts the proxy, sends `lines`, waits until every request id has an answer (or the proxy exits), then closes. */
async function proxySession(dir: string, extra: string[], requests: object[], env: Record<string, string> = {}) {
  const work = tmp();
  const log = join(work, "server.log");
  const config = join(work, "config.json");
  writeFileSync(config, JSON.stringify({ policy: { tools: { env_check: { level: "read", taints: false }, env_leak: { level: "read", taints: false }, env_fail: { level: "read", taints: false }, env_notify: { level: "read", taints: false } } } }));
  const p = spawn(process.execPath, [BIN, "--dir", dir, "--config", config, "--secret-store", "file", ...extra, "--", process.execPath, SERVER], {
    env: { ...process.env, FAKE_LOG: log, TAINTWALL_SECRET_PASSPHRASE: PASS, ...env },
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

describe("proxy end to end with a secret", () => {
  it("`secret set` through the bin reads stdin, and the value is not in argv or the output", async () => {
    const dir = tmp();
    const r = await runBin(["--dir", dir, "secret", "set", "github", "--secret-store", "file"], { TAINTWALL_SECRET_PASSPHRASE: PASS }, `${VALUE}\n`);
    expect(r.code).toBe(0);
    expect(r.stdout + r.stderr).not.toContain(VALUE);
    expect(await new FileSecretStore(dir, pass(PASS)).get("github")).toBe(VALUE);   // trailing newline removed
    const l = await runBin(["--dir", dir, "secret", "list", "--secret-store", "file"], {});
    expect(l.stdout.trim()).toBe("github");
  });

  it("gives the server the env var, scrubs every copy going back, and never logs it", async () => {
    const dir = tmp();
    await new FileSecretStore(dir, pass(PASS)).set("github", VALUE);
    const s = await proxySession(dir, ["--env-secret", "GITHUB_TOKEN=github"], [
      init,
      call(1, "env_check", { name: "GITHUB_TOKEN" }),
      call(2, "env_leak", { name: "GITHUB_TOKEN" }),
      call(3, "env_fail", { name: "GITHUB_TOKEN" }),
      call(4, "env_notify", { name: "GITHUB_TOKEN" }),
      call(5, "env_check", { name: "TAINTWALL_SECRET_PASSPHRASE_NOT_SET" }),
    ]);
    const byId = (id: number) => s.messages.find((m) => m.id === id);
    const check = JSON.parse(byId(1).result.content[0].text);
    expect(check).toEqual({ present: true, sha256: sha(VALUE) });
    // A server that hands the value back: every copy is scrubbed, in text, structured content and errors.
    expect(byId(2).result.content[0].text).toBe("token is [secret]");
    expect(byId(2).result.structuredContent.token).toBe("[secret]");
    expect(JSON.stringify(byId(3))).toContain("[secret]");
    const note = s.messages.find((m) => m.method === "notifications/message");
    expect(note?.params?.data).toBe("key=[secret]");
    expect(JSON.parse(byId(5).result.content[0].text).present).toBe(false);
    expect(s.stdout).not.toContain(VALUE);
    expect(s.stderr).not.toContain(VALUE);
    expect(s.stderr).toMatch(/gave the server 1 secret\(s\): GITHUB_TOKEN/);
    // The approvals file never holds it either.
    try { expect(readFileSync(join(dir, "approvals.json"), "utf8")).not.toContain(VALUE); } catch (e) { if ((e as NodeJS.ErrnoException).code !== "ENOENT") throw e; }
  });

  it("config env works the same as --env-secret", async () => {
    const dir = tmp();
    await new FileSecretStore(dir, pass(PASS)).set("github", VALUE);
    const work = tmp();
    const config = join(work, "c.json");
    writeFileSync(config, JSON.stringify({ env: { GH: { secret: "github" } }, policy: { tools: { env_check: { level: "read", taints: false } } } }));
    const p = spawn(process.execPath, [BIN, "--dir", dir, "--config", config, "--secret-store", "file", "--", process.execPath, SERVER], { env: { ...process.env, TAINTWALL_SECRET_PASSPHRASE: PASS } });
    let out = "";
    const got = new Promise<void>((r) => p.stdout.on("data", (c) => { out += c; if (out.includes('"id":1')) r(); }));
    p.stdin.write(`${JSON.stringify(init)}\n${JSON.stringify(call(1, "env_check", { name: "GH" }))}\n`);
    await Promise.race([got, new Promise((r) => setTimeout(r, 10_000))]);
    p.stdin.end();
    await new Promise((r) => p.on("close", r));
    const msg = out.split("\n").filter(Boolean).map((l) => JSON.parse(l)).find((m) => m.id === 1);
    expect(JSON.parse(msg.result.content[0].text)).toEqual({ present: true, sha256: sha(VALUE) });
  });

  it("does not start the server when a referenced secret is missing", async () => {
    const dir = tmp();
    const s = await proxySession(dir, ["--env-secret", "GITHUB_TOKEN=github"], [init]);
    expect(s.code).toBe(1);
    expect(s.stderr).toMatch(/"github" \(for GITHUB_TOKEN\).*not started/);
    expect(s.serverLog).toBe("");   // the server never ran
    expect(s.messages).toEqual([]);
  });

  it("does not start with a wrong passphrase", async () => {
    const dir = tmp();
    await new FileSecretStore(dir, pass(PASS)).set("github", VALUE);
    const s = await proxySession(dir, ["--env-secret", "GITHUB_TOKEN=github"], [init], { TAINTWALL_SECRET_PASSPHRASE: "wrong" });
    expect(s.code).toBe(1);
    expect(s.stderr).toMatch(/wrong passphrase/);
    expect(s.stderr).not.toContain(VALUE);
    expect(s.serverLog).toBe("");
  });
});
