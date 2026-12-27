// Key custody for the MCP proxy: the proxy holds API keys and passes each one only to the server it starts, so the
// AI client's config (and the model) never holds them.
//
//   taintwall-mcp secret set github        (asks for the value; never takes it from the command line)
//   taintwall-mcp secret list
//   taintwall-mcp secret delete github
//
// Three places to keep them, picked on their own (override with --secret-store or $TAINTWALL_SECRET_STORE):
//   keychain   macOS Keychain, through /usr/bin/security. The value goes in on stdin, never in argv.
//   libsecret  Linux Secret Service (GNOME Keyring, KWallet), through secret-tool. The value goes in on stdin.
//   file       An encrypted file in the taintwall folder: AES-256-GCM, key from a passphrase through scrypt.
//
// No value is ever printed, logged or put in an error. Names are kept in a plain index file (names only), so `list`
// works on every store.
import { spawn } from "node:child_process";
import { createCipheriv, createDecipheriv, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { existsSync, lstatSync, readFileSync } from "node:fs";
import { join, delimiter } from "node:path";
import { redactText } from "../redact.js";
import { checkPrivate, ensurePrivateDir, writeFileAtomic } from "../stores/file.js";

export const SECRET_NAME = /^[A-Za-z0-9_.-]{1,64}$/;
export const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
/** Values shorter than this are refused: they could not be scrubbed from output safely. */
export const MIN_SECRET_LENGTH = 4;
const MAX_SECRET_LENGTH = 64 * 1024;
export const KEYCHAIN_SERVICE = "taintwall-mcp";
const KEYCHAIN_PREFIX = "tw1:";

export type SecretStoreKind = "keychain" | "libsecret" | "file";
export const STORE_KINDS: SecretStoreKind[] = ["keychain", "libsecret", "file"];

export interface SecretStore {
  readonly kind: SecretStoreKind;
  get(name: string): Promise<string | undefined>;
  set(name: string, value: string): Promise<void>;
  delete(name: string): Promise<boolean>;
  list(): Promise<string[]>;
}

/** Runs a program without a shell. `input` goes to its stdin. Tests swap this for a fake. */
export type Runner = (cmd: string, args: string[], input?: string) => Promise<{ code: number; stdout: string; stderr: string }>;

export const defaultRunner: Runner = (cmd, args, input) => new Promise((resolve) => {
  const p = spawn(cmd, args, { stdio: ["pipe", "pipe", "pipe"] });
  let stdout = "";
  let stderr = "";
  p.stdout.setEncoding("utf8").on("data", (c: string) => { stdout += c; });
  p.stderr.setEncoding("utf8").on("data", (c: string) => { stderr += c; });
  p.on("error", (e) => resolve({ code: 127, stdout: "", stderr: (e as NodeJS.ErrnoException).code ?? e.message }));
  p.on("close", (code) => resolve({ code: code ?? 1, stdout, stderr }));
  p.stdin.on("error", () => { /* the program exited early; its exit code says why */ });
  p.stdin.end(input ?? "");
});

export function checkSecretName(name: string): void {
  if (typeof name !== "string" || !SECRET_NAME.test(name) || name === "__proto__") throw new Error(`taintwall-mcp: a secret name must be 1 to 64 letters, digits or _ . - (got ${JSON.stringify(String(name).slice(0, 70))})`);
}

export function checkSecretValue(value: string): void {
  if (value.length < MIN_SECRET_LENGTH) throw new Error(`taintwall-mcp: the value is empty or shorter than ${MIN_SECRET_LENGTH} characters; nothing was saved`);
  if (value.length > MAX_SECRET_LENGTH) throw new Error("taintwall-mcp: the value is longer than 64 KB; nothing was saved");
  if (value.includes("\0")) throw new Error("taintwall-mcp: the value holds a NUL character; nothing was saved");
}

/** A program's error output, safe to show: cut short, and run through redaction. */
const tidy = (s: string) => redactText(s.trim().split("\n")[0]?.slice(0, 200) ?? "").text;

// ---------- the names index (for the keychain and libsecret stores) ----------

class NameIndex {
  private readonly path: string;
  constructor(private readonly dir: string, kind: SecretStoreKind) { this.path = join(dir, `secrets-${kind}.json`); }
  read(): string[] {
    if (!existsSync(this.path)) return [];
    checkPrivate(this.path, lstatSync(this.path), "file");
    try {
      const v = JSON.parse(readFileSync(this.path, "utf8")) as { names?: unknown };
      return Array.isArray(v.names) ? v.names.filter((n): n is string => typeof n === "string" && SECRET_NAME.test(n)) : [];
    } catch { return []; }
  }
  write(names: string[]) {
    ensurePrivateDir(this.dir);
    writeFileAtomic(this.path, `${JSON.stringify({ version: 1, names: [...new Set(names)].sort() }, null, 2)}\n`);
  }
  add(name: string) { const n = this.read(); if (!n.includes(name)) this.write([...n, name]); }
  remove(name: string) { const n = this.read(); if (n.includes(name)) this.write(n.filter((x) => x !== name)); }
}

// ---------- macOS Keychain ----------

/** macOS Keychain through /usr/bin/security.
 *
 *  Writing: `security add-generic-password -w <value>` would put the value in argv, where `ps` shows it. Instead the
 *  command is sent on stdin to `security -i` (its own command prompt), with the value hex-encoded through -X. Nothing
 *  of the value is in argv. The stored data is "tw1:" + base64 of the value, so reading it back with `-w` always
 *  prints plain ASCII (security prints non-ASCII data as hex, which would be ambiguous). */
export class KeychainStore implements SecretStore {
  readonly kind = "keychain" as const;
  private readonly index: NameIndex;
  constructor(dir: string, private readonly run: Runner = defaultRunner, private readonly bin = "/usr/bin/security", private readonly keychain?: string) {
    this.index = new NameIndex(dir, "keychain");
  }
  private kc(): string[] { return this.keychain ? [this.keychain] : []; }

  async get(name: string): Promise<string | undefined> {
    checkSecretName(name);
    const r = await this.run(this.bin, ["find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", name, "-w", ...this.kc()]);
    if (r.code === 44) return undefined;   // errSecItemNotFound
    if (r.code !== 0) throw new Error(`taintwall-mcp: the macOS Keychain could not read secret "${name}" (${tidy(r.stderr) || `exit ${r.code}`})`);
    const data = r.stdout.replace(/\r?\n$/, "");
    if (!data.startsWith(KEYCHAIN_PREFIX)) throw new Error(`taintwall-mcp: Keychain item "${name}" was not saved by taintwall-mcp; set it again with: taintwall-mcp secret set ${name}`);
    return Buffer.from(data.slice(KEYCHAIN_PREFIX.length), "base64").toString("utf8");
  }

  async set(name: string, value: string): Promise<void> {
    checkSecretName(name);
    checkSecretValue(value);
    const hex = Buffer.from(KEYCHAIN_PREFIX + Buffer.from(value, "utf8").toString("base64"), "utf8").toString("hex");
    // The name is safe to quote: it is only letters, digits and _ . -
    const kc = this.keychain ? ` ${JSON.stringify(this.keychain)}` : "";
    const line = `add-generic-password -U -s ${KEYCHAIN_SERVICE} -a ${name} -l "taintwall-mcp ${name}" -X ${hex}${kc}\n`;
    const r = await this.run(this.bin, ["-i"], line);
    if (r.code !== 0 || /error|returned -\d+/i.test(r.stderr)) throw new Error(`taintwall-mcp: the macOS Keychain did not save secret "${name}" (${tidy(r.stderr) || `exit ${r.code}`})`);
    // `security -i` can exit 0 without saving, so read it back.
    if ((await this.get(name)) !== value) throw new Error(`taintwall-mcp: the macOS Keychain did not save secret "${name}"`);
    this.index.add(name);
  }

  async delete(name: string): Promise<boolean> {
    checkSecretName(name);
    const r = await this.run(this.bin, ["delete-generic-password", "-s", KEYCHAIN_SERVICE, "-a", name, ...this.kc()]);
    this.index.remove(name);
    if (r.code === 44) return false;
    if (r.code !== 0) throw new Error(`taintwall-mcp: the macOS Keychain could not delete secret "${name}" (${tidy(r.stderr) || `exit ${r.code}`})`);
    return true;
  }

  async list(): Promise<string[]> { return this.index.read(); }
}

// ---------- Linux libsecret ----------

/** Linux Secret Service through `secret-tool`. `secret-tool store` reads the value from stdin. */
export class LibsecretStore implements SecretStore {
  readonly kind = "libsecret" as const;
  private readonly index: NameIndex;
  constructor(dir: string, private readonly run: Runner = defaultRunner, private readonly bin = "secret-tool") {
    this.index = new NameIndex(dir, "libsecret");
  }
  private attrs(name: string) { return ["service", KEYCHAIN_SERVICE, "name", name]; }

  async get(name: string): Promise<string | undefined> {
    checkSecretName(name);
    const r = await this.run(this.bin, ["lookup", ...this.attrs(name)]);
    // secret-tool exits 1 with no output when nothing matches.
    if (r.code !== 0) {
      if (!r.stderr.trim()) return undefined;
      throw new Error(`taintwall-mcp: secret-tool could not read secret "${name}" (${tidy(r.stderr)})`);
    }
    return r.stdout.length ? r.stdout : undefined;
  }

  async set(name: string, value: string): Promise<void> {
    checkSecretName(name);
    checkSecretValue(value);
    const r = await this.run(this.bin, ["store", `--label=taintwall-mcp ${name}`, ...this.attrs(name)], value);
    if (r.code !== 0) throw new Error(`taintwall-mcp: secret-tool did not save secret "${name}" (${tidy(r.stderr) || `exit ${r.code}`})`);
    this.index.add(name);
  }

  async delete(name: string): Promise<boolean> {
    checkSecretName(name);
    const had = (await this.get(name)) !== undefined;
    const r = await this.run(this.bin, ["clear", ...this.attrs(name)]);
    this.index.remove(name);
    if (r.code !== 0 && r.stderr.trim()) throw new Error(`taintwall-mcp: secret-tool could not delete secret "${name}" (${tidy(r.stderr)})`);
    return had;
  }

  async list(): Promise<string[]> { return this.index.read(); }
}

// ---------- encrypted file ----------

interface Sealed { iv: string; ct: string; tag: string }
interface SecretFile {
  version: 1;
  kdf: { name: "scrypt"; N: number; r: number; p: number; salt: string };
  check: Sealed;
  entries: Record<string, Sealed>;
}

const SCRYPT = { N: 2 ** 15, r: 8, p: 1 };
const CHECK_TEXT = "taintwall-secrets";
const aad = (name: string | null) => Buffer.from(name === null ? "taintwall-secret:v1:check" : `taintwall-secret:v1:entry:${name}`, "utf8");

function seal(key: Buffer, text: string, name: string | null): Sealed {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  c.setAAD(aad(name));
  const ct = Buffer.concat([c.update(text, "utf8"), c.final()]);
  return { iv: iv.toString("base64"), ct: ct.toString("base64"), tag: c.getAuthTag().toString("base64") };
}

function open(key: Buffer, s: Sealed, name: string | null): string {
  const d = createDecipheriv("aes-256-gcm", key, Buffer.from(s.iv, "base64"));
  d.setAAD(aad(name));
  d.setAuthTag(Buffer.from(s.tag, "base64"));
  return Buffer.concat([d.update(Buffer.from(s.ct, "base64")), d.final()]).toString("utf8");
}

/** Where the passphrase comes from. `confirm` is true when a new file is being made (ask twice). Returns null when
 *  there is no way to get one (no env var and no terminal). */
export type PassphraseSource = (confirm: boolean) => Promise<string | null>;

export const envPassphrase: PassphraseSource = async () => process.env.TAINTWALL_SECRET_PASSPHRASE || null;

/** An encrypted file, `secrets.enc.json` in the taintwall folder (0600). Names are visible in it; values are not.
 *  Each value is sealed with AES-256-GCM under a key made from the passphrase with scrypt, and bound to its name. */
export class FileSecretStore implements SecretStore {
  readonly kind = "file" as const;
  readonly path: string;
  private key: Buffer | null = null;
  constructor(private readonly dir: string, private readonly passphrase: PassphraseSource = envPassphrase) {
    this.path = join(dir, "secrets.enc.json");
  }

  private read(): SecretFile | null {
    if (!existsSync(this.path)) return null;
    checkPrivate(this.path, lstatSync(this.path), "file");
    let v: SecretFile;
    try { v = JSON.parse(readFileSync(this.path, "utf8")) as SecretFile; } catch { throw new Error(`taintwall-mcp: ${this.path} is not valid JSON`); }
    if (v?.version !== 1 || v.kdf?.name !== "scrypt" || !v.check || typeof v.entries !== "object") throw new Error(`taintwall-mcp: ${this.path} is not a taintwall secrets file`);
    return v;
  }

  private async unlock(f: SecretFile | null): Promise<{ key: Buffer; file: SecretFile }> {
    const pass = await this.passphrase(f === null);
    if (!pass) throw new Error("taintwall-mcp: the encrypted secrets file needs a passphrase: set TAINTWALL_SECRET_PASSPHRASE, or run this in a terminal");
    if (f === null) {
      const salt = randomBytes(16);
      const key = scryptSync(pass, salt, 32, { ...SCRYPT, maxmem: 128 * SCRYPT.N * SCRYPT.r * 2 });
      return { key, file: { version: 1, kdf: { name: "scrypt", ...SCRYPT, salt: salt.toString("base64") }, check: seal(key, CHECK_TEXT, null), entries: {} } };
    }
    const { N, r, p, salt } = f.kdf;
    if (![N, r, p].every((x) => Number.isSafeInteger(x) && x > 0) || N > 2 ** 20 || r > 32 || p > 16) throw new Error(`taintwall-mcp: ${this.path} has unsafe scrypt settings`);
    const key = scryptSync(pass, Buffer.from(salt, "base64"), 32, { N, r, p, maxmem: 128 * N * r * 2 });
    let ok = false;
    try { const t = Buffer.from(open(key, f.check, null)); const want = Buffer.from(CHECK_TEXT); ok = t.length === want.length && timingSafeEqual(t, want); } catch { ok = false; }
    if (!ok) throw new Error("taintwall-mcp: wrong passphrase for the encrypted secrets file");
    return { key, file: f };
  }

  private async withKey(): Promise<{ key: Buffer; file: SecretFile | null }> {
    const f = this.read();
    if (this.key && f) return { key: this.key, file: f };
    if (!f) return { key: Buffer.alloc(0), file: null };
    const u = await this.unlock(f);
    this.key = u.key;
    return { key: u.key, file: u.file };
  }

  async get(name: string): Promise<string | undefined> {
    checkSecretName(name);
    const { key, file } = await this.withKey();
    const e = file?.entries[name];
    if (!file || !e || !Object.prototype.hasOwnProperty.call(file.entries, name)) return undefined;
    try { return open(key, e, name); } catch { throw new Error(`taintwall-mcp: secret "${name}" in ${this.path} is damaged or was changed`); }
  }

  async set(name: string, value: string): Promise<void> {
    checkSecretName(name);
    checkSecretValue(value);
    ensurePrivateDir(this.dir);
    let f = this.read();
    let key: Buffer;
    if (f === null) { const u = await this.unlock(null); f = u.file; key = u.key; }
    else key = this.key ?? (await this.unlock(f)).key;
    this.key = key;
    f.entries[name] = seal(key, value, name);
    writeFileAtomic(this.path, `${JSON.stringify(f, null, 2)}\n`);
  }

  async delete(name: string): Promise<boolean> {
    checkSecretName(name);
    const f = this.read();
    if (!f || !Object.prototype.hasOwnProperty.call(f.entries, name)) return false;
    // Deleting needs the passphrase too, so a wrong one can't remove a key.
    if (!this.key) this.key = (await this.unlock(f)).key;
    delete f.entries[name];
    writeFileAtomic(this.path, `${JSON.stringify(f, null, 2)}\n`);
    return true;
  }

  async list(): Promise<string[]> {
    const f = this.read();
    return f ? Object.keys(f.entries).filter((n) => SECRET_NAME.test(n)).sort() : [];
  }
}

// ---------- picking a store ----------

function onPath(bin: string): boolean {
  for (const d of (process.env.PATH ?? "").split(delimiter)) if (d && existsSync(join(d, bin))) return true;
  return false;
}

export interface StoreOptions {
  dir: string;
  /** keychain, libsecret or file. Default: $TAINTWALL_SECRET_STORE, else the best one this machine has. */
  kind?: string;
  run?: Runner;
  passphrase?: PassphraseSource;
}

/** macOS: the Keychain. Linux with secret-tool installed: libsecret. Anything else (Windows included): the file. */
export function defaultStoreKind(platform: NodeJS.Platform = process.platform): SecretStoreKind {
  if (platform === "darwin" && existsSync("/usr/bin/security")) return "keychain";
  if (platform === "linux" && onPath("secret-tool")) return "libsecret";
  return "file";
}

export function openSecretStore(o: StoreOptions): SecretStore {
  const kind = o.kind ?? process.env.TAINTWALL_SECRET_STORE ?? defaultStoreKind();
  if (kind === "keychain") return new KeychainStore(o.dir, o.run);
  if (kind === "libsecret") return new LibsecretStore(o.dir, o.run);
  if (kind === "file") return new FileSecretStore(o.dir, o.passphrase);
  throw new Error(`taintwall-mcp: unknown secret store "${String(kind).slice(0, 20)}" (use keychain, libsecret or file)`);
}

// ---------- using them ----------

/** Reads every secret an env map names. Fails closed: if one is missing, nothing starts. */
export async function resolveEnvSecrets(map: Record<string, string>, store: SecretStore): Promise<Record<string, string>> {
  const out: Record<string, string> = {};
  const missing: string[] = [];
  for (const [envName, secret] of Object.entries(map)) {
    if (!ENV_NAME.test(envName)) throw new Error(`taintwall-mcp: ${JSON.stringify(envName.slice(0, 70))} is not a valid environment variable name`);
    checkSecretName(secret);
    const v = await store.get(secret);
    if (v === undefined) missing.push(`"${secret}" (for ${envName})`);
    else out[envName] = v;
  }
  if (missing.length) throw new Error(`taintwall-mcp: secret ${missing.join(", ")} is not set in the ${store.kind} store, so the server was not started. Set it with: taintwall-mcp secret set <name>`);
  return out;
}

/** Parses `--env-secret GITHUB_TOKEN=github`. */
export function parseEnvSecret(spec: string): [string, string] {
  const eq = spec.indexOf("=");
  const envName = eq > 0 ? spec.slice(0, eq) : "";
  const secret = eq > 0 ? spec.slice(eq + 1) : "";
  if (!ENV_NAME.test(envName) || !SECRET_NAME.test(secret)) throw new Error(`--env-secret needs ENV_NAME=secret-name, for example --env-secret GITHUB_TOKEN=github`);
  return [envName, secret];
}

/** Replaces every exact copy of a secret value with [secret]. Works on text and on JSON lines (where a value can
 *  appear JSON-escaped). Values shorter than MIN_SECRET_LENGTH are never scrubbed (they are refused when set). */
export class SecretScrubber {
  private readonly values: string[];
  constructor(values: Iterable<string>) {
    // Longest first, so a secret that contains another is replaced whole.
    this.values = [...new Set([...values].filter((v) => v.length >= MIN_SECRET_LENGTH))].sort((a, b) => b.length - a.length);
  }
  get active(): boolean { return this.values.length > 0; }

  text(s: string): string {
    if (!this.values.length || typeof s !== "string") return s;
    let out = s;
    for (const v of this.values) if (out.includes(v)) out = out.split(v).join("[secret]");
    return out;
  }

  deep<T>(v: T): T {
    if (!this.values.length) return v;
    if (typeof v === "string") return this.text(v) as T;
    if (Array.isArray(v)) return v.map((x) => this.deep(x)) as T;
    if (v && typeof v === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(v)) out[this.text(k)] = this.deep(x);
      return out as T;
    }
    return v;
  }

  /** One JSON line. Unchanged (byte for byte) unless a secret is in it. */
  line(line: string): string {
    if (!this.values.length) return line;
    const escaped = this.values.some((v) => line.includes(JSON.stringify(v).slice(1, -1)) || line.includes(v));
    // A JSON writer may also escape characters (\u0041, \/): then only parsing shows the value.
    if (!escaped && !/\\[u/]/.test(line)) return line;
    let parsed: unknown;
    try { parsed = JSON.parse(line); } catch {
      let out = this.text(line);
      for (const v of this.values) out = out.split(JSON.stringify(v).slice(1, -1)).join("[secret]");
      return out;
    }
    const clean = this.deep(parsed);
    return JSON.stringify(clean) === JSON.stringify(parsed) ? line : JSON.stringify(clean);
  }
}
