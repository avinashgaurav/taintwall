// Key custody for the MCP proxy: the proxy holds API keys and passes each one only to a server command you allowed,
// so the AI client's config does not hold them.
//
//   taintwall-mcp secret set github                       (asks for the value; never takes it from the command line)
//   taintwall-mcp secret allow github -- <server command>  (in a terminal: which server may get it)
//   taintwall-mcp secret list | delete github
//
// Three places to keep them, picked on their own (override with --secret-store or $TAINTWALL_SECRET_STORE):
//   keychain   macOS Keychain, through /usr/bin/security. The value goes in on stdin, never in argv.
//   libsecret  Linux Secret Service (GNOME Keyring, KWallet), through secret-tool. The value goes in on stdin.
//   file       An encrypted file in the taintwall folder: AES-256-GCM, key from a passphrase through scrypt.
//
// Names are kept in a plain index file (names only), so `list` works on every store.
import { spawn } from "node:child_process";
import { createCipheriv, createDecipheriv, createHash, randomBytes, scryptSync, timingSafeEqual } from "node:crypto";
import { accessSync, constants, existsSync, lstatSync, readFileSync, realpathSync, statSync } from "node:fs";
import { userInfo } from "node:os";
import { delimiter, isAbsolute, join, resolve } from "node:path";
import { redactText } from "../redact.js";
import { checkPrivate, ensurePrivateDir, withFileLock, writeFileAtomic } from "../stores/file.js";

export const SECRET_NAME = /^[A-Za-z0-9_.-]{1,64}$/;
export const ENV_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/;
/** Names that could touch an object's prototype: refused for secrets and variables alike. */
export const RESERVED_NAMES = new Set(["__proto__", "constructor", "prototype"]);
/** Values shorter than this are refused: a short value could not be scrubbed from output safely. */
export const MIN_SECRET_LENGTH = 8;
const MAX_SECRET_LENGTH = 64 * 1024;
export const MIN_PASSPHRASE_LENGTH = 8;
export const KEYCHAIN_SERVICE = "taintwall-mcp";
const KEYCHAIN_PREFIX = "tw1:";
/** Where a new value waits while an old one is replaced. */
export const KEYCHAIN_STAGING = "taintwall-mcp-staging";
/** macOS: new Keychain items trust no app, so macOS asks you each time one is read. One-line switch; `secret set
 *  --no-prompt` opts out per item. */
export const KEYCHAIN_PROMPT_ON_READ_DEFAULT = true;
/** Variables never passed to the server: they unlock the secret store. */
export const SECRET_ENV_PREFIX = "TAINTWALL_SECRET_";
/** Variables that make a program load extra code. Removed from the server's environment when it gets a secret, so a
 *  changed client config can't run its own code inside an allowed server. */
const CODE_LOADING_ENV = /^(NODE_OPTIONS|LD_PRELOAD|LD_AUDIT|LD_LIBRARY_PATH|DYLD_.*|PYTHONSTARTUP|PERL5OPT|RUBYOPT|BASH_ENV|ENV)$/;

/** For tests and trial runs: a scratch folder for secrets instead of ~/.taintwall. While it is set, the store there is
 *  always the encrypted file (never the Keychain or libsecret), so a config that points it at a planted folder reaches
 *  only secrets that folder holds, never your real ones. */
export const SECRET_DIR_ENV = "TAINTWALL_SECRET_DIR";

/** Where secrets, their name index and their bindings live: ~/.taintwall under your real home folder (from the user
 *  database, not $HOME). It does not follow --dir, $TAINTWALL_DIR or $HOME: those come from the client's config, and a
 *  changed config must not point the proxy at a planted bindings file that unlocks your real keys. The one exception
 *  is $TAINTWALL_SECRET_DIR, which forces the file store (see SECRET_DIR_ENV). */
export function secretDir(): string {
  const o = process.env[SECRET_DIR_ENV];
  if (!o) return join(userInfo().homedir, ".taintwall");
  const dir = resolve(o);
  // It must already be a private folder of yours: not a link, not someone else's, not open to other users.
  let st;
  try { st = lstatSync(dir); } catch { throw new Error(`taintwall-mcp: ${SECRET_DIR_ENV} names ${dir}, which does not exist. Make it with: mkdir -m 700 <folder>`); }
  if (!st.isDirectory()) throw new Error(`taintwall-mcp: ${SECRET_DIR_ENV} must name a folder (not a file or a link): ${dir}`);
  if (process.platform !== "win32") {
    const uid = process.getuid?.();
    if (uid !== undefined && st.uid !== uid) throw new Error(`taintwall-mcp: ${SECRET_DIR_ENV} names a folder that belongs to another user: ${dir}`);
    if ((st.mode & 0o077) !== 0) throw new Error(`taintwall-mcp: ${SECRET_DIR_ENV} names a folder other users can open; run chmod 700 on ${dir}`);
  }
  return dir;
}

export type SecretStoreKind = "keychain" | "libsecret" | "file";

export interface SetOptions {
  /** macOS Keychain only: ask in a dialog each time the value is read. Default KEYCHAIN_PROMPT_ON_READ_DEFAULT. */
  promptOnRead?: boolean;
}

export interface SecretStore {
  readonly kind: SecretStoreKind;
  get(name: string): Promise<string | undefined>;
  set(name: string, value: string, opts?: SetOptions): Promise<void>;
  delete(name: string): Promise<boolean>;
  list(): Promise<string[]>;
}

/** Runs a program without a shell. `input` goes to its stdin. Tests swap this for a fake. */
export type Runner = (cmd: string, args: string[], input?: string) => Promise<{ code: number; stdout: string; stderr: string }>;

export const defaultRunner: Runner = (cmd, args, input) => new Promise((done) => {
  const p = spawn(cmd, args, { stdio: ["pipe", "pipe", "pipe"] });
  let stdout = "";
  let stderr = "";
  p.stdout.setEncoding("utf8").on("data", (c: string) => { stdout += c; });
  p.stderr.setEncoding("utf8").on("data", (c: string) => { stderr += c; });
  p.on("error", (e) => done({ code: 127, stdout: "", stderr: (e as NodeJS.ErrnoException).code ?? e.message }));
  p.on("close", (code) => done({ code: code ?? 1, stdout, stderr }));
  p.stdin.on("error", () => { /* the program exited early; its exit code says why */ });
  p.stdin.end(input ?? "");
});

export function checkSecretName(name: string): void {
  if (typeof name !== "string" || !SECRET_NAME.test(name) || RESERVED_NAMES.has(name)) throw new Error(`taintwall-mcp: a secret name must be 1 to 64 letters, digits or _ . - (and not __proto__, constructor or prototype); got ${JSON.stringify(String(name).slice(0, 70))}`);
}

export function checkEnvName(name: string): void {
  if (typeof name !== "string" || !ENV_NAME.test(name) || RESERVED_NAMES.has(name)) throw new Error(`taintwall-mcp: ${JSON.stringify(String(name).slice(0, 70))} is not a valid environment variable name`);
  if (name.toUpperCase().startsWith(SECRET_ENV_PREFIX)) throw new Error(`taintwall-mcp: ${name}: variables starting with ${SECRET_ENV_PREFIX} are never passed to the server`);
}

export function checkSecretValue(value: string): void {
  if (value.length < MIN_SECRET_LENGTH) throw new Error(`taintwall-mcp: the value is empty or shorter than ${MIN_SECRET_LENGTH} characters; nothing was saved`);
  if (value.length > MAX_SECRET_LENGTH) throw new Error("taintwall-mcp: the value is longer than 64 KB; nothing was saved");
  if (value.includes("\0")) throw new Error("taintwall-mcp: the value holds a NUL character; nothing was saved");
}

/** A program's error output, safe to show: one line, cut short, and run through redaction. */
const tidy = (s: string) => redactText(s.trim().split("\n")[0]?.slice(0, 200) ?? "").text;
const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

/** Reads a small JSON file that must be private to this user. Undefined when it does not exist. */
function readPrivateJson(path: string): unknown {
  let st;
  try { st = lstatSync(path); } catch (e) { if ((e as NodeJS.ErrnoException).code === "ENOENT") return undefined; throw e; }
  if (!st.isFile()) throw new Error(`taintwall-mcp: ${path} is not a plain file`);
  checkPrivate(path, st, "file");
  try { return JSON.parse(readFileSync(path, "utf8")); } catch { throw new Error(`taintwall-mcp: ${path} is damaged; fix or delete it`); }
}

// ---------- the names index (for the keychain and libsecret stores) ----------

class NameIndex {
  private readonly path: string;
  constructor(private readonly dir: string, kind: SecretStoreKind) { this.path = join(dir, `secrets-${kind}.json`); }
  read(): string[] {
    const v = readPrivateJson(this.path) as { names?: unknown } | undefined;
    return v && Array.isArray(v.names) ? v.names.filter((n): n is string => typeof n === "string" && SECRET_NAME.test(n) && !RESERVED_NAMES.has(n)) : [];
  }
  has(name: string) { return this.read().includes(name); }
  private change(fn: (names: string[]) => string[]) {
    ensurePrivateDir(this.dir);
    return withFileLock(`${this.path}.lock`, () => {
      const before = this.read();
      const after = [...new Set(fn(before))].sort();
      if (after.join("\n") !== before.join("\n")) writeFileAtomic(this.path, `${JSON.stringify({ version: 1, names: after }, null, 2)}\n`);
    });
  }
  add(name: string) { return this.change((n) => [...n, name]); }
  remove(name: string) { return this.change((n) => n.filter((x) => x !== name)); }
}

// ---------- macOS Keychain ----------

/** macOS Keychain through /usr/bin/security.
 *
 *  Writing: `security add-generic-password -w <value>` would put the value in argv, where `ps` shows it. Instead the
 *  command is sent on stdin to `security -i` (its own command prompt), with the value hex-encoded through -X. Nothing
 *  of the value is in argv. The stored data is "tw1:" + base64 of the value, so reading it back with `-w` always
 *  prints plain ASCII (security prints non-ASCII data as hex, which would be ambiguous).
 *
 *  By default the item trusts no app (`-T ""`), so macOS asks you each time it is read. */
export class KeychainStore implements SecretStore {
  readonly kind = "keychain" as const;
  private readonly index: NameIndex;
  constructor(dir: string, private readonly run: Runner = defaultRunner, private readonly bin = "/usr/bin/security", private readonly keychain?: string) {
    this.index = new NameIndex(dir, "keychain");
  }
  private kc(): string[] { return this.keychain ? [this.keychain] : []; }
  private ids(name: string, service = KEYCHAIN_SERVICE) { return ["-s", service, "-a", name]; }

  async get(name: string): Promise<string | undefined> {
    checkSecretName(name);
    let r = await this.run(this.bin, ["find-generic-password", ...this.ids(name), "-w", ...this.kc()]);
    // A replace that stopped half way leaves the new value under the staging service: use it.
    if (r.code === 44) r = await this.run(this.bin, ["find-generic-password", ...this.ids(name, KEYCHAIN_STAGING), "-w", ...this.kc()]);
    if (r.code === 44) return undefined;   // errSecItemNotFound
    if (r.code !== 0) throw new Error(`taintwall-mcp: the macOS Keychain did not give secret "${name}" (${tidy(r.stderr) || `exit ${r.code}`}). If macOS asked, choose Allow.`);
    const data = r.stdout.replace(/\r?\n$/, "");
    if (!data.startsWith(KEYCHAIN_PREFIX)) throw new Error(`taintwall-mcp: Keychain item "${name}" was not saved by taintwall-mcp; set it again with: taintwall-mcp secret set ${name}`);
    return Buffer.from(data.slice(KEYCHAIN_PREFIX.length), "base64").toString("utf8");
  }

  /** True when an item exists. Reads only its attributes, which never needs the value (and never asks). */
  private async exists(name: string, service = KEYCHAIN_SERVICE): Promise<boolean> {
    const r = await this.run(this.bin, ["find-generic-password", ...this.ids(name, service), ...this.kc()]);
    if (r.code === 44) return false;
    if (r.code !== 0) throw new Error(`taintwall-mcp: the macOS Keychain could not look up "${name}" (${tidy(r.stderr) || `exit ${r.code}`})`);
    return true;
  }

  /** Adds one item through `security -i` (the value hex-encoded on stdin, never in argv) and checks it is there. */
  private async add(name: string, value: string, prompt: boolean, service: string): Promise<void> {
    const hex = Buffer.from(KEYCHAIN_PREFIX + Buffer.from(value, "utf8").toString("base64"), "utf8").toString("hex");
    // The name is safe unquoted: only letters, digits and _ . -
    const kc = this.keychain ? ` ${JSON.stringify(this.keychain)}` : "";
    const line = `add-generic-password -s ${service} -a ${name} -l "taintwall-mcp ${name}"${prompt ? ' -T ""' : ""} -X ${hex}${kc}\n`;
    const r = await this.run(this.bin, ["-i"], line);
    if (r.code !== 0 || /error|returned -\d+/i.test(r.stderr)) throw new Error(`taintwall-mcp: the macOS Keychain did not save secret "${name}" (${tidy(r.stderr) || `exit ${r.code}`})`);
    // `security -i` can exit 0 without saving, so check it is there.
    if (!(await this.exists(name, service))) throw new Error(`taintwall-mcp: the macOS Keychain did not save secret "${name}"`);
  }

  /** Saves a value. A replace never updates in place (that asks macOS for access, and keeps the old access setting):
   *  the new value is saved under a staging service first, then the old item is deleted and the new one added, then
   *  the staging copy goes. If it stops part way, the value is still found (get() falls back to the staging copy). */
  async set(name: string, value: string, opts: SetOptions = {}): Promise<void> {
    checkSecretName(name);
    checkSecretValue(value);
    const prompt = opts.promptOnRead ?? KEYCHAIN_PROMPT_ON_READ_DEFAULT;
    // The name goes in the index first, so a saved key is never hidden from `list`.
    await this.index.add(name);
    let staged = false;
    try {
      await this.removeAll(name, KEYCHAIN_STAGING);
      await this.add(name, value, prompt, KEYCHAIN_STAGING);
      staged = true;
      await this.removeAll(name);
      await this.add(name, value, prompt, KEYCHAIN_SERVICE);
      await this.removeAll(name, KEYCHAIN_STAGING);
    } catch (e) {
      // Keep the index true to the Keychain: no item, no name.
      const left = (await this.exists(name).catch(() => true)) || (await this.exists(name, KEYCHAIN_STAGING).catch(() => true));
      if (!left) await this.index.remove(name).catch(() => {});
      if (staged) throw new Error(`${(e as Error).message}. The new value is kept as a staging copy and is still used; run secret set ${name} again`);
      throw e;
    }
  }

  /** Deletes every item with this name (there can be copies). True if there was one. */
  private async removeAll(name: string, service = KEYCHAIN_SERVICE): Promise<boolean> {
    let had = false;
    for (let i = 0; i < 20; i++) {
      const r = await this.run(this.bin, ["delete-generic-password", ...this.ids(name, service), ...this.kc()]);
      if (r.code === 44) return had;
      if (r.code !== 0) throw new Error(`taintwall-mcp: the macOS Keychain could not delete secret "${name}" (${tidy(r.stderr) || `exit ${r.code}`})`);
      had = true;
    }
    throw new Error(`taintwall-mcp: the macOS Keychain still holds copies of "${name}" after 20 deletes`);
  }

  async delete(name: string): Promise<boolean> {
    checkSecretName(name);
    const had = await this.removeAll(name);
    await this.removeAll(name, KEYCHAIN_STAGING);
    await this.index.remove(name);   // only after the Keychain says it is gone
    return had;
  }

  async list(): Promise<string[]> { return this.index.read(); }
}

// ---------- Linux libsecret ----------

function libsecretError(what: string, name: string, stderr: string, code: number): Error {
  if (/locked/i.test(stderr)) return new Error(`taintwall-mcp: secret-tool could not ${what} secret "${name}": the keyring is locked. Unlock it (log in to your desktop session) and try again`);
  if (/dismiss|cancel/i.test(stderr)) return new Error(`taintwall-mcp: secret-tool could not ${what} secret "${name}": the unlock prompt was dismissed`);
  return new Error(`taintwall-mcp: secret-tool could not ${what} secret "${name}" (${tidy(stderr) || `exit ${code}`})`);
}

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
    // Not found: exit 1 with nothing on stderr. Anything on stderr is a real problem (locked, dismissed).
    if (r.code !== 0) {
      if (!r.stderr.trim()) return undefined;
      throw libsecretError("read", name, r.stderr, r.code);
    }
    return r.stdout.length ? r.stdout : undefined;
  }

  async set(name: string, value: string): Promise<void> {
    checkSecretName(name);
    checkSecretValue(value);
    const listed = this.index.has(name);
    await this.index.add(name);
    const r = await this.run(this.bin, ["store", `--label=taintwall-mcp ${name}`, ...this.attrs(name)], value);
    if (r.code !== 0) {
      if (!listed) await this.index.remove(name).catch(() => {});
      throw libsecretError("save", name, r.stderr, r.code);
    }
  }

  async delete(name: string): Promise<boolean> {
    checkSecretName(name);
    const had = (await this.get(name)) !== undefined;
    const r = await this.run(this.bin, ["clear", ...this.attrs(name)]);
    if (r.code !== 0 && r.stderr.trim()) throw libsecretError("delete", name, r.stderr, r.code);
    await this.index.remove(name);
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

/** scrypt cost for new files. Old files keep the cost they were made with. */
export const SCRYPT_N = 2 ** 17;
/** The most memory a file's scrypt settings may ask for (so a planted file can't ask for gigabytes). */
const SCRYPT_MAX_MEM = 256 * 1024 * 1024;
const CHECK_TEXT = "taintwall-secrets";
const aad = (name: string | null) => Buffer.from(name === null ? "taintwall-secret:v1:check" : `taintwall-secret:v1:entry:${name}`, "utf8");

function seal(key: Buffer, text: string, name: string | null): Sealed {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  c.setAAD(aad(name));
  const ct = Buffer.concat([c.update(text, "utf8"), c.final()]);
  return { iv: iv.toString("base64"), ct: ct.toString("base64"), tag: c.getAuthTag().toString("base64") };
}

function unseal(key: Buffer, s: Sealed, name: string | null): string {
  const d = createDecipheriv("aes-256-gcm", key, Buffer.from(s.iv, "base64"));
  d.setAAD(aad(name));
  d.setAuthTag(Buffer.from(s.tag, "base64"));
  return Buffer.concat([d.update(Buffer.from(s.ct, "base64")), d.final()]).toString("utf8");
}

function scrypt(pass: string, salt: Buffer, N: number, r: number, p: number): Buffer {
  return scryptSync(pass, salt, 32, { N, r, p, maxmem: 2 * 128 * N * r + 1024 * 1024 });
}

/** Where the passphrase comes from. `creating` is true when a new file is being made (ask twice). Null when there is
 *  no way to get one. */
export type PassphraseSource = (creating: boolean) => Promise<string | null>;

/** Reads a passphrase file: it must be a plain file that belongs to you and that nobody else can open. */
export function readPassphraseFile(path: string): string {
  const abs = resolve(path);
  let st;
  try { st = lstatSync(abs); } catch (e) { throw new Error(`taintwall-mcp: cannot read the passphrase file ${abs}: ${(e as NodeJS.ErrnoException).code ?? "error"}`); }
  if (!st.isFile()) throw new Error(`taintwall-mcp: the passphrase file ${abs} is not a plain file`);
  checkPrivate(abs, st, "file");
  return readFileSync(abs, "utf8").replace(/\r?\n$/, "");
}

/** $TAINTWALL_SECRET_PASSPHRASE, else the file named by $TAINTWALL_SECRET_PASSPHRASE_FILE, else null. */
export const envPassphrase: PassphraseSource = async () => {
  if (process.env.TAINTWALL_SECRET_PASSPHRASE) return process.env.TAINTWALL_SECRET_PASSPHRASE;
  if (process.env.TAINTWALL_SECRET_PASSPHRASE_FILE) return readPassphraseFile(process.env.TAINTWALL_SECRET_PASSPHRASE_FILE) || null;
  return null;
};

export interface FileStoreOptions {
  passphrase?: PassphraseSource;
  /** scrypt cost for a new file. Default SCRYPT_N. Lower only in tests. */
  scryptN?: number;
}

/** An encrypted file, `secrets.enc.json` in the taintwall folder (0600). Names are visible in it; values are not.
 *  Each value is sealed with AES-256-GCM under a key made from the passphrase with scrypt, and bound to its name.
 *  Every change happens under a lock file. */
export class FileSecretStore implements SecretStore {
  readonly kind = "file" as const;
  readonly path: string;
  private cache: { salt: string; key: Buffer } | null = null;
  private readonly passphrase: PassphraseSource;
  private readonly scryptN: number;
  constructor(private readonly dir: string, opts: FileStoreOptions | PassphraseSource = {}) {
    const o = typeof opts === "function" ? { passphrase: opts } : opts;
    this.passphrase = o.passphrase ?? envPassphrase;
    this.scryptN = o.scryptN ?? SCRYPT_N;
    this.path = join(dir, "secrets.enc.json");
  }

  private read(): SecretFile | null {
    const v = readPrivateJson(this.path) as SecretFile | undefined;
    if (v === undefined) return null;
    if (!v || v.version !== 1 || v.kdf?.name !== "scrypt" || typeof v.kdf.salt !== "string" || !v.check || !v.entries || typeof v.entries !== "object" || Array.isArray(v.entries)) throw new Error(`taintwall-mcp: ${this.path} is not a taintwall secrets file`);
    return v;
  }

  /** The key for an existing file, checked against the file's check value. */
  private async keyFor(f: SecretFile): Promise<Buffer> {
    if (this.cache && this.cache.salt === f.kdf.salt) return this.cache.key;
    const { N, r, p, salt } = f.kdf;
    const pow2 = Number.isSafeInteger(N) && N > 1 && (N & (N - 1)) === 0;
    if (!pow2 || !Number.isSafeInteger(r) || r < 1 || !Number.isSafeInteger(p) || p < 1 || p > 4 || 128 * N * r > SCRYPT_MAX_MEM) throw new Error(`taintwall-mcp: ${this.path} has unsafe scrypt settings`);
    const pass = await this.passphrase(false);
    if (!pass) throw new Error("taintwall-mcp: the encrypted secrets file needs a passphrase: set TAINTWALL_SECRET_PASSPHRASE or TAINTWALL_SECRET_PASSPHRASE_FILE, or run this in a terminal");
    const key = scrypt(pass, Buffer.from(salt, "base64"), N, r, p);
    let ok = false;
    try { const t = Buffer.from(unseal(key, f.check, null)); const want = Buffer.from(CHECK_TEXT); ok = t.length === want.length && timingSafeEqual(t, want); } catch { ok = false; }
    if (!ok) throw new Error("taintwall-mcp: wrong passphrase for the encrypted secrets file");
    this.cache = { salt, key };
    return key;
  }

  private async create(): Promise<{ file: SecretFile; key: Buffer }> {
    const pass = await this.passphrase(true);
    if (!pass) throw new Error("taintwall-mcp: the encrypted secrets file needs a passphrase: set TAINTWALL_SECRET_PASSPHRASE or TAINTWALL_SECRET_PASSPHRASE_FILE, or run this in a terminal");
    if (pass.length < MIN_PASSPHRASE_LENGTH) throw new Error(`taintwall-mcp: the passphrase must be at least ${MIN_PASSPHRASE_LENGTH} characters; nothing was saved`);
    const salt = randomBytes(16);
    const kdf = { name: "scrypt" as const, N: this.scryptN, r: 8, p: 1, salt: salt.toString("base64") };
    const key = scrypt(pass, salt, kdf.N, kdf.r, kdf.p);
    this.cache = { salt: kdf.salt, key };
    return { key, file: { version: 1, kdf, check: seal(key, CHECK_TEXT, null), entries: {} } };
  }

  async get(name: string): Promise<string | undefined> {
    checkSecretName(name);
    const f = this.read();
    if (!f || !own(f.entries, name)) return undefined;
    const key = await this.keyFor(f);
    try { return unseal(key, f.entries[name]!, name); } catch { throw new Error(`taintwall-mcp: secret "${name}" in ${this.path} is damaged or was changed`); }
  }

  async set(name: string, value: string): Promise<void> {
    checkSecretName(name);
    checkSecretValue(value);
    ensurePrivateDir(this.dir);
    // The passphrase is asked for before the lock is taken, so a person typing never holds it. If the file changed
    // meanwhile (made by another process), try again.
    for (let attempt = 0; attempt < 5; attempt++) {
      const before = this.read();
      const prepared = before ? { file: null, key: await this.keyFor(before) } : await this.create();
      const salt = before ? before.kdf.salt : prepared.file!.kdf.salt;
      const done = await withFileLock(`${this.path}.lock`, () => {
        const cur = this.read();
        if (cur ? cur.kdf.salt !== salt : before !== null) return false;
        const file = cur ?? prepared.file!;
        file.entries[name] = seal(prepared.key, value, name);
        writeFileAtomic(this.path, `${JSON.stringify(file, null, 2)}\n`);
        return true;
      });
      if (done) return;
    }
    throw new Error(`taintwall-mcp: ${this.path} kept changing; try again`);
  }

  async delete(name: string): Promise<boolean> {
    checkSecretName(name);
    const before = this.read();
    if (!before || !own(before.entries, name)) return false;
    // Deleting needs the passphrase too, so a wrong one can't remove a key. Asked for before the lock.
    await this.keyFor(before);
    return withFileLock(`${this.path}.lock`, () => {
      const f = this.read();
      if (!f || !own(f.entries, name)) return false;
      if (f.kdf.salt !== before.kdf.salt) throw new Error(`taintwall-mcp: ${this.path} changed; try again`);
      delete f.entries[name];
      writeFileAtomic(this.path, `${JSON.stringify(f, null, 2)}\n`);
      return true;
    });
  }

  async list(): Promise<string[]> {
    const f = this.read();
    return f ? Object.keys(f.entries).filter((n) => SECRET_NAME.test(n) && !RESERVED_NAMES.has(n)).sort() : [];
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
  let kind = o.kind ?? process.env.TAINTWALL_SECRET_STORE ?? defaultStoreKind();
  if (process.env[SECRET_DIR_ENV] && resolve(o.dir) === secretDir()) {
    if (o.kind !== undefined && o.kind !== "file") throw new Error("taintwall-mcp: with TAINTWALL_SECRET_DIR set, only the file store is used");
    kind = "file";
  }
  if (kind === "keychain") return new KeychainStore(o.dir, o.run);
  if (kind === "libsecret") return new LibsecretStore(o.dir, o.run);
  if (kind === "file") return new FileSecretStore(o.dir, o.passphrase ? { passphrase: o.passphrase } : {});
  throw new Error(`taintwall-mcp: unknown secret store "${String(kind).slice(0, 20)}" (use keychain, libsecret or file)`);
}

// ---------- which server may get which secret ----------

/** Finds a command the way spawn will (PATH from `env`), so the program that runs is the one that was allowed. A
 *  command not found is returned as given. */
export function resolveCommand(command: string, env: NodeJS.ProcessEnv = process.env, cwd = process.cwd()): string {
  if (isAbsolute(command)) return command;
  if (command.includes("/") || (process.platform === "win32" && command.includes("\\"))) return resolve(cwd, command);
  const exts = process.platform === "win32" ? ["", ...(env.PATHEXT ?? ".EXE;.CMD;.BAT;.COM").split(";").filter(Boolean)] : [""];
  for (const d of (env.PATH ?? "").split(delimiter)) {
    if (!d) continue;
    for (const e of exts) {
      const c = join(d, command + e);
      try {
        if (!statSync(c).isFile()) continue;
        if (process.platform !== "win32") accessSync(c, constants.X_OK);
        return c;
      } catch { /* not this one */ }
    }
  }
  return command;
}

const sha256 = (b: string | Buffer) => createHash("sha256").update(b).digest("hex");
const real = (p: string) => { try { return realpathSync(p); } catch { return p; } };

export interface Fingerprint {
  /** The program's real path (links followed) and the arguments: what is shown and what runs. */
  argv: string[];
  /** A hash of argv: the same command, whatever its files hold. */
  key: string;
  /** A hash of argv plus the content of every argument that is a local file: what an allow binds to. */
  fp: string;
  /** When the first argument is a local file (node server.js): its real path and sha256. */
  scripts: { path: string; sha256: string }[];
}

/** The program (found on PATH, links followed) and its arguments, and hashes of them. When the first argument is a
 *  local file, its content is hashed too, so an edited script needs a new allow. Modules a script imports, and
 *  packages npx downloads, are not hashed. */
export function commandFingerprint(command: string, args: string[], env: NodeJS.ProcessEnv = process.env, cwd = process.cwd()): Fingerprint {
  const argv = [real(resolveCommand(command, env, cwd)), ...args];
  const key = sha256(JSON.stringify(argv));
  // Every argument that is a local file (also the value of --flag=file): `node --enable-source-maps server.js`,
  // `python -u server.py`, `deno run server.ts`.
  const scripts: Fingerprint["scripts"] = [];
  const seen = new Set<string>();
  for (const a of args) {
    for (const cand of [a, ...(a.startsWith("-") && a.includes("=") ? [a.slice(a.indexOf("=") + 1)] : [])]) {
      if (!cand) continue;
      const p = resolve(cwd, cand);
      try {
        if (!statSync(p).isFile()) continue;
        const rp = real(p);
        if (seen.has(rp)) continue;
        seen.add(rp);
        scripts.push({ path: rp, sha256: sha256(readFileSync(p)) });
      } catch { /* not a local file */ }
    }
  }
  return { argv, key, fp: scripts.length ? sha256(JSON.stringify([argv, scripts])) : key, scripts };
}

/** Quotes a command for showing it to a person to copy into a POSIX shell. */
export function shellQuote(argv: string[]): string {
  return argv.map((a) => /^[\w./:=@%+,-]+$/.test(a) ? a : `'${a.replace(/'/g, `'\\''`)}'`).join(" ");
}

/** The environment recorded when a command is allowed: PATH and the home folder, from the terminal that ran allow. */
export interface BindingEnv { PATH?: string; HOME?: string; USERPROFILE?: string }

export interface Binding {
  key: string;
  fp: string;
  command: string[];
  scripts: { path: string; sha256: string }[];
  /** Used as is for the server, never the client's. */
  env: BindingEnv;
  /** Extra variables passed through from the proxy's environment (secret allow --env NAME). */
  pass: string[];
  at: number;
}

/** Variables that may never be passed with --env: they unlock the store, are recorded, or load code. */
export function checkPassName(name: string): void {
  checkEnvName(name);
  const u = name.toUpperCase();
  if (u === "PATH" || u === "HOME" || u === "USERPROFILE") throw new Error(`taintwall-mcp: ${name} is recorded when you allow a command; it is not passed with --env`);
  if (CODE_LOADING_ENV.test(u)) throw new Error(`taintwall-mcp: ${name} makes programs load extra code; it is never passed to a server that gets a secret`);
}

/** What `secret allow` records from the terminal it runs in. */
export function recordEnv(env: NodeJS.ProcessEnv = process.env): BindingEnv {
  const out: BindingEnv = {};
  if (env.PATH) out.PATH = env.PATH;
  if (env.HOME) out.HOME = env.HOME;
  if (process.platform === "win32" && env.USERPROFILE) out.USERPROFILE = env.USERPROFILE;
  return out;
}

export type BindingCheck = { status: "ok"; binding: Binding } | { status: "changed"; binding: Binding } | { status: "no" };

/** Which server commands may get which secret: `secret-bindings.json` in the secrets folder (0600). */
export class SecretBindings {
  readonly path: string;
  constructor(private readonly dir: string) { this.path = join(dir, "secret-bindings.json"); }

  private read(): Map<string, Binding[]> {
    const v = readPrivateJson(this.path) as { bindings?: unknown } | undefined;
    const out = new Map<string, Binding[]>();
    if (!v || typeof v.bindings !== "object" || v.bindings === null) return out;
    for (const [name, list] of Object.entries(v.bindings)) {
      if (!SECRET_NAME.test(name) || RESERVED_NAMES.has(name) || !Array.isArray(list)) continue;
      out.set(name, list.filter((b): b is Binding => b && typeof b.fp === "string" && typeof b.key === "string" && Array.isArray(b.command)).map((b) => ({
        ...b,
        env: b.env && typeof b.env === "object" ? b.env : {},
        scripts: Array.isArray(b.scripts) ? b.scripts : [],
        pass: Array.isArray(b.pass) ? b.pass.filter((n: unknown): n is string => typeof n === "string") : [],
      })));
    }
    return out;
  }

  private write(m: Map<string, Binding[]>) {
    const bindings: Record<string, Binding[]> = Object.create(null);
    for (const [k, v] of [...m.entries()].sort()) if (v.length) bindings[k] = v;
    writeFileAtomic(this.path, `${JSON.stringify({ version: 1, bindings }, null, 2)}\n`);
  }

  list(name: string): Binding[] { checkSecretName(name); return this.read().get(name) ?? []; }

  /** ok: allowed. changed: this command was allowed, but its program or script is not the same now. no: never. */
  check(name: string, f: Fingerprint): BindingCheck {
    const list = this.list(name);
    const exact = list.find((b) => b.fp === f.fp);
    if (exact) return { status: "ok", binding: exact };
    const same = list.find((b) => b.key === f.key);
    return same ? { status: "changed", binding: same } : { status: "no" };
  }

  /** Allows a command (replacing an older allow of the same command). */
  async allow(name: string, f: Fingerprint, env: BindingEnv, pass: string[] = []): Promise<void> {
    checkSecretName(name);
    for (const n of pass) checkPassName(n);
    ensurePrivateDir(this.dir);
    await withFileLock(`${this.path}.lock`, () => {
      const m = this.read();
      const list = (m.get(name) ?? []).filter((b) => b.key !== f.key);
      m.set(name, [...list, { key: f.key, fp: f.fp, command: f.argv, scripts: f.scripts, env, pass: [...new Set(pass)].sort(), at: Date.now() }]);
      this.write(m);
    });
  }

  async revoke(name: string, f: Fingerprint): Promise<boolean> {
    checkSecretName(name);
    if (!existsSync(this.path)) return false;
    return withFileLock(`${this.path}.lock`, () => {
      const m = this.read();
      const list = m.get(name) ?? [];
      const next = list.filter((b) => b.key !== f.key);
      if (next.length === list.length) return false;
      m.set(name, next);
      this.write(m);
      return true;
    });
  }
}

/** Variables a server that gets a secret still inherits from the proxy: locale, time zone, temp folder, user name,
 *  shell and terminal, and on Windows the system folders. Everything else comes from the binding. */
const SAFE_ENV = /^(LANG|LANGUAGE|LC_[A-Z_]+|TZ|TMPDIR|TEMP|TMP|USER|LOGNAME|USERNAME|SHELL|TERM)$/;
const WINDOWS_ENV = /^(SYSTEMROOT|COMSPEC|PATHEXT|WINDIR|SYSTEMDRIVE)$/;

/** The environment for a server that gets secrets. It is not the proxy's (which the client's config controls): only
 *  SAFE_ENV, the names the binding passes, PATH and the home folder recorded in the binding, and the secrets. */
export function serverEnv(base: NodeJS.ProcessEnv, bindings: Binding[], secrets: Map<string, string>): NodeJS.ProcessEnv {
  const first = bindings[0];
  if (!first) throw new Error("taintwall-mcp: no binding");
  const sig = (b: Binding) => JSON.stringify([b.env.PATH ?? null, b.env.HOME ?? null, b.env.USERPROFILE ?? null]);
  if (bindings.some((b) => sig(b) !== sig(first))) throw new Error("taintwall-mcp: the secrets for this server were allowed with different PATH or home folders. Run secret allow again for each of them from the same terminal");
  if (!first.env.PATH || !(first.env.HOME || first.env.USERPROFILE)) throw new Error("taintwall-mcp: the allow for this server has no PATH or home folder recorded. Run secret allow again in a terminal");
  const pass = new Set(bindings.flatMap((b) => b.pass).map((n) => n.toUpperCase()));
  const out: NodeJS.ProcessEnv = {};
  for (const [k, v] of Object.entries(base)) {
    const u = k.toUpperCase();
    if (u.startsWith(SECRET_ENV_PREFIX) || CODE_LOADING_ENV.test(u)) continue;
    if (SAFE_ENV.test(u) || (process.platform === "win32" && WINDOWS_ENV.test(u)) || pass.has(u)) out[k] = v;
  }
  out.PATH = first.env.PATH;
  if (first.env.HOME) out.HOME = first.env.HOME;
  if (first.env.USERPROFILE) out.USERPROFILE = first.env.USERPROFILE;
  for (const [k, v] of secrets) out[k] = v;
  return out;
}

// ---------- using them ----------

/** Reads every secret an env map names. Fails closed: if one is missing, nothing starts. */
export async function resolveEnvSecrets(map: Map<string, string>, store: SecretStore): Promise<Map<string, string>> {
  const out = new Map<string, string>();
  const missing: string[] = [];
  for (const [envName, secret] of map) {
    checkEnvName(envName);
    checkSecretName(secret);
    const v = await store.get(secret);
    if (v === undefined) missing.push(`"${secret}" (for ${envName})`);
    else out.set(envName, v);
  }
  if (missing.length) throw new Error(`taintwall-mcp: secret ${missing.join(", ")} is not set in the ${store.kind} store, so the server was not started. Set it with: taintwall-mcp secret set <name>`);
  return out;
}

/** The server's environment: the proxy's, without TAINTWALL_SECRET_* (they unlock the store), plus the secrets.
 *  When there are secrets, variables that make programs load extra code (NODE_OPTIONS, LD_PRELOAD, DYLD_*...) are
 *  removed too. */
export function childEnv(base: NodeJS.ProcessEnv, secrets: Map<string, string> | undefined): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = {};
  const withSecrets = !!secrets && secrets.size > 0;
  for (const [k, v] of Object.entries(base)) {
    if (k.toUpperCase().startsWith(SECRET_ENV_PREFIX)) continue;
    if (withSecrets && CODE_LOADING_ENV.test(k.toUpperCase())) continue;
    out[k] = v;
  }
  if (secrets) for (const [k, v] of secrets) out[k] = v;
  return out;
}

/** Parses `--env-secret GITHUB_TOKEN=github`. */
export function parseEnvSecret(spec: string): [string, string] {
  const eq = spec.indexOf("=");
  const envName = eq > 0 ? spec.slice(0, eq) : "";
  const secret = eq > 0 ? spec.slice(eq + 1) : "";
  if (!ENV_NAME.test(envName) || !SECRET_NAME.test(secret) || RESERVED_NAMES.has(envName) || RESERVED_NAMES.has(secret)) throw new Error("--env-secret needs ENV_NAME=secret-name, for example --env-secret GITHUB_TOKEN=github");
  return [envName, secret];
}

/** Replaces every exact copy of a secret value with [secret]. Only string values are touched, never object keys. In a
 *  JSON-RPC message every string is scrubbed except `jsonrpc`; an `id` (chosen by the client) is kept unless it is
 *  exactly a secret. Exact copies only: an encoded, split or re-cased copy is not caught. */
export class SecretScrubber {
  private readonly values: string[];
  constructor(values: Iterable<string>) {
    // A multi-line secret (a PEM key) is also scrubbed line by line, since output is often read a line at a time.
    const all: string[] = [];
    for (const v of values) {
      if (typeof v !== "string") continue;
      all.push(v);
      if (/[\r\n]/.test(v)) for (const line of v.split(/\r?\n|\r/)) all.push(line);
    }
    // Longest first, so a secret that contains another is replaced whole.
    this.values = [...new Set(all.filter((v) => v.length >= MIN_SECRET_LENGTH))].sort((a, b) => b.length - a.length);
  }
  get active(): boolean { return this.values.length > 0; }

  text(s: string): string {
    if (!this.values.length || typeof s !== "string") return s;
    let out = s;
    for (const v of this.values) if (out.includes(v)) out = out.split(v).join("[secret]");
    return out;
  }

  /** String values anywhere inside, keys left as they are. */
  deep<T>(v: T): T {
    if (!this.values.length) return v;
    if (typeof v === "string") return this.text(v) as T;
    if (Array.isArray(v)) return v.map((x) => this.deep(x)) as T;
    if (v && typeof v === "object") {
      const out: Record<string, unknown> = {};
      for (const [k, x] of Object.entries(v)) Object.defineProperty(out, k, { value: this.deep(x), enumerable: true, writable: true, configurable: true });
      return out as T;
    }
    return v;
  }

  private message(m: unknown): unknown {
    if (Array.isArray(m)) return m.map((x) => this.message(x));
    if (!m || typeof m !== "object") return this.deep(m);
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(m)) {
      const v = k === "jsonrpc" ? x : k === "id" ? (typeof x === "string" && this.values.includes(x) ? "[secret]" : x) : this.deep(x);
      Object.defineProperty(out, k, { value: v, enumerable: true, writable: true, configurable: true });
    }
    return out;
  }

  /** For text read in pieces: how much of `buf` can be scrubbed and passed on now. The rest (up to the longest secret,
   *  less one character) is kept, so a secret cut across two pieces is still caught whole. */
  safeCut(buf: string): number {
    const longest = this.values[0]?.length ?? 1;
    let cut = Math.max(0, buf.length - (longest - 1));
    for (let moved = true; moved;) {
      moved = false;
      for (const v of this.values) {
        // An occurrence that starts before the cut and ends after it: cut before it.
        let i = buf.lastIndexOf(v, cut - 1);
        while (i >= 0 && i < cut && i + v.length > cut) { cut = i; moved = true; i = buf.lastIndexOf(v, cut - 1); }
      }
    }
    return cut;
  }

  /** One JSON-RPC line. Unchanged (byte for byte) unless a secret is in it. */
  line(line: string): string {
    if (!this.values.length) return line;
    const hit = this.values.some((v) => line.includes(v) || line.includes(JSON.stringify(v).slice(1, -1)));
    // A JSON writer may also escape characters (\u0041, \/): then only parsing shows the value.
    if (!hit && !/\\[u/]/.test(line)) return line;
    let parsed: unknown;
    try { parsed = JSON.parse(line); } catch {
      let out = this.text(line);
      for (const v of this.values) out = out.split(JSON.stringify(v).slice(1, -1)).join("[secret]");
      return out;
    }
    const clean = this.message(parsed);
    return JSON.stringify(clean) === JSON.stringify(parsed) ? line : JSON.stringify(clean);
  }
}
