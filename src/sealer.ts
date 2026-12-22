// Field encryption at rest (AES-256-GCM). Seal private text before it reaches your database, so a copy of the
// database alone reveals nothing readable. You bring the keys: load them from your key store (KMS, Vault, env) and
// pass them in. Ported from Nat (lib/fieldcrypt.ts).
//
// Each value is `v<version>:<iv>.<ciphertext+tag>` (base64url) with a fresh 96-bit IV, and the column name as
// additional data, so a value copied into another column fails to open. Old key versions stay readable until you
// reseal. Blind indexes (exact-match lookups on sealed values) use their own key, so data keys can rotate freely.
import { createCipheriv, createDecipheriv, createHmac, randomBytes } from "node:crypto";

const FORMAT = /^v(\d{1,4}):([A-Za-z0-9_-]{16})\.([A-Za-z0-9_-]{22,})$/;

export interface SealerOptions {
  /** Version -> 32-byte key (Buffer or base64url). */
  keys: Record<string, Buffer | string>;
  /** Version used for new values. Default: the highest version. */
  current?: string;
  /** 32-byte key for blind indexes. Optional; blind() throws without it. */
  blindKey?: Buffer | string;
  /** Refuse unsealed text where a sealed value is expected (turn on once everything is sealed). */
  requireSealed?: boolean;
}

const toKey = (k: Buffer | string, what: string) => {
  const b = Buffer.isBuffer(k) ? k : Buffer.from(k, "base64url");
  if (b.length !== 32) throw new Error(`${what} must be 32 bytes`);
  return b;
};

const aad = (column: string, context?: string) => Buffer.from(context === undefined ? column : `${column}\n${context}`);

export const isSealed = (v: unknown): v is string => typeof v === "string" && FORMAT.test(v);

export class Sealer {
  private readonly keys = new Map<string, Buffer>();
  private readonly current: string;
  private readonly blindKey: Buffer | null;

  constructor(private readonly opts: SealerOptions) {
    for (const [v, k] of Object.entries(opts.keys ?? {})) {
      if (!/^\d{1,4}$/.test(v)) throw new Error("key versions must be numbers");
      this.keys.set(v, toKey(k, `key ${v}`));
    }
    const cur = opts.current ?? [...this.keys.keys()].sort((a, b) => Number(b) - Number(a))[0];
    if (!cur || !this.keys.has(cur)) throw new Error("current does not name a loaded key");
    this.current = cur;
    this.blindKey = opts.blindKey ? toKey(opts.blindKey, "blindKey") : null;
  }

  /** Seals one text value for a column. null and undefined stay null. Pass the row's id (or tenant id) as `context`
   *  when you know it, so a sealed value copied to another row also fails to open. */
  seal(column: string, value: string | null | undefined, context?: string): string | null {
    if (value === null || value === undefined) return null;
    const iv = randomBytes(12);
    const c = createCipheriv("aes-256-gcm", this.keys.get(this.current)!, iv);
    c.setAAD(aad(column, context));
    const ct = Buffer.concat([c.update(String(value), "utf8"), c.final(), c.getAuthTag()]);
    return `v${this.current}:${iv.toString("base64url")}.${ct.toString("base64url")}`;
  }

  /** Opens a sealed value. Unsealed text passes through unless requireSealed is on. Throws on tampering. */
  open(column: string, value: unknown, context?: string): unknown {
    if (!isSealed(value)) {
      if (this.opts.requireSealed && typeof value === "string" && value !== "") throw new Error(`unsealed text found in sealed column ${column}`);
      return value;
    }
    const [, ver, ivs, cts] = FORMAT.exec(value)!;
    const key = this.keys.get(ver!);
    if (!key) throw new Error(`key version ${ver} is not loaded`);
    const buf = Buffer.from(cts!, "base64url");
    if (buf.length < 17) throw new Error("sealed value too short");
    const d = createDecipheriv("aes-256-gcm", key, Buffer.from(ivs!, "base64url"));
    d.setAAD(aad(column, context));
    d.setAuthTag(buf.subarray(buf.length - 16));
    return Buffer.concat([d.update(buf.subarray(0, buf.length - 16)), d.final()]).toString("utf8");
  }

  sealJson(column: string, value: unknown, context?: string): string {
    return this.seal(column, JSON.stringify(value ?? null), context)!;
  }

  openJson(column: string, value: unknown, context?: string): unknown {
    if (!isSealed(value) && this.opts.requireSealed && value !== null && value !== undefined) throw new Error(`unsealed value found in sealed column ${column}`);
    return isSealed(value) ? JSON.parse(this.open(column, value, context) as string) : value;
  }

  /** Re-seals under the current key (rotation). Unsealed text gets sealed; current values are left alone. */
  reseal(column: string, value: unknown, context?: string): string | null {
    if (value === null || value === undefined) return null;
    if (isSealed(value) && FORMAT.exec(value)![1] === this.current) return value;
    return this.seal(column, isSealed(value) ? (this.open(column, value, context) as string) : String(value), context);
  }

  /** Blind index: equal inputs give equal tags (case and spacing at the ends ignored) without revealing the value. */
  blind(purpose: string, value: string | null | undefined): string | null {
    if (!value) return null;
    if (!this.blindKey) throw new Error("blindKey is not set");
    const k = createHmac("sha256", this.blindKey).update(`taintwall-blind:${purpose}`).digest();
    return createHmac("sha256", k).update(String(value).trim().toUpperCase()).digest("base64url");
  }

  /** Byte-exact blind index (for whole payloads, where case matters). */
  blindExact(purpose: string, value: string): string {
    if (!this.blindKey) throw new Error("blindKey is not set");
    const k = createHmac("sha256", this.blindKey).update(`taintwall-blind-exact:${purpose}`).digest();
    return createHmac("sha256", k).update(value).digest("base64url");
  }
}

/** A fresh random 32-byte key, base64url. */
export const newKey = () => randomBytes(32).toString("base64url");
