// A file-backed approval store, so a request made in one process (the MCP proxy) can be answered from another (the
// `taintwall-mcp approve` command). One JSON file in a folder that only you can read (0700 folder, 0600 file). Every
// change takes a lock file, reads the file, changes it and writes it back through a temporary file and a rename, so
// a reader never sees half a file and two writers never lose each other's changes.
//
// Good for one machine and a handful of processes. For servers, use the Postgres store.
//
// Trust boundary: any process running as the same user can read the key and write this file. The folder, the key
// and the file must belong to the current user and be closed to everyone else, or they are refused.
//
// Once a request is finished (executed, denied, expired, failed, unknown) its arguments, result and card text are
// removed from the file. Only waiting and running requests keep their exact arguments, because those are what run.
import { closeSync, existsSync, fstatSync, ftruncateSync, fsyncSync, linkSync, lstatSync, mkdirSync, openSync, readFileSync, readSync, renameSync, statSync, unlinkSync, writeSync, chmodSync } from "node:fs";
import { join, resolve } from "node:path";
import { randomBytes } from "node:crypto";
import type { ApprovalAnswer } from "../approvals.js";
import { parseAuditLine } from "../audit-chain.js";
import type { AuditEvent } from "../types.js";
import type { ApprovalRecord, ApprovalStatus, ApprovalStore, AuditStore } from "./types.js";

interface FileData {
  version: 1;
  records: Record<string, ApprovalRecord>;
  /** Approvals given from another process, waiting for the agent to try the call again. Keyed by approval id. */
  answers: Record<string, ApprovalAnswer>;
}

const DAY = 24 * 60 * 60_000;
/** Finished records are kept this long (for `pending` and debugging), then dropped. */
const KEEP_DONE_MS = 7 * DAY;
/** At most this many records are kept; the oldest finished ones go first. */
const MAX_RECORDS = 1000;
const LOCK_STALE_MS = 10_000;
const LOCK_WAIT_MS = 10_000;

const clone = <T>(v: T): T => structuredClone(v);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const own = (o: object, k: string) => Object.prototype.hasOwnProperty.call(o, k);

/** Refuses a file or folder that another user owns, or that other users can read or write. */
export function checkPrivate(path: string, st: { uid: number; mode: number }, what: string): void {
  if (process.platform === "win32") return;
  const uid = process.getuid?.();
  if (uid !== undefined && st.uid !== uid) throw new Error(`taintwall: ${path} belongs to another user; use a ${what} of your own`);
  if ((st.mode & 0o077) !== 0) throw new Error(`taintwall: other users can open ${path}; run chmod ${what === "folder" ? "700" : "600"} on it`);
}

/** Makes the folder (0700) if it is missing, and refuses one that is not private to this user. */
export function ensurePrivateDir(dir: string): void {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true, mode: 0o700 });
  const st = lstatSync(dir);
  if (!st.isDirectory()) throw new Error(`taintwall: ${dir} is not a folder`);
  checkPrivate(dir, st, "folder");
}

const TERMINAL: ApprovalStatus[] = ["executed", "denied", "expired", "failed", "unknown"];
/** A finished request keeps no arguments, result or card text on disk. */
function scrub(r: ApprovalRecord): void {
  if (!TERMINAL.includes(r.status)) return;
  r.args = null;
  r.result = null;
  r.summary = r.tool;
}

/** Writes a file in one step: a temporary file (0600) is written, flushed and renamed over the target. */
export function writeFileAtomic(path: string, text: string): void {
  const tmp = `${path}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
  const fd = openSync(tmp, "wx", 0o600);
  try {
    writeSync(fd, text);
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  try {
    chmodSync(tmp, 0o600);
    renameSync(tmp, path);
  } catch (e) {
    try { unlinkSync(tmp); } catch { /* already gone */ }
    throw e;
  }
}

/** Runs `fn` while holding a lock file (`lockPath`, created with O_EXCL, 0600, holding a random token). A lock left
 *  by a process that died is taken over after 10 seconds. Used for small read-change-write files (the secret store
 *  and its indexes). */
export async function withFileLock<T>(lockPath: string, fn: () => T | Promise<T>): Promise<T> {
  const token = randomBytes(16).toString("hex");
  const start = Date.now();
  for (;;) {
    try {
      const fd = openSync(lockPath, "wx", 0o600);
      try { writeSync(fd, token); fsyncSync(fd); } finally { closeSync(fd); }
      break;
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
      try {
        if (Date.now() - statSync(lockPath).mtimeMs > LOCK_STALE_MS) {
          const aside = `${lockPath}.${randomBytes(6).toString("hex")}.stale`;
          renameSync(lockPath, aside);
          if (Date.now() - statSync(aside).mtimeMs <= LOCK_STALE_MS) { try { linkSync(aside, lockPath); } catch { /* a new lock is already there */ } }
          unlinkSync(aside);
          continue;
        }
      } catch { continue; }
      if (Date.now() - start > LOCK_WAIT_MS) throw new Error(`taintwall: ${lockPath} is held by another process`);
      await sleep(10 + Math.random() * 30);
    }
  }
  try {
    return await fn();
  } finally {
    try { if (readFileSync(lockPath, "utf8") === token) unlinkSync(lockPath); } catch { /* gone */ }
  }
}

/** Reads the secret key in `dir`, making it (32 random bytes, 0600) the first time. Used to sign approvals given from
 *  the command line and to key the call hash. */
export function loadOrCreateKey(dir: string): string {
  ensurePrivateDir(dir);
  const path = join(dir, "key");
  if (!existsSync(path)) {
    // Write it whole to a temporary file, then link it into place: link fails if another process won the race, and
    // nobody can read a half-written key.
    const tmp = `${path}.${process.pid}.${randomBytes(6).toString("hex")}.tmp`;
    const fd = openSync(tmp, "wx", 0o600);
    try { writeSync(fd, randomBytes(32).toString("hex")); fsyncSync(fd); } finally { closeSync(fd); }
    try { linkSync(tmp, path); } catch (e) { if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e; } finally { try { unlinkSync(tmp); } catch { /* gone */ } }
  }
  const st = lstatSync(path);
  if (!st.isFile()) throw new Error(`taintwall: ${path} is not a plain file`);
  checkPrivate(path, st, "file");
  const key = readFileSync(path, "utf8").trim();
  if (!/^[0-9a-f]{64}$/.test(key)) throw new Error(`taintwall: ${path} is not a valid key file; delete it to make a new one (waiting approvals will stop working)`);
  return key;
}

export class FileApprovalStore implements ApprovalStore {
  readonly path: string;
  private readonly lockPath: string;

  constructor(readonly dir: string) {
    ensurePrivateDir(dir);
    this.path = join(dir, "approvals.json");
    this.lockPath = join(dir, "approvals.lock");
  }

  private read(): FileData {
    let text: string;
    try {
      const st = lstatSync(this.path);
      if (!st.isFile()) throw new Error(`taintwall: ${this.path} is not a plain file`);
      checkPrivate(this.path, st, "file");
      text = readFileSync(this.path, "utf8");
    } catch (e) {
      if ((e as NodeJS.ErrnoException).code === "ENOENT") return { version: 1, records: {}, answers: {} };
      throw e;
    }
    let d: FileData;
    // Never start over on a damaged file: that would silently drop waiting requests.
    try { d = JSON.parse(text) as FileData; } catch { throw new Error(`taintwall: ${this.path} is damaged; fix or delete it`); }
    if (!d || typeof d !== "object" || typeof d.records !== "object" || d.records === null) throw new Error(`taintwall: ${this.path} is damaged; fix or delete it`);
    if (typeof d.answers !== "object" || d.answers === null) d.answers = {};
    return d;
  }

  /** True while the lock file still holds our token. */
  private holds(token: string): boolean {
    try { return readFileSync(this.lockPath, "utf8") === token; } catch { return false; }
  }

  /** Takes the lock. The lock file holds a random token, so a process only ever removes its own lock. A lock left
   *  by a process that died is taken over by renaming it aside first: only one process can move it, and if what it
   *  moved turns out to be fresh, it is put back. */
  private async lock(): Promise<{ token: string; release: () => void }> {
    const token = randomBytes(16).toString("hex");
    const start = Date.now();
    for (;;) {
      try {
        const fd = openSync(this.lockPath, "wx", 0o600);
        try { writeSync(fd, token); fsyncSync(fd); } finally { closeSync(fd); }
        return { token, release: () => { if (this.holds(token)) { try { unlinkSync(this.lockPath); } catch { /* gone */ } } } };
      } catch (e) {
        if ((e as NodeJS.ErrnoException).code !== "EEXIST") throw e;
        try {
          if (Date.now() - statSync(this.lockPath).mtimeMs > LOCK_STALE_MS) {
            const aside = `${this.lockPath}.${randomBytes(6).toString("hex")}.stale`;
            renameSync(this.lockPath, aside);
            if (Date.now() - statSync(aside).mtimeMs <= LOCK_STALE_MS) { try { linkSync(aside, this.lockPath); } catch { /* a new lock is already there */ } }
            unlinkSync(aside);
            continue;
          }
        } catch { continue; }
        if (Date.now() - start > LOCK_WAIT_MS) throw new Error(`taintwall: ${this.lockPath} is held by another process`);
        await sleep(10 + Math.random() * 30);
      }
    }
  }

  /** Reads, changes and writes the file under the lock. If the lock was lost on the way (taken over as stale), the
   *  change is thrown away and done again, so two writers never both win. */
  private async change<T>(fn: (d: FileData) => T): Promise<T> {
    for (let attempt = 0; ; attempt++) {
      const { token, release } = await this.lock();
      try {
        const d = this.read();
        const out = fn(d);
        for (const r of Object.values(d.records)) scrub(r);
        this.prune(d);
        if (!this.holds(token)) { if (attempt < 5) continue; throw new Error(`taintwall: lost the lock on ${this.lockPath}`); }
        writeFileAtomic(this.path, JSON.stringify(d));
        return out;
      } finally {
        release();
      }
    }
  }

  private prune(d: FileData): void {
    const now = Date.now();
    for (const [id, r] of Object.entries(d.records)) if (r.status !== "pending" && r.createdAt < now - KEEP_DONE_MS) delete d.records[id];
    const ids = Object.keys(d.records);
    if (ids.length > MAX_RECORDS) {
      const done = ids.filter((id) => d.records[id]!.status !== "pending").sort((a, b) => d.records[a]!.createdAt - d.records[b]!.createdAt);
      for (const id of done.slice(0, ids.length - MAX_RECORDS)) delete d.records[id];
    }
    // An answer is only useful while its request waits.
    for (const id of Object.keys(d.answers)) if (d.records[id]?.status !== "pending") delete d.answers[id];
  }

  async insert(rec: ApprovalRecord) {
    return this.change((d) => {
      if (rec.status === "pending") for (const r of Object.values(d.records)) if (r.status === "pending" && r.callHash === rec.callHash && r.requester === rec.requester) return false;
      if (own(d.records, rec.id)) return false;
      d.records[rec.id] = clone(rec);
      return true;
    });
  }

  async get(id: string) {
    const d = this.read();
    return own(d.records, id) ? clone(d.records[id]!) : null;
  }

  async findPending(hash: string, since: number, requester: string) {
    for (const r of Object.values(this.read().records)) if (r.status === "pending" && r.callHash === hash && r.requester === requester && r.createdAt >= since) return clone(r);
    return null;
  }

  async countPending(since: number, requester?: string) {
    let n = 0;
    for (const r of Object.values(this.read().records)) if (r.status === "pending" && r.createdAt >= since && (requester === undefined || r.requester === requester)) n++;
    return n;
  }

  async mergeRisk(id: string, tainted: boolean, injection: ApprovalRecord["injection"]) {
    await this.change((d) => {
      const r = own(d.records, id) ? d.records[id] : undefined;
      if (!r) return;
      r.tainted = r.tainted || tainted;
      if (injection && injection.score > (r.injection?.score ?? -1)) r.injection = clone(injection);
    });
  }

  async transition(id: string, from: ApprovalStatus[], to: ApprovalStatus, patch: Partial<ApprovalRecord> = {}, createdSince?: number) {
    return this.change((d) => {
      const r = own(d.records, id) ? d.records[id] : undefined;
      if (!r || !from.includes(r.status)) return null;
      if (createdSince !== undefined && r.createdAt < createdSince) return null;
      Object.assign(r, clone(patch), { status: to });
      return clone(r);
    });
  }

  async expire(before: number) {
    // Most calls find nothing to expire: skip the write then.
    if (!Object.values(this.read().records).some((r) => r.status === "pending" && r.createdAt < before)) return 0;
    return this.change((d) => {
      let n = 0;
      for (const r of Object.values(d.records)) if (r.status === "pending" && r.createdAt < before) { r.status = "expired"; n++; }
      return n;
    });
  }

  async expireAll() {
    return this.change((d) => {
      let n = 0;
      for (const r of Object.values(d.records)) if (r.status === "pending") { r.status = "expired"; n++; }
      return n;
    });
  }

  async markStuck(before: number) {
    if (!Object.values(this.read().records).some((r) => r.status === "running" && (r.decidedAt ?? 0) < before)) return [];
    return this.change((d) => {
      const out: ApprovalRecord[] = [];
      for (const r of Object.values(d.records)) if (r.status === "running" && (r.decidedAt ?? 0) < before) { r.status = "unknown"; out.push(clone(r)); }
      return out;
    });
  }

  async list(status: ApprovalStatus, limit = 100) {
    return Object.values(this.read().records).filter((r) => r.status === status).sort((a, b) => a.createdAt - b.createdAt).slice(0, limit).map(clone);
  }

  // ---------- answers given from another process ----------

  /** Saves a signed answer for a waiting request. Returns false if the request is not waiting. */
  async putAnswer(answer: ApprovalAnswer): Promise<boolean> {
    return this.change((d) => {
      const r = own(d.records, answer.approvalId) ? d.records[answer.approvalId] : undefined;
      if (!r || r.status !== "pending") return false;
      d.answers[answer.approvalId] = clone(answer);
      return true;
    });
  }

  async getAnswer(id: string): Promise<ApprovalAnswer | null> {
    const d = this.read();
    return own(d.answers, id) ? clone(d.answers[id]!) : null;
  }

  async deleteAnswer(id: string): Promise<void> {
    if (!own(this.read().answers, id)) return;
    await this.change((d) => { delete d.answers[id]; });
  }
}

/** @internal File calls the audit store makes, so tests can fail a write part way through. */
export const fsOps = { writeSync: (fd: number, buf: Buffer, off: number, len: number): number => writeSync(fd, buf, off, len) };

/** An audit chain in a file: one JSON entry per line (`audit.jsonl`, 0600, in a 0700 folder). Each append takes the
 *  folder's audit lock, reads the last line for its hash and seq, and appends one line, so processes sharing the
 *  folder never fork the chain. Only the end of the file is read on append. */
export class FileAuditStore implements AuditStore {
  readonly path: string;
  readonly chainId: string;
  private readonly lockPath: string;

  constructor(readonly dir: string) {
    ensurePrivateDir(dir);
    this.path = join(dir, "audit.jsonl");
    this.lockPath = join(dir, "audit.lock");
    this.chainId = `file:${resolve(this.path)}`;
  }

  private open(flags: string): number | null {
    let fd: number;
    try { fd = openSync(this.path, flags, 0o600); } catch (e) { if ((e as NodeJS.ErrnoException).code === "ENOENT") return null; throw e; }
    try {
      const st = fstatSync(fd);
      if (!st.isFile()) throw new Error(`taintwall: ${this.path} is not a plain file`);
      checkPrivate(this.path, st, "file");
      return fd;
    } catch (e) { closeSync(fd); throw e; }
  }

  /** The last entry, read backwards from the end of the file in chunks (decoded once, so no character is split). */
  private last(fd: number): AuditEvent | null {
    const size = fstatSync(fd).size;
    if (size === 0) return null;
    const chunks: Buffer[] = [];
    let total = 0;
    for (let end = size; end > 0;) {
      const start = Math.max(0, end - 65536);
      const buf = Buffer.alloc(end - start);
      readSync(fd, buf, 0, buf.length, start);
      chunks.unshift(buf);
      total += buf.length;
      end = start;
      // 0x0a never appears inside a UTF-8 multi-byte character, so searching the bytes is safe.
      const nl = buf.indexOf(0x0a);
      const onlyTrailing = nl === buf.length - 1 && total === buf.length;
      if ((nl !== -1 && !onlyTrailing) || end === 0) {
        const all = Buffer.concat(chunks);
        if (all[all.length - 1] !== 0x0a) throw new Error(`taintwall: ${this.path} ends in a half-written line; fix it before adding more`);
        const body = all.subarray(0, all.length - 1);
        const e = parseAuditLine(body.subarray(body.lastIndexOf(0x0a) + 1).toString("utf8"));
        if (!e || typeof e.hash !== "string" || !Number.isSafeInteger(e.seq)) throw new Error(`taintwall: ${this.path} is damaged; fix it before adding more`);
        return e;
      }
    }
    return null;
  }

  async append(seal: (prev: string | null, seq: number) => AuditEvent): Promise<AuditEvent> {
    return withFileLock(this.lockPath, () => {
      const fd = this.open("a+")!;
      try {
        const last = this.last(fd);
        const e = seal(last ? last.hash! : null, last ? last.seq! + 1 : 0);
        const bytes = Buffer.from(`${JSON.stringify(e)}\n`, "utf8");
        const before = fstatSync(fd).size;
        try {
          for (let off = 0; off < bytes.length;) off += fsOps.writeSync(fd, bytes, off, bytes.length - off);
          fsyncSync(fd);
        } catch (err) {
          // A disk-full error part way through would leave half a line and wedge the log: cut back to where it was.
          try { ftruncateSync(fd, before); } catch { /* the next append will report the damage */ }
          throw err;
        }
        return clone(e);
      } finally {
        closeSync(fd);
      }
    });
  }

  async list(): Promise<(AuditEvent | null)[]> {
    const fd = this.open("r");
    if (fd === null) return [];
    let text: string;
    try { text = readFileSync(fd, "utf8"); } finally { closeSync(fd); }
    return text.split("\n").filter((l) => l.length > 0).map(parseAuditLine);
  }
}
