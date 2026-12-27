// Tamper-evident audit log. With `auditChain` on, every audit event gets a place in one chain per store: `seq` (0, 1,
// 2, ...), `prev` (the hash of the entry before it) and `hash` (HMAC-SHA256 over the entry and prev). Changing,
// deleting, reordering or inserting an entry is detected on verify, and verifyAuditChain says where.
//
// The key matters: without it, anyone who can write the log can also rebuild a valid chain. Keep it out of the
// database that holds the log.
import { createHash, createHmac } from "node:crypto";
import type { AuditEvent } from "./types.js";
import { safeEqual, stableStringify } from "./util.js";

/** Deepest nesting an entry may have. Deeper entries are "unreadable" to the verifier and cut short when sealing. */
export const AUDIT_MAX_DEPTH = 64;
const MAX_NODES = 100_000;

export type AuditChainReason = "changed" | "deleted" | "reordered" | "inserted" | "truncated" | "unreadable" | "genesis_mismatch";

/** A point in the chain to save somewhere the store's writers can't change. Pass it back to verify later. */
export interface AuditCheckpoint { seq: number; hash: string }

export type AuditChainResult =
  | { ok: true; count: number; checkpoint: AuditCheckpoint | null }
  | { ok: false; index: number; reason: AuditChainReason };

export interface VerifyAuditOptions {
  /** The chain's id (it is hashed into the first entry's prev). Default "taintwall". */
  chainId?: string;
  /** A checkpoint saved earlier: the entry at its seq must still have its hash. Catches entries cut from the end. */
  checkpoint?: AuditCheckpoint;
}

/** The `prev` of the first entry in a chain with this id. Two chains with the same key and the same id are
 *  interchangeable, so give each log its own id. */
export function auditGenesis(chainId = "taintwall"): string {
  return createHash("sha256").update(`taintwall-audit-genesis:${chainId}`).digest("hex");
}

/** The hash of an entry: HMAC-SHA256 over its canonical JSON (keys sorted), without its own `hash`. */
export function auditEntryHash(entry: AuditEvent, key: string | Buffer): string {
  const { hash: _drop, ...rest } = entry;
  return createHmac("sha256", key).update(`taintwall-audit:${stableStringify(rest)}`).digest("hex");
}

/** A plain-JSON copy of a value: BigInt becomes a string, NaN and Infinity become null, a cycle becomes "[cycle]",
 *  a Map becomes [[key, value], ...], a Set becomes an array, other class instances become their JSON form, and
 *  anything nested deeper than AUDIT_MAX_DEPTH becomes "[too deep]". Keys such as "__proto__" stay plain keys
 *  (objects are built without a prototype). So sealing never throws on what a tool passed in. */
export function toPlainJson(value: unknown, depth = 0, seen: object[] = []): unknown {
  if (typeof value === "bigint") return value.toString();
  if (typeof value === "number") return Number.isFinite(value) ? value : null;
  if (value === null || typeof value === "string" || typeof value === "boolean") return value;
  if (typeof value !== "object") return undefined;
  if (seen.includes(value)) return "[cycle]";
  if (depth >= AUDIT_MAX_DEPTH) return "[too deep]";
  let v: unknown = value;
  try {
    if (v instanceof Map) v = [...v.entries()];
    else if (v instanceof Set) v = [...v.values()];
    else if (typeof (v as { toJSON?: unknown }).toJSON === "function") v = (v as { toJSON: () => unknown }).toJSON();
  } catch { return null; }
  if (v === null || typeof v !== "object") return toPlainJson(v, depth + 1, seen);
  seen.push(value);
  try {
    if (Array.isArray(v)) return v.map((x) => { const y = toPlainJson(x, depth + 1, seen); return y === undefined ? null : y; });
    const out: Record<string, unknown> = Object.create(null);
    for (const k of Object.keys(v)) {
      const y = toPlainJson((v as Record<string, unknown>)[k], depth + 1, seen);
      if (y !== undefined) Object.defineProperty(out, k, { value: y, enumerable: true, writable: true, configurable: true });
    }
    return out;
  } finally {
    seen.pop();
  }
}

/** Adds the chain fields to an event. `prev` is the last entry's hash, or null for the first entry (then the chain's
 *  genesis is used). Used inside a store's append step. */
export function sealAuditEvent(event: AuditEvent, prev: string | null, seq: number, key: string | Buffer, chainId?: string): AuditEvent {
  const { hash: _h, prev: _p, seq: _s, ...rest } = toPlainJson(event) as AuditEvent;
  const entry: AuditEvent = { ...rest, seq, prev: prev ?? auditGenesis(chainId) };
  entry.hash = auditEntryHash(entry, key);
  return entry;
}

/** True if a JSON text nests deeper than `max` (counted outside strings). Checked before JSON.parse. */
function tooDeep(text: string, max: number): boolean {
  let depth = 0, inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (inStr) { if (c === 92) i++; else if (c === 34) inStr = false; continue; }
    if (c === 34) inStr = true;
    else if (c === 123 || c === 91) { if (++depth > max) return true; }
    else if (c === 125 || c === 93) depth--;
  }
  return false;
}

/** Parses one stored entry, or null if it is not a readable JSON object. Only the parsed view is verified: if a line
 *  repeats a key, JSON.parse keeps the last one. */
export function parseAuditLine(line: string): AuditEvent | null {
  if (tooDeep(line, AUDIT_MAX_DEPTH)) return null;
  try {
    const v: unknown = JSON.parse(line);
    return v !== null && typeof v === "object" && !Array.isArray(v) ? v as AuditEvent : null;
  } catch { return null; }
}

/** True if the value is a plain object no deeper than AUDIT_MAX_DEPTH (and not too big to walk). */
function readable(v: unknown): v is AuditEvent {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return false;
  const stack: [unknown, number][] = [[v, 1]];
  let nodes = 0;
  while (stack.length) {
    const [x, d] = stack.pop()!;
    if (++nodes > MAX_NODES || d > AUDIT_MAX_DEPTH) return false;
    if (x !== null && typeof x === "object") for (const k of Object.keys(x)) stack.push([(x as Record<string, unknown>)[k], d + 1]);
  }
  return true;
}

/** Checks a whole chain, oldest entry first. Never throws. Returns the first bad index and why:
 *  - unreadable: not an object, too deeply nested, a line that was not JSON, or a bad seq.
 *  - changed: the entry's content does not match its hash.
 *  - inserted: an entry that does not belong here (a forged one, or a real one copied in again).
 *  - deleted: one or more entries before this one are gone.
 *  - reordered: the entry that should be here comes later.
 *  - truncated: the `checkpoint` you passed is past the end (index is where the list ends).
 *  - genesis_mismatch: entry 0 is genuine but starts a chain with another id (pass the right chainId).
 *  An empty list is a valid chain. On success, `checkpoint` is the last entry's seq and hash: save it elsewhere. */
export function verifyAuditChain(entries: readonly unknown[], key: string | Buffer, opts: VerifyAuditOptions = {}): AuditChainResult {
  let i = 0;
  try {
    let prev = auditGenesis(opts.chainId);
    for (; i < entries.length; i++) {
      const e = entries[i];
      if (!readable(e)) return { ok: false, index: i, reason: "unreadable" };
      const seq = e.seq;
      if (typeof seq !== "number" || !Number.isSafeInteger(seq) || seq < 0) return { ok: false, index: i, reason: "unreadable" };
      const next = entries[i + 1] as { prev?: unknown } | null | undefined;
      if (typeof e.hash !== "string" || typeof e.prev !== "string" || !safeEqual(auditEntryHash(e, key), e.hash)) {
        // The next entry still links to the one before this: this one was slipped in.
        const linked = next !== null && typeof next === "object" && next.prev === prev;
        return { ok: false, index: i, reason: linked ? "inserted" : "changed" };
      }
      // The first entry is genuine but starts another chain: the wrong chainId (or a log from somewhere else).
      if (i === 0 && seq === 0 && e.prev !== prev) return { ok: false, index: 0, reason: "genesis_mismatch" };
      if (e.prev !== prev || seq !== i) {
        if (seq < i) return { ok: false, index: i, reason: "inserted" };
        if (entries.slice(i + 1).some((x) => x !== null && typeof x === "object" && (x as { seq?: unknown }).seq === i)) return { ok: false, index: i, reason: "reordered" };
        return { ok: false, index: i, reason: "deleted" };
      }
      prev = e.hash;
    }
    const cp = opts.checkpoint;
    if (cp) {
      if (!Number.isSafeInteger(cp.seq) || cp.seq < 0 || typeof cp.hash !== "string") return { ok: false, index: entries.length, reason: "unreadable" };
      if (cp.seq >= entries.length) return { ok: false, index: entries.length, reason: "truncated" };
      if (!safeEqual((entries[cp.seq] as AuditEvent).hash!, cp.hash)) return { ok: false, index: cp.seq, reason: "changed" };
    }
    const last = entries[entries.length - 1] as AuditEvent | undefined;
    return { ok: true, count: entries.length, checkpoint: last ? { seq: last.seq!, hash: last.hash! } : null };
  } catch {
    return { ok: false, index: i, reason: "unreadable" };
  }
}
