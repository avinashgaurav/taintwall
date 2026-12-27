// Tamper-evident audit log. With `auditChain` on, every audit event gets a place in one chain per store: `seq` (0, 1,
// 2, ...), `prev` (the hash of the entry before it) and `hash` (HMAC-SHA256 over the entry and prev). Changing,
// deleting, reordering or inserting an entry breaks the chain, and verifyAuditChain says where.
//
// The key matters: without it, anyone who can write the log can also rebuild a valid chain. Keep it out of the
// database that holds the log.
import { createHmac } from "node:crypto";
import type { AuditEvent } from "./types.js";
import { safeEqual, stableStringify } from "./util.js";

/** The `prev` of the first entry in a chain. */
export const AUDIT_GENESIS = "0".repeat(64);

export type AuditChainResult = { ok: true; count: number; head: string } | { ok: false; index: number; reason: "changed" | "deleted" | "reordered" | "inserted" | "truncated" };

/** The hash of an entry: HMAC-SHA256 over its canonical JSON (keys sorted), without its own `hash`. */
export function auditEntryHash(entry: AuditEvent, key: string | Buffer): string {
  const { hash: _drop, ...rest } = entry;
  return createHmac("sha256", key).update(`taintwall-audit:${stableStringify(rest)}`).digest("hex");
}

/** Adds the chain fields to an event. Used by stores inside their append step. */
export function sealAuditEvent(event: AuditEvent, prev: string, seq: number, key: string | Buffer): AuditEvent {
  const { hash: _h, prev: _p, seq: _s, ...rest } = event;
  const entry: AuditEvent = { ...rest, seq, prev };
  entry.hash = auditEntryHash(entry, key);
  return entry;
}

/** Checks a whole chain, oldest entry first. Returns the first bad index and why:
 *  - changed: the entry's content does not match its hash.
 *  - inserted: an entry that does not belong here (a forged one, or a real one copied in again).
 *  - deleted: one or more entries before this one are gone.
 *  - reordered: the entry that should be here comes later.
 *  - truncated: entries at the end are gone (only found when you pass the `head` you saved earlier; index is where
 *    the list ends).
 *  An empty list is a valid chain. */
export function verifyAuditChain(entries: readonly AuditEvent[], key: string | Buffer, opts: { head?: string } = {}): AuditChainResult {
  let prev = AUDIT_GENESIS;
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i]!;
    const next = entries[i + 1];
    const shaped = typeof e.hash === "string" && typeof e.prev === "string" && typeof e.seq === "number";
    if (!shaped || !safeEqual(auditEntryHash(e, key), e.hash!)) {
      // The next entry still links to the one before this: this one was slipped in.
      return { ok: false, index: i, reason: next && next.prev === prev ? "inserted" : "changed" };
    }
    if (e.prev !== prev || e.seq !== i) {
      if (e.seq! < i) return { ok: false, index: i, reason: "inserted" };
      if (entries.slice(i + 1).some((x) => x.seq === i)) return { ok: false, index: i, reason: "reordered" };
      return { ok: false, index: i, reason: "deleted" };
    }
    prev = e.hash!;
  }
  if (opts.head !== undefined && opts.head !== prev) return { ok: false, index: entries.length, reason: "truncated" };
  return { ok: true, count: entries.length, head: prev };
}
