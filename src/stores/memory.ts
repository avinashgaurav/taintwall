// In-memory stores. Good for tests, scripts and a single long-running process. Everything is lost on restart, and two
// server instances do not share it: use postgresStores() for that.
import { AUDIT_GENESIS } from "../audit-chain.js";
import type { AuditEvent } from "../types.js";
import type { ApprovalRecord, ApprovalStatus, ApprovalStore, AuditStore, DeviceRecord, DeviceStore, EgressStore, KillStore, RateStore, Stores } from "./types.js";

const clone = <T>(v: T): T => structuredClone(v);

export class MemoryApprovalStore implements ApprovalStore {
  private rows = new Map<string, ApprovalRecord>();
  async insert(rec: ApprovalRecord) {
    if (rec.status === "pending") for (const r of this.rows.values()) if (r.status === "pending" && r.callHash === rec.callHash && r.requester === rec.requester) return false;
    if (this.rows.has(rec.id)) return false;
    this.rows.set(rec.id, clone(rec));
    return true;
  }
  async get(id: string) { const r = this.rows.get(id); return r ? clone(r) : null; }
  async findPending(hash: string, since: number, requester: string) {
    for (const r of this.rows.values()) if (r.status === "pending" && r.callHash === hash && r.requester === requester && r.createdAt >= since) return clone(r);
    return null;
  }
  async countPending(since: number, requester?: string) {
    let n = 0;
    for (const r of this.rows.values()) if (r.status === "pending" && r.createdAt >= since && (requester === undefined || r.requester === requester)) n++;
    return n;
  }
  async mergeRisk(id: string, tainted: boolean, injection: ApprovalRecord["injection"]) {
    const r = this.rows.get(id);
    if (!r) return;
    r.tainted = r.tainted || tainted;
    if (injection && injection.score > (r.injection?.score ?? -1)) r.injection = clone(injection);
  }
  async transition(id: string, from: ApprovalStatus[], to: ApprovalStatus, patch: Partial<ApprovalRecord> = {}, createdSince?: number) {
    const r = this.rows.get(id);
    if (!r || !from.includes(r.status)) return null;
    if (createdSince !== undefined && r.createdAt < createdSince) return null;
    Object.assign(r, clone(patch), { status: to });
    return clone(r);
  }
  async expire(before: number) {
    let n = 0;
    for (const r of this.rows.values()) if (r.status === "pending" && r.createdAt < before) { r.status = "expired"; n++; }
    return n;
  }
  async expireAll() {
    let n = 0;
    for (const r of this.rows.values()) if (r.status === "pending") { r.status = "expired"; n++; }
    return n;
  }
  async markStuck(before: number) {
    const out: ApprovalRecord[] = [];
    for (const r of this.rows.values()) if (r.status === "running" && (r.decidedAt ?? 0) < before) { r.status = "unknown"; out.push(clone(r)); }
    return out;
  }
  async list(status: ApprovalStatus, limit = 100) {
    return [...this.rows.values()].filter((r) => r.status === status).sort((a, b) => a.createdAt - b.createdAt).slice(0, limit).map(clone);
  }
}

export class MemoryRateStore implements RateStore {
  private events = new Map<string, number[]>();
  async take(buckets: { name: string; limit: number; windowMs: number }[], now: number) {
    for (const b of buckets) {
      const list = (this.events.get(b.name) ?? []).filter((t) => t > now - b.windowMs);
      if (list.length + 1 > b.limit) { this.events.set(b.name, list); return b.name; }
      this.events.set(b.name, list);
    }
    for (const b of buckets) this.events.get(b.name)!.push(now);
    return null;
  }
}

export class MemoryEgressStore implements EgressStore {
  private rows = new Map<string, { day: string; kind: string; count: number; tokens: number }>();
  async add(day: string, kind: string, count: number, tokens: number) {
    const k = `${day}|${kind}`;
    const r = this.rows.get(k) ?? { day, kind, count: 0, tokens: 0 };
    r.count += count; r.tokens += tokens;
    this.rows.set(k, r);
  }
  async report(sinceDay: string) {
    return [...this.rows.values()].filter((r) => r.day >= sinceDay).sort((a, b) => (a.day === b.day ? a.kind.localeCompare(b.kind) : b.day.localeCompare(a.day))).map(clone);
  }
}

export class MemoryKillStore implements KillStore {
  private killed = false;
  async isKilled() { return this.killed; }
  async setKilled(k: boolean) { this.killed = k; }
}

export class MemoryDeviceStore implements DeviceStore {
  private devices = new Map<string, DeviceRecord>();
  private seen = new Map<string, number>();
  async insert(d: DeviceRecord, replaceRevoked = false) {
    const cur = this.devices.get(d.id);
    if (cur && (cur.revokedAt === null || !replaceRevoked)) return false;
    this.devices.set(d.id, clone(d));
    return true;
  }
  async get(id: string) { const d = this.devices.get(id); return d ? clone(d) : null; }
  async revoke(id: string, at: number) {
    const d = this.devices.get(id);
    if (!d || d.revokedAt !== null) return false;
    d.revokedAt = at;
    return true;
  }
  async revokeAll(at: number) {
    let n = 0;
    for (const d of this.devices.values()) if (d.revokedAt === null) { d.revokedAt = at; n++; }
    return n;
  }
  async remember(key: string, at: number) {
    if (this.seen.has(key)) return false;
    this.seen.set(key, at);
    return true;
  }
  async forgetBefore(before: number) {
    for (const [k, t] of this.seen) if (t < before) this.seen.delete(k);
  }
}

export class MemoryAuditStore implements AuditStore {
  private entries: AuditEvent[] = [];
  // No await between reading the end and pushing: JavaScript runs this in one step, so parallel calls never fork.
  async append(seal: (prev: string, seq: number) => AuditEvent) {
    const last = this.entries[this.entries.length - 1];
    const e = clone(seal(last?.hash ?? AUDIT_GENESIS, this.entries.length));
    this.entries.push(e);
    return clone(e);
  }
  async list() { return this.entries.map(clone); }
}

export function memoryStores(): Stores {
  return { approvals: new MemoryApprovalStore(), rate: new MemoryRateStore(), egress: new MemoryEgressStore(), kill: new MemoryKillStore(), devices: new MemoryDeviceStore(), audit: new MemoryAuditStore() };
}
