import { describe, it, expect, vi } from "vitest";
import { mkdtempSync, appendFileSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { PGlite } from "@electric-sql/pglite";
import { createGuard, defineTool, memoryAudit } from "../src/guard.js";
import { auditGenesis, sealAuditEvent, verifyAuditChain, parseAuditLine } from "../src/audit-chain.js";
import { MemoryApprovalStore, MemoryAuditStore } from "../src/stores/memory.js";
import { FileAuditStore, fsOps } from "../src/stores/file.js";

const absolute = (p: string) => resolve(p);
import { migrate, PgAuditStore, type SqlClient } from "../src/stores/postgres.js";
import { hmacApprover, signAnswerHmac } from "../src/approvals.js";
import type { AuditStore } from "../src/stores/types.js";
import type { AuditEvent } from "../src/types.js";

const KEY = "an-audit-chain-test-key-0123456789";
const ev = (i: number): AuditEvent => ({ at: 1000 + i, runId: `r${i}`, requester: "u1", agent: "main", tool: `t${i}`, outcome: "allowed" });
const seal = (i: number, chainId?: string) => (prev: string | null, seq: number) => sealAuditEvent(ev(i), prev, seq, KEY, chainId);

async function fill(store: AuditStore, n: number): Promise<AuditEvent[]> {
  for (let i = 0; i < n; i++) await store.append(seal(i));
  return (await store.list()) as AuditEvent[];
}

describe("verifyAuditChain", () => {
  it("a clean chain verifies and returns a checkpoint", async () => {
    const list = await fill(new MemoryAuditStore(), 5);
    expect(list[0]!.prev).toBe(auditGenesis());
    expect(list.map((e) => e.seq)).toEqual([0, 1, 2, 3, 4]);
    expect(verifyAuditChain(list, KEY)).toEqual({ ok: true, count: 5, checkpoint: { seq: 4, hash: list[4]!.hash } });
    expect(verifyAuditChain([], KEY)).toEqual({ ok: true, count: 0, checkpoint: null });
  });

  it("the wrong key fails", async () => {
    const list = await fill(new MemoryAuditStore(), 3);
    expect(verifyAuditChain(list, "another-key-of-enough-length-000")).toMatchObject({ ok: false, index: 0, reason: "changed" });
  });

  it("an edited field is found at its index", async () => {
    for (const i of [0, 2, 4]) {
      const list = await fill(new MemoryAuditStore(), 5);
      list[i] = { ...list[i]!, outcome: "blocked" };
      expect(verifyAuditChain(list, KEY)).toEqual({ ok: false, index: i, reason: "changed" });
    }
  });

  it("a deleted entry is found where the gap is", async () => {
    const list = await fill(new MemoryAuditStore(), 5);
    list.splice(2, 1);
    expect(verifyAuditChain(list, KEY)).toEqual({ ok: false, index: 2, reason: "deleted" });
    const first = await fill(new MemoryAuditStore(), 3);
    expect(verifyAuditChain(first.slice(1), KEY)).toEqual({ ok: false, index: 0, reason: "deleted" });
  });

  it("reordered entries are found", async () => {
    const list = await fill(new MemoryAuditStore(), 5);
    [list[1], list[3]] = [list[3]!, list[1]!];
    expect(verifyAuditChain(list, KEY)).toEqual({ ok: false, index: 1, reason: "reordered" });
  });

  it("inserted entries are found: a forged one and a copied one", async () => {
    const list = await fill(new MemoryAuditStore(), 5);
    const forged = { ...list[2]!, tool: "forged", hash: "f".repeat(64) };
    expect(verifyAuditChain([...list.slice(0, 2), forged, ...list.slice(2)], KEY)).toEqual({ ok: false, index: 2, reason: "inserted" });
    expect(verifyAuditChain([...list.slice(0, 4), list[1]!, list[4]!], KEY)).toEqual({ ok: false, index: 4, reason: "inserted" });
  });

  it("checkpoint: still valid after the log grows; truncation and a changed entry are found", async () => {
    const s = new MemoryAuditStore();
    const early = verifyAuditChain(await fill(s, 3), KEY);
    expect(early.ok).toBe(true);
    const checkpoint = early.ok ? early.checkpoint! : { seq: 0, hash: "" };
    for (let i = 3; i < 6; i++) await s.append(seal(i));
    const list = (await s.list()) as AuditEvent[];
    expect(verifyAuditChain(list, KEY, { checkpoint })).toMatchObject({ ok: true, count: 6 });
    expect(verifyAuditChain(list.slice(0, 2), KEY, { checkpoint })).toEqual({ ok: false, index: 2, reason: "truncated" });
    expect(verifyAuditChain(list, KEY, { checkpoint: { seq: 2, hash: "0".repeat(64) } })).toEqual({ ok: false, index: 2, reason: "changed" });
  });

  it("never throws: bad shapes, deep nesting, bad seq are unreadable", async () => {
    const list = await fill(new MemoryAuditStore(), 2);
    for (const bad of [null, [], "text", 7]) expect(verifyAuditChain([list[0]!, bad], KEY)).toEqual({ ok: false, index: 1, reason: "unreadable" });
    let deep: unknown = 1;
    for (let i = 0; i < 100_000; i++) deep = [deep];
    expect(verifyAuditChain([{ ...list[0]!, args: deep }], KEY)).toEqual({ ok: false, index: 0, reason: "unreadable" });
    for (const seq of [NaN, 1.5, -1, "0"]) expect(verifyAuditChain([{ ...list[0]!, seq } as unknown], KEY)).toEqual({ ok: false, index: 0, reason: "unreadable" });
    const cyc: Record<string, unknown> = { ...list[0]! };
    cyc.args = cyc;
    expect(verifyAuditChain([cyc], KEY)).toEqual({ ok: false, index: 0, reason: "unreadable" });
    expect(parseAuditLine("[".repeat(100_000))).toBeNull();
  });

  it("the chain id is bound into the first entry", async () => {
    const s = new MemoryAuditStore();
    await s.append(seal(0, "logs-a"));
    const list = await s.list();
    expect(verifyAuditChain(list, KEY, { chainId: "logs-a" })).toMatchObject({ ok: true });
    expect(verifyAuditChain(list, KEY, { chainId: "logs-b" })).toEqual({ ok: false, index: 0, reason: "genesis_mismatch" });
  });
});

describe("sealing odd values", () => {
  it("BigInt, NaN, Infinity, cycles and class instances do not drop the event", async () => {
    const args: Record<string, unknown> = { big: 10n, nan: NaN, inf: Infinity, when: new Date(0), m: new Map([[1, 2]]) };
    args.self = args;
    const s = new MemoryAuditStore();
    await s.append((prev, seq) => sealAuditEvent({ ...ev(0), args }, prev, seq, KEY));
    const [e] = await s.list();
    expect(e!.args).toEqual({ big: "10", nan: null, inf: null, when: "1970-01-01T00:00:00.000Z", m: [[1, 2]], self: "[cycle]" });
    expect(verifyAuditChain([e], KEY)).toMatchObject({ ok: true });
  });
});

describe("sealing special keys", () => {
  it("__proto__, constructor and prototype stay plain keys and verify", async () => {
    const args = JSON.parse('{"__proto__":{"a":1},"constructor":{"b":2},"prototype":3}');
    const s = new MemoryAuditStore();
    await s.append((prev, seq) => sealAuditEvent({ ...ev(0), args }, prev, seq, KEY));
    const [e] = await s.list();
    expect(Object.keys(e!.args as object).sort()).toEqual(["__proto__", "constructor", "prototype"]);
    expect(({} as Record<string, unknown>).a).toBeUndefined();
    expect(verifyAuditChain([e], KEY)).toMatchObject({ ok: true });
    const line = JSON.parse(JSON.stringify(e));
    expect(verifyAuditChain([line], KEY)).toMatchObject({ ok: true });
    expect(() => sealAuditEvent({ at: 1, args: JSON.parse('{"__proto__":{"a":1}}') } as AuditEvent, null, 0, KEY)).not.toThrow();
    expect(sealAuditEvent({ ...ev(0), args: { s: new Set([1, 2]) } }, null, 0, KEY).args).toEqual({ s: [1, 2] });
  });
});

describe("parallel writers keep one chain", () => {
  it("memory store", async () => {
    const s = new MemoryAuditStore();
    await Promise.all(Array.from({ length: 50 }, (_, i) => s.append(seal(i, s.chainId))));
    const list = await s.list();
    expect(list.length).toBe(50);
    expect(verifyAuditChain(list, KEY, { chainId: s.chainId })).toMatchObject({ ok: true, count: 50 });
  });

  it("file store, two instances on one folder", async () => {
    const dir = mkdtempSync(join(tmpdir(), "tw-audit-"));
    const a = new FileAuditStore(dir), b = new FileAuditStore(dir);
    await Promise.all(Array.from({ length: 40 }, (_, i) => (i % 2 ? a : b).append(seal(i))));
    const list = await a.list();
    expect(list.length).toBe(40);
    expect(verifyAuditChain(list, KEY)).toMatchObject({ ok: true, count: 40 });
  });

  it("file store: multi-byte text across the read chunk boundary is read back whole", async () => {
    const dir = mkdtempSync(join(tmpdir(), "tw-audit-"));
    const s = new FileAuditStore(dir);
    for (let i = 0; i < 3; i++) await s.append((prev, seq) => sealAuditEvent({ ...ev(i), reason: "नमस्ते ".repeat(12_000) }, prev, seq, KEY));
    const list = await s.list();
    expect(verifyAuditChain(list, KEY)).toMatchObject({ ok: true, count: 3 });
    expect(readFileSync(join(dir, "audit.jsonl"), "utf8").split("\n").length).toBe(4);
  });

  it("file store: default chain id uses the absolute path", () => {
    const dir = mkdtempSync(join(tmpdir(), "tw-audit-"));
    const rel = relative(process.cwd(), dir);
    expect(new FileAuditStore(rel).chainId).toBe(`file:${join(absolute(dir), "audit.jsonl")}`);
  });

  it("file store: a write that fails part way is cut back, so the log keeps working", async () => {
    const dir = mkdtempSync(join(tmpdir(), "tw-audit-"));
    const s = new FileAuditStore(dir);
    await fill(s, 2);
    const real = fsOps.writeSync;
    fsOps.writeSync = (fd, buf, off, len) => { real(fd, buf, off, Math.min(len, 10)); throw Object.assign(new Error("no space"), { code: "ENOSPC" }); };
    try { await expect(s.append(seal(2))).rejects.toThrow(/no space/); } finally { fsOps.writeSync = real; }
    await s.append(seal(2));
    expect(verifyAuditChain(await s.list(), KEY)).toMatchObject({ ok: true, count: 3 });
  });

  it("file store: a damaged line is pointed at, and appending refuses", async () => {
    const dir = mkdtempSync(join(tmpdir(), "tw-audit-"));
    const s = new FileAuditStore(dir);
    await fill(s, 2);
    appendFileSync(join(dir, "audit.jsonl"), "not json\n");
    expect(verifyAuditChain(await s.list(), KEY)).toEqual({ ok: false, index: 2, reason: "unreadable" });
    await expect(s.append(seal(9))).rejects.toThrow(/damaged/);
  });

  it("postgres store (PGlite)", async () => {
    const db = new PGlite();
    await migrate(db);
    const s = new PgAuditStore(db);
    await Promise.all(Array.from({ length: 30 }, (_, i) => s.append(seal(i))));
    const list = await s.list();
    expect(list.length).toBe(30);
    expect(verifyAuditChain(list, KEY)).toMatchObject({ ok: true, count: 30 });
    await db.query(`update taintwall_audit set entry = replace(entry, '"outcome":"allowed"', '"outcome":"blocked"') where seq = 7`);
    expect(verifyAuditChain(await s.list(), KEY)).toEqual({ ok: false, index: 7, reason: "changed" });
    await db.query(`delete from taintwall_audit where seq = 12`);
    expect(verifyAuditChain((await s.list()).filter((e) => e?.seq !== 7), KEY)).toMatchObject({ ok: false, reason: "deleted" });
  });

  it("postgres: one process never races itself (no conflict retries), and prev comes from the entry, not the column", async () => {
    const db = new PGlite();
    await migrate(db);
    let conflicts = 0;
    const sql: SqlClient = { query: async (t, p) => { const r = await db.query(t, p); if (/^insert into taintwall_audit/.test(t) && r.rows.length === 0) conflicts++; return r as { rows: any[] }; } };
    const s = new PgAuditStore(sql);
    await Promise.all(Array.from({ length: 20 }, (_, i) => s.append(seal(i))));
    expect(conflicts).toBe(0);
    await db.query(`update taintwall_audit set hash = 'bogus' where seq = 19`);
    await s.append(seal(20));
    expect(verifyAuditChain(await s.list(), KEY)).toMatchObject({ ok: true, count: 21 });
  });
});

describe("guard auditChain option", () => {
  const tools = [defineTool({ name: "lookup", level: "read", run: async () => "ok" }), defineTool({ name: "send", level: "critical", run: async () => "sent" })];

  it("off by default: events carry no chain fields", async () => {
    const sink = memoryAudit();
    const g = createGuard({ tools, audit: sink });
    await g.run(g.startRun({ requester: "u1", agent: "main" }), "lookup", {});
    expect(sink.events[0]).not.toHaveProperty("hash");
    await expect(g.verifyAudit()).rejects.toThrow(/auditChain/);
  });

  it("on: events are chained in the store and passed to the sink sealed", async () => {
    const sink = memoryAudit();
    const g = createGuard({ tools, audit: sink, auditChain: true, approvals: { approver: hmacApprover(KEY), hashKey: KEY } });
    const run = g.startRun({ requester: "u1", agent: "main" });
    await Promise.all([g.run(run, "lookup", {}), g.run(run, "send", { to: "a" }), g.run(run, "lookup", { q: 2 })]);
    expect(sink.events.length).toBeGreaterThanOrEqual(3);
    expect(sink.events.every((e) => typeof e.hash === "string" && typeof e.prev === "string")).toBe(true);
    const res = await g.verifyAudit();
    expect(res).toMatchObject({ ok: true, count: sink.events.length });
    expect(await g.stores.audit!.list()).toEqual(sink.events);
    await g.run(run, "lookup", { q: 3 });
    expect(await g.verifyAudit({ checkpoint: res.ok ? res.checkpoint! : undefined })).toMatchObject({ ok: true });
  });

  it("uses the store's chain id by default, or the one given", async () => {
    const g = createGuard({ tools, auditChain: { key: KEY } });
    await g.run(g.startRun({ requester: "u1", agent: "main" }), "lookup", {});
    const list = await g.stores.audit!.list();
    expect(verifyAuditChain(list, KEY, { chainId: "memory" })).toMatchObject({ ok: true });
    const g2 = createGuard({ tools, auditChain: { key: KEY, chainId: "prod-eu" } });
    await g2.run(g2.startRun({ requester: "u1", agent: "main" }), "lookup", {});
    expect(verifyAuditChain(await g2.stores.audit!.list(), KEY, { chainId: "prod-eu" })).toMatchObject({ ok: true });
    expect(await g2.verifyAudit()).toMatchObject({ ok: true });
  });

  it("refuses to start without a key, or with a short one", () => {
    expect(() => createGuard({ tools, auditChain: true })).toThrow(/needs a key/);
    expect(() => createGuard({ tools, auditChain: { key: "short" } })).toThrow(/16 bytes/);
  });

  it("a failed audit write is reported (once per error by default) and fails open", async () => {
    const broken: AuditStore = { append: async () => { throw new Error("disk full"); }, list: async () => [] };
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    try {
      const g = createGuard({ tools, stores: { audit: broken }, auditChain: { key: KEY } });
      const run = g.startRun({ requester: "u1", agent: "main" });
      expect((await g.run(run, "lookup", {})).status).toBe("ok");
      expect((await g.run(run, "lookup", {})).status).toBe("ok");
      expect(err).toHaveBeenCalledTimes(1);
      expect(String(err.mock.calls[0]![0])).toMatch(/disk full/);
    } finally { err.mockRestore(); }

    const seen: unknown[] = [];
    const g = createGuard({ tools, stores: { audit: broken }, auditChain: { key: KEY }, onAuditError: (e) => { seen.push(e); throw new Error("handler broke"); } });
    expect((await g.run(g.startRun({ requester: "u1", agent: "main" }), "lookup", {})).status).toBe("ok");
    await new Promise((r) => setTimeout(r, 0));
    expect(seen.length).toBeGreaterThanOrEqual(1);
    expect(seen.every((e) => (e as Error).message === "disk full")).toBe(true);
  });

  it("auditFailClosed: one passing failure does not block later calls or approvals", async () => {
    let failNext = 0;
    const inner = new MemoryAuditStore();
    const flaky: AuditStore = { chainId: "memory", append: (s) => (failNext-- > 0 ? Promise.reject(new Error("blip")) : inner.append(s)), list: () => inner.list() };
    const ran: string[] = [];
    const g = createGuard({
      tools: [defineTool({ name: "lookup", level: "read", run: async () => "ok" }), defineTool({ name: "send", level: "critical", run: async () => { ran.push("send"); return "sent"; } })],
      stores: { audit: flaky }, auditChain: { key: KEY }, auditFailClosed: true, onAuditError: () => {},
      approvals: { approver: hmacApprover(KEY) },
    });
    const run = g.startRun({ requester: "u1", agent: "main" });
    expect((await g.run(run, "send", { to: "a" })).status).toBe("needs_approval");
    failNext = 1;
    expect(await g.run(run, "lookup", {})).toMatchObject({ status: "blocked", code: "audit_failed" });
    // The next write works: the approved call runs.
    const [p] = await g.pending();
    const a = { approvalId: p!.id, callHash: p!.callHash, approve: true, approver: "avi", at: Date.now() };
    expect(await g.decide({ ...a, proof: signAnswerHmac(a, KEY) })).toMatchObject({ ok: true, status: "executed" });
    expect(ran).toEqual(["send"]);
    expect((await g.run(run, "lookup", {})).status).toBe("ok");
  });

  it("auditFailClosed: a failed bookkeeping update on a blocked approval is reported", async () => {
    let fail = false;
    const inner = new MemoryAuditStore();
    const flaky: AuditStore = { chainId: "memory", append: (s) => (fail ? Promise.reject(new Error("db down")) : inner.append(s)), list: () => inner.list() };
    const approvalsStore = new MemoryApprovalStore();
    const seen: string[] = [];
    const g = createGuard({
      tools: [defineTool({ name: "send", level: "critical", run: async () => "sent" })],
      stores: { audit: flaky, approvals: approvalsStore }, auditChain: { key: KEY }, auditFailClosed: true,
      onAuditError: (e) => { seen.push((e as Error).message); },
      approvals: { approver: hmacApprover(KEY) },
    });
    const run = g.startRun({ requester: "u1", agent: "main" });
    expect((await g.run(run, "send", { to: "a" })).status).toBe("needs_approval");
    const [p] = await g.pending();
    const orig = approvalsStore.transition.bind(approvalsStore);
    approvalsStore.transition = async (id, from, to, patch, since) => { if (to === "failed") throw new Error("transition broke"); return orig(id, from, to, patch, since); };
    fail = true;
    const a = { approvalId: p!.id, callHash: p!.callHash, approve: true, approver: "avi", at: Date.now() };
    expect(await g.decide({ ...a, proof: signAnswerHmac(a, KEY) })).toMatchObject({ status: "failed" });
    await new Promise((r) => setTimeout(r, 0));
    expect(seen).toContain("transition broke");
  });

  it("auditFailClosed blocks calls and approved runs when the write fails", async () => {
    let fail = false;
    const inner = new MemoryAuditStore();
    const flaky: AuditStore = { chainId: "memory", append: (s) => (fail ? Promise.reject(new Error("db down")) : inner.append(s)), list: () => inner.list() };
    const ran: string[] = [];
    const g = createGuard({
      tools: [defineTool({ name: "lookup", level: "read", run: async () => "ok" }), defineTool({ name: "send", level: "critical", run: async () => { ran.push("send"); return "sent"; } })],
      stores: { audit: flaky }, auditChain: { key: KEY }, auditFailClosed: true, onAuditError: () => {},
      approvals: { approver: hmacApprover(KEY) },
    });
    const run = g.startRun({ requester: "u1", agent: "main" });
    expect((await g.run(run, "lookup", {})).status).toBe("ok");
    const pending = await g.run(run, "send", { to: "a" });
    expect(pending.status).toBe("needs_approval");
    fail = true;
    expect(await g.run(run, "lookup", {})).toMatchObject({ status: "blocked", code: "audit_failed" });
    const [p] = await g.pending();
    const a = { approvalId: p!.id, callHash: p!.callHash, approve: true, approver: "avi", at: Date.now() };
    const r = await g.decide({ ...a, proof: signAnswerHmac(a, KEY) });
    expect(r).toMatchObject({ status: "failed" });
    expect(ran).toEqual([]);
  });
});
