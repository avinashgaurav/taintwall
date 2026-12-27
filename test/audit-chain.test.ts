import { describe, it, expect } from "vitest";
import { mkdtempSync, appendFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { PGlite } from "@electric-sql/pglite";
import { createGuard, defineTool, memoryAudit } from "../src/guard.js";
import { AUDIT_GENESIS, sealAuditEvent, verifyAuditChain } from "../src/audit-chain.js";
import { MemoryAuditStore } from "../src/stores/memory.js";
import { FileAuditStore } from "../src/stores/file.js";
import { migrate, PgAuditStore } from "../src/stores/postgres.js";
import { hmacApprover } from "../src/approvals.js";
import type { AuditStore } from "../src/stores/types.js";
import type { AuditEvent } from "../src/types.js";

const KEY = "an-audit-chain-test-key-0123456789";
const ev = (i: number): AuditEvent => ({ at: 1000 + i, runId: `r${i}`, requester: "u1", agent: "main", tool: `t${i}`, outcome: "allowed" });

async function fill(store: AuditStore, n: number) {
  for (let i = 0; i < n; i++) await store.append((prev, seq) => sealAuditEvent(ev(i), prev, seq, KEY));
  return store.list();
}

describe("verifyAuditChain", () => {
  it("a clean chain verifies, and the head is the last hash", async () => {
    const list = await fill(new MemoryAuditStore(), 5);
    expect(list[0]!.prev).toBe(AUDIT_GENESIS);
    expect(list.map((e) => e.seq)).toEqual([0, 1, 2, 3, 4]);
    expect(verifyAuditChain(list, KEY)).toEqual({ ok: true, count: 5, head: list[4]!.hash });
    expect(verifyAuditChain([], KEY)).toMatchObject({ ok: true, count: 0 });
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

  it("entries cut from the end are found with a saved head", async () => {
    const list = await fill(new MemoryAuditStore(), 5);
    const head = list[4]!.hash!;
    expect(verifyAuditChain(list, KEY, { head })).toMatchObject({ ok: true });
    expect(verifyAuditChain(list.slice(0, 3), KEY)).toMatchObject({ ok: true });
    expect(verifyAuditChain(list.slice(0, 3), KEY, { head })).toEqual({ ok: false, index: 3, reason: "truncated" });
  });
});

describe("parallel writers keep one chain", () => {
  it("memory store", async () => {
    const s = new MemoryAuditStore();
    await Promise.all(Array.from({ length: 50 }, (_, i) => s.append((prev, seq) => sealAuditEvent(ev(i), prev, seq, KEY))));
    const list = await s.list();
    expect(list.length).toBe(50);
    expect(verifyAuditChain(list, KEY)).toMatchObject({ ok: true, count: 50 });
  });

  it("file store, two instances on one folder", async () => {
    const dir = mkdtempSync(join(tmpdir(), "tw-audit-"));
    const a = new FileAuditStore(dir), b = new FileAuditStore(dir);
    await Promise.all(Array.from({ length: 40 }, (_, i) => (i % 2 ? a : b).append((prev, seq) => sealAuditEvent(ev(i), prev, seq, KEY))));
    const list = await a.list();
    expect(list.length).toBe(40);
    expect(verifyAuditChain(list, KEY)).toMatchObject({ ok: true, count: 40 });
  });

  it("file store: a damaged line is pointed at", async () => {
    const dir = mkdtempSync(join(tmpdir(), "tw-audit-"));
    const s = new FileAuditStore(dir);
    await fill(s, 2);
    appendFileSync(join(dir, "audit.jsonl"), "not json\n");
    expect(verifyAuditChain(await s.list(), KEY)).toEqual({ ok: false, index: 2, reason: "changed" });
    await expect(s.append((prev, seq) => sealAuditEvent(ev(9), prev, seq, KEY))).rejects.toThrow(/damaged/);
  });

  it("postgres store (PGlite)", async () => {
    const db = new PGlite();
    await migrate(db);
    const s = new PgAuditStore(db);
    await Promise.all(Array.from({ length: 30 }, (_, i) => s.append((prev, seq) => sealAuditEvent(ev(i), prev, seq, KEY))));
    const list = await s.list();
    expect(list.length).toBe(30);
    expect(verifyAuditChain(list, KEY)).toMatchObject({ ok: true, count: 30 });
    await db.query(`update taintwall_audit set entry = replace(entry, '"outcome":"allowed"', '"outcome":"blocked"') where seq = 7`);
    expect(verifyAuditChain(await s.list(), KEY)).toEqual({ ok: false, index: 7, reason: "changed" });
    await db.query(`delete from taintwall_audit where seq = 12`);
    expect(verifyAuditChain((await s.list()).filter((e) => e.seq !== 7), KEY)).toMatchObject({ ok: false, reason: "deleted" });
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
    expect(await g.verifyAudit({ head: res.ok ? res.head : "" })).toMatchObject({ ok: true });
  });

  it("works without a sink, and with an explicit key", async () => {
    const g = createGuard({ tools, auditChain: { key: KEY } });
    await g.run(g.startRun({ requester: "u1", agent: "main" }), "lookup", {});
    expect(verifyAuditChain(await g.stores.audit!.list(), KEY)).toMatchObject({ ok: true });
  });

  it("refuses to start without a key", () => {
    expect(() => createGuard({ tools, auditChain: true })).toThrow(/needs a key/);
  });
});
