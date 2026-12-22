import { describe, it, expect, beforeAll } from "vitest";
import { readFileSync } from "node:fs";
import { PGlite } from "@electric-sql/pglite";
import { postgresStores, migrate, SCHEMA } from "../src/stores/postgres.js";
import { createGuard, defineTool } from "../src/guard.js";
import { hmacApprover, signAnswerHmac } from "../src/approvals.js";

const SECRET = "a-long-enough-test-secret-0123456789";

describe("postgres stores (PGlite)", () => {
  let db: PGlite;
  beforeAll(async () => {
    db = new PGlite();
    await migrate(db);
    await migrate(db); // safe to run twice
  });

  it("schema.sql matches the embedded schema", () => {
    expect(readFileSync(new URL("../schema.sql", import.meta.url), "utf8")).toBe(SCHEMA);
  });

  it("full approval flow, rate limits, kill switch and egress", async () => {
    const sent: unknown[] = [];
    const stores = postgresStores(db);
    const guard = createGuard({
      stores,
      tools: [
        defineTool({ name: "send", level: "critical", run: async (a) => { sent.push(a); return { ok: true }; } }),
        defineTool({ name: "note", level: "write", rateLimit: { n: 1, per: "minute" }, run: async () => "saved" }),
        defineTool({ name: "lookup", level: "read", run: async () => "card 4111111111111111" }),
      ],
      approvals: { approver: hmacApprover(SECRET) },
    });
    const run = guard.startRun({ requester: "u1", agent: "main" });
    const r = await guard.run(run, "send", { to: "a@b.com", n: 1 });
    expect(r.status).toBe("needs_approval");
    const again = await guard.run(run, "send", { n: 1, to: "a@b.com" });
    expect(again.status === "needs_approval" && r.status === "needs_approval" && again.approvalId === r.approvalId).toBe(true);

    const [p] = await guard.pending();
    expect(p).toMatchObject({ tool: "send", args: { to: "a@b.com", n: 1 }, requester: "u1", status: "pending" });
    const a = { approvalId: p!.id, callHash: p!.callHash, approve: true, approver: "avi", at: Date.now() };
    expect(await guard.decide({ ...a, proof: signAnswerHmac(a, SECRET) })).toMatchObject({ status: "executed" });
    expect(await guard.decide({ ...a, proof: signAnswerHmac(a, SECRET) })).toMatchObject({ code: "not_waiting" });
    expect(sent.length).toBe(1);
    expect((await stores.approvals.get(p!.id))!.result).toEqual({ ok: true });

    expect((await guard.run(run, "note", {})).status).toBe("ok");
    expect(await guard.run(run, "note", {})).toMatchObject({ code: "rate_limit" });

    expect((await guard.run(run, "lookup", {}))).toMatchObject({ output: "card [CARD]" });
    expect((await guard.egress.report()).some((x) => x.kind === "redacted_card" && x.count === 1)).toBe(true);

    await guard.kill();
    // A second guard on the same database sees the kill switch.
    const other = createGuard({ stores: postgresStores(db), policy: { defaultLevel: "read" } });
    const r2 = other.startRun({ requester: "u1", agent: "main" });
    expect(await other.call(r2, { tool: "x", args: {} }, () => 1)).toMatchObject({ code: "killed" });
    await other.revive();
  });

  it("devices and replay guard", async () => {
    const s = postgresStores(db).devices;
    expect(await s.insert({ id: "d1", name: "Phone", publicJwk: { kty: "OKP", crv: "Ed25519", x: "abc" }, approveJwk: null, createdAt: 1, revokedAt: null })).toBe(true);
    expect((await s.get("d1"))!.publicJwk).toEqual({ kty: "OKP", crv: "Ed25519", x: "abc" });
    expect(await s.remember("k", 1)).toBe(true);
    expect(await s.remember("k", 2)).toBe(false);
    expect(await s.revoke("d1", 5)).toBe(true);
    expect(await s.revoke("d1", 6)).toBe(false);
  });
});
