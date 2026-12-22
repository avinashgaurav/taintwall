import { describe, it, expect } from "vitest";
import { generateKeyPairSync, sign } from "node:crypto";
import { DeviceRegistry, DeviceAuthError, canonicalRequest, deviceApprover } from "../src/devices.js";
import { MemoryDeviceStore, MemoryEgressStore } from "../src/stores/memory.js";
import { Sealer, newKey, isSealed } from "../src/sealer.js";
import { isPrivateIp, safePublicUrl, safeFetchText, guardedFetch } from "../src/netguard.js";
import { EgressLog, mergeEgress, dayIn } from "../src/egress.js";
import { globToRegExp, relativeInside, checkPath } from "../src/paths.js";
import { stableStringify, callHash } from "../src/util.js";
import { canonicalAnswer } from "../src/approvals.js";
import { sha256Hex } from "../src/util.js";

describe("devices", () => {
  const phone = generateKeyPairSync("ec", { namedCurve: "P-256" });
  const approveKey = generateKeyPairSync("ed25519");
  const signReq = (key: any, ts: string, method: string, path: string, body: string) => {
    const data = Buffer.from(canonicalRequest(ts, method, path, sha256Hex(body)));
    const s = key.asymmetricKeyType === "ed25519" ? sign(null, data, key) : sign("sha256", data, { key, dsaEncoding: "ieee-p1363" });
    return s.toString("base64url");
  };

  it("accepts a signed request once, refuses replays, stale, unknown and revoked devices", async () => {
    let now = 5_000_000;
    const reg = new DeviceRegistry(new MemoryDeviceStore(), { now: () => now });
    await reg.register({ id: "phone-1", name: "Phone", publicJwk: phone.publicKey.export({ format: "jwk" }) as JsonWebKey, approveJwk: approveKey.publicKey.export({ format: "jwk" }) as JsonWebKey });
    const ts = String(now);
    const req = { deviceId: "phone-1", timestamp: ts, method: "POST", path: "/talk", body: '{"q":"hi"}', signature: signReq(phone.privateKey, ts, "POST", "/talk", '{"q":"hi"}') };
    expect((await reg.verify(req)).id).toBe("phone-1");
    await expect(reg.verify(req)).rejects.toThrow("replayed");
    await expect(reg.verify({ ...req, body: '{"q":"bye"}' })).rejects.toThrow("bad signature");
    await expect(reg.verify({ ...req, approval: true })).rejects.toThrow("bad signature");
    now += 120_000;
    await expect(reg.verify(req)).rejects.toThrow("stale");
    await expect(reg.verify({ ...req, deviceId: "nope", timestamp: String(now) })).rejects.toBeInstanceOf(DeviceAuthError);
    await reg.revoke("phone-1");
    const ts2 = String(now);
    await expect(reg.verify({ ...req, timestamp: ts2, signature: signReq(phone.privateKey, ts2, "POST", "/talk", req.body) })).rejects.toThrow("revoked");
  });

  it("deviceApprover checks the approval key, not the ordinary key", async () => {
    const reg = new DeviceRegistry(new MemoryDeviceStore());
    await reg.register({ id: "phone-1", name: "Phone", publicJwk: phone.publicKey.export({ format: "jwk" }) as JsonWebKey, approveJwk: approveKey.publicKey.export({ format: "jwk" }) as JsonWebKey });
    const ap = deviceApprover(reg);
    const a = { approvalId: "x", callHash: "h", approve: true, approver: "phone-1", at: 1 };
    const good = sign(null, Buffer.from(canonicalAnswer(a)), approveKey.privateKey).toString("base64url");
    const wrongKey = sign("sha256", Buffer.from(canonicalAnswer(a)), { key: phone.privateKey, dsaEncoding: "ieee-p1363" }).toString("base64url");
    expect(await ap.verify({ ...a, proof: good }, {} as any)).toBe(true);
    expect(await ap.verify({ ...a, proof: wrongKey }, {} as any)).toBe(false);
  });
});

describe("sealer", () => {
  const s = new Sealer({ keys: { "1": newKey() }, blindKey: newKey() });
  it("round trips, binds the column, detects tampering", () => {
    const v = s.seal("users.phone", "+91 98765 43210")!;
    expect(isSealed(v)).toBe(true);
    expect(s.open("users.phone", v)).toBe("+91 98765 43210");
    expect(() => s.open("users.email", v)).toThrow();
    const bad = v.slice(0, -2) + (v.endsWith("A") ? "BB" : "AA");
    expect(() => s.open("users.phone", bad)).toThrow();
    expect(s.openJson("t.c", s.sealJson("t.c", { a: [1] }))).toEqual({ a: [1] });
    expect(s.seal("t.c", null)).toBeNull();
  });
  it("rotation and blind indexes", () => {
    const k1 = newKey(), k2 = newKey(), blindKey = newKey();
    const old = new Sealer({ keys: { "1": k1 }, blindKey });
    const both = new Sealer({ keys: { "1": k1, "2": k2 }, blindKey });
    const v1 = old.seal("t.c", "x")!;
    const v2 = both.reseal("t.c", v1)!;
    expect(v2.startsWith("v2:")).toBe(true);
    expect(both.open("t.c", v2)).toBe("x");
    expect(both.blind("pnr", " ab12cd ")).toBe(old.blind("pnr", "AB12CD"));
    expect(new Sealer({ keys: { "1": k1 }, requireSealed: true }).open.bind(null as any)).toBeTypeOf("function");
    expect(() => new Sealer({ keys: { "1": k1 }, requireSealed: true }).open("t.c", "plain")).toThrow();
  });
  it("refuses bad keys", () => {
    expect(() => new Sealer({ keys: { "1": "short" } })).toThrow();
    expect(() => new Sealer({ keys: { a: newKey() } })).toThrow();
  });
});

describe("safe fetch", () => {
  it("private and reserved addresses", () => {
    for (const ip of ["127.0.0.1", "10.1.2.3", "169.254.169.254", "192.168.1.1", "172.16.0.1", "100.64.0.1", "::1", "fe80::1", "::ffff:127.0.0.1", "::ffff:7f00:1", "64:ff9b::a9fe:a9fe", "2002:7f00:1::", "fc00::1", "not-an-ip"])
      expect(isPrivateIp(ip), ip).toBe(true);
    for (const ip of ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111"]) expect(isPrivateIp(ip), ip).toBe(false);
  });
  it("only public http(s) web addresses", () => {
    expect(safePublicUrl("https://example.com/a")).not.toBeNull();
    for (const u of ["http://localhost/", "http://127.0.0.1/", "http://[::1]/", "http://169.254.169.254/latest", "https://user:pw@example.com/", "file:///etc/passwd", "http://intranet/", "http://printer.local/", "http://db.internal/", "gopher://x.com/"])
      expect(safePublicUrl(u), u).toBeNull();
  });
  it("refuses before connecting", async () => {
    await expect(safeFetchText("http://169.254.169.254/latest/meta-data")).rejects.toThrow("not a public web address");
    await expect(guardedFetch("http://example.com/")).rejects.toThrow("https");
  });
});

describe("egress", () => {
  it("merges, counts per day in a time zone, never content", async () => {
    expect(mergeEgress([{ kind: "model_call", tokens: 10 }, { kind: "model_call", tokens: 5 }, { kind: "x", count: 0 }])).toEqual([{ kind: "model_call", count: 2, tokens: 15 }]);
    const at = Date.UTC(2026, 11, 22, 20, 0);
    expect(dayIn("Asia/Kolkata", at)).toBe("2026-12-23");
    const log = new EgressLog(new MemoryEgressStore(), "Asia/Kolkata", () => at);
    await log.record([{ kind: "web_fetch" }, { kind: "web_fetch" }]);
    await log.recordRedactions({ card: 2 });
    expect(await log.report(1)).toEqual([
      { day: "2026-12-23", kind: "redacted_card", count: 2, tokens: 0 },
      { day: "2026-12-23", kind: "web_fetch", count: 2, tokens: 0 },
    ]);
  });
});

describe("paths", () => {
  it("globs", () => {
    expect(globToRegExp("test/**").test("test/a/b.ts")).toBe(true);
    expect(globToRegExp("**/*.env").test("a/b/.env")).toBe(true); // a deny rule for *.env also covers .env
    expect(globToRegExp("**/*.env").test("a/prod.env")).toBe(true);
    expect(globToRegExp("**/*.env").test("prod.env")).toBe(true);
    expect(globToRegExp("src/*.ts").test("src/a/b.ts")).toBe(false);
  });
  it("relative inside root", () => {
    expect(relativeInside("src/a.ts", "/repo")).toBe("src/a.ts");
    expect(relativeInside("/repo", "/repo")).toBe(".");
    expect(relativeInside("/repository/x", "/repo")).toBeNull();
    expect(relativeInside("a\0b", "/repo")).toBeNull();
    expect(checkPath("src\\..\\..\\etc", { root: "/repo" })).not.toBeNull();
  });
});

describe("hashing", () => {
  it("stable regardless of key order; different for different args", () => {
    expect(stableStringify({ b: 1, a: { d: 2, c: 3 } })).toBe('{"a":{"c":3,"d":2},"b":1}');
    expect(callHash("t", { a: 1, b: 2 })).toBe(callHash("t", { b: 2, a: 1 }));
    expect(callHash("t", { a: 1 })).not.toBe(callHash("t", { a: 2 }));
    expect(callHash("t", { a: 1 }, "k1")).not.toBe(callHash("t", { a: 1 }, "k2"));
  });
});
