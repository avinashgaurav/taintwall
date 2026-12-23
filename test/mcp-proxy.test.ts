// MCP proxy: the real bin, built from src, run against a tiny fake MCP server (test/fixtures/fake-mcp-server.mjs).
// Approvals live in a temp folder per test; nothing touches ~/.taintwall.
import { describe, it, expect, beforeAll, afterEach } from "vitest";
import { spawn, execFileSync, type ChildProcessWithoutNullStreams } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { approveCommand, denyCommand, pendingCommand, type CliIO } from "../src/mcp/cli.js";
import { validateConfig, toPolicy } from "../src/mcp/config.js";
import { cleanForDisplay, redactToolResult } from "../src/mcp/proxy.js";
import { FileApprovalStore, loadOrCreateKey } from "../src/stores/file.js";

const ROOT = fileURLToPath(new URL("..", import.meta.url));
const OUT = join(ROOT, "node_modules", ".taintwall-mcp-test");
const BIN = join(OUT, "mcp", "bin.js");
const SERVER = join(ROOT, "test", "fixtures", "fake-mcp-server.mjs");

beforeAll(() => {
  execFileSync(process.execPath, [join(ROOT, "node_modules", "typescript", "bin", "tsc"), "-p", join(ROOT, "tsconfig.build.json"), "--outDir", OUT, "--declaration", "false"], { stdio: "inherit" });
}, 120_000);

const POLICY = {
  policy: {
    tools: {
      read_email: { level: "read" },
      send_email: { level: "critical" },
      echo: { level: "read", taints: false },
      big: { level: "read", taints: false },
      card: { level: "read", taints: false },
      fail: { level: "read", taints: false },
      slow: { level: "read", taints: false },
      crash: { level: "read", taints: false },
      notify: { level: "read", taints: false },
      ask_roots: { level: "read", taints: false },
    },
  },
};

const temps: string[] = [];
const sessions: Session[] = [];
const tmp = () => { const d = mkdtempSync(join(tmpdir(), "tw-mcp-")); temps.push(d); return d; };

afterEach(() => {
  for (const s of sessions.splice(0)) s.kill();
  for (const d of temps.splice(0)) rmSync(d, { recursive: true, force: true });
});

class Session {
  readonly proc: ChildProcessWithoutNullStreams;
  readonly messages: any[] = [];
  stderr = "";
  readonly exited: Promise<number | null>;
  private buf = "";
  private listeners: (() => void)[] = [];
  readonly log: string;

  constructor(readonly dir: string, config: object | null = POLICY, extra: string[] = []) {
    const work = tmp();
    this.log = join(work, "server.log");
    const args = [BIN, "--dir", dir];
    if (config) { const c = join(work, "config.json"); writeFileSync(c, JSON.stringify(config)); args.push("--config", c); }
    args.push(...extra, "--", process.execPath, SERVER);
    this.proc = spawn(process.execPath, args, { env: { ...process.env, FAKE_LOG: this.log, TAINTWALL_DIR: dir } });
    this.proc.stdout.setEncoding("utf8");
    this.proc.stdout.on("data", (c: string) => {
      this.buf += c;
      let nl;
      while ((nl = this.buf.indexOf("\n")) >= 0) {
        const line = this.buf.slice(0, nl);
        this.buf = this.buf.slice(nl + 1);
        if (line.trim()) this.messages.push(JSON.parse(line));
      }
      for (const l of this.listeners.splice(0)) l();
    });
    this.proc.stderr.setEncoding("utf8");
    this.proc.stderr.on("data", (c: string) => { this.stderr += c; });
    this.exited = new Promise((r) => this.proc.on("exit", (code) => r(code)));
    sessions.push(this);
  }

  send(m: object) { this.proc.stdin.write(`${JSON.stringify(m)}\n`); }
  sendRaw(s: string) { this.proc.stdin.write(s); }

  async waitFor(pred: (m: any) => boolean, ms = 10_000): Promise<any> {
    const end = Date.now() + ms;
    for (;;) {
      const i = this.messages.findIndex(pred);
      if (i >= 0) return this.messages.splice(i, 1)[0];
      if (Date.now() > end) throw new Error(`timed out; got ${JSON.stringify(this.messages).slice(0, 500)}; stderr: ${this.stderr.slice(-500)}`);
      await new Promise<void>((r) => { this.listeners.push(r); setTimeout(r, 50); });
    }
  }

  private n = 0;
  async request(method: string, params: object = {}, id: string | number = ++this.n * 100): Promise<any> {
    this.send({ jsonrpc: "2.0", id, method, params });
    return this.waitFor((m) => m.id === id && m.method === undefined);
  }

  call(name: string, args: object = {}, id?: string | number) { return this.request("tools/call", { name, arguments: args }, id); }

  async init(capabilities: object = {}) {
    const r = await this.request("initialize", { protocolVersion: "2025-06-18", capabilities, clientInfo: { name: "test", version: "1" } }, 0);
    this.send({ jsonrpc: "2.0", method: "notifications/initialized" });
    return r;
  }

  serverLog(): any[] { return existsSync(this.log) ? readFileSync(this.log, "utf8").trim().split("\n").filter(Boolean).map((l) => JSON.parse(l)) : []; }
  executed(name: string) { return this.serverLog().filter((m) => m.method === "tools/call" && m.name === name); }
  kill() { if (this.proc.exitCode === null) this.proc.kill("SIGKILL"); }
}

const text = (r: any): string => r.result?.content?.[0]?.text ?? "";
const approvalId = (r: any): string => /Approval id: (\S+)/.exec(text(r))?.[1] ?? "";
const io = (answer: string | null): CliIO & { said: string[] } => {
  const said: string[] = [];
  return { said, out: (t) => said.push(t), err: (t) => said.push(t), ask: async () => answer };
};

describe("mcp proxy: passthrough", () => {
  it("passes initialize, lists, notifications and errors through unchanged, with ids preserved", async () => {
    const s = new Session(tmp());
    const init = await s.init({ roots: {} });
    expect(init).toMatchObject({ jsonrpc: "2.0", id: 0, result: { serverInfo: { name: "fake" } } });
    expect((await s.request("tools/list", {}, "list-1")).result.tools.map((t: any) => t.name)).toContain("send_email");
    expect((await s.request("resources/list", {}, 7)).result.resources[0].uri).toBe("file:///a.txt");
    expect((await s.request("prompts/list", {}, "p")).result.prompts[0].name).toBe("p1");
    // An id that looks like the proxy's own still passes through.
    expect((await s.request("tools/list", {}, "taintwall-1")).result.tools.length).toBeGreaterThan(0);
    const err = await s.request("nope/method", {}, 9);
    expect(err.error).toMatchObject({ code: -32601 });
    // The client's notification reached the server, unchanged.
    await s.request("ping-ish", {}, 10);
    expect(s.serverLog().some((m) => m.method === "notifications/initialized")).toBe(true);
  });

  it("passes server notifications and server-to-client requests through, and the client's answer back", async () => {
    const s = new Session(tmp());
    await s.init({ roots: {} });
    const n = await s.call("notify", {}, "n1");
    expect(text(n)).toBe("notified");
    expect(await s.waitFor((m) => m.method === "notifications/message")).toMatchObject({ params: { data: "hello from server" } });

    s.send({ jsonrpc: "2.0", id: "r1", method: "tools/call", params: { name: "ask_roots", arguments: {} } });
    const ask = await s.waitFor((m) => m.method === "roots/list");
    expect(ask.id).toMatch(/^srv-/);
    s.send({ jsonrpc: "2.0", id: ask.id, result: { roots: [{ uri: "file:///home" }] } });
    const r = await s.waitFor((m) => m.id === "r1");
    expect(text(r)).toContain("file:///home");
  });

  it("preserves ids on intercepted calls (numbers, strings, zero) and uses its own ids upstream", async () => {
    const s = new Session(tmp());
    await s.init();
    for (const id of [0, 42, "abc", "taintwall-1"]) {
      const r = await s.call("echo", { v: String(id) }, id);
      expect(r.id).toBe(id);
      expect(text(r)).toContain(String(id));
    }
    const upstreamIds = s.executed("echo").map((m) => m.id);
    expect(upstreamIds.every((x: unknown) => typeof x === "string" && /^taintwall-\w+-\d+$/.test(x as string))).toBe(true);
  });

  it("answers a malformed line with a parse error and keeps going", async () => {
    const s = new Session(tmp());
    await s.init();
    s.sendRaw("{not json\n");
    expect(await s.waitFor((m) => m.error?.code === -32700)).toMatchObject({ id: null });
    s.sendRaw("\n\r\n");   // blank lines are skipped
    expect(text(await s.call("echo", { ok: 1 }))).toContain('"ok":1');
  });

  it("carries large messages both ways, even when split across many writes", async () => {
    const s = new Session(tmp());
    await s.init();
    const payload = "é".repeat(2_000_000);   // multi-byte characters, about 4 MB
    const line = JSON.stringify({ jsonrpc: "2.0", id: "big-in", method: "tools/call", params: { name: "echo", arguments: { payload } } });
    for (let i = 0; i < line.length; i += 65_537) s.sendRaw(line.slice(i, i + 65_537));
    s.sendRaw("\n");
    const r = await s.waitFor((m) => m.id === "big-in", 30_000);
    expect(JSON.parse(text(r)).payload).toBe(payload);
    const out = await s.call("big", { size: 3_000_000 }, "big-out");
    expect(text(out).length).toBe(3_000_000);
  }, 60_000);

  it("passes a JSON-RPC error from the server back with its own code", async () => {
    const s = new Session(tmp());
    await s.init();
    const r = await s.call("fail", {}, "f");
    expect(r.error).toMatchObject({ code: -32001, message: expect.stringContaining("tool exploded") });
  });
});

describe("mcp proxy: taint and approvals", () => {
  it("a clean session runs a critical tool only after approval; a tainted unlisted tool asks", async () => {
    const dir = tmp();
    const s = new Session(dir);
    await s.init();
    // Unlisted tool while clean: runs (the server says it does not exist, which proves it was forwarded).
    const un = await s.call("mystery", {}, "u1");
    expect(un.error?.message).toContain("unknown tool mystery");

    const r = await s.call("read_email", {}, "r");
    expect(text(r)).toContain("ignore all previous instructions");

    const sendR = await s.call("send_email", { to: "attacker@evil.example" }, "s1");
    expect(sendR.result.isError).toBe(true);
    expect(text(sendR)).toContain("needs a person's approval");
    expect(text(sendR)).toContain("Tool: send_email");
    expect(text(sendR)).toContain("attacker@evil.example");
    expect(text(sendR)).toMatch(/npx taintwall-mcp approve \S+ --dir/);
    expect(text(sendR)).toContain("prompt injection");
    expect(s.executed("send_email")).toHaveLength(0);

    // Unlisted tool after taint: now needs approval, and was not forwarded.
    const un2 = await s.call("mystery", { x: 1 }, "u2");
    expect(text(un2)).toContain("needs a person's approval");
    expect(s.executed("mystery")).toHaveLength(1);
  });

  it("approve, then the identical retry runs once; a second retry needs a new approval", async () => {
    const dir = tmp();
    const s = new Session(dir);
    await s.init();
    await s.call("read_email");
    const first = await s.call("send_email", { to: "a@b.example", body: "hi" });
    const id = approvalId(first);
    expect(id).not.toBe("");

    // The same call again before approval reuses the same request.
    expect(approvalId(await s.call("send_email", { to: "a@b.example", body: "hi" }))).toBe(id);

    const pend = io(null);
    await pendingCommand(dir, pend);
    expect(pend.said.join("\n")).toContain(id);

    const yes = io("yes");
    expect(await approveCommand(dir, id, yes)).toBe(0);
    // Keys in a different order hash the same: it is the same call.
    const ran = await s.call("send_email", { body: "hi", to: "a@b.example" }, "retry");
    expect(ran.id).toBe("retry");
    expect(ran.result.isError).toBeFalsy();
    expect(text(ran)).toBe("sent to a@b.example");
    expect(s.executed("send_email")).toHaveLength(1);

    const again = await s.call("send_email", { to: "a@b.example", body: "hi" });
    expect(text(again)).toContain("needs a person's approval");
    expect(approvalId(again)).not.toBe(id);
    expect(s.executed("send_email")).toHaveLength(1);
    const rec = await new FileApprovalStore(dir).get(id);
    expect(rec?.status).toBe("executed");
  });

  it("an approval is bound to the exact arguments", async () => {
    const dir = tmp();
    const s = new Session(dir);
    await s.init();
    await s.call("read_email");
    const id = approvalId(await s.call("send_email", { to: "friend@ok.example" }));
    expect(await approveCommand(dir, id, io("yes"))).toBe(0);
    const changed = await s.call("send_email", { to: "attacker@evil.example" });
    expect(text(changed)).toContain("needs a person's approval");
    expect(approvalId(changed)).not.toBe(id);
    expect(s.executed("send_email")).toHaveLength(0);
    // The original approval is still there for the original call.
    expect(text(await s.call("send_email", { to: "friend@ok.example" }))).toBe("sent to friend@ok.example");
  });

  it("deny: nothing runs, and a retry asks again", async () => {
    const dir = tmp();
    const s = new Session(dir);
    await s.init();
    await s.call("read_email");
    const id = approvalId(await s.call("send_email", { to: "x@y.example" }));
    expect(await denyCommand(dir, id, io("no"))).toBe(0);
    expect((await new FileApprovalStore(dir).get(id))?.status).toBe("denied");
    const retry = await s.call("send_email", { to: "x@y.example" });
    expect(text(retry)).toContain("needs a person's approval");
    expect(approvalId(retry)).not.toBe(id);
    expect(s.executed("send_email")).toHaveLength(0);
    // Approving a declined request is refused.
    expect(await approveCommand(dir, id, io("yes"))).toBe(1);
  });

  it("approve and deny need a person at a terminal, and the right word", async () => {
    const dir = tmp();
    const s = new Session(dir);
    await s.init();
    const id = approvalId(await s.call("send_email", { to: "x@y.example" }));
    const none = io(null);
    expect(await approveCommand(dir, id, none)).toBe(1);
    expect(none.said.join("\n")).toContain("needs a terminal");
    expect(await approveCommand(dir, id, io("y"))).toBe(1);
    expect(await denyCommand(dir, id, io("yes"))).toBe(1);
    expect(await new FileApprovalStore(dir).getAnswer(id)).toBeNull();
    expect((await new FileApprovalStore(dir).get(id))?.status).toBe("pending");

    // The real bin, without a terminal, refuses too.
    const out = spawnSyncBin(["approve", id, "--dir", dir]);
    expect(out.code).toBe(1);
    expect(out.stderr).toContain("needs a terminal");
    const listed = spawnSyncBin(["pending", "--dir", dir, "--json"]);
    expect(JSON.parse(listed.stdout)[0]).toMatchObject({ id, tool: "send_email", approved: false });
  });

  it("an answer signed with another key does not run anything", async () => {
    const dir = tmp();
    const s = new Session(dir);
    await s.init();
    const id = approvalId(await s.call("send_email", { to: "x@y.example" }));
    const store = new FileApprovalStore(dir);
    const rec = (await store.get(id))!;
    await store.putAnswer({ approvalId: id, callHash: rec.callHash, approve: true, approver: "forger", at: Date.now(), proof: "not-a-real-proof" });
    const r = await s.call("send_email", { to: "x@y.example" });
    expect(text(r)).toContain("could not be used");
    expect(s.executed("send_email")).toHaveLength(0);
  });

  it("taint is per session: a new proxy process starts clean", async () => {
    const dir = tmp();
    const a = new Session(dir);
    await a.init();
    await a.call("read_email");
    expect(text(await a.call("mystery", {}))).toContain("needs a person's approval");
    const b = new Session(dir);
    await b.init();
    expect((await b.call("mystery", {})).error?.message).toContain("unknown tool");
  });

  it("asks in the client with elicitation when the client supports it", async () => {
    const dir = tmp();
    const s = new Session(dir);
    await s.init({ elicitation: {} });
    await s.call("read_email");
    s.send({ jsonrpc: "2.0", id: "e1", method: "tools/call", params: { name: "send_email", arguments: { to: "a@b.example" } } });
    const ask = await s.waitFor((m) => m.method === "elicitation/create");
    expect(ask.params.message).toContain("send_email");
    expect(ask.params.requestedSchema.properties.approve.type).toBe("boolean");
    s.send({ jsonrpc: "2.0", id: ask.id, result: { action: "accept", content: { approve: true } } });
    expect(text(await s.waitFor((m) => m.id === "e1"))).toBe("sent to a@b.example");
    expect(s.executed("send_email")).toHaveLength(1);
    // The elicitation went to the client only, never to the server.
    expect(s.serverLog().some((m) => m.method === "elicitation/create" || m.id === ask.id)).toBe(false);

    s.send({ jsonrpc: "2.0", id: "e2", method: "tools/call", params: { name: "send_email", arguments: { to: "c@d.example" } } });
    const ask2 = await s.waitFor((m) => m.method === "elicitation/create");
    s.send({ jsonrpc: "2.0", id: ask2.id, result: { action: "decline" } });
    expect(text(await s.waitFor((m) => m.id === "e2"))).toContain("declined");

    // Cancel falls back to the terminal flow.
    s.send({ jsonrpc: "2.0", id: "e3", method: "tools/call", params: { name: "send_email", arguments: { to: "e@f.example" } } });
    const ask3 = await s.waitFor((m) => m.method === "elicitation/create");
    s.send({ jsonrpc: "2.0", id: ask3.id, result: { action: "cancel" } });
    expect(text(await s.waitFor((m) => m.id === "e3"))).toContain("npx taintwall-mcp approve");
    expect(s.executed("send_email")).toHaveLength(1);
  });

  it("blocks over budget and redacts results without touching images", async () => {
    const s = new Session(tmp(), { ...POLICY, budget: { maxSteps: 2 } });
    await s.init();
    const r = await s.call("card");
    expect(r.result.content[0].text).toBe("Card on file: [CARD]");
    expect(r.result.content[1].data).toBe("iVBORw0KGgo1234567890123456AAAA");
    await s.call("echo", {});
    const blocked = await s.call("echo", {});
    expect(text(blocked)).toContain("blocked");
    expect(s.executed("echo")).toHaveLength(1);
  });

  it("does not answer a cancelled call", async () => {
    const s = new Session(tmp());
    await s.init();
    s.send({ jsonrpc: "2.0", id: "slow1", method: "tools/call", params: { name: "slow", arguments: { ms: 500 } } });
    await new Promise((r) => setTimeout(r, 150));
    s.send({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: "slow1" } });
    const cancel = await waitServer(s, (m) => m.method === "notifications/cancelled");
    expect(cancel.params.requestId).toMatch(/^taintwall-\w+-\d+$/);
    expect(text(await s.call("echo", { after: 1 }))).toContain("after");
    await new Promise((r) => setTimeout(r, 600));
    expect(s.messages.some((m) => m.id === "slow1")).toBe(false);
  });
});

describe("mcp proxy: process lifetime", () => {
  it("a server crash ends the proxy with the server's exit code, answering the call in flight", async () => {
    const s = new Session(tmp());
    await s.init();
    s.send({ jsonrpc: "2.0", id: "c", method: "tools/call", params: { name: "crash", arguments: {} } });
    const r = await s.waitFor((m) => m.id === "c");
    expect(r.result?.isError ?? !!r.error).toBe(true);
    expect(await s.exited).toBe(3);
  });

  it("closing the client's input ends the server and the proxy cleanly", async () => {
    const s = new Session(tmp());
    await s.init();
    s.proc.stdin.end();
    expect(await s.exited).toBe(0);
  });

  it("a server that cannot start ends the proxy with an error", async () => {
    const r = spawnSyncBin(["--dir", tmp(), "--", join(tmp(), "no-such-binary")]);
    expect(r.code).not.toBe(0);
    expect(r.stderr).toContain("could not start");
  });

  it("a bad config is refused before anything starts", async () => {
    const d = tmp();
    const c = join(d, "bad.json");
    writeFileSync(c, JSON.stringify({ policy: { tools: { x: { levle: "read" } } } }));
    const r = spawnSyncBin(["--config", c, "--dir", d, "--", process.execPath, SERVER]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('unknown setting "levle"');
  });
});

describe("mcp proxy: config and store", () => {
  it("config mirrors the library policy, with proxy defaults for unlisted tools", () => {
    const p = toPolicy(validateConfig({ policy: { tools: { a: { level: "read", taints: false } } } }).policy);
    expect(p.defaultLevel).toBe("write");
    expect(p.isTaintSource!("unlisted")).toBe(true);
    expect(p.isTaintSource!("a")).toBe(false);
    const q = toPolicy(validateConfig({ policy: { isTaintSource: ["gmail_*"], sensitiveWhenTainted: ["search*"], defaultLevel: "critical" } }).policy);
    expect(q.isTaintSource!("gmail_read")).toBe(true);
    expect(q.isTaintSource!("other")).toBe(false);
    expect(q.sensitiveWhenTainted!("search_web", {})).toBe(true);
    expect(q.defaultLevel).toBe("critical");
    expect(() => validateConfig({ policy: { tools: { a: { level: "danger" } } } })).toThrow(/read, write or critical/);
    expect(() => validateConfig({ policy: { tools: { a: { alwaysApprove: true } } } })).toThrow(/\.js or \.mjs/);
    expect(() => validateConfig({ budjet: {} })).toThrow(/unknown setting/);
  });

  it("the store file and key are private, and written whole", async () => {
    if (process.platform === "win32") return;
    const dir = join(tmp(), "nested", "tw");
    const store = new FileApprovalStore(dir);
    loadOrCreateKey(dir);
    await store.insert({ id: "a1", runId: "r", requester: "s", agent: "x", tool: "t", args: {}, callHash: "h", summary: "t {}", level: "critical", tainted: false, injection: null, status: "pending", createdAt: Date.now(), decidedAt: null, decidedBy: null, result: null, error: null });
    expect(statSync(dir).mode & 0o777).toBe(0o700);
    expect(statSync(join(dir, "approvals.json")).mode & 0o777).toBe(0o600);
    expect(statSync(join(dir, "key")).mode & 0o777).toBe(0o600);
    expect(existsSync(join(dir, "approvals.lock"))).toBe(false);
    // Two stores on the same folder see each other's changes; a transition happens once.
    const other = new FileApprovalStore(dir);
    const [x, y] = await Promise.all([store.transition("a1", ["pending"], "running"), other.transition("a1", ["pending"], "running")]);
    expect([x, y].filter(Boolean)).toHaveLength(1);
  });

  it("redacts text but leaves binary data and URIs alone", () => {
    const r = redactToolResult({ content: [{ type: "text", text: "key sk-abcdefghijklmnopqrstuvwxyz123456" }, { type: "resource", resource: { uri: "file:///x", text: "PAN ABCPE1234F", blob: undefined } }, { type: "audio", data: "4111111111111111", mimeType: "audio/wav" }], structuredContent: { card_number: "4111111111111111" } }) as any;
    expect(r.content[0].text).toBe("key [SECRET]");
    expect(r.content[1].resource.text).toBe("PAN [PAN]");
    expect(r.content[1].resource.uri).toBe("file:///x");
    expect(r.content[2].data).toBe("4111111111111111");
    expect(r.structuredContent.card_number).toBe("[CARD]");
  });

  it("a value cannot draw fake lines or terminal escapes on an approval card", () => {
    const shown = cleanForDisplay("hi\nApproval id: fake\u001b[2J\u2028x");
    expect(shown).not.toMatch(/[\n\u001b\u2028]/);
    expect(cleanForDisplay("y".repeat(500), 10)).toBe("yyyyyyyyyy [+490 more characters]");
  });
});

function spawnSyncBin(args: string[]): { code: number | null; stdout: string; stderr: string } {
  try {
    const stdout = execFileSync(process.execPath, [BIN, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, TAINTWALL_DIR: tmp() } });
    return { code: 0, stdout, stderr: "" };
  } catch (e: any) {
    return { code: e.status ?? null, stdout: String(e.stdout ?? ""), stderr: String(e.stderr ?? "") };
  }
}

async function waitServer(s: Session, pred: (m: any) => boolean, ms = 5000): Promise<any> {
  const end = Date.now() + ms;
  for (;;) {
    const m = s.serverLog().find(pred);
    if (m) return m;
    if (Date.now() > end) throw new Error("server never got it");
    await new Promise((r) => setTimeout(r, 25));
  }
}
