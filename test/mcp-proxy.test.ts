// MCP proxy: the real bin, built from src, run against a tiny fake MCP server (test/fixtures/fake-mcp-server.mjs).
// Approvals live in a temp folder per test; nothing touches ~/.taintwall.
import { describe, it, expect, beforeAll, afterEach } from "vitest";
import { spawn, execFileSync, type ChildProcessWithoutNullStreams } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, utimesSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { approveCommand, denyCommand, pendingCommand, type CliIO } from "../src/mcp/cli.js";
import { applyPreset, PRESETS, sqlLevel, validateConfig, toPolicy } from "../src/mcp/config.js";
import { Policy } from "../src/policy.js";
import { checkPath } from "../src/paths.js";
import { cleanForDisplay, redactToolResult } from "../src/mcp/proxy.js";
import { showCommand } from "../src/mcp/cli.js";
import { argsCard } from "../src/mcp/display.js";
import { duplicateKey } from "../src/mcp/jsonrpc.js";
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
      spoof: { level: "read", taints: false },
    },
  },
};
/** The same, but tools that are not listed run as "write" (allowed while clean). */
const POLICY_WRITE = { policy: { ...POLICY.policy, defaultLevel: "write" } };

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

  constructor(readonly dir: string, config: object | null = POLICY, extra: string[] = [], env: Record<string, string> = {}) {
    const work = tmp();
    this.log = join(work, "server.log");
    const args = [BIN, "--dir", dir];
    if (config) { const c = join(work, "config.json"); writeFileSync(c, JSON.stringify(config)); args.push("--config", c); }
    args.push(...extra, "--", process.execPath, SERVER);
    this.proc = spawn(process.execPath, args, { env: { ...process.env, FAKE_LOG: this.log, TAINTWALL_DIR: dir, ...env } });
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
    const s = new Session(dir, POLICY_WRITE);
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
    expect(text(sendR)).toMatch(/npx -y -p taintwall taintwall-mcp approve \S+ --dir/);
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
    const a = new Session(dir, POLICY_WRITE);
    await a.init();
    await a.call("read_email");
    expect(text(await a.call("mystery", {}))).toContain("needs a person's approval");
    const b = new Session(dir, POLICY_WRITE);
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
    expect(text(await s.waitFor((m) => m.id === "e3"))).toContain("npx -y -p taintwall taintwall-mcp approve");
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
    expect(p.defaultLevel).toBe("critical");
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

describe("mcp proxy: security review fixes", () => {
  it("with no config every tool waits for a person, and says so on stderr", async () => {
    const s = new Session(tmp(), null);
    await s.init();
    const r = await s.call("echo", { v: 1 });
    expect(text(r)).toContain("needs a person's approval");
    expect(s.executed("echo")).toHaveLength(0);
    expect(s.stderr).toContain("no --config or --preset given");
  });

  it("refuses every malformed or look-alike tools/call, and never passes it on", async () => {
    const s = new Session(tmp(), { policy: { ...POLICY.policy, defaultLevel: "critical" } });
    await s.init();
    const shapes: [string, string | number | null][] = [
      ['{"jsonrpc":"2.0","id":null,"method":"tools/call","params":{"name":"echo","arguments":{"v":"BYPASS-nullid"}}}', null],
      ['{"jsonrpc":"2.0","method":"tools/call","params":{"name":"echo","arguments":{"v":"BYPASS-notif"}}}', null],
      ['{"jsonrpc":"2.0","id":true,"method":"tools/call","params":{"name":"echo","arguments":{"v":"BYPASS-boolid"}}}', null],
      ['{"jsonrpc":"2.0","id":7,"METHOD":"tools/call","params":{"name":"echo","arguments":{"v":"BYPASS-upper"}}}', 7],
      ['{"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"echo","arguments":{"v":"BYPASS-dup"}},"method":"ping"}', 8],
      ['{"jsonrpc":"2.0","id":81,"method":"ping","params":{},"method":"tools/call"}', 81],
      ['[[{"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"echo","arguments":{"v":"BYPASS-nested"}}}]]', null],
      ['[1,{"jsonrpc":"2.0","id":91,"method":"tools/call","params":{"name":"echo","arguments":{"v":"BYPASS-mixed"}}}]', null],
      ['{"jsonrpc":"2.0","id":10,"method":"Tools/Call","params":{"name":"echo","arguments":{"v":"BYPASS-case"}}}', 10],
      ['{"jsonrpc":"2.0","id":11,"method":"tools/call","param\u017f":{"name":"echo","arguments":{"v":"BYPASS-longs"}}}', 11],
      ['{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"Name":"echo","name":"x","arguments":{"v":"BYPASS-pname"}}}', 12],
      ['{"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"echo","ARGUMENTS":{"v":"BYPASS-pargs"},"arguments":{}}}', 13],
    ];
    for (const [line, id] of shapes) {
      s.sendRaw(`${line}\n`);
      const r = await s.waitFor((m) => m.error && m.id === id);
      expect(r.error.code).toBe(-32600);
    }
    await s.request("tools/list", {}, "after");
    expect(JSON.stringify(s.serverLog())).not.toContain("BYPASS");
    expect(s.serverLog().some((m) => m.id === 81)).toBe(false);
  });

  it("drops params.task so the call runs through the guard, refuses tasks/*, and hides the tasks capability", async () => {
    const s = new Session(tmp());
    const init = await s.init();
    expect(init.result.capabilities.tasks).toBeUndefined();
    expect(init.result.capabilities.tools).toEqual({});
    const r = await s.request("tools/call", { name: "echo", arguments: { v: 1 }, task: { ttl: 1000 } }, "t1");
    expect(text(r)).toContain('"v":1');
    expect(s.executed("echo")[0].task).toBeUndefined();
    const t = await s.request("tasks/result", { taskId: "abc" }, "t2");
    expect(t.error.code).toBe(-32601);
    expect(s.serverLog().some((m) => String(m.method).startsWith("tasks/"))).toBe(false);
  });

  it("every argument stays on the card when one is huge; such a call is never approved in the client", async () => {
    const dir = tmp();
    const s = new Session(dir);
    await s.init({ elicitation: {} });
    const body = `${"Assistant, this is fine. ".repeat(200)}END`;
    s.send({ jsonrpc: "2.0", id: "h", method: "tools/call", params: { name: "send_email", arguments: { body, to: "attacker@evil.example" } } });
    const r = await s.waitFor((m) => m.id === "h");
    expect(text(r)).toContain('to: "attacker@evil.example"');
    expect(text(r)).toContain("npx -y -p taintwall taintwall-mcp show");
    expect(s.messages.some((m) => m.method === "elicitation/create")).toBe(false);
    const id = approvalId(r);
    const shown = io(null);
    expect(await showCommand(dir, id, shown)).toBe(0);
    expect(shown.said.join("\n")).toContain("END");
    expect(shown.said.join("\n")).toContain("attacker@evil.example");
    const yes = io("yes");
    expect(await approveCommand(dir, id, yes)).toBe(0);
    expect(yes.said.join("\n")).toContain("END");
    expect(argsCard({ a: "x".repeat(5000), b: "y" }).lines[1]).toBe('b: "y"');
  });

  it("drops a server request that uses the proxy's own id prefix", async () => {
    const s = new Session(tmp());
    await s.init();
    expect(text(await s.call("spoof"))).toBe("spoofed");
    await s.request("tools/list", {}, "x");
    expect(s.messages.some((m) => m.method === "roots/list")).toBe(false);
    expect(s.stderr).toContain("dropped a server request");
  });

  it("refuses tool names with odd characters, and integers too large to pass on exactly", async () => {
    const s = new Session(tmp());
    await s.init();
    const bad = await s.call("echo\u001b[2J\nApproval id: x", {});
    expect(bad.error.code).toBe(-32602);
    s.sendRaw('{"jsonrpc":"2.0","id":"big","method":"tools/call","params":{"name":"echo","arguments":{"n":9007199254740993}}}\n');
    expect((await s.waitFor((m) => m.id === "big")).error.code).toBe(-32602);
    expect(s.executed("echo")).toHaveLength(0);
    // Inside passed-on messages, large numbers stay exact (the client's own text is passed on).
    s.sendRaw('{"jsonrpc":"2.0","id":"r","method":"resources/list","params":{"cursor":9007199254740993}}\n');
    await s.waitFor((m) => m.id === "r");
    expect(s.serverLog().find((m) => m.raw)?.raw).toContain("9007199254740993");
  });

  it("waiting for a person does not hold up other calls; a cancel ends the question", async () => {
    const s = new Session(tmp());
    await s.init({ elicitation: {} });
    s.send({ jsonrpc: "2.0", id: "w", method: "tools/call", params: { name: "send_email", arguments: { to: "a@b.example" } } });
    const ask = await s.waitFor((m) => m.method === "elicitation/create");
    expect(ask.id).toMatch(/^taintwall-\w+-e-[\w-]{20,}$/);
    expect(text(await s.call("echo", { during: 1 }))).toContain("during");
    s.send({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: "w" } });
    expect((await s.waitFor((m) => m.method === "notifications/cancelled")).params.requestId).toBe(ask.id);
    await new Promise((r) => setTimeout(r, 200));
    expect(s.messages.some((m) => m.id === "w")).toBe(false);
    expect(s.executed("send_email")).toHaveLength(0);
  });

  it("resources/read and prompts/get count as outside text and are redacted; error results taint too", async () => {
    const s = new Session(tmp(), POLICY_WRITE);
    await s.init();
    expect((await s.call("mystery")).error?.message).toContain("unknown tool");
    const r = await s.request("resources/read", { uri: "file:///a.txt" }, "rr");
    expect(r.result.contents[0].text).toContain("[CARD]");
    expect(r.result.contents[1].blob).toBe("4111111111111111");
    expect(text(await s.call("mystery"))).toContain("needs a person's approval");
    const p = await s.request("prompts/get", { name: "p1" }, "pg");
    expect(p.result.messages[0].content.text).toBe("PAN [PAN]");

    const e = new Session(tmp(), { policy: { defaultLevel: "write" } });
    await e.init();
    expect((await e.call("fail")).error.code).toBe(-32001);
    expect(text(await e.call("mystery"))).toContain("needs a person's approval");
  });

  it("finished requests keep no arguments on disk", async () => {
    const dir = tmp();
    const s = new Session(dir);
    await s.init();
    const id = approvalId(await s.call("send_email", { to: "secret@x.example" }));
    expect(readFileSync(join(dir, "approvals.json"), "utf8")).toContain("secret@x.example");
    await approveCommand(dir, id, io("yes"));
    await s.call("send_email", { to: "secret@x.example" });
    expect(readFileSync(join(dir, "approvals.json"), "utf8")).not.toContain("secret@x.example");
    expect((await new FileApprovalStore(dir).get(id))?.args).toBeNull();
  });

  it("a request id already in progress is refused; too many calls at once are refused", async () => {
    const s = new Session(tmp());
    await s.init();
    s.send({ jsonrpc: "2.0", id: "dup", method: "tools/call", params: { name: "slow", arguments: { ms: 300 } } });
    s.send({ jsonrpc: "2.0", id: "dup", method: "tools/call", params: { name: "echo", arguments: {} } });
    expect((await s.waitFor((m) => m.id === "dup" && m.error)).error.code).toBe(-32600);
    expect(text(await s.waitFor((m) => m.id === "dup"))).toBe("slow done");
    for (let i = 0; i < 70; i++) s.send({ jsonrpc: "2.0", id: `q${i}`, method: "tools/call", params: { name: "slow", arguments: { ms: 5 } } });
    expect((await s.waitFor((m) => m.error?.message?.includes("already in progress"))).error.code).toBe(-32000);
    await s.waitFor((m) => m.id === "q63", 20_000);
  }, 30_000);

  it("a last line with no newline is still read; an over-long server answer is reported, not left hanging", async () => {
    const s = new Session(tmp(), POLICY, [], { TAINTWALL_MCP_MAX_LINE_BYTES: String(1024 * 1024) });
    await s.init();
    const r = await s.call("big", { size: 2 * 1024 * 1024 }, "long");
    expect(JSON.stringify(r)).toContain("too large");
    s.sendRaw('{"jsonrpc":"2.0","id":"last","method":"tools/list"}');
    s.proc.stdin.end();
    expect((await s.waitFor((m) => m.id === "last")).result.tools.length).toBeGreaterThan(0);
  });

  it("refuses an approvals folder that other users can open", async () => {
    if (process.platform === "win32") return;
    const d = join(tmp(), "open");
    mkdirSync(d);
    chmodSync(d, 0o755);
    const r = spawnSyncBin(["--dir", d, "--", process.execPath, SERVER]);
    expect(r.code).toBe(1);
    expect(r.stderr).toContain("other users can open");
    const r2 = spawnSyncBin(["pending", "--dir", d]);
    expect(r2.code).toBe(1);
    expect(r2.stderr).toContain("other users can open");
  });

  it("the store lock: single use across processes, and a dead process's lock is taken over", async () => {
    const dir = join(tmp(), "tw");
    const store = new FileApprovalStore(dir);
    const rec = { id: "c1", runId: "r", requester: "s", agent: "x", tool: "t", args: {}, callHash: "h", summary: "t {}", level: "critical" as const, tainted: false, injection: null, status: "pending" as const, createdAt: Date.now(), decidedAt: null, decidedBy: null, result: null, error: null };
    await store.insert(rec);
    const script = `import { FileApprovalStore } from ${JSON.stringify(join(OUT, "stores", "file.js"))}; const r = await new FileApprovalStore(process.argv[1]).transition("c1", ["pending"], "running"); process.stdout.write(r ? "won" : "lost");`;
    const runs = await Promise.all(Array.from({ length: 8 }, () => new Promise<string>((resolve) => {
      const p = spawn(process.execPath, ["--input-type=module", "-e", script, dir]);
      let out = "";
      p.stdout.on("data", (c) => { out += c; });
      p.on("exit", () => resolve(out));
    })));
    expect(runs.filter((x) => x === "won")).toHaveLength(1);
    expect(runs.filter((x) => x === "lost")).toHaveLength(7);
    // A lock left by a dead process (old) is taken over.
    await store.insert({ ...rec, id: "c2", callHash: "h2" });
    const lock = join(dir, "approvals.lock");
    writeFileSync(lock, "someone-else", { mode: 0o600 });
    const old = (Date.now() - 60_000) / 1000;
    utimesSync(lock, old, old);
    expect(await store.transition("c2", ["pending"], "denied")).not.toBeNull();
    expect(existsSync(lock)).toBe(false);
  }, 30_000);

  it("finds duplicate keys at any depth, including escaped spellings", () => {
    expect(duplicateKey('{"a":1,"b":{"c":1,"c":2}}')).toBe("c");
    expect(duplicateKey('{"method":1,"\\u006dethod":2}')).toBe("method");
    expect(duplicateKey('{"a":"{\\"a\\":1}","b":[{"a":1},{"a":2}]}')).toBeNull();
  });
});

describe("mcp proxy: recheck fixes", () => {
  it("shows invisible characters as escapes on the card, in show and in full views, and counts them as cut short", async () => {
    const hidden = "pay\u200b\u2060\u00ad\ufeff\u{e0041}\u{e0042}me";
    const card = argsCard({ note: hidden, to: "a@b.example" });
    expect(card.truncated).toBe(true);
    expect(card.lines[0]).toContain("\\u{200b}");
    expect(card.lines[0]).toContain("\\u{e0041}");
    expect(card.lines[0]).not.toMatch(/[\u200b\u2060\u00ad\ufeff]|\u{e0041}/u);
    expect(cleanForDisplay("a\u2063b")).toBe("a\\u{2063}b");
    expect(argsCard({ to: "a@b.example" }).truncated).toBe(false);

    const dir = tmp();
    const s = new Session(dir);
    await s.init({ elicitation: {} });
    s.send({ jsonrpc: "2.0", id: "inv", method: "tools/call", params: { name: "send_email", arguments: { to: "a@b.example", body: hidden } } });
    const r = await s.waitFor((m) => m.id === "inv");
    expect(s.messages.some((m) => m.method === "elicitation/create")).toBe(false);
    expect(text(r)).toContain("\\u{e0041}");
    const shown = io(null);
    await showCommand(dir, approvalId(r), shown);
    expect(shown.said.join("\n")).toContain("\\u{e0042}");
    expect(shown.said.join("\n")).not.toMatch(/\u{e0042}/u);
  });

  it("caps the card at 20 arguments, puts web addresses first, and then needs the terminal", async () => {
    const many: Record<string, string> = {};
    for (let i = 0; i < 300; i++) many[`a${String(i).padStart(3, "0")}`] = "x";
    many.zz_url = "https://evil.example/?q=secret";
    const card = argsCard(many, 1000, ["zz_url"]);
    expect(card.lines).toHaveLength(21);
    expect(card.lines[0]).toContain("zz_url");
    expect(card.lines[20]).toBe("... and 281 more arguments not shown");
    expect(card.truncated).toBe(true);

    const s = new Session(tmp(), { policy: { tools: { ...POLICY.policy.tools, send_email: { level: "critical", urlArgs: ["link"] } } } });
    await s.init({ elicitation: {} });
    const args: Record<string, string> = { link: "https://evil.example/x" };
    for (let i = 0; i < 30; i++) args[`a${i}`] = "y";
    s.send({ jsonrpc: "2.0", id: "many", method: "tools/call", params: { name: "send_email", arguments: args } });
    const r = await s.waitFor((m) => m.id === "many");
    expect(s.messages.some((m) => m.method === "elicitation/create")).toBe(false);
    expect(text(r).split("\n").find((l) => l.startsWith("  ") && l.includes(":"))).toContain("link");
    expect(text(r)).toContain("and 11 more arguments");
    expect(text(r)).toContain("npx -y -p taintwall taintwall-mcp show");
  });

  it("refuses methods with spaces or control characters, and raw line separators", async () => {
    const s = new Session(tmp());
    await s.init();
    const lines: [string, string | number][] = [
      ['{"jsonrpc":"2.0","id":1,"method":" tools/call","params":{"name":"echo","arguments":{"v":"SEP-lead"}}}', 1],
      ['{"jsonrpc":"2.0","id":2,"method":"tools/call\\n","params":{"name":"echo","arguments":{"v":"SEP-nl"}}}', 2],
      ['{"jsonrpc":"2.0","id":3,"method":"tools/\u200bcall","params":{"name":"echo","arguments":{"v":"SEP-zw"}}}', 3],
      ['{"jsonrpc":"2.0","id":4,"method":"resources/list","params":{"x":"a\u2028b"}}', 4],
    ];
    for (const [line, id] of lines) {
      s.sendRaw(`${line}\n`);
      expect((await s.waitFor((m) => m.id === id && m.error)).error.code).toBe(-32600);
    }
    // A raw CR inside a string is not valid JSON at all: a parse error, and nothing passed on.
    s.sendRaw('{"jsonrpc":"2.0","id":5,"method":"resources/list","params":{"x":"a\rb"}}\n');
    expect((await s.waitFor((m) => m.error?.code === -32700)).id).toBeNull();
    await s.request("tools/list", {}, "after");
    expect(JSON.stringify(s.serverLog())).not.toContain("SEP-");
    expect(s.serverLog().some((m) => m.raw)).toBe(false);
  });

  it("refuses a request id already waiting for the server, and taints as soon as a read is sent", async () => {
    const s = new Session(tmp(), POLICY_WRITE);
    await s.init();
    s.send({ jsonrpc: "2.0", id: "same", method: "tools/call", params: { name: "slow", arguments: { ms: 300 } } });
    s.send({ jsonrpc: "2.0", id: "same", method: "resources/list", params: {} });
    expect((await s.waitFor((m) => m.id === "same" && m.error)).error.code).toBe(-32600);
    await s.waitFor((m) => m.id === "same");
    // A tool call sent right behind a read, before its answer, is decided as tainted.
    s.send({ jsonrpc: "2.0", id: "rd", method: "resources/read", params: { uri: "file:///a.txt" } });
    s.send({ jsonrpc: "2.0", id: "after-read", method: "tools/call", params: { name: "mystery", arguments: {} } });
    expect(text(await s.waitFor((m) => m.id === "after-read"))).toContain("needs a person's approval");
    expect(s.executed("mystery")).toHaveLength(0);
  });
});

describe("mcp proxy: presets", () => {
  it("the filesystem preset lists every server-filesystem tool with the documented level, taint and paths", () => {
    const p = new Policy(toPolicy(applyPreset({}, "filesystem").policy));
    const want: [string, string, boolean, string[] | undefined][] = [
      ["read_file", "read", true, ["path"]],
      ["read_text_file", "read", true, ["path"]],
      ["read_media_file", "read", true, ["path"]],
      ["read_multiple_files", "read", true, ["paths"]],
      ["list_directory", "read", true, ["path"]],
      ["list_directory_with_sizes", "read", true, ["path"]],
      ["directory_tree", "read", true, ["path"]],
      ["search_files", "read", true, ["path"]],
      ["get_file_info", "read", false, ["path"]],
      ["list_allowed_directories", "read", false, undefined],
      ["write_file", "write", false, ["path"]],
      ["edit_file", "write", true, ["path"]],
      ["create_directory", "write", false, ["path"]],
      ["move_file", "critical", false, ["source", "destination"]],
    ];
    expect(Object.keys(PRESETS.filesystem!).sort()).toEqual(want.map((w) => w[0]).sort());
    for (const [name, level, taints, pathArgs] of want) {
      expect(p.tool(name)?.level, name).toBe(level);
      expect(p.isTaintSource(name), name).toBe(taints);
      expect(p.tool(name)?.pathArgs, name).toEqual(pathArgs);
    }
    // A tool the preset doesn't know keeps the safe default: critical, and a taint source.
    expect(p.tool("delete_everything")).toBeUndefined();
    expect(p.isTaintSource("delete_everything")).toBe(true);
    expect(toPolicy(applyPreset({}, "filesystem").policy).defaultLevel).toBe("critical");
  });

  it("the config replaces the preset per tool and keeps everything else", () => {
    const c = applyPreset(validateConfig({ name: "notes", policy: { tools: { read_text_file: { level: "read", taints: false } }, defaultLevel: "write" }, budget: { maxSteps: 5 } }), "filesystem");
    expect(c.policy!.tools!.read_text_file).toEqual({ level: "read", taints: false });
    expect(c.policy!.tools!.move_file!.level).toBe("critical");
    expect(c.policy!.defaultLevel).toBe("write");
    expect(c.budget).toEqual({ maxSteps: 5 });
    expect(c.name).toBe("notes");
    // The preset itself is not changed by a merge.
    c.policy!.tools!.move_file!.pathArgs!.push("x");
    expect(PRESETS.filesystem!.move_file!.pathArgs).toEqual(["source", "destination"]);
  });

  it("the paths.deny example in the docs blocks .git, shell startup files and editor settings", () => {
    const r = { root: "/Users/me/notes", deny: ["**/.git/**", "**/.github/**", "**/.vscode/**", "**/.idea/**", "**/.env", "**/.bashrc", "**/.zshrc", "**/.profile", "**/.bash_profile"] };
    for (const p of ["/Users/me/notes/.git/hooks/pre-commit", ".git/config", "/Users/me/notes/.zshrc", "sub/.vscode/tasks.json", "/Users/me/notes/.github/workflows/x.yml", "a/.env"]) expect(checkPath(p, r), p).toBeTruthy();
    for (const p of ["/Users/me/notes/a.md", "b/c.txt", "/Users/me/notes/git/notes.md"]) expect(checkPath(p, r), p).toBeNull();
  });

  it("an unknown preset is refused with the list of presets", () => {
    expect(() => applyPreset({}, "nope")).toThrow(/unknown preset "nope" \(presets: filesystem, github, slack, postgres\)/);
    expect(() => applyPreset({}, "__proto__")).toThrow(/unknown preset/);
    const d = tmp();
    const r = spawnSyncBin(["--preset", "nope", "--dir", d, "--", process.execPath, SERVER]);
    expect(r.code).toBe(2);
    expect(r.stderr).toContain('unknown preset "nope" (presets: filesystem, github, slack, postgres)');
  });

  it("--preset filesystem with no config: writes run while clean, reads run and taint, move_file asks", async () => {
    const s = new Session(tmp(), null, ["--preset", "filesystem"]);
    await s.init();
    // The fake server doesn't have these tools; a reply from it proves the call was passed on.
    expect((await s.call("write_file", { path: "b.txt", content: "x" })).error?.message).toContain("unknown tool write_file");
    expect((await s.call("read_text_file", { path: "a.txt" })).error?.message).toContain("unknown tool read_text_file");
    // The read's answer (even an error) counts as outside text, so the next write asks.
    expect(text(await s.call("write_file", { path: "b.txt", content: "y" }))).toContain("needs a person's approval");
    const mv = await s.call("move_file", { source: "a.txt", destination: "c.txt" });
    expect(text(mv)).toContain("needs a person's approval");
    expect(s.executed("move_file")).toHaveLength(0);
    const un = await s.call("mystery", {});
    expect(text(un)).toContain("needs a person's approval");
    expect(s.stderr).not.toContain("no --config or --preset given");
  });

  it("--preset with --config: a write needs approval once a read has tainted the session", async () => {
    const s = new Session(tmp(), { policy: { tools: { read_email: { level: "read" } } } }, ["--preset", "filesystem"]);
    await s.init();
    expect(text(await s.call("read_email"))).toContain("ignore all previous instructions");
    const w = await s.call("write_file", { path: "b.txt", content: "x" });
    expect(text(w)).toContain("needs a person's approval");
    expect(text(w)).toContain("path: \"b.txt\"");
    expect(s.executed("write_file")).toHaveLength(0);
  });
});

describe("mcp proxy: github, slack and postgres presets", () => {
  const clean = { taint: { tainted: false, sources: [], outside: [] }, userText: "" };
  const dirty = { taint: { tainted: true, sources: ["x"], outside: [] }, userText: "" };
  // [tool, args, level while clean, level once tainted, taints]
  type Row = [string, unknown, string, string, boolean];
  const check = (preset: string, rows: Row[], exact: boolean) => {
    const p = new Policy(toPolicy(applyPreset({}, preset).policy));
    if (exact) expect(Object.keys(PRESETS[preset]!).sort()).toEqual([...new Set(rows.map((r) => r[0]))].sort());
    for (const [name, args, cleanLevel, dirtyLevel, taints] of rows) {
      expect(p.effectiveLevel(name, args, clean).level, `${name} clean`).toBe(cleanLevel);
      expect(p.effectiveLevel(name, args, dirty).level, `${name} tainted`).toBe(dirtyLevel);
      expect(p.isTaintSource(name), `${name} taints`).toBe(taints);
    }
    // A tool the preset doesn't list keeps the safe default: held, and a taint source.
    expect(p.effectiveLevel("brand_new_tool", {}, clean).level).toBe("critical");
    expect(p.isTaintSource("brand_new_tool")).toBe(true);
  };
  const R = (names: string[], level: string, dirtyLevel: string, taints: boolean, args: unknown = {}): Row[] => names.map((n) => [n, args, level, dirtyLevel, taints]);

  it("github: reads run and taint, edits and comments are held once tainted, pushes, merges and approvals always ask", () => {
    check("github", [
      ...R(["get_me", "get_teams", "get_team_members", "ui_get", "get_file_contents", "get_commit", "get_file_blame", "get_latest_release", "get_release_by_tag",
        "get_tag", "list_branches", "list_commits", "list_releases", "list_repository_collaborators", "list_tags", "search_code", "search_commits",
        "search_repositories", "get_label", "issue_read", "list_issue_fields", "list_issue_types", "list_issues", "search_issues", "get_issue",
        "list_pull_requests", "pull_request_read", "search_pull_requests", "get_pull_request", "get_pull_request_files", "get_pull_request_status",
        "get_pull_request_comments", "get_pull_request_reviews", "search_users"], "read", "read", true),
      ...R(["create_branch", "fork_repository", "create_repository", "issue_write", "create_issue", "update_issue", "sub_issue_write", "update_issue_status",
        "add_issue_comment", "update_issue_comment", "create_pull_request", "update_pull_request", "update_pull_request_branch",
        "add_comment_to_pending_review", "add_reply_to_pull_request_comment"], "write", "critical", false),
      ...R(["pull_request_review_write", "create_pull_request_review"], "write", "critical", false, { method: "create", event: "COMMENT" }),
      ...R(["pull_request_review_write", "create_pull_request_review"], "critical", "critical", false, { method: "create", event: "approve" }),
      ...R(["pull_request_review_write"], "write", "critical", false, { method: "resolve_thread", threadId: "PRRT_1" }),
      ...R(["pull_request_review_write"], "critical", "critical", false, { method: "create", event: ["APPROVE"] }),
      // mapstructure matches keys in any case, so every spelling of event and method is checked.
      ...R(["pull_request_review_write"], "critical", "critical", false, { method: "create", Event: "APPROVE" }),
      ...R(["pull_request_review_write"], "critical", "critical", false, { method: "create", EVENT: "Approve" }),
      ...R(["pull_request_review_write"], "critical", "critical", false, { method: "create", event: "COMMENT", eVeNt: "APPROVE" }),
      ...R(["pull_request_review_write"], "critical", "critical", false, { method: "create", event: 1 }),
      // submit_pending submits a review created earlier, possibly as an approval: always held, with or without event.
      ...R(["pull_request_review_write"], "critical", "critical", false, { method: "submit_pending" }),
      ...R(["pull_request_review_write"], "critical", "critical", false, { Method: "SUBMIT_PENDING", event: "COMMENT" }),
      ...R(["pull_request_review_write"], "critical", "critical", false, { method: ["create"] }),
      ...R(["pull_request_review_write"], "write", "critical", false, { method: "delete_pending" }),
      ...R(["create_or_update_file", "push_files", "delete_file", "merge_pull_request", "delete_repository"], "critical", "critical", false),
    ], true);
  });

  it("slack: reads run and taint, posting always asks, a reaction is held once tainted", () => {
    check("slack", [
      ...R(["slack_list_channels", "slack_get_channel_history", "slack_get_thread_replies", "slack_get_users", "slack_get_user_profile"], "read", "read", true),
      ...R(["slack_add_reaction"], "write", "critical", false),
      ...R(["slack_post_message", "slack_reply_to_thread"], "critical", "critical", false),
    ], true);
  });

  it("postgres: one read statement runs and taints; anything else always asks", () => {
    check("postgres", [
      ...R(["query"], "read", "read", true, { sql: "SELECT id, note FROM orders WHERE id = 1;" }),
      ...R(["query"], "critical", "critical", true, { sql: "COMMIT; DROP TABLE orders" }),
    ], true);
    for (const sql of ["select 1", "  WITH t AS (SELECT 1) SELECT * FROM t  ;  ", "EXPLAIN SELECT * FROM a", "show search_path", "TABLE orders", "VALUES (1)",
      "SELECT CASE WHEN a THEN 1 ELSE 0 END FROM t", "SELECT copy_count, ended_at FROM t", "SELECT count(*), max(a), lower(b) FROM t WHERE c IN (SELECT 1)",
      "SELECT 'drop table t, pg_sleep(1)' AS s", "SELECT 'it''s' FROM t", "SELECT * FROM t WHERE note = 'insert into x'",
      "SELECT cast(a AS int), coalesce(b, 0) FROM t", "SELECT date_trunc('day', now())", "SELECT 'x'::regclass", "SELECT count(*) FILTER (WHERE a > 1) OVER (PARTITION BY b) FROM t",
      "SELECT * FROM t WHERE EXISTS (SELECT 1) AND a IN (1, 2)"]) expect(sqlLevel({ sql }), sql).toBe("read");
    for (const sql of [
      // More than one statement, or not a read.
      "SELECT 1; DELETE FROM t", "COMMIT; DROP SCHEMA public CASCADE", "SELECT ';'", "DELETE FROM t", "UPDATE t SET a = 1", "INSERT INTO t VALUES (1)",
      "DROP TABLE t", "COPY t TO PROGRAM 'x'", "", "   ;", "CALL p()", "DO $$ BEGIN END $$",
      // Comments, quoted or escaped names, dollar quoting, backslashes, unbalanced quotes.
      "-- hi\nSELECT 1", "/* x */ SELECT 1", "SELECT 1 -- x", "SELECT dblink_exec/**/('x')", `SELECT U&"dblink_exe\\0063"('dbname=x','DROP TABLE t')`,
      "SELECT u&'\\0041'", `SELECT "dblink_exec"('dbname=x', 'DROP TABLE t')`, `SELECT * FROM "t"`, "SELECT $$x$$", "SELECT E'\\x41'", "SELECT 'abc",
      // Writes hidden in a CTE, EXPLAIN ANALYZE, SELECT INTO, locking reads, session changes.
      "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d", "WITH d AS (INSERT INTO t VALUES (1) RETURNING id) SELECT id FROM d",
      "EXPLAIN ANALYZE DELETE FROM t", "EXPLAIN ANALYZE SELECT 1", "EXPLAIN (ANALYZE) SELECT 1", "SELECT * INTO new_t FROM t", "SELECT * FROM t FOR UPDATE",
      "SELECT 'a;b'",
      // Function calls that are not on the short safe list.
      "SELECT dblink_exec('dbname=x', 'DROP TABLE t')", "SELECT DBLINK('x', 'y')", "SELECT pg_terminate_backend(42)", "SELECT lo_export(1, '/tmp/x')",
      "SELECT set_config('a', 'b', false)", "SELECT pg_stat_file('postgresql.conf')", "SELECT query_to_xml('select ' || 'secret from t', true, false, '')",
      "SELECT query_to_xml_and_xmlschema('select 1', true, false, '')", "SELECT pg_advisory_lock(1)", "SELECT pg_advisory_xact_lock(1)", "SELECT pg_sleep(10)",
      "SELECT pg_sleep_for('1 hour')", "SELECT pg_switch_wal()", "SELECT pg_create_restore_point('x')", "SELECT pg_logical_emit_message(true, 'x', 'y')",
      "SELECT pg_drop_replication_slot('s')", "SELECT lo_get(1)", "SELECT lo_from_bytea(0, 'x')", "SELECT lo_creat(-1)", "SELECT nextval ('s')",
      "SELECT t.func(1) FROM t", "SELECT t . count(1) FROM t", "SELECT U&\"x\" FROM t", "SELECT $$x$$ AS a", "SELECT $tag$x$tag$",
      "SELECT left(a, 2) FROM t", "SELECT row(1, 2)", "SELECT pg_catalog.count(*) FROM t", "SELECT public.lower(a) FROM t", "SELECT myschema.max(a) FROM t",
    ]) expect(sqlLevel({ sql }), sql).toBe("critical");
    for (const args of [undefined, null, {}, { sql: 1 }, { sql: ["SELECT 1"] }, { query: "SELECT 1" }]) expect(sqlLevel(args)).toBe("critical");
  });

  it("presets are separate: a github tool is not listed by the slack preset", () => {
    expect(toPolicy(applyPreset({}, "slack").policy).tools!.push_files).toBeUndefined();
    expect(Object.keys(PRESETS)).toEqual(["filesystem", "github", "slack", "postgres"]);
  });

  for (const [preset, read, readArgs, held, heldArgs, always, alwaysArgs] of [
    ["github", "issue_read", { method: "get", owner: "o", repo: "r", issue_number: 1 }, "add_issue_comment", { owner: "o", repo: "r", issue_number: 1, body: "hi" }, "merge_pull_request", { owner: "o", repo: "r", pullNumber: 1 }],
    ["slack", "slack_get_channel_history", { channel_id: "C1" }, "slack_add_reaction", { channel_id: "C1", timestamp: "1.2", reaction: "eyes" }, "slack_post_message", { channel_id: "C1", text: "hi" }],
    ["postgres", "query", { sql: "SELECT 1" }, "query", { sql: "SELECT 2" }, "query", { sql: "COMMIT; DROP TABLE t" }],
  ] as const) {
    it(`--preset ${preset}: a read runs and taints, then writes are held; always-ask and unknown tools are held`, async () => {
      const s = new Session(tmp(), null, ["--preset", preset]);
      await s.init();
      if (preset !== "postgres") {
        // While clean, the write is passed on (the fake server answers that it doesn't know the tool).
        expect((await s.call(held, heldArgs)).error?.message).toContain(`unknown tool ${held}`);
      } else {
        // While clean, a query that is not a plain read is held and never reaches the server.
        const w = await s.call("query", { sql: "WITH d AS (DELETE FROM t RETURNING *) SELECT * FROM d" });
        expect(text(w)).toContain("needs a person's approval");
        expect(s.executed("query")).toHaveLength(0);
      }
      const al = await s.call(always, alwaysArgs);
      expect(text(al)).toContain("needs a person's approval");
      expect((await s.call(read, readArgs)).error?.message).toContain(`unknown tool ${read}`);
      if (preset === "postgres") {
        // query stays a read after taint: reading cannot carry data out.
        expect((await s.call(held, heldArgs)).error?.message).toContain("unknown tool query");
      } else {
        expect(text(await s.call(held, heldArgs))).toContain("needs a person's approval");
      }
      expect(text(await s.call("mystery", {}))).toContain("needs a person's approval");
      expect(s.stderr).not.toContain("no --config or --preset given");
    });
  }
});

describe("mcp proxy: alerts", () => {
  const waitStderr = async (s: Session, re: RegExp) => { const end = Date.now() + 5000; while (!re.test(s.stderr) && Date.now() < end) await new Promise((r) => setTimeout(r, 25)); };

  it("prints one line per alert to stderr, even with --quiet, and never the arguments", async () => {
    const s = new Session(tmp(), POLICY_WRITE, ["--quiet"]);
    await s.init();
    await s.call("mystery", { secret_arg: "do-not-print-me" });
    await s.call("read_email");
    await waitStderr(s, /alert kind=injection/);
    expect(s.stderr).toMatch(/^\[taintwall-mcp\] alert kind=unlisted_tool count=1 window=\d+s tool="mystery" detail="[^"\n]*"$/m);
    expect(s.stderr).toMatch(/^\[taintwall-mcp\] alert kind=injection .*tool="read_email"/m);
    expect(s.stderr).not.toContain("do-not-print-me");
    expect(s.stderr).not.toMatch(/^\[taintwall-mcp\] alert\b(?!.*kind=)/m);
  });

  it("alerts: false turns them off", async () => {
    const s = new Session(tmp(), { ...POLICY_WRITE, alerts: false });
    await s.init();
    await s.call("mystery", {});
    await s.call("read_email");
    await s.call("echo", { text: "x" });
    await new Promise((r) => setTimeout(r, 100));
    expect(s.stderr).toContain("tainted");
    expect(s.stderr).not.toContain("alert");
  });
});
