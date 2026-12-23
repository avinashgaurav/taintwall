// guardGenkitTools against the real `genkit` package, with a scripted model (no API calls): direct calls, a
// generate() that forgot the middleware, and the middleware and the wrapper used together.
import { describe, it, expect } from "vitest";
import { genkit, z, respondTool } from "genkit";
import { genkit as genkitBeta } from "genkit/beta";
import { createGuard } from "../src/guard.js";
import { newTaint } from "../src/policy.js";
import { hmacApprover, signAnswerHmac } from "../src/approvals.js";
import type { AuditEvent } from "../src/types.js";
import { genkitGuard, guardGenkitTools, guardGenkitTool, genkitExecutors } from "../src/adapters/genkit.js";

const SECRET = "a-long-enough-test-secret-0123456789";
type Turn = Array<{ text: string } | { name: string; ref: string; input?: unknown }>;

const policy = {
  tools: {
    read_inbox: { level: "read" as const },
    save: { level: "write" as const },
    relay: { level: "read" as const, taints: false },
    ask_user: { level: "read" as const, taints: false },
    count: { level: "read" as const, taints: false },
    fetch_page: { level: "read" as const },
  },
};

function setup(turns: Turn[], readResult: () => unknown = () => "hello", beta = false) {
  const ai = beta ? genkitBeta({}) : genkit({});
  let i = 0;
  const seen: unknown[][] = [];
  const toolDefs: unknown[][] = [];
  ai.defineModel({ name: "scripted", supports: { tools: true, multiturn: true } }, async (req) => {
    seen.push(req.messages);
    toolDefs.push(req.tools ?? []);
    const t = turns[i++] ?? [{ text: "done" }];
    return {
      message: { role: "model", content: t.map((b) => ("text" in b ? { text: b.text } : { toolRequest: { name: b.name, ref: b.ref, input: b.input ?? {} } })) },
      finishReason: "stop",
    };
  });
  const ran: string[] = [];
  const read = ai.defineTool({ name: "read_inbox", description: "read", inputSchema: z.object({}).passthrough() }, async () => {
    ran.push("read_inbox");
    await new Promise((r) => setTimeout(r, 20));
    return readResult() as any;
  });
  const save = ai.defineTool({ name: "save", description: "save", inputSchema: z.object({ text: z.string() }).passthrough() }, async () => { ran.push("save"); return "saved"; });
  const events: AuditEvent[] = [];
  const guard = createGuard({ policy, approvals: { approver: hmacApprover({ avi: SECRET }) }, audit: { write: (e: AuditEvent) => { events.push(e); } } });
  const convo = newTaint();
  const run = guard.startRun({ requester: "u1", agent: "main", taint: convo });
  const [gRead, gSave] = guardGenkitTools(guard, run, [read, save]);
  // The tool results in the last request the model got (each request carries the whole conversation).
  const toolResponses = () => (seen.at(-1) ?? []).flatMap((m: any) => m.content).filter((p: any) => p.toolResponse).map((p: any) => p.toolResponse);
  // How many times the guard decided a call to this tool (allowed, waiting for approval, or blocked).
  const checks = (tool: string) => events.filter((e) => e.tool === tool && ["allowed", "needs_approval", "blocked"].includes(e.outcome)).length;
  return { ai, guard, run, convo, ran, seen, toolDefs, toolResponses, read, save, gRead, gSave, checks, events };
}

describe("guardGenkitTools: direct calls", () => {
  it("a direct read is checked, taints the run and comes back redacted", async () => {
    const t = setup([], () => "PAN ABCPE1234F");
    expect(await t.gRead({})).toBe("PAN [PAN]");
    expect(t.run.taint.tainted).toBe(true);
    expect(t.checks("read_inbox")).toBe(1);
  });

  it("a direct write after a read waits for approval: a ToolInterruptError, and the tool does not run", async () => {
    const t = setup([], () => "outside text");
    await t.gRead({});
    const err = await t.gSave({ text: "x" }).catch((e) => e);
    expect(err.name).toBe("ToolInterruptError");
    expect(err.metadata.taintwall.status).toBe("waiting_for_approval");
    const pending = await t.guard.pending();
    expect(pending.map((p) => p.tool)).toEqual(["save"]);
    expect(err.metadata.taintwall.approvalId).toBe(pending[0]!.id);
    expect(t.ran).toEqual(["read_inbox"]);
  });

  it("a blocked direct call does not run and returns the refusal", async () => {
    const t = setup([]);
    await t.guard.kill();
    expect(await t.gSave({ text: "x" })).toMatchObject({ status: "blocked" });
    expect(t.ran).toEqual([]);
  });

  it("run() goes through the guard too, and the original is not changed", async () => {
    const t = setup([], () => "outside");
    expect((await (t.gRead as any).run({})).result).toBe("outside");
    expect(t.checks("read_inbox")).toBe(1);
    expect(await t.read({})).toBe("outside");          // the original: no check
    expect(t.checks("read_inbox")).toBe(1);
  });

  it("wrapping a wrapped tool still checks each call once", async () => {
    const t = setup([]);
    const twice = guardGenkitTool(t.guard, t.run, t.gSave);
    expect(await twice({ text: "x" })).toBe("saved");
    expect(t.checks("save")).toBe(1);
  });

  it("genkitExecutors runs the approved call with the original tool, so it does not ask again", async () => {
    const t = setup([], () => "outside");
    await t.gRead({});
    await t.gSave({ text: "x" }).catch(() => {});
    const rec = (await t.guard.pending())[0]!;
    const a = { approvalId: rec.id, callHash: rec.callHash, approve: true, approver: "avi", at: Date.now() };
    const done = await t.guard.decide({ ...a, proof: signAnswerHmac(a, SECRET) }, genkitExecutors([t.gRead, t.gSave]), { taint: t.convo });
    expect(done).toMatchObject({ ok: true, status: "executed", result: "saved" });
    expect(await t.guard.pending()).toHaveLength(0);
  });
});

describe("guardGenkitTools: a generate() without the middleware", () => {
  it("still checks every call: the read taints, the write is interrupted and does not run", async () => {
    const t = setup([[{ name: "read_inbox", ref: "1" }], [{ name: "save", ref: "2", input: { text: "x" } }]], () => "PAN ABCPE1234F");
    const res = await t.ai.generate({ model: "scripted", prompt: "go", tools: [t.gRead, t.gSave] });
    expect(t.ran).toEqual(["read_inbox"]);
    expect(t.toolResponses()[0].output).toBe("PAN [PAN]");
    expect(res.finishReason).toBe("interrupted");
    const meta = res.interrupts[0]!.metadata as any;
    expect(meta.interrupt.taintwall.approvalId).toBe((await t.guard.pending())[0]!.id);
  });

  it("the wrapped tool stands in for a registered original of the same name", async () => {
    const t = setup([[{ name: "save", ref: "1", input: { text: "x" } }]]);
    await t.guard.kill();
    await t.ai.generate({ model: "scripted", prompt: "go", tools: [t.gRead, t.gSave] });
    expect(t.ran).toEqual([]);
    expect(t.toolResponses()[0].output).toMatchObject({ status: "blocked" });
  });

  it("works across several generate() calls on one wrapped tool", async () => {
    const t = setup([[{ name: "save", ref: "1", input: { text: "a" } }], [{ text: "ok" }], [{ name: "save", ref: "2", input: { text: "b" } }]]);
    await t.ai.generate({ model: "scripted", prompt: "one", tools: [t.gSave] });
    await t.ai.generate({ model: "scripted", prompt: "two", tools: [t.gSave] });
    expect(t.ran).toEqual(["save", "save"]);
    expect(t.checks("save")).toBe(2);
  });

  it("a restart without the middleware is checked again: genkit stops, the write does not run, same request", async () => {
    const t = setup([[{ name: "read_inbox", ref: "1" }], [{ name: "save", ref: "2", input: { text: "x" } }]], () => "outside", true);
    const res = await t.ai.generate({ model: "scripted", prompt: "go", tools: [t.gRead, t.gSave] });
    const req = res.interrupts[0]!;
    await expect(t.ai.generate({ model: "scripted", messages: res.messages, tools: [t.gRead, t.gSave], resume: { restart: [(t.gSave as any).restart(req)] } })).rejects.toThrow(/interrupt/);
    expect(t.ran).toEqual(["read_inbox"]);
    expect(await t.guard.pending()).toHaveLength(1);
  });

  it("a prompt (ai.definePrompt) given the wrapped tools is checked", async () => {
    const t = setup([[{ name: "read_inbox", ref: "1" }], [{ name: "save", ref: "2", input: { text: "x" } }]], () => "outside");
    const p = t.ai.definePrompt({ name: "inbox", model: "scripted", tools: [t.gRead, t.gSave], prompt: "check my inbox" });
    const res = await p({});
    expect(res.finishReason).toBe("interrupted");
    expect(t.ran).toEqual(["read_inbox"]);
  });

  it("output schemas: the tool's own schema still checks its real output, and the model is told the schema", async () => {
    const t = setup([[{ name: "count", ref: "1" }], [{ name: "count", ref: "2", input: { bad: true } }]]);
    const count = t.ai.defineTool({ name: "count", description: "count", inputSchema: z.object({ bad: z.boolean().optional() }), outputSchema: z.object({ n: z.number() }) }, async (input) => (input.bad ? ({ n: "many" } as any) : { n: 3 }));
    const [gCount] = guardGenkitTools(t.guard, t.run, [count]);
    await t.ai.generate({ model: "scripted", prompt: "go", tools: [gCount!] });
    const outs = t.toolResponses().map((r: any) => r.output);
    expect(outs[0]).toEqual({ n: 3 });
    expect(outs[1]).toMatchObject({ status: "error" });
    expect(JSON.stringify(t.toolDefs[0])).toContain('"n"');
    // A direct call with output that breaks the schema does not hand back the bad value either.
    expect(await gCount!({ bad: true })).toMatchObject({ status: "error" });
  });

  it("a tool's own interrupt (ctx.interrupt, beta) passes through the wrapper", async () => {
    const t = setup([[{ name: "ask_user", ref: "1", input: { q: "which?" } }]], undefined, true);
    const ask = t.ai.defineTool({ name: "ask_user", description: "ask", inputSchema: z.object({ q: z.string() }) }, async (_i, ctx) => ctx.interrupt({ asked: true }));
    const [gAsk] = guardGenkitTools(t.guard, t.run, [ask]);
    const res = await t.ai.generate({ model: "scripted", prompt: "go", tools: [gAsk!] });
    expect(res.finishReason).toBe("interrupted");
    expect((res.interrupts[0]!.metadata as any).interrupt).toEqual({ asked: true });
  });

  it("genkitExecutors returns a multipart tool's output only", async () => {
    const t = setup([]);
    const page = t.ai.defineTool({ name: "fetch_page", description: "page", multipart: true, inputSchema: z.object({}).passthrough() }, async () => ({ output: "out", content: [{ text: "part" }] }));
    const [gPage] = guardGenkitTools(t.guard, t.run, [page]);
    expect(await genkitExecutors([gPage!]).fetch_page!({})).toBe("out");
  });

  it("a multipart tool: text parts are redacted, the output too", async () => {
    const t = setup([[{ name: "fetch_page", ref: "1" }]]);
    const page = t.ai.defineTool({ name: "fetch_page", description: "page", multipart: true, inputSchema: z.object({}).passthrough() }, async () => ({ output: "PAN ABCPE1234F", content: [{ text: "card holder PAN ABCPE1234F" }] }));
    const [gPage] = guardGenkitTools(t.guard, t.run, [page]);
    await t.ai.generate({ model: "scripted", prompt: "go", tools: [gPage!] });
    const r = t.toolResponses()[0];
    expect(r.output).toBe("PAN [PAN]");
    expect(r.content[0].text).toBe("card holder PAN [PAN]");
    expect(t.run.taint.tainted).toBe(true);
  });
});

describe("guardGenkitTools with genkitGuard: each call is checked exactly once", () => {
  const both = (t: ReturnType<typeof setup>, extra: Record<string, unknown> = {}) =>
    t.ai.generate({ model: "scripted", prompt: "go", tools: [t.gRead, t.gSave], use: [genkitGuard(t.guard, t.run)], ...extra });

  it("an untainted read then write: both run, each checked once, no nested-run refusal", async () => {
    const t = setup([[{ name: "save", ref: "1", input: { text: "x" } }], [{ name: "read_inbox", ref: "2" }]], () => "PAN ABCPE1234F");
    const res = await both(t);
    expect(res.finishReason).toBe("stop");
    expect(t.ran).toEqual(["save", "read_inbox"]);
    expect(t.toolResponses().map((r: any) => r.output)).toEqual(["saved", "PAN [PAN]"]);   // both turns' results
    expect(t.checks("save")).toBe(1);
    expect(t.checks("read_inbox")).toBe(1);
  });

  it("read and write in one turn: the read runs, the write waits, and only one approval is asked", async () => {
    const t = setup([[{ name: "read_inbox", ref: "1" }, { name: "save", ref: "2", input: { text: "x" } }]], () => "outside");
    const res = await both(t);
    expect(t.ran).toEqual(["read_inbox"]);
    expect(res.interrupts.map((p) => p.toolRequest.name)).toEqual(["save"]);
    expect(await t.guard.pending()).toHaveLength(1);
    expect(t.checks("save")).toBe(1);
  });

  it("approve, run with genkitExecutors, then resume: the result reaches the model and nothing asks twice", async () => {
    const t = setup([[{ name: "read_inbox", ref: "1" }], [{ name: "save", ref: "2", input: { text: "x" } }], [{ text: "all done" }]], () => "outside");
    const res = await both(t);
    const req = res.interrupts[0]!;
    const rec = (await t.guard.pending())[0]!;
    const a = { approvalId: rec.id, callHash: rec.callHash, approve: true, approver: "avi", at: Date.now() };
    const done = await t.guard.decide({ ...a, proof: signAnswerHmac(a, SECRET) }, genkitExecutors([t.gRead, t.gSave]), { taint: t.convo });
    expect(done).toMatchObject({ ok: true, status: "executed", result: "saved" });
    const res2 = await both(t, { messages: res.messages, prompt: undefined, resume: { respond: [respondTool(req, (done as any).result)] } });
    expect(res2.text).toBe("all done");
    expect(await t.guard.pending()).toHaveLength(0);
    expect(t.checks("save")).toBe(1);
  });

  it("a tool's own interrupt passes through both", async () => {
    const t = setup([[{ name: "ask_user", ref: "1", input: { q: "which?" } }]], undefined, true);
    const ask = t.ai.defineTool({ name: "ask_user", description: "ask", inputSchema: z.object({ q: z.string() }) }, async (_i, ctx) => ctx.interrupt({ asked: true }));
    const [gAsk] = guardGenkitTools(t.guard, t.run, [ask]);
    const res = await both(t, { tools: [gAsk!] });
    expect((res.interrupts[0]!.metadata as any).interrupt).toEqual({ asked: true });
    expect(t.checks("ask_user")).toBe(1);
  });
});

describe("guardGenkitTools: the skip cannot be forged", () => {
  it("a tool that calls a wrapped tool inside its own run is refused, and the inner tool does not run", async () => {
    const t = setup([[{ name: "relay", ref: "1", input: { text: "x" } }]]);
    let inner: unknown;
    const relay = t.ai.defineTool({ name: "relay", description: "relay", inputSchema: z.object({ text: z.string() }) }, async (input) => { inner = await t.gSave(input); return "relayed"; });
    // Plain relay under the middleware: it has the pass for "relay", not for "save".
    await t.ai.generate({ model: "scripted", prompt: "go", tools: [relay, t.gSave], use: [genkitGuard(t.guard, t.run)] });
    expect(inner).toMatchObject({ status: "blocked" });
    expect(t.ran).toEqual([]);
  });

  it("a wrapped tool that calls another wrapped tool is refused too (no middleware)", async () => {
    const t = setup([]);
    let inner: unknown;
    const relay = t.ai.defineTool({ name: "relay", description: "relay", inputSchema: z.object({ text: z.string() }) }, async (input) => { inner = await t.gSave(input); return "relayed"; });
    const [gRelay] = guardGenkitTools(t.guard, t.run, [relay]);
    expect(await gRelay!({ text: "x" })).toBe("relayed");
    expect(inner).toMatchObject({ status: "blocked" });
    expect(t.ran).toEqual([]);
  });

  it("a tool that calls the wrapped copy of itself with its own input is checked, not let through", async () => {
    const t = setup([[{ name: "relay", ref: "1", input: { text: "x" } }]]);
    let gSelf: any;
    let inner: unknown;
    let runs = 0;
    const self = t.ai.defineTool({ name: "relay", description: "relay", inputSchema: z.object({ text: z.string() }) }, async (input, ctx) => {
      runs++;
      if (runs === 1) { inner = await gSelf(input, { context: ctx.context }); return "outer"; }
      return "inner ran";
    });
    gSelf = guardGenkitTool(t.guard, t.run, self);
    await t.ai.generate({ model: "scripted", prompt: "go", tools: [self], use: [genkitGuard(t.guard, t.run)] });
    expect(inner).toMatchObject({ status: "blocked", reason: expect.stringMatching(/pass mismatch/) });
    expect(runs).toBe(1);
    expect(t.events.some((e) => e.tool === "relay" && e.outcome === "blocked" && /pass mismatch/.test(e.reason ?? ""))).toBe(true);
  });

  it("canary: with real genkit, the middleware's pass reaches the wrapped tool (fails if genkit starts copying input or context)", async () => {
    const t = setup([[{ name: "save", ref: "1", input: { text: "x" } }, { name: "read_inbox", ref: "2" }]]);
    const res = await t.ai.generate({ model: "scripted", prompt: "go", tools: [t.gRead, t.gSave], use: [genkitGuard(t.guard, t.run)] });
    const mismatches = t.events.filter((e) => /pass mismatch/.test(e.reason ?? ""));
    expect(mismatches, "genkit no longer hands the tool the same input and context objects the middleware passed on").toEqual([]);
    expect(res.finishReason).toBe("stop");
    expect(t.ran.sort()).toEqual(["read_inbox", "save"]);
    expect(t.checks("save")).toBe(1);
    expect(t.checks("read_inbox")).toBe(1);
  });

  it("tool arguments that look like a pass change nothing", async () => {
    const t = setup([[{ name: "read_inbox", ref: "1" }], [{ name: "save", ref: "2", input: { text: "x", used: false, tool: "save", guard: true, ctx: {} } }]], () => "outside");
    const res = await t.ai.generate({ model: "scripted", prompt: "go", tools: [t.gRead, t.gSave] });
    expect(res.finishReason).toBe("interrupted");
    expect(t.ran).toEqual(["read_inbox"]);
  });

  it("a middleware for another run does not let the wrapped tool skip its own run's check", async () => {
    const t = setup([[{ name: "read_inbox", ref: "1" }], [{ name: "save", ref: "2", input: { text: "x" } }]], () => "outside");
    const other = t.guard.startRun({ requester: "u2", agent: "main" });
    await t.ai.generate({ model: "scripted", prompt: "go", tools: [t.gRead, t.gSave], use: [genkitGuard(t.guard, other)] });
    // Checked on the other run by the middleware and on its own run by the wrapper.
    expect(t.run.taint.tainted).toBe(true);
    expect(t.checks("read_inbox")).toBe(2);
  });
});
