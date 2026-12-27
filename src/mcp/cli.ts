// The person's side of the MCP proxy: list waiting approvals, approve one, decline one. Run in a terminal:
//
//   npx -y -p taintwall taintwall-mcp pending
//   npx -y -p taintwall taintwall-mcp approve <id>
//   npx -y -p taintwall taintwall-mcp deny <id>
//   npx -y -p taintwall taintwall-mcp show <id>
//
// approve and deny show the full call and ask you to type "yes" (approve) or "no" (deny). They refuse to run without a
// terminal, so an agent's own shell tool cannot answer for you without a person seeing it.
import { userInfo } from "node:os";
import { createInterface } from "node:readline";
import { Approvals, hmacApprover, signAnswerHmac } from "../approvals.js";
import { FileApprovalStore, loadOrCreateKey } from "../stores/file.js";
import type { ApprovalRecord } from "../stores/types.js";
import { argsCard, cleanForDisplay, fullArgs } from "./display.js";
import { checkSecretName, type SecretStore } from "./secrets.js";

export interface CliIO {
  out: (text: string) => void;
  err: (text: string) => void;
  /** Asks a question in a terminal and returns the typed answer, or null when there is no terminal. */
  ask: (question: string) => Promise<string | null>;
  /** Asks for a value without showing what is typed (written to stderr). Null when there is no terminal. */
  askHidden?: (question: string) => Promise<string | null>;
  /** Everything piped to stdin, or null when stdin is a terminal. */
  readStdin?: () => Promise<string | null>;
}

/** Reads one line from the terminal without echoing it. Null when stdin is not a terminal or on Ctrl-C. */
export function readHidden(question: string): Promise<string | null> {
  const input = process.stdin;
  if (!input.isTTY || typeof input.setRawMode !== "function") return Promise.resolve(null);
  process.stderr.write(question);
  return new Promise((resolve) => {
    let value = "";
    const finish = (v: string | null) => {
      input.off("data", onData);
      input.setRawMode(false);
      input.pause();
      process.stderr.write("\n");
      resolve(v);
    };
    const onData = (chunk: Buffer | string) => {
      for (const ch of String(chunk)) {
        if (ch === "\r" || ch === "\n") { finish(value); return; }
        if (ch === "\u0003" || ch === "\u0004") { finish(null); return; }
        if (ch === "\u007f" || ch === "\b") { value = [...value].slice(0, -1).join(""); continue; }
        value += ch;
      }
    };
    input.setRawMode(true);
    input.setEncoding("utf8");
    input.resume();
    input.on("data", onData);
  });
}

/** All of stdin when it is piped, with one trailing newline removed. */
export function readPipedStdin(): Promise<string | null> {
  if (process.stdin.isTTY) return Promise.resolve(null);
  return new Promise((resolve, reject) => {
    const parts: Buffer[] = [];
    let size = 0;
    process.stdin.on("data", (c: Buffer) => {
      size += c.length;
      if (size > 1024 * 1024) { reject(new Error("the value on stdin is larger than 1 MB")); process.stdin.destroy(); return; }
      parts.push(c);
    });
    process.stdin.on("end", () => resolve(Buffer.concat(parts).toString("utf8").replace(/\r?\n$/, "")));
    process.stdin.on("error", reject);
  });
}

/** The terminal: questions only when both stdin and stdout are a TTY. */
export function terminalIO(): CliIO {
  return {
    out: (t) => process.stdout.write(`${t}\n`),
    err: (t) => process.stderr.write(`${t}\n`),
    askHidden: readHidden,
    readStdin: readPipedStdin,
    ask: (q) => {
      if (!process.stdin.isTTY || !process.stdout.isTTY) return Promise.resolve(null);
      const rl = createInterface({ input: process.stdin, output: process.stdout, terminal: true });
      return new Promise((resolve) => {
        rl.on("close", () => resolve(""));
        rl.question(q, (a) => { resolve(a); rl.close(); });
      });
    },
  };
}

/** How long the command line treats a request as waiting. The proxy's own (shorter) limit is what counts when the
 *  call runs; this only keeps very old requests out of the list. */
const CLI_TTL_MS = 24 * 60 * 60_000;

const age = (ms: number) => {
  const s = Math.max(0, Math.round(ms / 1000));
  return s < 60 ? `${s}s ago` : s < 3600 ? `${Math.round(s / 60)}m ago` : `${Math.round(s / 3600)}h ago`;
};

/** A request with its arguments: one line per argument (`full` false), or every argument in full. */
function describe(rec: ApprovalRecord, answered: boolean, full = false): string[] {
  const lines = [
    `${cleanForDisplay(rec.id, 64)}  ${cleanForDisplay(rec.tool, 128)}  (${age(Date.now() - rec.createdAt)})${answered ? "  [approved, waiting for the agent to try again]" : ""}`,
    `  server:  ${cleanForDisplay(rec.agent, 80)}   session: ${cleanForDisplay(rec.requester, 40)}`,
  ];
  if (full) {
    lines.push("  arguments (in full):", ...fullArgs(rec.args).split("\n").map((l) => `    ${l}`));
  } else {
    const card = argsCard(rec.args);
    lines.push("  arguments:", ...card.lines.map((l) => `    ${l}`));
    if (card.truncated) lines.push(`  (cut short: see it all with npx -y -p taintwall taintwall-mcp show ${cleanForDisplay(rec.id, 64)})`);
  }
  if (rec.tainted) lines.push("  note:    this session had read outside text (an email, a web page, a file) before asking");
  if (rec.injection && rec.injection.score > 0) lines.push(`  warning: that text looks like a prompt injection (score ${rec.injection.score.toFixed(2)}: ${cleanForDisplay(rec.injection.reasons.join("; "), 300)})`);
  return lines;
}

export async function pendingCommand(dir: string, io: CliIO, json = false): Promise<number> {
  const store = new FileApprovalStore(dir);
  const since = Date.now() - CLI_TTL_MS;
  const recs = (await store.list("pending", 1000)).filter((r) => r.createdAt >= since);
  const answered = new Set<string>();
  for (const r of recs) if (await store.getAnswer(r.id)) answered.add(r.id);
  if (json) {
    io.out(JSON.stringify(recs.map((r) => ({ id: r.id, tool: r.tool, arguments: fullArgs(r.args), server: r.agent, session: r.requester, createdAt: r.createdAt, tainted: r.tainted, injection: r.injection, approved: answered.has(r.id) })), null, 2));
    return 0;
  }
  if (!recs.length) { io.out("Nothing is waiting for approval."); return 0; }
  for (const r of recs) io.out([...describe(r, answered.has(r.id)), ""].join("\n"));
  io.out("Approve one with: npx -y -p taintwall taintwall-mcp approve <id>   Decline with: npx -y -p taintwall taintwall-mcp deny <id>");
  return 0;
}

async function load(dir: string, id: string, io: CliIO): Promise<{ store: FileApprovalStore; key: string; rec: ApprovalRecord } | null> {
  if (!id) { io.err("Give the approval id, for example: npx -y -p taintwall taintwall-mcp approve abc123"); return null; }
  const store = new FileApprovalStore(dir);
  const key = loadOrCreateKey(dir);
  const rec = await store.get(id);
  if (!rec) { io.err(`No approval request with id ${cleanForDisplay(id, 64)}. Run npx -y -p taintwall taintwall-mcp pending to see what is waiting.`); return null; }
  if (rec.status !== "pending") { io.err(`This request is not waiting any more (it is ${rec.status}).`); return null; }
  if (rec.createdAt < Date.now() - CLI_TTL_MS) { io.err("This request is too old. Ask the agent again."); return null; }
  return { store, key, rec };
}

/** Prints one waiting request with every argument in full (redacted the same way as the card). */
export async function showCommand(dir: string, id: string, io: CliIO): Promise<number> {
  const l = await load(dir, id, io);
  if (!l) return 1;
  io.out(describe(l.rec, !!(await l.store.getAnswer(l.rec.id)), true).join("\n"));
  return 0;
}

async function confirm(io: CliIO, rec: ApprovalRecord, word: "yes" | "no", verb: string): Promise<boolean> {
  // The person always sees the whole call, never a shortened card, before answering.
  io.out(describe(rec, false, true).join("\n"));
  const a = await io.ask(`\nType ${word} to ${verb} this exact call: `);
  if (a === null) {
    io.err(`This command needs a terminal so that a person sees the request before it is ${verb === "approve" ? "approved" : "declined"}. Run it yourself in a terminal window.`);
    return false;
  }
  if (a.trim().toLowerCase() !== word) { io.err("Nothing changed."); return false; }
  return true;
}

/** Approves one waiting request: saves an answer signed with the local key. The agent's next identical call runs
 *  it, once. */
export async function approveCommand(dir: string, id: string, io: CliIO): Promise<number> {
  const l = await load(dir, id, io);
  if (!l) return 1;
  if (!(await confirm(io, l.rec, "yes", "approve"))) return 1;
  const a = { approvalId: l.rec.id, callHash: l.rec.callHash, approve: true, approver: `cli:${safeUser()}`, at: Date.now() };
  if (!(await l.store.putAnswer({ ...a, proof: signAnswerHmac(a, l.key) }))) { io.err("This request is not waiting any more. Nothing changed."); return 1; }
  io.out("Approved. Tell the agent to try again with the same arguments; it will run once.");
  return 0;
}

/** Declines one waiting request, through the library's own decide(), so nothing can run it afterwards. */
export async function denyCommand(dir: string, id: string, io: CliIO): Promise<number> {
  const l = await load(dir, id, io);
  if (!l) return 1;
  if (!(await confirm(io, l.rec, "no", "decline"))) return 1;
  const approvals = new Approvals(l.store, { approver: hmacApprover(l.key), hashKey: l.key, ttlMs: CLI_TTL_MS, answerWindowMs: CLI_TTL_MS });
  const a = { approvalId: l.rec.id, callHash: l.rec.callHash, approve: false, approver: `cli:${safeUser()}`, at: Date.now() };
  const r = await approvals.decide({ ...a, proof: signAnswerHmac(a, l.key) }, async () => { throw new Error("a declined request never runs"); });
  if (r.ok && r.status === "denied") { io.out("Declined. It will not run."); return 0; }
  io.err(`Could not decline it: ${"error" in r ? r.error : "unknown problem"}`);
  return 1;
}

function safeUser(): string {
  try { return userInfo().username.replace(/[^\w.-]/g, "").slice(0, 32) || "user"; } catch { return "user"; }
}

const SECRET_HELP = `Keep API keys out of the AI app: the proxy holds them and gives each one only to the server it starts.

  taintwall-mcp secret set <name>      asks for the value (hidden), or reads it from stdin
  taintwall-mcp secret list            names only, never values
  taintwall-mcp secret delete <name>

Then in taintwall.mcp.json:  "env": { "GITHUB_TOKEN": { "secret": "<name>" } }
or on the command line:      --env-secret GITHUB_TOKEN=<name>

Names are 1 to 64 letters, digits or _ . -   The value is never taken from the command line.
Store: --secret-store keychain|libsecret|file (default: Keychain on macOS, secret-tool on Linux, else an encrypted file).`;

/** `taintwall-mcp secret <set|list|delete> [name]`. Never prints a value. */
export async function secretCommand(args: string[], store: SecretStore, io: CliIO): Promise<number> {
  const [sub, name, ...rest] = args;
  if (!sub || sub === "help" || sub === "--help") { io.out(SECRET_HELP); return sub ? 0 : 2; }
  if (sub === "list") {
    const names = await store.list();
    io.out(names.length ? names.join("\n") : `No secrets saved in the ${store.kind} store.`);
    return 0;
  }
  if (sub !== "set" && sub !== "delete") { io.err(SECRET_HELP); return 2; }
  if (!name) { io.err(`Give the secret's name, for example: taintwall-mcp secret ${sub} github`); return 2; }
  if (rest.length) {
    // Most likely the value itself, typed on the command line (where ps and shell history keep it). Never echo it.
    io.err("taintwall-mcp: secret takes only a name. The value is never read from the command line; it is asked for, or read from stdin. If you typed the value, clear it from your shell history.");
    return 2;
  }
  checkSecretName(name);
  if (sub === "delete") {
    const had = await store.delete(name);
    io.out(had ? `Deleted secret ${name} from the ${store.kind} store.` : `There was no secret ${name} in the ${store.kind} store.`);
    return had ? 0 : 1;
  }
  let value = await io.readStdin?.() ?? null;
  if (value === null) value = await io.askHidden?.(`Value for ${name} (it is not shown): `) ?? null;
  if (value === null) { io.err("taintwall-mcp: no value: run this in a terminal, or pipe the value on stdin"); return 1; }
  await store.set(name, value);
  io.out(`Saved secret ${name} in the ${store.kind} store. Use it with "env": { "VARIABLE": { "secret": "${name}" } } or --env-secret VARIABLE=${name}.`);
  return 0;
}
