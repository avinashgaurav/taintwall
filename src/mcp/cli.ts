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
import { checkPassName, checkSecretName, commandFingerprint, recordEnv, shellQuote, type Fingerprint, type SecretBindings, type SecretStore } from "./secrets.js";
import { checkRemoteUrl, remoteFingerprint } from "./remote.js";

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

/** Turns key presses into a hidden value: Enter ends it, Ctrl-C or Ctrl-D cancels, Backspace deletes, and escape
 *  sequences (arrow keys, bracketed paste markers) are dropped. */
export function hiddenInput() {
  let value = "";
  let esc: 0 | 1 | 2 | 3 = 0;   // 0 text, 1 after ESC, 2 inside CSI (ESC [ ... final), 3 one more char (ESC O x)
  return {
    get value() { return value; },
    /** "done" or "cancel" when input is over, else null. */
    feed(chunk: string): "done" | "cancel" | null {
      for (const ch of chunk) {
        if (esc === 1) { esc = ch === "[" ? 2 : ch === "O" ? 3 : 0; continue; }
        if (esc === 2) { const c = ch.charCodeAt(0); if (c >= 0x40 && c <= 0x7e) esc = 0; continue; }
        if (esc === 3) { esc = 0; continue; }
        if (ch === "\u001b") { esc = 1; continue; }
        if (ch === "\r" || ch === "\n") return "done";
        if (ch === "\u0003" || ch === "\u0004") return "cancel";
        if (ch === "\u007f" || ch === "\b") { value = [...value].slice(0, -1).join(""); continue; }
        if (ch.charCodeAt(0) < 0x20) continue;
        value += ch;
      }
      return null;
    },
  };
}

/** Reads one line from the terminal without echoing it. Null when stdin is not a terminal or on Ctrl-C. */
export function readHidden(question: string): Promise<string | null> {
  const input = process.stdin;
  if (!input.isTTY || typeof input.setRawMode !== "function") return Promise.resolve(null);
  process.stderr.write(question);
  return new Promise((resolve) => {
    const h = hiddenInput();
    const finish = (v: string | null) => {
      input.off("data", onData);
      input.setRawMode(false);
      input.pause();
      process.stderr.write("\n");
      resolve(v);
    };
    const onData = (chunk: Buffer | string) => {
      const r = h.feed(String(chunk));
      if (r) finish(r === "done" ? h.value : null);
    };
    input.setRawMode(true);
    input.setEncoding("utf8");
    input.resume();
    input.on("data", onData);
  });
}

/** All of a piped stdin, with one trailing newline removed. Null when stdin is a terminal. Fails if stdin does not
 *  end within `timeoutMs`, so a forgotten pipe never hangs. */
export function readPipedStdin(input: NodeJS.ReadableStream & { isTTY?: boolean } = process.stdin, timeoutMs = 30_000): Promise<string | null> {
  if (input.isTTY) return Promise.resolve(null);
  return new Promise((resolve, reject) => {
    const parts: Buffer[] = [];
    let size = 0;
    const timer = setTimeout(() => {
      reject(new Error(`taintwall-mcp: waited ${Math.round(timeoutMs / 1000)} seconds for the value on stdin and it did not end. Pipe the value in (for example: pbpaste | taintwall-mcp secret set github) or run this in a terminal`));
    }, timeoutMs);
    input.on("data", (c: Buffer | string) => {
      const b = typeof c === "string" ? Buffer.from(c) : c;
      size += b.length;
      if (size > 1024 * 1024) { clearTimeout(timer); reject(new Error("taintwall-mcp: the value on stdin is larger than 1 MB")); return; }
      parts.push(b);
    });
    input.on("end", () => { clearTimeout(timer); resolve(Buffer.concat(parts).toString("utf8").replace(/\r?\n$/, "")); });
    input.on("error", (e) => { clearTimeout(timer); reject(e); });
  });
}

/** The terminal: questions only when both stdin and stdout are a TTY. */
export function terminalIO(): CliIO {
  return {
    out: (t) => process.stdout.write(`${t}\n`),
    err: (t) => process.stderr.write(`${t}\n`),
    askHidden: readHidden,
    readStdin: () => readPipedStdin(),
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

const SECRET_HELP = `Keep API keys out of the AI app's config: the proxy holds them and gives each one only to a server
command you allowed.

  taintwall-mcp secret set <name> [--no-prompt]    asks for the value (hidden), or reads it from stdin
  taintwall-mcp secret allow <name> [--env NAME] -- <command>
                                                    in a terminal: let this exact server command get it
  taintwall-mcp secret allow <name> --remote <url>  in a terminal: let a remote server (its origin) get it in a --header
  taintwall-mcp secret allow --list <name>          which commands may get it
  taintwall-mcp secret revoke <name> -- <command>   (or --remote <url>)
  taintwall-mcp secret list                         names only, never values
  taintwall-mcp secret delete <name>

Then in taintwall.mcp.json:  "env": { "GITHUB_TOKEN": { "secret": "<name>" } }
or on the command line:      --env-secret GITHUB_TOKEN=<name>
for a remote server:         --remote <url> --header "Authorization: Bearer @secret:<name>"

Names are 1 to 64 letters, digits or _ . -   The value is never taken from the command line.
--no-prompt (macOS): do not ask each time the key is read. Then any program running as you can read it.
A server that gets a secret does not inherit the client's environment: it gets PATH and HOME as they were in the
terminal that ran allow, a few safe variables (locale, time zone, temp folder), and any --env NAME you allowed.
Store: --secret-store keychain|libsecret|file (default: Keychain on macOS, secret-tool on Linux, else an encrypted file).`;

export interface SecretContext {
  /** Opened only when a command needs the store (allow and revoke don't). */
  store: () => SecretStore;
  bindings: SecretBindings;
  /** The server command after "--", for allow and revoke. */
  command: string[];
  /** Or a remote server's address (--remote), for allow and revoke: the secret is bound to its origin. */
  remote?: string;
}

/** Asks a person to type yes. False (with a message) when there is no terminal or the answer is not yes. */
async function confirmYes(io: CliIO, question: string): Promise<boolean> {
  const a = await io.ask(question);
  if (a === null) { io.err("This needs a terminal, so that a person sees it first. Run it yourself in a terminal window."); return false; }
  if (a.trim().toLowerCase() !== "yes") { io.err("Nothing changed."); return false; }
  return true;
}

/** `taintwall-mcp secret ...`. Never prints a value. */
export async function secretCommand(argv: string[], ctx: SecretContext, io: CliIO): Promise<number> {
  const flags = new Set<string>();
  const pass: string[] = [];
  const args: string[] = [];
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]!;
    if (a === "--no-prompt" || a === "--list") flags.add(a);
    else if (a === "--env") { const n = argv[++i]; if (!n) { io.err("--env needs a variable name"); return 2; } checkPassName(n); pass.push(n); }
    else args.push(a);
  }
  const [sub, name, ...rest] = args;
  if (!sub || sub === "help" || sub === "--help") { io.out(SECRET_HELP); return sub ? 0 : 2; }
  if (sub === "list") {
    const store = ctx.store();
    const names = await store.list();
    io.out(names.length ? names.join("\n") : `No secrets saved in the ${store.kind} store.`);
    return 0;
  }
  if (!["set", "delete", "allow", "revoke"].includes(sub)) { io.err(SECRET_HELP); return 2; }
  if (!name) { io.err(`Give the secret's name, for example: taintwall-mcp secret ${sub} github`); return 2; }
  if (rest.length) {
    // Most likely the value itself, typed on the command line (where ps and shell history keep it). Never echo it.
    io.err("taintwall-mcp: give only a name here. A value is never read from the command line; it is asked for, or read from stdin. If you typed a value, clear it from your shell history. A server command goes after --.");
    return 2;
  }
  checkSecretName(name);
  if (pass.length && sub !== "allow") { io.err("--env works only with secret allow"); return 2; }

  if (sub === "allow" && flags.has("--list")) {
    const list = ctx.bindings.list(name);
    if (!list.length) { io.out(`No server command may get secret ${name} yet.`); return 0; }
    for (const b of list) io.out(b.command[0] === "--remote" ? `remote server ${b.command[1] ?? ""} (in a --header)` : [shellQuote(b.command), ...b.scripts.map((x) => `  file: ${x.path} (sha256 ${x.sha256.slice(0, 16)}...)`), `  PATH: ${b.env.PATH ?? "(none)"}`, `  home: ${b.env.HOME ?? b.env.USERPROFILE ?? "(none)"}`, ...(b.pass.length ? [`  also passes: ${b.pass.join(", ")}`] : [])].join("\n"));
    return 0;
  }
  if ((sub === "allow" || sub === "revoke") && ctx.remote !== undefined) {
    if (ctx.command.length) { io.err("Give either --remote <url> or a server command after --, not both."); return 2; }
    let f: Fingerprint;
    try { f = remoteFingerprint(checkRemoteUrl(ctx.remote)); } catch (e) { io.err((e as Error).message); return 2; }
    const origin = f.argv[1]!;
    if (sub === "revoke") {
      const done = await ctx.bindings.revoke(name, f);
      io.out(done ? `Secret ${name} will no longer be sent to ${origin}` : `Secret ${name} was not allowed for ${origin}`);
      return done ? 0 : 1;
    }
    if (pass.length) { io.err("--env is for local server commands, not --remote"); return 2; }
    io.out([
      `Secret "${name}" would be sent, in the --header that names it, to this remote MCP server:`,
      `  ${origin}`,
      "Any address on that origin (scheme, host and port) may get it. It is never sent after a redirect to another origin.",
      "That server gets the key. Allow only a server you trust and whose address you typed yourself.",
    ].join("\n"));
    if (!(await confirmYes(io, "\nType yes to allow it: "))) return 1;
    await ctx.bindings.allow(name, f, {}, []);
    io.out(`Allowed. The proxy will send ${name} to ${origin}.`);
    return 0;
  }
  if (sub === "allow" || sub === "revoke") {
    const [cmd, ...cmdArgs] = ctx.command;
    if (!cmd) { io.err(`Give the server command after --, for example: taintwall-mcp secret ${sub} ${name} -- npx -y @modelcontextprotocol/server-github`); return 2; }
    const f = commandFingerprint(cmd, cmdArgs);
    if (sub === "revoke") {
      const done = await ctx.bindings.revoke(name, f);
      io.out(done ? `Secret ${name} will no longer be given to: ${shellQuote(f.argv)}` : `Secret ${name} was not allowed for: ${shellQuote(f.argv)}`);
      return done ? 0 : 1;
    }
    const env = recordEnv();
    if (!env.PATH || !(env.HOME || env.USERPROFILE)) { io.err("taintwall-mcp: this terminal has no PATH or HOME set, and the server needs them. Set them and try again."); return 1; }
    io.out([
      `Secret "${name}" would be given to this exact server command:`,
      `  ${shellQuote(f.argv)}`,
      ...(f.scripts.length
        ? ["Files hashed (if one changes, it needs a new allow):", ...f.scripts.map((x) => `  ${x.path} (sha256 ${x.sha256.slice(0, 16)}...)`)]
        : ["No script file hashed (none of the arguments is a local file). Modules it imports and packages npx downloads are never hashed."]),
      "It runs with this environment (from this terminal), not the AI app's:",
      `  PATH=${env.PATH}`,
      `  ${env.HOME ? `HOME=${env.HOME}` : `USERPROFILE=${env.USERPROFILE}`}`,
      ...(pass.length ? [`  also passed from the AI app's environment: ${pass.join(", ")}`] : []),
      "That program gets the key. Allow only a command you trust and that you typed yourself.",
    ].join("\n"));
    if (!(await confirmYes(io, "\nType yes to allow it: "))) return 1;
    await ctx.bindings.allow(name, f, env, pass);
    io.out(`Allowed. The proxy will give ${name} to that command.`);
    return 0;
  }

  const store = ctx.store();
  const exists = (await store.list()).includes(name);
  if (sub === "delete") {
    if (!exists) { io.out(`There was no secret ${name} in the ${store.kind} store.`); return 1; }
    if (!(await confirmYes(io, `Type yes to delete secret ${name} from the ${store.kind} store: `))) return 1;
    const had = await store.delete(name);
    io.out(had ? `Deleted secret ${name} from the ${store.kind} store.` : `There was no secret ${name} in the ${store.kind} store.`);
    return had ? 0 : 1;
  }
  // Replacing a key needs a person at a terminal. A first save may come from stdin.
  if (exists && !(await confirmYes(io, `Secret ${name} already exists. Type yes to replace it: `))) return 1;
  let value = await io.readStdin?.() ?? null;
  if (value === null) value = await io.askHidden?.(`Value for ${name} (it is not shown): `) ?? null;
  if (value === null) { io.err("taintwall-mcp: no value: run this in a terminal, or pipe the value on stdin"); return 1; }
  await store.set(name, value, flags.has("--no-prompt") ? { promptOnRead: false } : {});
  io.out(`Saved secret ${name} in the ${store.kind} store.${store.kind === "keychain" && !flags.has("--no-prompt") ? " macOS will ask you each time it is read: choose Allow, not Always Allow." : ""}`);
  io.out([
    `Next, allow the server that may get it: taintwall-mcp secret allow ${name} -- <server command>`,
    `For a remote server: taintwall-mcp secret allow ${name} --remote <url>, then run the proxy with --remote <url> --header "Authorization: Bearer @secret:${name}"`,
  ].join("\n"));
  return 0;
}
