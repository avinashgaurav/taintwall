// Approve from your phone: a Telegram bot sends each held call to one private chat, with Approve and Deny buttons.
// No webhook server and no new dependency: it talks to the Bot API with the global fetch and long polling.
//
// What it trusts: only presses of its own buttons, in the configured chat, by a configured user id. Message text is
// never read. Each button carries a random one-time token that is bound (in the token store, not in Telegram) to the
// approval id, the exact call hash and the message it was sent with. A press becomes a signed answer that goes through
// the normal exact-call path (decide, or the proxy's saved answer): the call hash must still match, the request must
// still be waiting, and the move out of "pending" happens once. Any error leaves the call held.
import { createHash, createHmac } from "node:crypto";
import type { ApprovalAnswer, Approver } from "./approvals.js";
import { canonicalAnswer } from "./approvals.js";
import { redactText } from "./redact.js";
import type { ApprovalRecord } from "./stores/types.js";
import type { InjectionScore } from "./types.js";
import { MINUTE, randomId, safeEqual } from "./util.js";

/** What a button token is bound to. */
export interface TelegramTokenEntry {
  approvalId: string;
  callHash: string;
  chatId: string;
  messageId: number;
  /** False when the card was cut short: only Deny is offered, approve in a terminal after seeing the whole call. */
  canApprove: boolean;
  /** What this button does. Each button has its own token, so the action never comes from its label or a flag. */
  action: "approve" | "deny";
  /** The other button's token on the same card: used up together. */
  sibling?: string;
  expiresAt: number;
  /** SHA-256 of the card text as Telegram stored it. A press on a card whose text changed since (someone with the
   *  bot token can edit it) is ignored. Covers the text and the buttons (labels and data), so swapped labels are
   *  caught too. */
  cardHash: string;
}

/** Where button tokens live until pressed. In memory by default; the MCP proxy keeps them in a private file so any
 *  proxy that shares the folder can act on a press. `take` must remove and return the entry in one step. */
export interface TelegramTokenStore {
  put(token: string, entry: TelegramTokenEntry): Promise<void> | void;
  get(token: string): Promise<TelegramTokenEntry | null> | TelegramTokenEntry | null;
  take(token: string): Promise<TelegramTokenEntry | null> | TelegramTokenEntry | null;
  /** Removes entries that expired before `now`. Optional. */
  prune?(now: number): Promise<void> | void;
}

export function memoryTokenStore(): TelegramTokenStore {
  const m = new Map<string, TelegramTokenEntry>();
  return {
    put: (t, e) => { m.set(t, e); },
    get: (t) => m.get(t) ?? null,
    take: (t) => { const e = m.get(t) ?? null; m.delete(t); return e; },
    prune: (now) => { for (const [t, e] of m) if (e.expiresAt < now) m.delete(t); },
  };
}

/** What the answer handler reports. A DecideResult from guard.decide() fits as is. */
export type TelegramAnswerResult = boolean | { ok: boolean; status?: string; error?: string };

export interface TelegramApproverOptions {
  /** The bot token from BotFather. Kept in a closure: never logged, never put on the returned object. */
  token: string;
  /** The private chat the cards go to (your own chat with the bot). */
  chatId: number | string;
  /** Telegram user ids allowed to press the buttons. At least one. */
  allowedUserIds: Array<number | string>;
  /** Records a decision. Usually `(a) => guard.decide(a, executors)`. Its errors leave the call held. */
  onAnswer: (answer: ApprovalAnswer) => Promise<TelegramAnswerResult> | TelegramAnswerResult;
  /** Key for the answer's HMAC proof. Default: 32 random bytes made per instance. Give the same key your guard's
   *  hmacApprover uses if you want that approver to accept these answers too. */
  secret?: string | Buffer;
  /** Approver name (and the key of its part of a composite proof). Default "telegram". */
  name?: string;
  /** How long a button works. Default 30 minutes; it never outlives the request itself (decide checks that too). */
  ttlMs?: number;
  tokens?: TelegramTokenStore;
  /** Long-poll wait in seconds. Default 25. */
  pollTimeoutSec?: number;
  /** Wait after a failed poll before the next try. Default 5 seconds. */
  retryMs?: number;
  /** Bot API address. Default https://api.telegram.org. Only for tests (a local fake). */
  apiBase?: string;
  fetch?: typeof fetch;
  /** Told about problems, with the token removed. Default: nothing. */
  log?: (msg: string) => void;
  /** Where else the person can answer, shown when a press could not be recorded. Default: the taintwall-mcp approve
   *  command for that id. */
  terminalHint?: (approvalId: string) => string;
  /** Telegram lets one process poll a bot at a time. When several share one bot, give them a lease: `acquire()`
   *  returns true while this process is the one that polls (it is called before every poll, so it can renew), and
   *  `release()` gives it up on stop. Default: always poll. */
  pollLease?: { acquire(): boolean | Promise<boolean>; release(): void | Promise<void> };
  /** Extra scrubbing for the card text, for example the MCP proxy's held secret values. The bot token is always
   *  removed. */
  scrub?: (text: string) => string;
  now?: () => number;
}

export interface TelegramNotice {
  request: Pick<ApprovalRecord, "id" | "callHash" | "tool" | "summary" | "createdAt"> & { injection?: InjectionScore | null; tainted?: boolean };
  /** Why the call was held. */
  reason?: string;
  /** Argument lines to show instead of `request.summary` (already redacted, for example the proxy's card). */
  lines?: string[];
  /** True when the arguments were cut short: the card offers only Deny. */
  truncated?: boolean;
  /** Last line of the card, for example where else it can be answered. */
  footer?: string;
}

export interface TelegramApprover extends Approver {
  /** Sends the card for a held call. Sent once per approval id. False on any failure: the call stays held. */
  notify(n: TelegramNotice): Promise<boolean>;
  /** Reads one batch of button presses (one long poll) and acts on them. Never throws. */
  pollOnce(signal?: AbortSignal): Promise<void>;
  /** Starts the long-poll loop. */
  start(): void;
  /** Stops the loop and any poll in progress. */
  stop(): Promise<void>;
}

const MAX_MESSAGE = 3500;
const TOKEN_RE = /^[ad]:[A-Za-z0-9_-]{22}$/;
/** Characters that can break a line, hide text or reorder it on screen. Shown as visible escapes, so no value can
 *  start a line of its own on the card. */
const UNSAFE = /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2028\u2029\u0085]|(?! )\p{Zs}/gu;
const oneLine = (s: unknown, max: number) => {
  const t = String(s ?? "").replace(UNSAFE, (c) => (c === "\n" ? "\\n" : c === "\r" ? "\\r" : `\\u{${c.codePointAt(0)!.toString(16)}}`));
  return t.length <= max ? t : `${t.slice(0, max)} [+${t.length - max} more characters]`;
};
const idText = (v: unknown): string | null => (typeof v === "number" && Number.isSafeInteger(v)) || (typeof v === "string" && /^-?\d{1,20}$/.test(v)) ? String(v) : null;
const isLocal = (host: string) => host === "localhost" || host === "127.0.0.1" || host === "[::1]";

/** A Bot API error, with what the caller needs to decide how to retry. */
class TelegramError extends Error {
  constructor(message: string, readonly status: number, readonly retryAfterSec?: number) { super(message); }
}

/** Builds the card text, and says whether anything was cut (then only Deny is offered). Every value is one line: an
 *  argument line always starts with the fixed marker "| ", so a value can't pose as the header, the reason or the
 *  instructions. The tool and approval id come first, in a header no argument line can imitate. */
export function telegramCard(n: TelegramNotice, terminal?: string, scrub: (t: string) => string = (t) => t): { text: string; truncated: boolean } {
  const r = n.request;
  const keep = { keep: ["account", "upi", "ifsc"] as ("account" | "upi" | "ifsc")[] };
  // Redacted piece by piece before it is cut, so a cut can never leave half a secret.
  const red = (s: unknown, max: number) => oneLine(scrub(redactText(scrub(String(s ?? "")), keep).text), max);
  let truncated = n.truncated === true;
  const head = [
    "== taintwall approval request ==",
    `Tool: ${red(r.tool, 128)}`,
    `Approval id: ${red(r.id, 64)}`,
    "",
    "Arguments (each line starts with |):",
  ];
  const rawArgs = n.lines?.length ? n.lines : String(r.summary ?? "").split(/\r\n|\r|\n/);
  const args = rawArgs.map((l) => {
    const v = red(l, 1000);
    if (v.length < String(l).length && /more characters\]$/.test(v)) truncated = true;
    return `| ${v}`;
  });
  const tailLines: string[] = [""];
  if (n.reason) tailLines.push(`Why: ${red(n.reason, 300)}`);
  if (r.injection && r.injection.score > 0) tailLines.push(`Warning: text this session read looks like a prompt injection (score ${r.injection.score.toFixed(2)}: ${red(r.injection.reasons.join("; "), 200)})`);
  else if (r.injection) tailLines.push(`Injection score: ${r.injection.score.toFixed(2)}`);
  const footer = n.footer ? [red(n.footer, 300)] : terminal ? [`Or in a terminal: ${red(terminal, 300)}`] : [];
  const instructions = () => truncated
    ? ["Some arguments are cut short, so it cannot be approved here. See the whole call and approve it in a terminal, or deny it here."]
    : ["Approve only if you asked for this. Each button works once."];
  const build = (a: string[]) => [...head, ...a, ...tailLines, ...instructions(), ...footer].join("\n");
  let text = build(args);
  if (text.length > MAX_MESSAGE) {
    truncated = true;
    const kept = [...args];
    while (kept.length && build([...kept, "| [cut short: see the whole call in a terminal]"]).length > MAX_MESSAGE) kept.pop();
    text = build([...kept, "| [cut short: see the whole call in a terminal]"]);
    if (text.length > MAX_MESSAGE) text = text.slice(0, MAX_MESSAGE);
  }
  return { text: scrub(text), truncated };
}

type Keyboard = { text: string; callback_data: string }[][];
/** Only the label and data of each button, in order: what the person sees and what the press sends. */
const normKeyboard = (k: unknown): Keyboard | null => {
  if (!Array.isArray(k)) return null;
  const out: Keyboard = [];
  for (const row of k) {
    if (!Array.isArray(row)) return null;
    out.push(row.map((b) => ({ text: String((b as any)?.text ?? ""), callback_data: String((b as any)?.callback_data ?? "") })));
  }
  return out;
};
const cardHash = (text: string, keyboard: Keyboard) => createHash("sha256").update(JSON.stringify([text.trim(), keyboard])).digest("hex");

export function telegramApprover(o: TelegramApproverOptions): TelegramApprover {
  const token = o.token;
  if (typeof token !== "string" || !/^\d{3,20}:[A-Za-z0-9_-]{20,100}$/.test(token)) throw new Error("taintwall: telegramApprover needs a bot token from BotFather (it looks like 123456:ABC...)");
  const chatIdOrNull = idText(o.chatId);
  if (!chatIdOrNull) throw new Error("taintwall: telegramApprover needs chatId, a number");
  const chatId: string = chatIdOrNull;
  const users = new Set((o.allowedUserIds ?? []).map(idText));
  if (!users.size || users.has(null)) throw new Error("taintwall: telegramApprover needs allowedUserIds, at least one Telegram user id (numbers)");
  if (typeof o.onAnswer !== "function") throw new Error("taintwall: telegramApprover needs onAnswer, which records the decision");
  const name = o.name ?? "telegram";
  const secret = o.secret ?? randomId(32);
  if (secret.length < 16) throw new Error("taintwall: telegramApprover secret must be at least 16 bytes");
  const ttl = o.ttlMs ?? 30 * MINUTE;
  const tokens = o.tokens ?? memoryTokenStore();
  const pollTimeout = Math.max(0, Math.min(50, Math.floor(o.pollTimeoutSec ?? 25)));
  const retryMs = o.retryMs ?? 5000;
  let base = o.apiBase ?? "https://api.telegram.org";
  while (base.endsWith("/")) base = base.slice(0, -1); // a loop, not /\/+$/, which is slow on long runs of "/"
  let u: URL;
  try { u = new URL(base); } catch { throw new Error("taintwall: telegramApprover apiBase is not a web address"); }
  if (u.protocol !== "https:" && !(u.protocol === "http:" && isLocal(u.hostname))) throw new Error("taintwall: telegramApprover apiBase must use https (plain http only for localhost)");
  const doFetch = o.fetch ?? globalThis.fetch;
  const now = o.now ?? Date.now;
  const cardScrub = (t: string) => { const x = String(t).split(token).join("[telegram token]"); try { return o.scrub ? o.scrub(x) : x; } catch { return "[hidden]"; } };
  const hint = o.terminalHint ?? ((id: string) => `npx -y -p taintwall taintwall-mcp approve ${id}`);
  /** Every message we print has the token taken out, whatever produced it. */
  const hide = (s: string) => redactText(String(s).split(token).join("[telegram token]")).text;
  const log = (m: string) => { try { o.log?.(hide(m)); } catch { /* logging never breaks approvals */ } };
  /** Approval ids whose card was sent. Set only after the send succeeded, so a failed send can be tried again. */
  const notified = new Set<string>();
  const sending = new Map<string, Promise<boolean>>();
  // The getUpdates offset lives only in memory. After a restart Telegram hands back presses it still holds (up to a
  // day); they are harmless: their one-time tokens are already used up or expired, so they do nothing.
  let offset = 0;
  let lastPollError = "";
  let loop: Promise<void> | null = null;
  let stopper: AbortController | null = null;

  async function api(method: string, body: Record<string, unknown>, o2: { signal?: AbortSignal; timeoutMs?: number } = {}): Promise<unknown> {
    const timeout = AbortSignal.timeout(o2.timeoutMs ?? 10_000);
    const res = await doFetch(`${base}/bot${token}/${method}`, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      signal: o2.signal ? AbortSignal.any([o2.signal, timeout]) : timeout,
    });
    const text = await res.text();
    let j: unknown;
    try { j = JSON.parse(text); } catch { throw new TelegramError(`${method}: HTTP ${res.status}, not JSON`, res.status); }
    if (!j || typeof j !== "object" || (j as { ok?: unknown }).ok !== true) {
      const d = (j as { description?: unknown })?.description;
      const ra = (j as { parameters?: { retry_after?: unknown } })?.parameters?.retry_after;
      throw new TelegramError(`${method}: HTTP ${res.status}${typeof d === "string" ? `: ${oneLine(d, 200)}` : ""}`, res.status, typeof ra === "number" && ra > 0 ? Math.min(ra, 3600) : undefined);
    }
    return (j as { result?: unknown }).result;
  }

  const sign = (a: Omit<ApprovalAnswer, "proof">) => createHmac("sha256", secret).update(canonicalAnswer(a)).digest("base64url");

  async function send(n: TelegramNotice): Promise<boolean> {
    const r = n.request;
    try {
      await tokens.prune?.(now());
      const yes = randomId(16);
      const no = randomId(16);
      // Decided before the buttons are made: anything cut short offers only Deny.
      const card = telegramCard(n, n.footer ? undefined : hint(r.id), cardScrub);
      const keyboard: Keyboard = card.truncated ? [[{ text: "Deny", callback_data: `d:${no}` }]] : [[{ text: "Approve", callback_data: `a:${yes}` }, { text: "Deny", callback_data: `d:${no}` }]];
      // A short wait: the agent's reply waits on this.
      const msg = await api("sendMessage", { chat_id: chatId, text: card.text, reply_markup: { inline_keyboard: keyboard }, link_preview_options: { is_disabled: true } }, { timeoutMs: 5000 }) as { message_id?: unknown; text?: unknown } | null;
      const messageId = msg && typeof msg.message_id === "number" ? msg.message_id : null;
      if (messageId === null) throw new Error("sendMessage: no message id in the answer");
      const createdAt = Number.isFinite(r.createdAt) ? r.createdAt : now();
      const common = { approvalId: r.id, callHash: r.callHash, chatId, messageId, canApprove: !card.truncated, expiresAt: Math.min(createdAt + ttl, now() + ttl), cardHash: cardHash(typeof msg!.text === "string" ? msg!.text : card.text, keyboard) };
      await tokens.put(no, { ...common, action: "deny", ...(card.truncated ? {} : { sibling: yes }) });
      if (!card.truncated) await tokens.put(yes, { ...common, action: "approve", sibling: no });
      if (notified.size >= 10_000) notified.clear();
      notified.add(r.id);
      return true;
    } catch (e) {
      log(`telegram: could not send the approval card for ${oneLine(r.id, 64)}: ${(e as Error)?.message ?? e}`);
      return false;
    }
  }

  function notify(n: TelegramNotice): Promise<boolean> {
    const r = n?.request;
    if (!r || typeof r.id !== "string" || typeof r.callHash !== "string") return Promise.resolve(false);
    if (notified.has(r.id)) return Promise.resolve(true);
    const inFlight = sending.get(r.id);
    if (inFlight) return inFlight;
    const p = send(n).finally(() => sending.delete(r.id));
    sending.set(r.id, p);
    return p;
  }

  /** Best effort: tell Telegram the press was handled, and take the buttons off the card (or say where to answer). */
  async function finish(queryId: string, text: string, messageId?: number, replaceText?: string) {
    await api("answerCallbackQuery", { callback_query_id: queryId, text: oneLine(text, 190) }).catch((e) => log(`telegram: answerCallbackQuery failed: ${(e as Error)?.message ?? e}`));
    if (messageId === undefined) return;
    if (replaceText) await api("editMessageText", { chat_id: chatId, message_id: messageId, text: replaceText, reply_markup: { inline_keyboard: [] } }).catch(() => {});
    else await api("editMessageReplyMarkup", { chat_id: chatId, message_id: messageId, reply_markup: { inline_keyboard: [] } }).catch(() => {});
  }

  async function handle(update: unknown): Promise<void> {
    // Everything from Telegram is untrusted: read only the fields we need, check their types.
    const q = (update as { callback_query?: unknown })?.callback_query as Record<string, any> | undefined;
    if (!q || typeof q !== "object") return;
    const queryId = typeof q.id === "string" ? q.id : null;
    const from = idText(q.from?.id);
    const chat = idText(q.message?.chat?.id);
    const messageId = typeof q.message?.message_id === "number" ? q.message.message_id : null;
    const data = typeof q.data === "string" ? q.data : null;
    if (!queryId || !from || !chat || messageId === null || !data) return;
    if (chat !== chatId || !users.has(from)) return;   // another chat or person: ignored, nothing consumed
    if (!TOKEN_RE.test(data)) return;   // not one of our buttons
    const nonce = data.slice(2);
    const peek = await tokens.get(nonce);
    if (!peek || peek.chatId !== chatId || peek.messageId !== messageId) { await finish(queryId, "This button no longer works."); return; }
    // The action comes from the token's own record; the prefix must agree with it.
    const approve = peek.action === "approve";
    if ((data[0] === "a") !== approve || (peek.action !== "approve" && peek.action !== "deny")) { await finish(queryId, "This button no longer works."); return; }
    // No hash, a different text, or different buttons (swapped labels): never act on it.
    const shown = normKeyboard(q.message?.reply_markup?.inline_keyboard);
    if (typeof peek.cardHash !== "string" || typeof q.message?.text !== "string" || !shown || !safeEqual(cardHash(q.message.text, shown), peek.cardHash)) {
      // Someone with the bot token edited the card after it was sent: never act on what it now says.
      log(`telegram: the card for approval ${oneLine(peek.approvalId, 64)} was changed after taintwall sent it; the press was ignored. Revoke the bot token in BotFather if you did not do this.`);
      await finish(queryId, "This card was changed after taintwall sent it. Nothing was done.");
      return;
    }
    if (approve && !peek.canApprove) { await finish(queryId, "This one must be approved in a terminal."); return; }
    const entry = await tokens.take(nonce);   // one press only, even if two arrive at once
    if (!entry) { await finish(queryId, "This button was already used."); return; }
    if (entry.sibling) await tokens.take(entry.sibling);   // the card's other button is used up too
    if (entry.expiresAt < now()) { await finish(queryId, "This request expired. Nothing was run.", messageId); return; }
    const a = { approvalId: entry.approvalId, callHash: entry.callHash, approve, approver: `telegram:${from}`, at: now() };
    let res: TelegramAnswerResult;
    try { res = await o.onAnswer({ ...a, proof: sign(a) }); } catch (e) {
      log(`telegram: recording the answer for ${oneLine(entry.approvalId, 64)} failed: ${(e as Error)?.message ?? e}`);
      res = false;
    }
    const ok = res === true || (typeof res === "object" && res !== null && res.ok === true);
    if (ok) { await finish(queryId, approve ? "Approved." : "Declined. It will not run.", messageId); return; }
    const err = typeof res === "object" && res !== null && typeof res.error === "string" ? ` ${res.error}` : "";
    // The button is used up: say on the card where it can still be answered.
    await finish(queryId, `Could not be used.${err} Nothing was run.`, messageId,
      `taintwall: your answer for approval ${oneLine(entry.approvalId, 64)} could not be recorded from Telegram. Nothing was run. If it is still waiting, answer it in a terminal: ${oneLine(hint(entry.approvalId), 300)}`);
  }

  async function pollOnce(signal?: AbortSignal): Promise<void> {
    try {
      const updates = await api("getUpdates", { offset, timeout: pollTimeout, allowed_updates: ["callback_query"] }, { ...(signal ? { signal } : {}), timeoutMs: (pollTimeout + 10) * 1000 });
      lastPollError = "";
      if (!Array.isArray(updates)) return;
      for (const up of updates) {
        const uid = (up as { update_id?: unknown })?.update_id;
        if (typeof uid === "number" && Number.isSafeInteger(uid) && uid >= offset) offset = uid + 1;
        try { await handle(up); } catch (e) { log(`telegram: could not handle a button press: ${(e as Error)?.message ?? e}`); }
      }
    } catch (e) {
      if (signal?.aborted) return;
      // The same failure again (no network, or another process polling the same bot) is logged once.
      const m = String((e as Error)?.message ?? e);
      if (m !== lastPollError) log(`telegram: polling failed: ${m}`);
      lastPollError = m;
      throw e;
    }
  }

  const sleep = (ms: number, signal: AbortSignal) => new Promise<void>((r) => {
    const t = setTimeout(r, ms); t.unref?.();
    signal.addEventListener("abort", () => { clearTimeout(t); r(); }, { once: true });
  });

  const approver: TelegramApprover = {
    name,
    verify(answer) {
      if (typeof answer.approver !== "string" || !/^telegram:-?\d{1,20}$/.test(answer.approver)) return false;
      if (!users.has(answer.approver.slice("telegram:".length))) return false;
      return safeEqual(sign(answer), answer.proof);
    },
    notify,
    pollOnce: (signal) => pollOnce(signal).catch(() => {}),
    start() {
      if (loop) return;
      stopper = new AbortController();
      const signal = stopper.signal;
      loop = (async () => {
        while (!signal.aborted) {
          // Another process holds the lease: it polls for everyone sharing the token store.
          let lead = true;
          if (o.pollLease) { try { lead = await o.pollLease.acquire(); } catch { lead = false; } }
          if (!lead) { await sleep(retryMs, signal); continue; }
          try { await pollOnce(signal); } catch (e) {
            const status = e instanceof TelegramError ? e.status : 0;
            if (status === 401 || status === 404) {
              // The token was revoked or is wrong: retrying can't help. Calls stay held; the terminal still works.
              log("telegram: the bot token was refused, so taintwall stopped reading button presses. Save a new token and restart; until then approve in a terminal.");
              break;
            }
            // 429: wait as long as Telegram says. 409: another process is polling this bot: wait longer, quietly.
            const wait = e instanceof TelegramError && e.retryAfterSec ? e.retryAfterSec * 1000 : status === 409 ? Math.max(retryMs, 30_000) : retryMs;
            await sleep(wait, signal);
          }
        }
        await Promise.resolve(o.pollLease?.release()).catch(() => {});
      })();
    },
    async stop() {
      stopper?.abort();
      await loop?.catch(() => {});
      loop = null;
      stopper = null;
    },
  };
  // Nothing on the object holds the token, so printing or serialising it can't leak it.
  return approver;
}
