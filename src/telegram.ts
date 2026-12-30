// Approve from your phone: a Telegram bot sends each held call to one private chat, with Approve and Deny buttons.
// No webhook server and no new dependency: it talks to the Bot API with the global fetch and long polling.
//
// What it trusts: only presses of its own buttons, in the configured chat, by a configured user id. Message text is
// never read. Each button carries a random one-time token that is bound (in the token store, not in Telegram) to the
// approval id, the exact call hash and the message it was sent with. A press becomes a signed answer that goes through
// the normal exact-call path (decide, or the proxy's saved answer): the call hash must still match, the request must
// still be waiting, and the move out of "pending" happens once. Any error leaves the call held.
import { createHmac } from "node:crypto";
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
  expiresAt: number;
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
/** Characters that can hide or reorder text on screen. Shown as visible escapes. */
const UNSAFE = /(?!\n)[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2028\u2029]/gu;
const clean = (s: string, max: number) => {
  const t = String(s ?? "").replace(UNSAFE, (c) => `\\u{${c.codePointAt(0)!.toString(16)}}`);
  return t.length <= max ? t : `${t.slice(0, max)} [+${t.length - max} more characters]`;
};
const idText = (v: unknown): string | null => (typeof v === "number" && Number.isSafeInteger(v)) || (typeof v === "string" && /^-?\d{1,20}$/.test(v)) ? String(v) : null;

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
  const base = (o.apiBase ?? "https://api.telegram.org").replace(/\/+$/, "");
  const doFetch = o.fetch ?? globalThis.fetch;
  const now = o.now ?? Date.now;
  /** Every message we print has the token taken out, whatever produced it. */
  const hide = (s: string) => redactText(String(s).split(token).join("[telegram token]")).text;
  const log = (m: string) => { try { o.log?.(hide(m)); } catch { /* logging never breaks approvals */ } };
  const notified = new Set<string>();
  let offset = 0;
  let lastPollError = "";
  let loop: Promise<void> | null = null;
  let stopper: AbortController | null = null;

  async function api(method: string, body: Record<string, unknown>, signal?: AbortSignal, waitSec = 0): Promise<unknown> {
    const timeout = AbortSignal.timeout((waitSec + 15) * 1000);
    const res = await doFetch(`${base}/bot${token}/${method}`, {
      method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
      signal: signal ? AbortSignal.any([signal, timeout]) : timeout,
    });
    const text = await res.text();
    let j: unknown;
    try { j = JSON.parse(text); } catch { throw new Error(`${method}: HTTP ${res.status}, not JSON`); }
    if (!j || typeof j !== "object" || (j as { ok?: unknown }).ok !== true) {
      const d = (j as { description?: unknown })?.description;
      throw new Error(`${method}: HTTP ${res.status}${typeof d === "string" ? `: ${clean(d, 200)}` : ""}`);
    }
    return (j as { result?: unknown }).result;
  }

  const sign = (a: Omit<ApprovalAnswer, "proof">) => createHmac("sha256", secret).update(canonicalAnswer(a)).digest("base64url");

  function cardText(n: TelegramNotice): string {
    const r = n.request;
    const lines = [
      "taintwall: an agent wants to run a call that needs your approval.",
      "",
      `Tool: ${clean(r.tool, 128)}`,
      "Arguments:",
      ...(n.lines?.length ? n.lines.map((l) => `  ${clean(l, 1000)}`) : [clean(r.summary, 2000)]),
    ];
    if (n.reason) lines.push(`Why: ${clean(n.reason, 300)}`);
    if (r.injection && r.injection.score > 0) lines.push(`Warning: text this session read looks like a prompt injection (score ${r.injection.score.toFixed(2)}: ${clean(r.injection.reasons.join("; "), 200)})`);
    else if (r.injection) lines.push(`Injection score: ${r.injection.score.toFixed(2)}`);
    lines.push(`Approval id: ${clean(r.id, 64)}`, "");
    if (n.truncated) lines.push("Some arguments are cut short, so it cannot be approved here. See the whole call and approve it in a terminal, or deny it here.");
    else lines.push("Approve only if you asked for this. Each button works once.");
    if (n.footer) lines.push(clean(n.footer, 300));
    // Redacted again as a whole (the summary already is): secrets never reach Telegram.
    const text = redactText(lines.join("\n"), { keep: ["account", "upi", "ifsc"] }).text;
    return text.length <= MAX_MESSAGE ? text : `${text.slice(0, MAX_MESSAGE)}\n[cut short: see the whole call in a terminal]`;
  }

  async function notify(n: TelegramNotice): Promise<boolean> {
    const r = n.request;
    if (!r || typeof r.id !== "string" || typeof r.callHash !== "string") return false;
    if (notified.has(r.id)) return true;
    if (notified.size >= 10_000) notified.clear();
    notified.add(r.id);
    try {
      await tokens.prune?.(now());
      const nonce = randomId(16);
      const truncated = n.truncated === true;
      const text = cardText(n);
      const keyboard = truncated ? [[{ text: "Deny", callback_data: `d:${nonce}` }]] : [[{ text: "Approve", callback_data: `a:${nonce}` }, { text: "Deny", callback_data: `d:${nonce}` }]];
      const msg = await api("sendMessage", { chat_id: chatId, text, reply_markup: { inline_keyboard: keyboard }, link_preview_options: { is_disabled: true } }) as { message_id?: unknown } | null;
      const messageId = msg && typeof msg.message_id === "number" ? msg.message_id : null;
      if (messageId === null) throw new Error("sendMessage: no message id in the answer");
      const createdAt = Number.isFinite(r.createdAt) ? r.createdAt : now();
      await tokens.put(nonce, { approvalId: r.id, callHash: r.callHash, chatId, messageId, canApprove: !truncated, expiresAt: Math.min(createdAt + ttl, now() + ttl) });
      return true;
    } catch (e) {
      notified.delete(r.id);
      log(`telegram: could not send the approval card for ${clean(r.id, 64)}: ${(e as Error)?.message ?? e}`);
      return false;
    }
  }

  /** Best effort: tell Telegram the press was handled, and take the buttons off the card. */
  async function finish(queryId: string, text: string, messageId?: number) {
    await api("answerCallbackQuery", { callback_query_id: queryId, text: clean(text, 190) }).catch((e) => log(`telegram: answerCallbackQuery failed: ${(e as Error)?.message ?? e}`));
    if (messageId !== undefined) await api("editMessageReplyMarkup", { chat_id: chatId, message_id: messageId, reply_markup: { inline_keyboard: [] } }).catch(() => {});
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
    const approve = data[0] === "a";
    const nonce = data.slice(2);
    const peek = await tokens.get(nonce);
    if (!peek || peek.chatId !== chatId || peek.messageId !== messageId) { await finish(queryId, "This button no longer works."); return; }
    if (approve && !peek.canApprove) { await finish(queryId, "This one must be approved in a terminal."); return; }
    const entry = await tokens.take(nonce);   // one press only, even if two arrive at once
    if (!entry) { await finish(queryId, "This button was already used."); return; }
    if (entry.expiresAt < now()) { await finish(queryId, "This request expired. Nothing was run.", messageId); return; }
    const a = { approvalId: entry.approvalId, callHash: entry.callHash, approve, approver: `telegram:${from}`, at: now() };
    let res: TelegramAnswerResult;
    try { res = await o.onAnswer({ ...a, proof: sign(a) }); } catch (e) {
      log(`telegram: recording the answer for ${clean(entry.approvalId, 64)} failed: ${(e as Error)?.message ?? e}`);
      res = false;
    }
    const ok = res === true || (typeof res === "object" && res !== null && res.ok === true);
    const err = typeof res === "object" && res !== null && typeof res.error === "string" ? ` ${res.error}` : "";
    await finish(queryId, ok ? (approve ? "Approved." : "Declined. It will not run.") : `Could not be used.${err} Nothing was run.`, messageId);
  }

  async function pollOnce(signal?: AbortSignal): Promise<void> {
    try {
      const updates = await api("getUpdates", { offset, timeout: pollTimeout, allowed_updates: ["callback_query"] }, signal, pollTimeout);
      lastPollError = "";
      if (!Array.isArray(updates)) return;
      for (const u of updates) {
        const uid = (u as { update_id?: unknown })?.update_id;
        if (typeof uid === "number" && Number.isSafeInteger(uid) && uid >= offset) offset = uid + 1;
        try { await handle(u); } catch (e) { log(`telegram: could not handle a button press: ${(e as Error)?.message ?? e}`); }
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
          try { await pollOnce(signal); } catch {
            await new Promise<void>((r) => { const t = setTimeout(r, retryMs); t.unref?.(); signal.addEventListener("abort", () => { clearTimeout(t); r(); }, { once: true }); });
          }
        }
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
