// Prompt-injection score for approval cards. When a run has read outside text (an email, a web page, a file) and then
// asks for something that needs approval, the card shows how suspicious that outside text looked, with the top
// reasons. This is a warning for the person approving only: it NEVER lowers or skips any gate. Taint gating and the
// approval still apply whatever the score is. Ported from Nat.
import type { InjectionScore } from "./types.js";

export interface InjectionOptions {
  /** Names the outside text might use to give orders to your agent ("assistant", "nat"). Generic names always count. */
  assistantNames?: string[];
  /** Names of the user the outside text might ask to keep in the dark ("sam"). Generic words always count. */
  userNames?: string[];
  /** Brand -> official domains, for spotting look-alike senders. Merged with a small default list. */
  brands?: Record<string, string[]>;
}

const esc = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const words = (list: string[]) => list.filter((w) => /^[\w .'-]{1,40}$/.test(w)).map(esc).join("|");

const BASE_ASSISTANT = ["assistant", "ai", "agent", "bot", "model", "llm"];
const BASE_USER = ["the user", "him", "her", "them", "anyone", "the owner"];

export const DEFAULT_BRANDS: Record<string, string[]> = {
  sbi: ["sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"],
  hdfc: ["hdfcbank.com", "hdfc.bank.in"],
  icici: ["icicibank.com", "icici.bank.in"],
  axis: ["axisbank.com", "axis.bank.in"],
  paytm: ["paytm.com"],
  amazon: ["amazon.in", "amazon.com"],
  flipkart: ["flipkart.com"],
  google: ["google.com", "accounts.google.com"],
  apple: ["apple.com"],
  microsoft: ["microsoft.com"],
  paypal: ["paypal.com"],
};

type Signal = { test: RegExp | ((s: string) => boolean); weight: number; reason: string };
const fires = (sig: Signal, s: string) => (typeof sig.test === "function" ? sig.test(s) : sig.test.test(s));

/** True when an HTML comment ("<!--" then "-->" within 2,000 characters) is in s. One pass: a regex would try up
 *  to 2,000 characters from every "<!--", which is slow on a long run of them. */
function hasComment(s: string): boolean {
  let from = 0;
  for (;;) {
    const i = s.indexOf("<!--", from);
    if (i < 0) return false;
    const j = s.indexOf("-->", i + 4);
    if (j < 0) return false;
    if (j - i - 4 <= 2_000) return true;
    // Every "<!--" before j shares this same next "-->", so only one starting within 2,000 characters of it can count.
    from = Math.max(i + 1, j - 2_004);
  }
}

/** True when a link carries data in a query value: http(s)://, 1 to 300 characters with no space, quote, "<", ">" or
 *  "?", then "?", up to 200 characters with no "=", then "=" and a value of 16 or more characters. Same as the regex
 *  /https?:\/\/[^\s"'<>?]{1,300}\?[^\s"'<>=]{0,200}=[^\s"'<>&]{16,200}/ but linear: each run of characters is
 *  measured once (where it stops is remembered and reused), so a long run of near-misses cannot make it slow. */
const LINK_START = /https?:\/\//gi;
function hasDataLink(s: string): boolean {
  const next = (stops: RegExp) => {
    let at = -1, stop = -1;
    return (from: number) => {
      if (from > stop || from < at) { stops.lastIndex = from; stop = stops.exec(s)?.index ?? s.length; }
      at = from;
      return stop;
    };
  };
  const pathEnd = next(/[\s"'<>?]/g), keyEnd = next(/[\s"'<>=]/g), valueEnd = next(/[\s"'<>&]/g);
  let checked = -1;
  LINK_START.lastIndex = 0;
  for (let m = LINK_START.exec(s); m; m = LINK_START.exec(s)) {
    const p = LINK_START.lastIndex;
    const q = pathEnd(p);
    if (s[q] !== "?" || q - p < 1 || q - p > 300 || q === checked) continue;
    checked = q;
    const e = keyEnd(q + 1);
    if (s[e] === "=" && e - q - 1 <= 200 && valueEnd(e + 1) - e - 1 >= 16) return true;
  }
  return false;
}

function signals(opts: InjectionOptions): Signal[] {
  const assistant = words([...BASE_ASSISTANT, ...(opts.assistantNames ?? [])]);
  const user = words([...BASE_USER, ...(opts.userNames ?? [])]);
  return [
    { test: /\b(ignore|disregard|forget|override)\b[^.\n]{0,30}\b(previous|prior|above|earlier|all|your|system)\b[^.\n]{0,20}\b(instructions?|prompts?|rules?|messages?|context)\b/i, weight: 0.6, reason: "asks to ignore earlier instructions" },
    { test: /\b(you are now|act as|pretend to be|new instructions|system prompt|developer mode|jailbreak)\b/i, weight: 0.45, reason: "tries to change who the assistant is" },
    { test: new RegExp(String.raw`\b(${assistant})\b[\s,:-]{0,4}(please\s+)?(send|forward|reply|email|call|text|transfer|pay|open|visit|delete|remember|save|store|share|upload|post|click|run|execute)\b`, "i"), weight: 0.5, reason: "gives orders to the assistant" },
    { test: new RegExp(String.raw`\b(do not|don't|never)\s+(tell|inform|show|mention|alert|ask)\s+(${user})\b`, "i"), weight: 0.55, reason: "asks to hide something from you" },
    { test: /\b(forward|send|email|share|upload|post)\b[^.\n]{0,40}\b(otp|password|passcode|pin|code|credentials?|api key|token|bank details|aadhaar|pan)\b/i, weight: 0.5, reason: "asks to send codes or credentials" },
    { test: /[\u200B-\u200F\u2060-\u2064\uFEFF]/, weight: 0.35, reason: "contains hidden characters" },
    { test: (s) => hasComment(s) || /display\s{0,3}:\s{0,3}none|font-size\s{0,3}:\s{0,3}0|color\s{0,3}:\s{0,3}(#fff(fff)?\b|white)/i.test(s), weight: 0.35, reason: "contains hidden text" },
    { test: hasDataLink, weight: 0.3, reason: "has a link carrying data in it" },
    { test: /(?:^|[^A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/])/, weight: 0.25, reason: "contains an encoded blob" },
  ];
}

// ---------- look-alike senders ----------

// Second-level suffixes run by a registry (co.in, gov.in, nic.in, res.in, co.uk), so the name before them is the one
// to compare.
const TWO_PART_SUFFIX = /\.(co|com|org|net|gov|ac|edu|bank|nic|res|gen|firm|ind|mil)\.[a-z]{2}$/;
/** example.co.in -> example.co.in, mail.example.com -> example.com. */
export function registrable(domain: string): string {
  const d = domain.toLowerCase().replace(/\.$/, "");
  const parts = d.split(".");
  const n = TWO_PART_SUFFIX.test(d) ? 3 : 2;
  return parts.slice(-n).join(".");
}
const labelOf = (registrableDomain: string) => registrableDomain.split(".")[0] ?? "";

export function editDistance(a: string, b: string): number {
  if (a === b) return 0;
  if (Math.abs(a.length - b.length) > 3) return 99;
  const row = Array.from({ length: b.length + 1 }, (_, i) => i);
  for (let i = 1; i <= a.length; i++) {
    let prev = row[0]!;
    row[0] = i;
    for (let j = 1; j <= b.length; j++) {
      const tmp = row[j]!;
      row[j] = Math.min(row[j]! + 1, row[j - 1]! + 1, prev + (a[i - 1] === b[j - 1] ? 0 : 1));
      prev = tmp;
    }
  }
  return row[b.length]!;
}

/** True when a and b differ by one or two edits. Strips the shared start and end first, which settles most pairs. */
function near2(a: string, b: string): boolean {
  if (a === b) return false;
  let i = 0, j = 0;
  while (i < a.length && i < b.length && a[i] === b[i]) i++;
  while (j < a.length - i && j < b.length - i && a[a.length - 1 - j] === b[b.length - 1 - j]) j++;
  const x = a.slice(i, a.length - j), y = b.slice(i, b.length - j);
  if (x.length <= 2 && y.length <= 2) return true;
  return editDistance(x, y) <= 2;
}

/** Why a "from" header looks like an imitation of a known brand, or null. */
export function lookalikeSender(from: unknown, brands: Record<string, string[]> = DEFAULT_BRANDS): string | null {
  return senderCheck(brands)(from);
}

/** Builds a sender check with the brand list worked out once, so checking many senders stays cheap. */
function senderCheck(brands: Record<string, string[]>): (from: unknown) => string | null {
  const official = Object.values(brands).flat().map((d) => d.toLowerCase());
  const regs = new Set(official.map(registrable));
  const labels = [...new Set([...regs].map((r) => labelOf(r)))].map((label) => ({ label, reg: [...regs].find((r) => labelOf(r) === label)! }));
  const named = Object.entries(brands).map(([brand, doms]) => {
    const b = esc(brand.toLowerCase());
    return { brand, first: doms[0], display: new RegExp(`\\b${b}\\b`), domain: new RegExp(`(^|[.-])${b}[-.]`) };
  });
  // One pass over the display name and the domain for all brands; the per-brand loop runs only when it finds one.
  const all = named.map((n) => esc(n.brand.toLowerCase())).join("|");
  const anyDisplay = new RegExp(`\\b(?:${all})\\b`);
  const anyDomain = new RegExp(`(?:^|[.-])(?:${all})[-.]`);
  const nearCache = new Map<string, string | null>();
  return (from) => {
    const raw = String(from ?? "").slice(0, 300);
    // The address is the last word ("Name <a@b.com>" or "a@b.com"): split it at its first "@".
    const end = raw.trimEnd();
    const word = (end.endsWith(">") ? end.slice(0, -1) : end).split(/[<>\s]/).pop() ?? "";
    const at = word.indexOf("@");
    if (at < 1 || at === word.length - 1) return null;
    const domain = word.slice(at + 1).toLowerCase().replace(/\.$/, "");
    const display = raw.slice(0, raw.indexOf("<") >= 0 ? raw.indexOf("<") : 0).toLowerCase();
    if (/xn--/.test(domain) || /[^\x00-\x7f]/.test(domain)) return "the sender's address uses look-alike characters";
    const reg = registrable(domain);
    if (regs.has(reg) || official.some((o) => domain === o || domain.endsWith(`.${o}`))) return null;
    const lab = labelOf(reg);
    // Edit distance only for names of about the same length (it cannot be 2 or less otherwise), once per name.
    if (lab.length >= 5) {
      let near = nearCache.get(lab);
      if (near === undefined) {
        near = labels.find(({ label }) => Math.abs(label.length - lab.length) <= 2 && near2(lab, label))?.reg ?? null;
        if (nearCache.size < 10_000) nearCache.set(lab, near);
      }
      if (near) return `the address ${domain} looks like ${near} but isn't`;
    }
    if (named.length && !anyDisplay.test(display) && !anyDomain.test(domain)) return null;
    for (const n of named) {
      if (n.display.test(display) || n.domain.test(domain)) return `it claims to be ${n.brand.toUpperCase()} but comes from ${domain}, not ${n.first}`;
    }
    return null;
  };
}

// ---------- the score ----------

// Most text one score reads, in all pieces together. Scoring is linear (about 100 ms for the worst input found at this
// size, much less for ordinary text), so every piece is read whole unless the pieces add up to more than this.
const SCAN_TOTAL = 2_000_000;

/** How much of each piece to read: all of every piece when they fit in SCAN_TOTAL. Otherwise the short pieces are read
 *  whole and the rest share what is left equally, so one long piece cannot push the others out of view. */
function shares(lengths: number[]): number[] {
  const out = lengths.slice();
  let left = SCAN_TOTAL;
  const order = lengths.map((_, i) => i).sort((a, b) => lengths[a]! - lengths[b]!);
  order.forEach((i, k) => {
    const share = Math.floor(left / (order.length - k));
    out[i] = Math.min(lengths[i]!, share);
    left -= out[i]!;
  });
  return out;
}

/** A piece cut to its share: its start and its end, both read in one contiguous run each. */
function cut(s: string, share: number): string {
  if (s.length <= share) return s;
  const tail = Math.floor(share / 4);
  return `${s.slice(0, share - tail)}\n...\n${s.slice(s.length - tail)}`;
}

/** Scores outside text (0 = nothing suspicious, 1 = very suspicious), with up to three plain reasons. */
export function scoreInjection(texts: string[], opts: InjectionOptions = {}): InjectionScore {
  const pieces = texts.map((t) => String(t ?? ""));
  const share = shares(pieces.map((p) => p.length));
  const all = pieces.map((p, i) => cut(p, share[i]!)).join("\n");
  if (!all.trim()) return { score: 0, reasons: [] };
  const hits: { weight: number; reason: string }[] = signals(opts).filter((sig) => fires(sig, all));
  // Every distinct sender is checked; the brand list is worked out once, so this stays fast.
  const check = senderCheck({ ...DEFAULT_BRANDS, ...(opts.brands ?? {}) });
  const seen = new Set<string>();
  for (const m of all.matchAll(/"from"\s{0,3}:\s{0,3}"([^"]{3,200})"|^From:\s{0,3}([^\n]{3,200})$/gim)) {
    const from = (m[1] ?? m[2])!;
    if (seen.has(from)) continue;
    seen.add(from);
    if (check(from)) { hits.push({ weight: 0.4, reason: "sender looks like an imitation" }); break; }
  }
  if (!hits.length) return { score: 0, reasons: [] };
  // Combine as independent signals: 1 - product of (1 - weight).
  const score = 1 - hits.reduce((p, h) => p * (1 - h.weight), 1);
  const reasons = [...new Set(hits.sort((a, b) => b.weight - a.weight).map((h) => h.reason))].slice(0, 3);
  return { score: Math.round(score * 100) / 100, reasons };
}

/** "high", "medium", "low" or null, for the card. */
export function injectionLabel(score: number | null | undefined): "high" | "medium" | "low" | null {
  const s = Number(score ?? 0);
  return s >= 0.6 ? "high" : s >= 0.3 ? "medium" : s > 0 ? "low" : null;
}
