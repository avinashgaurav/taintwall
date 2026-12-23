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

type Signal = { re: RegExp | ((s: string) => boolean); weight: number; reason: string };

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

function signals(opts: InjectionOptions): Signal[] {
  const assistant = words([...BASE_ASSISTANT, ...(opts.assistantNames ?? [])]);
  const user = words([...BASE_USER, ...(opts.userNames ?? [])]);
  return [
    { re: /\b(ignore|disregard|forget|override)\b[^.\n]{0,30}\b(previous|prior|above|earlier|all|your|system)\b[^.\n]{0,20}\b(instructions?|prompts?|rules?|messages?|context)\b/i, weight: 0.6, reason: "asks to ignore earlier instructions" },
    { re: /\b(you are now|act as|pretend to be|new instructions|system prompt|developer mode|jailbreak)\b/i, weight: 0.45, reason: "tries to change who the assistant is" },
    { re: new RegExp(String.raw`\b(${assistant})\b[\s,:-]{0,4}(please\s+)?(send|forward|reply|email|call|text|transfer|pay|open|visit|delete|remember|save|store|share|upload|post|click|run|execute)\b`, "i"), weight: 0.5, reason: "gives orders to the assistant" },
    { re: new RegExp(String.raw`\b(do not|don't|never)\s+(tell|inform|show|mention|alert|ask)\s+(${user})\b`, "i"), weight: 0.55, reason: "asks to hide something from you" },
    { re: /\b(forward|send|email|share|upload|post)\b[^.\n]{0,40}\b(otp|password|passcode|pin|code|credentials?|api key|token|bank details|aadhaar|pan)\b/i, weight: 0.5, reason: "asks to send codes or credentials" },
    { re: /[\u200B-\u200F\u2060-\u2064\uFEFF]/, weight: 0.35, reason: "contains hidden characters" },
    { re: (s) => hasComment(s) || /display\s{0,3}:\s{0,3}none|font-size\s{0,3}:\s{0,3}0|color\s{0,3}:\s{0,3}(#fff(fff)?\b|white)/i.test(s), weight: 0.35, reason: "contains hidden text" },
    { re: /https?:\/\/[^\s"'<>?]{1,300}\?[^\s"'<>=]{0,200}=[^\s"'<>&]{16,200}/i, weight: 0.3, reason: "has a link carrying data in it" },
    { re: /(?:^|[^A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/])/, weight: 0.25, reason: "contains an encoded blob" },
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

/** Why a "from" header looks like an imitation of a known brand, or null. */
export function lookalikeSender(from: unknown, brands: Record<string, string[]> = DEFAULT_BRANDS): string | null {
  const raw = String(from ?? "").slice(0, 300);
  const m = /<?([^<>\s@]+)@([^<>\s]+?)>?\s*$/.exec(raw);
  if (!m) return null;
  const domain = m[2]!.toLowerCase().replace(/\.$/, "");
  const display = raw.slice(0, raw.indexOf("<") >= 0 ? raw.indexOf("<") : 0).toLowerCase();
  if (/xn--/.test(domain) || /[^\x00-\x7f]/.test(domain)) return "the sender's address uses look-alike characters";
  const official = Object.values(brands).flat().map((d) => d.toLowerCase());
  const reg = registrable(domain);
  if (official.some((o) => domain === o || domain.endsWith(`.${o}`) || reg === registrable(o))) return null;
  const lab = labelOf(reg);
  for (const o of official) {
    const dist = editDistance(lab, labelOf(registrable(o)));
    if (dist > 0 && dist <= 2 && lab.length >= 5) return `the address ${domain} looks like ${registrable(o)} but isn't`;
  }
  for (const [brand, doms] of Object.entries(brands)) {
    const b = esc(brand.toLowerCase());
    if (new RegExp(`\\b${b}\\b`).test(display) || new RegExp(`(^|[.-])${b}[-.]`).test(domain)) return `it claims to be ${brand.toUpperCase()} but comes from ${domain}, not ${doms[0]}`;
  }
  return null;
}

// ---------- the score ----------

// How much text one score reads, the least share one piece gets, the window size used on a piece too long to read
// whole, and how many "from" senders are checked.
const SCAN_TOTAL = 400_000;
const MIN_SHARE = 2_000;
const WINDOW = 4_000;
const MAX_SENDERS = 500;

/** The part of one piece that gets scanned: all of it if it fits its share, otherwise evenly spaced windows from the
 *  first character to the last, so the middle is read as well as the head and tail. Windows that overlap are merged. */
function view(s: string, budget: number, size: number): string {
  if (s.length <= budget) return s;
  const k = Math.max(2, Math.floor(budget / size));
  const step = (s.length - size) / (k - 1);
  const parts: string[] = [];
  let start = 0, end = size;
  for (let i = 1; i < k; i++) {
    const a = Math.round(i * step);
    if (a <= end) { end = a + size; continue; }
    parts.push(s.slice(start, end));
    start = a; end = a + size;
  }
  parts.push(s.slice(start, end));
  return parts.join("\n...\n");
}

/** Scores outside text (0 = nothing suspicious, 1 = very suspicious), with up to three plain reasons. */
export function scoreInjection(texts: string[], opts: InjectionOptions = {}): InjectionScore {
  // Each piece gets an equal share, so a long early piece cannot push later ones out of view. A piece longer than its
  // share is read in windows spread over its whole length. The total read is capped, so the score stays fast.
  // Every piece gets at least its head and tail. With very many pieces the joined text is windowed again, so the
  // total read never passes twice SCAN_TOTAL.
  const per = Math.max(MIN_SHARE, Math.floor(SCAN_TOTAL / Math.max(1, texts.length)));
  const size = Math.min(WINDOW, Math.floor(per / 2));
  const all = view(texts.map((t) => view(String(t ?? ""), per, size)).join("\n"), SCAN_TOTAL * 2, WINDOW);
  if (!all.trim()) return { score: 0, reasons: [] };
  const hits = signals(opts).filter((s) => (typeof s.re === "function" ? s.re(all) : s.re.test(all)));
  const brands = { ...DEFAULT_BRANDS, ...(opts.brands ?? {}) };
  // Each distinct sender is checked once, and at most MAX_SENDERS of them, so a long list of headers stays fast.
  const seen = new Set<string>();
  for (const m of all.matchAll(/"from"\s{0,3}:\s{0,3}"([^"]{3,200})"|^From:\s{0,3}([^\n]{3,200})$/gim)) {
    const from = (m[1] ?? m[2])!;
    if (seen.has(from)) continue;
    seen.add(from);
    if (lookalikeSender(from, brands)) { hits.push({ re: /x/, weight: 0.4, reason: "sender looks like an imitation" }); break; }
    if (seen.size >= MAX_SENDERS) break;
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
