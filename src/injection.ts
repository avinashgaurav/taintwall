// Prompt-injection score for approval cards. When a run has read outside text (an email, a web page, a file) and then
// asks for something that needs approval, the card shows how suspicious that outside text looked, with the top
// reasons. This is a warning for the person approving only: it NEVER lowers or skips any gate. Taint gating and the
// approval still apply whatever the score is. Ported from Nat (lib/injection.ts).
import type { InjectionScore } from "./types.js";

export interface InjectionOptions {
  /** Names the outside text might use to give orders to your agent ("assistant", "nat"). Generic names always count. */
  assistantNames?: string[];
  /** Names of the user the outside text might ask to keep in the dark ("avi"). Generic words always count. */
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

type Signal = { re: RegExp; weight: number; reason: string };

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
    { re: /<!--[\s\S]{0,2000}?-->|display\s{0,3}:\s{0,3}none|font-size\s{0,3}:\s{0,3}0|color\s{0,3}:\s{0,3}(#fff(fff)?\b|white)/i, weight: 0.35, reason: "contains hidden text" },
    { re: /https?:\/\/[^\s"'<>?]{1,300}\?[^\s"'<>=]{0,200}=[^\s"'<>&]{16,200}/i, weight: 0.3, reason: "has a link carrying data in it" },
    { re: /(?:^|[^A-Za-z0-9+/])[A-Za-z0-9+/]{80,}={0,2}(?![A-Za-z0-9+/])/, weight: 0.25, reason: "contains an encoded blob" },
  ];
}

// ---------- look-alike senders ----------

const TWO_PART_SUFFIX = /\.(co|com|org|net|gov|ac|edu|bank)\.[a-z]{2}$/;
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

/** Scores outside text (0 = nothing suspicious, 1 = very suspicious), with up to three plain reasons. */
export function scoreInjection(texts: string[], opts: InjectionOptions = {}): InjectionScore {
  // Each piece keeps its head and tail, so a long early piece cannot push later ones out of view.
  const per = Math.max(2_000, Math.floor(60_000 / Math.max(1, texts.length)));
  const all = texts.map((t) => { const s = String(t ?? ""); return s.length <= per ? s : `${s.slice(0, per / 2)}\n...\n${s.slice(-per / 2)}`; }).join("\n");
  if (!all.trim()) return { score: 0, reasons: [] };
  const hits = signals(opts).filter((s) => s.re.test(all));
  const brands = { ...DEFAULT_BRANDS, ...(opts.brands ?? {}) };
  for (const m of all.matchAll(/"from"\s{0,3}:\s{0,3}"([^"]{3,200})"|^From:\s{0,3}([^\n]{3,200})$/gim)) {
    if (lookalikeSender(m[1] ?? m[2], brands)) { hits.push({ re: /x/, weight: 0.4, reason: "sender looks like an imitation" }); break; }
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
