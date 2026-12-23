// What a person (or the model) is shown about a waiting call. Everything here is safe to print: control characters,
// terminal escapes and bidi tricks are removed, and every value is redacted the same way as the library's approval
// card (account numbers, UPI ids and IFSC codes stay visible, so the person can see who gets paid).
import { MAX_REDACT_LEN, redactText } from "../redact.js";
import { stableStringify } from "../util.js";

// Characters that can draw a fake line, move the cursor, reorder text, or hide text on screen: control characters,
// format characters (zero-width, bidi, soft hyphen, BOM, Unicode tags) and everything Unicode says to draw as
// nothing. They are shown as visible escapes, \u{...}, so a person can see that they are there.
const UNSAFE_ONE_LINE = /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2028\u2029]/gu;
const UNSAFE_MULTI_LINE = /(?!\n)[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2028\u2029]/gu;
const escape = (c: string) => `\\u{${c.codePointAt(0)!.toString(16)}}`;

/** True when the text holds a character that would be shown as an escape. */
export const hasHidden = (text: string) => /[\p{Cc}\p{Cf}\p{Default_Ignorable_Code_Point}\u2028\u2029]/u.test(String(text ?? ""));

/** One line of text, safe to print, cut to `max` characters with a visible marker. */
export function cleanForDisplay(text: string, max = 300): string {
  const s = String(text ?? "").replace(UNSAFE_ONE_LINE, escape);
  return s.length <= max ? s : `${s.slice(0, max)} [+${s.length - max} more characters]`;
}

/** Text that keeps its line breaks, safe to print. Nothing is cut. */
export function cleanMultiline(text: string): string {
  return String(text ?? "").replace(UNSAFE_MULTI_LINE, escape);
}

/** Redacts a long text in pieces cut at line ends, so nothing is cut off (redactText alone stops at 100,000). */
export function redactLong(s: string, keep: Parameters<typeof redactText>[1] = {}): string {
  if (s.length <= MAX_REDACT_LEN) return redactText(s, keep).text;
  const out: string[] = [];
  const piece = MAX_REDACT_LEN - 10_000;
  let i = 0;
  while (i < s.length) {
    let end = Math.min(s.length, i + piece);
    if (end < s.length) { const nl = s.lastIndexOf("\n", end); if (nl > i + piece / 2) end = nl + 1; }
    out.push(redactText(s.slice(i, end), keep).text);
    i = end;
  }
  return out.join("");
}

const CARD_KEEP = { keep: ["account", "upi", "ifsc"] as ("account" | "upi" | "ifsc")[] };
const json = (v: unknown) => { try { return stableStringify(v); } catch { return String(v); } };

/** Most arguments shown on a card. Past it the card ends with "and N more" and counts as cut short. */
export const MAX_CARD_ARGS = 20;

/** A short view of a call's arguments: one line per argument, each with its own share of the space, so a long
 *  argument can never push another one off the card. At most MAX_CARD_ARGS arguments are shown; `first` names the ones
 *  to show before the rest (web addresses and paths). `truncated` says whether anything was cut, or held a character
 *  that had to be shown as an escape: then the person must see the full call (`taintwall-mcp show <id>`) before
 *  approving, and the proxy never asks in the client. */
export function argsCard(args: unknown, total = 1000, first: string[] = []): { lines: string[]; truncated: boolean } {
  let entries: [string, unknown][] = args !== null && typeof args === "object" && !Array.isArray(args)
    ? Object.keys(args as object).sort().map((k) => [k, (args as Record<string, unknown>)[k]])
    : [["(arguments)", args]];
  if (!entries.length) return { lines: ["(no arguments)"], truncated: false };
  entries = [...entries.filter(([k]) => first.includes(k)), ...entries.filter(([k]) => !first.includes(k))];
  let truncated = false;
  const hidden = entries.length - MAX_CARD_ARGS;
  if (hidden > 0) { entries = entries.slice(0, MAX_CARD_ARGS); truncated = true; }
  const per = Math.max(40, Math.floor(total / entries.length));
  const lines = entries.map(([k, v]) => {
    const raw = redactText(json(v), CARD_KEEP).text;
    if (hasHidden(k) || hasHidden(raw) || k.length > 64) truncated = true;
    const name = cleanForDisplay(k, 64);
    const value = cleanForDisplay(raw, Number.MAX_SAFE_INTEGER);
    if (value.length > per) truncated = true;
    return `${name}: ${value.length > per ? `${value.slice(0, per)} [+${value.length - per} more characters]` : value}`;
  });
  if (hidden > 0) lines.push(`... and ${hidden} more argument${hidden === 1 ? "" : "s"} not shown`);
  return { lines, truncated };
}

/** The full arguments, pretty-printed with keys sorted, redacted the same way as the card, safe to print. */
export function fullArgs(args: unknown): string {
  let pretty: string;
  try { pretty = JSON.stringify(JSON.parse(stableStringify(args)), null, 2); } catch { pretty = String(args); }
  return cleanMultiline(redactLong(pretty, CARD_KEEP));
}
