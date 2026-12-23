// What a person (or the model) is shown about a waiting call. Everything here is safe to print: control characters,
// terminal escapes and bidi tricks are removed, and every value is redacted the same way as the library's approval
// card (account numbers, UPI ids and IFSC codes stay visible, so the person can see who gets paid).
import { MAX_REDACT_LEN, redactText } from "../redact.js";
import { stableStringify } from "../util.js";

// Characters that can draw a fake line, move the cursor, or reorder text on screen.
// eslint-disable-next-line no-control-regex
const UNSAFE_ONE_LINE = /[\u0000-\u001f\u007f-\u009f\u2028\u2029\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g;
// eslint-disable-next-line no-control-regex
const UNSAFE_MULTI_LINE = /[\u0000-\u0009\u000b-\u001f\u007f-\u009f\u2028\u2029\u200b-\u200f\u202a-\u202e\u2066-\u2069]/g;

/** One line of text, safe to print, cut to `max` characters with a visible marker. */
export function cleanForDisplay(text: string, max = 300): string {
  const s = String(text ?? "").replace(UNSAFE_ONE_LINE, " ");
  return s.length <= max ? s : `${s.slice(0, max)} [+${s.length - max} more characters]`;
}

/** Text that keeps its line breaks, safe to print. Nothing is cut. */
export function cleanMultiline(text: string): string {
  return String(text ?? "").replace(UNSAFE_MULTI_LINE, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, "0")}`);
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

/** A short view of a call's arguments: one line per argument, each with its own share of the space, so a long
 *  argument can never push another one off the card. Every argument name is always shown. `truncated` says whether
 *  anything was cut: then the person must see the full call (`taintwall-mcp show <id>`) before approving. */
export function argsCard(args: unknown, total = 1000): { lines: string[]; truncated: boolean } {
  const entries: [string, unknown][] = args !== null && typeof args === "object" && !Array.isArray(args)
    ? Object.keys(args as object).sort().map((k) => [k, (args as Record<string, unknown>)[k]])
    : [["(arguments)", args]];
  if (!entries.length) return { lines: ["(no arguments)"], truncated: false };
  const per = Math.max(40, Math.floor(total / entries.length));
  let truncated = false;
  const lines = entries.map(([k, v]) => {
    const name = cleanForDisplay(k, 64);
    if (name !== k.replace(UNSAFE_ONE_LINE, " ")) truncated = true;
    const value = cleanForDisplay(redactText(json(v), CARD_KEEP).text, Number.MAX_SAFE_INTEGER);
    if (value.length > per) truncated = true;
    return `${name}: ${value.length > per ? `${value.slice(0, per)} [+${value.length - per} more characters]` : value}`;
  });
  return { lines, truncated };
}

/** The full arguments, pretty-printed with keys sorted, redacted the same way as the card, safe to print. */
export function fullArgs(args: unknown): string {
  let pretty: string;
  try { pretty = JSON.stringify(JSON.parse(stableStringify(args)), null, 2); } catch { pretty = String(args); }
  return cleanMultiline(redactLong(pretty, CARD_KEEP));
}
