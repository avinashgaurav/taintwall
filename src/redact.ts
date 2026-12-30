// India-first redaction. One-time codes, card numbers, Aadhaar and VID, PAN, UPI IDs, IFSC codes, bank account
// numbers and secrets (API keys, bearer tokens, private keys, `password: ...`) are replaced with typed tokens before
// text reaches a model. Phone numbers, order ids, PNRs and amounts stay.
//
// A single character class with an open-ended quantifier is still linear, so secret values are matched to their end
// (a 2,000 character token is hidden whole, not just its first part).
//
// Every pattern is linear-time on hostile input: no two adjacent quantifiers can match the same characters without a
// bound, and every string is capped before matching. test/redact.test.ts runs each one against 50,000 characters of
// adversarial filler. Ported from Nat.
//
// Numbers written in any Unicode decimal digits are caught too: Devanagari "२३४१" and every other Indic script, Ol
// Chiki, Meetei Mayek, Arabic-Indic, Thai, fullwidth, mathematical bold "𝟐𝟑𝟒𝟏" and the rest. The text is matched on
// a copy where each such digit is one ASCII digit, and the result is written back from the original: a hidden number
// becomes its placeholder, every other digit stays as it was written.

export type RedactionKind = "secret" | "otp" | "card" | "aadhaar" | "pan" | "ifsc" | "upi" | "account";
export type RedactionCounts = Partial<Record<RedactionKind, number>>;

/** Longest string redaction will scan; anything longer is cut (and marked) first. */
export const MAX_REDACT_LEN = 100_000;

// ---------- non-ASCII decimal digits ----------

// Unicode decimal digits (\p{Nd}) always come in runs of ten, 0 to 9, so a digit's value is its distance from the start
// of its run of consecutive digits, modulo ten (the mathematical digits are five runs back to back).
const OTHER_DIGIT = /(?![0-9])\p{Nd}/u;
const OTHER_DIGITS = /(?![0-9])\p{Nd}/gu;
const IS_DIGIT = /^\p{Nd}$/u;
const digitValues = new Map<number, string>();
function digitOf(c: string): string {
  const cp = c.codePointAt(0)!;
  let v = digitValues.get(cp);
  if (v === undefined) {
    let z = cp;
    while (cp - z < 70 && IS_DIGIT.test(String.fromCodePoint(z - 1))) z--;
    v = String((cp - z) % 10);
    digitValues.set(cp, v);
  }
  return v;
}

/** Each non-ASCII decimal digit as its ASCII digit. A digit outside the BMP (two UTF-16 units) becomes one unit. */
export function asciiDigits(text: string): string {
  return String(text ?? "").replace(OTHER_DIGITS, digitOf);
}

/** Text being redacted. `at` is null when the text had no non-ASCII digits (then nothing is tracked); otherwise it
 *  gives, for each UTF-16 unit of `s`, the index in `orig` it came from, or -1 for text redaction wrote. A digit read
 *  as ASCII points at the start of the digit in `orig`, which is written back whole. */
interface Tracked { s: string; at: Int32Array | null; orig: string }
type Sub = string | { text: string; at: Int32Array | null };

function track(text: string): Tracked {
  if (!OTHER_DIGIT.test(text)) return { s: text, at: null, orig: text };
  let s = "", last = 0;
  const at: number[] = [];
  for (const m of text.matchAll(OTHER_DIGITS)) {
    const i = m.index!;
    s += text.slice(last, i) + digitOf(m[0]);
    for (let k = last; k < i; k++) at.push(k);
    at.push(i);
    last = i + m[0].length;
  }
  s += text.slice(last);
  for (let k = last; k < text.length; k++) at.push(k);
  return { s, at: Int32Array.from(at), orig: text };
}

/** The finished text: every unit that came from the input is written as it was there (so a "२" stays "२"). */
function untrack(t: Tracked): string {
  if (!t.at) return t.s;
  let out = "";
  for (let i = 0; i < t.s.length; i++) {
    const j = t.at[i]!, c = t.s.charCodeAt(i);
    if (j < 0) out += t.s[i]!;
    else if (c >= 48 && c <= 57) out += String.fromCodePoint(t.orig.codePointAt(j)!);
    else out += t.orig[j]!;
  }
  return out;
}

/** `t.s.replace(re, fn)` that keeps `at` in step. A replacement is read as: the start it shares with the match, then
 *  new text, then the end it shares with the match. That fits every replacement here (`${word}${gap}[code hidden]`,
 *  `[code hidden]${gap}${word}`, a match given back unchanged). `fn` may also return the text with its own `at`
 *  (a kept account number put back). `fn` gets the offset of the match as its last argument (read as the
 *  second-to-last replace argument, which holds because no pattern here has named groups). A pass with no match
 *  returns `t` as it was. */
function sub(t: Tracked, re: RegExp, fn: (m: string, ...rest: any[]) => Sub): Tracked {
  if (!t.at) return { ...t, s: t.s.replace(re, (...a: any[]) => { const r = fn(...(a as [string]), a[a.length - 2]); return typeof r === "string" ? r : r.text; }) };
  const src = t.at;
  const at: number[] = [];
  let last = 0, hit = false;
  const s = t.s.replace(re, (...a: any[]) => {
    const m = a[0] as string, off = a[a.length - 2] as number;
    const r = fn(...(a as [string]), off);
    hit = true;
    for (let i = last; i < off; i++) at.push(src[i]!);
    if (typeof r === "string") {
      let p = 0;
      while (p < r.length && p < m.length && r[p] === m[p]) p++;
      let q = 0;
      while (q < r.length - p && q < m.length - p && r[r.length - 1 - q] === m[m.length - 1 - q]) q++;
      for (let i = 0; i < p; i++) at.push(src[off + i]!);
      for (let i = p; i < r.length - q; i++) at.push(-1);
      for (let i = m.length - q; i < m.length; i++) at.push(src[off + i]!);
      last = off + m.length;
      return r;
    }
    for (let i = 0; i < r.text.length; i++) at.push(r.at ? r.at[i]! : -1);
    last = off + m.length;
    return r.text;
  });
  if (!hit) return t;
  for (let i = last; i < t.s.length; i++) at.push(src[i]!);
  return { s, at: Int32Array.from(at), orig: t.orig };
}

// ---------- one-time codes ----------

const CODE_WORD = String.raw`(?:OTP|one[\s-]?time\s{1,3}pass(?:word|code)?|code|PIN|passcode|password|verification)`;
// A 4 to 8 character code: digits with optional single spaces or hyphens ("482 193"), or an alphanumeric token with
// at least one digit ("A4F9X2").
const CODE = String.raw`(?:\d(?:[ -]?\d){3,7}|(?=[A-Za-z0-9]{4,8}\b)(?=[A-Za-z]{0,8}\d)[A-Za-z0-9]{4,8})`;
const AFTER_WORD_SRC = String.raw`(${CODE_WORD})\b([^0-9A-Za-z]{0,6}(?:(?:is|was|:|-|of|for|to|share|use|enter|your|the|with|agent|delivery|order|parcel|login|log|sign|in|verify|account)[^0-9A-Za-z]{0,6}){0,6})(${CODE})(?![0-9A-Za-z])`;
const AFTER_WORD = new RegExp(String.raw`\b${AFTER_WORD_SRC}`, "gi");
// With no word break needed before the code word, for text that had NULs in it (see redactText).
const AFTER_WORD_LOOSE = new RegExp(AFTER_WORD_SRC, "gi");
const BEFORE_WORD = new RegExp(String.raw`(?<![0-9A-Za-z])(${CODE})([^0-9A-Za-z]{0,6}(?:(?:is|as|your|the|delivery|login)[^0-9A-Za-z]{0,6}){0,4})(${CODE_WORD})\b`, "gi");
// Hindi code words, "ओटीपी" (OTP), "कोड", "पिन", "पासवर्ड": "आपका ओटीपी ४८२१९३ है", "४८२१९३ आपका ओटीपी है". \b does not work next to Devanagari, so
// the word's edges are checked against the Devanagari block instead.
const HI_OTP = String.raw`(ओटीपी|ओटिपी|ओ\.टी\.पी\.?|कोड|पिन|पासवर्ड)`;
const HI_GAP = String.raw`[^0-9A-Za-z\u0900-\u097F]{0,6}`;
const HI_AFTER = new RegExp(String.raw`(?<![\u0900-\u097F])${HI_OTP}(?![\u0900-\u097F])(${HI_GAP}(?:(?:है|था|:|-|का|की|आपका|आपकी|कोड|नंबर|नम्बर)${HI_GAP}){0,4})(${CODE})(?![0-9A-Za-z])`, "g");
const HI_BEFORE = new RegExp(String.raw`(?<![0-9A-Za-z])(${CODE})(${HI_GAP}(?:(?:है|आपका|आपकी|का|की)${HI_GAP}){0,4})${HI_OTP}(?![\u0900-\u097F])`, "g");
const SHARE_BARE = /\b(share|tell|give)(\s{1,5}(?:the\s{1,5})?)(\d(?:[ -]?\d){3,7})(?![0-9A-Za-z])(\s{1,5}with\b)/gi;

// How one pass reads the text. "plain" is the normal reading. The two others are only for text that had NULs (see
// redactText): "space" also reads each NUL as a space, "loose" needs no word break before a key name or code word.
type Mode = "plain" | "space" | "loose";

/** The same pattern, with NUL accepted wherever a space or any whitespace is ("Bearer\0token", "2341\02341\02346").
 *  Rewrites the pattern source once: `\s` and " " also match NUL, inside and outside character classes. */
const spaced = new Map<RegExp, RegExp>();
function asSpace(re: RegExp): RegExp {
  let out = spaced.get(re);
  if (out) return out;
  let src = "", inClass = false;
  for (let i = 0; i < re.source.length; i++) {
    const c = re.source[i]!;
    if (c === "\\") {
      const e = re.source.slice(i, i + 2);
      src += e === "\\s" ? (inClass ? "\\s\\x00" : "[\\s\\x00]") : e;
      i++;
    } else if (c === " ") src += inClass ? " \\x00" : "[ \\x00]";
    else { if (c === "[" && !inClass) inClass = true; else if (c === "]" && inClass) inClass = false; src += c; }
  }
  out = new RegExp(src, re.flags);
  spaced.set(re, out);
  return out;
}
const pick = (re: RegExp, mode: Mode) => (mode === "space" ? asSpace(re) : re);

/** Removes a 4 to 8 character code near "OTP", "code", "PIN" or "password". */
export function stripCodes(text: string): string {
  return untrack(hideCodes(track(String(text ?? "")), "plain"));
}

function hideCodes(t: Tracked, mode: Mode): Tracked {
  t = sub(t, mode === "loose" ? AFTER_WORD_LOOSE : pick(AFTER_WORD, mode), (_m, w: string, gap: string) => `${w}${gap}[code hidden]`);
  t = sub(t, pick(BEFORE_WORD, mode), (_m, _c, gap: string, w: string) => `[code hidden]${gap}${w}`);
  t = sub(t, pick(SHARE_BARE, mode), (_m, v: string, sp: string, _c, tail: string) => `${v}${sp}[code hidden]${tail}`);
  t = sub(t, pick(HI_AFTER, mode), (_m, w: string, gap: string) => `${w}${gap}[code hidden]`);
  return sub(t, pick(HI_BEFORE, mode), (_m, _c, gap: string, w: string) => `[code hidden]${gap}${w}`);
}

// ---------- checksums ----------

/** Luhn check for card numbers. */
export function luhn(digits: string): boolean {
  let sum = 0, alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (n < 0 || n > 9) return false;
    if (alt) { n *= 2; if (n > 9) n -= 9; }
    sum += n; alt = !alt;
  }
  return digits.length > 0 && sum % 10 === 0;
}

const VD = [[0,1,2,3,4,5,6,7,8,9],[1,2,3,4,0,6,7,8,9,5],[2,3,4,0,1,7,8,9,5,6],[3,4,0,1,2,8,9,5,6,7],[4,0,1,2,3,9,5,6,7,8],
  [5,9,8,7,6,0,4,3,2,1],[6,5,9,8,7,1,0,4,3,2],[7,6,5,9,8,2,1,0,4,3],[8,7,6,5,9,3,2,1,0,4],[9,8,7,6,5,4,3,2,1,0]];
const VP = [[0,1,2,3,4,5,6,7,8,9],[1,5,7,6,2,8,3,0,9,4],[5,8,0,3,7,9,6,1,4,2],[8,9,1,6,0,4,3,5,2,7],[9,4,5,3,1,2,6,8,7,0],
  [4,2,8,6,5,7,3,9,0,1],[2,7,9,3,8,0,6,4,1,5],[7,0,4,6,9,1,3,2,5,8]];

/** Verhoeff check (Aadhaar and VID numbers carry one as their last digit). */
export function verhoeff(digits: string): boolean {
  let c = 0;
  const d = String(digits).split("").reverse();
  for (let i = 0; i < d.length; i++) {
    const n = d[i]!.charCodeAt(0) - 48;
    if (n < 0 || n > 9) return false;
    c = VD[c]![VP[i % 8]![n]!]!;
  }
  return d.length > 0 && c === 0;
}

// ---------- patterns ----------

// UPI handles of the main payment apps and banks. A handle outside this list is treated as an email address, and so is
// a known handle that continues as a domain: a "." and a letter (sam@hsbc.com, sam@ybl.co.in), or a "-" that runs on
// to a letter TLD (kyc@sbi-secure.com). Anything else after the handle (sam@ybl-SAMEER, sam@ybl.5) is not a domain, so
// the UPI id is hidden. Known limit: a UPI id run into a word after a dot (sam@ybl.Thanks) reads as an email and stays.
// The "-" check stops at 253 characters and at the next "@", so it stays linear.
const UPI_HANDLES = ["okaxis", "okhdfcbank", "oksbi", "okicici", "ybl", "ibl", "axl", "paytm", "upi", "apl", "yapl", "ptyes", "ptaxis",
  "pthdfc", "ptsbi", "ikwik", "freecharge", "kotak", "kmbl", "icici", "hdfcbank", "sbi", "axisbank", "axisb", "pnb", "boi", "barodampay",
  "unionbank", "cnrb", "idfcbank", "indus", "yesbank", "fbl", "federal", "rbl", "aubank", "jupiteraxis", "fam", "slice", "waaxis",
  "wahdfcbank", "wasbi", "waicici", "naviaxis", "abfspay", "postbank", "dbs", "hsbc", "sc", "citi", "idbi", "jio", "airtel", "mbk"];
const UPI = new RegExp(`(?<![A-Za-z0-9._-])[a-zA-Z0-9][a-zA-Z0-9._-]{1,63}@(?:${UPI_HANDLES.join("|")})\\b(?!@[a-zA-Z0-9])(?!\\.[a-zA-Z])(?!-[a-zA-Z0-9.-]{0,253}\\.[a-zA-Z]{2,63}(?![a-zA-Z0-9-]))`, "gi");
// PAN and IFSC, any case (transcribed speech is often lower case).
const PAN = /(?<![A-Za-z0-9])[A-Z]{3}[ABCFGHLJPTK][A-Z]\d{4}[A-Z](?![A-Za-z0-9])/gi;
const IFSC = /(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])/gi;
const PAN_ONE = /(?<![A-Za-z0-9])[A-Z]{3}[ABCFGHLJPTK][A-Z]\d{4}[A-Z](?![A-Za-z0-9])/i;
const IFSC_ONE = /(?<![A-Za-z0-9])[A-Z]{4}0[A-Z0-9]{6}(?![A-Za-z0-9])/i;

// Secrets that can sit in notes and documents.
// A NUL is read as a space here in every pass ("-----BEGIN\0PRIVATE KEY-----"), so a NUL in the header cannot hide a key.
const PEM_BEGIN = /-----BEGIN[ \x00][A-Z \x00]{0,40}PRIVATE[ \x00]KEY(?:[ \x00]BLOCK)?-----/g;
const PEM_END = /-----END[ \x00][A-Z \x00]{0,40}PRIVATE[ \x00]KEY(?:[ \x00]BLOCK)?-----/y;
const HAS_PEM = /PRIVATE[ \x00]KEY/;

/** Hides every private key from its BEGIN line to its END line, whatever is in between: plain, JSON-escaped ("\\n"),
 *  or the older encrypted form with Proc-Type and DEK-Info lines. A key with no END line is hidden to the end of the
 *  text. One pass, linear in the text length. */
function hidePrivateKeys(t: Tracked): { t: Tracked; count: number } {
  const s = t.s;
  if (!HAS_PEM.test(s)) return { t, count: 0 };
  let out = "", last = 0, count = 0;
  const map: number[] | null = t.at ? [] : null;
  PEM_BEGIN.lastIndex = 0;
  for (let m = PEM_BEGIN.exec(s); m; m = PEM_BEGIN.exec(s)) {
    out += s.slice(last, m.index) + "[PRIVATE KEY]";
    if (map) { for (let i = last; i < m.index; i++) map.push(t.at![i]!); for (let i = 0; i < 13; i++) map.push(-1); }
    count++;
    let at = s.indexOf("-----END", PEM_BEGIN.lastIndex);
    let stop = s.length;
    while (at >= 0) {
      PEM_END.lastIndex = at;
      const e = PEM_END.exec(s);
      if (e) { stop = at + e[0].length; break; }
      at = s.indexOf("-----END", at + 8);
    }
    last = stop;
    PEM_BEGIN.lastIndex = stop;
    if (stop === s.length) break;
  }
  if (map) for (let i = last; i < s.length; i++) map.push(t.at![i]!);
  return { t: { s: out + s.slice(last), at: map ? Int32Array.from(map) : null, orig: t.orig }, count };
}

// A value that is exactly one of our placeholders is left alone, so text redacted twice is not mangled
// ({"private_key":"[PRIVATE KEY]"} would otherwise become "[SECRET] KEY]"). Any other value is hidden: one that starts
// with "[" (token=[hunter2xyz]) and one with more after a placeholder (token=[SECRET]hunter2) alike.
const PLACEHOLDER = String.raw`\[(?:SECRET|PRIVATE KEY|code hidden|CARD|ACCOUNT|AADHAAR|VID|PAN|IFSC|UPI|REDACTED|truncated)\]`;
/** A secret value made of `chars`, at least `min` long, that is not just a placeholder. A placeholder followed only by
 *  JSON-escaped line ends ("[PRIVATE KEY]\\n" in a service-account key file) still counts as just a placeholder. */
const value = (chars: string, min: number) => String.raw`(?!${PLACEHOLDER}(?:\\[nrt])*(?!${chars}))(?:${PLACEHOLDER}${chars}+|${chars}{${min},})`;
const BEARER = new RegExp(String.raw`\b(authorization\s{0,3}[:=]\s{0,3})?bearer\s{1,3}${value("[A-Za-z0-9._~+/=-]", 16)}`, "gi");
// The key name may have a prefix ("AWS_SECRET_ACCESS_KEY=", "DB_PASSWORD:", "x-api-key:").
const ASSIGNED_SRC = String.raw`((?:[A-Za-z0-9]{1,40}[_-]){0,4}(?:pass(?:word|wd|phrase)?|pwd|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|api[_-]?key|access[_-]?key|private[_-]?key|auth[_-]?key)(?:[_-][A-Za-z0-9]{1,40}){0,3})(["']?\s{0,3}[:=]\s{0,3}["']?)${value(String.raw`[^\s"',;]`, 8)}`;
// A text with NULs in it is also read with no word break needed before the key name ("x\0password=..."); see
// redactText.
const ASSIGNED = new RegExp(String.raw`(?<![A-Za-z0-9])${ASSIGNED_SRC}`, "gi");
const ASSIGNED_LOOSE = new RegExp(ASSIGNED_SRC, "gi");
// camelCase names: secretAccessKey, apiToken, dbPassword, clientSecret.
const ASSIGNED_CAMEL = new RegExp(String.raw`(?<![A-Za-z0-9])([a-z][a-z0-9]{0,30}(?:Secret|Token|Password|Passwd|ApiKey|AccessKey|PrivateKey|AuthKey)[A-Za-z0-9]{0,30}|secret[A-Z][A-Za-z0-9]{0,40})(["']?\s{0,3}[:=]\s{0,3}["']?)${value(String.raw`[^\s"',;]`, 8)}`, "g");
const BASIC_AUTH = new RegExp(String.raw`\b(authorization\s{0,3}[:=]\s{0,3})basic\s{1,3}${value("[A-Za-z0-9+/=]", 8)}`, "gi");
// A password inside a web address: postgres://user:pass@host, https://u:p@site.
// The password may contain "@" (it runs to the "@" right before the host), never "/" (a real URL encodes it), so an
// "@" later in the path (http://host:8080/@scope/pkg) is left alone. A password already hidden is skipped only when the
// host follows it directly.
const URL_CREDS = /\b([a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@]{1,100}:)(?!\[SECRET\]@[^\s/@]+(?:[/?#\s"'<>]|$))[^\s/@]{1,200}(?:@[^\s/@]{1,200}){0,3}@(?=[^\s/@]+(?:[/?#\s"'<>]|$))/gi;
// JSON Web Tokens (three base64url parts, the first starting with {" ).
// Each part is bounded and a match cannot start after a "-", so a long run of near-misses stays linear.
const JWT = /(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{8,4000}\.[A-Za-z0-9_-]{8,4000}/g;
const KNOWN_KEYS = /\b(?:AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{35}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|sk_live_[A-Za-z0-9]{16,}|rk_live_[A-Za-z0-9]{16,}|glpat-[A-Za-z0-9_-]{20,})\b/g;

const once = (re: RegExp) => new RegExp(re.source, re.flags.replace("g", ""));
const SHAPES: [string, RegExp][] = [
  ["a private key", once(PEM_BEGIN)],
  ["an API key", once(KNOWN_KEYS)],
  ["a login token (JWT)", once(JWT)],
];
// scheme://user:PASS@host (a scheme of 2 to 21 characters) where PASS is a real value, not a variable (${DB_PASS}, $TOKEN), a placeholder (<password>, ****) or a
// stock word (pass, password, secret). An empty user (redis://:pw@host) counts.
const URL_PASSWORD = /\b[a-z][a-z0-9+.-]{1,20}:\/\/[^\s:/@]{0,100}:([^\s/@]{1,200})@[^\s/@]+/gi;
const NOT_A_PASSWORD = /^(\$|%24|<|\{\{|\*+$|x+$|\.\.\.$|(pass(word)?|secret|changeme|pw|pwd|token|example)$)/i;

/** The high-confidence secret shapes found in a text (private keys, well-known API key formats, JWTs, a password in a
 *  web address), by name, at most one entry each. `password=...` assignments are not counted: in code they are too
 *  often a variable name, not a value. The text is cut to MAX_REDACT_LEN first. */
export function secretShapes(input: string): string[] {
  const s = String(input ?? "").slice(0, MAX_REDACT_LEN);
  const out = SHAPES.filter(([, re]) => re.test(s)).map(([name]) => name);
  for (const m of s.matchAll(URL_PASSWORD)) if (!NOT_A_PASSWORD.test(m[1]!)) { out.push("a password in a web address"); break; }
  return out;
}

/** Hides private keys, bearer tokens, `password: ...` style assignments and well-known API key shapes. */
export function redactSecrets(input: string): { text: string; count: number } {
  const r = hideSecrets(track(String(input ?? "")), "plain");
  return { text: untrack(r.t), count: r.count };
}

function hideSecrets(input: Tracked, mode: Mode): { t: Tracked; count: number } {
  const pem = hidePrivateKeys(input);
  let n = pem.count;
  let t = pem.t;
  t = sub(t, pick(URL_CREDS, mode), (_m, pre: string) => { n++; return `${pre}[SECRET]@`; });
  t = sub(t, pick(JWT, mode), () => { n++; return "[SECRET]"; });
  t = sub(t, pick(BEARER, mode), (_m, pre?: string) => { n++; return `${pre ?? ""}Bearer [SECRET]`; });
  t = sub(t, mode === "loose" ? ASSIGNED_LOOSE : pick(ASSIGNED, mode), (_m, k: string, sep: string) => { n++; return `${k}${sep}[SECRET]`; });
  t = sub(t, pick(ASSIGNED_CAMEL, mode), (m, k: string, sep: string) => {
    // maxTokens=100000, tokenizerName=gpt-4: settings, not secrets.
    if (/(?:count|limit|max|min|type|name|size|tokens|izer\w*)$/i.test(k) || /^\d+$/.test(m.slice(k.length + sep.length))) return m;
    n++; return `${k}${sep}[SECRET]`;
  });
  t = sub(t, pick(BASIC_AUTH, mode), (_m, pre: string) => { n++; return `${pre}Basic [SECRET]`; });
  t = sub(t, pick(KNOWN_KEYS, mode), () => { n++; return "[SECRET]"; });
  return { t, count: n };
}

// Aadhaar: the 4-4-4 grouped form anywhere, or 12 digits run together only next to an Aadhaar or UID word. A plain
// 12 digit run (a phone number with 91, an order id) is left alone.
const AADHAAR_GROUPED = /(?<![\d])([2-9]\d{3})[ -](\d{4})[ -](\d{4})(?![\d])/g;
// The English words keep their ASCII-only edge check ("ग्राहकuid ..." still counts); "आधार" also needs Devanagari edges.
const AADHAAR_WORD = /((?<![A-Za-z])(?:aadhaa?r|uid)(?![A-Za-z])|(?<![A-Za-z\u0900-\u097F])आधार(?![A-Za-z\u0900-\u097F]))([^\n\d]{0,30})([2-9]\d{11})(?!\d)/gi;
// VID (Aadhaar's 16 digit virtual id), next to a VID word.
const VID = /(?<![A-Za-z])(vid|virtual\s{1,3}id)(?![A-Za-z])([^\n\d]{0,30})(\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4})(?!\d)/gi;
// Cards: grouped 4-4-4-4(-3) / 4-6-5, or any bare run of 13 to 19 digits (not glued to letters, so "OD1234..." order
// ids stay); both only when the Luhn check passes.
const CARD_GROUPED = /(?<!\d)(?:\d{4}[ -]\d{4}[ -]\d{4}[ -]\d{4}(?:[ -]\d{3})?|\d{4}[ -]\d{6}[ -]\d{5})(?!\d)/g;
const CARD_BARE = /(?<![A-Za-z0-9_])\d{13,19}(?![A-Za-z0-9_])/g;
// Account numbers: 9 to 18 digits after an account word, with a short, bounded gap ("A/c no.: ", "account_number=").
// "खाता संख्या" / "खाता नंबर" (account number in Hindi) count too. As with Aadhaar, only "खाता" needs Devanagari edges.
const ACCOUNT = /((?<![A-Za-z0-9])(?:a\/c|acct|account)|(?<![A-Za-z0-9\u0900-\u097F])खाता)((?:[\s_]{0,3}(?:no\.?|num(?:ber)?|#|संख्या|नंबर|नम्बर|क्रमांक|नं\.?|सं\.?))?[\s_]{0,3}[:.=-]?\s{0,3})(\d{9,18})(?!\d)/gi;

export function addCounts(into: RedactionCounts, more: RedactionCounts | undefined): RedactionCounts {
  for (const [k, v] of Object.entries(more ?? {})) into[k as RedactionKind] = (into[k as RedactionKind] ?? 0) + (v ?? 0);
  return into;
}

export interface RedactOptions {
  /** Kinds to leave visible. An approval card keeps "account", "upi" and "ifsc", so the person can see who gets paid. */
  keep?: RedactionKind[];
}

/** Redacts one string. Returns the cleaned text and how many of each kind were removed. */
export function redactText(input: string, opts: RedactOptions = {}): { text: string; counts: RedactionCounts } {
  const keep = new Set(opts.keep ?? []);
  const counts: RedactionCounts = {};
  let s = String(input ?? "");
  if (!s) return { text: s, counts };
  if (s.length > MAX_REDACT_LEN) s = `${s.slice(0, MAX_REDACT_LEN)} [truncated]`;
  let t = track(s);
  if (!s.includes("\u0000")) return { text: untrack(redactOnce(t, keep, counts, "plain")), counts };
  // NUL never belongs in text and none is left in the result. It could hide something as a word break
  // ("x\0password=...", where deleting it glues "xpassword") or inside a word ("pass\0word=..."), or both at once.
  // So the text is read three times, each pass working on the output of the one before:
  //   1. every NUL kept, read as a space (a word break, and the gap in "Bearer\0token" or "2341\02341\02346"),
  //   2. a NUL between two letters or two digits deleted, any other NUL kept as a break ("O\0TP\0482193"),
  //   3. every NUL deleted.
  // Passes 2 and 3 also need no word break before a key name or code word, so "x\0pass\0word=..." is caught too.
  // That can hide a little more than usual ("bypass=..."), only in text that had NULs.
  t = redactOnce(t, keep, counts, "space");
  t = redactOnce(sub(t, /(?<=[A-Za-z])\u0000+(?=[A-Za-z])|(?<=\d)\u0000+(?=\d)/g, () => ""), keep, counts, "loose");
  return { text: untrack(redactOnce(sub(t, /\u0000/g, () => ""), keep, counts, "loose")), counts };
}

function redactOnce(input: Tracked, keep: Set<RedactionKind>, counts: RedactionCounts, mode: Mode): Tracked {
  const bump = (k: RedactionKind) => { counts[k] = (counts[k] ?? 0) + 1; };
  // Secrets first, so their digits are never mistaken for anything else.
  const sec = hideSecrets(input, mode);
  let t = sec.t;
  if (sec.count) counts.secret = (counts.secret ?? 0) + sec.count;
  // One-time codes next (they may sit next to an account or card word).
  const before = (t.s.match(/\[code hidden\]/g) ?? []).length;
  t = hideCodes(t, mode);
  const otp = (t.s.match(/\[code hidden\]/g) ?? []).length - before;
  if (otp > 0) counts.otp = (counts.otp ?? 0) + otp;
  t = sub(t, pick(VID, mode), (m, w: string, gap: string, d: string) => { if (!verhoeff(d.replace(/\D/g, ""))) return m; bump("aadhaar"); return `${w}${gap}[VID]`; });
  // Account numbers before bare cards: an account number next to "A/c" can also pass the Luhn check.
  // A kept account number is set aside first, so the card rule below cannot hide it (it can pass the Luhn check too).
  // Its stand-in carries a tag the text does not contain, so text that already has a NUL cannot forge one.
  // The tag is picked once, before the replace, so the text is scanned for it only once.
  // With non-ASCII digits, where each kept character came from is set aside with it.
  const keptAccounts: { text: string; at: Int32Array | null }[] = [];
  let tag = "";
  if (keep.has("account")) do tag = `\u0000acct${Math.random().toString(36).slice(2, 10)}:`; while (t.s.includes(tag));
  const pre = t;
  t = sub(t, pick(ACCOUNT, mode), (m: string, w: string, gap: string, _d: string, off: number) => {
    if (keep.has("account")) { keptAccounts.push({ text: m, at: pre.at ? pre.at.slice(off, off + m.length) : null }); return `${tag}${keptAccounts.length - 1}\u0000`; }
    bump("account"); return `${w}${gap}[ACCOUNT]`;
  });
  t = sub(t, pick(CARD_GROUPED, mode), (m) => { if (!luhn(m.replace(/\D/g, ""))) return m; bump("card"); return "[CARD]"; });
  t = sub(t, pick(CARD_BARE, mode), (m) => { if (!luhn(m)) return m; bump("card"); return "[CARD]"; });
  t = sub(t, pick(AADHAAR_GROUPED, mode), (m, a: string, b: string, c: string) => { if (!verhoeff(`${a}${b}${c}`)) return m; bump("aadhaar"); return "[AADHAAR]"; });
  t = sub(t, pick(AADHAAR_WORD, mode), (m, w: string, gap: string, d: string) => { if (!verhoeff(d)) return m; bump("aadhaar"); return `${w}${gap}[AADHAAR]`; });
  t = sub(t, pick(PAN, mode), () => { bump("pan"); return "[PAN]"; });
  if (!keep.has("ifsc")) t = sub(t, pick(IFSC, mode), () => { bump("ifsc"); return "[IFSC]"; });
  if (!keep.has("upi")) t = sub(t, pick(UPI, mode), () => { bump("upi"); return "[UPI]"; });
  if (keptAccounts.length) t = sub(t, new RegExp(`${tag}(\\d+)\u0000`, "g"), (_m, i: string) => keptAccounts[Number(i)] ?? "");
  return t;
}

// A JSON key that names a sensitive field ("card_number", "accountNo", "upiId", "aadhaar"): its value is redacted
// whole when it carries digits or looks like the identifier, even with no keyword in the value itself.
const KEY_KIND: [RegExp, Exclude<RedactionKind, "secret" | "otp">][] = [
  [/\bpan\b/, "pan"],
  [/\b(card|cc|cvv|cvc)\b/, "card"],
  [/\b(account|acct|acc|a\/c|iban)\b/, "account"],
  [/\b(upi|vpa)\b/, "upi"],
  [/\b(aadhaar|aadhar|uid|vid)\b/, "aadhaar"],
  [/\bifsc\b/, "ifsc"],
];
type KeyKind = (typeof KEY_KIND)[number][1];

/** The redaction kind a JSON key implies, or null (camelCase and snake_case aware). */
export function keyKind(key: string): KeyKind | null {
  const words = String(key ?? "").slice(0, 64).replace(/([a-z])([A-Z])/g, "$1 $2").replace(/[_\-.]+/g, " ").toLowerCase();
  for (const [re, kind] of KEY_KIND) if (re.test(words)) return kind;
  return null;
}
const TOKEN: Record<KeyKind, string> = { card: "[CARD]", account: "[ACCOUNT]", upi: "[UPI]", aadhaar: "[AADHAAR]", pan: "[PAN]", ifsc: "[IFSC]" };

/** Most values a single redactDeep call visits. Past it the rest becomes "[truncated]". */
export const MAX_REDACT_NODES = 50_000;

type Walk = { counts: RedactionCounts; nodes: number; path: Set<object> };

/** Redacts every string inside a JSON-like value (a tool result), keeping its shape. Values under a sensitive key are
 *  redacted whole when they carry 3+ digits or match the identifier. Returns a copy; the input is not changed.
 *  Safe on any input: an object that contains itself becomes "[circular]", the walk stops 64 levels down
 *  ("[nested data removed]") and after 50,000 values ("[truncated]"), so a tangled result cannot hang the process. */
export function redactDeep<T>(v: T, counts: RedactionCounts = {}): T {
  return walk(v, { counts, nodes: 0, path: new Set() }, 0, null) as T;
}

function walk(v: unknown, st: Walk, depth: number, kindHint: KeyKind | null): unknown {
  if (++st.nodes > MAX_REDACT_NODES) return "[truncated]";
  if (depth > 64) return v !== null && typeof v === "object" ? "[nested data removed]" : typeof v === "string" ? redactText(v).text : v;
  const counts = st.counts;
  if (kindHint && (typeof v === "string" || typeof v === "number" || typeof v === "bigint")) {
    const s = asciiDigits(String(v));
    const looks = /\d{3}/.test(s.replace(/[\s-]/g, "")) || (kindHint === "upi" && /@/.test(s)) || (kindHint === "pan" && PAN_ONE.test(s)) || (kindHint === "ifsc" && IFSC_ONE.test(s));
    if (looks) { counts[kindHint] = (counts[kindHint] ?? 0) + 1; return TOKEN[kindHint]; }
  }
  if (typeof v === "string") { const r = redactText(v); addCounts(counts, r.counts); return r.text; }
  if (typeof v === "number" && Number.isFinite(v) && Math.abs(v) >= 1e12) {
    const s = String(Math.trunc(Math.abs(v)));
    if (s.length >= 13 && s.length <= 19 && luhn(s)) { counts.card = (counts.card ?? 0) + 1; return "[CARD]"; }
    return v;
  }
  if (v === null || typeof v !== "object" || v instanceof Date) return v;
  if (st.path.has(v)) return "[circular]";
  st.path.add(v);
  try {
    if (Array.isArray(v)) {
      const room = Math.max(0, MAX_REDACT_NODES - st.nodes);
      const out = v.slice(0, room).map((x) => walk(x, st, depth + 1, kindHint));
      if (v.length > room) out.push("[truncated]");
      return out;
    }
    const out: Record<string, unknown> = {};
    for (const [k, x] of Object.entries(v)) Object.defineProperty(out, k, { value: walk(x, st, depth + 1, keyKind(k)), enumerable: true, writable: true, configurable: true });
    return out;
  } finally {
    st.path.delete(v);
  }
}
