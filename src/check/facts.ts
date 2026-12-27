// Reads a JS or TS file into a few plain facts: what it imports, what it calls, which object keys it sets and which
// classes it extends. Two readers give the same facts: the TypeScript compiler (when `typescript` can be loaded) and a
// small lexer plus regexes (always available). Both are heuristics: neither follows values across files or variables.
import { createRequire } from "node:module";
import { join } from "node:path";

export interface ImportFact { source: string; named: Array<{ imported: string; local: string }>; namespace?: string; default?: string }
export interface CallFact { name: string; object?: string; isNew: boolean; index: number }
export interface PropFact { key: string; index: number; stringValue?: string }
export interface ExtendsFact { name: string; object?: string; index: number }
export interface Facts { imports: ImportFact[]; calls: CallFact[]; props: PropFact[]; extends: ExtendsFact[]; text: string }

export type Engine = "typescript" | "regex";

// ---------------------------------------------------------------------------------------------------------------
// Regex reader
// ---------------------------------------------------------------------------------------------------------------

const REGEX_BEFORE = new Set("(,=:[!&|?{};+-*%<>~^".split(""));
const REGEX_KEYWORDS = new Set(["return", "typeof", "case", "do", "else", "in", "of", "new", "delete", "void", "throw", "instanceof", "yield", "await"]);

/** Two copies of the source, same length and same line breaks: `noComments` has comments blanked; `code` also has the
 *  inside of strings, templates and regex literals blanked (quotes kept), so a call written in a string is not seen. */
export function blank(src: string): { noComments: string; code: string } {
  const nc: string[] = new Array(src.length);
  const co: string[] = new Array(src.length);
  const n = src.length;
  let i = 0;
  let prevSig = "";
  let prevWord = "";
  let depth = 0;
  const tmplStack: number[] = [];
  const keep = (k: number) => { nc[k] = src[k]!; co[k] = src[k]!; };
  const hide = (k: number) => { const c = src[k]!; const s = c === "\n" || c === "\r" ? c : " "; nc[k] = s; co[k] = s; };
  const inner = (k: number) => { const c = src[k]!; nc[k] = c; co[k] = c === "\n" || c === "\r" ? c : " "; };

  // Scans a template body from i (just after "`" or after the "}" closing an expression). Returns true when it
  // stopped at "${" (code follows), false at the closing "`" or the end.
  const templateBody = (): boolean => {
    while (i < n) {
      const c = src[i];
      if (c === "\\") { inner(i); if (i + 1 < n) inner(i + 1); i += 2; continue; }
      if (c === "`") { keep(i); i++; prevSig = "`"; return false; }
      if (c === "$" && src[i + 1] === "{") { keep(i); keep(i + 1); i += 2; tmplStack.push(depth); depth++; prevSig = "{"; return true; }
      inner(i); i++;
    }
    return false;
  };

  while (i < n) {
    const c = src[i]!;
    const d = src[i + 1];
    if (c === "/" && d === "/") { while (i < n && src[i] !== "\n") { hide(i); i++; } continue; }
    if (c === "/" && d === "*") {
      hide(i); hide(i + 1); i += 2;
      while (i < n && !(src[i] === "*" && src[i + 1] === "/")) { hide(i); i++; }
      if (i < n) { hide(i); hide(i + 1); i += 2; }
      continue;
    }
    if (c === '"' || c === "'") {
      keep(i); i++;
      while (i < n && src[i] !== c && src[i] !== "\n") {
        if (src[i] === "\\" && i + 1 < n && src[i + 1] !== "\n") { inner(i); inner(i + 1); i += 2; continue; }
        inner(i); i++;
      }
      if (i < n && src[i] === c) { keep(i); i++; }
      prevSig = c; prevWord = "";
      continue;
    }
    if (c === "`") { keep(i); i++; templateBody(); prevWord = ""; continue; }
    if (c === "/" && (prevSig === "" || REGEX_BEFORE.has(prevSig) || REGEX_KEYWORDS.has(prevWord))) {
      keep(i); i++;
      let cls = false;
      while (i < n && src[i] !== "\n") {
        const r = src[i];
        if (r === "\\" && i + 1 < n) { inner(i); inner(i + 1); i += 2; continue; }
        if (r === "[") cls = true; else if (r === "]") cls = false;
        else if (r === "/" && !cls) break;
        inner(i); i++;
      }
      if (i < n && src[i] === "/") { keep(i); i++; }
      prevSig = "/"; prevWord = "";
      continue;
    }
    if (c === "{") { depth++; keep(i); i++; prevSig = c; prevWord = ""; continue; }
    if (c === "}") {
      depth--;
      keep(i); i++;
      if (tmplStack.length && depth === tmplStack[tmplStack.length - 1]) { tmplStack.pop(); templateBody(); }
      prevSig = "}"; prevWord = "";
      continue;
    }
    if (/[A-Za-z_$0-9]/.test(c)) {
      let j = i;
      while (j < n && /[\w$]/.test(src[j]!)) { keep(j); j++; }
      prevWord = src.slice(i, j);
      prevSig = "a";
      i = j;
      continue;
    }
    keep(i);
    if (!/\s/.test(c)) { prevSig = c; prevWord = ""; }
    i++;
  }
  return { noComments: nc.join(""), code: co.join("") };
}

const ID = "[A-Za-z_$][\\w$]*";
const CALL_KEYWORDS = new Set(["if", "for", "while", "switch", "catch", "function", "return", "typeof", "await", "import", "super", "this", "with", "yield", "void", "delete", "in", "of", "new", "async", "do", "else"]);

function parseNamed(list: string): Array<{ imported: string; local: string }> {
  const out: Array<{ imported: string; local: string }> = [];
  for (const raw of list.split(",")) {
    const part = raw.trim().replace(/^type\s+/, "");
    if (!part) continue;
    // import { a as b } / const { a: b } = require()
    const m = part.match(new RegExp(`^(${ID}|["'][^"']+["'])\\s*(?:as|:)\\s*(${ID})`));
    if (m) out.push({ imported: m[1]!.replace(/^["']|["']$/g, ""), local: m[2]! });
    else if (new RegExp(`^${ID}$`).test(part)) out.push({ imported: part, local: part });
  }
  return out;
}

function regexFacts(text: string): Facts {
  const { noComments, code } = blank(text);
  const imports: ImportFact[] = [];
  for (const m of noComments.matchAll(/\bimport\s+(?:type\s+)?([^;'"`]*?)\s*\bfrom\s*["']([^"']+)["']/g)) {
    const clause = m[1]!.trim();
    const fact: ImportFact = { source: m[2]!, named: [] };
    const braces = clause.match(/\{([^}]*)\}/);
    if (braces) fact.named = parseNamed(braces[1]!);
    const ns = clause.match(new RegExp(`\\*\\s*as\\s+(${ID})`));
    if (ns) fact.namespace = ns[1]!;
    const def = clause.match(new RegExp(`^(${ID})\\s*(?:,|$)`));
    if (def && def[1] !== "type") fact.default = def[1]!;
    imports.push(fact);
  }
  for (const m of noComments.matchAll(new RegExp(`\\b(?:const|let|var)\\s+(\\{[^}]*\\}|${ID})\\s*=\\s*(?:await\\s+)?(?:require|import)\\s*\\(\\s*["']([^"']+)["']\\s*\\)`, "g"))) {
    const target = m[1]!;
    const fact: ImportFact = { source: m[2]!, named: [] };
    if (target.startsWith("{")) fact.named = parseNamed(target.slice(1, -1));
    else fact.namespace = target;
    imports.push(fact);
  }

  const calls: CallFact[] = [];
  const callRe = new RegExp(`(\\bnew\\s+)?((?:${ID}\\s*(?:\\?\\.|\\.)\\s*)*)(${ID})\\s*(?:<[^<>()]*(?:<[^<>()]*>[^<>()]*)*>)?\\s*\\(`, "g");
  for (const m of code.matchAll(callRe)) {
    const name = m[3]!;
    if (CALL_KEYWORDS.has(name)) continue;
    const before = code.slice(Math.max(0, m.index - 12), m.index);
    if (/\bfunction\s*\*?\s*$/.test(before)) continue;
    const chain = m[2]!.replace(/\s+/g, "").replace(/\??\.$/, "");
    calls.push({ name, ...(chain ? { object: chain } : {}), isNew: !!m[1], index: m.index });
  }

  const props: PropFact[] = [];
  const propRe = new RegExp(`(?:^|[{,(\\s])((["']?)(${ID})\\2)\\s*:(?!:)[ \\t]*(?:(["'\`])([^"'\`\\n]*)\\4)?`, "g");
  for (const m of noComments.matchAll(propRe)) {
    const keyStart = m.index + m[0].indexOf(m[1]!);
    const quote = m[2]!;
    // Skip matches inside strings: there `code` is blank.
    if (quote ? code[keyStart] !== quote : code.slice(keyStart, keyStart + m[3]!.length) !== m[3]) continue;
    props.push({ key: m[3]!, index: keyStart, ...(m[4] !== undefined ? { stringValue: m[5]! } : {}) });
  }

  const ext: ExtendsFact[] = [];
  for (const m of code.matchAll(new RegExp(`\\bclass\\s+(?:${ID})?\\s*(?:<[^{]*?>)?\\s*extends\\s+((?:${ID}\\s*\\.\\s*)*)(${ID})`, "g"))) {
    const chain = m[1]!.replace(/\s+/g, "").replace(/\.$/, "");
    ext.push({ name: m[2]!, ...(chain ? { object: chain } : {}), index: m.index });
  }
  return { imports, calls, props, extends: ext, text };
}

// ---------------------------------------------------------------------------------------------------------------
// TypeScript reader
// ---------------------------------------------------------------------------------------------------------------

type TS = typeof import("typescript");

let cachedTs: { from: string; ts: TS | null } | undefined;

/** Loads `typescript` from the scanned project first, then from next to taintwall. Null when neither has it. */
export function loadTypeScript(projectRoot: string): TS | null {
  if (cachedTs && cachedTs.from === projectRoot) return cachedTs.ts;
  let ts: TS | null = null;
  for (const base of [join(projectRoot, "noop.js"), import.meta.url]) {
    try {
      const mod = createRequire(base)("typescript") as TS;
      if (mod && typeof mod.createSourceFile === "function") { ts = mod; break; }
    } catch { /* not installed there */ }
  }
  cachedTs = { from: projectRoot, ts };
  return ts;
}

function tsFacts(ts: TS, file: string, text: string): Facts {
  const lower = file.toLowerCase();
  const kind = lower.endsWith(".tsx") ? ts.ScriptKind.TSX : lower.endsWith(".jsx") ? ts.ScriptKind.JSX
    : /\.(m|c)?js$/.test(lower) ? ts.ScriptKind.JS : ts.ScriptKind.TS;
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true, kind);
  const imports: ImportFact[] = [];
  const calls: CallFact[] = [];
  const props: PropFact[] = [];
  const ext: ExtendsFact[] = [];

  const callee = (e: import("typescript").Expression): { name: string; object?: string } | undefined => {
    if (ts.isIdentifier(e)) return { name: e.text };
    if (ts.isPropertyAccessExpression(e)) return { name: e.name.text, object: e.expression.getText(sf).replace(/\s+/g, "") };
    return undefined;
  };
  const moduleOf = (e: import("typescript").Expression | undefined): string | undefined => {
    if (!e) return undefined;
    if (ts.isAwaitExpression(e)) e = e.expression;
    if (ts.isCallExpression(e) && e.arguments.length >= 1 && ts.isStringLiteralLike(e.arguments[0]!)
      && ((ts.isIdentifier(e.expression) && e.expression.text === "require") || e.expression.kind === ts.SyntaxKind.ImportKeyword)) {
      return (e.arguments[0] as import("typescript").StringLiteral).text;
    }
    return undefined;
  };

  const visit = (node: import("typescript").Node): void => {
    if (ts.isImportDeclaration(node) && ts.isStringLiteral(node.moduleSpecifier)) {
      const fact: ImportFact = { source: node.moduleSpecifier.text, named: [] };
      const cl = node.importClause;
      if (cl?.name) fact.default = cl.name.text;
      const nb = cl?.namedBindings;
      if (nb && ts.isNamespaceImport(nb)) fact.namespace = nb.name.text;
      if (nb && ts.isNamedImports(nb)) for (const el of nb.elements) fact.named.push({ imported: (el.propertyName ?? el.name).text, local: el.name.text });
      imports.push(fact);
    } else if (ts.isVariableDeclaration(node)) {
      const source = moduleOf(node.initializer);
      if (source) {
        const fact: ImportFact = { source, named: [] };
        if (ts.isIdentifier(node.name)) fact.namespace = node.name.text;
        else if (ts.isObjectBindingPattern(node.name)) {
          for (const el of node.name.elements) {
            if (!ts.isIdentifier(el.name)) continue;
            const imported = el.propertyName && (ts.isIdentifier(el.propertyName) || ts.isStringLiteral(el.propertyName)) ? el.propertyName.text : el.name.text;
            fact.named.push({ imported, local: el.name.text });
          }
        }
        imports.push(fact);
      }
    } else if (ts.isCallExpression(node) || ts.isNewExpression(node)) {
      const c = callee(node.expression);
      if (c) calls.push({ ...c, isNew: ts.isNewExpression(node), index: node.getStart(sf) });
    } else if (ts.isPropertyAssignment(node)) {
      const n = node.name;
      const key = ts.isIdentifier(n) || ts.isStringLiteral(n) || ts.isNoSubstitutionTemplateLiteral(n) ? n.text : undefined;
      if (key !== undefined) {
        const init = node.initializer;
        const stringValue = ts.isStringLiteral(init) || ts.isNoSubstitutionTemplateLiteral(init) ? init.text : undefined;
        props.push({ key, index: n.getStart(sf), ...(stringValue !== undefined ? { stringValue } : {}) });
      }
    } else if ((ts.isClassDeclaration(node) || ts.isClassExpression(node)) && node.heritageClauses) {
      for (const h of node.heritageClauses) {
        if (h.token !== ts.SyntaxKind.ExtendsKeyword) continue;
        for (const t of h.types) {
          const c = callee(t.expression);
          if (c) ext.push({ ...c, index: node.getStart(sf) });
        }
      }
    }
    ts.forEachChild(node, visit);
  };
  visit(sf);
  return { imports, calls, props, extends: ext, text };
}

export function readFacts(file: string, text: string, ts: TS | null): Facts {
  if (ts) {
    try { return tsFacts(ts, file, text); } catch { /* fall back to the regex reader */ }
  }
  return regexFacts(text);
}
