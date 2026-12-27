// Finds AI tool definitions in JS and TS files, for each framework taintwall has an adapter for, and whether the
// matching taintwall adapter is used. Heuristic: it looks at names and imports, not at how values flow.
import type { CallFact, Facts, ImportFact } from "./facts.js";

export interface Rule {
  id: string;
  label: string;
  sources: (s: string) => boolean;
  /** Imported names whose call (or `new`) makes a tool, or a client whose tools reach the model. */
  defs?: string[];
  /** Method names that make a tool on any object (`ai.defineTool(...)`), when the framework is imported. */
  methods?: string[];
  /** Object keys that mark a tool definition. `value` must match the key's string value; `near` must appear close by. */
  props?: Array<{ key: string; value?: string; near?: RegExp }>;
  /** Imported base classes: a class that extends one is a tool. */
  bases?: string[];
  /** Imported names whose call makes a hosted tool, which runs on the provider's side and cannot be guarded. */
  hosted?: string[];
  wrappers: string[];
  fix: string;
}

const is = (...names: string[]) => (s: string) => names.includes(s);
const startsWith = (...prefixes: string[]) => (s: string) => prefixes.some((p) => s === p || s.startsWith(`${p}/`));

export const RULES: Rule[] = [
  {
    id: "vercel-ai", label: "Vercel AI SDK",
    sources: (s) => s === "ai" || startsWith("@ai-sdk/mcp")(s),
    defs: ["tool", "dynamicTool", "experimental_createMCPClient", "createMCPClient"],
    wrappers: ["guardVercelTools"],
    fix: "pass the tools through guardVercelTools(guard, run, tools) from taintwall/adapters/vercel-ai",
  },
  {
    id: "claude", label: "Claude (Anthropic SDK)",
    sources: startsWith("@anthropic-ai/sdk"),
    defs: ["betaZodTool"],
    props: [{ key: "input_schema" }],
    wrappers: ["guardClaudeTools", "claudeToolResult"],
    fix: "use guardClaudeTools(guard, run, tools) for the Tool Runner, or claudeToolResult(...) in your own loop (taintwall/adapters/claude)",
  },
  {
    id: "gemini", label: "Gemini",
    sources: is("@google/genai", "@google/generative-ai"),
    defs: ["mcpToTool"],
    props: [{ key: "functionDeclarations" }],
    wrappers: ["geminiFunctionResponses", "geminiFunctionResponse"],
    fix: "run each function call through geminiFunctionResponses(guard, run, calls, handlers) from taintwall/adapters/gemini",
  },
  {
    id: "openai", label: "OpenAI API",
    sources: startsWith("openai"),
    defs: ["zodFunction", "zodResponsesFunction"],
    props: [{ key: "type", value: "function", near: /\bparameters\s*:/ }],
    wrappers: ["openaiFunctionCallOutputs", "openaiFunctionCallOutput", "openaiChatToolMessages", "openaiChatToolMessage"],
    fix: "run tool calls through openaiFunctionCallOutputs(...) (Responses) or openaiChatToolMessages(...) (Chat Completions) from taintwall/adapters/openai",
  },
  {
    id: "openai-agents", label: "OpenAI Agents SDK",
    sources: is("@openai/agents", "@openai/agents-core", "@openai/agents-openai"),
    defs: ["tool", "MCPServerStdio", "MCPServerStreamableHttp", "MCPServerSSE"],
    hosted: ["webSearchTool", "fileSearchTool", "codeInterpreterTool", "hostedMcpTool", "imageGenerationTool"],
    wrappers: ["guardAgent", "guardAgentsTools"],
    fix: "wrap the agent with guardAgent(guard, run, agent) from taintwall/adapters/openai",
  },
  {
    id: "langchain", label: "LangChain.js",
    sources: (s) => startsWith("@langchain/core", "langchain", "@langchain/mcp-adapters", "@langchain/community")(s),
    defs: ["tool", "DynamicStructuredTool", "DynamicTool", "MultiServerMCPClient"],
    bases: ["StructuredTool", "Tool"],
    wrappers: ["guardLangChainTools", "guardLangChainTool"],
    fix: "pass the tools through guardLangChainTools(guard, run, tools) from taintwall/adapters/langchain",
  },
  {
    id: "genkit", label: "Firebase Genkit",
    sources: (s) => startsWith("genkit", "@genkit-ai/core", "@genkit-ai/ai", "@genkit-ai/firebase")(s),
    defs: ["defineTool", "tool"],
    methods: ["defineTool", "dynamicTool"],
    wrappers: ["guardGenkitTools", "guardGenkitTool", "genkitGuard"],
    fix: "use guardGenkitTools(guard, run, tools) and genkitGuard(guard, run) in generate's use (taintwall/adapters/genkit)",
  },
  {
    id: "adk", label: "Google ADK",
    sources: startsWith("@google/adk"),
    defs: ["FunctionTool", "LongRunningFunctionTool", "AuthenticatedFunctionTool", "McpToolset", "MCPToolset"],
    wrappers: ["adkGuard"],
    fix: "add await adkGuard(guard, run) to the runner's plugins (taintwall/adapters/adk)",
  },
  {
    id: "strands", label: "Strands Agents",
    sources: startsWith("@strands-agents/sdk"),
    defs: ["tool", "FunctionTool", "ZodTool", "McpClient"],
    wrappers: ["strandsGuard"],
    fix: "add strandsGuard(guard, run) to the agent's plugins (taintwall/adapters/strands)",
  },
];

const GENKIT_TOOL_WRAPPERS = ["guardGenkitTools", "guardGenkitTool"];

/** `name`: how to show the tool. `binding`: the variable, key or class that holds it, used to trace it. */
export interface ToolDef { rule: Rule; index: number; what: string; name?: string; binding?: string; hosted: boolean }

interface Scope { locals: Map<string, string>; namespaces: Set<string> }

function scopeFor(imports: ImportFact[], match: (s: string) => boolean): Scope | undefined {
  const locals = new Map<string, string>();
  const namespaces = new Set<string>();
  let any = false;
  for (const im of imports) {
    if (!match(im.source)) continue;
    any = true;
    for (const n of im.named) locals.set(n.local, n.imported);
    if (im.namespace) namespaces.add(im.namespace);
    if (im.default) namespaces.add(im.default);
  }
  return any ? { locals, namespaces } : undefined;
}

/** The imported name a call refers to, when it comes from the scope. */
function resolved(c: { name: string; object?: string }, sc: Scope): string | undefined {
  if (!c.object) return sc.locals.get(c.name);
  if (sc.namespaces.has(c.object)) return c.name;
  return undefined;
}

const isTaintwall = (s: string) => s === "taintwall" || s.startsWith("taintwall/");

const ALL_WRAPPERS = new Set(RULES.flatMap((r) => r.wrappers));

export interface WrapperCall { name: string; argsStart: number; argsEnd: number }

/** Adapter calls in this file. Only names that come from an import of `taintwall` or `taintwall/...` count (named,
 *  renamed, or through a namespace like `tw.guardVercelTools`). A local function that happens to have the same name,
 *  or one from another package, does not. */
export function wrapperCalls(facts: Facts): WrapperCall[] {
  const tw = scopeFor(facts.imports, isTaintwall);
  if (!tw) return [];
  const out: WrapperCall[] = [];
  for (const c of facts.calls) {
    const r = resolved(c, tw);
    if (r && ALL_WRAPPERS.has(r)) out.push({ name: r, argsStart: c.argsStart, argsEnd: c.argsEnd });
  }
  return out;
}

const IDENT = /[A-Za-z_$][\w$]*/g;

/** The span of `const <id> = <here>` in blanked code, up to a `;`, `,` or line break outside brackets. */
function initializerOf(code: string, id: string): { start: number; end: number } | undefined {
  const re = new RegExp(`\\b(?:const|let|var)\\s+${id.replace(/\$/g, "\\$")}\\b\\s*(?::[^=;]+)?=(?!=)`);
  const m = re.exec(code);
  if (!m) return undefined;
  const start = m.index + m[0].length;
  let depth = 0;
  let k = start;
  for (; k < code.length && k < start + 200_000; k++) {
    const c = code[k];
    if (c === "(" || c === "[" || c === "{") depth++;
    else if (c === ")" || c === "]" || c === "}") { if (depth === 0) break; depth--; }
    else if (depth === 0 && (c === ";" || c === "," || c === "\n") && code.slice(start, k).trim()) break;
  }
  return { start, end: k };
}

/** True when the tool is passed into one of the adapter calls: written inside its arguments, or named there directly
 *  or through a variable that holds it (`const tools = [sendEmail]`, up to three steps). */
export function tracedInto(def: ToolDef, calls: WrapperCall[], code: string, wrappers: string[]): boolean {
  for (const w of calls) {
    if (!wrappers.includes(w.name)) continue;
    const spans = [{ start: w.argsStart, end: w.argsEnd }];
    const seen = new Set<string>();
    for (let step = 0; step < 4 && spans.length; step++) {
      const next: typeof spans = [];
      for (const sp of spans) {
        if (def.index >= sp.start && def.index < sp.end) return true;
        for (const m of code.slice(sp.start, sp.end).matchAll(IDENT)) {
          const id = m[0];
          if (def.binding && id === def.binding) return true;
          if (seen.has(id)) continue;
          seen.add(id);
          const init = initializerOf(code, id);
          if (init) next.push(init);
        }
      }
      spans.splice(0, spans.length, ...next);
    }
  }
  return false;
}

function bindingAt(text: string, index: number): string | undefined {
  const lineStart = text.lastIndexOf("\n", index - 1) + 1;
  const before = text.slice(lineStart, index);
  const v = before.match(/(?:\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*(?::[^=]+)?=\s*(?:await\s+)?|(?:^|[{,\s])["']?([A-Za-z_$][\w$-]*)["']?\s*:\s*)$/);
  return v ? v[1] ?? v[2] : undefined;
}

function nameNear(text: string, index: number, forward: boolean): string | undefined {
  const b = bindingAt(text, index);
  if (b) return b;
  const window = forward ? text.slice(index, index + 400) : text.slice(Math.max(0, index - 300), index);
  const all = [...window.matchAll(/\bname\s*:\s*["'`]([^"'`\n]{1,80})["'`]/g)];
  const pick = forward ? all[0] : all[all.length - 1];
  return pick?.[1];
}

function callLabel(c: CallFact, imported: string): string {
  return `${c.isNew ? "new " : ""}${imported}(...)`;
}

export function findToolDefs(facts: Facts): ToolDef[] {
  const out: ToolDef[] = [];
  const text = facts.text;
  for (const rule of RULES) {
    const sc = scopeFor(facts.imports, rule.sources);
    if (!sc) continue;
    for (const c of facts.calls) {
      const imported = resolved(c, sc);
      if (imported && rule.hosted?.includes(imported)) {
        out.push({ rule, index: c.index, what: callLabel(c, imported), hosted: true });
        continue;
      }
      let hit = imported && rule.defs?.includes(imported) ? imported : undefined;
      // A method like ai.defineTool(...) on an object made from the framework (genkit({...})).
      if (!hit && c.object && rule.methods?.includes(c.name) && !sc.namespaces.has(c.object)) hit = c.name;
      if (!hit) continue;
      const name = nameNear(text, c.index, true);
      const binding = bindingAt(text, c.index);
      out.push({ rule, index: c.index, what: callLabel(c, hit), ...(name ? { name } : {}), ...(binding ? { binding } : {}), hosted: false });
    }
    for (const p of rule.props ?? []) {
      for (const f of facts.props) {
        if (f.key !== p.key) continue;
        if (p.value !== undefined && f.stringValue !== p.value) continue;
        // `near` is looked for after the key, in the same object as far as a cheap read can tell: up to 500
        // characters, cut at the next key of the same kind. So tool_choice: { type: "function" } does not count.
        if (p.near) {
          let after = text.slice(f.index + p.key.length, f.index + 500);
          const next = after.search(new RegExp(`\\b${p.key}\\s*:`));
          if (next >= 0) after = after.slice(0, next);
          if (!p.near.test(after)) continue;
        }
        const name = p.key === "functionDeclarations" ? undefined : nameNear(text, f.index, p.key === "type");
        const what = p.value !== undefined ? `{ ${p.key}: "${p.value}" }` : `${p.key}`;
        out.push({ rule, index: f.index, what, ...(name && name !== p.key ? { name } : {}), hosted: false });
      }
    }
    for (const e of facts.extends) {
      const imported = resolved(e, sc);
      if (!imported || !rule.bases?.includes(imported)) continue;
      const m = text.slice(e.index, e.index + 200).match(/class\s+([A-Za-z_$][\w$]*)/);
      out.push({ rule, index: e.index, what: `class extends ${imported}`, ...(m ? { name: m[1]!, binding: m[1]! } : {}), hosted: false });
    }
  }
  out.sort((a, b) => a.index - b.index);
  return out;
}

export function genkitToolWrapped(wrappers: Set<string>): boolean {
  return GENKIT_TOOL_WRAPPERS.some((w) => wrappers.has(w));
}
