// Newline-delimited JSON-RPC, the MCP stdio transport: one JSON message per line, no embedded newlines.
import type { Readable } from "node:stream";

export type JsonRpcId = string | number | null;

export interface JsonRpcMessage {
  jsonrpc?: string;
  id?: JsonRpcId;
  method?: string;
  params?: any;
  result?: any;
  error?: { code: number; message: string; data?: unknown };
}

/** Longest line accepted. A longer line is dropped (and reported), so a runaway peer cannot use up all memory. */
export const MAX_LINE_BYTES = 64 * 1024 * 1024;
const HEAD_BYTES = 4096;

/** Calls `onLine` for every complete line on the stream, and for a last line with no newline when the stream ends.
 *  Works on bytes, so a character split across two chunks is never broken. A trailing "\r" is removed and empty lines
 *  are skipped. A line over `max` bytes is dropped; `onTooLong` gets its size and its first 4 KB (to find its id). */
export function readLines(stream: Readable, onLine: (line: string) => void, onTooLong: (bytes: number, head: string) => void = () => {}, max = MAX_LINE_BYTES): void {
  let parts: Buffer[] = [];
  let size = 0;
  let skipping = false;
  let head = "";
  const emit = (buf: Buffer) => {
    let line = buf.toString("utf8");
    if (line.endsWith("\r")) line = line.slice(0, -1);
    if (line.trim()) onLine(line);
  };
  const overflow = (n: number) => {
    head = Buffer.concat(parts).subarray(0, HEAD_BYTES).toString("utf8");
    onTooLong(n, head);
    parts = []; size = 0;
  };
  stream.on("data", (chunk: Buffer | string) => {
    let buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
    for (;;) {
      const nl = buf.indexOf(10);
      if (nl < 0) {
        if (!skipping) {
          if (size + buf.length > max) { parts.push(buf.subarray(0, HEAD_BYTES)); overflow(size + buf.length); skipping = true; }
          else if (buf.length) { parts.push(buf); size += buf.length; }
        }
        return;
      }
      const piece = buf.subarray(0, nl);
      buf = buf.subarray(nl + 1);
      if (skipping) { skipping = false; continue; }
      if (size + piece.length > max) { parts.push(piece.subarray(0, HEAD_BYTES)); overflow(size + piece.length); continue; }
      parts.push(piece);
      emit(parts.length === 1 ? parts[0]! : Buffer.concat(parts));
      parts = [];
      size = 0;
    }
  });
  stream.on("end", () => {
    if (!skipping && parts.length) emit(Buffer.concat(parts));
    parts = []; size = 0;
  });
}

/** Parses one line. Returns undefined when it is not JSON. */
export function parseLine(line: string): unknown {
  try { return JSON.parse(line); } catch { return undefined; }
}

/** The first object key that appears twice in the same object, or null. Parsers disagree on which copy wins
 *  ("method":"tools/call", "method":"ping"), so a message with one is refused, never passed on. `text` must be valid
 *  JSON (call it after JSON.parse succeeded). Linear time. */
export function duplicateKey(text: string): string | null {
  const stack: ({ keys: Set<string>; expectKey: boolean } | null)[] = [];
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 34) {
      let j = i + 1;
      while (j < text.length) { const d = text.charCodeAt(j); if (d === 92) { j += 2; continue; } if (d === 34) break; j++; }
      const top = stack[stack.length - 1];
      if (top && top.expectKey) {
        const raw = text.slice(i, j + 1);
        const key = raw.includes("\\") ? (JSON.parse(raw) as string) : raw.slice(1, -1);
        if (top.keys.has(key)) return key;
        top.keys.add(key);
        top.expectKey = false;
      }
      i = j;
    } else if (c === 123) stack.push({ keys: new Set(), expectKey: true });
    else if (c === 91) stack.push(null);
    else if (c === 125 || c === 93) stack.pop();
    else if (c === 44) { const top = stack[stack.length - 1]; if (top) top.expectKey = true; }
  }
  return null;
}

/** Folds a key the way a case-insensitive JSON decoder would (Go's encoding/json folds "ſ" to "s" and the Kelvin
 *  sign to "k" too). */
export const foldKey = (k: string) => k.toLowerCase().replace(/\u017f/g, "s").replace(/\u212a/g, "k");

/** A key that a case-insensitive decoder would read as one of `names`, but is not spelled exactly that way. */
export function caseVariantKey(o: Record<string, unknown>, names: readonly string[]): string | null {
  for (const k of Object.keys(o)) if (!names.includes(k) && names.includes(foldKey(k))) return k;
  return null;
}

export const isObject = (v: unknown): v is Record<string, any> => v !== null && typeof v === "object" && !Array.isArray(v);
/** A usable request id: a string or a finite number (never null, a boolean or an object). */
export const validId = (id: unknown): id is string | number => typeof id === "string" || (typeof id === "number" && Number.isFinite(id));
export const isRequest = (m: JsonRpcMessage) => typeof m.method === "string" && m.id !== undefined && m.id !== null;
export const isNotification = (m: JsonRpcMessage) => typeof m.method === "string" && (m.id === undefined || m.id === null);
export const isResponse = (m: JsonRpcMessage) => m.method === undefined && m.id !== undefined && ("result" in m || "error" in m);
/** A stable key for a request id (ids may be numbers or strings, and 1 is not "1"). */
export const idKey = (id: JsonRpcId | undefined) => JSON.stringify(id ?? null);

/** Finds the id near the start of a message that was too long to parse. */
export function idFromHead(head: string): JsonRpcId | undefined {
  const m = /"id"\s*:\s*("(?:[^"\\]|\\.){0,200}"|-?\d{1,20})/.exec(head);
  if (!m) return undefined;
  try { return JSON.parse(m[1]!) as JsonRpcId; } catch { return undefined; }
}

/** True when a number in the value is an integer too large to pass on exactly (JSON.parse has already rounded it). */
export function hasUnsafeInteger(v: unknown, depth = 0): boolean {
  if (typeof v === "number") return Number.isInteger(v) && !Number.isSafeInteger(v);
  if (v === null || typeof v !== "object" || depth > 200) return false;
  for (const x of Array.isArray(v) ? v : Object.values(v)) if (hasUnsafeInteger(x, depth + 1)) return true;
  return false;
}
