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

/** Calls `onLine` for every complete line on the stream. Works on bytes, so a character split across two chunks is
 *  never broken. A trailing "\r" is removed and empty lines are skipped. */
export function readLines(stream: Readable, onLine: (line: string) => void, onTooLong: (bytes: number) => void = () => {}, max = MAX_LINE_BYTES): void {
  let parts: Buffer[] = [];
  let size = 0;
  let skipping = false;
  const emit = (buf: Buffer) => {
    let line = buf.toString("utf8");
    if (line.endsWith("\r")) line = line.slice(0, -1);
    if (line.trim()) onLine(line);
  };
  stream.on("data", (chunk: Buffer | string) => {
    let buf = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
    for (;;) {
      const nl = buf.indexOf(10);
      if (nl < 0) {
        if (!skipping) {
          size += buf.length;
          if (size > max) { onTooLong(size); skipping = true; parts = []; size = 0; }
          else if (buf.length) parts.push(buf);
        }
        return;
      }
      const head = buf.subarray(0, nl);
      buf = buf.subarray(nl + 1);
      if (skipping) { skipping = false; continue; }
      if (size + head.length > max) { onTooLong(size + head.length); parts = []; size = 0; continue; }
      parts.push(head);
      emit(parts.length === 1 ? parts[0]! : Buffer.concat(parts));
      parts = [];
      size = 0;
    }
  });
}

/** Parses one line. Returns undefined when it is not JSON. */
export function parseLine(line: string): unknown {
  try { return JSON.parse(line); } catch { return undefined; }
}

export const isObject = (v: unknown): v is Record<string, any> => v !== null && typeof v === "object" && !Array.isArray(v);
export const isRequest = (m: JsonRpcMessage) => typeof m.method === "string" && m.id !== undefined && m.id !== null;
export const isNotification = (m: JsonRpcMessage) => typeof m.method === "string" && (m.id === undefined || m.id === null);
export const isResponse = (m: JsonRpcMessage) => m.method === undefined && m.id !== undefined && ("result" in m || "error" in m);
/** A stable key for a request id (ids may be numbers or strings, and 1 is not "1"). */
export const idKey = (id: JsonRpcId | undefined) => JSON.stringify(id ?? null);
