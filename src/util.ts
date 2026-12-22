import { createHash, createHmac, randomBytes, timingSafeEqual } from "node:crypto";

/** JSON with object keys sorted, so two equal objects always give the same text (and the same hash). */
/** Refuses values that JSON would change silently (NaN, Infinity, Map, Set, class instances), so two different calls
 *  can never hash the same. A "__proto__" key is kept as a plain key. */
export function stableStringify(value: unknown): string {
  const seen = new WeakSet<object>();
  const walk = (v: unknown): unknown => {
    if (v === undefined || typeof v === "function" || typeof v === "symbol") return null;
    if (typeof v === "bigint") throw new Error("taintwall: arguments contain a BigInt; send it as a string");
    if (typeof v === "number" && !Number.isFinite(v)) throw new Error("taintwall: arguments contain NaN or Infinity");
    if (v === null || typeof v !== "object") return v;
    if (seen.has(v)) throw new Error("taintwall: arguments contain a cycle");
    seen.add(v);
    let out: unknown;
    if (Array.isArray(v)) out = v.map(walk);
    else if (v instanceof Date) out = v.toISOString();
    else {
      const proto = Object.getPrototypeOf(v);
      if (proto !== Object.prototype && proto !== null) throw new Error("taintwall: arguments must be plain JSON values");
      const o: Record<string, unknown> = Object.create(null);
      for (const k of Object.keys(v).sort()) {
        const x = (v as Record<string, unknown>)[k];
        if (x !== undefined && typeof x !== "function" && typeof x !== "symbol") Object.defineProperty(o, k, { value: walk(x), enumerable: true, writable: true, configurable: true });
      }
      out = o;
    }
    seen.delete(v);
    return out;
  };
  return JSON.stringify(walk(value));
}

export const randomId = (bytes = 12) => randomBytes(bytes).toString("base64url");

export const sha256Hex = (s: string | Buffer) => createHash("sha256").update(s).digest("hex");

/** Hash of the exact tool and arguments. Keyed (HMAC) when a key is given, so a copy of the store reveals nothing. */
export function callHash(tool: string, args: unknown, key?: string | Buffer): string {
  const text = `${tool}\n${stableStringify(args)}`;
  return key ? createHmac("sha256", key).update(`taintwall-call:${text}`).digest("base64url") : createHash("sha256").update(text).digest("base64url");
}

export function safeEqual(a: string, b: string): boolean {
  const x = Buffer.from(a), y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

/** The first and last part of a long text, so an instruction hidden at the end is still seen. */
export function headTail(text: string, max = 20_000): string {
  return text.length <= max ? text : `${text.slice(0, max / 2)}\n...\n${text.slice(-max / 2)}`;
}

export const toText = (v: unknown): string => {
  if (typeof v === "string") return v;
  try { return JSON.stringify(v) ?? ""; } catch { return String(v); }
};

/** Thrown when a tool runs past its time limit. The tool may or may not have finished its work. */
export class ToolTimeoutError extends Error {
  readonly timedOut = true;
  constructor(readonly ms: number) {
    super(`timed out after ${Math.round(ms / 1000)} seconds; it may or may not have finished, so check before trying again`);
  }
}

/** Runs fn with a signal that aborts when `parent` aborts or after `ms`, and stops waiting at that point. The work
 *  itself keeps going unless fn listens to the signal. */
export async function withTimeout<T>(ms: number, parent: AbortSignal | undefined, fn: (signal: AbortSignal) => Promise<T> | T): Promise<T> {
  const ctrl = new AbortController();
  const onParent = () => ctrl.abort(parent!.reason);
  if (parent?.aborted) ctrl.abort(parent.reason); else parent?.addEventListener("abort", onParent, { once: true });
  let timer: ReturnType<typeof setTimeout> | undefined;
  const stop = new Promise<never>((_, reject) => {
    if (Number.isFinite(ms) && ms > 0) timer = setTimeout(() => { const e = new ToolTimeoutError(ms); ctrl.abort(e); reject(e); }, ms);
    ctrl.signal.addEventListener("abort", () => reject(ctrl.signal.reason instanceof Error ? ctrl.signal.reason : new Error("stopped")), { once: true });
  });
  stop.catch(() => {});
  try {
    return await Promise.race([Promise.resolve().then(() => fn(ctrl.signal)), stop]);
  } finally {
    if (timer) clearTimeout(timer);
    parent?.removeEventListener("abort", onParent);
  }
}

export const MINUTE = 60_000;
export const HOUR = 60 * MINUTE;
export const DAY = 24 * HOUR;
