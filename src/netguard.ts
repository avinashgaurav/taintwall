// Safe fetch: fetch public web pages without letting anyone reach private networks (your cloud metadata service,
// localhost, the office LAN). Every address a name resolves to is checked, the connection is pinned to the checked
// address (no second DNS lookup to rebind), every redirect hop is checked again, and the body is capped. Ported from Nat.
import { isIP } from "node:net";
import { lookup as dnsLookup } from "node:dns";
import { Agent, fetch as ufetch } from "undici";
import { isPrivateIp } from "./ipranges.js";

export { isPrivateIp };

/** Only http(s), no login part, no local-looking names, and no private IP literals. Null if not allowed. */
export function safePublicUrl(raw: string): URL | null {
  let u: URL;
  try { u = new URL(raw); } catch { return null; }
  if (!/^https?:$/.test(u.protocol) || u.username || u.password) return null;
  const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".lan") || h.endsWith(".home.arpa")) return null;
  if (isIP(h)) return isPrivateIp(h) ? null : u;
  if (!h.includes(".")) return null;
  return u;
}

type LookupCb = (err: Error | null, address?: string | { address: string; family: number }[], family?: number) => void;

/** DNS lookup for the connection: resolves every address, refuses if any is private, connects to a checked one. */
function guardedLookup(hostname: string, options: { all?: boolean } | undefined, cb: LookupCb) {
  dnsLookup(hostname, { all: true }, (err, addrs) => {
    if (err) return cb(err);
    const list = addrs as { address: string; family: number }[];
    if (!list.length) return cb(new Error("no address"));
    if (list.some((a) => isPrivateIp(a.address))) return cb(new Error("address resolves to a private network"));
    if (options?.all) return cb(null, list);
    cb(null, list[0]!.address, list[0]!.family);
  });
}

let agent: Agent | null = null;
const dispatcher = () => (agent ??= new Agent({ connect: { lookup: guardedLookup as never, timeout: 10_000 } }));

export interface SafeFetchOptions {
  maxBytes?: number;
  timeoutMs?: number;
  maxRedirects?: number;
  headers?: Record<string, string>;
  /** Called once per request that leaves (for the egress log). */
  onRequest?: (url: URL) => void;
}

/** Fetches a public page and returns at most maxBytes of its text. Throws for a private or malformed address. */
export async function safeFetchText(raw: string, opts: SafeFetchOptions = {}): Promise<{ status: number; ok: boolean; url: string; text: string; truncated: boolean }> {
  const maxBytes = opts.maxBytes ?? 2_000_000;
  let url = raw;
  let origin: string | null = null;
  for (let hop = 0; hop <= (opts.maxRedirects ?? 5); hop++) {
    const u = safePublicUrl(url);
    if (!u) throw new Error("not a public web address");
    origin ??= u.origin;
    opts.onRequest?.(u);
    // Your own headers (an Authorization token, say) go only to the first site, never to a site it redirects to.
    const headers = { "user-agent": "taintwall-safe-fetch/0.1", ...(u.origin === origin ? opts.headers ?? {} : {}) };
    const r = await ufetch(u, { dispatcher: dispatcher(), redirect: "manual", signal: AbortSignal.timeout(opts.timeoutMs ?? 15_000), headers });
    const loc = r.headers.get("location");
    if (r.status >= 300 && r.status < 400 && loc) { await r.body?.cancel(); url = new URL(loc, u).toString(); continue; }
    let text = "", size = 0, truncated = false;
    if (r.body) {
      const reader = r.body.getReader();
      const dec = new TextDecoder();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        size += value.byteLength;
        if (size > maxBytes) { truncated = true; await reader.cancel(); break; }
        text += dec.decode(value, { stream: true });
      }
      text += dec.decode();
    }
    return { status: r.status, ok: r.ok, url: u.toString(), text, truncated };
  }
  throw new Error("too many redirects");
}

/** A fetch for third-party servers (MCP connectors, webhooks) that must only reach public HTTPS hosts: same address
 *  checks, connection pinned to a checked address, redirects refused. Shaped like the standard fetch. */
export async function guardedFetch(input: string | URL | Request, init?: RequestInit & { onRequest?: (url: URL) => void }): Promise<Response> {
  if (typeof input !== "string" && !(input instanceof URL)) throw new Error("guardedFetch takes a URL string or URL, not a Request (its method, body and headers would be lost)");
  const raw = typeof input === "string" ? input : input.toString();
  const u = safePublicUrl(raw);
  if (!u || u.protocol !== "https:") throw new Error("address must be a public https address");
  init?.onRequest?.(u);
  const r = await ufetch(u, { ...(init as object), dispatcher: dispatcher(), redirect: "manual", signal: init?.signal ?? AbortSignal.timeout(20_000) } as never);
  if (r.status >= 300 && r.status < 400) { await r.body?.cancel(); throw new Error("the server tried to redirect; refused"); }
  return r as unknown as Response;
}
