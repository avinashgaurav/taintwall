// Safe fetch: fetch public web pages without letting anyone reach private networks (your cloud metadata service,
// localhost, the office LAN). Every address a name resolves to is checked, the connection is pinned to the checked
// address (no second DNS lookup to rebind), every redirect hop is checked again, and the body is capped. Ported from
// Nat (lib/netguard.ts).
import { BlockList, isIP } from "node:net";
import { lookup as dnsLookup } from "node:dns";
import { Agent, fetch as ufetch } from "undici";

// Two lists: Node's BlockList treats an IPv6 ::ffff:0:0/96 rule as matching every IPv4 address, so IPv4 and IPv6
// rules live apart and mapped forms are unwrapped by hand below.
const blocked4 = new BlockList();
const blocked6 = new BlockList();
for (const [net, bits] of [
  ["0.0.0.0", 8], ["10.0.0.0", 8], ["100.64.0.0", 10], ["127.0.0.0", 8], ["169.254.0.0", 16], ["172.16.0.0", 12],
  ["192.0.0.0", 24], ["192.0.2.0", 24], ["192.88.99.0", 24], ["192.168.0.0", 16], ["198.18.0.0", 15], ["198.51.100.0", 24],
  ["203.0.113.0", 24], ["224.0.0.0", 4], ["240.0.0.0", 4],
] as const) blocked4.addSubnet(net, bits, "ipv4");
for (const [net, bits] of [
  ["::", 128], ["::1", 128], ["::", 96], ["::ffff:0:0", 96], ["64:ff9b::", 96], ["64:ff9b:1::", 48], ["100::", 64],
  ["2001::", 23], ["2001:db8::", 32], ["2002::", 16], ["fc00::", 7], ["fe80::", 10], ["fec0::", 10], ["ff00::", 8],
] as const) blocked6.addSubnet(net, bits, "ipv6");

/** True for loopback, private, link-local, shared, documentation, benchmark, multicast, reserved and the IPv6 forms
 *  that can wrap an IPv4 address (mapped, compatible, NAT64, 6to4). Anything that is not an IP counts as private. */
export function isPrivateIp(ip: string): boolean {
  const h = ip.toLowerCase().replace(/^\[|\]$/g, "").replace(/%.*$/, "");
  const v = isIP(h);
  if (v === 4) return blocked4.check(h, "ipv4");
  if (v === 6) {
    const mapped = /^(?:0*:)*?(?:0*:)?ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(h) ?? /^::(\d+\.\d+\.\d+\.\d+)$/.exec(h);
    if (mapped && isPrivateIp(mapped[1]!)) return true;
    return blocked6.check(h, "ipv6");
  }
  return true;
}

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
