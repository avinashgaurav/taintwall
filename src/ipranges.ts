// Which IP addresses are not on the public internet. Kept apart from netguard.ts so code that only needs this check
// (the MCP proxy's remote transport, taintwall check) does not load undici.
import { BlockList, isIP } from "node:net";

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

