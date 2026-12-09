/**
 * Client address resolution for rate limiting. The bucket key must come from a value the client
 * cannot choose, so a forwarding header is only believed when the socket peer is a configured
 * trusted proxy, and then only for the right-most hop that is not itself a trusted proxy.
 */

/** "::ffff:127.0.0.1", "[::1]" and " 127.0.0.1 " must compare equal to their plain form. */
export function normalizeAddress(value: string): string {
  let address = value.trim().toLowerCase();
  if (address.startsWith("[") && address.endsWith("]")) address = address.slice(1, -1);
  if (address.startsWith("::ffff:")) address = address.slice(7);
  return address;
}

/** Alias for `normalizeAddress` used by callers expecting IP-specific naming. */
export const normalizeIp = normalizeAddress;

/** TRUSTED_PROXIES is a comma-separated list; an empty list trusts no hop at all. */
export function parseTrustedProxies(raw: string | null | undefined = ""): Set<string> {
  if (!raw) return new Set();
  return new Set(raw.split(",").map(normalizeAddress).filter((address) => address !== ""));
}

/** True when `address` (after IPv4-mapped / bracket normalization) is in `trusted`. */
export function isTrustedProxy(address: string, trusted: ReadonlySet<string>): boolean {
  const normalized = normalizeAddress(address);
  return normalized !== "" && trusted.has(normalized);
}

export function resolveClientAddress(
  peer: string,
  forwardedFor: string | null | undefined,
  trusted: ReadonlySet<string>,
): string {
  const address = normalizeAddress(peer);
  if (address === "") return "unknown";
  const hops = (forwardedFor ?? "").split(",").map(normalizeAddress).filter((hop) => hop !== "");
  hops.push(address);
  for (let index = hops.length - 1; index >= 0; index -= 1) {
    const hop = hops[index];
    if (hop !== undefined && !trusted.has(hop)) return hop;
  }
  // Every hop claims to be a trusted proxy: fall back to the peer itself rather than to the header.
  return address;
}
