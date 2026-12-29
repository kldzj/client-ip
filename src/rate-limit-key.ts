// Rate-limit keys: one key per visitor, where IPv6 visitors are grouped by network, since one customer usually holds a
// whole /64 and can rotate through it at will.

import { classify } from './address-classes.js';
import { ClientIpConfigError } from './errors.js';
import { formatIpv4, formatIpv6, maskWords, type ParsedIp, parseIp } from './ip.js';

/** The IPv6 prefix keys group by unless ipv6Prefix says otherwise. */
export const DEFAULT_IPV6_PREFIX = 64;

/**
 * What is wrong with an ipv6Prefix option, as the end of a sentence about it, or undefined when it is a whole number
 * from 1 to 128. createClientIp() checks its option with this too.
 */
export function ipv6PrefixProblem(value: unknown): string | undefined {
  if (typeof value === 'number' && Number.isInteger(value) && value >= 1 && value <= 128) return undefined;
  return `must be a whole number from 1 to 128, not ${shown(value)}`;
}

/** A value a caller passed, as a message may show it. */
function shown(value: unknown): string {
  if (typeof value === 'number') return String(value);
  if (typeof value === 'string') return `the string ${JSON.stringify(value.length > 64 ? `${value.slice(0, 64)}…` : value)}`;
  if (value === null) return 'null';
  return typeof value === 'object' ? 'an object' : `a ${typeof value}`;
}

/**
 * The key of a parsed address. IPv4 (IPv4-mapped included) is the address; NAT64 (64:ff9b::/96) is the IPv4 address it
 * carries, so that IPv4 clients behind one NAT64 gateway don't share a key; any other IPv6 address is its network
 * under `ipv6Prefix` (1-128, already checked), as `2001:db8:1:2::/64`.
 */
export function keyOf(ip: ParsedIp, ipv6Prefix: number): string {
  if (ip.version === 4) return ip.text;
  const words = ip.words;
  if (words[0] === 0x0064ff9b && words[1] === 0 && words[2] === 0) return formatIpv4(words[3]);
  return `${formatIpv6(maskWords(words, ipv6Prefix))}/${ipv6Prefix}`;
}

/**
 * The key of a peer, zone dropped. Link-local peers and IPv4 loopback peers (mapped included) get their block's key,
 * ULA and ::1 keep the full address, other IPv4 peers the address and other IPv6 peers keyOf()'s key.
 */
export function peerKey(address: string, ipv6Prefix: number): string | undefined {
  const ip = parseIp(address, 'peer');
  if (!ip.ok) return undefined;
  const { class: named, block } = classify(ip);
  if (block !== undefined && (named === 'link-local' || (named === 'loopback' && ip.version === 4))) return block;
  if (ip.version === 4) return ip.text;
  return named === 'private' || named === 'loopback' ? ip.text : keyOf(ip, ipv6Prefix);
}

/**
 * The rate-limit key of an address: IPv4 and IPv4-mapped IPv6 as the address ('198.51.100.7'); NAT64 (64:ff9b::/96)
 * as the IPv4 address it carries; any other IPv6 address as its /ipv6Prefix network ('2001:db8:1:2::/64').
 * undefined when `ip` isn't an address. Throws a ClientIpConfigError when ipv6Prefix isn't a whole number from 1 to
 * 128.
 */
export function rateLimitKey(ip: string, options?: { ipv6Prefix?: number }): string | undefined {
  const prefix = options?.ipv6Prefix === undefined ? DEFAULT_IPV6_PREFIX : options.ipv6Prefix;
  const problem = ipv6PrefixProblem(prefix);
  if (problem !== undefined) throw new ClientIpConfigError([{ where: 'ipv6Prefix', message: `${problem}.` }], 'rateLimitKey()');
  const parsed = parseIp(ip, 'address');
  return parsed.ok ? keyOf(parsed, prefix) : undefined;
}
