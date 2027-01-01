// 'traefik': Traefik v3 with its default forwardedHeaders. From a peer outside forwardedHeaders.trustedIPs it deletes the
// X-Forwarded-* and X-Real-Ip headers and writes the peer into both; from a trusted peer (or with insecure) it appends the
// peer to X-Forwarded-For, merging several lines first, and keeps the peer's X-Real-Ip. Behind PROXY protocol the
// carried source is the peer. So the hop's record is the one x-forwarded-for entry it appended, and x-real-ip, which
// Traefik sets only when it is empty, is never read. Forwarded passes through untouched.
//
// It breaks with forwardedHeaders.notAppendXForwardedFor, a Headers middleware that sets or deletes X-Forwarded-For,
// and proxyProtocol.insecure, which lets anyone claim any source.

import { classify } from '../address-classes.js';
import { type At, type EnvOriginSecret, failure, type HopSpec, type NotRead, type OriginSecret, quote, type ReadContext, type Reading, type ReadResult, shownAddress } from '../hop.js';
import { appendingProxy } from '../internal/appending-proxy.js';
import { type ParsedIp, parseIp } from '../ip.js';
import { ipRanges, matcherOf } from '../ranges.js';

let cloudflareMatcher: ((ip: ParsedIp) => boolean) | undefined;

/** Whether an address is inside Cloudflare's shipped ranges, compiled at the first call. */
function isCloudflare(ip: ParsedIp): boolean {
  cloudflareMatcher ??= matcherOf(ipRanges('cloudflare'));
  return cloudflareMatcher(ip);
}

/** x-real-ip as explain() shows it, quoted; the address itself when it is one, to say what it is. */
function realIpWhy(shown: string): string {
  const parsed = shown.length > 2 && !shown.endsWith('…') ? parseIp(shown.slice(1, -1), 'header') : undefined;
  if (parsed !== undefined && parsed.ok && isCloudflare(parsed)) return "traefik's peer (a Cloudflare edge), not the visitor";
  if (parsed !== undefined && parsed.ok && classify(parsed).reserved) return "traefik's peer (a reserved address), not the visitor";
  return "traefik's peer, or what a trusted peer sent, never checked: Traefik sets it only when it is empty";
}

const NOT_READ: readonly NotRead[] = Object.freeze([Object.freeze({ header: 'x-real-ip', why: realIpWhy })]);

/**
 * Traefik replaces X-Real-Ip from a peer outside trustedIPs, so a hop in front that records the visitor in x-real-ip
 * loses its record to its own address, which is also the entry Traefik appended. That would be a checked answer naming
 * the hop in front: refuse it, naming the trusted list.
 */
function realIpReplaced(context: ReadContext, reading: Reading): ReadResult | undefined {
  const outer = context.chain.hops[context.hop.index - 2];
  if (outer === undefined || outer.definition.writes?.single !== 'x-real-ip') return undefined;
  const value = context.request.header('x-real-ip');
  if (value === undefined) return undefined;
  const real = parseIp(value, 'header');
  if (!real.ok || real.text !== reading.ip.text) return undefined;
  return failure(
    'hop-check-failed',
    (mask) => `x-real-ip is ${shownAddress(real, mask)}, ${outer.where}'s own address as ${context.hop.where} recorded it in ${reading.source}, where ${outer.where} records the address that connected to it`,
    `Traefik replaces x-real-ip from a peer outside forwardedHeaders.trustedIPs: add ${outer.where}'s address to the entry point's trustedIPs.`,
  );
}

/**
 * Traefik in front of the app, appending its peer to x-forwarded-for. It ignores x-real-ip. `at` is Traefik's address
 * as the next hop in, or the peer, records it. Leave it out when a group right after Traefik covers it. `originSecret`
 * is a header a Headers middleware sets with customRequestHeaders on the app's router.
 */
export function traefik(options?: { at?: At; originSecret?: OriginSecret | EnvOriginSecret }): HopSpec {
  return appendingProxy(
    {
      named: 'traefik',
      called: 'traefik()',
      trusted: 'forwardedHeaders.trustedIPs',
      missing: (where) =>
        `Traefik writes x-forwarded-for on every request, unless forwardedHeaders.notAppendXForwardedFor is set or a Headers middleware deletes it: a request that skipped ${where}?`,
      secretLine: (header) => `Its origin secret: a Headers middleware with customRequestHeaders ${quote(header)} on the app's router.`,
      notes: Object.freeze(['PROXY protocol trusted only from the load balancer (proxyProtocol.trustedIPs), never insecure.']),
      notRead: NOT_READ,
      check: realIpReplaced,
    },
    options,
  );
}
