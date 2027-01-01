// 'caddy': Caddy's reverse_proxy with its default headers. From a peer outside trusted_proxies it replaces
// X-Forwarded-For with the peer; from a trusted peer it appends the peer; it writes no X-Real-IP. With
// listener_wrappers { proxy_protocol { allow <lb> } } the carried source is the peer. So the hop's record is the one
// x-forwarded-for entry it wrote.
//
// It breaks with a header_up X-Forwarded-For line (Cloudflare's Caddy guide adds one) and with a trusted peer on a Unix
// socket, for which Caddy appends nothing. Both put the visitor where the hop in front's address should be, which fails
// that hop's check.

import { type At, type EnvOriginSecret, type HopSpec, type OriginSecret, quote } from '../hop.js';
import { appendingProxy } from '../internal/appending-proxy.js';

/**
 * Caddy in front of the app, writing its peer into x-forwarded-for. `at` is Caddy's address as the next hop in, or the
 * peer, records it. Use 'unix' when Caddy proxies to the app's Unix socket. `originSecret` is a header it sets with
 * header_up inside reverse_proxy.
 */
export function caddy(options?: { at?: At; originSecret?: OriginSecret | EnvOriginSecret }): HopSpec {
  return appendingProxy(
    {
      named: 'caddy',
      called: 'caddy()',
      trusted: 'trusted_proxies',
      missing: (where) => `Caddy's reverse_proxy writes x-forwarded-for on every request, unless a header_up line removes it: a request that skipped ${where}?`,
      secretLine: (header) => `Its origin secret: header_up ${quote(header)} inside reverse_proxy.`,
      notes: Object.freeze(['PROXY protocol only through listener_wrappers { proxy_protocol { allow <the load balancer> } }.']),
    },
    options,
  );
}
