// The edge guard makes a request unknown 'edge-address' when the chain has no Cloudflare hop but the request carries
// Cloudflare's signs, or its answer is a Cloudflare address.
//
// A cf-worker header means a Worker is calling. Cloudflare sets it to the calling Worker's zone on every Worker
// subrequest, and neither the Worker nor a visitor routed through Cloudflare can change it, though a client can send it
// straight to an unguarded app. Workers are legitimate clients, so that warning names each zone once and never suggests
// cloudflare(). cf-connecting-ip or cf-ray without it means Cloudflare is in front and missing from the chain, or a
// proxy trusts those headers for the app. That warning goes out hourly. A forger who sends them loses only their own
// request. An answer in Cloudflare's shipped ranges means another Cloudflare service connected, which is said once. One
// from a range newer than the list passes. The shared cross-zone Worker address is declared on a Cloudflare hop.

import type { CompiledChain, Failure, HopContext } from './hop.js';
import { failure, quote } from './hop.js';
import { classify } from './address-classes.js';
import { type ParsedIp, parseIp } from './ip.js';
import { ipRanges, matcherOf } from './ranges.js';

/** What a guard checks. The walk makes one per instance. */
export interface EdgeGuard {
  /** Checks Cloudflare's headers after the walk's step 1, so a failure here outranks every reason but step 1's. */
  signs(context: GuardContext): Failure | undefined;
  /** Whether a known answer is a Cloudflare address, checked last. */
  answer(context: GuardContext, ip: ParsedIp): Failure | undefined;
}

/** A HopContext without a hop of its own. */
export type GuardContext = Omit<HopContext, 'hop'>;

/** Cloudflare's shipped ranges: immutable data, the same in every copy of the library. */
const CLOUDFLARE = ipRanges('cloudflare');
const inCloudflare = matcherOf(CLOUDFLARE);

/** The headers whose presence shows Cloudflare forwarded the request, in the order messages name them. */
const SIGNS = ['cf-connecting-ip', 'cf-ray'] as const;

const NOT_MISCONFIGURED = 'Workers are legitimate clients; this is not a misconfiguration.';

/**
 * What to do about Cloudflare's headers: add the hop that reads them. On chain [], a loopback or private peer is something
 * on this host or network forwarding to the app, as cloudflared does, so the tunnel's `at` is named.
 */
function remedy(context: GuardContext): string {
  let tunnel = 'cloudflareTunnel()';
  if (context.chain.hops.length === 0) {
    const peer = context.request.peer();
    const parsed = peer.state === 'address' ? parseIp(peer.address, 'peer') : undefined;
    if (parsed?.ok === true) {
      const kind = classify(parsed).class;
      if (kind === 'loopback') tunnel = "cloudflareTunnel({ at: 'loopback', originSecret })";
      else if (kind === 'private') tunnel = `cloudflareTunnel({ at: '${parsed.text}', originSecret })`;
    }
  }
  return `If Cloudflare is in front, start the chain with cloudflare(), or with ${tunnel} where cloudflared forwards to the app.`;
}

/** The guard for `chain`, or undefined where none applies: a chain with a Cloudflare hop reads those headers itself. */
export function edgeGuard(chain: CompiledChain): EdgeGuard | undefined {
  if (chain.cloudflare) return undefined;
  const { label } = chain;

  return {
    signs(context) {
      const { request } = context;
      const worker = request.header('cf-worker');
      if (worker !== undefined) {
        context.warn({
          code: 'edge-address',
          variant: 'worker',
          cfWorker: worker,
          message: (zone) =>
            `a Worker on ${zone} is calling this app (chain ${label} has no Cloudflare hop), answered 'unknown:edge-address'. ${NOT_MISCONFIGURED} CF-Worker names the Worker's zone, or '<name>.workers.dev', though a client can send it too. Said once for this zone.`,
          summary: (listing) => `Workers on more zones called this app (chain ${label} has no Cloudflare hop), answered 'unknown:edge-address': ${listing}. ${NOT_MISCONFIGURED}`,
        });
        return failure(
          'edge-address',
          `the request carries cf-worker ${quote(worker)}: a Cloudflare Worker is calling, and chain ${label} has no Cloudflare hop`,
          `${NOT_MISCONFIGURED} Cloudflare sets cf-worker on every Worker subrequest, but a client can send it straight to the app, so it names no one for sure.`,
        );
      }
      const present = SIGNS.filter((name) => request.header(name) !== undefined);
      if (present.length === 0) return undefined;
      const carried = present.join(' and ');
      const fix = remedy(context);
      context.warn({
        code: 'edge-address',
        variant: 'headers',
        unit: 'requests',
        message: () =>
          `chain ${label} has no Cloudflare hop, but a request carried ${carried} without cf-worker, answered 'unknown:edge-address'. ${fix}`,
      });
      return failure(
        'edge-address',
        `the request carries ${carried}, which Cloudflare sets, and chain ${label} has no Cloudflare hop`,
        `${fix} Those hops read these headers, checked by an origin secret.`,
      );
    },

    answer(context, ip) {
      if (!inCloudflare(ip)) return undefined;
      // an edge's address, never a visitor's: shown in full, in warnings too
      const address = ip.text;
      context.warn({
        code: 'edge-address',
        variant: 'address',
        message: () =>
          `chain ${label} has no Cloudflare hop, and answered ${address}, an address in ${CLOUDFLARE.label}, on a request without Cloudflare's headers: 'unknown:edge-address'. Another Cloudflare service connected; only if Cloudflare proxies this app, start the chain with cloudflare(). Said once.`,
      });
      return failure(
        'edge-address',
        `the answer ${address} is in ${CLOUDFLARE.label}, which every Cloudflare customer shares, and chain ${label} has no Cloudflare hop`,
        'Another Cloudflare service connected, such as a Worker. If Cloudflare proxies this app, start the chain with cloudflare().',
      );
    },
  };
}
