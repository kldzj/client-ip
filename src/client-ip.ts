// createClientIp(): the factory, and the instance's call and helpers. Each helper reads the request through the walk
// (src/walk.ts), so all of them agree on one outcome; none of them throws for anything a request holds.

import { describe as describeChain } from './describe.js';
import { edgeGuard } from './edge-guard.js';
import type { ClientIpWarning } from './errors.js';
import { type Explanation, explanation } from './explain.js';
import { type CompiledChain, declaredBuckets, type Hop } from './hop.js';
import { type EnvRanges, type IpRanges, isEnvRanges, isIpRanges, lookupEnvRanges, matcherOf } from './ranges.js';
import { keyOf, peerKey } from './rate-limit-key.js';
import type { PeerOption, RequestLike } from './request.js';
import { compileOptions } from './startup.js';
import { acceptedDeclared, evaluate, type Evaluated, type Instance, type Outcome, refused } from './walk.js';
import { createWarnings, type WarningEvent } from './warnings.js';

export interface ClientIpOptions {
  /** HTTP hops from the internet inward. With [] the socket or supplied peer gives the visitor's address. */
  chain: readonly Hop[];
  /** Groups IPv6 visitor keys and global IPv6 peer keys. Defaults to 64 (1–128). */
  ipv6Prefix?: number;
  /**
   * Declared answers share a bucket by peer key, or one bucket without a peer key. With 'address', each declared
   * visitor key gets its own bucket. A caller who can bypass the proxy can then choose a fresh bucket on each request.
   */
  declaredBuckets?: 'peer' | 'address';
  /**
   * For an app that already has traffic. Until originSecretFromEnv()'s switch enforces the chain's only origin secret,
   * clientIp() also returns declared addresses and bucket() counts as with declaredBuckets: 'address'. Whoever reaches
   * the app past the proxy can choose the address during that time. within() stays strict. No effect once enforced.
   */
  untilEnforced?: 'accept-declared';
  /** Accept private, loopback, link-local and CGNAT answers (LAN/VPN). */
  privateVisitors?: boolean;
  /** A function that gets each warning, or false for none. Default console.warn. */
  onWarning?: ((warning: ClientIpWarning) => void) | false;
}

export interface ClientIp {
  /**
   * The visitor's address when it is usable: 'checked', and not private, loopback, link-local or CGNAT unless
   * privateVisitors or a 'next-dev' loopback answer. Canonical (RFC 5952; IPv4-mapped as IPv4). Never throws.
   *
   * With untilEnforced: 'accept-declared' it also returns 'declared' addresses, under the same rule for private ones,
   * until the origin secret is enforced.
   */
  (request: RequestLike, options?: PeerOption): string | undefined;
  /**
   * For rate limits. Checked answers use the visitor key. Declared answers use 'peer:<key>' or 'declared' by default,
   * or 'declared:<key>' with declaredBuckets: 'address'. Failed report-only checks use 'unverified:peer:<key>' or
   * 'unverified', or 'unverified:<key>' in address mode. Other outcomes use 'internal' or 'unknown:<reason>'.
   * untilEnforced uses address mode until the origin secret is enforced.
   */
  bucket(request: RequestLike, options?: PeerOption): string;
  /**
   * For allowlists: true only for a checked address the bare call returns, inside the ranges. Declared addresses never
   * count, also while untilEnforced lets the bare call return them.
   */
  within(request: RequestLike, ranges: IpRanges | EnvRanges, options?: PeerOption): boolean;
  /**
   * True when an enforced origin secret is missing or wrong on this request, whatever else is wrong with it, or when
   * the variables of originSecretFromEnv() are in error. Answer such a request with 403. A secret that is report-only
   * or off never refuses, and neither does a chain without one. With several secrets, one refusal is enough. An
   * internal result is refused too, since a caller can claim one. Where every outside request passes a proxy that
   * records it, let your own services in with `!clientIp.internal(request) && clientIp.refuses(request)`. A valid
   * secret with broken address records isn't refused, and the address is undefined.
   */
  refuses(request: RequestLike, options?: PeerOption): boolean;
  /**
   * True for an internal result (chains with a group) or a checked 'next-dev' loopback answer. It doesn't authenticate
   * the caller.
   */
  internal(request: RequestLike, options?: PeerOption): boolean;
  /**
   * The answer with its evidence (declared ones too), or why there is none. JSON-serialisable. Never throws.
   * It holds full IP addresses. Treat it as potentially sensitive in logs.
   */
  explain(request: RequestLike, options?: PeerOption): Explanation;
  /**
   * A summary of the setup: what is read, what vouches, what is assumed, and the snapshot dates. Runs secret functions
   * and platform checks and checks every rangesFromEnv() made in this global scope. Throws a ClientIpConfigError on a
   * failure.
   */
  describe(): string;
}

/** Where an instance keeps its compiled chain, for simulate() in the testing entry of any copy of the library. */
const CHAIN_KEY = Symbol.for('@kldzj/client-ip chain');

/** The compiled chain of an instance made by any copy of the library, or undefined. */
export function chainOf(clientIp: unknown): CompiledChain | undefined {
  if (typeof clientIp !== 'function') return undefined;
  try {
    const chain = (clientIp as unknown as Record<symbol, unknown>)[CHAIN_KEY];
    return typeof chain === 'object' && chain !== null ? (chain as CompiledChain) : undefined;
  } catch {
    return undefined;
  }
}

/** What explain() returns if building the explanation fails, which only a bug in this library would cause. */
function unexplained(bucket: string): Explanation {
  const summary = 'unknown (missing): explaining the request failed';
  return Object.freeze({
    kind: 'unknown',
    ip: undefined,
    key: undefined,
    bucket,
    reason: 'missing',
    message: 'explaining the request failed',
    summary,
    trace: `${summary}\n  bucket  ${bucket}`,
  });
}

/** The effective peer belongs to the request, even when the walk didn't need it. */
function bucketOf({ outcome, request }: Evaluated, chain: CompiledChain, key?: string): string {
  if (outcome.kind === 'unknown') return `unknown:${outcome.failure.reason}`;
  if (outcome.kind === 'internal') return 'internal';
  if (outcome.trust === 'checked') return key ?? keyOf(outcome.ip, chain.ipv6Prefix);
  const failed = outcome.unverified !== undefined;
  if (declaredBuckets(chain) === 'address') {
    return `${failed ? 'unverified' : 'declared'}:${key ?? keyOf(outcome.ip, chain.ipv6Prefix)}`;
  }
  const peer = request?.peer();
  const source = peer?.state === 'address' ? peerKey(peer.address, chain.ipv6Prefix) : undefined;
  if (source === undefined) return failed ? 'unverified' : 'declared';
  return failed ? `unverified:peer:${source}` : `peer:${source}`;
}

/** Checks the chain (throws ClientIpConfigError listing every problem) and returns the instance. */
export function createClientIp(options: ClientIpOptions): ClientIp {
  const { chain, onWarning } = compileOptions(options);
  const warnings = createWarnings(onWarning);
  const warn = (event: WarningEvent): void => {
    // the chain's label is the scope of every code that takes one
    const scoped = event.code === 'never-checked' || (event.code === 'misconfigured' && 'variable' in event) ? event : { ...event, scope: chain.label };
    warnings.warn(scoped as WarningEvent);
  };
  const instance: Instance = {
    chain,
    warnings,
    guard: edgeGuard(chain),
    neverChecked: undefined,
    warn,
    used: false,
    shapes: 0,
  };
  const outcome = (request: unknown, peer: unknown): Outcome => evaluate(instance, request, peer, false).outcome;

  const clientIp = ((request: RequestLike, peer?: PeerOption): string | undefined => {
    const result = outcome(request, peer);
    return result.kind === 'known' && (result.usable || acceptedDeclared(result, chain)) ? result.ip.text : undefined;
  }) as ClientIp;

  clientIp.bucket = (request, peer) => bucketOf(evaluate(instance, request, peer, false), chain);

  clientIp.within = (request, ranges, peer) => {
    const result = outcome(request, peer);
    if (result.kind !== 'known' || !result.usable) return false;
    try {
      if (isIpRanges(ranges)) return matcherOf(ranges)(result.ip);
      if (isEnvRanges(ranges)) {
        const found = lookupEnvRanges(ranges, result.ip.text);
        if (typeof found === 'boolean') return found;
        warn({ code: 'misconfigured', variable: found.variable!, message: found.message, unit: 'calls' });
      }
    } catch {
      // ranges of another kind, or one whose getters throw: nothing is inside
    }
    return false;
  };

  clientIp.refuses = (request, peer) => refused(evaluate(instance, request, peer, false), chain);

  clientIp.internal = (request, peer) => {
    const result = outcome(request, peer);
    return result.kind === 'internal' || (result.kind === 'known' && result.internal);
  };

  clientIp.explain = (request, peer) => {
    const result = evaluate(instance, request, peer, true);
    const key = result.outcome.kind === 'known' ? keyOf(result.outcome.ip, chain.ipv6Prefix) : undefined;
    const bucket = bucketOf(result, chain, key);
    try {
      return explanation(result, chain, key, bucket);
    } catch {
      return unexplained(bucket);
    }
  };

  clientIp.describe = () => describeChain(chain);

  Object.defineProperty(clientIp, CHAIN_KEY, { value: chain, enumerable: false, writable: false, configurable: false });
  return Object.freeze(clientIp);
}
