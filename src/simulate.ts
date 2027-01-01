// simulate() builds the request and peer a declared chain delivers, for tests of an app's wiring. It marks the Request
// in the shared registry, so platform hops skip their first-use check for that Request alone.

import { type ClientIp, chainOf } from './client-ip.js';
import { ClientIpConfigError } from './errors.js';
import { activeSecret, type CompiledChain, type CompiledHop, type HopDefinition, otherVersion, type SecretCheck } from './hop.js';
import { readEnv } from './internal/env.js';
import { markSimulated } from './internal/registry.js';
import { quote } from './internal/text.js';
import { formatIpv4, formatIpv6, parseIp, type Words } from './ip.js';
import type { PeerLike } from './request.js';

export interface SimulateOptions {
  /** Where the request starts: the visitor's address. */
  visitor: string;
  /** 'next' for Next.js, which fills x-forwarded-for and hands over no peer; 'socket' returns a peer. */
  server: 'next' | 'socket';
  /** The visitor's own headers, in order; duplicates allowed. */
  sends?: readonly (readonly [name: string, value: string])[];
  /** Enter at this hop (1 is the outermost, a later one a bypass), or 'app' to go straight to the app. Default 1. */
  via?: number | 'app';
}

/**
 * The request and, under server 'socket', the peer. Pass both on as `clientIp(simulated.request, simulated)`. Under
 * server 'next' there is no `peer` key, as Next.js hands over none.
 */
export interface Simulated {
  readonly request: Request;
  readonly peer?: PeerLike;
}

/** Cloudflare's address as a hop inside it records it: the first host of its shipped list. */
const CLOUDFLARE_ADDRESS = '173.245.48.1';
/** A cf-ray as Cloudflare sends it: 16 hex digits and the data centre. */
const CF_RAY = '8f00c0ffee000001-AMS';
const NEXT_DEV_HOST = 'localhost:3000';

/** One header line as the request will carry it. */
type Line = [name: string, value: string];

/** The request's header lines while the hops add theirs, in order, names lower case. */
class Lines {
  readonly lines: Line[] = [];

  get(name: string): string | undefined {
    const values = this.lines.filter((line) => line[0] === name).map((line) => line[1]);
    return values.length === 0 ? undefined : values.join(', ');
  }

  delete(name: string): void {
    for (let i = this.lines.length - 1; i >= 0; i--) if (this.lines[i]![0] === name) this.lines.splice(i, 1);
  }

  /** Replaces every line of `name` with one. */
  set(name: string, value: string): void {
    this.delete(name);
    this.lines.push([name, value]);
  }

  /** Adds an element to a list header, as a proxy appends: onto its lines joined, or as the first. */
  append(name: string, element: string): void {
    const value = this.get(name);
    this.set(name, value === undefined ? element : `${value}, ${element}`);
  }
}

/** A forwarded-element for `address` (RFC 7239): IPv6 in quotes and brackets. */
function forwardedFor(address: string): string {
  return address.indexOf(':') >= 0 ? `for="[${address}]"` : `for=${address}`;
}

/** The first host of a canonical CIDR: the network, plus one where the range has room for it. */
function firstHost(cidr: string): string {
  const slash = cidr.lastIndexOf('/');
  const prefix = Number(cidr.slice(slash + 1));
  const network = parseIp(cidr.slice(0, slash), 'address');
  if (!network.ok) return cidr.slice(0, slash);
  const ipv4 = network.version === 4;
  const words: Words = network.words;
  const room = ipv4 ? prefix <= 30 : prefix <= 126;
  const last = room ? (words[3] + 1) >>> 0 : words[3];
  return ipv4 ? formatIpv4(last) : formatIpv6([words[0], words[1], words[2], last]);
}

/** The address a hop connects to the next one in from: 'unix' for a Unix socket. */
function addressOf(hop: CompiledHop): string {
  const { definition } = hop;
  if (definition.named === 'cloudflare') return CLOUDFLARE_ADDRESS;
  const { at } = definition;
  if (at.kind === 'unix') return 'unix';
  if (at.kind === 'ranges') return firstHost(at.cidrs[0]!);
  const group = hop.coveredBy?.definition.at;
  if (group !== undefined && group.kind === 'ranges') return firstHost(group.cidrs[0]!);
  return `192.0.2.${hop.index}`;
}

type Issue = { where: string; message: string };

function refuse(issues: readonly Issue[]): never {
  throw new ClientIpConfigError(issues, 'simulate()');
}

/** The value the hop's config line sets as its origin secret. */
function secretValue(hop: CompiledHop, secret: SecretCheck): string {
  const problem = secret.ready();
  if (problem !== undefined) refuse([{ where: hop.where, message: `${problem}. simulate() sends the value the hop's config line sets: set it first.` }]);
  const value = secret.simulated?.();
  if (value === undefined) refuse([{ where: hop.where, message: `simulate() can't read the value of the origin secret ${secret.header}.` }]);
  return value;
}

/** What `hop` does to the request. `from` connected to it; with `direct`, that was the untrusted visitor. */
function pass(hop: CompiledHop, lines: Lines, from: string, direct: boolean): void {
  const definition: HopDefinition = hop.definition;
  switch (definition.named) {
    case 'cloudflare':
    case 'cloudflare-tunnel':
      // the edge appends one entry; for a public tunnel hostname, cloudflared adds none
      lines.delete('x-real-ip');
      lines.set('cf-connecting-ip', from);
      lines.set('cf-ray', CF_RAY);
      lines.append('x-forwarded-for', from);
      break;
    case 'traefik':
      // a peer outside trustedIPs loses its forwarded headers; a trusted one's x-real-ip is kept
      if (direct) {
        lines.set('x-forwarded-for', from);
        lines.set('x-real-ip', from);
      } else {
        lines.append('x-forwarded-for', from);
        if (lines.get('x-real-ip') === undefined) lines.set('x-real-ip', from);
      }
      break;
    case 'caddy':
      // x-forwarded-for from a peer outside trusted_proxies is replaced
      if (direct) lines.set('x-forwarded-for', from);
      else lines.append('x-forwarded-for', from);
      break;
    case 'vercel':
      lines.set('x-real-ip', from);
      lines.set('x-forwarded-for', from);
      lines.set('x-vercel-forwarded-for', from);
      break;
    case 'cloudflare-worker':
      lines.set('cf-connecting-ip', from);
      lines.set('cf-ray', CF_RAY);
      break;
    case 'next-dev':
      if (lines.get('host') === undefined) lines.set('host', NEXT_DEV_HOST);
      break;
    default: {
      // proxy(): its config line replaces a single header and appends to a list; a group of zero members adds nothing
      const writes = definition.writes;
      if (writes?.single !== undefined) lines.set(writes.single, from);
      if (writes?.list === 'x-forwarded-for') lines.append('x-forwarded-for', from);
      if (writes?.list === 'forwarded') lines.append('forwarded', forwardedFor(from));
    }
  }
  const secret = activeSecret(hop);
  if (secret !== undefined) lines.set(secret.header, secretValue(hop, secret));
}

/** The options checked, or a refusal listing every problem. */
function checked(chain: CompiledChain, options: unknown): { visitor: string; server: 'next' | 'socket'; sends: Line[]; via: number } {
  const issues: Issue[] = [];
  if (typeof options !== 'object' || options === null) refuse([{ where: 'options', message: `simulate() takes { visitor, server, sends, via }, not ${options === null ? 'null' : typeof options}.` }]);
  const given = options as Record<string, unknown>;
  for (const key of Object.keys(given)) {
    if (!['visitor', 'server', 'sends', 'via'].includes(key)) issues.push({ where: key, message: "is not an option: simulate() takes 'visitor', 'server', 'sends' and 'via'." });
  }

  let visitor = '';
  const parsed = typeof given.visitor === 'string' ? parseIp(given.visitor, 'address') : undefined;
  // no hop records an unspecified address (0.0.0.0, ::), so no visitor has one
  const unspecified = parsed !== undefined && parsed.ok && parsed.words[3] === 0 && (parsed.version === 4 || (parsed.words[0] === 0 && parsed.words[1] === 0 && parsed.words[2] === 0));
  if (parsed === undefined || !parsed.ok || unspecified) issues.push({ where: 'visitor', message: `must be an IP address, such as '198.51.100.7', not ${shownValue(given.visitor)}.` });
  else visitor = parsed.text;

  if (given.server !== 'next' && given.server !== 'socket') {
    issues.push({ where: 'server', message: `is 'next' (Next.js fills x-forwarded-for and hands over no peer) or 'socket' (a server with a peer), not ${shownValue(given.server)}.` });
  }

  const sends: Line[] = [];
  if (given.sends !== undefined) {
    if (!Array.isArray(given.sends)) issues.push({ where: 'sends', message: `is a list of [name, value] pairs, not ${shownValue(given.sends)}.` });
    else {
      // indexed, so that a hole in a sparse array is refused, not skipped
      const list = given.sends as unknown[];
      for (let i = 0; i < list.length; i++) {
        const pair = list[i];
        const ok = Array.isArray(pair) && pair.length === 2 && typeof pair[0] === 'string' && typeof pair[1] === 'string' && valid(pair[0], pair[1]);
        if (!ok) issues.push({ where: `sends[${i}]`, message: 'must be a [name, value] pair of a header name and a value a request can carry.' });
        else sends.push([(pair[0] as string).toLowerCase(), pair[1] as string]);
      }
    }
  }

  const n = chain.hops.length;
  // chain [] has no hop to enter at: hop 1 is the app
  let via = 1;
  if (given.via === 'app') via = n + 1;
  else if (given.via !== undefined) {
    if (typeof given.via !== 'number' || !Number.isInteger(given.via) || given.via < 1 || given.via > n) {
      issues.push({
        where: 'via',
        message: n === 0 ? `is 'app' for chain [], which has no hop to enter at, not ${shownValue(given.via)}.` : `is a hop number from 1 to ${n}, or 'app', not ${shownValue(given.via)}.`,
      });
    } else via = given.via;
  }
  if (issues.length > 0) refuse(issues);
  return { visitor, server: given.server as 'next' | 'socket', sends, via };
}

/** Whether a header line can go in a Request, as this runtime's Headers judges it. */
function valid(name: string, value: string): boolean {
  try {
    new Headers([[name, value]]);
    return true;
  } catch {
    return false;
  }
}

function shownValue(value: unknown): string {
  if (typeof value === 'string') return quote(value);
  if (value === null || value === undefined || typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) return 'an array';
  return typeof value === 'object' ? 'an object' : `a ${typeof value}`;
}

/**
 * The request and peer your declared chain would deliver, for testing your app's wiring. Hops get fixed addresses
 * (Cloudflare 173.245.48.1, the first host of a hop's `at`, else 192.0.2.N for hop N), and each origin secret is set to
 * its real value, as the hop would set it, so keep the output out of logs and snapshots. A secret that
 * originSecretFromEnv() has off isn't set. Platform hops skip their first-use check for the Requests it makes. Throws
 * a ClientIpConfigError when NODE_ENV is 'production'.
 */
export function simulate(clientIp: ClientIp, options: SimulateOptions): Simulated {
  if (readEnv('NODE_ENV') === 'production') {
    refuse([{ where: 'NODE_ENV', message: "is 'production': simulate() makes requests that skip platform checks, so it runs only in tests." }]);
  }
  const chain = chainOf(clientIp);
  if (chain === undefined) refuse([{ where: 'clientIp', message: 'is not an instance createClientIp() made.' }]);
  const others = chain.hops.flatMap((hop) => {
    const message = otherVersion(hop.definition.secret, 'simulate()');
    return message === undefined ? [] : [{ where: hop.where, message }];
  });
  if (others.length > 0) refuse(others);
  const { visitor, server, sends, via } = checked(chain, options);

  const lines = new Lines();
  for (const line of sends) lines.lines.push(line);
  let from = visitor;
  for (let k = via; k <= chain.hops.length; k++) {
    const hop = chain.hops[k - 1]!;
    // a group of zero members: the hop outside it connects to the app
    if (hop.definition.kind === 'group') continue;
    pass(hop, lines, from, k === via);
    // a platform hands the app the visitor's connection as its own: no proxy address of its own to record
    if (hop.definition.kind !== 'platform') from = addressOf(hop);
  }

  const unix = from === 'unix';
  const nextDev = chain.platform?.definition.named === 'next-dev' && via === 1;
  // Next.js fills x-forwarded-for from the socket unless the client sent one (even empty); a Unix socket has no address
  if ((server === 'next' || nextDev) && !unix && lines.get('x-forwarded-for') === undefined) lines.set('x-forwarded-for', from);

  const host = lines.get('host');
  const url = nextDev ? `http://${NEXT_DEV_HOST}/` : 'https://app.example/';
  const request = new Request(url, { headers: lines.lines });
  if (host !== undefined && request.headers.get('host') === null) {
    refuse([{ where: 'host', message: "this runtime's Request drops the Host header, so simulate() can't deliver it." }]);
  }
  markSimulated(request);
  if (server === 'next') return Object.freeze({ request });
  return Object.freeze({ request, peer: Object.freeze(unix ? { transport: 'unix' } : { address: from }) });
}
