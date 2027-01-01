// 'cloudflare' and 'cloudflare-tunnel': Cloudflare's edge in front of the app, reached directly or through cloudflared.
// Both read the visitor from cf-connecting-ip, which Cloudflare sets on every request it proxies, and cross-check it
// with the x-forwarded-for entry Cloudflare appends.

import { classify } from '../address-classes.js';
import { CLOUDFLARE_DATE } from '../data/cloudflare.js';
import {
  type At,
  compileAt,
  defineHop,
  type EnvOriginSecret,
  failure,
  type HopContext,
  type HopDefinition,
  type HopSpec,
  type NotRead,
  type OriginSecret,
  type OwnContext,
  type OwnVerdict,
  quote,
  type ReadContext,
  type Reading,
  type ReadResult,
  type SecretCheck,
  type SignedContext,
  type StartupContext,
  shownAddress,
  shownOption,
  unknownKeys,
} from '../hop.js';
import { type ParsedIp, parseIp, wordMask } from '../ip.js';
import { type IpRanges, ipRanges, isEnvRanges, type RangeInput } from '../ranges.js';
import { originSecretCheck } from '../secret.js';
import { maskVisitor } from '../warnings.js';

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** checkOwn's memo when Cloudflare's own entry was overwritten with the visitor: the cross-check is skipped. */
const VISITOR_RECORDED = 'visitor-recorded';

/** cf-connecting-ip as it stands, parsed, for comparing with Cloudflare's address; undefined unless it is one address. */
function connectingIp(context: HopContext): ParsedIp | undefined {
  const value = context.request.header('cf-connecting-ip');
  if (value === undefined) return undefined;
  const parsed = parseIp(value, 'header');
  return parsed.ok ? parsed : undefined;
}

/**
 * Cloudflare's own address outside its ranges. With a valid secret the answer is kept, since the secret anchors, and
 * the address says what is wrong. The visitor's address means an inner hop overwrote Cloudflare's entry, and the
 * cross-check is skipped. A reserved address most often means PROXY protocol is off. A global one is newer than the
 * shipped list.
 */
function checkEdgeOwn(context: OwnContext): OwnVerdict {
  if (context.inside) return { ok: true };
  if (context.secret !== 'valid') return { ok: false };
  const { own, hop, chain } = context;
  const address = own.address;
  const at = (shown: string) => (own.peer ? `the peer is ${shown}` : `${own.source} is ${shown}`);
  const recorder = own.peer ? 'Cloudflare should connect' : `${chain.hops[hop.index]?.definition.name ?? 'the next hop'} should have recorded a Cloudflare address`;
  const reason = own.peer ? 'peer-check-failed' : 'hop-check-failed';
  const kept = 'The origin secret was valid, so cf-connecting-ip was still answered.';
  const visitor = connectingIp(context);
  if (visitor !== undefined && visitor.text === address.text) {
    context.note("cross-check skipped: Cloudflare's own entry was overwritten, as the address in its place is the visitor's");
    const why = own.peer
      ? 'a request with the valid secret came straight from the visitor. Has the secret leaked, or does something in front relay connections from their address?'
      : 'the hop recorded the visitor. A header_up X-Forwarded-For line, or a trusted Unix socket?';
    context.warn({ code: 'misconfigured', reason, message: () => `in chain ${chain.label}, ${at(maskVisitor(address.text))}, the visitor in cf-connecting-ip, where ${recorder}: ${why} ${kept}` });
    return { ok: true, kept: true, memo: VISITOR_RECORDED };
  }
  const kind = classify(address);
  if (kind.reserved) {
    const what = kind.class === undefined ? 'a reserved' : `a ${kind.class}`;
    context.note(`the origin secret is valid, so ${what} address in Cloudflare's place keeps the answer: most often the load balancer's PROXY protocol is off`);
    context.warn({ code: 'misconfigured', reason, message: () => `in chain ${chain.label}, ${at(address.text)}, ${what} address, where ${recorder}. Most often the load balancer's PROXY protocol is off. ${kept}` });
    return { ok: true, kept: true };
  }
  context.note(`the origin secret is valid, so a global address outside the list of ${CLOUDFLARE_DATE} keeps the answer (cloudflare-range-miss)`);
  context.warn({
    code: 'cloudflare-range-miss',
    message: () =>
      `${hop.where} connected from ${address.text} (${own.source}), a global address outside the shipped list of ${CLOUDFLARE_DATE}. The secret was valid, so the answer was kept. Update the package, or add the range with cloudflare({ ranges }).`,
  });
  return { ok: true, kept: true };
}

/** The address Cloudflare gives every Worker on another zone that calls (cf-connecting-ip, and its entry). */
const WORKER = parseIp('2a06:98c0:3600::103', 'address') as ParsedIp;

/** Whether an address is in Class E (240.0.0.0/4), where Cloudflare's pseudo IPv4 addresses are. */
function isClassE(ip: ParsedIp): boolean {
  return ip.version === 4 && Number(ip.text.slice(0, ip.text.indexOf('.'))) >= 240;
}

const PSEUDO_HINT = "Pseudo IPv4 is on, but cf-connecting-ipv6 is absent: Cloudflare's 'Overwrite headers' sets both. A request that didn't come through Cloudflare?";

/**
 * The answer from cf-connecting-ip. Under pseudo IPv4 'Overwrite headers', a Class E cf-connecting-ip stands for an
 * IPv6 visitor, whose address is in cf-connecting-ipv6. That header is read only then, since Cloudflare replaces a
 * visitor's under 'Overwrite' and drops it otherwise.
 */
function answer(context: ReadContext, single: Reading): ReadResult {
  return isClassE(single.ip) ? worker(context, pseudoIpv4(context, single)) : worker(context, single);
}

/**
 * Cloudflare's Worker address stands for every Worker subrequest from another zone (another account's, one of yours, or
 * a workers.dev Worker), so it is declared, whatever vouches.
 */
function worker(context: ReadContext, result: ReadResult): ReadResult {
  if (!result.ok || result.ip.text !== WORKER.text) return result;
  context.note(`${WORKER.text} is Cloudflare's Worker address, which every Worker on another zone shares: declared, never checked`);
  return { ...result, declared: true };
}

function pseudoIpv4(context: ReadContext, single: Reading): ReadResult {
  const pseudo = single.ip.text;
  const where = context.hop.where;
  const value = context.request.header('cf-connecting-ipv6');
  if (value === undefined) {
    return failure('missing', `cf-connecting-ip ${pseudo} is pseudo IPv4 (Class E), and cf-connecting-ipv6 is absent, where ${where} writes the visitor's IPv6 address`, PSEUDO_HINT);
  }
  const v6 = context.single('cf-connecting-ipv6');
  if (!v6.ok) return v6.reason === 'missing' ? failure('missing', v6.message, PSEUDO_HINT) : v6;
  if (v6.ip.version !== 6) {
    return failure(
      'not-an-ip',
      (mask) => `cf-connecting-ipv6 is ${shownAddress(v6.ip, mask)}, not an IPv6 address, where ${where} writes the visitor's IPv6 address for pseudo IPv4 ${pseudo}`,
      'Cloudflare writes an IPv6 address there: something inside it changed the header.',
    );
  }
  context.note(() => `cf-connecting-ip ${pseudo} is pseudo IPv4 (Class E): answered from cf-connecting-ipv6 ${v6.ip.text}`);
  return v6;
}

const REMOVED = "Cloudflare sets cf-connecting-ip on every request it proxies, unless the Managed Transform 'Remove visitor IP headers' is on (turn it off), or the request didn't come through Cloudflare.";
const ADDED = 'Cloudflare refuses a request that carries its own cf-connecting-ip, and writes one line: a proxy inside added another.';

/** cf-connecting-ip, read strictly, with what Cloudflare's behaviour says about a failure. */
function readConnectingIp(context: ReadContext): ReadResult {
  const single = context.single('cf-connecting-ip');
  if (single.ok) return single;
  if (single.reason === 'missing') return failure('missing', single.message, REMOVED);
  if (single.reason === 'not-single') return failure('not-single', single.message, ADDED);
  return single;
}

/** cf-connecting-ip, cross-checked with the x-forwarded-for entry Cloudflare appends: the shared cursor's next one. */
function readEdge(context: ReadContext): ReadResult {
  const single = readConnectingIp(context);
  if (!single.ok) return single;
  if (context.own?.memo === VISITOR_RECORDED) return answer(context, single);
  const entry = context.cursor('x-forwarded-for').next();
  if (entry === undefined) {
    if (context.byRange) {
      // the group read Cloudflare's address by range, assuming a proxy inside wrote it after Cloudflare's own entry
      return failure(
        'conflict',
        `x-forwarded-for has no entry left for Cloudflare's, after an entry inside Cloudflare's ranges was read as ${context.hop.where}'s address`,
        "Without a peer, an entry inside Cloudflare's ranges is read as its address; a list that ends there didn't come through Cloudflare and your proxies.",
      );
    }
    context.note("x-forwarded-for has no entry left for Cloudflare's: cross-check skipped");
    return answer(context, single);
  }
  if (!entry.ok || entry.ip.text !== single.ip.text) {
    const shown = entry.ok ? (mask: boolean) => shownAddress(entry.ip, mask) : () => entry.shown;
    return failure('conflict', (mask) => `cf-connecting-ip ${shownAddress(single.ip, mask)} and ${entry.source} ${shown(mask)} disagree, where ${context.hop.where} writes the visitor in both`);
  }
  context.note(`its ${entry.source} agrees ✓`);
  return answer(context, single);
}

/**
 * Whether a failed secret counts as 'signed' for secret-rule-missing: cf-ray or cf-connecting-ip present, and the
 * address in the hop's place inside its `at`. Where that address can't be checked (no peer and no hop inside that
 * records it, as on Next.js; a walk that stopped before the hop; a tunnel without ranges), the signs alone.
 */
function signedEdge(context: SignedContext): boolean {
  const { request, own } = context;
  const signs = request.header('cf-ray') !== undefined || request.header('cf-connecting-ip') !== undefined;
  return signs && (own === undefined || own.inside || context.hop.definition.at.kind !== 'ranges');
}

/** Headers Cloudflare adds to every request it proxies, so a request with one passed it. */
const WITNESSES: readonly string[] = Object.freeze(['cf-connecting-ip', 'cf-ray']);

/** Read only under pseudo IPv4 (a Class E cf-connecting-ip), and listed so that no secret uses it. */
const READS: readonly string[] = Object.freeze(['cf-connecting-ipv6']);

/**
 * What the trace says of headers that reach the app under these hops and are never read. Not x-real-ip, which an inner
 * hop may write and read ('traefik' names it), nor cf-connecting-ipv6, which pseudo IPv4 reads.
 */
const NOT_READ: readonly NotRead[] = Object.freeze([
  { header: 'true-client-ip', why: "a visitor's value reaches the app unchanged on Cloudflare's Free plan, so it is never read" },
  { header: 'cf-pseudo-ipv4', why: 'only a Class E address in cf-connecting-ip triggers the IPv6 lookup' },
]);

/** An entry of a ranges list: a string, possibly comma-separated, or an IpRanges. */
function entriesOf(value: unknown): unknown[] {
  return Array.isArray(value) ? (value as unknown[]) : [value];
}

/** Whether a string, comma-separated, has `word` as an entry. */
function names(text: string, word: string): boolean {
  let start = 0;
  for (;;) {
    const comma = text.indexOf(',', start);
    if (text.slice(start, comma < 0 ? text.length : comma).trim() === word) return true;
    if (comma < 0) return false;
    start = comma + 1;
  }
}

/** The first or last address of a canonical CIDR, as a ParsedIp for classify(), which reads only version and words. */
function bound(cidr: string, last: boolean): ParsedIp {
  const slash = cidr.lastIndexOf('/');
  const network = parseIp(cidr.slice(0, slash), 'address') as ParsedIp;
  if (!last) return network;
  const prefix = Number(cidr.slice(slash + 1)) + (network.version === 4 ? 96 : 0);
  const words = network.words.map((word, i) => (word | ~wordMask(prefix, i)) >>> 0) as unknown as ParsedIp['words'];
  return { ok: true, version: network.version, text: '', words };
}

/**
 * The `ranges` option, checked: CIDRs (or ipRanges()) added to the shipped list. Refused, with what to do instead:
 * 'unix' and 'unchecked', a rangesFromEnv(), an empty list, every address, and reserved space. Cloudflare connects only
 * from global addresses, and checkEdgeOwn() reads a reserved address in its place as a sign that PROXY protocol is off.
 */
function extraRanges(value: unknown): { readonly extra: readonly IpRanges[] } | { readonly problems: readonly string[] } {
  const problems: string[] = [];
  for (const entry of entriesOf(value)) {
    if (isEnvRanges(entry)) problems.push("ranges can't be a rangesFromEnv(): Cloudflare's addresses are needed when the chain is created. Pass the CIDRs, or ipRanges().");
    for (const word of ['unix', 'unchecked']) {
      if (typeof entry === 'string' && names(entry, word)) problems.push(`ranges takes the addresses and CIDRs Cloudflare connects from, not '${word}'.`);
    }
  }
  if (problems.length > 0) return { problems };
  let ranges: IpRanges;
  try {
    ranges = ipRanges(value as RangeInput);
  } catch (error) {
    const listed = (error as { issues?: readonly { where: string; message: string }[] }).issues;
    if (!Array.isArray(listed)) throw error;
    return { problems: listed.map((issue) => `ranges ${issue.where} ${issue.message}`) };
  }
  if (ranges.cidrs.length === 0) return { problems: ["ranges is empty: leave it out to use Cloudflare's shipped list alone."] };
  for (const cidr of ranges.cidrs) {
    if (cidr.endsWith('/0')) {
      problems.push(`ranges ${quote(cidr)} is every address, so Cloudflare's address would check nothing: add only ranges Cloudflare connects from.`);
      continue;
    }
    const first = classify(bound(cidr, false));
    const last = classify(bound(cidr, true));
    const reserved = first.reserved ? first : last.reserved ? last : undefined;
    if (reserved !== undefined) {
      const what = reserved.class ?? reserved.name ?? 'reserved';
      problems.push(
        `ranges ${quote(cidr)} holds reserved addresses (${what}), and Cloudflare connects only from global ones. A load balancer or gateway in front of the app is a hop of its own, or its PROXY protocol is off.`,
      );
    }
  }
  return problems.length > 0 ? { problems } : { extra: [ranges] };
}

/** What describe() prints under these hops. */
const NOTES: readonly string[] = Object.freeze([
  "pseudo IPv4 'Overwrite headers': a Class E cf-connecting-ip is answered from cf-connecting-ipv6.",
  `${WORKER.text}, the address of every Worker on another zone that calls, is declared, never checked.`,
]);

/** The options object, checked: what it holds, and the problems with its shape and keys. */
function optionsOf(options: unknown, known: readonly string[], called: string): { readonly given: Record<string, unknown>; readonly issues: string[] } {
  if (options === undefined) return { given: {}, issues: [] };
  if (!isObject(options)) return { given: {}, issues: [`${called} takes { ${known.join(', ')} }, not ${shownOption(options)}.`] };
  return { given: options, issues: unknownKeys(options, known, called) };
}

/** The originSecret option, as src/secret.ts checks it. */
function secretOf(value: unknown, called: string, issues: string[]): SecretCheck | undefined {
  if (value === undefined) return undefined;
  const check = originSecretCheck(value, called);
  if ('problems' in check) {
    issues.push(...check.problems);
    return undefined;
  }
  return check.check;
}

/** What both hops declare: Cloudflare's edge writes the visitor in cf-connecting-ip and appends it to x-forwarded-for. */
const EDGE = {
  kind: 'hop',
  cloudflare: true,
  position: 'first',
  writes: Object.freeze({ single: 'cf-connecting-ip', list: 'x-forwarded-for' }),
  witnesses: WITNESSES,
  reads: READS,
  notRead: NOT_READ,
  read: readEdge,
} as const;

const CLOUDFLARE_OPTIONS = ['originSecret', 'ranges'];

/**
 * Cloudflare's edge, always hop 1. Reads cf-connecting-ip and compares it with the x-forwarded-for entry Cloudflare
 * appends, when that entry is there. Only a valid `originSecret`, a header a Transform Rule sets, can anchor this hop,
 * since every customer shares Cloudflare's ranges. `ranges` adds global ranges to the shipped list.
 */
export function cloudflare(options?: { originSecret?: OriginSecret | EnvOriginSecret; ranges?: RangeInput }): HopSpec {
  const { given, issues } = optionsOf(options, CLOUDFLARE_OPTIONS, 'cloudflare()');
  const added = given.ranges === undefined ? { extra: [] } : extraRanges(given.ranges);
  if ('problems' in added) issues.push(...added.problems);
  const compiled = compileAt(['cloudflare', ...('extra' in added ? added.extra : [])], { multiTenant: true });
  if ('problems' in compiled) issues.push(...compiled.problems);
  const secret = secretOf(given.originSecret, 'cloudflare()', issues);

  const definition: HopDefinition = {
    ...EDGE,
    name: 'cloudflare',
    named: 'cloudflare',
    at: 'at' in compiled ? compiled.at : { kind: 'none' },
    // its answer is cf-connecting-ip either way: reading its address by range only moves the cross-check
    readByRange: true,
    notes: NOTES,
    ...(secret === undefined ? {} : { secret }),
    ...(issues.length === 0 ? {} : { issues: Object.freeze(issues) }),
    checkOwn: checkEdgeOwn,
    signed: signedEdge,
  };
  return defineHop(Object.freeze(definition));
}

const TUNNEL_OPTIONS = ['at', 'originSecret'];

const TUNNEL_NOTES: readonly string[] = Object.freeze(["cloudflared adds no x-forwarded-for entry: the entry cross-checked is the one Cloudflare's edge appends.", ...NOTES]);

/**
 * A tunnel can't be the hop just outside a group, which would read cloudflared's address from what the proxies inside
 * appended. cloudflared itself adds no x-forwarded-for entry for a public hostname.
 */
function tunnelStartup(context: StartupContext): readonly string[] {
  const { chain, hop } = context;
  const group = chain.group;
  if (group === undefined) return [];
  const outside = chain.hops[group.index - 2];
  const nearest = outside?.coveredBy !== undefined ? chain.hops[group.index - 3] : outside;
  if (nearest !== hop) return [];
  return [`can't be the hop just outside a group (${group.where}) in this version: name the proxies after it with proxy(), or put a hop with its own at between them.`];
}

/**
 * Cloudflare's edge through cloudflared, always hop 1. `at` is cloudflared's address. This hop can't stand just outside
 * a group.
 */
export function cloudflareTunnel(options?: { at?: At; originSecret?: OriginSecret | EnvOriginSecret }): HopSpec {
  const { given, issues } = optionsOf(options, TUNNEL_OPTIONS, 'cloudflareTunnel()');
  const compiled = compileAt(given.at);
  if ('problems' in compiled) issues.push(...compiled.problems);
  const secret = secretOf(given.originSecret, 'cloudflareTunnel()', issues);

  const definition: HopDefinition = {
    ...EDGE,
    name: 'cloudflare-tunnel',
    named: 'cloudflare-tunnel',
    at: 'at' in compiled ? compiled.at : { kind: 'none' },
    notes: TUNNEL_NOTES,
    ...(secret === undefined ? {} : { secret }),
    ...(issues.length === 0 ? {} : { issues: Object.freeze(issues) }),
    startup: tunnelStartup,
    signed: signedEdge,
  };
  return defineHop(Object.freeze(definition));
}
