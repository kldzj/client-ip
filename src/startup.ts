// createClientIp()'s checks of the options and of the chain as a whole. Every problem becomes an issue of one
// ClientIpConfigError. Each SecretCheck checks its own header name (src/secret.ts), and a hop's `startup` hook adds
// what only that hop knows.

import { ClientIpConfigError, type ClientIpWarning } from './errors.js';
import {
  type AtSpec,
  type CompiledChain,
  type CompiledHop,
  HOP_NAMES,
  type HopDefinition,
  type HopName,
  type HopSpec,
  hopDefinition,
  otherVersion,
  quote,
  shownOption,
} from './hop.js';
import { caddy } from './hops/caddy.js';
import { cloudflare, cloudflareTunnel } from './hops/cloudflare.js';
import { cloudflareWorker, nextDev, vercel } from './hops/platforms.js';
import { traefik } from './hops/traefik.js';
import { registryRefusal } from './internal/registry.js';
import { type IpRanges, ipRanges } from './ranges.js';
import { DEFAULT_IPV6_PREFIX, ipv6PrefixProblem } from './rate-limit-key.js';
import { onWarningProblem } from './warnings.js';

/** The most hops a chain has. */
const MAX_HOPS = 16;

const OPTIONS = ['chain', 'ipv6Prefix', 'declaredBuckets', 'untilEnforced', 'privateVisitors', 'onWarning'];

type Settings = Pick<CompiledChain, 'ipv6Prefix' | 'declaredBuckets' | 'untilEnforced' | 'privateVisitors'>;

/** What each name in a chain stands for: the hop function called without options. */
const NAMED: Readonly<Record<HopName, () => HopSpec>> = {
  cloudflare: () => cloudflare(),
  'cloudflare-tunnel': () => cloudflareTunnel(),
  'cloudflare-worker': () => cloudflareWorker(),
  traefik: () => traefik(),
  caddy: () => caddy(),
  vercel: () => vercel(),
  'next-dev': () => nextDev(),
};

/** Names that aren't hops, with what to do instead. */
const NOT_HOPS: Readonly<Record<string, string>> = {
  nginx:
    "isn't a named hop: what nginx writes depends on one config line. Copy it: proxy({ name: 'nginx', writes: 'x-real-ip' }) for `proxy_set_header X-Real-IP $remote_addr;`, writes: 'x-forwarded-for' for `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`, with its address in at.",
  haproxy:
    "isn't a named hop: what HAProxy writes depends on its config. Copy it: proxy({ name: 'haproxy', writes: 'x-forwarded-for' }) for `option forwardfor`, writes: 'forwarded' for `option forwarded`, with its address in at.",
  fly:
    "isn't a named hop. With Fly's HTTP handler, use proxy({ name: 'Fly Proxy', writes: 'fly-client-ip' }) for 'declared' answers only. Plain TCP adds no Fly-Client-IP. For HTTP over TCP, accept PROXY protocol only from Fly Proxy. If the decoded source is the visitor, use chain: [] and pass the result of proxyProtocolPeer() as peer.",
};

interface Issue {
  readonly where: string;
  readonly message: string;
}

export interface Compiled {
  readonly chain: CompiledChain;
  readonly onWarning: ((warning: ClientIpWarning) => void) | false | undefined;
}

/** How many edits (insert, delete, replace) turn a into b; for "did you mean". */
function distance(a: string, b: string): number {
  let previous = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const current = [i];
    for (let j = 1; j <= b.length; j++) current[j] = Math.min(previous[j]! + 1, current[j - 1]! + 1, previous[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
    previous = current;
  }
  return previous[b.length]!;
}

/** A hop the chain names: its definition, or the issue that it isn't one. */
function resolve(value: unknown, where: string): { definition: HopDefinition } | { issues: Issue[] } {
  if (typeof value === 'string') {
    const name = value as HopName;
    if (HOP_NAMES.includes(name)) {
      try {
        const definition = hopDefinition(NAMED[name]());
        if (definition !== undefined) return { definition };
        return { issues: [{ where, message: "isn't available: its hop function returned no hop." }] };
      } catch (error) {
        const issues = (error as { issues?: readonly Issue[] } | null)?.issues;
        if (error instanceof ClientIpConfigError && Array.isArray(issues)) return { issues: issues.map((issue) => ({ where, message: `${issue.where}: ${issue.message}` })) };
        throw error;
      }
    }
    const lower = value.toLowerCase();
    if (NOT_HOPS[lower] !== undefined) return { issues: [{ where, message: NOT_HOPS[lower] }] };
    if (lower.length <= 24) {
      const near = HOP_NAMES.filter((named) => distance(lower, named) <= 2);
      if (near.length > 0) return { issues: [{ where, message: `is not a hop. Did you mean '${near[0]}'?` }] };
    }
    return {
      issues: [{ where, message: `is not a hop: use one of ${HOP_NAMES.map((named) => `'${named}'`).join(', ')}, or proxy({ name, writes, at }) for any other proxy.` }],
    };
  }
  const definition = hopDefinition(value);
  if (definition !== undefined) return { definition };
  return { issues: [{ where, message: `is ${shownOption(value)}, not a hop: use a hop name such as 'traefik', or a hop function such as proxy().` }] };
}

/** Whether two compiled ranges overlap: one holds the other's network address. */
function overlaps(a: IpRanges, b: IpRanges): boolean {
  const network = (cidr: string): string => cidr.slice(0, cidr.lastIndexOf('/'));
  return a.cidrs.some((cidr) => b.has(network(cidr))) || b.cidrs.some((cidr) => a.has(network(cidr)));
}

/** Whether every range of `a` lies inside `b`. */
function inside(a: IpRanges, b: IpRanges): boolean {
  // a CIDR lies inside b when its first and last addresses do; its first is its network, and b's ranges are
  // CIDR-aligned, so a CIDR inside b is inside one of b's CIDRs that is no longer than it
  return a.cidrs.every((cidr) => {
    const slash = cidr.lastIndexOf('/');
    const length = Number(cidr.slice(slash + 1));
    const ipv4 = cidr.indexOf(':') < 0;
    return b.cidrs.some((outer) => {
      const outerSlash = outer.lastIndexOf('/');
      const outerLength = Number(outer.slice(outerSlash + 1));
      if (ipv4 !== (outer.indexOf(':') < 0) || outerLength > length) return false;
      return ipRanges(outer).has(cidr.slice(0, slash));
    });
  });
}

/** What duplicate hops are told apart by: the hop's range, or its group's when it is covered. */
function rangeKey(hop: { definition: HopDefinition; covered: boolean }, group: HopDefinition | undefined): string {
  const at: AtSpec = hop.covered && group !== undefined ? group.at : hop.definition.at;
  return at.kind === 'ranges' ? [...at.cidrs].sort().join(',') : at.kind;
}

/** Whether `options.chain`'s hop at `index` (0-based) is covered by a group right after it. */
function isCovered(definitions: readonly HopDefinition[], index: number): boolean {
  const hop = definitions[index];
  const next = definitions[index + 1];
  return hop !== undefined && next !== undefined && next.kind === 'group' && index + 1 === definitions.length - 1 && hop.at.kind === 'none' && hop.kind === 'hop';
}

/**
 * Checks `options` and compiles its chain, or throws one ClientIpConfigError listing every problem: the options, each
 * hop's own problems, and the checks of the whole chain.
 */
export function compileOptions(options: unknown): Compiled {
  if (typeof options !== 'object' || options === null || Array.isArray(options)) {
    throw new ClientIpConfigError([{ where: 'options', message: `must be an object with a chain, such as { chain: [] }, not ${shownOption(options)}.` }], 'createClientIp()');
  }
  const record = options as Record<string, unknown>;
  const issues: Issue[] = [];
  for (const key of Object.keys(record)) {
    if (OPTIONS.includes(key)) continue;
    const near = OPTIONS.find((option) => distance(key.toLowerCase(), option.toLowerCase()) <= 2);
    issues.push({ where: quote(key), message: near === undefined ? `isn't an option: createClientIp() takes ${OPTIONS.join(', ')}.` : `isn't an option. Did you mean ${near}?` });
  }
  const ipv6Prefix = record.ipv6Prefix === undefined ? DEFAULT_IPV6_PREFIX : record.ipv6Prefix;
  const prefixProblem = ipv6PrefixProblem(ipv6Prefix);
  if (prefixProblem !== undefined) issues.push({ where: 'ipv6Prefix', message: `${prefixProblem}.` });
  const { declaredBuckets = 'peer' } = record;
  if (declaredBuckets !== 'peer' && declaredBuckets !== 'address') {
    issues.push({ where: 'declaredBuckets', message: `must be 'peer' or 'address', received ${shownOption(declaredBuckets)}.` });
  }
  if (record.untilEnforced !== undefined && record.untilEnforced !== 'accept-declared') {
    issues.push({ where: 'untilEnforced', message: `must be 'accept-declared' or left out, not ${shownOption(record.untilEnforced)}.` });
  }
  if (record.privateVisitors !== undefined && typeof record.privateVisitors !== 'boolean') {
    issues.push({ where: 'privateVisitors', message: `must be true or false, not ${shownOption(record.privateVisitors)}.` });
  }
  const warningProblem = onWarningProblem(record.onWarning);
  if (warningProblem !== undefined) issues.push({ where: 'onWarning', message: `${warningProblem}.` });
  const refusal = registryRefusal('createClientIp()');
  if (refusal !== undefined) issues.push({ where: 'registry', message: `${refusal}.` });

  const chainValue = record.chain;
  const settings: Settings = {
    ipv6Prefix: prefixProblem === undefined ? (ipv6Prefix as number) : DEFAULT_IPV6_PREFIX,
    declaredBuckets: declaredBuckets === 'address' ? 'address' : 'peer',
    untilEnforced: record.untilEnforced === 'accept-declared',
    privateVisitors: record.privateVisitors === true,
  };
  let hops: CompiledHop[] = [];
  let reads = new Set<string>();
  if (!Array.isArray(chainValue)) {
    issues.push({ where: 'chain', message: `must be an array of hops from the internet inward, such as [cloudflare({ originSecret }), 'traefik'] or [] for an app that faces the internet, not ${shownOption(chainValue)}.` });
  } else if (chainValue.length > MAX_HOPS) {
    issues.push({ where: 'chain', message: `has ${chainValue.length} hops; at most ${MAX_HOPS} are allowed.` });
  } else {
    // A hop that doesn't resolve stands in as a placeholder, so that every other rule is still checked; issues about a
    // placeholder itself are left out, as its own issue says what is wrong.
    const placeholders = new Set<string>();
    const definitions = chainValue.map((value: unknown, i: number) => {
      const name = typeof value === 'string' ? quote(value) : (hopDefinition(value)?.name ?? '?');
      const result = resolve(value, `hop ${i + 1} (${name})`);
      if ('definition' in result) return result.definition;
      issues.push(...result.issues);
      placeholders.add(`hop ${i + 1} (${name})`);
      const placeholder: HopDefinition = { name, kind: 'hop', at: { kind: 'unchecked' }, writes: { list: 'x-forwarded-for' } };
      return placeholder;
    });
    const built = build(definitions);
    reads = built.reads;
    issues.push(...rules(built.hops, reads, settings).filter((issue) => !placeholders.has(issue.where)));
    hops = built.hops;
    // a hop that is itself wrong may be the one with the secret, and its own issue says what to fix
    if (settings.untilEnforced && placeholders.size === 0 && hops.every((hop) => hop.definition.issues === undefined && otherVersion(hop.definition.secret, '') === undefined)) issues.push(...untilEnforcedIssues(hops));
  }
  if (issues.length > 0) throw new ClientIpConfigError(ordered(issues), 'the chain');

  const group = hops.length > 0 && hops[hops.length - 1]!.definition.kind === 'group' ? hops[hops.length - 1] : undefined;
  const platform = hops.length === 1 && hops[0]!.definition.kind === 'platform' ? hops[0] : undefined;
  const chain: CompiledChain = Object.freeze({
    hops: Object.freeze(hops),
    label: `[${hops.map((hop) => hop.definition.name).join(', ')}]`,
    group,
    platform,
    cloudflare: hops.some((hop) => hop.definition.cloudflare === true),
    reads,
    ...settings,
  });
  return { chain, onWarning: record.onWarning as Compiled['onWarning'] };
}

/** untilEnforced needs one switch that ends it. */
function untilEnforcedIssues(hops: readonly CompiledHop[]): Issue[] {
  const secrets = hops.filter((hop) => hop.definition.secret !== undefined);
  const [first] = secrets;
  if (secrets.length === 1 && first!.definition.secret!.variables !== undefined) return [];
  const why =
    first === undefined
      ? 'no hop has one'
      : secrets.length === 1
        ? `${first.where}'s is given another way, so nothing in the environment would end it`
        : `${secrets.map((hop) => hop.where).join(' and ')} have one each, so it is unclear which would end it`;
  return [{ where: 'untilEnforced', message: `needs a chain with exactly one origin secret, from originSecretFromEnv(): ${why}.` }];
}

/** The issues in the order the chain has them: the options first, then hop by hop, each hop's in the order found. */
function ordered(issues: readonly Issue[]): Issue[] {
  const rank = (issue: Issue): number => {
    if (!issue.where.startsWith('hop ')) return 0;
    const number = Number.parseInt(issue.where.slice(4), 10);
    return Number.isNaN(number) ? 0 : number;
  };
  return issues.map((issue, i) => ({ issue, i, rank: rank(issue) })).sort((a, b) => a.rank - b.rank || a.i - b.i).map(({ issue }) => issue);
}

/** The compiled hops, and every header the chain reads. */
function build(definitions: readonly HopDefinition[]): { hops: CompiledHop[]; reads: Set<string> } {
  const hops: CompiledHop[] = [];
  const last = definitions.length - 1;
  definitions.forEach((definition, i) => {
    hops.push({ index: i + 1, where: `hop ${i + 1} (${definition.name})`, definition, coveredBy: undefined });
  });
  // a hop just before the innermost group, without a range of its own, is covered by it
  const group = hops[last];
  if (group !== undefined && group.definition.kind === 'group' && isCovered(definitions, last - 1)) {
    const covered = hops[last - 1]!;
    hops[last - 1] = { ...covered, coveredBy: group };
  }
  const reads = new Set<string>();
  for (const { definition } of hops) {
    if (definition.writes?.single !== undefined) reads.add(definition.writes.single);
    if (definition.writes?.list !== undefined) reads.add(definition.writes.list);
    for (const name of definition.reads ?? []) reads.add(name.toLowerCase());
    for (const name of definition.witnesses ?? []) reads.add(name.toLowerCase());
    for (const { header } of definition.notRead ?? []) reads.add(header.toLowerCase());
  }
  return { hops: hops.map((hop) => Object.freeze(hop)), reads };
}

/** The checks of a chain whose hops all resolved. */
function rules(hops: readonly CompiledHop[], reads: ReadonlySet<string>, settings: Settings): Issue[] {
  const issues: Issue[] = [];
  const add = (hop: CompiledHop, message: string): void => {
    issues.push({ where: hop.where, message });
  };
  const n = hops.length;
  const groupHop = n > 0 && hops[n - 1]!.definition.kind === 'group' ? hops[n - 1] : undefined;

  for (const hop of hops) for (const message of hop.definition.issues ?? []) add(hop, message);

  // order
  hops.forEach((hop, i) => {
    const { definition } = hop;
    if (definition.position === 'first' && i !== 0) {
      add(hop, `must be hop 1: the chain runs from the internet inward, and ${definition.name} is outermost. Did you mean [${definition.name === 'cloudflare' ? 'cloudflare({ originSecret })' : `'${definition.name}'`}, …]?`);
    }
    if ((definition.position === 'alone' || definition.kind === 'platform') && n > 1) {
      add(hop, `is the whole chain: use ['${definition.name}'] alone, with no hop in front of it or behind it.`);
    }
    if (definition.kind === 'group' && i !== n - 1) {
      const next = hops[i + 1]!;
      add(
        hop,
        next.definition.kind === 'group'
          ? `is followed by another group (${next.where}): merge them into one proxies({ at: [...] }).`
          : `must be the innermost hop: anything after a group would be inside its range. Move ${next.where} in front of it.`,
      );
    }
  });
  const seen: { hop: CompiledHop; name: string; range: string }[] = [];
  for (const hop of hops) {
    if (hop.definition.kind !== 'hop') continue;
    const name = hop.definition.name.toLowerCase();
    const range = rangeKey({ definition: hop.definition, covered: hop.coveredBy !== undefined }, groupHop?.definition);
    const twin = seen.find((other) => other.name === name && other.range === range);
    if (twin !== undefined) add(hop, `appears twice with the same range as ${twin.hop.where}, so the trace can't tell them apart: give each copy its own at.`);
    seen.push({ hop, name, range });
  }

  // ranges
  hops.forEach((hop, i) => {
    const { at } = hop.definition;
    if (hop.definition.kind !== 'hop') return;
    if (at.kind === 'unix' && i !== n - 1) {
      add(hop, "at 'unix' is only for the innermost hop, which connects to the app over a Unix socket.");
    }
    if (at.kind === 'none' && i !== n - 1 && hop.coveredBy === undefined) {
      const recorder = hops[i + 1]!;
      const writes = recorder.definition.writes;
      const header = writes?.single ?? writes?.list ?? 'its header';
      add(hop, `is recorded in ${header} by ${recorder.where}, so it needs a range: its own addresses in at, or at: 'unchecked' (a request that bypasses it then chooses the answer).`);
    }
  });

  // groups
  if (groupHop !== undefined) {
    const groupAt = groupHop.definition.at;
    if (n === 1) {
      add(groupHop, "can't be the outermost hop: nothing in front of it records where the request came from. Put the hops in front of your proxies first, such as [cloudflare({ originSecret }), proxies({ at })].");
    } else if (groupAt.kind === 'ranges') {
      const outside = hops[n - 2]!;
      let nearest: CompiledHop | undefined = outside;
      const outsideAt = outside.definition.at;
      // an at inside the group's range is one the group already covers: say so, and look past it
      const coveredAnyway = outsideAt.kind === 'ranges' && !outsideAt.multiTenant && inside(outsideAt.ranges, groupAt.ranges);
      if (coveredAnyway) add(outside, `at ${quote(outsideAt.label)} lies inside the group's ${groupAt.label}, which already covers it. Remove the at.`);
      if (outside.coveredBy !== undefined || coveredAnyway) {
        const writes = outside.definition.writes;
        if (writes?.list !== 'x-forwarded-for') {
          add(outside, `is covered by ${groupHop.where}, so its record must be in x-forwarded-for, where the group reads; it writes ${writes?.single ?? writes?.list ?? 'nothing'}. Give it its own at.`);
        }
        nearest = hops[n - 3];
        if (nearest === undefined) {
          add(outside, `is covered by ${groupHop.where}, so a hop outside both must stand in front of it, recorded in x-forwarded-for: nothing else tells the visitor's entry from your proxies'.`);
        }
      }
      if (nearest !== undefined) {
        const at = nearest.definition.at;
        if (at.kind === 'unchecked' || at.kind === 'none') {
          add(
            nearest,
            `is the hop just outside the group (${groupHop.where}), so it needs its own address in at, outside ${groupAt.label}.` +
              (at.kind === 'unchecked' ? ` 'unchecked' can't be used here: an address inside ${groupAt.label} would pass for one of your proxies, and an entry the visitor wrote would become the answer.` : ''),
          );
        } else if (at.kind === 'ranges' && overlaps(at.ranges, groupAt.ranges)) {
          add(nearest, `at ${quote(at.label)} overlaps the group's ${groupAt.label}: an address in both can't be told apart. Its range must lie outside the group's.`);
        }
      }
    }
  }

  // shared edges, the multiTenant ranges
  const shared = [ipRanges('cloudflare'), ...hops.flatMap((hop) => (hop.definition.at.kind === 'ranges' && hop.definition.at.multiTenant ? [hop.definition.at.ranges] : []))];
  const edges = ipRanges(shared[0]!, ...shared.slice(1));
  for (const hop of hops) {
    const { at } = hop.definition;
    if (at.kind !== 'ranges' || at.multiTenant) continue;
    if (overlaps(at.ranges, edges)) {
      add(hop, `at ${quote(at.label)} overlaps Cloudflare's ranges, which every Cloudflare customer shares. If Cloudflare is in front, start the chain with cloudflare().`);
    }
  }

  // single headers, where no inner hop may overwrite an outer hop's record
  hops.forEach((hop, i) => {
    const single = hop.definition.writes?.single;
    if (single === undefined) return;
    const outer = hops.slice(0, i).find((other) => other.definition.writes?.single === single);
    if (outer !== undefined) add(hop, `writes ${single}, which ${outer.where} writes too: the inner hop replaces the outer one's record. Each single-address header records one hop.`);
  });

  // secret headers, and two hops setting one
  const secretHeaders = new Map<string, CompiledHop>();
  for (const hop of hops) {
    const secret = hop.definition.secret;
    if (secret === undefined) continue;
    const other = otherVersion(secret, 'createClientIp()');
    if (other !== undefined) {
      add(hop, other);
      continue;
    }
    for (const message of secret.problems({ reads, cloudflare: hop.definition.cloudflare === true })) add(hop, message);
    const twin = secretHeaders.get(secret.header);
    if (twin !== undefined) add(hop, `sets the origin secret header ${secret.header}, which ${twin.where} sets too: the inner hop overwrites the outer one's value. Give each its own header.`);
    else secretHeaders.set(secret.header, hop);
  }

  // what only a hop knows
  const draft = draftChain(hops, reads, settings);
  for (const hop of hops) for (const message of hop.definition.startup?.({ chain: draft, hop }) ?? []) add(hop, message);

  return issues;
}

/** The chain as startup hooks see it, before the options are final. */
function draftChain(hops: readonly CompiledHop[], reads: ReadonlySet<string>, settings: Settings): CompiledChain {
  const n = hops.length;
  return {
    hops,
    label: `[${hops.map((hop) => hop.definition.name).join(', ')}]`,
    group: n > 0 && hops[n - 1]!.definition.kind === 'group' ? hops[n - 1] : undefined,
    platform: n === 1 && hops[0]!.definition.kind === 'platform' ? hops[0] : undefined,
    cloudflare: hops.some((hop) => hop.definition.cloudflare === true),
    reads,
    ...settings,
  };
}
