// describe() puts the setup in words for the boot log. It also runs the checks otherwise left to the first request, so
// a bad deployment fails at boot. These are every origin secret's ready(), the platform's first-use check, and check()
// on every rangesFromEnv() made so far in this global scope. Secrets are named by header and source, never by value.

import { ADDRESS_CLASSES_DATE, classify } from './address-classes.js';
import { CLOUDFLARE_DATE } from './data/cloudflare.js';
import { ClientIpConfigError } from './errors.js';
import { activeSecret, type CompiledChain, type CompiledHop, type SecretCheck, untilEnforced } from './hop.js';
import { allEnvRanges } from './internal/registry.js';
import { parseIp } from './ip.js';
import { bucketLines, declaredLine, proof, type Proof } from './never-checked.js';

interface Issue {
  readonly where: string;
  readonly message: string;
}

/** The width of a section's label: '  visitor   ' and the lines that continue it. */
const LABEL = 10;

function section(label: string, lines: readonly string[]): string[] {
  return lines.map((line, i) => `  ${(i === 0 ? label : '').padEnd(LABEL)}${line}`);
}

/** A sentence ending in a full stop, for joining messages. */
function sentence(text: string): string {
  const end = text.charCodeAt(text.length - 1);
  return end === 0x2e || end === 0x21 || end === 0x3f ? text : `${text}.`;
}

// ---- The hops ----

/** What a hop writes and where it connects from, generically: 'sets x-real-ip · at loopback'. */
function hopLine(hop: CompiledHop, chain: CompiledChain): string {
  const { definition } = hop;
  const at = definition.at;
  if (definition.kind === 'group') {
    return `any number of proxies at ${at.kind === 'ranges' ? at.label : 'its range'}, each appending x-forwarded-for`;
  }
  if (definition.kind === 'platform') {
    const reads = definition.reads ?? [];
    return `the whole chain${reads.length === 0 ? '' : `: reads ${reads.join(', ')}`}`;
  }
  const writes = definition.writes;
  const parts: string[] = [];
  if (writes?.single !== undefined) parts.push(`sets ${writes.single}`);
  if (writes?.list !== undefined) parts.push(`appends ${writes.list}`);
  const innermost = hop.index === chain.hops.length;
  let where: string;
  if (hop.coveredBy !== undefined) where = `covered by hop ${hop.coveredBy.index}`;
  else if (at.kind === 'ranges') where = `at ${at.label}`;
  else if (at.kind === 'unix') where = 'over a Unix socket';
  else if (at.kind === 'unchecked') where = "at 'unchecked'";
  else where = innermost ? "no at: its peer isn't checked" : 'no at';
  return parts.length === 0 ? where : `${parts.join(', ')} · ${where}`;
}

function hopLines(chain: CompiledChain): string[] {
  const width = Math.max(...chain.hops.map((hop) => hop.definition.name.length)) + 1;
  const lines: string[] = [];
  for (const hop of chain.hops) {
    const lead = `  ${hop.index} ${hop.definition.name.padEnd(width)}  `;
    lines.push(`${lead}${hopLine(hop, chain)}`);
    for (const note of hop.definition.notes ?? []) lines.push(`${' '.repeat(lead.length)}${note}`);
  }
  return lines;
}

// ---- The visitor, and what vouches ----

function visitorLine(chain: CompiledChain): string {
  const first = chain.hops[0];
  if (first === undefined) return '← the address from the request socket or the peer you supply';
  const { definition, where } = first;
  if (definition.kind === 'platform') {
    const reads = definition.reads ?? [];
    return reads.length === 0 ? `← what ${where} reads` : `← ${reads.join(', ')}, as ${where} reads them`;
  }
  const writes = definition.writes ?? {};
  const entry = writes.list === 'forwarded' ? 'element' : 'entry';
  if (writes.single !== undefined && writes.list !== undefined) return `← ${writes.single}, cross-checked with ${where}'s ${writes.list} ${entry}`;
  if (writes.single !== undefined) return `← ${writes.single}, which ${where} sets`;
  if (writes.list !== undefined) return `← ${writes.list}, the ${entry} ${where} appends`;
  return `← what ${where} records`;
}

/** A secret as describe() names it: 'origin secret x-origin-auth from CF_ORIGIN_SECRET (enforced), which hop 1 (cloudflare) sets'. */
function secretText(hop: CompiledHop, secret: SecretCheck): string {
  const source = secret.source === undefined ? '' : ` ${secret.source}`;
  const { variables } = secret;
  const mode =
    secret.mode() === 'enforced'
      ? `enforced${variables === undefined ? '' : ` by ${variables.enforce}`}`
      : `REPORT-ONLY${variables === undefined ? '' : ` until ${variables.enforce} is true`}, a failed check leaves any known answer declared`;
  return `origin secret ${secret.header}${source} (${mode}), which ${hop.where} sets`;
}

/** When the hop that vouches isn't hop 1: the proof reaches hop 1 through single-address `at`s. */
const OUTWARD = ', and each hop out records the next at its single address';

function checkedLine(chain: CompiledChain, withPeer: Proof, withoutPeer: Proof): string {
  if ('stop' in withPeer) return `never: ${withPeer.stop.why}. ${declaredLine(chain)}`;
  const vouch = withPeer.vouch;
  switch (vouch.by) {
    case 'socket':
      return "by the peer. Without a peer address the answer is unknown ('no-peer').";
    case 'platform':
      return vouch.hop.definition.named === 'next-dev'
        ? `by loopback, in development only: a loopback answer under ${vouch.hop.where}'s conditions. Any other answer is declared.`
        : `by the platform: ${vouch.hop.where}'s first-use check passed ✓`;
    case 'secret': {
      const secret = vouch.hop.definition.secret!;
      return `by a valid ${secretText(vouch.hop, secret)}${vouch.hop.index > 1 ? OUTWARD : ''}.${secret.mode() === 'enforced' ? ' Without it: unknown.' : ''}`;
    }
    case 'peer': {
      const { hop } = vouch;
      const at = hop.definition.at;
      const from = at.kind === 'unix' ? 'connects over the Unix socket' : `connects from ${at.kind === 'ranges' ? at.label : 'its address'}`;
      const without = 'stop' in withoutPeer ? ' Without a peer (Next.js route handlers, Server Actions, middleware): declared.' : '';
      return `by the peer: ${hop.where} ${from}${hop.index > 1 ? OUTWARD : ''}, on runtimes that hand over the peer.${without}`;
    }
  }
}

/** The secrets that don't vouch for hop 1, those that are off included. */
function secretLines(chain: CompiledChain, withPeer: Proof): string[] {
  const anchor = 'vouch' in withPeer && withPeer.vouch.by === 'secret' ? withPeer.vouch.hop : undefined;
  const lines: string[] = [];
  for (const hop of chain.hops) {
    const secret = hop.definition.secret;
    if (secret === undefined || hop === anchor) continue;
    if (secret.mode() === 'off') {
      const { value, enforce } = secret.variables!;
      lines.push(`origin secret ${secret.header} from ${value} is OFF, since no value is set, so the header isn't checked. Set ${value}, then ${enforce} to true to enforce it.`);
      continue;
    }
    lines.push(`${secretText(hop, secret)}.${secret.mode() === 'enforced' ? ' Without it: unknown.' : ''}`);
  }
  const hidden = chain.hops.map((hop) => hop.definition.secret?.variables?.hidden).find((why) => why !== undefined);
  if (hidden !== undefined) lines.push(`${hidden}.`);
  return lines;
}

function internalLines(chain: CompiledChain): string[] {
  const group = chain.group;
  if (group === undefined || group.definition.at.kind !== 'ranges') return [];
  const outermost = chain.hops[0]!;
  const secret = activeSecret(outermost);
  const witnesses = [...(secret === undefined ? [] : [secret.header]), ...(outermost.definition.witnesses ?? [])];
  const unless =
    witnesses.length === 0
      ? `, and nothing could show it passed ${outermost.where} (an origin secret there would)`
      : ` and none of ${witnesses.join(', ')} is present`;
  return [
    `x-forwarded-for ends inside ${group.definition.at.label}${unless}.`,
    "Declared: whatever reaches the app's port can claim it; NodePort/LoadBalancer SNAT or a hostPort lets the internet in.",
  ];
}

// ---- What is assumed ----

/** Whether a range list names loopback addresses. */
function hasLoopback(cidrs: readonly string[]): boolean {
  return cidrs.some((cidr) => {
    const parsed = parseIp(cidr.slice(0, cidr.lastIndexOf('/')), 'address');
    return parsed.ok && classify(parsed).class === 'loopback';
  });
}

function assumeLines(chain: CompiledChain): string[] {
  const lines: string[] = [];
  const n = chain.hops.length;
  for (const hop of chain.hops) {
    const { definition, where } = hop;
    const at = definition.at;
    if (definition.named !== undefined && definition.kind !== 'platform') lines.push(`${where} as the README lists it under "Each named hop assumes".`);
    if (at.kind === 'ranges' && definition.kind !== 'group' && hasLoopback(at.cidrs)) {
      const named = at.label === 'loopback' ? "at 'loopback'" : `at ${at.label}, on loopback`;
      lines.push(
        `${where} ${named}: anything else that connects from loopback on this host can pose as it (ssh -R/-L forwards, socat, Tailscale serve, a cloudflared on the host, rootless Docker's port forwarder, any local process).`,
      );
    } else if (at.kind === 'unix') {
      lines.push(
        `${where} at 'unix': anything that can open the socket file can pose as it. Give the file a mode that admits only the proxy's user, and listen only on the socket, since a peer passed without an address (Bun's requestIP() on a closed TCP request) counts as it.`,
      );
    } else if (at.kind === 'unchecked') {
      lines.push(`${where} at 'unchecked': a request that bypasses or loses ${where} chooses the answer.`);
    } else if (at.kind === 'none' && definition.kind === 'hop' && hop.index === n && hop.coveredBy === undefined) {
      lines.push(`${where} has no at: anything that reaches the app's port can pose as ${where}.`);
    }
  }
  if (chain.privateVisitors) lines.push('privateVisitors: private, loopback, link-local and CGNAT answers are usable, as on a LAN or VPN.');
  return lines;
}

// ---- First-use checks ----

/** Runs the secrets' and the platform's first-use checks: the problems, each under its hop. */
function firstUse(chain: CompiledChain): Issue[] {
  const issues: Issue[] = [];
  for (const hop of chain.hops) {
    const check = hop.definition.platformCheck;
    if (check !== undefined) {
      const problem = check();
      if (problem !== undefined) issues.push({ where: hop.where, message: `${sentence(problem)} Calls answer 'unknown:not-on-platform' meanwhile.` });
    }
    const secret = hop.definition.secret;
    if (secret !== undefined) {
      const problem = secret.ready();
      if (problem !== undefined) issues.push({ where: hop.where, message: `${sentence(problem)} Calls answer 'unknown:secret-unset' meanwhile.` });
    }
  }
  return issues;
}

/** check() on every rangesFromEnv() in this global scope: the labels that passed, and the problems. */
function envRanges(): { readonly passed: string[]; readonly issues: Issue[] } {
  const passed: string[] = [];
  const issues: Issue[] = [];
  // every call is checked, since each read its variable when first used and it may have changed since; a variable read
  // by several calls, or by several copies of the library, is listed once, and a problem they share is listed once
  const listed = new Set<string>();
  const add = (issue: Issue): void => {
    const key = `${issue.where}\n${issue.message}`;
    if (listed.has(key)) return;
    listed.add(key);
    issues.push(issue);
  };
  for (const ranges of allEnvRanges()) {
    let label = 'rangesFromEnv()';
    try {
      const found = ranges as { readonly label?: unknown; readonly check?: unknown };
      if (typeof found.label === 'string') label = found.label;
      if (typeof found.check !== 'function') continue;
      (found.check as () => void).call(ranges);
      if (!passed.includes(`${label} ✓`)) passed.push(`${label} ✓`);
    } catch (error) {
      const thrown = (error as { readonly issues?: unknown } | null)?.issues;
      if (Array.isArray(thrown) && thrown.length > 0) {
        for (const issue of thrown as { readonly where?: unknown; readonly message?: unknown }[]) add({ where: String(issue?.where ?? label), message: String(issue?.message ?? '') });
      } else {
        add({ where: label, message: 'check() failed.' });
      }
    }
  }
  return { passed, issues };
}

// ---- describe() ----

/** The boot log for `chain`; throws one ClientIpConfigError for every first-use check and rangesFromEnv() that fails. */
export function describe(chain: CompiledChain): string {
  const env = envRanges();
  const issues = [...firstUse(chain), ...env.issues];
  if (issues.length > 0) throw new ClientIpConfigError(issues, 'describe()');

  const n = chain.hops.length;
  const ends = untilEnforced(chain);
  const withPeer = proof(chain, true);
  const withoutPeer = proof(chain, false);
  const head =
    n === 0
      ? 'chain [], no HTTP proxy hops'
      : chain.platform !== undefined
        ? `chain ${chain.label}, the platform is the whole chain`
        : `${n} ${n === 1 ? 'hop' : 'hops'}, internet first`;
  const lines = [
    `@kldzj/client-ip: ${head}`,
    ...(n === 0 ? [] : hopLines(chain)),
    ...section('visitor', [visitorLine(chain)]),
    ...section('checked', [checkedLine(chain, withPeer, withoutPeer)]),
    ...section('secret', secretLines(chain, withPeer)),
    ...section(
      'declared',
      ends === undefined ? [] : [`accepted by clientIp() until ${ends} is true (untilEnforced). Whoever reaches the app past the proxy can choose the address.`],
    ),
    ...section('internal', internalLines(chain)),
    ...section('assumes', assumeLines(chain)),
    ...section('guard', chain.cloudflare ? [] : ["no Cloudflare hop: a request with cf-connecting-ip, cf-ray or cf-worker, or answered from Cloudflare's ranges, is unknown 'edge-address'."]),
    ...section('buckets', bucketLines(chain)),
    ...section('ranges', [[...env.passed, `address classes of ${ADDRESS_CLASSES_DATE}`, `Cloudflare list of ${CLOUDFLARE_DATE}`].join(' · ')]),
  ];
  return lines.join('\n');
}
