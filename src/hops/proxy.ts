// proxy() and proxies(): any other proxy or CDN, and a group of your own proxies. The reference implementations of the
// hop contract (src/hop.ts): proxy() declares everything and leaves reading to the generic walk; proxies() is the group.

import {
  type At,
  compileAt,
  defineHop,
  type EnvOriginSecret,
  HOP_NAMES,
  type HopDefinition,
  type HopSpec,
  nameProblem,
  normaliseWrites,
  type OriginSecret,
  quote,
  type SecretCheck,
  shownOption,
  unknownKeys,
  type Writes,
  type WritesSpec,
} from '../hop.js';
import type { RangeInput } from '../ranges.js';
import { originSecretCheck } from '../secret.js';

/** Headers whose product keeps a visitor's value unless configured otherwise. */
const PITFALLS: Readonly<Record<string, string>> = {
  'fastly-client-ip':
    'which Fastly keeps when a visitor sends it. In vcl_recv: if (fastly.ff.visits_this_service == 0 && req.restarts == 0) { set req.http.Fastly-Client-IP = client.ip; }, and give the hop an origin secret.',
  'x-azure-clientip':
    "which Azure Front Door documents as one a visitor can overwrite. Read the x-forwarded-for entry Front Door appends instead (writes: 'x-forwarded-for'), with an origin secret set by a Rules Engine action.",
};

/** A name that is one of the named hops' (case-insensitive), which proxy() and proxies() may not take. */
function namedHop(name: string): string | undefined {
  const lower = name.toLowerCase();
  return HOP_NAMES.find((named) => named === lower);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

const PROXY_OPTIONS = ['name', 'writes', 'at', 'originSecret'];

/**
 * Any other proxy or CDN: the header its config line writes, its own address, and a secret it sets. `writes` can't be a
 * cf-* header, since only Cloudflare writes those. Use cloudflare() or cloudflareTunnel() for Cloudflare.
 * createClientIp() reports bad options with the chain's other problems.
 */
export function proxy(options: { name: string; writes: Writes; at?: At; originSecret?: OriginSecret | EnvOriginSecret }): HopSpec {
  const issues: string[] = [];
  if (!isObject(options)) {
    const refused: HopDefinition = { name: 'proxy', kind: 'hop', at: { kind: 'none' }, issues: Object.freeze([`proxy() takes { name, writes, at, originSecret }, not ${shownOption(options)}.`]) };
    return defineHop(Object.freeze(refused));
  }
  issues.push(...unknownKeys(options, PROXY_OPTIONS, 'proxy()'));
  const nameIssue = nameProblem(options.name);
  const name = nameIssue === undefined ? (options.name as string) : 'proxy';
  if (nameIssue !== undefined) issues.push(nameIssue);
  else {
    const named = namedHop(name);
    if (named !== undefined) {
      issues.push(
        named === 'cloudflare' || named === 'cloudflare-tunnel' || named === 'cloudflare-worker' || named === 'vercel' || named === 'next-dev'
          ? `name ${quote(name)} is a named hop's: use '${named}' instead of proxy().`
          : `name ${quote(name)} is a named hop's: use '${named}', or ${named}({ at, originSecret }), which carry its behaviour.`,
      );
    }
  }

  let writes: WritesSpec | undefined;
  if (options.writes === undefined) issues.push("needs writes: the header its config line writes, such as 'x-forwarded-for' or 'x-real-ip'.");
  else {
    const normalised = normaliseWrites(options.writes);
    if ('problems' in normalised) issues.push(...normalised.problems);
    else writes = normalised.writes;
  }

  const compiled = compileAt(options.at);
  if ('problems' in compiled) issues.push(...compiled.problems);

  let secret: SecretCheck | undefined;
  if (options.originSecret !== undefined) {
    const check = originSecretCheck(options.originSecret, 'proxy()');
    if ('problems' in check) issues.push(...check.problems);
    else secret = check.check;
  }

  const pitfall = writes?.single !== undefined ? PITFALLS[writes.single] : undefined;
  const header = writes?.single;
  const definition: HopDefinition = {
    name,
    kind: 'hop',
    at: 'at' in compiled ? compiled.at : { kind: 'none' },
    ...(writes === undefined ? {} : { writes }),
    ...(secret === undefined ? {} : { secret }),
    ...(issues.length === 0 ? {} : { issues: Object.freeze(issues) }),
    ...(pitfall === undefined
      ? {}
      : {
          firstUse: (context) =>
            context.warn({ code: 'header-pitfall', key: `${name} ${header}`, message: `${context.hop.where} writes ${header}, ${pitfall}` }),
        }),
  };
  return defineHop(Object.freeze(definition));
}

const PROXIES_OPTIONS = ['at', 'name'];

/** Zero or more of your own proxies, each appending its peer to x-forwarded-for, all with addresses in `at`. */
export function proxies(options: { at: RangeInput; name?: string }): HopSpec {
  const issues: string[] = [];
  if (!isObject(options)) {
    const refused: HopDefinition = { name: 'proxies', kind: 'group', at: { kind: 'none' }, writes: { list: 'x-forwarded-for' }, issues: Object.freeze([`proxies() takes { at, name }, not ${shownOption(options)}.`]) };
    return defineHop(Object.freeze(refused));
  }
  issues.push(...unknownKeys(options, PROXIES_OPTIONS, 'proxies()'));
  let name = 'proxies';
  if (options.name !== undefined) {
    const problem = nameProblem(options.name);
    if (problem !== undefined) issues.push(problem);
    else {
      name = options.name as string;
      const named = namedHop(name);
      if (named !== undefined) issues.push(`name ${quote(name)} is a named hop's: give the group a name of its own, such as 'pod network'.`);
    }
  }
  let at: HopDefinition['at'] = { kind: 'none' };
  if (options.at === undefined) issues.push("needs at: the range your proxies connect from, such as '10.42.0.0/16'.");
  else if (options.at === 'unix' || options.at === 'unchecked') issues.push(`at '${options.at}' can't be a group's: a group is read by its range. Give the range its proxies connect from.`);
  else {
    const compiled = compileAt(options.at);
    if ('problems' in compiled) issues.push(...compiled.problems);
    else at = compiled.at;
  }
  const definition: HopDefinition = {
    name,
    kind: 'group',
    writes: { list: 'x-forwarded-for' },
    at,
    ...(issues.length === 0 ? {} : { issues: Object.freeze(issues) }),
  };
  return defineHop(Object.freeze(definition));
}
