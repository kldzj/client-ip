// Hops built through the contract alone (src/hop.ts): a secret that stands in for src/secret.ts, a proxy with that
// secret, a Cloudflare-like edge that uses every hook Cloudflare needs, and a platform. They test the contract and the
// walk; the named hops have tests of their own.

import {
  type AtSpec,
  compileAt,
  defineHop,
  failure,
  type HopDefinition,
  type HopSpec,
  normaliseWrites,
  type ReadResult,
  type SecretCheck,
  type SecretFailure,
  shownAddress,
  type WritesSpec,
} from '../../src/hop';
import { parseIp } from '../../src/ip';

/** A secret 32 characters or longer, as base64url. */
export const SECRET = 'c2VjcmV0LXZhbHVlLWZvci10ZXN0cy0xMjM0NTY3OA';

export interface FakeSecret extends SecretCheck {
  readonly failures: SecretFailure[];
}

/**
 * A SecretCheck comparing with one value. `unset` makes it 'secret-unset'; `problems` stands in for the header-name
 * check.
 */
export function fakeSecret(header: string, options: { enforce?: boolean; unset?: string; problems?: readonly string[]; value?: string } = {}): FakeSecret {
  const failures: SecretFailure[] = [];
  const value = options.value ?? SECRET;
  return {
    header,
    mode: () => (options.enforce === false ? 'report-only' : 'enforced'),
    enforce: options.enforce !== false,
    failures,
    problems: () => options.problems ?? [],
    ready: () => options.unset,
    matches: (given) => given === value,
    failed: (context) => void failures.push(context),
  };
}

function at(value: unknown, multiTenant = false): AtSpec {
  const compiled = compileAt(value, { multiTenant });
  if ('problems' in compiled) throw new Error(compiled.problems.join(' '));
  return compiled.at;
}

function writes(value: unknown): WritesSpec {
  const normalised = normaliseWrites(value);
  if ('problems' in normalised) throw new Error(normalised.problems.join(' '));
  return normalised.writes;
}

/** proxy() with a SecretCheck of the test's own, as proxy({ originSecret }) builds with the real one. */
export function secretProxy(options: { name: string; writes: unknown; at?: unknown; secret: SecretCheck }): HopSpec {
  return defineHop(Object.freeze({ name: options.name, kind: 'hop', writes: writes(options.writes), at: at(options.at), secret: options.secret }));
}

/** Any definition, for startup tests. */
export function hop(definition: Omit<Partial<HopDefinition>, 'at'> & { name: string; at?: unknown }): HopSpec {
  const { at: given, ...rest } = definition;
  return defineHop(Object.freeze({ kind: 'hop', ...rest, at: typeof given === 'object' && given !== null && 'kind' in given ? (given as AtSpec) : at(given) } as HopDefinition));
}

/** The Worker address Cloudflare's cross-zone subrequests arrive as. */
const WORKER = parseIp('2a06:98c0:3600::103', 'address');

/**
 * A Cloudflare-like edge: cf-connecting-ip cross-checked with its x-forwarded-for entry, Cloudflare's list as a
 * multi-tenant `at`, read by range before a group, the exception for its own address when its secret is valid,
 * a short list skipping the cross-check (a conflict after a reading by range), and the Worker address declared.
 */
export function edge(options: { secret?: SecretCheck; ranges?: string } = {}): HopSpec {
  const definition: HopDefinition = {
    name: 'edge',
    kind: 'hop',
    cloudflare: true,
    position: 'first',
    writes: { single: 'cf-connecting-ip', list: 'x-forwarded-for' },
    reads: ['cf-connecting-ipv6'],
    at: at(options.ranges === undefined ? 'cloudflare' : ['cloudflare', options.ranges], true),
    readByRange: true,
    witnesses: ['cf-connecting-ip', 'cf-ray'],
    notRead: [{ header: 'x-real-ip', why: "the inner hop's peer, not the visitor" }],
    ...(options.secret === undefined ? {} : { secret: options.secret }),
    checkOwn(context) {
      if (context.inside) return { ok: true };
      if (context.secret !== 'valid') return { ok: false };
      const visitor = parseIp(context.request.header('cf-connecting-ip') ?? '', 'header');
      if (visitor.ok && visitor.text === context.own.address.text) {
        context.warn({ code: 'misconfigured', reason: 'hop-check-failed', message: 'the hop recorded the visitor' });
        return { ok: true, kept: true, memo: 'skip' };
      }
      context.warn({ code: 'cloudflare-range-miss', message: `edge connected from ${context.own.address.text}` });
      return { ok: true, kept: true };
    },
    read(context): ReadResult {
      const single = context.single('cf-connecting-ip');
      if (!single.ok) return single;
      if (context.own?.memo !== 'skip') {
        const entry = context.cursor('x-forwarded-for').next();
        if (entry === undefined) {
          if (context.byRange) return failure('conflict', 'x-forwarded-for is too short for the edge entry after a reading by range');
          context.note('x-forwarded-for too short for the edge entry: cross-check skipped');
        } else if (!entry.ok || entry.ip.text !== single.ip.text) {
          return failure('conflict', (mask) => `cf-connecting-ip ${shownAddress(single.ip, mask)} and ${entry.source} ${entry.ok ? shownAddress(entry.ip, mask) : entry.shown} disagree`);
        } else {
          context.note(`its ${entry.source} agrees ✓`);
        }
      }
      if (WORKER.ok && single.ip.text === WORKER.text) return { ...single, declared: true };
      return single;
    },
    signed(context) {
      const signs = context.request.header('cf-ray') !== undefined || context.request.header('cf-connecting-ip') !== undefined;
      return signs && context.own !== undefined && context.own.inside;
    },
  };
  return defineHop(Object.freeze(definition));
}

/** A platform hop: the whole chain, reading x-client-ip, checked by `onPlatform`. */
export function platform(options: { onPlatform: boolean; loopbackDev?: boolean }): HopSpec {
  let checked: string | undefined | null = null;
  const definition: HopDefinition = {
    name: 'platform',
    kind: 'platform',
    position: 'alone',
    at: { kind: 'none' },
    reads: ['x-client-ip'],
    platformCheck: () => {
      if (checked === null) checked = options.onPlatform ? undefined : 'PLATFORM is not set, so this is not the platform';
      return checked;
    },
    read(context) {
      const single = context.single('x-client-ip');
      if (!single.ok) return single;
      if (options.loopbackDev === true && single.ip.text === '127.0.0.1') return { ...single, vouched: true, anchor: 'dev-loopback', privateExempt: true, internal: true };
      return { ...single, vouched: true, anchor: 'platform' };
    },
  };
  return defineHop(Object.freeze(definition));
}
