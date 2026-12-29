import assert from 'node:assert/strict';
import { test } from 'node:test';
import { type ClientIp, createClientIp } from '../src/client-ip';
import { ClientIpConfigError } from '../src/errors';
import type { Known } from '../src/explain';
import type { Hop } from '../src/hop';
import { caddy } from '../src/hops/caddy';
import { cloudflare, cloudflareTunnel } from '../src/hops/cloudflare';
import { proxies, proxy } from '../src/hops/proxy';
import { traefik } from '../src/hops/traefik';
import type { PeerOption } from '../src/request';
import { fromEnv, originSecretCheck } from '../src/secret';
import { type SimulateOptions, simulate } from '../src/testing';

// simulate() through the testing entry: the request (and peer) a declared chain delivers, round-tripped through the
// instance to the answer the chain gives it.

const VISITOR = '198.51.100.7';
const quiet = { onWarning: false } as const;

/** Runs `fn` with these environment variables set (undefined: unset), then puts the old values back. */
function withEnv<T>(vars: Record<string, string | undefined>, fn: () => T): T {
  const saved = Object.keys(vars).map((name) => [name, process.env[name]] as const);
  const put = (name: string, value: string | undefined): void => {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  };
  for (const [name, value] of Object.entries(vars)) put(name, value);
  try {
    return fn();
  } finally {
    for (const [name, value] of saved) put(name, value);
  }
}

function refusal(fn: () => unknown): ClientIpConfigError {
  try {
    fn();
  } catch (error) {
    assert.ok(error instanceof ClientIpConfigError, String(error));
    return error;
  }
  assert.fail('expected a ClientIpConfigError');
}

test('simulate() refuses when NODE_ENV is production', () => {
  const clientIp = createClientIp({ chain: [], ...quiet });
  const error = withEnv({ NODE_ENV: 'production' }, () => refusal(() => simulate(clientIp, { visitor: VISITOR, server: 'socket' })));
  assert.equal(error.issues.length, 1);
  assert.equal(error.issues[0]!.where, 'NODE_ENV');
  assert.match(error.issues[0]!.message, /production/);
});

test('chain [] under a socket server: the visitor is the peer, checked', () => {
  const clientIp = createClientIp({ chain: [], ...quiet });
  const simulated = simulate(clientIp, { visitor: VISITOR, server: 'socket' });
  assert.ok(simulated.request instanceof Request);
  assert.deepEqual(simulated.peer, { address: VISITOR });
  assert.equal(clientIp(simulated.request, simulated), VISITOR);
});

// ---- What each hop adds, at its fixed address ----

const SECRET = 'c2VjcmV0LXZhbHVlLWZvci10ZXN0cy0xMjM0NTY3OA';
const NEXT_SECRET = 'bmV4dC1zZWNyZXQtdmFsdWUtZm9yLXRlc3RzLTEyMzQ';
const ORIGIN = { header: 'x-origin-auth', value: SECRET };
const PROXY = { header: 'x-proxy-auth', value: SECRET };

/** The request's headers, as a plain record. */
function headersOf(request: Request): Record<string, string> {
  return Object.fromEntries(request.headers);
}

function explainOf(clientIp: ClientIp, simulated: { request: Request; peer?: unknown }): Known {
  const explained = clientIp.explain(simulated.request, simulated as PeerOption);
  assert.equal(explained.kind, 'known', explained.summary);
  return explained as Known;
}

test('cloudflare, traefik and a pod group: Cloudflare at 173.245.48.1, Traefik at the first host of the group', () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret: ORIGIN }), 'traefik', proxies({ at: '10.42.0.0/16' })], ...quiet });
  const simulated = simulate(clientIp, { visitor: VISITOR, server: 'socket' });
  const { 'cf-ray': ray, ...rest } = headersOf(simulated.request);
  // a ray id as Cloudflare sends it: 16 hex digits, a dash, the data centre
  assert.ok(ray !== undefined && ray.length > 17 && ray[16] === '-', ray);
  assert.deepEqual(rest, {
    'cf-connecting-ip': VISITOR,
    'x-forwarded-for': `${VISITOR}, 173.245.48.1`,
    'x-origin-auth': SECRET,
    'x-real-ip': '173.245.48.1',
  });
  assert.deepEqual(simulated.peer, { address: '10.42.0.1' });
  const explained = explainOf(clientIp, simulated);
  assert.deepEqual([explained.ip, explained.trust, explained.anchor], [VISITOR, 'checked', 'secret']);
  // Next.js hands over no peer: the group reads Cloudflare's address by range
  const next = simulate(clientIp, { visitor: VISITOR, server: 'next' });
  assert.equal('peer' in next, false);
  assert.equal(clientIp(next.request, next), VISITOR);
});

test("cloudflare alone under Next.js: Cloudflare's entry is the only one, so Next.js fills nothing", () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret: ORIGIN })], ...quiet });
  const simulated = simulate(clientIp, { visitor: VISITOR, server: 'next' });
  assert.equal(simulated.request.headers.get('x-forwarded-for'), VISITOR);
  assert.equal(clientIp(simulated.request, simulated), VISITOR);
});

test("cloudflare strips the visitor's x-real-ip and replaces a forged cf-connecting-ip", () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret: ORIGIN }), proxy({ name: 'nginx', writes: 'x-forwarded-for' })], ...quiet });
  const simulated = simulate(clientIp, {
    visitor: VISITOR,
    server: 'socket',
    sends: [
      ['X-Real-IP', '203.0.113.9'],
      ['cf-connecting-ip', '203.0.113.9'],
      ['x-forwarded-for', '203.0.113.9'],
    ],
  });
  const headers = headersOf(simulated.request);
  assert.equal(headers['x-real-ip'], undefined);
  assert.equal(headers['cf-connecting-ip'], VISITOR);
  assert.equal(headers['x-forwarded-for'], `203.0.113.9, ${VISITOR}, 173.245.48.1`);
  assert.deepEqual(simulated.peer, { address: '192.0.2.2' });
  assert.equal(clientIp(simulated.request, simulated), VISITOR);
});

test("cloudflare then nginx's x-real-ip line (Cloudflare's realip row)", () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret: ORIGIN }), proxy({ name: 'nginx', writes: 'x-real-ip' })], ...quiet });
  const simulated = simulate(clientIp, { visitor: VISITOR, server: 'next' });
  assert.equal(simulated.request.headers.get('x-real-ip'), '173.245.48.1');
  assert.equal(simulated.request.headers.get('x-forwarded-for'), VISITOR);
  assert.equal(clientIp(simulated.request, simulated), VISITOR);
});

test('cloudflare then caddy', () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret: ORIGIN }), 'caddy'], ...quiet });
  const simulated = simulate(clientIp, { visitor: VISITOR, server: 'next' });
  assert.equal(simulated.request.headers.get('x-forwarded-for'), `${VISITOR}, 173.245.48.1`);
  assert.equal(simulated.request.headers.get('x-real-ip'), null);
  assert.equal(clientIp(simulated.request, simulated), VISITOR);
});

test("cloudflareTunnel: cloudflared connects from its at and adds no x-forwarded-for entry", () => {
  const clientIp = createClientIp({ chain: [cloudflareTunnel({ at: '172.20.0.5', originSecret: ORIGIN })], ...quiet });
  const simulated = simulate(clientIp, { visitor: VISITOR, server: 'socket' });
  assert.equal(simulated.request.headers.get('x-forwarded-for'), VISITOR);
  assert.equal(simulated.request.headers.get('cf-connecting-ip'), VISITOR);
  assert.deepEqual(simulated.peer, { address: '172.20.0.5' });
  assert.equal(explainOf(clientIp, simulated).trust, 'checked');
  // without the secret, the peer anchors
  const bare = createClientIp({ chain: [cloudflareTunnel({ at: '172.20.0.5' })], ...quiet });
  const peered = simulate(bare, { visitor: VISITOR, server: 'socket' });
  assert.deepEqual([explainOf(bare, peered).trust, explainOf(bare, peered).anchor], ['checked', 'peer']);
});

test("traefik at its pinned address: the peer anchors, and it sets x-real-ip for an untrusted visitor", () => {
  const clientIp = createClientIp({ chain: [traefik({ at: '172.18.0.2' })], ...quiet });
  const simulated = simulate(clientIp, { visitor: VISITOR, server: 'socket', sends: [['x-forwarded-for', '203.0.113.9'], ['x-real-ip', '203.0.113.9']] });
  assert.equal(simulated.request.headers.get('x-forwarded-for'), VISITOR);
  assert.equal(simulated.request.headers.get('x-real-ip'), VISITOR);
  assert.deepEqual(simulated.peer, { address: '172.18.0.2' });
  assert.deepEqual([explainOf(clientIp, simulated).trust, explainOf(clientIp, simulated).anchor], ['checked', 'peer']);
});

test('traefik with a secret on a pod network, and a sidecar inside it', () => {
  const clientIp = createClientIp({ chain: [traefik({ at: '10.42.0.0/16', originSecret: PROXY }), proxy({ name: 'sidecar', writes: 'x-forwarded-for' })], ...quiet });
  const simulated = simulate(clientIp, { visitor: VISITOR, server: 'next' });
  assert.equal(simulated.request.headers.get('x-forwarded-for'), `${VISITOR}, 10.42.0.1`);
  assert.equal(simulated.request.headers.get('x-proxy-auth'), SECRET);
  assert.deepEqual([explainOf(clientIp, simulated).trust, explainOf(clientIp, simulated).anchor], ['checked', 'secret']);
});

test("nginx's x-real-ip line in front of traefik, which keeps a trusted peer's x-real-ip", () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: '192.0.2.10' }), traefik({ at: '172.18.0.2' })], ...quiet });
  const simulated = simulate(clientIp, { visitor: VISITOR, server: 'socket' });
  assert.equal(simulated.request.headers.get('x-real-ip'), VISITOR);
  assert.equal(simulated.request.headers.get('x-forwarded-for'), '192.0.2.10');
  assert.equal(clientIp(simulated.request, simulated), VISITOR);
});

test('caddy at its address, which replaces an untrusted x-forwarded-for', () => {
  const clientIp = createClientIp({ chain: [caddy({ at: '172.18.0.3' })], ...quiet });
  const simulated = simulate(clientIp, { visitor: VISITOR, server: 'socket', sends: [['x-forwarded-for', '203.0.113.9']] });
  assert.equal(simulated.request.headers.get('x-forwarded-for'), VISITOR);
  assert.deepEqual(simulated.peer, { address: '172.18.0.3' });
  assert.equal(clientIp(simulated.request, simulated), VISITOR);
});

test("proxy() rows: nginx at loopback, over a Unix socket, x-forwarded-for, both lines; HAProxy's forwarded", () => {
  const cases: [string, Hop, unknown, Record<string, string>][] = [
    ['nginx x-real-ip at loopback', proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' }), { address: '127.0.0.1' }, { 'x-real-ip': VISITOR }],
    ['nginx x-real-ip at unix', proxy({ name: 'nginx', writes: 'x-real-ip', at: 'unix' }), { transport: 'unix' }, { 'x-real-ip': VISITOR }],
    ['nginx x-forwarded-for', proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '192.0.2.10' }), { address: '192.0.2.10' }, { 'x-forwarded-for': `203.0.113.9, ${VISITOR}` }],
    [
      'nginx both lines',
      proxy({ name: 'nginx', writes: ['x-real-ip', 'x-forwarded-for'], at: '192.0.2.10' }),
      { address: '192.0.2.10' },
      { 'x-real-ip': VISITOR, 'x-forwarded-for': `203.0.113.9, ${VISITOR}` },
    ],
    ['haproxy forwarded', proxy({ name: 'haproxy', writes: 'forwarded', at: '192.0.2.11' }), { address: '192.0.2.11' }, { 'x-forwarded-for': '203.0.113.9', forwarded: `for=${VISITOR}` }],
  ];
  for (const [name, hop, peer, headers] of cases) {
    const clientIp = createClientIp({ chain: [hop], ...quiet });
    const simulated = simulate(clientIp, { visitor: VISITOR, server: 'socket', sends: [['x-forwarded-for', '203.0.113.9']] });
    assert.deepEqual(simulated.peer, peer, name);
    for (const [header, value] of Object.entries(headers)) assert.equal(simulated.request.headers.get(header), value, `${name}: ${header}`);
    const explained = explainOf(clientIp, simulated);
    assert.deepEqual([explained.ip, explained.trust, explained.anchor], [VISITOR, 'checked', 'peer'], name);
  }
});

test('an IPv6 visitor through HAProxy\'s forwarded line is quoted and bracketed', () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'haproxy', writes: 'forwarded', at: '192.0.2.11' })], ...quiet });
  const simulated = simulate(clientIp, { visitor: '2001:DB8:1:2::7', server: 'socket' });
  assert.equal(simulated.request.headers.get('forwarded'), 'for="[2001:db8:1:2::7]"');
  assert.equal(clientIp(simulated.request, simulated), '2001:db8:1:2::7');
  assert.equal(clientIp.bucket(simulated.request, simulated), '2001:db8:1:2::/64');
});

test('a hop without at uses 192.0.2.N, N its number; a hop with a range, its first host', () => {
  const chain = (at: string): Hop[] => [proxy({ name: 'edge', writes: 'x-forwarded-for', at }), proxy({ name: 'nginx', writes: 'x-forwarded-for', originSecret: PROXY })];
  const wide = createClientIp({ chain: chain('203.0.113.0/24'), ...quiet });
  const simulated = simulate(wide, { visitor: VISITOR, server: 'socket' });
  assert.equal(simulated.request.headers.get('x-forwarded-for'), `${VISITOR}, 203.0.113.1`);
  assert.deepEqual(simulated.peer, { address: '192.0.2.2' });
  // a range wider than one address stops the proof outward from nginx's secret
  assert.equal(explainOf(wide, simulated).trust, 'declared');
  const pinned = createClientIp({ chain: chain('203.0.113.5'), ...quiet });
  const next = simulate(pinned, { visitor: VISITOR, server: 'next' });
  assert.equal(next.request.headers.get('x-forwarded-for'), `${VISITOR}, 203.0.113.5`);
  assert.deepEqual([explainOf(pinned, next).trust, explainOf(pinned, next).anchor], ['checked', 'secret']);
  // IPv6 ranges too, and a /31 or /127 has no room for a network address of its own
  const v6 = createClientIp({ chain: [proxy({ name: 'lb', writes: 'x-forwarded-for', at: ['2001:db8:5::/48', '192.0.2.200/31'] })], ...quiet });
  assert.deepEqual(simulate(v6, { visitor: VISITOR, server: 'socket' }).peer, { address: '2001:db8:5::1' });
  const pair = createClientIp({ chain: [proxy({ name: 'lb', writes: 'x-forwarded-for', at: '192.0.2.200/31' })], ...quiet });
  assert.deepEqual(simulate(pair, { visitor: VISITOR, server: 'socket' }).peer, { address: '192.0.2.200' });
});

test('secrets from the environment: the first value of a rotation, as the switched rule sends it', () => {
  withEnv({ SIM_SECRET: SECRET, SIM_SECRET_NEXT: NEXT_SECRET }, () => {
    const clientIp = createClientIp({ chain: [cloudflare({ originSecret: { header: 'x-origin-auth', value: fromEnv('SIM_SECRET', 'SIM_SECRET_NEXT') } })], ...quiet });
    const simulated = simulate(clientIp, { visitor: VISITOR, server: 'next' });
    assert.equal(simulated.request.headers.get('x-origin-auth'), SECRET);
    assert.equal(clientIp(simulated.request, simulated), VISITOR);
  });
});

test('an unset secret is refused, naming the hop and the variable', () => {
  withEnv({ SIM_UNSET: undefined }, () => {
    const clientIp = createClientIp({ chain: [cloudflare({ originSecret: { header: 'x-origin-auth', value: fromEnv('SIM_UNSET') } })], ...quiet });
    const error = refusal(() => simulate(clientIp, { visitor: VISITOR, server: 'next' }));
    assert.equal(error.issues[0]!.where, 'hop 1 (cloudflare)');
    assert.match(error.issues[0]!.message, /SIM_UNSET/);
  });
});

// ---- Platforms ----

test("vercel: Vercel's three headers, checked by the platform, though this isn't a deployment", () => {
  withEnv({ VERCEL: undefined, VERCEL_ENV: undefined, VERCEL_REGION: undefined }, () => {
    const clientIp = createClientIp({ chain: ['vercel'], ...quiet });
    const simulated = simulate(clientIp, { visitor: VISITOR, server: 'next', sends: [['x-forwarded-for', '203.0.113.9']] });
    assert.deepEqual(headersOf(simulated.request), { 'x-forwarded-for': VISITOR, 'x-real-ip': VISITOR, 'x-vercel-forwarded-for': VISITOR });
    assert.deepEqual([explainOf(clientIp, simulated).trust, explainOf(clientIp, simulated).anchor], ['checked', 'platform']);
    // the same headers in a Request simulate() didn't make: the platform check runs, and fails here
    const forged = new Request('https://app.example/', { headers: headersOf(simulated.request) });
    assert.equal(clientIp.bucket(forged), 'unknown:not-on-platform');
    assert.equal(clientIp(simulated.request, simulated), VISITOR);
  });
});

test('cloudflare-worker: cf-connecting-ip, checked by the platform outside a Worker', () => {
  const clientIp = createClientIp({ chain: ['cloudflare-worker'], ...quiet });
  const simulated = simulate(clientIp, { visitor: '2001:db8::7', server: 'next' });
  assert.equal(simulated.request.headers.get('cf-connecting-ip'), '2001:db8::7');
  assert.ok(simulated.request.headers.get('cf-ray'));
  assert.equal(clientIp(simulated.request, simulated), '2001:db8::7');
  assert.equal(clientIp.bucket(new Request('https://app.example/', { headers: headersOf(simulated.request) })), 'unknown:not-on-platform');
});

test('next-dev: Host localhost:3000, and Next.js fills x-forwarded-for with the loopback visitor', () => {
  withEnv({ NODE_ENV: 'development' }, () => {
    const clientIp = createClientIp({ chain: ['next-dev'], ...quiet });
    const simulated = simulate(clientIp, { visitor: '127.0.0.1', server: 'next', sends: [['sec-fetch-site', 'same-origin']] });
    assert.deepEqual(headersOf(simulated.request), { host: 'localhost:3000', 'sec-fetch-site': 'same-origin', 'x-forwarded-for': '127.0.0.1' });
    const explained = explainOf(clientIp, simulated);
    assert.deepEqual([explained.trust, explained.anchor], ['checked', 'dev-loopback']);
    assert.equal(clientIp.internal(simulated.request, simulated), true);
    // a page on another site is declared
    const crossSite = simulate(clientIp, { visitor: '127.0.0.1', server: 'next', sends: [['sec-fetch-site', 'cross-site']] });
    assert.equal(explainOf(clientIp, crossSite).trust, 'declared');
  });
});

// ---- Bypasses and what the chain can't check ----

test('via: entering at a later hop skips the secret; straight at the app fails the peer check', () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret: ORIGIN }), 'traefik', proxies({ at: '10.42.0.0/16' })], ...quiet });
  const bypass = simulate(clientIp, { visitor: VISITOR, server: 'socket', via: 2, sends: [['cf-connecting-ip', '203.0.113.9']] });
  assert.equal(bypass.request.headers.get('x-origin-auth'), null);
  assert.equal(bypass.request.headers.get('x-forwarded-for'), VISITOR);
  assert.equal(clientIp.bucket(bypass.request, bypass), 'unknown:secret-failed');

  const pinned = createClientIp({ chain: [traefik({ at: '172.18.0.2' })], ...quiet });
  const direct = simulate(pinned, { visitor: VISITOR, server: 'socket', via: 'app', sends: [['x-forwarded-for', '203.0.113.9']] });
  assert.deepEqual(direct.peer, { address: VISITOR });
  assert.equal(pinned.bucket(direct.request, direct), 'unknown:peer-check-failed');
});

test('what the chain makes of it is the answer: chain [] under Next.js has no peer', () => {
  const clientIp = createClientIp({ chain: [], ...quiet });
  const simulated = simulate(clientIp, { visitor: VISITOR, server: 'next' });
  assert.equal(simulated.request.headers.get('x-forwarded-for'), VISITOR);
  assert.equal(clientIp.bucket(simulated.request, simulated), 'unknown:no-peer');
});

test('simulate() lists every problem with its options', () => {
  const clientIp = createClientIp({ chain: ['traefik'], ...quiet });
  const error = refusal(() =>
    simulate(clientIp, { visitor: '010.1.1.1', server: 'node', sends: [['bad name', 'x'], ['x-ok', 'line\nbreak']], via: 2, extra: true } as unknown as SimulateOptions),
  );
  assert.deepEqual(
    error.issues.map((issue) => issue.where),
    ['extra', 'visitor', 'server', 'sends[0]', 'sends[1]', 'via'],
  );
  assert.equal(refusal(() => simulate((() => undefined) as unknown as ClientIp, { visitor: VISITOR, server: 'next' })).issues[0]!.where, 'clientIp');
  assert.equal(refusal(() => simulate(createClientIp({ chain: [], ...quiet }), { visitor: VISITOR, server: 'next', via: 1 })).issues[0]!.where, 'via');
  assert.deepEqual(refusal(() => simulate(clientIp, { visitor: {}, server: 'next', sends: {} } as unknown as SimulateOptions)).issues, [
    { where: 'visitor', message: "must be an IP address, such as '198.51.100.7', not an object." },
    { where: 'sends', message: 'is a list of [name, value] pairs, not an object.' },
  ]);
});

test("a secret check gives simulate() its value outside production only", () => {
  const made = originSecretCheck({ header: 'x-proxy-auth', value: [SECRET, NEXT_SECRET] }, 'proxy()');
  assert.ok('check' in made);
  assert.equal(made.check.simulated?.(), SECRET);
  withEnv({ NODE_ENV: 'production' }, () => assert.equal(made.check.simulated?.(), undefined));
});

test('an unspecified visitor and a hole in sends are refused', () => {
  const clientIp = createClientIp({ chain: [], ...quiet });
  for (const visitor of ['0.0.0.0', '::']) {
    assert.equal(refusal(() => simulate(clientIp, { visitor, server: 'socket' })).issues[0]!.where, 'visitor', visitor);
  }
  // eslint-disable-next-line no-sparse-arrays
  const sparse = [, ['x-a', '1']] as unknown as SimulateOptions['sends'];
  assert.deepEqual(refusal(() => simulate(clientIp, { visitor: VISITOR, server: 'socket', sends: sparse })).issues.map((issue) => issue.where), ['sends[0]']);
});

test('platform hops carry the visitor, not a made-up address, to the app', () => {
  const clientIp = createClientIp({ chain: ['cloudflare-worker'], ...quiet });
  const next = simulate(clientIp, { visitor: VISITOR, server: 'next' });
  assert.equal(next.request.headers.get('x-forwarded-for'), VISITOR);
  assert.deepEqual(simulate(clientIp, { visitor: VISITOR, server: 'socket' }).peer, { address: VISITOR });
});

test("Next.js keeps an empty x-forwarded-for the client sent, and fills nothing for a Unix socket", () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'unix' })], ...quiet });
  const unix = simulate(clientIp, { visitor: VISITOR, server: 'next' });
  assert.equal(unix.request.headers.get('x-forwarded-for'), null);
  assert.equal('peer' in unix, false);
  const direct = simulate(createClientIp({ chain: [], ...quiet }), { visitor: VISITOR, server: 'next', sends: [['x-forwarded-for', '']] });
  assert.equal(direct.request.headers.get('x-forwarded-for'), '');
});
