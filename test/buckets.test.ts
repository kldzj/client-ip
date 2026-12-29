import assert from 'node:assert/strict';
import { test } from 'node:test';
import { type ClientIp, type ClientIpOptions, createClientIp } from '../src/client-ip';
import { ClientIpConfigError } from '../src/errors';
import { cloudflare, cloudflareTunnel } from '../src/hops/cloudflare';
import { proxies, proxy } from '../src/hops/proxy';
import { traefik } from '../src/hops/traefik';
import { proxyProtocolPeer } from '../src/proxy-protocol';
import { forgetWarnings } from '../src/warnings';
import type { PeerOption, RequestLike } from '../src/request';
import { simulate } from '../src/simulate';
import { hop, SECRET } from './helpers/hops';

const visitor = '198.51.100.7';
const edge = '173.245.48.1';
const pod = '10.42.0.5';
const worker = '2a06:98c0:3600::103';
const auth = { header: 'x-origin-auth', value: SECRET };
const rollout = { ...auth, enforce: false };
const nginx = proxy({ name: 'nginx', writes: 'x-real-ip' });
const soft = proxy({ name: 'nginx', writes: 'x-real-ip', originSecret: rollout });
const pinned = proxy({ name: 'nginx', writes: 'x-real-ip', at: pod });
const headers = { 'x-real-ip': visitor };
const fetch = new Headers(headers);
const node = { headers, socket: { remoteAddress: pod } };
const peer = (address: string) => ({ peer: { address } });

function make(chain: ClientIpOptions['chain'], options?: Partial<ClientIpOptions>): ClientIp {
  return createClientIp({ chain, onWarning: false, ...options });
}

function expectBucket(clientIp: ClientIp, request: RequestLike, expected: string, options?: PeerOption) {
  assert.equal(clientIp.bucket(request, options), expected);
  const answer = clientIp.explain(request, options);
  assert.equal(answer.bucket, expected, answer.trace);
  assert.ok(answer.trace.split('\n').some((line) => line.trim().split(/ +/).join(' ') === 'bucket ' + expected), answer.trace);
  return answer;
}

test('declaredBuckets validates both spellings and collects every problem', () => {
  for (const bad of [false, null, 0, {}, ['peer'], 'Peer', 'per-address', '']) {
    assert.throws(
      () => createClientIp({ chain: [], declaredBuckets: bad as never, ipv6Prefix: 0, privateVisitors: 1 as never }),
      (error: unknown) => error instanceof ClientIpConfigError &&
        ['declaredBuckets', 'ipv6Prefix', 'privateVisitors'].every((name) => error.issues.some(({ where }) => where === name)),
    );
  }
  assert.throws(() => createClientIp({ chain: [], declaredBucket: 'peer' } as never), /Did you mean declaredBuckets/);
});

for (const declaredBuckets of [undefined, 'peer', 'address'] as const) {
  const options = { declaredBuckets };
  const perAddress = declaredBuckets === 'address';
  const declared = perAddress ? 'declared:' + visitor : 'declared';
  const unverified = perAddress ? 'unverified:' + visitor : 'unverified';
  const byPeer = perAddress ? declared : 'peer:' + pod;
  const failed = perAddress ? unverified : 'unverified:peer:' + pod;

  test('bucket table, including mixed Pages and App Router requests, ' + (declaredBuckets ?? 'default'), () => {
    const mixed = make([pinned], options);
    expectBucket(mixed, node, visitor);
    expectBucket(mixed, fetch, declared);
    expectBucket(mixed, new Headers(), 'unknown:missing');
    const loose = make([nginx], options);
    expectBucket(loose, node, byPeer);
    expectBucket(loose, fetch, declared);
    const report = make([soft], options);
    expectBucket(report, fetch, unverified);
    const explained = expectBucket(report, node, failed);
    assert.ok(explained.summary.endsWith(' · bucket ' + failed), explained.summary);
    expectBucket(report, new Headers({ ...headers, [auth.header]: SECRET }), visitor);
    const group = make([traefik({ at: '192.0.2.1', originSecret: rollout }), proxies({ at: '10.42.0.0/16' })], options);
    expectBucket(group, new Headers({ 'x-forwarded-for': '10.42.0.9' }), 'internal', peer(pod));
    expectBucket(group, new Headers({ 'x-forwarded-for': visitor + ', 192.0.2.1, 10.42.0.8' }), failed, peer(pod));
    const local = expectBucket(make([], options), fetch, 'fd00::/64', peer('fd00::7'));
    assert.equal(local.kind, 'known');
    assert.equal(local.usable, false);
  });

  test('rotating a declared visitor changes the address key and only the opt-in bucket, ' + (declaredBuckets ?? 'default'), () => {
    for (const first of [nginx, proxy({ name: 'nginx', writes: 'x-real-ip', at: 'unchecked' }), soft]) {
      const clientIp = make([first], options);
      for (const server of ['socket', 'next'] as const) {
        const buckets = new Set<string>();
        for (const ip of [visitor, '203.0.113.8', '203.0.113.20']) {
          const sent = simulate(clientIp, { visitor: pod, via: 'app', server, sends: [['x-real-ip', ip], ['x-forwarded-for', '192.0.2.10']] });
          const answer = clientIp.explain(sent.request, sent);
          assert.equal(answer.kind, 'known', answer.summary);
          assert.deepEqual([answer.ip, answer.key, answer.trust], [ip, ip, 'declared']);
          assert.equal(clientIp.bucket(sent.request, sent), answer.bucket);
          buckets.add(answer.bucket);
        }
        assert.equal(buckets.size, perAddress ? 3 : 1);
      }
    }
  });

  test('Worker and report-only precedence, ' + (declaredBuckets ?? 'default'), () => {
    const cf = cloudflare({ originSecret: rollout });
    const pass = make([cf, traefik()], options);
    const request = new Headers({ 'cf-connecting-ip': worker, 'x-forwarded-for': worker + ', ' + edge, [auth.header]: SECRET });
    const network = '2a06:98c0:3600::/64';
    const shared = perAddress ? 'declared:' + network : byPeer;
    expectBucket(pass, request, shared, peer(pod));
    const other = '2a06:98c0:3600::104';
    expectBucket(pass, new Headers({ 'cf-connecting-ip': other, 'x-forwarded-for': other + ', ' + edge, [auth.header]: SECRET }), network, peer(pod));
    const tunnel = make([cloudflareTunnel({ originSecret: auth })], options);
    const single = new Headers({ 'cf-connecting-ip': worker, 'x-forwarded-for': worker, [auth.header]: SECRET });
    expectBucket(tunnel, single, shared, peer(pod));
    const platform = make(['cloudflare-worker'], options);
    const simulated = simulate(platform, { visitor: worker, server: 'next' });
    expectBucket(platform, simulated.request, shared, peer(pod));
    request.delete(auth.header);
    const missing = perAddress ? 'unverified:' + network : failed;
    expectBucket(pass, request, missing, peer(pod));
    const inner = (enforce: boolean) => traefik({ originSecret: { ...auth, header: 'x-proxy-auth', enforce } });
    expectBucket(make([cf, inner(false)], options), request, missing, peer(pod));
    expectBucket(make([cf, inner(true)], options), request, 'unknown:secret-failed', peer(pod));
    request.set('x-forwarded-for', visitor + ', ' + edge);
    expectBucket(pass, request, 'unknown:conflict', peer(pod));
    expectBucket(make([soft], options), request, 'unknown:edge-address', peer(pod));
    const unset = cloudflare({ originSecret: { ...rollout, value: () => undefined } });
    expectBucket(make([unset, traefik()], options), request, 'unknown:secret-unset', peer(pod));
  });
}

test('the effective peer can differ from both the socket and the last forwarded address', () => {
  const clientIp = make([nginx]);
  const decoded = proxyProtocolPeer({ version: 2, command: 'proxy', transport: 'tcp', family: 'ipv4', source: { address: '192.0.2.12' } });
  expectBucket(clientIp, node, 'peer:192.0.2.12', { peer: decoded });
  for (const override of [null, undefined, { transport: 'unix' }, { destroyed: true }, { address: 'bad' }]) {
    expectBucket(clientIp, node, 'declared', { peer: override });
  }
  const chain = make([cloudflare(), traefik({ at: pod })]);
  const request = new Headers({ 'cf-connecting-ip': visitor, 'x-forwarded-for': visitor + ', ' + edge });
  expectBucket(chain, request, 'peer:' + pod, peer(pod));
  expectBucket(chain, request, 'declared');
  expectBucket(chain, request, 'unknown:not-an-ip', peer('bad'));
  expectBucket(chain, request, 'unknown:no-peer', { peer: null });
});

test('never-checked includes the report-only exception for an inner secret', () => {
  for (const declaredBuckets of ['peer', 'address'] as const) {
    const notes: string[] = [];
    const clientIp = make([cloudflare(), traefik({ originSecret: rollout })], {
      declaredBuckets, onWarning(warning) { if (warning.code === 'never-checked') notes.push(warning.message); },
    });
    const request = new Headers({ 'cf-connecting-ip': visitor, 'x-forwarded-for': visitor + ', ' + edge });
    const suffix = declaredBuckets === 'address' ? ':' + visitor : '';
    expectBucket(clientIp, request, 'unverified' + suffix);
    request.set(auth.header, SECRET);
    expectBucket(clientIp, request, 'declared' + suffix);
    assert.equal(notes.length, 1);
    assert.match(notes[0]!, declaredBuckets === 'address' ? /'unverified:<key>' instead/ : /'unverified' instead/);
  }
});

test('a direct caller gets one bucket from any IPv4 loopback source', () => {
  for (const [first, bucket] of [[nginx, 'peer:127.0.0.0/8'], [soft, 'unverified:peer:127.0.0.0/8']] as const) {
    const clientIp = make([first]);
    for (const source of ['127.0.0.1', '127.0.0.2', '127.1.2.3', '::ffff:127.0.0.9', '::ffff:7f00:1']) {
      expectBucket(clientIp, { headers, socket: { remoteAddress: source } }, bucket);
      expectBucket(clientIp, fetch, bucket, peer(source));
    }
  }
});

test('link-local peers share their block\'s key whatever ipv6Prefix is', () => {
  for (const options of [{}, { ipv6Prefix: 56 }, { ipv6Prefix: 128 }]) {
    const clientIp = make([nginx], options);
    for (const [source, key] of [
      ['fe80::a%lo', 'fe80::/10'], ['fe80::b%eth0', 'fe80::/10'], ['fe80::1:2:3:4', 'fe80::/10'],
      ['fe80:1::1', 'fe80::/10'], ['febf::1', 'fe80::/10'],
      ['169.254.1.1', '169.254.0.0/16'], ['169.254.200.9', '169.254.0.0/16'], ['::ffff:169.254.3.4', '169.254.0.0/16'],
    ] as const) {
      expectBucket(clientIp, { headers, socket: { remoteAddress: source } }, 'peer:' + key);
      expectBucket(clientIp, fetch, 'peer:' + key, peer(source));
    }
  }
});

test('ULA and ::1 peers keep their full address, other IPv4 peers their own key, global IPv6 peers group by ipv6Prefix', () => {
  for (const [options, network, wide] of [
    [{}, '2001:db8:1:2::/64', '2001:db8:1:ff::/64'],
    [{ ipv6Prefix: 56 }, '2001:db8:1::/56', '2001:db8:1::/56'],
  ] as const) {
    const clientIp = make([nginx], options);
    for (const [raw, key] of [
      ['fd00:1::1', 'fd00:1::1'], ['fd00:1::2', 'fd00:1::2'], ['::1', '::1'], ['::1%lo', '::1'],
      ['2001:db8:1:2::7', network], ['2001:db8:1:2:ffff::7', network], ['2001:db8:1:ff::a', wide],
      ['192.0.2.12', '192.0.2.12'], ['192.0.2.13', '192.0.2.13'], ['10.0.0.1', '10.0.0.1'], ['100.64.0.1', '100.64.0.1'],
      ['::ffff:192.0.2.12', '192.0.2.12'], ['64:ff9b::192.0.2.12', '192.0.2.12'],
    ] as const) expectBucket(clientIp, fetch, 'peer:' + key, peer(raw));
  }
});

test('each call observes its request and supplied peer only once, in either order', () => {
  for (const explainFirst of [true, false]) {
    const clientIp = make([proxy({ name: 'nginx', writes: 'x-real-ip', at: '10.42.0.0/16' })], { onWarning() { throw new Error('sink'); } });
    let requests = 0;
    let peers = 0;
    const changing = { get headers() { requests++; return headers; } };
    const options = { get peer() { return { address: ++peers === 1 ? pod : '10.42.0.6' }; } };
    const explain = () => clientIp.explain(changing, options).bucket;
    const bucket = () => clientIp.bucket(changing, options);
    assert.equal(explainFirst ? explain() : bucket(), 'peer:' + pod);
    assert.deepEqual([requests, peers], [1, 1]);
    assert.equal(explainFirst ? bucket() : explain(), 'peer:10.42.0.6');
    assert.deepEqual([requests, peers], [2, 2]);
  }
});

test('a Node request remembers the first socket reading, a supplied socket can close between calls', () => {
  const clientIp = make([soft]);
  const socket = { remoteAddress: pod as string | undefined, destroyed: false };
  const request = { headers, socket };
  const open = clientIp.explain(request);
  assert.equal(open.bucket, 'unverified:peer:' + pod);
  assert.equal(clientIp.bucket(request, { peer: socket }), open.bucket);
  socket.remoteAddress = undefined;
  socket.destroyed = true;
  expectBucket(clientIp, request, open.bucket);
  expectBucket(clientIp, request, 'unverified', { peer: socket });
});

test('secret comparisons, group witnesses, summary and trace use the first observation', () => {
  const outer = proxy({ name: 'edge', writes: 'x-forwarded-for', at: '192.0.2.1', originSecret: auth });
  const group = make([outer, proxies({ at: '10.42.0.0/16' })]);
  const direct = make([outer]);
  for (const [first, expected] of [[undefined, 'absent'], ['guess', 'invalid']] as const) {
    for (const clientIp of [group, direct]) {
      let reads = 0;
      const request = { headers: {
        'x-forwarded-for': '10.42.0.9',
        get 'x-origin-auth'() { return ++reads === 1 ? first : SECRET; },
      } };
      const answer = clientIp.explain(request, peer(clientIp === group ? pod : '192.0.2.1'));
      assert.equal(reads, 1);
      if (clientIp === group && first === undefined) {
        assert.equal(answer.bucket, 'internal');
      } else {
        assert.equal(answer.bucket, 'unknown:secret-failed');
        assert.ok(answer.trace.includes('x-origin-auth ' + expected + ' ✗'), answer.trace);
        assert.ok(answer.summary.includes(first === undefined ? ' is absent' : ' is not valid'), answer.summary);
      }
    }
  }
});

test('a Node secret header named get keeps its first reading during request detection', () => {
  const clientIp = make([proxy({ name: 'nginx', writes: 'x-real-ip', originSecret: { header: 'get', value: SECRET } })]);
  for (const first of [undefined, SECRET]) {
    let reads = 0;
    const request = { headers: { ...headers, get get() { return ++reads === 1 ? first : first ? undefined : SECRET; } } };
    const answer = clientIp.explain(request);
    assert.equal(reads, 1);
    assert.equal(answer.bucket, first ? visitor : 'unknown:secret-failed');
  }
});

test('a pinned peer is consistent when a secret decides trust for the same hop', () => {
  const hop = { name: 'nginx', writes: 'x-real-ip', at: 'loopback' } as const;
  const direct = make([proxy(hop)]);
  const limited = make([proxy({ ...hop, originSecret: rollout })]);
  const socket = peer('127.0.0.1');
  const request = new Headers(headers);
  assert.match(expectBucket(direct, request, visitor, socket).trace, /loopback ✓ anchors/);
  assert.match(expectBucket(limited, request, 'unverified:peer:127.0.0.0/8', socket).trace, /loopback ✓ consistent/);
  request.set(auth.header, SECRET);
  const answer = expectBucket(limited, request, visitor, socket);
  assert.match(answer.trace, /loopback ✓ consistent/);
  assert.ok(answer.kind === 'known' && answer.anchor === 'secret');
});

test('hourly secret failures never attribute one hop’s failures to another rollout', (t) => {
  forgetWarnings();
  let now = 0;
  t.mock.method(Date, 'now', () => now);
  const messages: string[] = [];
  const clientIp = make([
    cloudflare({ originSecret: rollout }),
    traefik({ originSecret: { ...auth, header: 'x-proxy-auth' } }),
  ], { onWarning: ({ code, message }) => { if (code === 'secret-rule-missing') messages.push(message); } });
  const request = new Headers({ host: 'shop.example', 'cf-connecting-ip': visitor, 'x-forwarded-for': visitor + ', ' + edge, [auth.header]: SECRET });
  for (let i = 0; i < 2; i++) assert.equal(clientIp.bucket(request), 'unknown:secret-failed');
  now += 3_600_000;
  request.delete(auth.header);
  request.set('x-proxy-auth', SECRET);
  assert.equal(clientIp.bucket(request), 'unverified');
  assert.equal(messages.length, 2);
  assert.match(messages[0]!, /x-proxy-auth.*traefik.*enforced/);
  assert.match(messages[1]!, /x-origin-auth.*cloudflare.*report-only/);
  assert.doesNotMatch(messages[1]!, /This hour/);
  request.set(auth.header, SECRET);
  request.delete('x-proxy-auth');
  assert.equal(clientIp.bucket(request), 'unknown:secret-failed');
  assert.match(messages[2]!, /x-proxy-auth.*traefik.*enforced.*This hour.*×2/);
});

test('a Cloudflare range check and the bucket use the same visitor reading', () => {
  const clientIp = make([cloudflare({ originSecret: auth }), traefik()]);
  let reads = 0;
  const request = { headers: {
    'x-forwarded-for': visitor,
    'x-origin-auth': SECRET,
    get 'cf-connecting-ip'() { return ++reads === 1 ? visitor : '203.0.113.8'; },
  } };
  const answer = clientIp.explain(request);
  assert.equal(reads, 1);
  assert.equal(answer.bucket, visitor);
  assert.match(answer.trace, /cross-check skipped/);
  assert.doesNotMatch(answer.trace, /203\.0\.113\.8/);
  assert.equal(clientIp.bucket(request), '203.0.113.8');
  assert.equal(reads, 2);
});

test('a failed peerless Cloudflare secret check only describes the evidence available', () => {
  forgetWarnings();
  const messages: string[] = [];
  const clientIp = make([cloudflare({ originSecret: auth })], {
    onWarning: ({ code, message }) => { if (code === 'secret-rule-missing') messages.push(message); },
  });
  const answer = clientIp.explain(new Headers({ 'cf-connecting-ip': visitor, 'x-forwarded-for': visitor, 'cf-worker': 'untrusted.example' }));
  assert.equal(answer.bucket, 'unknown:secret-failed');
  assert.match(answer.summary, /couldn't verify/);
  assert.equal(messages.length, 1);
  assert.match(messages[0]!, /cf-ray or cf-connecting-ip/);
  assert.doesNotMatch(messages[0]!, /from a Cloudflare address|reached hop|A Worker on that zone sent it/);
  assert.match(messages[0]!, /only to your verified origin/);
});

test('an unreadable peer override neither falls back to the socket nor passes a Unix check', () => {
  const fail = (): never => { throw new Error('unreadable'); };
  const unix = make([proxy({ name: 'nginx', writes: 'x-real-ip', at: 'unix' })]);
  for (const options of [
    new Proxy({}, { getOwnPropertyDescriptor: fail }),
    { get peer(): never { return fail(); } },
    { peer: new Proxy({}, { get: fail }) },
    { peer: { destroyed: false, get remoteAddress(): never { return fail(); } } },
    { peer: { destroyed: false, remoteAddress: undefined, get localPort(): never { return fail(); } } },
  ]) {
    expectBucket(make([soft]), node, 'unverified', options);
    expectBucket(make([pinned]), node, 'unknown:no-peer', options);
    expectBucket(unix, node, 'unknown:no-peer', options);
  }
});

test('an explanation that cannot be formatted retains the selected bucket', () => {
  const bad = hop({ name: 'test', writes: { single: 'x-real-ip' }, notRead: [{ header: 'unused', why() { throw new Error('format'); } }] });
  const clientIp = make([bad]);
  const request = new Headers({ ...headers, unused: 'text' });
  const answer = clientIp.explain(request, peer(pod));
  assert.equal(answer.kind, 'unknown');
  assert.equal(answer.bucket, 'peer:' + pod);
  assert.equal(answer.bucket, clientIp.bucket(request, peer(pod)));
  assert.ok(Object.isFrozen(answer));
  assert.match(answer.trace, /bucket\s+peer:10\.42\.0\.5/);
});

test('App Router behind Cloudflare and Traefik checks the secret and compares the two visitor records', () => {
  forgetWarnings();
  const warnings: string[] = [];
  const clientIp = make([cloudflare({ originSecret: auth }), traefik()], { onWarning: ({ code }) => warnings.push(code) });
  const visit = (ip = visitor) => simulate(clientIp, { visitor: ip, server: 'next' }).request;
  for (const [ip, key] of [[visitor, visitor], ['2001:db8:1:2::7', '2001:db8:1:2::/64']] as const) {
    const request = visit(ip);
    assert.equal(request.headers.get('x-forwarded-for'), ip + ', ' + edge);
    const result = expectBucket(clientIp, request, key);
    assert.equal(result.kind, 'known');
    assert.deepEqual([clientIp(request), result.ip, result.anchor, result.trust, result.usable], [ip, ip, 'secret', 'checked', true]);
    assert.match(result.trace, /its x-forwarded-for\[-2\] agrees ✓/);
    request.headers.delete(auth.header);
    expectBucket(clientIp, request, 'unknown:secret-failed');
  }

  const changed = visit();
  changed.headers.set('x-forwarded-for', '203.0.113.8, ' + edge);
  expectBucket(clientIp, changed, 'unknown:conflict');
  // Agreement cannot detect a trusted intermediary rewriting both records together.
  changed.headers.set('cf-connecting-ip', '203.0.113.8');
  assert.equal(clientIp(changed), '203.0.113.8');
  changed.headers.set('cf-connecting-ip', visitor);
  changed.headers.delete(auth.header);
  expectBucket(clientIp, changed, 'unknown:secret-failed');

  const short = visit();
  short.headers.set('x-forwarded-for', edge);
  assert.match(expectBucket(clientIp, short, visitor).trace, /cross-check skipped/);
  short.headers.delete('x-forwarded-for');
  expectBucket(clientIp, short, 'unknown:missing');
  const unexpected = visit();
  unexpected.headers.set('x-forwarded-for', visitor + ', 8.8.8.8');
  expectBucket(clientIp, unexpected, visitor);
  assert.ok(warnings.includes('cloudflare-range-miss'));

  const inner = make([cloudflare(), traefik({ originSecret: auth })]);
  const fromTraefik = simulate(inner, { visitor, server: 'next' }).request;
  expectBucket(inner, fromTraefik, 'declared');
  assert.equal(inner(fromTraefik), undefined);
  // The same header is accepted if the configuration incorrectly attributes it to Cloudflare.
  assert.equal(clientIp(fromTraefik), visitor);
});
