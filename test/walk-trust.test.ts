import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import type { Explanation, Known, Unknown } from '../src/explain';
import { failure } from '../src/hop';
import { proxies, proxy } from '../src/hops/proxy';
import { markSimulated } from '../src/internal/registry';
import { ipRanges } from '../src/ranges';
import { compileOptions } from '../src/startup';
import { evaluate, type Instance } from '../src/walk';
import { createWarnings } from '../src/warnings';
import { edge, fakeSecret, platform, SECRET, secretProxy } from './helpers/hops';

// Trust and the order of reasons, with secrets and platforms, through hops built on the contract alone
// (test/helpers/hops.ts), including a Cloudflare-like edge that uses every hook the real one needs.

const quiet = { onWarning: false } as const;
const fetch = (headers: Record<string, string>): Request => new Request('https://app.example/', { headers });
const node = (headers: Record<string, string>, remoteAddress?: string) => ({ headers, socket: { remoteAddress, destroyed: false } }) as never;

function known(explained: Explanation): Known {
  assert.equal(explained.kind, 'known', explained.summary);
  return explained as Known;
}
function unknown(explained: Explanation): Unknown {
  assert.equal(explained.kind, 'unknown', explained.summary);
  return explained as Unknown;
}

// The addresses: visitor, attacker, Cloudflare edge, ingress pod
const VISITOR = '198.51.100.7';
const ATTACKER = '203.0.113.66';
const EDGE = '172.70.34.12';

function cluster(options: { enforce?: boolean } = {}) {
  const secret = fakeSecret('x-origin-auth', options);
  const clientIp = createClientIp({ chain: [edge({ secret }), proxy({ name: 'ingress', writes: 'x-forwarded-for' }), proxies({ name: 'pod network', at: '10.42.0.0/16' })], ...quiet });
  return { secret, clientIp };
}

test('a valid secret anchors the edge: the answer is checked by the secret', () => {
  const { clientIp } = cluster();
  const request = fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `${VISITOR}, ${EDGE}`, 'x-real-ip': EDGE, 'cf-ray': 'x', 'x-origin-auth': SECRET });
  assert.equal(clientIp(request), VISITOR);
  const explained = known(clientIp.explain(request));
  assert.deepEqual([explained.trust, explained.anchor, explained.header], ['checked', 'secret', 'cf-connecting-ip']);
  assert.match(explained.trace, /not read\s+x-real-ip '172\.70\.34\.12': the inner hop's peer, not the visitor/);
  assert.equal(clientIp.within(request, ipRanges('198.51.100.0/24')), true);
});

test('forged headers through the edge: the forged x-forwarded-for sits left of its entry and is never read', () => {
  const { clientIp } = cluster();
  const request = fetch({ 'cf-connecting-ip': ATTACKER, 'x-forwarded-for': `10.42.0.5, ${ATTACKER}, ${EDGE}`, forwarded: 'for=10.0.0.1', 'x-origin-auth': SECRET });
  assert.equal(clientIp(request), ATTACKER);
  assert.equal(clientIp.internal(request), false);
});

test('a bypass from inside the edge\'s ranges (a foreign Worker) is secret-failed, signed; report-only, declared and unverified', () => {
  const { clientIp, secret } = cluster();
  const request = fetch({ 'cf-connecting-ip': '203.0.113.10', 'x-forwarded-for': `203.0.113.10, ${EDGE}`, 'cf-ray': 'x', host: 'shop.example' });
  assert.equal(clientIp.bucket(request), 'unknown:secret-failed');
  assert.equal(clientIp.within(request, ipRanges('203.0.113.0/24')), false);
  // each call reads the request, and reports what it found
  assert.deepEqual(
    secret.failures.map((f) => [f.signed, f.where, f.enforce, f.host]),
    [
      [true, 'hop 1 (edge)', true, 'shop.example'],
      [true, 'hop 1 (edge)', true, 'shop.example'],
    ],
  );
  assert.equal(secret.failures[0]!.scope, '[edge, ingress, pod network]');

  const report = cluster({ enforce: false });
  const explained = known(report.clientIp.explain(request));
  assert.deepEqual([explained.ip, explained.trust, explained.usable], ['203.0.113.10', 'declared', false]);
  assert.equal(report.clientIp.bucket(request), 'unverified');
  assert.equal(report.clientIp(request), undefined);
  assert.equal(report.clientIp.within(request, ipRanges('203.0.113.0/24')), false);
});

test('a bypass from anywhere else fails the range check too, and is still secret-failed, unsigned', () => {
  const { clientIp, secret } = cluster();
  // the ingress replaced x-forwarded-for with the caller's address
  const request = fetch({ 'cf-connecting-ip': '203.0.113.10', 'x-forwarded-for': ATTACKER, 'cf-ray': 'x' });
  const explained = unknown(clientIp.explain(request));
  assert.equal(explained.reason, 'secret-failed');
  assert.equal(secret.failures.at(-1)!.signed, false);
  // report-only: the range check failing is a failure of its own, and stays unknown
  assert.equal(cluster({ enforce: false }).clientIp.bucket(request), 'unknown:hop-check-failed');
});

test("an answer the hop declares (the edge's Worker address) is declared even with a valid secret", () => {
  const { clientIp } = cluster();
  const worker = '2a06:98c0:3600::103';
  const request = fetch({ 'cf-connecting-ip': worker, 'x-forwarded-for': `${worker}, ${EDGE}`, 'x-origin-auth': SECRET });
  const explained = known(clientIp.explain(request));
  assert.deepEqual([explained.trust, explained.usable, explained.key], ['declared', false, '2a06:98c0:3600::/64']);
  assert.equal(clientIp.bucket(request), 'declared');
  assert.equal(clientIp(request), undefined);
});

test('checkOwn may keep an answer whose address is outside `at`, and memo skips the cross-check', () => {
  const { clientIp } = cluster();
  // PROXY protocol off: the ingress recorded the load balancer
  const lb = fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `${VISITOR}, 10.0.0.254`, 'x-origin-auth': SECRET });
  assert.deepEqual([known(clientIp.explain(lb)).trust, clientIp(lb)], ['checked', VISITOR]);
  // the ingress recorded the visitor in the edge's place: its own entry was overwritten, so no cross-check
  const overwritten = fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `6.6.6.6, ${VISITOR}`, 'x-origin-auth': SECRET });
  assert.equal(clientIp(overwritten), VISITOR);
  // without a valid secret the check fails as usual
  assert.equal(cluster({ enforce: false }).clientIp.bucket(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `${VISITOR}, 10.0.0.254` })), 'unknown:hop-check-failed');
});

test("a short list skips the edge's cross-check with a trace note; a disagreeing entry is a conflict", () => {
  const secret = fakeSecret('x-origin-auth');
  const clientIp = createClientIp({ chain: [edge({ secret })], ...quiet });
  const short = known(clientIp.explain(fetch({ 'cf-connecting-ip': VISITOR, 'x-origin-auth': SECRET }), { peer: { address: EDGE } }));
  assert.equal(short.ip, VISITOR);
  assert.match(short.trace, /cross-check skipped/);
  assert.equal(clientIp.bucket(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': '198.51.100.8', 'x-origin-auth': SECRET }), { peer: { address: EDGE } }), 'unknown:conflict');
  // the edge innermost, on a socket runtime: its address is the peer, and a bypass names the peer
  const bypass = unknown(clientIp.explain(fetch({ 'cf-connecting-ip': VISITOR }), { peer: { address: ATTACKER } }));
  assert.equal(bypass.reason, 'secret-failed');
  assert.match(bypass.trace, /peer-check-failed: the peer 203\.0\.113\.66 is outside hop 1 \(edge\)'s at Cloudflare/);
});

test("precedence: step 1's reasons come first, in their order: no-peer, then secret-unset", () => {
  const unset = fakeSecret('x-origin-auth', { unset: 'the variable CF_ORIGIN_SECRET is not set' });
  const clientIp = createClientIp({ chain: [edge({ secret: unset }), proxies({ at: '10.42.0.0/16' })], ...quiet });
  const request = fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `${VISITOR}, ${EDGE}` });
  const explained = unknown(clientIp.explain(request));
  assert.equal(explained.reason, 'secret-unset');
  assert.match(explained.message, /hop 1 \(edge\): the variable CF_ORIGIN_SECRET is not set/);
  // an internal request is still secret-unset: nothing can be read until the secret is
  assert.equal(clientIp.bucket(fetch({ 'x-forwarded-for': '10.42.3.9' })), 'unknown:secret-unset');
  assert.equal(clientIp.bucket(request, { peer: null }), 'unknown:no-peer');
});

test('precedence: an enforced secret failure wins over the innermost failing record; report-only, the record wins', () => {
  const enforced = fakeSecret('x-proxy-auth');
  const chain = (secret: typeof enforced) => [secretProxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback', secret })];
  const clientIp = createClientIp({ chain: chain(enforced), ...quiet });
  assert.equal(clientIp.bucket(node({ 'x-real-ip': 'garbage' }, '127.0.0.1')), 'unknown:secret-failed');
  assert.equal(clientIp.bucket(node({ 'x-real-ip': 'garbage', 'x-proxy-auth': SECRET }, '127.0.0.1')), 'unknown:not-an-ip');
  const soft = createClientIp({ chain: chain(fakeSecret('x-proxy-auth', { enforce: false })), ...quiet });
  assert.equal(soft.bucket(node({ 'x-real-ip': 'garbage' }, '127.0.0.1')), 'unknown:not-an-ip');
  assert.equal(soft.bucket(node({ 'x-real-ip': VISITOR }, '127.0.0.1')), 'unverified:peer:127.0.0.0/8');
  // a secret anchors on every runtime, and its hop's peer check only tests consistency
  const explained = known(clientIp.explain(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET })));
  assert.deepEqual([explained.trust, explained.anchor], ['checked', 'secret']);
});

test('trust: a hop with a secret is vouched for only by it; an outer hop it records with an anchoring at is vouched for too', () => {
  const secret = fakeSecret('x-proxy-auth');
  const chain = [proxy({ name: 'edge', writes: 'x-forwarded-for', at: '192.0.2.10' }), secretProxy({ name: 'traefik', writes: 'x-forwarded-for', at: '10.0.0.0/8', secret })];
  const clientIp = createClientIp({ chain, ...quiet });
  const valid = known(clientIp.explain(fetch({ 'x-forwarded-for': `${VISITOR}, 192.0.2.10`, 'x-proxy-auth': SECRET })));
  assert.deepEqual([valid.trust, valid.anchor], ['checked', 'secret']);
  // behind an edge with a wide range, the inner secret stops at the edge: [cloudflare(), traefik({ originSecret })]
  const wide = createClientIp({ chain: [edge(), secretProxy({ name: 'traefik', writes: 'x-forwarded-for', at: '10.0.0.0/8', secret })], ...quiet });
  assert.equal(known(wide.explain(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `${VISITOR}, ${EDGE}`, 'x-proxy-auth': SECRET }))).trust, 'declared');
});

test('a platform hop reads the request itself, ignores the peer, and vouches once its first-use check passes', () => {
  const on = createClientIp({ chain: [platform({ onPlatform: true })], ...quiet });
  const request = fetch({ 'x-client-ip': VISITOR });
  const explained = known(on.explain(request, { peer: null }));
  assert.deepEqual([explained.trust, explained.anchor, explained.header], ['checked', 'platform', 'x-client-ip']);
  const off = createClientIp({ chain: [platform({ onPlatform: false })], ...quiet });
  const refused = unknown(off.explain(request));
  assert.equal(refused.reason, 'not-on-platform');
  assert.match(refused.message, /^hop 1 \(platform\): PLATFORM is not set/);
  // only Requests simulate() made skip the check
  const simulated = fetch({ 'x-client-ip': VISITOR });
  markSimulated(simulated);
  assert.equal(off(simulated), VISITOR);
});

test('a platform answer may be exempt from the private address policy and internal (next-dev loopback)', () => {
  const dev = createClientIp({ chain: [platform({ onPlatform: true, loopbackDev: true })], ...quiet });
  const loopback = fetch({ 'x-client-ip': '127.0.0.1' });
  assert.equal(dev(loopback), '127.0.0.1');
  assert.equal(dev.internal(loopback), true);
  assert.equal(dev.within(loopback, ipRanges('loopback')), true);
  assert.equal(known(dev.explain(loopback)).anchor, 'dev-loopback');
  assert.equal(dev.internal(fetch({ 'x-client-ip': VISITOR })), false);
});

test('steps 2 and 5: the edge guard hook sits after step 1 and before the secrets, and checks the answer last', () => {
  const { chain, onWarning } = compileOptions({ chain: [secretProxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback', secret: fakeSecret('x-proxy-auth') })] });
  const seen: string[] = [];
  const instance: Instance = {
    chain,
    warnings: createWarnings(onWarning === undefined ? false : onWarning),
    warn: () => undefined,
    guard: {
      signs: (context) => {
        seen.push('signs');
        return context.request.header('cf-ray') === undefined ? undefined : failure('edge-address', 'cf-ray on a chain without Cloudflare');
      },
      answer: (_context, ip) => {
        seen.push(`answer ${ip.text}`);
        return ip.text === '104.16.0.1' ? failure('edge-address', 'a Cloudflare address') : undefined;
      },
    },
    neverChecked: undefined,
    used: false,
    shapes: 0,
  };
  const reason = (headers: Record<string, string>, peer: unknown = { peer: { address: '127.0.0.1' } }) => {
    const { outcome } = evaluate(instance, fetch(headers), peer, false);
    return outcome.kind === 'unknown' ? outcome.failure.reason : outcome.kind;
  };
  // ahead of secret-failed and of the records
  assert.equal(reason({ 'cf-ray': 'x', 'x-real-ip': 'garbage' }), 'edge-address');
  // behind step 1
  assert.equal(reason({ 'cf-ray': 'x' }, { peer: null }), 'no-peer');
  // the answer's check comes last, after the secret
  assert.equal(reason({ 'x-real-ip': '104.16.0.1' }), 'secret-failed');
  assert.equal(reason({ 'x-real-ip': '104.16.0.1', 'x-proxy-auth': SECRET }), 'edge-address');
  assert.equal(reason({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET }), 'known');
  assert.deepEqual(seen.filter((s) => s.startsWith('answer')), ['answer 104.16.0.1', `answer ${VISITOR}`]);
});
