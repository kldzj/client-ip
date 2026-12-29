import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import type { Explanation, Known, Unknown } from '../src/explain';
import { proxy } from '../src/hops/proxy';

// The walk through proxy(): each hop's record read from its header, innermost outward, each list header with its own
// cursor, each record checked against the next hop out, and trust only from an anchor.

const quiet = { onWarning: false } as const;
const node = (headers: Record<string, string>, remoteAddress?: string) => ({ headers, socket: { remoteAddress, destroyed: false } }) as never;
const fetch = (headers: Record<string, string>): Request => new Request('https://app.example/', { headers });

function known(explained: Explanation): Known {
  assert.equal(explained.kind, 'known', explained.summary);
  return explained as Known;
}
function unknown(explained: Explanation): Unknown {
  assert.equal(explained.kind, 'unknown', explained.summary);
  return explained as Unknown;
}

test('a single-address header is the visitor, checked by a loopback peer', () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })], ...quiet });
  const request = node({ 'x-real-ip': '198.51.100.7', 'x-forwarded-for': '1.2.3.4' }, '127.0.0.1');
  assert.equal(clientIp(request), '198.51.100.7');
  const explained = known(clientIp.explain(request));
  assert.deepEqual([explained.trust, explained.anchor, explained.header, explained.usable], ['checked', 'peer', 'x-real-ip', true]);
  // the bypass: someone else connects to the app's port
  const bypass = unknown(clientIp.explain(node({ 'x-real-ip': '1.2.3.4' }, '203.0.113.66')));
  assert.equal(bypass.reason, 'peer-check-failed');
  assert.match(bypass.hint!, /reachable from outside/);
});

test('a single-address header must hold one address: two lines are not-single, empty or absent is missing, garbage is not-an-ip', () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })], ...quiet });
  assert.equal(clientIp.bucket(node({ 'x-real-ip': '198.51.100.7, 1.2.3.4' }, '127.0.0.1')), 'unknown:not-single');
  assert.equal(clientIp.bucket(node({}, '127.0.0.1')), 'unknown:missing');
  assert.equal(clientIp.bucket(node({ 'x-real-ip': '  ' }, '127.0.0.1')), 'unknown:missing');
  assert.equal(clientIp.bucket(node({ 'x-real-ip': 'unknown' }, '127.0.0.1')), 'unknown:not-an-ip');
  const lines = new Headers([['x-real-ip', '198.51.100.7'], ['x-real-ip', '1.2.3.4']]);
  assert.equal(clientIp.bucket(lines, { peer: { address: '127.0.0.1' } }), 'unknown:not-single');
});

test('a list header is read from the right: a forged prefix is never parsed', () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'haproxy', writes: 'x-forwarded-for', at: '10.0.0.10' })], ...quiet });
  const request = node({ 'x-forwarded-for': 'garbage, 1.2.3.4, 203.0.113.66' }, '10.0.0.10');
  assert.equal(clientIp(request), '203.0.113.66');
  assert.equal(known(clientIp.explain(request)).header, 'x-forwarded-for');
  assert.equal(clientIp.bucket(node({}, '10.0.0.10')), 'unknown:missing');
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': '1.2.3.4, unknown' }, '10.0.0.10')), 'unknown:not-an-ip');
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': '198.51.100.7' }, '10.0.0.11')), 'unknown:peer-check-failed');
});

test('a pair [single, list] is cross-checked: they must agree, a missing list entry is missing, a disagreeing one a conflict', () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: ['x-real-ip', 'x-forwarded-for'], at: '10.0.0.5' })], ...quiet });
  assert.equal(clientIp(node({ 'x-real-ip': '198.51.100.7', 'x-forwarded-for': '1.2.3.4, ::ffff:198.51.100.7' }, '10.0.0.5')), '198.51.100.7');
  assert.equal(clientIp.bucket(node({ 'x-real-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.8' }, '10.0.0.5')), 'unknown:conflict');
  assert.equal(clientIp.bucket(node({ 'x-real-ip': '198.51.100.7', 'x-forwarded-for': 'junk' }, '10.0.0.5')), 'unknown:conflict');
  assert.equal(clientIp.bucket(node({ 'x-real-ip': '198.51.100.7' }, '10.0.0.5')), 'unknown:missing');
});

test("'forwarded' is read with RFC 7239's scanner, element by element from the right, never mixed with x-forwarded-for", () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'haproxy', writes: 'forwarded', at: '10.0.0.10' })], ...quiet });
  const request = node({ forwarded: 'for=10.0.0.1, for="[2001:db8:cafe::17]:4711";proto=https', 'x-forwarded-for': '1.2.3.4' }, '10.0.0.10');
  assert.equal(clientIp(request), '2001:db8:cafe::17');
  assert.equal(clientIp.bucket(node({ forwarded: 'for=unknown' }, '10.0.0.10')), 'unknown:not-an-ip');
  assert.match(unknown(clientIp.explain(node({ forwarded: 'for=_hidden' }, '10.0.0.10'))).hint!, /obfuscated/);
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': '198.51.100.7' }, '10.0.0.10')), 'unknown:missing');
});

test('each list header has its own cursor, and every hop that writes one takes the next entry from it', () => {
  const chain = [
    proxy({ name: 'cdn', writes: 'x-forwarded-for', at: '192.0.2.0/24' }),
    proxy({ name: 'lb', writes: 'forwarded', at: '10.0.1.1' }),
    proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '127.0.0.1' }),
  ];
  const clientIp = createClientIp({ chain, ...quiet });
  // nginx recorded the lb (x-forwarded-for[-1]); the lb recorded the cdn (forwarded[-1]); the cdn recorded the visitor
  // (x-forwarded-for[-2]); the forged prefix is left of everything
  const request = node({ 'x-forwarded-for': '6.6.6.6, 198.51.100.7, 10.0.1.1', forwarded: 'for=192.0.2.10' }, '127.0.0.1');
  assert.equal(clientIp.explain(request).key, '198.51.100.7');
  assert.equal(clientIp.bucket(request), 'peer:127.0.0.0/8');
  const explained = known(clientIp.explain(request));
  assert.equal(explained.header, 'x-forwarded-for');
});

test('each record is checked against the next hop out: a miss is hop-check-failed, naming where it stood', () => {
  const chain = [proxy({ name: 'edge', writes: 'x-forwarded-for', at: '192.0.2.0/24' }), proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '127.0.0.1' })];
  const clientIp = createClientIp({ chain, ...quiet });
  // the edge's /24 checks consistency only, so the answer is declared: bucketed, not returned
  assert.equal(clientIp.explain(node({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10' }, '127.0.0.1')).key, '198.51.100.7');
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10' }, '127.0.0.1')), 'peer:127.0.0.0/8');
  // fewer hops than declared: the visitor's entry stands where the edge should be
  const fewer = unknown(clientIp.explain(node({ 'x-forwarded-for': '198.51.100.7' }, '127.0.0.1')));
  assert.equal(fewer.reason, 'hop-check-failed');
  assert.match(fewer.message, /x-forwarded-for\[-1\] is 198\.51\.100\.7/);
  assert.match(fewer.message, /hop 1 \(edge\)/);
  // more hops than declared: an undeclared proxy's entry stands there
  const more = unknown(clientIp.explain(node({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10, 10.9.9.9' }, '127.0.0.1')));
  assert.equal(more.reason, 'hop-check-failed');
  assert.match(more.hint!, /undeclared hop/);
  // a list too short for the outer record is missing
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': '192.0.2.10' }, '127.0.0.1')), 'unknown:missing');
});

test("an outer hop with at: 'unchecked' is not checked, and stops the proof: its answer is declared", () => {
  const chain = [proxy({ name: 'cdn', writes: 'x-forwarded-for', at: 'unchecked' }), proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '127.0.0.1' })];
  const clientIp = createClientIp({ chain, ...quiet });
  const explained = known(clientIp.explain(node({ 'x-forwarded-for': '198.51.100.7, 203.0.113.1' }, '127.0.0.1')));
  assert.deepEqual([explained.ip, explained.trust], ['198.51.100.7', 'declared']);
});

test('trust: the peer anchors only single addresses and loopback; the proof goes outward only through anchoring ranges', () => {
  const visitorAt = (chain: Parameters<typeof proxy>[0][], headers: Record<string, string>, peer: string) =>
    createClientIp({ chain: chain.map(proxy), ...quiet }).explain(node(headers, peer));
  // two single-address hops: checked through both
  const both = known(visitorAt([{ name: 'edge', writes: 'x-forwarded-for', at: '192.0.2.10' }, { name: 'nginx', writes: 'x-forwarded-for', at: '::1' }], { 'x-forwarded-for': '198.51.100.7, 192.0.2.10' }, '::1'));
  assert.deepEqual([both.trust, both.anchor], ['checked', 'peer']);
  // a wide range checks consistency only
  const wide = known(visitorAt([{ name: 'lb', writes: 'x-forwarded-for', at: '10.0.0.0/24' }], { 'x-forwarded-for': '198.51.100.7' }, '10.0.0.4'));
  assert.equal(wide.trust, 'declared');
  // a mixed range doesn't anchor either
  const mixed = known(visitorAt([{ name: 'lb', writes: 'x-forwarded-for', at: ['10.0.0.4', '10.1.0.0/16'] }], { 'x-forwarded-for': '198.51.100.7' }, '10.0.0.4'));
  assert.equal(mixed.trust, 'declared');
  // an outer hop behind a wide range: the inner hop is vouched for, the outer isn't
  const outer = known(visitorAt([{ name: 'edge', writes: 'x-forwarded-for', at: '192.0.2.0/24' }, { name: 'nginx', writes: 'x-forwarded-for', at: '127.0.0.1' }], { 'x-forwarded-for': '198.51.100.7, 192.0.2.10' }, '127.0.0.1'));
  assert.equal(outer.trust, 'declared');
  // 'loopback' anchors, and so does 127.0.0.0/8 written out
  const loop = known(visitorAt([{ name: 'nginx', writes: 'x-forwarded-for', at: '127.0.0.0/8' }], { 'x-forwarded-for': '198.51.100.7' }, '127.1.2.3'));
  assert.equal(loop.trust, 'checked');
});

test('on a runtime without a peer, no peer-anchored chain is checked', () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' })], ...quiet });
  const explained = known(clientIp.explain(fetch({ 'x-forwarded-for': '1.2.3.4, 198.51.100.7' })));
  assert.deepEqual([explained.ip, explained.trust, explained.usable], ['198.51.100.7', 'declared', false]);
});
