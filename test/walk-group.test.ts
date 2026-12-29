import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import type { Explanation, Internal, Known, Unknown } from '../src/explain';
import { proxies, proxy } from '../src/hops/proxy';
import { edge, fakeSecret, SECRET, secretProxy } from './helpers/hops';

// Groups: a group read by range, the hop it covers, the nearest hop it doesn't, and what happens when the records end
// inside it.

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

// an edge in front of an ingress inside the pod network, which the group covers
const covered = () =>
  createClientIp({
    chain: [proxy({ name: 'edge', writes: 'x-forwarded-for', at: '192.0.2.0/24' }), proxy({ name: 'ingress', writes: 'x-forwarded-for' }), proxies({ name: 'pod network', at: '10.42.0.0/16' })],
    ...quiet,
  });

test('a group takes the peer and x-forwarded-for entries while they are in its range; the covered hop wrote the first outside', () => {
  const clientIp = covered();
  // the ingress pod connects: no proxies between it and the app
  assert.equal(clientIp.explain(node({ 'x-forwarded-for': '6.6.6.6, 198.51.100.7, 192.0.2.10' }, '10.42.1.17')).key, '198.51.100.7');
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': '6.6.6.6, 198.51.100.7, 192.0.2.10' }, '10.42.1.17')), 'peer:10.42.1.17');
  // a sidecar added later appends the ingress: absorbed, the answer unchanged
  assert.equal(clientIp.explain(node({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10, 10.42.1.17' }, '10.42.2.5')).key, '198.51.100.7');
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10, 10.42.1.17' }, '10.42.2.5')), 'peer:10.42.2.5');
  // no peer on this runtime: the entries alone
  assert.equal(clientIp.explain(fetch({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10' })).key, '198.51.100.7');
  assert.equal(clientIp.bucket(fetch({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10' })), 'declared');
  assert.equal(clientIp.explain(fetch({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10, 10.42.1.17, 10.42.2.5' })).key, '198.51.100.7');
  assert.equal(clientIp.bucket(fetch({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10, 10.42.1.17, 10.42.2.5' })), 'declared');
  const explained = known(clientIp.explain(fetch({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10, 10.42.1.17' })));
  assert.equal(explained.trust, 'declared');
  assert.match(explained.trace, /hop 2 ingress\s+wrote x-forwarded-for\[-2\] · covered by hop 3/);
});

test('the first record outside the group is checked against the nearest hop it doesn\'t cover', () => {
  const clientIp = covered();
  const outside = unknown(clientIp.explain(node({ 'x-forwarded-for': '198.51.100.7, 203.0.113.66' }, '10.42.1.17')));
  assert.equal(outside.reason, 'hop-check-failed');
  assert.match(outside.message, /hop 1 \(edge\)/);
});

test('a peer outside the range is the nearest uncovered hop connecting directly, checked as its address, never refused as such', () => {
  const clientIp = covered();
  assert.equal(clientIp.explain(node({ 'x-forwarded-for': '198.51.100.7' }, '192.0.2.10')).key, '198.51.100.7');
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': '198.51.100.7' }, '192.0.2.10')), 'peer:192.0.2.10');
  // from anywhere else, that hop's range check fails
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': '198.51.100.7' }, '203.0.113.66')), 'unknown:peer-check-failed');
});

test('a group reads the peer: a lost one is no-peer, a Unix one peer-check-failed', () => {
  const clientIp = covered();
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10' }, undefined)), 'unknown:peer-check-failed');
  assert.equal(clientIp.bucket(fetch({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10' }), { peer: null }), 'unknown:no-peer');
  assert.equal(clientIp.bucket({ headers: { 'x-forwarded-for': '198.51.100.7, 192.0.2.10' }, socket: { destroyed: true } } as never), 'unknown:no-peer');
});

test('records that end inside the group are internal, with origin the outermost address taken', () => {
  const clientIp = covered();
  // the in-cluster cron on a socket runtime, and on Next.js, which fills x-forwarded-for from the socket
  for (const request of [node({}, '10.42.3.9'), fetch({ 'x-forwarded-for': '10.42.3.9' }), node({ 'x-forwarded-for': '10.42.3.9' }, '10.42.0.2')]) {
    const explained = clientIp.explain(request);
    assert.equal(explained.kind, 'internal', explained.summary);
    assert.equal((explained as Internal).origin, '10.42.3.9');
    assert.equal(clientIp.bucket(request), 'internal');
    assert.equal(clientIp.internal(request), true);
    assert.equal(clientIp(request), undefined);
  }
  assert.match((clientIp.explain(node({}, '10.42.3.9')) as Internal).summary, /^internal \(declared\): started at 10\.42\.3\.9 inside hop 3 \(pod network\)/);
  // anything that reaches the pod port can claim it: the documented boundary
  assert.equal(clientIp.internal(fetch({ 'x-forwarded-for': '10.42.0.5' })), true);
  // an answer is never internal
  assert.equal(clientIp.internal(fetch({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10' })), false);
});

test('no address taken at all (an empty X-Forwarded-For on Next.js) is missing', () => {
  const clientIp = covered();
  const explained = unknown(clientIp.explain(fetch({ 'x-forwarded-for': '' })));
  assert.equal(explained.reason, 'missing');
  assert.equal(clientIp.internal(fetch({ 'x-forwarded-for': '' })), false);
});

test("a witness (hop 1's secret header, any value) makes records that end inside the group missing, with a hint naming both causes", () => {
  const secret = fakeSecret('x-edge-auth');
  const clientIp = createClientIp({
    chain: [secretProxy({ name: 'edge', writes: 'x-forwarded-for', at: '192.0.2.0/24', secret }), proxy({ name: 'ingress', writes: 'x-forwarded-for' }), proxies({ at: '10.42.0.0/16' })],
    ...quiet,
  });
  // no witness: internal, and the secret isn't judged, as the request never passed the edge
  assert.equal(clientIp.bucket(fetch({ 'x-forwarded-for': '10.42.3.9' })), 'internal');
  assert.equal(secret.failures.length, 0);
  // a valid secret with records inside the range: a proxy inside replaced the header
  const replaced = unknown(clientIp.explain(fetch({ 'x-forwarded-for': '10.42.1.17', 'x-edge-auth': SECRET })));
  assert.equal(replaced.reason, 'missing');
  assert.match(replaced.hint!, /replaced x-forwarded-for.*PROXY protocol is off/);
  // an invalid one fails the secret first
  assert.equal(clientIp.bucket(fetch({ 'x-forwarded-for': '10.42.3.9', 'x-edge-auth': '' })), 'unknown:secret-failed');
});

test('a hop before the group with its own at: no peer on this runtime is no-peer, since its address and record look alike', () => {
  const clientIp = createClientIp({
    chain: [proxy({ name: 'edge', writes: 'x-forwarded-for', at: '192.0.2.0/24' }), proxy({ name: 'lb', writes: 'x-forwarded-for', at: '172.16.0.10' }), proxies({ at: '10.42.0.0/16' })],
    ...quiet,
  });
  // with a peer: the members, then the lb's address, then the lb's record of the edge
  assert.equal(clientIp.explain(node({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10, 172.16.0.10' }, '10.42.0.3')).key, '198.51.100.7');
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10, 172.16.0.10' }, '10.42.0.3')), 'peer:10.42.0.3');
  // zero members: the lb connects directly
  assert.equal(clientIp.explain(node({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10' }, '172.16.0.10')).key, '198.51.100.7');
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10' }, '172.16.0.10')), 'peer:172.16.0.10');
  const explained = unknown(clientIp.explain(fetch({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10, 172.16.0.10' })));
  assert.equal(explained.reason, 'no-peer');
});

test('a group\'s entries are parsed: garbage inside the run is not-an-ip', () => {
  assert.equal(covered().bucket(fetch({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10, _hidden, 10.42.1.17' })), 'unknown:not-an-ip');
});

test('a range-read edge before a group without a peer: inside its ranges is its address, else its own entry (no members)', () => {
  const clientIp = createClientIp({ chain: [edge(), proxies({ at: '10.42.0.0/16' })], ...quiet });
  // a member recorded the edge
  assert.equal(clientIp.explain(fetch({ 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.7, 173.245.48.5' })).key, '198.51.100.7');
  assert.equal(clientIp.bucket(fetch({ 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.7, 173.245.48.5' })), 'declared');
  assert.equal(clientIp.explain(fetch({ 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.7, 173.245.48.5, 10.42.0.9' })).key, '198.51.100.7');
  assert.equal(clientIp.bucket(fetch({ 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.7, 173.245.48.5, 10.42.0.9' })), 'declared');
  // no member: the edge's own entry
  assert.equal(clientIp.explain(fetch({ 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.7' })).key, '198.51.100.7');
  assert.equal(clientIp.bucket(fetch({ 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.7' })), 'declared');
  // a visitor inside the edge's ranges (a Worker) is misread as its address, and the cross-check fails closed
  assert.equal(clientIp.bucket(fetch({ 'cf-connecting-ip': '173.245.48.9', 'x-forwarded-for': '173.245.48.9' })), 'unknown:conflict');
  assert.equal(clientIp.bucket(fetch({ 'cf-connecting-ip': '173.245.48.9', 'x-forwarded-for': '6.6.6.6, 173.245.48.9' })), 'unknown:conflict');
});

test('a covered pair is cross-checked as an uncovered one is: its single header must agree with the entry the group read', () => {
  const edgeHop = () => proxy({ name: 'edge', writes: 'x-forwarded-for', at: '192.0.2.0/24' });
  const pair = createClientIp({ chain: [edgeHop(), proxy({ name: 'ingress', writes: ['x-real-ip', 'x-forwarded-for'] }), proxies({ at: '10.42.0.0/16' })], ...quiet });
  const own = createClientIp({ chain: [edgeHop(), proxy({ name: 'ingress', writes: ['x-real-ip', 'x-forwarded-for'], at: '10.42.0.0/16' })], ...quiet });
  const xff = '198.51.100.7, 192.0.2.5';
  // the ingress records the edge in both headers: they agree, and the walk goes on to the edge's record
  for (const clientIp of [pair, own]) {
    const agreed = known(clientIp.explain(node({ 'x-forwarded-for': xff, 'x-real-ip': '192.0.2.5' }, '10.42.1.17')));
    assert.equal(agreed.ip, '198.51.100.7');
    assert.match(agreed.trace, /hop 2 ingress .*\n\s+x-real-ip 192\.0\.2\.5\n\s+its x-forwarded-for\[-[12]\] agrees ✓/);
  }
  // a request whose x-real-ip differs didn't come from the ingress
  const conflict = unknown(pair.explain(node({ 'x-forwarded-for': xff, 'x-real-ip': '203.0.113.99' }, '10.42.1.17')));
  assert.equal(conflict.reason, 'conflict');
  assert.equal(conflict.message, "x-real-ip 203.0.113.99 and x-forwarded-for[-1] 192.0.2.5 disagree, where hop 2 (ingress) records hop 1 (edge)'s address in both");
  assert.equal(unknown(own.explain(node({ 'x-forwarded-for': xff, 'x-real-ip': '203.0.113.99' }, '10.42.1.17'))).reason, 'conflict');
  // and one without x-real-ip skipped it
  assert.equal(unknown(pair.explain(node({ 'x-forwarded-for': xff }, '10.42.1.17'))).reason, 'missing');
  assert.equal(unknown(own.explain(node({ 'x-forwarded-for': xff }, '10.42.1.17'))).reason, 'missing');
});
