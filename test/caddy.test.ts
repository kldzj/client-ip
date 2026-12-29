import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import type { Explanation, Known, Unknown } from '../src/explain';
import { caddy } from '../src/hops/caddy';
import { cloudflare } from '../src/hops/cloudflare';
import { proxy } from '../src/hops/proxy';

// 'caddy' and caddy({ at, originSecret }), against the Caddy rows of the README and their "What to watch for" cases.
// Caddy's reverse_proxy, with its default headers, replaces X-Forwarded-For from a peer outside trusted_proxies with
// the peer, appends the peer to a trusted peer's list, and appends nothing for a trusted peer on a Unix socket. It
// writes no X-Real-IP. With listener_wrappers { proxy_protocol { allow <lb> } } the carried source is the peer.

const quiet = { onWarning: false } as const;
const node = (headers: Record<string, string>, remoteAddress?: string) => ({ headers, socket: { remoteAddress, destroyed: false } }) as never;
const unixPeer = (headers: Record<string, string>) => ({ headers, socket: { remoteAddress: undefined, destroyed: false } }) as never;

function known(explained: Explanation): Known {
  assert.equal(explained.kind, 'known', explained.summary);
  return explained as Known;
}
function unknown(explained: Explanation): Unknown {
  assert.equal(explained.kind, 'unknown', explained.summary);
  return explained as Unknown;
}

const CADDY = '172.18.0.2';
const VISITOR = '198.51.100.7';
const EDGE = '192.0.2.10';
const SECRET = 'c2VjcmV0LXZhbHVlLWZvci10ZXN0cy0xMjM0NTY3OA';

test('Caddy → app: the entry Caddy writes is the visitor, checked by its address; a forged list is replaced or sits left', () => {
  const clientIp = createClientIp({ chain: [caddy({ at: CADDY })], ...quiet });
  // a visitor outside trusted_proxies: Caddy replaces the forged X-Forwarded-For with the visitor
  const request = node({ 'x-forwarded-for': VISITOR, 'x-real-ip': '10.0.0.1' }, CADDY);
  const explained = known(clientIp.explain(request));
  assert.deepEqual([explained.ip, explained.trust, explained.anchor, explained.header], [VISITOR, 'checked', 'peer', 'x-forwarded-for']);
  // a trusted peer's list is kept, the peer appended: only the last entry is read
  assert.equal(clientIp(node({ 'x-forwarded-for': `garbage, 10.0.0.1, ${VISITOR}` }, CADDY)), VISITOR);
  // something else reaching the app's port
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': VISITOR }, '172.18.0.3')), 'unknown:peer-check-failed');
});

test("Caddy writes no x-real-ip: it is never read, and a request without Caddy's entry is missing with Caddy's hint", () => {
  const clientIp = createClientIp({ chain: [caddy({ at: CADDY })], ...quiet });
  const explained = unknown(clientIp.explain(node({ 'x-real-ip': VISITOR }, CADDY)));
  assert.equal(explained.reason, 'missing');
  assert.match(explained.hint!, /reverse_proxy writes x-forwarded-for on every request/);
  assert.match(explained.hint!, /header_up/);
});

test('Caddy → app over a Unix socket: at unix vouches for a Unix peer, and a TCP peer is refused', () => {
  const clientIp = createClientIp({ chain: [caddy({ at: 'unix' })], ...quiet });
  const explained = known(clientIp.explain(unixPeer({ 'x-forwarded-for': VISITOR })));
  assert.deepEqual([explained.ip, explained.trust, explained.anchor], [VISITOR, 'checked', 'peer']);
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': VISITOR }, '127.0.0.1')), 'unknown:peer-check-failed');
});

test("the name 'caddy' is caddy() without options, and describe() names what it assumes", () => {
  const clientIp = createClientIp({ chain: ['caddy'], ...quiet });
  assert.equal(known(clientIp.explain(node({ 'x-forwarded-for': VISITOR }, '203.0.113.9'))).trust, 'declared');
  const described = clientIp.describe();
  assert.match(described, /1 caddy +appends x-forwarded-for · no at: its peer isn't checked/);
  assert.match(described, /PROXY protocol only through listener_wrappers \{ proxy_protocol \{ allow <the load balancer> \} \}\./);
  assert.match(described, /hop 1 \(caddy\) as the README lists it under "Each named hop assumes"/);
});

const edgeXff = () => proxy({ name: 'edge', writes: 'x-forwarded-for', at: EDGE });

test('trusted_proxies covering the hop in front keeps its entry; without it, Caddy replaced the list and the trace says why', () => {
  const clientIp = createClientIp({ chain: [edgeXff(), caddy({ at: CADDY })], ...quiet });
  const covered = known(clientIp.explain(node({ 'x-forwarded-for': `${VISITOR}, ${EDGE}` }, CADDY)));
  assert.deepEqual([covered.ip, covered.trust], [VISITOR, 'checked']);
  const replaced = unknown(clientIp.explain(node({ 'x-forwarded-for': EDGE }, CADDY)));
  assert.equal(replaced.reason, 'missing');
  assert.match(replaced.trace, /x-forwarded-for has no entry left of this one for hop 1 \(edge\): Caddy replaces the list from a peer outside trusted_proxies\./);
  // Caddy doesn't touch x-real-ip, so a hop in front recording the visitor there keeps its record whatever trusted_proxies says
  const nginx = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: EDGE }), caddy({ at: CADDY })], ...quiet });
  assert.equal(nginx(node({ 'x-real-ip': VISITOR, 'x-forwarded-for': EDGE }, CADDY)), VISITOR);
});

test('the header_up secret: valid vouches; a guess, a second line or none is secret-failed', () => {
  const clientIp = createClientIp({ chain: [caddy({ at: '10.0.0.0/24', originSecret: { header: 'x-proxy-auth', value: SECRET } })], ...quiet });
  const signed = known(clientIp.explain(node({ 'x-forwarded-for': VISITOR, 'x-proxy-auth': SECRET }, '10.0.0.5')));
  assert.deepEqual([signed.trust, signed.anchor], ['checked', 'secret']);
  // header_up sets the header, replacing a visitor's: a guess or a second line arrives only by bypassing Caddy
  for (const value of ['guess', `${SECRET}, ${SECRET}`]) {
    assert.equal(clientIp.bucket(node({ 'x-forwarded-for': VISITOR, 'x-proxy-auth': value }, '10.0.0.5')), 'unknown:secret-failed', value);
  }
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': VISITOR }, '10.0.0.5')), 'unknown:secret-failed');
  assert.match(clientIp.describe(), /Its origin secret: header_up 'x-proxy-auth' inside reverse_proxy\./);
});

test('PROXY protocol from the load balancer: the carried source is the peer Caddy writes', () => {
  // the load balancer isn't a hop: Caddy records the edge's address that the PROXY header carries
  const clientIp = createClientIp({ chain: [edgeXff(), caddy({ at: CADDY })], ...quiet });
  assert.equal(clientIp(node({ 'x-forwarded-for': `${VISITOR}, ${EDGE}` }, CADDY)), VISITOR);
  // off: Caddy records the load balancer, outside trusted_proxies, and replaces the list
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': '10.0.0.254' }, CADDY)), 'unknown:hop-check-failed');
});

test('breaks when: a header_up X-Forwarded-For line rewrites the entry', () => {
  // Cloudflare's guide copies CF-Connecting-IP: without a Cloudflare hop, a forged one is an edge address
  const alone = createClientIp({ chain: [caddy({ at: CADDY })], ...quiet });
  assert.equal(alone.bucket(node({ 'x-forwarded-for': '203.0.113.66', 'cf-connecting-ip': '203.0.113.66' }, CADDY)), 'unknown:edge-address');
  // behind a hop with a range, the copied visitor stands where that hop's address should
  const behind = createClientIp({ chain: [edgeXff(), caddy({ at: CADDY })], ...quiet });
  assert.equal(behind.bucket(node({ 'x-forwarded-for': VISITOR }, CADDY)), 'unknown:hop-check-failed');
});

test('breaks when: a trusted peer on a Unix socket, where Caddy appends nothing: the hop in front\'s entry stands in Caddy\'s place', () => {
  const clientIp = createClientIp({ chain: [edgeXff(), caddy({ at: CADDY })], ...quiet });
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': VISITOR }, CADDY)), 'unknown:hop-check-failed');
});

test("Cloudflare → Caddy: Caddy's entry is Cloudflare's address, and the secret vouches for cf-connecting-ip", () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret: { header: 'x-origin-auth', value: SECRET } }), 'caddy'], ...quiet });
  const headers = { 'cf-connecting-ip': VISITOR, 'cf-ray': '8f0e-AMS', 'x-forwarded-for': `${VISITOR}, 172.70.34.12`, 'x-origin-auth': SECRET };
  const explained = known(clientIp.explain(node(headers, CADDY)));
  assert.deepEqual([explained.ip, explained.trust, explained.anchor], [VISITOR, 'checked', 'secret']);
  // Connection: cf-connecting-ip, x-origin-auth, cf-ray makes Caddy remove them, which fails closed
  const stripped = unknown(clientIp.explain(node({ 'x-forwarded-for': `${VISITOR}, 172.70.34.12` }, CADDY)));
  assert.ok(['missing', 'secret-failed'].includes(stripped.reason), stripped.summary);
});

test('caddy() reports bad options through createClientIp()', () => {
  try {
    createClientIp({ chain: [caddy({ at: CADDY, trusted_proxies: 'private_ranges' } as never), caddy(42 as never)] });
    assert.fail('accepted');
  } catch (error) {
    const issues = (error as { issues: { where: string; message: string }[] }).issues;
    assert.ok(issues.some((issue) => issue.where === 'hop 1 (caddy)' && /caddy\(\) has no option 'trusted_proxies'/.test(issue.message)), JSON.stringify(issues));
    assert.ok(issues.some((issue) => issue.where === 'hop 2 (caddy)' && issue.message === 'caddy() takes { at, originSecret }, or nothing, not 42.'), JSON.stringify(issues));
  }
});
