import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import type { Explanation, Known, Unknown } from '../src/explain';
import { caddy } from '../src/hops/caddy';
import { proxy } from '../src/hops/proxy';
import { traefik } from '../src/hops/traefik';
import { ipRanges } from '../src/ranges';
import { edge, fakeSecret, SECRET } from './helpers/hops';

// proxy()'s single, pair and 'forwarded' writes against the README's examples and their "What to watch for" cases,
// and the README's load balancer in front of each inner proxy. Each request is what the app receives once the proxy's
// config line has run: a header the line sets replaces the visitor's (proxy_set_header, http-request set-header); one
// it adds arrives as a second line, which Node.js and Fetch join with ", " (option forwardfor, http-request add-header).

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

const VISITOR = '198.51.100.7';
const ATTACKER = '203.0.113.66';
const NGINX = '10.0.0.5';
const HAPROXY = '10.0.0.10';
const LB = '10.0.0.254';
const EDGE = '192.0.2.10';

// ---- nginx ----

test('nginx, proxy_set_header X-Real-IP $remote_addr, on loopback: the replaced header is the visitor, checked by the peer', () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })], ...quiet });
  // the visitor sent X-Real-IP and X-Forwarded-For; nginx replaced the first and passed the second on untouched
  const explained = known(clientIp.explain(node({ 'x-real-ip': VISITOR, 'x-forwarded-for': '10.0.0.1' }, '127.0.0.1')));
  assert.deepEqual([explained.ip, explained.trust, explained.anchor, explained.header], [VISITOR, 'checked', 'peer', 'x-real-ip']);
  assert.equal(clientIp.bucket(node({ 'x-real-ip': ATTACKER }, '192.168.1.20')), 'unknown:peer-check-failed');
});

test('nginx over a Unix socket: at unix vouches for a Unix peer; loopback refuses one; [] answers no-peer with the hint', () => {
  const unix = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'unix' })], ...quiet });
  assert.equal(unix(unixPeer({ 'x-real-ip': VISITOR })), VISITOR);
  assert.equal(unix.bucket(node({ 'x-real-ip': ATTACKER }, '127.0.0.1')), 'unknown:peer-check-failed');
  const loopback = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })], ...quiet });
  assert.equal(loopback.bucket(unixPeer({ 'x-real-ip': VISITOR })), 'unknown:peer-check-failed');
  const bare = unknown(createClientIp({ chain: [], ...quiet }).explain(unixPeer({ 'x-real-ip': VISITOR })));
  assert.equal(bare.reason, 'no-peer');
  assert.match(bare.hint!, /at: 'unix'/);
});

test('nginx, $proxy_add_x_forwarded_for: the entry it appends is the visitor; a forged prefix is never parsed', () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-forwarded-for', at: NGINX })], ...quiet });
  assert.equal(clientIp(node({ 'x-forwarded-for': `not an address, 10.0.0.1, ${VISITOR}` }, NGINX)), VISITOR);
});

test('nginx with both lines: x-real-ip and the entry nginx appends are cross-checked', () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: ['x-real-ip', 'x-forwarded-for'], at: NGINX })], ...quiet });
  assert.equal(clientIp(node({ 'x-real-ip': VISITOR, 'x-forwarded-for': `10.0.0.1, ${VISITOR}` }, NGINX)), VISITOR);
  // something that sets them apart didn't come through nginx's two lines
  assert.equal(clientIp.bucket(node({ 'x-real-ip': ATTACKER, 'x-forwarded-for': VISITOR }, NGINX)), 'unknown:conflict');
});

test("nginx behind a PROXY-protocol load balancer: real_ip_header proxy_protocol with set_real_ip_from <lb> records the carried source; without it, the load balancer", () => {
  const chain = [proxy({ name: 'edge', writes: 'x-forwarded-for', at: EDGE }), proxy({ name: 'nginx', writes: 'x-forwarded-for', at: NGINX })];
  const clientIp = createClientIp({ chain, ...quiet });
  assert.equal(clientIp(node({ 'x-forwarded-for': `${VISITOR}, ${EDGE}` }, NGINX)), VISITOR);
  // without set_real_ip_from, $remote_addr stays the load balancer, which stands where the edge's address should
  const lost = unknown(clientIp.explain(node({ 'x-forwarded-for': `${VISITOR}, ${LB}` }, NGINX)));
  assert.equal(lost.reason, 'hop-check-failed');
  assert.match(lost.message, /x-forwarded-for\[-1\] is 10\.0\.0\.254, a private address outside 192\.0\.2\.10/);
});

test("Cloudflare's realip row: nginx sends $realip_remote_addr in X-Real-IP, the edge's own address, checked against the edge's ranges", () => {
  const secret = fakeSecret('x-origin-auth');
  const clientIp = createClientIp({ chain: [edge({ secret }), proxy({ name: 'nginx', writes: 'x-real-ip' })], ...quiet });
  const headers = { 'cf-connecting-ip': VISITOR, 'x-forwarded-for': VISITOR, 'x-real-ip': '172.70.34.12', 'x-origin-auth': SECRET };
  const explained = known(clientIp.explain(node(headers, '127.0.0.1')));
  assert.deepEqual([explained.ip, explained.trust, explained.anchor], [VISITOR, 'checked', 'secret']);
  // $remote_addr after realip is the visitor, outside the edge's ranges
  assert.equal(clientIp.bucket(node({ ...headers, 'x-origin-auth': 'guess', 'x-real-ip': VISITOR }, '127.0.0.1')), 'unknown:secret-failed');
});

test("breaks when: Cloudflare's realip snippet without a Cloudflare hop, reached with a forged CF-Connecting-IP, is an edge address", () => {
  // real_ip_header CF-Connecting-IP turns $remote_addr into whatever the caller sent there
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })], ...quiet });
  assert.equal(clientIp.bucket(node({ 'x-real-ip': ATTACKER, 'cf-connecting-ip': ATTACKER }, '127.0.0.1')), 'unknown:edge-address');
});

test('nginx secret line: valid vouches; a location with its own proxy_set_header lines inherits none, so the secret is missing', () => {
  const originSecret = { header: 'x-proxy-auth', value: SECRET };
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '10.0.0.0/24', originSecret })], ...quiet });
  const signed = known(clientIp.explain(node({ 'x-forwarded-for': VISITOR, 'x-proxy-auth': SECRET }, NGINX)));
  assert.deepEqual([signed.trust, signed.anchor], ['checked', 'secret']);
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': VISITOR }, NGINX)), 'unknown:secret-failed');
  for (const value of ['guess', `${SECRET}, ${SECRET}`]) assert.equal(clientIp.bucket(node({ 'x-forwarded-for': VISITOR, 'x-proxy-auth': value }, NGINX)), 'unknown:secret-failed');
});

// ---- HAProxy ----

test('HAProxy option forwardfor: its line arrives after a forged one, joined, and only its entry is read', () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'haproxy', writes: 'x-forwarded-for', at: HAPROXY })], ...quiet });
  assert.equal(clientIp(node({ 'x-forwarded-for': `${ATTACKER}, ${VISITOR}` }, HAPROXY)), VISITOR);
  const lines = new Headers([
    ['x-forwarded-for', ATTACKER],
    ['x-forwarded-for', VISITOR],
  ]);
  assert.equal(clientIp(lines, { peer: { address: HAPROXY } }), VISITOR);
});

test("HAProxy option forwarded: its element is read for its for value, after a forged Forwarded, with host and for_port", () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'haproxy', writes: 'forwarded', at: HAPROXY })], ...quiet });
  const forged = 'for=10.0.0.1;proto=https, for="[2001:db8::1]"';
  assert.equal(clientIp(node({ forwarded: `${forged}, proto=https;for=${VISITOR}` }, HAPROXY)), VISITOR);
  // option forwarded host for_port: the host may be long, and only for is capped; the port is dropped
  const host = `host="${'a'.repeat(80)}.example"`;
  assert.equal(clientIp(node({ forwarded: `${forged}, proto=https;${host};for="${VISITOR}:51234"` }, HAPROXY)), VISITOR);
  assert.equal(clientIp(node({ forwarded: `proto=https;${host};for="[2001:db8:cafe::17]:51234"` }, HAPROXY)), '2001:db8:cafe::17');
  // x-forwarded-for isn't what this line writes
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': VISITOR }, HAPROXY)), 'unknown:missing');
});

test('HAProxy set-header secret line: valid vouches; a guess or a duplicate line is secret-failed', () => {
  const originSecret = { header: 'x-proxy-auth', value: SECRET };
  const clientIp = createClientIp({ chain: [proxy({ name: 'haproxy', writes: 'x-forwarded-for', at: '10.0.0.0/24', originSecret })], ...quiet });
  assert.equal(known(clientIp.explain(node({ 'x-forwarded-for': VISITOR, 'x-proxy-auth': SECRET }, HAPROXY))).anchor, 'secret');
  for (const value of ['guess', `${SECRET}, guess`]) assert.equal(clientIp.bucket(node({ 'x-forwarded-for': VISITOR, 'x-proxy-auth': value }, HAPROXY)), 'unknown:secret-failed');
});

test('HAProxy expect-proxy limited to the load balancer: the carried source is the peer it records', () => {
  const chain = [proxy({ name: 'edge', writes: 'x-forwarded-for', at: EDGE }), proxy({ name: 'haproxy', writes: 'x-forwarded-for', at: HAPROXY })];
  const clientIp = createClientIp({ chain, ...quiet });
  assert.equal(clientIp(node({ 'x-forwarded-for': `${VISITOR}, ${EDGE}` }, HAPROXY)), VISITOR);
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': `${VISITOR}, ${LB}` }, HAPROXY)), 'unknown:hop-check-failed');
});

test('breaks when: if-none keeps a direct X-Forwarded-For, which then chooses the answer; with cf-* headers it is an edge address', () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'haproxy', writes: 'x-forwarded-for', at: HAPROXY })], ...quiet });
  // HAProxy added nothing, so the caller's own header is read as HAProxy's entry: why the README rules if-none out
  assert.equal(clientIp(node({ 'x-forwarded-for': ATTACKER }, HAPROXY)), ATTACKER);
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': ATTACKER, 'cf-connecting-ip': ATTACKER, 'cf-ray': '8f0e-AMS' }, HAPROXY)), 'unknown:edge-address');
});

test('breaks when: except <network> adds nothing for those sources; accept-proxy on a public bind lets anyone claim a source', () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'haproxy', writes: 'x-forwarded-for', at: HAPROXY })], ...quiet });
  assert.equal(clientIp.bucket(node({}, HAPROXY)), 'unknown:missing');
  // a claimed PROXY source is what HAProxy records, indistinguishable from a visitor
  assert.equal(clientIp(node({ 'x-forwarded-for': ATTACKER }, HAPROXY)), ATTACKER);
});

test('breaks when: http-request add-header X-Real-IP adds a second line to a forged one, which is not-single', () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'haproxy', writes: 'x-real-ip', at: HAPROXY })], ...quiet });
  assert.equal(clientIp(node({ 'x-real-ip': VISITOR }, HAPROXY)), VISITOR);
  assert.equal(clientIp.bucket(node({ 'x-real-ip': `${ATTACKER}, ${VISITOR}` }, HAPROXY)), 'unknown:not-single');
  const lines = new Headers([
    ['x-real-ip', ATTACKER],
    ['x-real-ip', VISITOR],
  ]);
  assert.equal(clientIp.bucket(lines, { peer: { address: HAPROXY } }), 'unknown:not-single');
});

// ---- More than one proxy: a load balancer at a fixed address in front of each inner proxy in Docker ----

// The README's chains. Each request is what reached the app when the proxy kept the load balancer's entry: the
// visitor's own list, the entry the load balancer appended, and the inner proxy's record of the load balancer.

const BALANCER = '192.0.2.10';
const PINNED = '172.18.0.2';
const GATEWAY = '172.18.0.1';
type Writes = 'x-forwarded-for' | 'forwarded';
const balancer = (writes: Writes = 'x-forwarded-for', at: string = BALANCER) => proxy({ name: 'load balancer', writes, at });

interface Inner {
  readonly name: string;
  /** Hop 1 writes `forwarded` behind HAProxy's option forwarded, x-forwarded-for otherwise. */
  readonly writes?: 'forwarded';
  /** Hop 2 as the README's table gives it, with `at` replaced or left out. */
  readonly hop: (options?: { at?: string }) => unknown;
  /** What reaches the app, and the visitor's entry there. */
  readonly kept: Record<string, string>;
  readonly entry: string;
}

const pinned = { at: PINNED };
const BEHIND: readonly Inner[] = [
  {
    name: 'nginx, $proxy_add_x_forwarded_for',
    hop: (options = pinned) => proxy({ name: 'nginx', writes: 'x-forwarded-for', ...options }),
    kept: { 'x-forwarded-for': `${ATTACKER}, ${VISITOR}, ${BALANCER}` },
    entry: 'x-forwarded-for[-2]',
  },
  {
    name: 'nginx, realip from the load balancer and $realip_remote_addr',
    hop: (options = pinned) => proxy({ name: 'nginx', writes: 'x-real-ip', ...options }),
    kept: { 'x-forwarded-for': `${ATTACKER}, ${VISITOR}`, 'x-real-ip': BALANCER },
    entry: 'x-forwarded-for[-1]',
  },
  {
    // Traefik keeps a trusted peer's X-Real-Ip, here the visitor's own, and never reads it
    name: 'Traefik, trustedIPs',
    hop: (options = pinned) => traefik(options),
    kept: { 'x-forwarded-for': `${ATTACKER}, ${VISITOR}, ${BALANCER}`, 'x-real-ip': ATTACKER },
    entry: 'x-forwarded-for[-2]',
  },
  {
    name: 'Caddy, trusted_proxies',
    hop: (options = pinned) => caddy(options),
    kept: { 'x-forwarded-for': `${ATTACKER}, ${VISITOR}, ${BALANCER}` },
    entry: 'x-forwarded-for[-2]',
  },
  {
    name: 'HAProxy, option forwardfor',
    hop: (options = pinned) => proxy({ name: 'haproxy', writes: 'x-forwarded-for', ...options }),
    kept: { 'x-forwarded-for': `${ATTACKER}, ${VISITOR}, ${BALANCER}` },
    entry: 'x-forwarded-for[-2]',
  },
  {
    name: 'HAProxy, option forwarded',
    writes: 'forwarded',
    hop: (options = pinned) => proxy({ name: 'haproxy', writes: 'forwarded', ...options }),
    kept: { forwarded: `for=${ATTACKER}, for=${VISITOR};proto=https, for=${BALANCER}` },
    entry: 'forwarded[-2]',
  },
];

/** The row whose name starts with `prefix`. */
function row(prefix: string): Inner {
  const found = BEHIND.find((inner) => inner.name.startsWith(prefix));
  assert.ok(found, prefix);
  return found;
}
const chainOf = (inner: Inner, writes: Writes = inner.writes ?? 'x-forwarded-for', at = BALANCER) => createClientIp({ chain: [balancer(writes, at), inner.hop()] as never, ...quiet });

test('more than one proxy: a load balancer at its own address in front of each inner proxy at its own is checked by the peer', () => {
  for (const inner of BEHIND) {
    const clientIp = chainOf(inner);
    const request = node(inner.kept, PINNED);
    const explained = known(clientIp.explain(request));
    assert.deepEqual([explained.ip, explained.trust, explained.anchor], [VISITOR, 'checked', 'peer'], inner.name);
    assert.ok(explained.summary.startsWith(`${VISITOR} from ${inner.entry} · `), inner.name);
    assert.match(explained.trace, /hop 1 load balancer +its address 192\.0\.2\.10 \(\S+\) ∈ 192\.0\.2\.10 ✓ anchors/, inner.name);
    assert.match(explained.trace, /hop 2 \S+ +its address 172\.18\.0\.2 \(the peer\) ∈ 172\.18\.0\.2 ✓ anchors/, inner.name);
    assert.equal(clientIp(request), VISITOR, inner.name);
    assert.equal(clientIp.bucket(request), VISITOR, inner.name);
  }
});

test("more than one proxy: a subnet in the load balancer's at, or an inner proxy without at or at 'unchecked', gives declared answers; a list of its addresses doesn't", () => {
  for (const inner of BEHIND) {
    const request = node(inner.kept, PINNED);
    const subnet = chainOf(inner, undefined, '192.0.2.0/24');
    const declared = known(subnet.explain(request));
    assert.deepEqual([declared.ip, declared.trust, declared.usable], [VISITOR, 'declared', false], inner.name);
    assert.equal(subnet(request), undefined, inner.name);
    for (const options of [{}, { at: 'unchecked' }]) {
      const unpinned = createClientIp({ chain: [balancer(inner.writes), inner.hop(options)] as never, ...quiet });
      const answered = known(unpinned.explain(request));
      assert.deepEqual([answered.ip, answered.trust], [VISITOR, 'declared'], `${inner.name}, ${JSON.stringify(options)}`);
    }
    assert.equal(known(chainOf(inner, undefined, '192.0.2.11, 192.0.2.10').explain(request)).trust, 'checked', inner.name);
  }
});

test("more than one proxy: hop 1's writes names the header the load balancer writes, whatever the inner proxy writes", () => {
  // a load balancer appending to X-Forwarded-For in front of HAProxy's option forwarded
  const mixed = createClientIp({ chain: [balancer('x-forwarded-for'), row('HAProxy, option forwarded').hop()] as never, ...quiet });
  const explained = known(mixed.explain(node({ 'x-forwarded-for': `${ATTACKER}, ${VISITOR}`, forwarded: `for=${BALANCER}` }, PINNED)));
  assert.deepEqual([explained.ip, explained.trust, explained.anchor], [VISITOR, 'checked', 'peer']);
  assert.ok(explained.summary.startsWith(`${VISITOR} from x-forwarded-for[-1] · `));
  // declared as writing Forwarded, which it doesn't: missing, unless the visitor sent one, which then chooses the answer
  const misdeclared = chainOf(row('HAProxy, option forwarded'), 'forwarded');
  assert.equal(misdeclared.bucket(node({ 'x-forwarded-for': VISITOR, forwarded: `for=${BALANCER}` }, PINNED)), 'unknown:missing');
  const chosen = known(misdeclared.explain(node({ 'x-forwarded-for': VISITOR, forwarded: `for=${ATTACKER}, for=${BALANCER}` }, PINNED)));
  assert.deepEqual([chosen.ip, chosen.trust], [ATTACKER, 'checked']);
});

test("more than one proxy: the load balancer's at has to be an address only it connects from, and it has to append on every request", () => {
  // the bridge gateway in at: a client reaching a published port arrives as the gateway too, and its list is checked
  for (const inner of BEHIND) {
    const recorded: Record<string, string> =
      inner.writes === 'forwarded' ? { forwarded: `for=${ATTACKER}, for=${GATEWAY}` }
      : inner === row('nginx, realip') ? { 'x-forwarded-for': ATTACKER, 'x-real-ip': GATEWAY }
      : { 'x-forwarded-for': `${ATTACKER}, ${GATEWAY}` };
    const explained = known(chainOf(inner, undefined, GATEWAY).explain(node(recorded, PINNED)));
    assert.deepEqual([explained.ip, explained.trust, explained.anchor], [ATTACKER, 'checked', 'peer'], inner.name);
  }
  // a load balancer that passes the visitor's list on without appending, as HAProxy's if-none does
  const kept = known(chainOf(row('nginx, $proxy')).explain(node({ 'x-forwarded-for': `${ATTACKER}, ${BALANCER}` }, PINNED)));
  assert.deepEqual([kept.ip, kept.trust, kept.anchor], [ATTACKER, 'checked', 'peer']);
});

test('more than one proxy, breaks when: Traefik or Caddy replaces the list, realip changes $remote_addr, or a client skips the load balancer', () => {
  // without trustedIPs or trusted_proxies, the list is replaced with the load balancer's address
  for (const inner of [row('Traefik'), row('Caddy')]) {
    const replaced = unknown(chainOf(inner).explain(node({ 'x-forwarded-for': BALANCER }, PINNED)));
    assert.equal(replaced.reason, 'missing', inner.name);
    assert.equal(replaced.message, "x-forwarded-for has no entry left for hop 1 (load balancer)'s record of the visitor", inner.name);
  }
  // nginx replacing the list with proxy_set_header X-Forwarded-For $remote_addr
  assert.equal(chainOf(row('nginx, $proxy')).bucket(node({ 'x-forwarded-for': BALANCER }, PINNED)), 'unknown:missing');
  // a Forwarded header with only the load balancer's element: it wrote nothing for the visitor
  const element = unknown(chainOf(row('HAProxy, option forwarded')).explain(node({ forwarded: `for=${BALANCER}` }, PINNED)));
  assert.equal(element.reason, 'missing');
  assert.equal(element.message, "forwarded has no entry left for hop 1 (load balancer)'s record of the visitor");
  // realip from X-Forwarded-For makes $remote_addr the visitor, which nginx then records as the load balancer
  const appended = unknown(chainOf(row('nginx, $proxy')).explain(node({ 'x-forwarded-for': `${VISITOR}, ${VISITOR}` }, PINNED)));
  assert.equal(appended.reason, 'hop-check-failed');
  assert.match(appended.message, /^x-forwarded-for\[-1\] is 198\.51\.100\.7, a reserved address outside 192\.0\.2\.10, where hop 1 \(load balancer\)'s address should be$/);
  const real = unknown(chainOf(row('nginx, realip')).explain(node({ 'x-forwarded-for': VISITOR, 'x-real-ip': VISITOR }, PINNED)));
  assert.equal(real.reason, 'hop-check-failed');
  assert.match(real.message, /^x-real-ip is 198\.51\.100\.7, .* where hop 1 \(load balancer\)'s address should be$/);
  // if-none keeps the load balancer's list and adds nothing
  assert.equal(chainOf(row('HAProxy, option forwardfor')).bucket(node({ 'x-forwarded-for': VISITOR }, PINNED)), 'unknown:hop-check-failed');
  // a client that connects to the inner proxy itself is recorded at its own address
  for (const inner of BEHIND) {
    const direct: Record<string, string> = inner.writes === 'forwarded' ? { forwarded: `for=${VISITOR}, for=${ATTACKER}` } : { 'x-forwarded-for': `${VISITOR}, ${ATTACKER}`, 'x-real-ip': ATTACKER };
    assert.equal(chainOf(inner).bucket(node(direct, PINNED)), 'unknown:hop-check-failed', inner.name);
    // and one that reaches the app's port fails the peer check
    assert.equal(chainOf(inner).bucket(node(inner.kept, '172.18.0.3')), 'unknown:peer-check-failed', inner.name);
  }
});

// ---- Fly Proxy ----

const fly = proxy({ name: 'Fly Proxy', writes: 'fly-client-ip' });
const APP = '192.0.2.20';
const FLY_PEER = '192.0.2.21';

test("Fly's HTTP handler: Fly-Client-IP is declared even with a socket peer, and X-Forwarded-For ends in the app's IP", () => {
  const warnings: string[] = [];
  const clientIp = createClientIp({ chain: [fly], onWarning: ({ code }) => void warnings.push(code) });
  const optIn = createClientIp({ chain: [fly], declaredBuckets: 'address', ...quiet });
  for (const [ip, key] of [[VISITOR, VISITOR], ['2001:db8:1:2::7', '2001:db8:1:2::/64']]) {
    const headers = { 'fly-client-ip': ip, 'x-forwarded-for': `${ip}, ${APP}` };
    for (const request of [node(headers, FLY_PEER), new Request('https://app.example/', { headers })]) {
      const explained = known(clientIp.explain(request));
      assert.deepEqual([explained.ip, explained.header, explained.trust, explained.usable], [ip, 'fly-client-ip', 'declared', false]);
      assert.equal(clientIp(request), undefined);
      assert.equal(clientIp.within(request, ipRanges(ip)), false);
      assert.equal(explained.key, key);
      assert.equal(clientIp.bucket(request), request instanceof Request ? 'declared' : 'peer:' + FLY_PEER);
      assert.equal(optIn.bucket(request), 'declared:' + key);
    }
  }
  assert.deepEqual(warnings, ['never-checked', 'never-checked']); // once per request shape
});

test('Fly Proxy: a missing or repeated Fly-Client-IP never falls back to X-Forwarded-For', () => {
  const clientIp = createClientIp({ chain: [fly], ...quiet });
  const headers = { 'x-forwarded-for': `${VISITOR}, ${APP}` };
  const request = new Request('https://app.example/', { headers });
  assert.equal(clientIp.bucket(node(headers, FLY_PEER)), 'unknown:missing');
  assert.equal(clientIp.bucket(request), 'unknown:missing');
  request.headers.append('Fly-Client-IP', VISITOR);
  request.headers.append('Fly-Client-IP', VISITOR);
  assert.equal(clientIp.bucket(node({ ...headers, 'fly-client-ip': `${VISITOR}, ${VISITOR}` }, FLY_PEER)), 'unknown:not-single');
  assert.equal(clientIp.bucket(request), 'unknown:not-single');
});
