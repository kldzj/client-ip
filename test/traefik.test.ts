import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import type { Explanation, Known, Unknown } from '../src/explain';
import { cloudflare } from '../src/hops/cloudflare';
import { proxies, proxy } from '../src/hops/proxy';
import { traefik } from '../src/hops/traefik';

// 'traefik' and traefik({ at, originSecret }), against the Traefik rows of the README and their "What to watch for"
// cases. Traefik v3 handles X-Forwarded-For according to the peer. From a peer outside forwardedHeaders.trustedIPs it
// replaces the header with the peer; from a trusted peer (or with insecure) it appends the peer; notAppendXForwardedFor
// appends nothing; behind PROXY protocol the carried source is the peer. X-Real-IP is set to the peer only when empty,
// and a trusted peer's is kept, so it is never read.

const quiet = { onWarning: false } as const;
const node = (headers: Record<string, string>, remoteAddress?: string) => ({ headers, socket: { remoteAddress, destroyed: false } }) as never;

function known(explained: Explanation): Known {
  assert.equal(explained.kind, 'known', explained.summary);
  return explained as Known;
}
function unknown(explained: Explanation): Unknown {
  assert.equal(explained.kind, 'unknown', explained.summary);
  return explained as Unknown;
}

// Traefik in Docker, pinned with ipv4_address on a network only it and the app share.
const TRAEFIK = '172.18.0.2';
const VISITOR = '198.51.100.7';
const SECRET = 'c2VjcmV0LXZhbHVlLWZvci10ZXN0cy0xMjM0NTY3OA';
const POD = '10.42.1.17';

test('Traefik → app in Docker: the entry Traefik appends is the visitor, checked by its pinned address', () => {
  const clientIp = createClientIp({ chain: [traefik({ at: TRAEFIK })], ...quiet });
  // a visitor outside trustedIPs: Traefik drops the forged X-Forwarded-For and X-Real-IP, and both become the visitor
  const request = node({ 'x-forwarded-for': VISITOR, 'x-real-ip': VISITOR }, TRAEFIK);
  assert.equal(clientIp(request), VISITOR);
  const explained = known(clientIp.explain(request));
  assert.deepEqual([explained.trust, explained.anchor, explained.header], ['checked', 'peer', 'x-forwarded-for']);
});

test('Traefik → app in Docker: a trusted peer\'s list is kept and the peer appended; only the last entry is read', () => {
  const clientIp = createClientIp({ chain: [traefik({ at: TRAEFIK })], ...quiet });
  // with forwardedHeaders.insecure, or a trusted peer: the sent list stays, and the visitor is appended last
  const request = node({ 'x-forwarded-for': `garbage, 10.0.0.1, ${VISITOR}`, 'x-real-ip': '192.0.2.66' }, TRAEFIK);
  assert.equal(clientIp(request), VISITOR);
  const explained = known(clientIp.explain(request));
  assert.match(explained.trace, /not read +x-real-ip '192\.0\.2\.66': traefik's peer \(a reserved address\), not the visitor/);
  // another container on the network, or a published port: the peer isn't Traefik
  const bypass = unknown(clientIp.explain(node({ 'x-forwarded-for': VISITOR }, '172.18.0.3')));
  assert.equal(bypass.reason, 'peer-check-failed');
});

test("'traefik' never reads x-real-ip: a request with only x-real-ip is missing, with the hint naming what removes Traefik's entry", () => {
  const clientIp = createClientIp({ chain: [traefik({ at: TRAEFIK })], ...quiet });
  const explained = unknown(clientIp.explain(node({ 'x-real-ip': VISITOR }, TRAEFIK)));
  assert.equal(explained.reason, 'missing');
  assert.match(explained.hint!, /notAppendXForwardedFor/);
  assert.match(explained.hint!, /Headers middleware deletes it/);
});

test("the name 'traefik' is traefik() without options: innermost without at, its peer isn't checked and its answers are declared", () => {
  const clientIp = createClientIp({ chain: ['traefik'], ...quiet });
  const explained = known(clientIp.explain(node({ 'x-forwarded-for': `203.0.113.66, ${VISITOR}` }, '203.0.113.9')));
  assert.deepEqual([explained.ip, explained.trust], [VISITOR, 'declared']);
  const described = clientIp.describe();
  assert.match(described, /1 traefik +appends x-forwarded-for · no at: its peer isn't checked/);
  assert.match(described, /PROXY protocol trusted only from the load balancer \(proxyProtocol\.trustedIPs\), never insecure\./);
  assert.match(described, /hop 1 \(traefik\) as the README lists it under "Each named hop assumes"/);
});

// A hop in front with a single address: an edge proxy at 192.0.2.10 appending its peer.
const EDGE = '192.0.2.10';
const edgeXff = () => proxy({ name: 'edge', writes: 'x-forwarded-for', at: EDGE });

test('behind a hop in front that trustedIPs covers: its entry survives, and the peer vouches outward through both', () => {
  const clientIp = createClientIp({ chain: [edgeXff(), traefik({ at: TRAEFIK })], ...quiet });
  const request = node({ 'x-forwarded-for': `10.9.9.9, ${VISITOR}, ${EDGE}` }, TRAEFIK);
  const explained = known(clientIp.explain(request));
  assert.deepEqual([explained.ip, explained.trust, explained.anchor], [VISITOR, 'checked', 'peer']);
});

test("behind a hop in front that trustedIPs doesn't cover: Traefik replaced the list, the hop in front's record is missing, and the trace says why", () => {
  const clientIp = createClientIp({ chain: [edgeXff(), traefik({ at: TRAEFIK })], ...quiet });
  const explained = unknown(clientIp.explain(node({ 'x-forwarded-for': EDGE }, TRAEFIK)));
  assert.equal(explained.reason, 'missing');
  assert.match(explained.trace, /x-forwarded-for has no entry left of this one for hop 1 \(edge\): Traefik replaces the list from a peer outside forwardedHeaders\.trustedIPs\. Does it cover hop 1 \(edge\)'s addresses\?/);
  // the note is only for that case
  const fine = known(clientIp.explain(node({ 'x-forwarded-for': `${VISITOR}, ${EDGE}` }, TRAEFIK)));
  assert.doesNotMatch(fine.trace, /no entry left/);
});

test("behind nginx writing x-real-ip: trusted, Traefik keeps nginx's x-real-ip; untrusted, it replaces it with nginx's address, which is refused", () => {
  const chain = [proxy({ name: 'nginx', writes: 'x-real-ip', at: EDGE }), traefik({ at: TRAEFIK })];
  const clientIp = createClientIp({ chain, ...quiet });
  const kept = known(clientIp.explain(node({ 'x-real-ip': VISITOR, 'x-forwarded-for': `${VISITOR}, ${EDGE}` }, TRAEFIK)));
  assert.deepEqual([kept.ip, kept.trust, kept.header], [VISITOR, 'checked', 'x-real-ip']);
  // nginx outside trustedIPs: X-Real-Ip and X-Forwarded-For both become nginx's address, which would be a checked answer
  const replaced = unknown(clientIp.explain(node({ 'x-real-ip': EDGE, 'x-forwarded-for': EDGE }, TRAEFIK)));
  assert.equal(replaced.reason, 'hop-check-failed');
  assert.equal(replaced.message, "x-real-ip is 192.0.2.10, hop 1 (nginx)'s own address as hop 2 (traefik) recorded it in x-forwarded-for[-1], where hop 1 (nginx) records the address that connected to it");
  assert.match(replaced.hint!, /add hop 1 \(nginx\)'s address to the entry point's trustedIPs/);
  // with both of nginx's lines, the same refusal comes before the missing list entry, for its hint
  const pair = createClientIp({ chain: [proxy({ name: 'nginx', writes: ['x-real-ip', 'x-forwarded-for'], at: EDGE }), traefik({ at: TRAEFIK })], ...quiet });
  assert.equal(pair(node({ 'x-real-ip': VISITOR, 'x-forwarded-for': `${VISITOR}, ${EDGE}` }, TRAEFIK)), VISITOR);
  assert.match(unknown(pair.explain(node({ 'x-real-ip': EDGE, 'x-forwarded-for': EDGE }, TRAEFIK))).hint!, /trustedIPs/);
});

test("covered by a group behind nginx writing x-real-ip: the replaced x-real-ip is refused as when Traefik has its own at", () => {
  const originSecret = { header: 'x-proxy-auth', value: SECRET };
  const chain = [proxy({ name: 'nginx', writes: 'x-real-ip', at: EDGE, originSecret }), 'traefik', proxies({ name: 'pod network', at: '10.42.0.0/16' })] as const;
  const clientIp = createClientIp({ chain: [...chain], ...quiet });
  const kept = known(clientIp.explain(node({ 'x-real-ip': VISITOR, 'x-forwarded-for': `${VISITOR}, ${EDGE}`, 'x-proxy-auth': SECRET }, POD)));
  assert.deepEqual([kept.ip, kept.trust, kept.header], [VISITOR, 'checked', 'x-real-ip']);
  // nginx outside trustedIPs: Traefik replaced X-Real-Ip and X-Forwarded-For with nginx's address
  const replaced = unknown(clientIp.explain(node({ 'x-real-ip': EDGE, 'x-forwarded-for': EDGE, 'x-proxy-auth': SECRET }, POD)));
  assert.equal(replaced.reason, 'hop-check-failed');
  assert.equal(replaced.message, "x-real-ip is 192.0.2.10, hop 1 (nginx)'s own address as hop 2 (traefik) recorded it in x-forwarded-for[-1], where hop 1 (nginx) records the address that connected to it");
  assert.match(replaced.hint!, /add hop 1 \(nginx\)'s address to the entry point's trustedIPs/);
  assert.match(replaced.trace, /hop 2 traefik +wrote x-forwarded-for\[-1\] · covered by hop 3/);
});

test("Cloudflare's headers named in Connection are removed by Traefik, which fails closed, never an answer, never internal", () => {
  const originSecret = { header: 'x-origin-auth', value: SECRET };
  for (const chain of [[cloudflare({ originSecret }), 'traefik'], [cloudflare({ originSecret }), 'traefik', proxies({ name: 'pod network', at: '10.42.0.0/16' })]] as const) {
    const clientIp = createClientIp({ chain: [...chain], ...quiet });
    // Connection: cf-connecting-ip, x-origin-auth, cf-ray: what arrives is Cloudflare's list and x-real-ip
    const explained = unknown(clientIp.explain(node({ 'x-forwarded-for': `${VISITOR}, 172.70.34.12`, 'x-real-ip': '172.70.34.12' }, POD)));
    assert.ok(['missing', 'secret-failed'].includes(explained.reason), explained.summary);
  }
});

// The cluster row: an edge with a secret in front, a load balancer speaking PROXY protocol (not a hop), Traefik and the
// pods in one group. The edge here is proxy() with a range of its own; under Cloudflare it is cloudflare({ originSecret }).
function cluster() {
  const cdn = proxy({ name: 'cdn', writes: 'x-forwarded-for', at: '192.0.2.0/24', originSecret: { header: 'x-origin-auth', value: SECRET } });
  return createClientIp({ chain: [cdn, 'traefik', proxies({ name: 'pod network', at: '10.42.0.0/16' })], ...quiet });
}

test('the cluster row: with PROXY protocol the carried source is the peer Traefik appends, covered by the group', () => {
  const clientIp = cluster();
  const request = node({ 'x-forwarded-for': `${VISITOR}, ${EDGE}`, 'x-real-ip': EDGE, 'x-origin-auth': SECRET }, POD);
  const explained = known(clientIp.explain(request));
  assert.deepEqual([explained.ip, explained.trust, explained.anchor], [VISITOR, 'checked', 'secret']);
  assert.match(explained.trace, /hop 2 traefik +wrote x-forwarded-for\[-1\] · covered by hop 3/);
  assert.match(clientIp.describe(), /2 traefik +appends x-forwarded-for · covered by hop 3/);
});

test('the cluster row: PROXY protocol off, Traefik records the load balancer and replaces the list; the edge\'s place fails its range', () => {
  const clientIp = cluster();
  // no SNAT: Traefik sees the load balancer 10.0.0.254, outside trustedIPs, and replaces the header with it
  const replaced = unknown(clientIp.explain(node({ 'x-forwarded-for': '10.0.0.254', 'x-origin-auth': SECRET }, POD)));
  assert.equal(replaced.reason, 'hop-check-failed');
  // SNAT to a node address inside the pod range: the visitor's entry lands where the edge's address should be
  const snat = unknown(clientIp.explain(node({ 'x-forwarded-for': `${VISITOR}, 10.42.0.1`, 'x-origin-auth': SECRET }, POD)));
  assert.equal(snat.reason, 'hop-check-failed');
});

test('Traefik in Kubernetes, no edge: the secret its Headers middleware sets vouches, never the shared pod network', () => {
  const originSecret = { header: 'x-proxy-auth', value: SECRET };
  const clientIp = createClientIp({ chain: [traefik({ at: '10.42.0.0/16', originSecret })], ...quiet });
  const signed = known(clientIp.explain(node({ 'x-forwarded-for': VISITOR, 'x-proxy-auth': SECRET }, POD)));
  assert.deepEqual([signed.ip, signed.trust, signed.anchor], [VISITOR, 'checked', 'secret']);
  // customRequestHeaders overwrites a visitor's header, so a guess or a second line arrives only by bypassing Traefik
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': VISITOR, 'x-proxy-auth': 'guess' }, POD)), 'unknown:secret-failed');
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': VISITOR, 'x-proxy-auth': `${SECRET}, ${SECRET}` }, POD)), 'unknown:secret-failed');
  assert.equal(clientIp.bucket(node({ 'x-forwarded-for': VISITOR }, POD)), 'unknown:secret-failed');
  // without the secret, a pod-range at only checks consistency: anything in the namespace connects from it
  const unsigned = createClientIp({ chain: [traefik({ at: '10.42.0.0/16' })], ...quiet });
  assert.equal(known(unsigned.explain(node({ 'x-forwarded-for': VISITOR }, POD))).trust, 'declared');
  assert.match(clientIp.describe(), /Its origin secret: a Headers middleware with customRequestHeaders 'x-proxy-auth' on the app's router\./);
  // a named sidecar inside: it records Traefik's pod address, and the secret still vouches for Traefik's entry
  const sidecar = createClientIp({ chain: [traefik({ at: '10.42.0.0/16', originSecret }), proxy({ name: 'sidecar', writes: 'x-forwarded-for' })], ...quiet });
  const through = known(sidecar.explain(node({ 'x-forwarded-for': `${VISITOR}, ${POD}`, 'x-proxy-auth': SECRET }, '127.0.0.1')));
  assert.deepEqual([through.ip, through.trust, through.anchor], [VISITOR, 'checked', 'secret']);
  assert.equal(sidecar.bucket(node({ 'x-forwarded-for': `${VISITOR}, 10.0.0.9`, 'x-proxy-auth': SECRET }, '127.0.0.1')), 'unknown:hop-check-failed');
});

test('breaks when: forwardedHeaders.notAppendXForwardedFor or a Headers middleware that deletes X-Forwarded-For', () => {
  const alone = createClientIp({ chain: [traefik({ at: TRAEFIK })], ...quiet });
  // an untrusted peer: X-Forwarded-For is dropped and nothing is appended
  const absent = unknown(alone.explain(node({ 'x-real-ip': VISITOR }, TRAEFIK)));
  assert.equal(absent.reason, 'missing');
  assert.match(absent.hint!, /forwardedHeaders\.notAppendXForwardedFor is set/);
  // behind a trusted hop: the hop's list arrives unappended, so the visitor stands where its address should
  const behind = createClientIp({ chain: [edgeXff(), traefik({ at: TRAEFIK })], ...quiet });
  assert.equal(behind.bucket(node({ 'x-forwarded-for': VISITOR }, TRAEFIK)), 'unknown:hop-check-failed');
});

test('breaks when: a Headers middleware sets X-Forwarded-For, or proxyProtocol.insecure lets anyone claim a source', () => {
  // behind a hop with a range, a set value stands where that hop's address should and fails its check
  const behind = createClientIp({ chain: [edgeXff(), traefik({ at: TRAEFIK })], ...quiet });
  assert.equal(behind.bucket(node({ 'x-forwarded-for': '10.0.0.1' }, TRAEFIK)), 'unknown:hop-check-failed');
  // as hop 1, what Traefik records is the answer: a claimed PROXY source is indistinguishable from a visitor, which is
  // why the README rules both configurations out
  const alone = createClientIp({ chain: [traefik({ at: TRAEFIK })], ...quiet });
  assert.equal(alone(node({ 'x-forwarded-for': '203.0.113.66' }, TRAEFIK)), '203.0.113.66');
});

test('traefik() reports bad options through createClientIp(), with every other problem in the chain', () => {
  const issues = (hop: unknown) => {
    try {
      createClientIp({ chain: [hop as never] });
    } catch (error) {
      return (error as { issues: { where: string; message: string }[] }).issues;
    }
    return assert.fail('accepted');
  };
  assert.deepEqual(issues(traefik('10.0.0.1' as never)), [{ where: 'hop 1 (traefik)', message: "traefik() takes { at, originSecret }, or nothing, not '10.0.0.1'." }]);
  assert.match(issues(traefik({ at: TRAEFIK, trustedIPs: ['10.0.0.1'] } as never))[0]!.message, /traefik\(\) has no option 'trustedIPs'; it takes 'at', 'originSecret'\./);
  assert.match(issues(traefik({ at: '0.0.0.0/0' }))[0]!.message, /every address/);
  assert.match(issues(traefik({ at: TRAEFIK, originSecret: { header: 'x-proxy-auth', value: 'short' } }))[0]!.message, /is shorter than 32 characters/);
  assert.match(issues(traefik({ at: TRAEFIK, originSecret: { header: 'x-forwarded-for', value: SECRET } }))[0]!.message, /reads/);
  for (const options of [undefined, {}, { at: 'unchecked' as const }, { at: 'unix' as const }]) assert.doesNotThrow(() => createClientIp({ chain: [traefik(options)] }));
});
