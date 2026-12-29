import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import type { ClientIpWarning } from '../src/errors';
import type { Unknown } from '../src/explain';
import { proxy } from '../src/hops/proxy';

// Each request's peer is none, a Unix socket, lost, or an address, and a chain that reads the peer never falls
// back to the headers when it is lost.

const quiet = { onWarning: false } as const;
const fetchRequest = (headers: Record<string, string> = {}): Request => new Request('https://app.example/', { headers });
const nodeRequest = (headers: Record<string, string>, socket: object | null) => ({ headers, socket }) as never;
/** How Node.js shows an open Unix socket. */
const unixSocket = () => ({ remoteAddress: undefined, destroyed: false });

function unknown(explained: ReturnType<ReturnType<typeof createClientIp>['explain']>): Unknown {
  assert.equal(explained.kind, 'unknown', explained.summary);
  return explained as Unknown;
}

test('chain []: a Node.js request answers its socket address; a zone is dropped and the text is canonical', () => {
  const clientIp = createClientIp({ chain: [], ...quiet });
  assert.equal(clientIp(nodeRequest({ 'x-forwarded-for': '1.2.3.4' }, { remoteAddress: '::ffff:198.51.100.7', destroyed: false })), '198.51.100.7');
  assert.equal(clientIp(nodeRequest({}, { remoteAddress: '2001:DB8::1%eth0', destroyed: false })), '2001:db8::1');
  assert.equal(clientIp.bucket(nodeRequest({}, { remoteAddress: '2001:db8:1:2::7', destroyed: false })), '2001:db8:1:2::/64');
});

test('chain []: a peer passed in replaces the socket, in every shape it comes in', () => {
  const clientIp = createClientIp({ chain: [], ...quiet });
  const request = nodeRequest({}, { remoteAddress: '203.0.113.9', destroyed: false });
  assert.equal(clientIp(request, { peer: { address: '198.51.100.7' } }), '198.51.100.7');
  assert.equal(clientIp(fetchRequest(), { peer: { remoteAddress: '198.51.100.8' } }), '198.51.100.8');
  assert.equal(clientIp(fetchRequest(), { peer: { transport: 'tcp', hostname: '198.51.100.9' } }), '198.51.100.9');
  assert.equal(clientIp(new Headers(), { peer: { address: '198.51.100.10' } }), '198.51.100.10');
});

test('chain []: no peer on a Fetch request is no-peer, with how to pass one', () => {
  const clientIp = createClientIp({ chain: [], ...quiet });
  const explained = unknown(clientIp.explain(fetchRequest({ 'x-forwarded-for': '198.51.100.7' })));
  assert.equal(explained.reason, 'no-peer');
  assert.match(explained.hint!, /requestIP/);
  assert.equal(clientIp.bucket(fetchRequest()), 'unknown:no-peer');
  assert.equal(clientIp(fetchRequest()), undefined);
});

test('chain []: a lost peer is no-peer, never the headers: peer null, peer undefined, a destroyed socket, an empty peer', () => {
  const clientIp = createClientIp({ chain: [], ...quiet });
  const headers = { 'x-forwarded-for': '198.51.100.7', 'x-real-ip': '198.51.100.7' };
  for (const options of [{ peer: null }, { peer: undefined }, { peer: {} }, { peer: { address: '' } }]) {
    assert.equal(clientIp.bucket(fetchRequest(headers), options), 'unknown:no-peer', JSON.stringify(options));
  }
  assert.equal(clientIp.bucket(nodeRequest(headers, { destroyed: true })), 'unknown:no-peer');
  assert.equal(clientIp.bucket(nodeRequest(headers, null)), 'unknown:no-peer');
  const explained = unknown(clientIp.explain(fetchRequest(headers), { peer: null }));
  assert.match(explained.hint!, /before the first await/);
});

test('chain []: a Unix peer is no-peer, with the hint to declare the proxy with at: unix', () => {
  const clientIp = createClientIp({ chain: [], ...quiet });
  const fromNode = unknown(clientIp.explain(nodeRequest({}, unixSocket())));
  assert.equal(fromNode.reason, 'no-peer');
  assert.match(fromNode.hint!, /at: 'unix'/);
  const fromDeno = unknown(clientIp.explain(fetchRequest(), { peer: { transport: 'unix' } }));
  assert.equal(fromDeno.reason, 'no-peer');
});

test("an innermost hop with any at reads the peer: lost is no-peer, under a range and under Cloudflare-wide ranges", () => {
  const nginx = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })], ...quiet });
  const headers = { 'x-real-ip': '198.51.100.7' };
  assert.equal(nginx.bucket(fetchRequest(headers), { peer: null }), 'unknown:no-peer');
  assert.equal(nginx.bucket(nodeRequest(headers, { destroyed: true })), 'unknown:no-peer');
  const wide = createClientIp({ chain: [proxy({ name: 'lb', writes: 'x-forwarded-for', at: '10.0.0.0/8' })], ...quiet });
  assert.equal(wide.bucket(fetchRequest({ 'x-forwarded-for': '198.51.100.7' }), { peer: undefined }), 'unknown:no-peer');
});

test("an innermost hop with any at: no peer on this runtime (a Fetch request) isn't checked, and the answer is declared", () => {
  const nginx = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' })], ...quiet });
  const explained = nginx.explain(fetchRequest({ 'x-forwarded-for': '198.51.100.7' }));
  assert.equal(explained.kind, 'known');
  assert.equal(explained.kind === 'known' && explained.trust, 'declared');
  assert.equal(nginx(fetchRequest({ 'x-forwarded-for': '198.51.100.7' })), undefined);
  assert.equal(nginx.explain(fetchRequest({ 'x-forwarded-for': '198.51.100.7' })).key, '198.51.100.7');
  assert.equal(nginx.bucket(fetchRequest({ 'x-forwarded-for': '198.51.100.7' })), 'declared');
});

test("an unchecked innermost hop (no at, or at: 'unchecked') reads a lost peer like a Fetch request", () => {
  for (const at of [undefined, 'unchecked'] as const) {
    const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', ...(at === undefined ? {} : { at }) })], ...quiet });
    const headers = { 'x-real-ip': '198.51.100.7' };
    assert.equal(clientIp.explain(fetchRequest(headers), { peer: null }).key, '198.51.100.7');
    assert.equal(clientIp.bucket(fetchRequest(headers), { peer: null }), 'declared');
    assert.equal(clientIp.explain(nodeRequest(headers, { destroyed: true })).key, '198.51.100.7');
    assert.equal(clientIp.bucket(nodeRequest(headers, { destroyed: true })), 'declared');
    assert.equal(clientIp.explain(nodeRequest(headers, { destroyed: true })).kind === 'known' && clientIp.explain(nodeRequest(headers, null)).kind, 'known');
  }
});

test("at: 'unix' anchors a Unix peer, and a peer passed without an address or a socket counts as one; a TCP peer fails the check", () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'unix' })], ...quiet });
  const headers = { 'x-real-ip': '198.51.100.7' };
  const checked = clientIp.explain(nodeRequest(headers, unixSocket()));
  assert.equal(checked.kind === 'known' && checked.trust, 'checked', checked.summary);
  assert.equal(checked.kind === 'known' && checked.anchor, 'peer');
  assert.equal(clientIp(fetchRequest(headers), { peer: { transport: 'unix' } }), '198.51.100.7');
  // Bun's requestIP() is null for a Unix socket and for a closed request alike, and Hono's getConnInfo(c).remote
  // copies only the address: nothing tells them apart
  for (const peer of [null, undefined, {}, { address: undefined, port: undefined }]) {
    assert.equal(clientIp(fetchRequest(headers), { peer }), '198.51.100.7', JSON.stringify(peer));
  }
  assert.equal(clientIp.bucket(nodeRequest(headers, { remoteAddress: '127.0.0.1', destroyed: false })), 'unknown:peer-check-failed');
  // no peer on this runtime: nothing to check, so declared
  assert.equal(clientIp(fetchRequest(headers)), undefined);
});

test("at: 'unix' refuses a socket that closed, or one that shows TCP, without an address: no-peer, never the headers", () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'unix' })], ...quiet });
  const headers = { 'x-real-ip': '198.51.100.7' };
  // destroyed: a TCP client that reset, or a Unix one that closed; a local port without a remote address: a TCP client
  // that reset before Node.js noticed
  for (const socket of [{ destroyed: true }, { localPort: 8080, destroyed: true }, { localAddress: '127.0.0.1', localPort: 8080, destroyed: false }]) {
    assert.equal(clientIp.bucket(nodeRequest(headers, socket)), 'unknown:no-peer', JSON.stringify(socket));
    assert.equal(clientIp(nodeRequest(headers, socket)), undefined);
    assert.equal(clientIp.bucket(fetchRequest(headers), { peer: socket }), 'unknown:no-peer', JSON.stringify(socket));
  }
  // Deno names the transport
  assert.equal(clientIp.bucket(fetchRequest(headers), { peer: { transport: 'tcp' } }), 'unknown:no-peer');
  const explained = unknown(clientIp.explain(nodeRequest(headers, { destroyed: true })));
  assert.equal(explained.reason, 'no-peer');
  assert.equal(explained.message, "hop 1 (nginx) connects over a Unix socket, and this request's socket has closed or isn't a Unix socket");
  assert.equal(
    explained.hint,
    "The client may have reset: read bucket() or explain() before the first await. If the app also listens on TCP, listen only on the Unix socket. If the server gets a stream through emit('connection'), pass the underlying socket as peer.",
  );
  assert.match(explained.trace, /^unknown \(no-peer\): hop 1 \(nginx\) connects over a Unix socket/);
});

test("at: 'unix' refuses what no runtime hands over for a Unix socket: no socket, a stream that isn't one, a peer that isn't an object", () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'unix' })], ...quiet });
  const headers = { 'x-real-ip': '198.51.100.7' };
  // a Node.js request without a socket, or with one that shows nothing; a stream given to node:http with
  // emit('connection'), which has destroyed but none of the socket's address properties
  for (const request of [{ headers }, nodeRequest(headers, null), nodeRequest(headers, {}), nodeRequest(headers, { destroyed: false })]) {
    const explained = unknown(clientIp.explain(request as never));
    assert.equal(explained.reason, 'no-peer', JSON.stringify(request));
    assert.match(explained.hint!, /pass the underlying socket as peer/);
  }
  for (const peer of ['198.51.100.7', '', 7, true, { destroyed: false }]) {
    assert.equal(clientIp.bucket(fetchRequest(headers), { peer } as never), 'unknown:no-peer', JSON.stringify(peer));
    assert.equal(clientIp.bucket(nodeRequest(headers, unixSocket()), { peer } as never), 'unknown:no-peer', JSON.stringify(peer));
  }
  // the socket under the stream, passed as the peer, counts
  assert.equal(clientIp(nodeRequest(headers, { destroyed: false }), { peer: unixSocket() }), '198.51.100.7');
});

test("at: 'unix': a lost socket is a step-1 no-peer, ahead of a failed origin secret, and warns misconfigured", () => {
  const warnings: ClientIpWarning[] = [];
  const secret = 'S'.repeat(32);
  const clientIp = createClientIp({
    chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'unix', originSecret: { header: 'x-proxy-auth', value: secret } })],
    onWarning: (warning) => warnings.push(warning),
  });
  const headers = { 'x-real-ip': '198.51.100.7' };
  assert.equal(clientIp.bucket(nodeRequest(headers, { destroyed: true })), 'unknown:no-peer');
  assert.equal(clientIp.bucket(nodeRequest(headers, unixSocket())), 'unknown:secret-failed');
  assert.equal(clientIp(nodeRequest({ ...headers, 'x-proxy-auth': secret }, unixSocket())), '198.51.100.7');
  const misconfigured = warnings.find((warning) => warning.code === 'misconfigured' && warning.reason === 'no-peer');
  assert.ok(misconfigured, warnings.map((warning) => warning.message).join('\n'));
  assert.match(misconfigured.message, /listen only on the Unix socket/);
});

test("a Unix peer satisfies only at: 'unix': under loopback it is peer-check-failed, with the hint", () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })], ...quiet });
  const explained = unknown(clientIp.explain(nodeRequest({ 'x-real-ip': '198.51.100.7' }, unixSocket())));
  assert.equal(explained.reason, 'peer-check-failed');
  assert.match(explained.hint!, /at: 'unix'/);
});
