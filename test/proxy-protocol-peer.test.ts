import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp, ipRanges, proxy, type ProxyProtocolHeader, proxyProtocolPeer } from '../src/index';

const tcp = {
  version: 2,
  command: 'proxy',
  family: 'ipv4',
  transport: 'tcp',
  source: { address: '198.51.100.7', port: 3456 },
} as const;
const request = { headers: {}, socket: { remoteAddress: '192.0.2.10' } };
const direct = createClientIp({ chain: [], onWarning: false });

test('a PROXY protocol peer is a snapshot of the TCP source, with the same spelling as a socket peer', () => {
  const source = { address: '2001:0DB8:0:1:0:0:0:7', port: 443 };
  const peer = proxyProtocolPeer({ ...tcp, family: 'ipv6', source });
  source.address = '192.0.2.99';
  assert.deepEqual(peer, { address: '2001:db8:0:1::7' });
  assert.ok(Object.isFrozen(peer));
  assert.equal(direct(request, { peer }), '2001:db8:0:1::7');
  assert.equal(direct.bucket(request, { peer }), '2001:db8:0:1::/64');
  assert.equal(direct.within(request, ipRanges('2001:db8::/32'), { peer }), true);
  assert.equal(direct.internal(request, { peer }), false);
  const explanation = direct.explain(request, { peer });
  assert.equal(explanation.kind, 'known');
  assert.equal(explanation.anchor, 'peer');
  assert.equal(explanation.header, undefined);
  assert.doesNotMatch(explanation.trace, /192\.0\.2\.10|checked by the socket/);
  assert.equal(direct(request), '192.0.2.10');
});

test('only v1 can mix address families, and mapped IPv6 sources become IPv4', () => {
  assert.deepEqual(proxyProtocolPeer({ ...tcp, version: 1, family: 'ipv6' }), { address: tcp.source.address });
  const mapped = { address: '::ffff:198.51.100.7' };
  assert.deepEqual(proxyProtocolPeer({ ...tcp, family: 'ipv6', source: mapped }), { address: tcp.source.address });
  assert.equal(proxyProtocolPeer({ ...tcp, family: 'ipv6' }), null);
  assert.equal(proxyProtocolPeer({ ...tcp, source: { address: '2001:db8::7' } }), null);
  assert.equal(proxyProtocolPeer({ ...tcp, source: mapped }), null);
});

test('the carried address can be an HTTP proxy, which the chain still has to check', () => {
  const options = { peer: proxyProtocolPeer(tcp) };
  const req = new Request('https://example.com/', { headers: { 'x-real-ip': '203.0.113.8' } });
  const via = (at: string) => createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at })], onWarning: false });
  assert.equal(via(tcp.source.address)(req, options), '203.0.113.8');
  assert.equal(via('192.0.2.10').bucket(req, options), 'unknown:peer-check-failed');
  const local = proxyProtocolPeer({ ...tcp, source: { address: '127.0.0.1' } });
  assert.equal(direct(request, { peer: local }), undefined);
  assert.equal(direct.bucket(request, { peer: local }), '127.0.0.1');
});

test('a missing or non-TCP source gives no peer, even if the record includes addresses', () => {
  const cases: (ProxyProtocolHeader | null | undefined)[] = [
    null, undefined,
    { ...tcp, command: 'local' },
    { ...tcp, family: 'unspec' },
    { ...tcp, transport: 'unspec' },
    { ...tcp, transport: 'udp' },
    { ...tcp, family: 'unix', source: { path: '/app.sock' } },
    { ...tcp, source: { path: '/app.sock' } },
    { ...tcp, source: undefined },
  ];
  for (const header of cases) {
    const peer = proxyProtocolPeer(header);
    assert.equal(peer, null, JSON.stringify(header));
    assert.equal(direct.bucket(request, { peer }), 'unknown:no-peer');
  }
});

test('only bare, specified IP addresses from a decoded v1 or v2 record supply a peer', () => {
  const invalid = ['', '0.0.0.0', '::', '::ffff:0.0.0.0', ' 198.51.100.7', '198.51.100.7:80', '[2001:db8::7]', 'fe80::1%eth0', 'not an IP'];
  for (const address of invalid) {
    assert.equal(proxyProtocolPeer({ ...tcp, family: address.includes(':') ? 'ipv6' : 'ipv4', source: { address } }), null, address);
  }
});

test('missing fields, inherited sources and unreadable decoded records give no peer', () => {
  const { source, ...rest } = tcp;
  const cases: unknown[] = [
    '198.51.100.7',
    { ...tcp, version: 3 },
    { ...tcp, source: null },
    { ...tcp, source: Object.create(source) },
    Object.assign(Object.create({ source }), rest),
    { ...tcp, source: { get address(): never { throw new Error('address unavailable'); } } },
    { ...rest, get source(): never { throw new Error('source unavailable'); } },
  ];
  for (const header of cases) assert.equal(proxyProtocolPeer(header as ProxyProtocolHeader), null);
});
