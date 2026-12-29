import assert from 'node:assert/strict';
import { once } from 'node:events';
import { createServer, get } from 'node:http';
import { connect } from 'node:net';
import { test } from 'node:test';
import { attach, proxyHeader } from '@kldzj/proxy-protocol';
import { createClientIp, proxyProtocolPeer } from '../src/index';

const loopback = '127.0.0.1';
const signature = '0d0a0d0a000d0a515549540a';
// v2 PROXY, TCP over IPv6, 36 bytes. Source port 12345, destination [2001:db8::8]:443.
const tcp6 = (source: string) => Buffer.from(signature + '21210024' + source + '20010db8000000000000000000000008' + '303901bb', 'hex');
const cases = [
  { version: 1, header: Buffer.from('PROXY TCP4 198.51.100.7 192.0.2.8 12345 443\r\n'), address: '198.51.100.7' },
  { version: 1, header: Buffer.from('PROXY TCP6 198.51.100.7 2001:db8::8 12345 443\r\n'), address: '198.51.100.7' },
  { version: 2, header: tcp6('20010db8000000000000000000000007'), address: '2001:db8::7' },
  { version: 2, header: tcp6('00000000000000000000ffffc6336407'), address: '198.51.100.7' },
  { version: 1, header: Buffer.from('PROXY UNKNOWN\r\n'), address: null },
  { version: 2, header: Buffer.from(signature + '20000000', 'hex'), address: null }, // LOCAL
];

/** Queue the load balancer's header before node:http writes the request on this connection. */
async function request(port: number, header: Buffer): Promise<unknown> {
  const req = get({
    host: loopback,
    port,
    signal: AbortSignal.timeout(5000),
    createConnection() {
      const socket = connect(port, loopback);
      socket.write(header);
      return socket;
    },
  });
  const [res] = await once(req, 'response');
  assert.equal(res.statusCode, 200);
  let body = '';
  for await (const chunk of res) body += chunk;
  return JSON.parse(body);
}

for (const overrideRemote of [false, true]) {
  test(`proxyProtocolPeer with @kldzj/proxy-protocol and overrideRemote: ${overrideRemote}`, async (t) => {
    // Accept loopback so falling back to the load balancer on UNKNOWN or LOCAL would give a visible answer.
    const clientIp = createClientIp({ chain: [], privateVisitors: true, onWarning: false });
    const server = createServer((req, res) => {
      const header = proxyHeader(req.socket);
      const peer = proxyProtocolPeer(header);
      res.end(JSON.stringify({ version: header?.version, peer, visitor: clientIp(req, { peer }) ?? null, fromSocket: clientIp(req) }));
    });
    attach(server, { from: [loopback], overrideRemote });
    server.listen(0, loopback);
    await once(server, 'listening');
    t.after(async () => {
      const closed = once(server, 'close');
      server.close();
      server.closeAllConnections();
      await closed;
    });
    const listening = server.address();
    assert.ok(listening && typeof listening === 'object');
    for (const { version, header, address } of cases) {
      assert.deepEqual(await request(listening.port, header), {
        version,
        peer: address === null ? null : { address },
        visitor: address,
        fromSocket: overrideRemote && address !== null ? address : loopback,
      });
    }
  });
}
