import assert from 'node:assert/strict';
import { test } from 'node:test';
import { nodeImage, startExample } from './lib.mjs';

const client = `
    image: ${nodeImage('node-proxy-protocol')}
    command: [sleep, "600"]
    init: true
    cap_drop: [ALL]
    mem_limit: 128m`;

const example = startExample('node-proxy-protocol', {
  // The visitor gets an address from a documentation range, which counts as public.
  override: `
services:
  haproxy:
    ports: !override ["127.0.0.1::8080"]
    networks:
      internet: {}
  visitor:${client}
    networks:
      internet:
        ipv4_address: 198.51.100.7
  neighbour:${client}
    networks: [web]
networks:
  internet:
    internal: true
    ipam:
      config:
        - subnet: 198.51.100.0/24
`,
});

/** Sends bytes as they are and returns the first line of the answer, or '' if the server closes without one. */
function raw(service, host, port, bytes) {
  const source = `
    import { connect } from 'node:net';
    const [host, port, bytes] = process.argv.slice(1);
    const socket = connect(Number(port), host, () => socket.write(bytes));
    let answer = '';
    socket.setEncoding('latin1').on('data', (data) => (answer += data)).on('error', () => {});
    socket.setTimeout(5000, () => { answer = 'timed out'; socket.destroy(); });
    socket.on('close', () => console.log(JSON.stringify(answer.split('\\r\\n')[0])));`;
  return example.run(service, source, host, String(port), bytes);
}

const GET = 'GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n';
const FORGED = 'PROXY TCP4 203.0.113.66 10.87.2.3 40000 3000\r\n';

test('a visitor cannot pick an address with headers', async () => {
  for (const headers of [{}, { 'x-forwarded-for': '203.0.113.66', 'x-real-ip': '203.0.113.66', forwarded: 'for=203.0.113.66' }]) {
    assert.deepEqual(await example.request('visitor', 'http://haproxy:8080/', headers), {
      status: 200,
      body: 'Your address is 198.51.100.7\n',
    });
  }
  // the README names this limit
  const { body } = await example.request('visitor', 'http://haproxy:8080/', { 'cf-connecting-ip': '203.0.113.66' });
  assert.equal(body, 'Your address is unknown\n');
});

test('a PROXY header sent through the load balancer is refused', async () => {
  assert.equal(await raw('visitor', 'haproxy', 8080, GET), 'HTTP/1.1 200 OK');
  assert.match(await raw('visitor', 'haproxy', 8080, FORGED + GET), /^HTTP\/1\.1 400 /);
});

test('callers that bypass the load balancer get no answer', async () => {
  assert.equal(await raw('neighbour', 'app', 3000, GET), '');
  assert.equal(await raw('neighbour', 'app', 3000, FORGED + GET), '');
  assert.match(await example.compose('logs', 'app'), /Closed a connection from 10\.87\.2\.\d+/);
});

test('the published port leads to the load balancer, and a private address is not an answer by default', async () => {
  const address = await example.published('haproxy', 8080);
  assert.match(address, /^127\.0\.0\.1:/);
  assert.equal(await (await fetch(`http://${address}/`)).text(), 'Your address is unknown\n');
});
