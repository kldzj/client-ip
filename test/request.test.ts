import assert from 'node:assert/strict';
import { test } from 'node:test';
import { firstPeer, rememberPeer } from '../src/internal/registry';
import { readSingle } from '../src/list';
import { readRequest } from '../src/request';
import { nodeHeaders } from './helpers/node-headers';

test('a Node.js header record is read by its lower-case name', () => {
  const read = readRequest({ headers: { 'x-forwarded-for': '203.0.113.7, 10.0.0.1', host: 'example.com' } });
  assert.equal(read?.shape, 'node');
  assert.equal(read?.header('x-forwarded-for'), '203.0.113.7, 10.0.0.1');
  assert.equal(read?.header('x-real-ip'), undefined);
});

test('an Express- or Koa-like request, with a header record and a get(), is read as the Node.js form', () => {
  const express = {
    headers: { 'x-forwarded-for': '203.0.113.7' },
    get: () => 'from get()',
    socket: { remoteAddress: '10.0.0.1', localAddress: '10.0.0.2', destroyed: false },
  };
  const read = readRequest(express);
  assert.equal(read?.shape, 'node');
  assert.equal(read?.header('x-forwarded-for'), '203.0.113.7');
  assert.deepEqual(read?.peer(), { state: 'address', address: '10.0.0.1' });
});

test('a client-sent header named "get" leaves a Node.js record in the Node.js form', () => {
  const read = readRequest({ headers: { get: 'x', 'x-real-ip': '198.51.100.7' } });
  assert.equal(read?.shape, 'node');
  assert.equal(read?.header('x-real-ip'), '198.51.100.7');
});

test('a Fetch Request is read through headers.get(), with duplicate lines joined', () => {
  const headers = new Headers([
    ['X-Forwarded-For', '203.0.113.7'],
    ['x-forwarded-for', '10.0.0.1'],
  ]);
  const read = readRequest(new Request('https://example.com/', { headers }));
  assert.equal(read?.shape, 'fetch');
  assert.equal(read?.header('x-forwarded-for'), '203.0.113.7, 10.0.0.1');
  assert.equal(read?.header('x-real-ip'), undefined);
  assert.deepEqual(read?.peer(), { state: 'none' });
});

test('Headers, and anything with a get(), is read in the Headers form', () => {
  const read = readRequest(new Headers({ 'cf-connecting-ip': '198.51.100.7' }));
  assert.equal(read?.shape, 'headers');
  assert.equal(read?.header('cf-connecting-ip'), '198.51.100.7');
  assert.deepEqual(read?.peer(), { state: 'none' });
  // Next.js's await headers() is a ReadonlyHeaders: only get() matters
  const next = readRequest({ get: (name: string) => (name === 'x-real-ip' ? '198.51.100.7' : null) });
  assert.equal(next?.shape, 'headers');
  assert.equal(next?.header('x-real-ip'), '198.51.100.7');
  assert.equal(next?.header('x-forwarded-for'), undefined);
});

test('arrays in a Node.js record are joined with ", ", as headersDistinct-style objects need', () => {
  const read = readRequest({ headers: { 'x-forwarded-for': ['203.0.113.7', '10.0.0.1'], 'x-real-ip': ['198.51.100.7'], 'x-empty': [] } });
  assert.equal(read?.header('x-forwarded-for'), '203.0.113.7, 10.0.0.1');
  assert.equal(read?.header('x-real-ip'), '198.51.100.7');
  assert.equal(read?.header('x-empty'), undefined);
});

test('values that are not strings, and names inherited from Object.prototype, are absent', () => {
  const read = readRequest({ headers: { 'x-number': 7, 'x-mixed': ['a', 7] } });
  assert.equal(read?.header('x-number'), undefined);
  // an entry that isn't a string still leaves its comma, so a duplicate stays visible
  assert.equal(read?.header('x-mixed'), 'a, ');
  for (const name of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) assert.equal(read?.header(name), undefined, name);
  assert.equal(readRequest(new Headers())?.header('constructor'), undefined);
});

test('a request in none of the shapes is not read', () => {
  for (const request of [undefined, null, 'x-forwarded-for: 1.2.3.4', 7, {}, { headers: 'x' }, { headers: null }, { get: 'x' }]) {
    assert.equal(readRequest(request), undefined, String(request));
  }
});

test('getters, get() and Proxy traps that throw read as absent, never as a throw', () => {
  const throwing = new Proxy(
    {},
    {
      get() {
        throw new Error('trap');
      },
      has() {
        throw new Error('trap');
      },
      getOwnPropertyDescriptor() {
        throw new Error('trap');
      },
    },
  );
  assert.equal(readRequest(throwing), undefined);
  const record = readRequest({ headers: throwing });
  // a Proxy whose get trap throws has no readable get(), so it is a record: and every read of it is absent
  assert.equal(record?.shape, 'node');
  assert.equal(record?.header('x-forwarded-for'), undefined);
  const fetchLike = readRequest({
    headers: {
      get() {
        throw new Error('get');
      },
    },
  });
  assert.equal(fetchLike?.header('x-forwarded-for'), undefined);
  const socketThrows = readRequest({
    headers: {},
    get socket(): never {
      throw new Error('socket');
    },
  });
  // a Node.js request's socket that can't be read is no Unix socket
  assert.deepEqual(socketThrows?.peer(), { state: 'lost', socket: true });
  assert.deepEqual(readRequest({ headers: {}, socket: throwing })?.peer(), { state: 'lost', socket: true });
});

// Peers, as each runtime hands them over

const tcp = { remoteAddress: '203.0.113.7', localAddress: '10.0.0.2', localPort: 8080, destroyed: false };
/** How Node.js shows an open Unix socket: the address getters are there, and return nothing. */
const unix = () => ({ remoteAddress: undefined, localAddress: undefined, localPort: undefined, destroyed: false });

/** A node:net Socket, whose address getters live on the prototype. */
class FakeSocket {
  destroyed = false;
  get remoteAddress(): string | undefined {
    return undefined;
  }
  get localPort(): number | undefined {
    return undefined;
  }
}

test('a Node.js request reads its socket: an address, a Unix socket, or lost, from a socket or without one', () => {
  const peer = (socket: unknown) => readRequest({ headers: {}, socket })?.peer();
  assert.deepEqual(peer(tcp), { state: 'address', address: '203.0.113.7' });
  // the address survives a reset when Node.js read it before (destroyed, with remoteAddress still there)
  assert.deepEqual(peer({ ...tcp, destroyed: true }), { state: 'address', address: '203.0.113.7' });
  // Node.js shows a Unix socket as neither address, not destroyed
  assert.deepEqual(peer(unix()), { state: 'unix' });
  assert.deepEqual(peer({ remoteAddress: undefined, destroyed: false }), { state: 'unix' });
  assert.deepEqual(peer(new FakeSocket()), { state: 'unix' });
  // a reset TCP socket, and a closed Unix socket, are destroyed without an address
  assert.deepEqual(peer({ remoteAddress: undefined, destroyed: true }), { state: 'lost', socket: true });
  assert.deepEqual(peer({ localAddress: '10.0.0.2', localPort: 8080, destroyed: true }), { state: 'lost', socket: true });
  // a TCP socket whose client reset before Node.js noticed: no remote address, a local port, not destroyed yet
  assert.deepEqual(peer({ remoteAddress: undefined, localAddress: '10.0.0.2', localPort: 8080, destroyed: false }), { state: 'lost', socket: true });
  assert.deepEqual(peer({ remoteAddress: undefined, localPort: 0, destroyed: false }), { state: 'lost', socket: true });
  // a local address without a port isn't TCP: Node.js shows a bound pipe's path there
  assert.deepEqual(peer({ ...unix(), localAddress: '/run/app.sock' }), { state: 'unix' });
  assert.deepEqual(peer({ ...unix(), localAddress: '' }), { state: 'unix' });
  assert.deepEqual(peer({ ...unix(), localPort: '8080' }), { state: 'unix' });
  // a stream without the socket's address properties, such as one handed to node:http with emit('connection')
  assert.deepEqual(peer({ destroyed: false }), { state: 'lost', socket: true });
  assert.deepEqual(peer({ localAddress: undefined, destroyed: false }), { state: 'lost', socket: true });
  const hasThrows = new Proxy(unix(), {
    has() {
      throw new Error('trap');
    },
  });
  assert.deepEqual(peer(hasThrows), { state: 'lost', socket: true });
  // no socket, or none that shows anything, on a Node.js request: no runtime hands one over, and it isn't a Unix socket
  assert.deepEqual(peer(undefined), { state: 'lost', socket: true });
  assert.deepEqual(peer(null), { state: 'lost', socket: true });
  assert.deepEqual(peer({}), { state: 'lost', socket: true });
  assert.deepEqual(peer('/run/app.sock'), { state: 'lost', socket: true });
  assert.deepEqual(readRequest({ headers: {} })?.peer(), { state: 'lost', socket: true });
});

test("a Node.js request keeps the peer its socket first gave, in every reader; a socket passed as peer is read afresh", () => {
  const socket = unix();
  const request = { headers: {}, socket };
  assert.deepEqual(readRequest(request)?.peer(), { state: 'unix' });
  socket.destroyed = true;
  assert.deepEqual(readRequest(request)?.peer(), { state: 'unix' });
  assert.deepEqual(readRequest(request, {})?.peer(), { state: 'unix' });
  // another request on the socket, first read after it closed, can't be told from a TCP client that reset
  assert.deepEqual(readRequest({ headers: {}, socket })?.peer(), { state: 'lost', socket: true });
  // as a peer, the socket is read afresh, from any request
  assert.deepEqual(readRequest(request, { peer: socket })?.peer(), { state: 'lost', socket: true });
  assert.deepEqual(readRequest(new Request('https://example.com/'), { peer: socket })?.peer(), { state: 'lost', socket: true });
  // a request first read lost, or with an address, keeps that too
  const late = { ...unix(), destroyed: true };
  const lateRequest = { headers: {}, socket: late };
  assert.deepEqual(readRequest(lateRequest)?.peer(), { state: 'lost', socket: true });
  late.destroyed = false;
  assert.deepEqual(readRequest(lateRequest)?.peer(), { state: 'lost', socket: true });
  const tcp: { remoteAddress: string | undefined; destroyed: boolean } = { remoteAddress: '198.51.100.7', destroyed: false };
  const tcpRequest = { headers: {}, socket: tcp };
  assert.deepEqual(readRequest(tcpRequest)?.peer(), { state: 'address', address: '198.51.100.7' });
  tcp.remoteAddress = undefined;
  tcp.destroyed = true;
  assert.deepEqual(readRequest(tcpRequest)?.peer(), { state: 'address', address: '198.51.100.7' });
  // a socket passed as peer counts while it shows Unix: not once it shows a port, as a client socket connected again
  // over TCP does, nor once it closes
  const reused: { remoteAddress: undefined; localPort: number | undefined; destroyed: boolean } = { remoteAddress: undefined, localPort: undefined, destroyed: false };
  const fetch = new Request('https://example.com/');
  assert.deepEqual(readRequest(fetch, { peer: reused })?.peer(), { state: 'unix' });
  reused.localPort = 8080;
  assert.deepEqual(readRequest(fetch, { peer: reused })?.peer(), { state: 'lost', socket: true });
  reused.localPort = undefined;
  reused.destroyed = true;
  assert.deepEqual(readRequest(fetch, { peer: reused })?.peer(), { state: 'lost', socket: true });
});

test("a request's remembered peer is used only if this library could have stored it, and is never replaced", () => {
  // what another copy stores: Unix, a lost socket, or an address
  for (const stored of [{ state: 'unix' }, { state: 'lost', socket: true }, { state: 'address', address: '198.51.100.7' }]) {
    const request = { headers: {}, socket: unix() };
    rememberPeer(request, stored);
    assert.deepEqual(readRequest(request)?.peer(), stored, JSON.stringify(stored));
  }
  // anything else, such as the states that skip or pass the peer check, or a later version's own format, is read
  // afresh each time and left for the copy that wrote it
  const junk = [{}, { state: 'none' }, { state: 'lost' }, { state: 'lost', socket: false }, { state: 'address', address: '' }, { state: 'address', address: 7 }, { state: 'vsock' }];
  for (const value of junk) {
    const socket = unix();
    const request = { headers: {}, socket };
    rememberPeer(request, value);
    assert.deepEqual(readRequest(request)?.peer(), { state: 'unix' }, JSON.stringify(value));
    socket.destroyed = true;
    assert.deepEqual(readRequest(request)?.peer(), { state: 'lost', socket: true }, JSON.stringify(value));
    assert.equal(firstPeer(request), value);
  }
});

test('a zone stays on the raw peer address, for the parser to drop', () => {
  assert.deepEqual(readRequest({ headers: {}, socket: { remoteAddress: 'fe80::1%eth0', destroyed: false } })?.peer(), {
    state: 'address',
    address: 'fe80::1%eth0',
  });
});

test('a peer key replaces the socket and says "has a peer" on a Fetch request', () => {
  const fetch = new Request('https://example.com/');
  const node = { headers: {}, socket: tcp };
  for (const request of [fetch, node, new Headers()]) {
    assert.deepEqual(readRequest(request, { peer: { address: '198.51.100.7' } })?.peer(), { state: 'address', address: '198.51.100.7' });
    // present with null or undefined: lost, never the socket
    assert.deepEqual(readRequest(request, { peer: null })?.peer(), { state: 'lost', socket: false });
    assert.deepEqual(readRequest(request, { peer: undefined })?.peer(), { state: 'lost', socket: false });
    // a socket passed as the peer is read like the request's own
    assert.deepEqual(readRequest(request, { peer: { destroyed: true } })?.peer(), { state: 'lost', socket: true });
    assert.deepEqual(readRequest(request, { peer: unix() })?.peer(), { state: 'unix' });
    assert.deepEqual(readRequest(request, { peer: { destroyed: false } })?.peer(), { state: 'lost', socket: true });
  }
  // no peer key: the socket, or none on this runtime
  assert.deepEqual(readRequest(node, {})?.peer(), { state: 'address', address: '203.0.113.7' });
  assert.deepEqual(readRequest(fetch, {})?.peer(), { state: 'none' });
  assert.deepEqual(readRequest(fetch, undefined)?.peer(), { state: 'none' });
  // an inherited peer is no peer key
  assert.deepEqual(readRequest(fetch, Object.create({ peer: { address: '198.51.100.7' } }))?.peer(), { state: 'none' });
});

test('Bun and Hono peers: { address }, lost without one, with no socket to tell a closed request from a Unix one', () => {
  const peer = (value: unknown) => readRequest(new Request('https://example.com/'), { peer: value })?.peer();
  // Bun's server.requestIP(req)
  assert.deepEqual(peer({ address: '::ffff:198.51.100.7', family: 'IPv6', port: 51234 }), { state: 'address', address: '::ffff:198.51.100.7' });
  // Bun returns null for a closed request and for a Unix socket (the walk treats it as Unix under at: 'unix')
  assert.deepEqual(peer(null), { state: 'lost', socket: false });
  // Hono's getConnInfo(c).remote when the runtime didn't say
  assert.deepEqual(peer({ address: undefined, port: undefined, addressType: undefined }), { state: 'lost', socket: false });
  assert.deepEqual(peer({}), { state: 'lost', socket: false });
  assert.deepEqual(peer({ address: '' }), { state: 'lost', socket: false });
});

test('Deno peers: { transport, hostname }, Unix by transport, and another transport without a hostname is a lost socket', () => {
  const peer = (value: unknown) => readRequest(new Request('https://example.com/'), { peer: value })?.peer();
  assert.deepEqual(peer({ transport: 'tcp', hostname: '2001:db8::7', port: 443 }), { state: 'address', address: '2001:db8::7' });
  assert.deepEqual(peer({ transport: 'unix', path: '/run/app.sock' }), { state: 'unix' });
  assert.deepEqual(peer({ transport: 'tcp' }), { state: 'lost', socket: true });
  assert.deepEqual(peer({ transport: 'udp', hostname: '' }), { state: 'lost', socket: true });
  // a transport other than 'unix' outranks a socket's destroyed: false
  assert.deepEqual(peer({ transport: 'tcp', destroyed: false }), { state: 'lost', socket: true });
});

test('address, then remoteAddress, then hostname: the first non-empty string is the peer', () => {
  const peer = (value: unknown) => readRequest(new Request('https://example.com/'), { peer: value })?.peer();
  assert.deepEqual(peer({ address: 'a', remoteAddress: 'b', hostname: 'c' }), { state: 'address', address: 'a' });
  assert.deepEqual(peer({ address: 7, remoteAddress: 'b', hostname: 'c' }), { state: 'address', address: 'b' });
  assert.deepEqual(peer({ hostname: 'c', transport: 'unix' }), { state: 'address', address: 'c' });
  // a PROXY-protocol decoder's source
  assert.deepEqual(peer({ remoteAddress: '198.51.100.7' }), { state: 'address', address: '198.51.100.7' });
});

test('a peer that is not an object, null or undefined is a lost socket: no runtime hands one over for a Unix socket', () => {
  for (const value of ['198.51.100.7', '', 7, true, false, 7n, Symbol('peer'), () => '198.51.100.7']) {
    assert.deepEqual(readRequest(new Request('https://example.com/'), { peer: value })?.peer(), { state: 'lost', socket: true }, String(value));
  }
});

test('the peer is resolved once, on the first call', () => {
  const socket = { remoteAddress: '203.0.113.7' as string | undefined, localAddress: '10.0.0.2', destroyed: false };
  const read = readRequest({ headers: {}, socket });
  assert.deepEqual(read?.peer(), { state: 'address', address: '203.0.113.7' });
  socket.remoteAddress = undefined;
  socket.destroyed = true;
  assert.deepEqual(read?.peer(), { state: 'address', address: '203.0.113.7' });
});

test("Node.js's duplicate rules, simulated: joined lines are not-single, discarded ones invisible", () => {
  const read = readRequest({
    headers: nodeHeaders([
      ['X-Real-IP', '198.51.100.7'],
      ['x-real-ip', '203.0.113.9'],
      ['X-Forwarded-For', '203.0.113.9'],
      ['X-Forwarded-For', '10.0.0.1'],
      ['Authorization', 'Bearer first'],
      ['Authorization', 'Bearer second'],
    ]),
    socket: tcp,
  });
  assert.deepEqual(readSingle(read?.header('x-real-ip')), { ok: false, reason: 'not-single' });
  assert.equal(read?.header('x-forwarded-for'), '203.0.113.9, 10.0.0.1');
  // which is why a secret header may not be one of these names: the second line can't be seen
  assert.deepEqual(readSingle(read?.header('authorization')), { ok: true, text: 'Bearer first', notes: [] });
});
