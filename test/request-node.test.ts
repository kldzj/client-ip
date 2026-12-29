// readRequest() on real Node.js requests: what node:http does with duplicate header lines, and the peer of a client that
// reset and of a Unix socket, also as at: 'unix' reads them.

import assert from 'node:assert/strict';
import { once } from 'node:events';
import { mkdtempSync, rmSync } from 'node:fs';
import { Agent as HttpAgent, createServer, type IncomingMessage, request as httpRequest, type Server, type ServerResponse } from 'node:http';
import { connect as connectHttp2, constants as http2Constants, createSecureServer as createSecureHttp2Server, createServer as createHttp2Server, type Http2ServerRequest } from 'node:http2';
import { createServer as createHttpsServer, request as httpsRequest } from 'node:https';
import { connect, createServer as createNetServer, type AddressInfo, type Server as NetServer, type Socket } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Duplex } from 'node:stream';
import { test } from 'node:test';
import { type ConnectionOptions, connect as connectTls, type TlsOptions } from 'node:tls';
import { createClientIp } from '../src/client-ip';
import type { Explanation } from '../src/explain';
import { proxy } from '../src/hops/proxy';
import { readSingle } from '../src/list';
import { type Peer, readRequest } from '../src/request';
import { NODE_DISCARDS_DUPLICATES, nodeHeaders } from './helpers/node-headers';

/**
 * A promise with its resolve function (Promise.withResolvers, which the ES2022 library this compiles against lacks). It
 * rejects after 10 s, naming `what`, so that an event that never comes fails its test instead of hanging the file.
 */
function deferred<T>(what = 'the awaited event'): { promise: Promise<T>; resolve: (value: T) => void } {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done, fail) => {
    const timer = setTimeout(() => fail(new Error(`${what} didn't come within 10 s`)), 10_000);
    timer.unref();
    resolve = (value) => {
      clearTimeout(timer);
      done(value);
    };
  });
  // a test that stops waiting leaves it unhandled
  promise.catch(() => {});
  return { promise, resolve };
}

/** Resolves when `socket` closes, whether or not it errored (a reset emits 'error' first). */
function closed(socket: Socket): Promise<void> {
  socket.on('error', () => {});
  return new Promise((resolve) => socket.once('close', () => resolve()));
}

/** A server whose handler is `handle`, which the response ends after; closed when the test ends. */
async function serve(
  t: { after(fn: () => unknown): void },
  handle: (req: IncomingMessage, res: ServerResponse) => Promise<void> | void,
  transport: 'tcp' | 'unix' = 'tcp',
): Promise<Server> {
  const server = createServer((req, res) => {
    void Promise.resolve(handle(req, res)).finally(() => {
      if (!res.destroyed) res.end('ok');
    });
  });
  const dir = transport === 'unix' ? mkdtempSync(socketPrefix(tmpdir())) : undefined;
  t.after(async () => {
    try {
      if (server.listening) {
        const stopped = once(server, 'close');
        server.close();
        server.closeAllConnections();
        await stopped;
      }
    } finally {
      if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
    }
  });
  if (dir === undefined) server.listen(0, '127.0.0.1');
  else server.listen(join(dir, 'app.sock'));
  await once(server, 'listening');
  return server;
}

/** Sends `head` (CRLF-terminated lines, without the blank line) over a raw TCP connection. */
function raw(server: Server, head: string): Socket {
  const socket = connect((server.address() as AddressInfo).port, '127.0.0.1');
  socket.on('error', () => {});
  socket.write(`${head}\r\n\r\n`);
  return socket;
}

test('node:http joins duplicate lines with ", " and discards duplicates of the names it lists', async (t) => {
  const seen = deferred<IncomingMessage>();
  const server = await serve(t, (req) => seen.resolve(req));
  const socket = raw(
    server,
    [
      'GET / HTTP/1.1',
      'Host: example.com',
      'X-Forwarded-For: 203.0.113.7',
      'X-Forwarded-For: 10.0.0.1',
      'X-Real-IP: 198.51.100.7',
      'X-Real-IP: 198.51.100.8',
      'X-Single: 198.51.100.9',
      'X-Empty-Twice: 198.51.100.9',
      'X-Empty-Twice:',
      'From: first@example.com',
      'From: second@example.com',
      'User-Agent: first',
      'User-Agent: second',
      'Connection: close',
    ].join('\r\n'),
  );
  t.after(() => socket.destroy());
  const req = await seen.promise;
  const read = readRequest(req);
  assert.equal(read?.shape, 'node');
  assert.equal(read?.header('x-forwarded-for'), '203.0.113.7, 10.0.0.1');
  // a doubled single-address header arrives as a list: not-single, even when the second line is empty
  assert.deepEqual(readSingle(read?.header('x-real-ip')), { ok: false, reason: 'not-single' });
  assert.deepEqual(readSingle(read?.header('x-empty-twice')), { ok: false, reason: 'not-single' });
  assert.deepEqual(readSingle(read?.header('x-single')), { ok: true, text: '198.51.100.9', notes: [] });
  // Node.js keeps the first line of these and drops the rest, which is why a secret header may not be one of them
  assert.equal(read?.header('from'), 'first@example.com');
  assert.equal(read?.header('user-agent'), 'first');
  // headersDistinct keeps the lines apart; joined, they read the same
  const distinct = readRequest({ headers: req.headersDistinct });
  assert.equal(distinct?.header('x-forwarded-for'), '203.0.113.7, 10.0.0.1');
  assert.deepEqual(readSingle(distinct?.header('x-real-ip')), { ok: false, reason: 'not-single' });
  assert.equal(read?.peer().state, 'address');
});

test('a client that resets before the peer is read, after an await, leaves the peer lost', async (t) => {
  const arrived = deferred<void>();
  const result = deferred<{ late: Peer | undefined; destroyed: boolean }>();
  const server = await serve(t, async (req) => {
    arrived.resolve();
    await closed(req.socket);
    result.resolve({ late: readRequest(req)?.peer(), destroyed: req.socket.destroyed });
  });
  const socket = raw(server, 'GET / HTTP/1.1\r\nHost: example.com');
  await arrived.promise;
  socket.resetAndDestroy();
  const { late, destroyed } = await result.promise;
  assert.equal(destroyed, true);
  assert.deepEqual(late, { state: 'lost', socket: true });
});

test('a client that resets after the peer was read keeps its address', async (t) => {
  const arrived = deferred<void>();
  const result = deferred<{ early: Peer | undefined; late: Peer | undefined; destroyed: boolean }>();
  const server = await serve(t, async (req) => {
    const early = readRequest(req)?.peer();
    arrived.resolve();
    await closed(req.socket);
    result.resolve({ early, late: readRequest(req)?.peer(), destroyed: req.socket.destroyed });
  });
  const socket = raw(server, 'GET / HTTP/1.1\r\nHost: example.com');
  await arrived.promise;
  socket.resetAndDestroy();
  const { early, late, destroyed } = await result.promise;
  assert.deepEqual(early, { state: 'address', address: '127.0.0.1' });
  assert.equal(destroyed, true);
  // Node.js cached the address when it was first read
  assert.deepEqual(late, { state: 'address', address: '127.0.0.1' });
});

// macOS allows 103 path bytes before the terminator, Linux 107. Include mkdtemp's six random characters.
function socketPrefix(base: string): string {
  const prefix = join(base, 'client-ip-');
  return Buffer.byteLength(join(`${prefix}XXXXXX`, 'app.sock')) <= 103 ? prefix : '/tmp/client-ip-';
}

test('the Unix socket name fits even when the temporary directory has a long UTF-8 path', () => {
  assert.equal(socketPrefix('/short'), join('/short', 'client-ip-'));
  assert.equal(socketPrefix('/' + 'ü'.repeat(48)), '/tmp/client-ip-');
});

test('a request over a Unix socket has a Unix peer, which it keeps once read; one that closed before it was read is a lost socket', { skip: process.platform === 'win32' && 'Unix sockets' }, async (t) => {
  const arrived = deferred<Peer | undefined>();
  const gone = deferred<{ read: Peer | undefined; unread: Peer | undefined }>();
  let unread: IncomingMessage | undefined;
  const server = await serve(
    t,
    async (req) => {
      if (req.url === '/unread') {
        unread = req;
        await closed(req.socket);
        return;
      }
      arrived.resolve(readRequest(req)?.peer());
      await closed(req.socket);
      gone.resolve({ read: readRequest(req)?.peer(), unread: unread && readRequest(unread)?.peer() });
    },
    'unix',
  );
  const path = server.address();
  assert.ok(typeof path === 'string');
  const send = (url: string) => {
    const client = httpRequest({ socketPath: path, path: url, headers: { connection: 'close' } });
    client.on('error', () => {});
    client.end();
    return client;
  };
  const first = send('/unread');
  const client = send('/read');
  assert.deepEqual(await arrived.promise, { state: 'unix' });
  first.destroy();
  client.destroy();
  const peers = await gone.promise;
  assert.equal(unread?.socket.destroyed, true);
  assert.deepEqual(peers, { read: { state: 'unix' }, unread: { state: 'lost', socket: true } });
});

// The visitor's own X-Real-IP, which only the Unix proxy may set.
const FORGED = { 'X-Real-IP': '192.0.2.66' };
const unixChain = () => createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'unix' })], onWarning: false });

test("at: 'unix' on a TCP listener refuses a client that resets, whether the peer is read before Node.js sees the reset or after", async (t) => {
  const clientIp = unixChain();
  type Seen = { explained: Explanation; remote: unknown; port: unknown; destroyed: boolean };
  let client: Socket | undefined;
  let seen = deferred<Seen>();
  const server = await serve(t, async (req) => {
    if (req.url === '/after-close') {
      const gone = closed(req.socket);
      client!.resetAndDestroy();
      await gone;
    } else {
      // the reset leaves before the handler reads the peer, in the same tick
      client!.resetAndDestroy();
    }
    seen.resolve({ explained: clientIp.explain(req), remote: req.socket.remoteAddress, port: req.socket.localPort, destroyed: req.socket.destroyed });
  });
  const ask = (path: string): Promise<Seen> => {
    seen = deferred<Seen>();
    client = raw(server, [`GET ${path} HTTP/1.1`, 'Host: example.com', `X-Real-IP: ${FORGED['X-Real-IP']}`].join('\r\n'));
    return seen.promise;
  };
  // a socket that still shows its remote address is TCP; one that lost it, as Linux does at once, still shows its local
  // port, and is a lost socket
  const same = await ask('/same-tick');
  assert.equal(same.explained.kind, 'unknown', same.explained.summary);
  assert.equal(same.explained.kind === 'unknown' && same.explained.reason, same.remote === undefined ? 'no-peer' : 'peer-check-failed');
  if (same.remote === undefined && !same.destroyed) assert.equal(typeof same.port, 'number');
  const after = await ask('/after-close');
  assert.equal(after.destroyed, true);
  assert.equal(after.explained.kind === 'unknown' && after.explained.reason, 'no-peer', after.explained.summary);
});

test('a request read on an open Unix socket keeps its answer after the socket closes; its socket passed as peer is read afresh, and leaves the request unread', { skip: process.platform === 'win32' && 'Unix sockets' }, async (t) => {
  const clientIp = unixChain();
  type Answers = { open: string[]; closed: string[] };
  const arrived = { request: deferred<void>('the request read through itself'), socket: deferred<void>('the request read through its socket') };
  const answers = { request: deferred<Answers>('the first request and its socket closing'), socket: deferred<Answers>('the second request and its socket closing') };
  const server = await serve(
    t,
    async (req) => {
      // as Hono on Node.js can, through c.env.incoming or c.env.incoming.socket
      const mode = req.url === '/request' ? 'request' : 'socket';
      const open = mode === 'request' ? [clientIp.bucket(req)] : [clientIp.bucket(req, { peer: req.socket })];
      arrived[mode].resolve();
      await closed(req.socket);
      answers[mode].resolve({ open, closed: [clientIp.bucket(req), clientIp.bucket(req, { peer: req.socket })] });
    },
    'unix',
  );
  const ip = FORGED['X-Real-IP'];
  for (const mode of ['request', 'socket'] as const) {
    const client = httpRequest({ socketPath: server.address() as string, path: `/${mode}`, headers: { ...FORGED, connection: 'close' } });
    client.on('error', () => {});
    client.end();
    await arrived[mode].promise;
    client.destroy();
  }
  assert.deepEqual(await answers.request.promise, { open: [ip], closed: [ip, 'unknown:no-peer'] });
  assert.deepEqual(await answers.socket.promise, { open: [ip], closed: ['unknown:no-peer', 'unknown:no-peer'] });
});

test('two requests on one keep-alive Unix connection are each read live, and each keeps its answer after it closes', { skip: process.platform === 'win32' && 'Unix sockets' }, async (t) => {
  const clientIp = unixChain();
  const requests: IncomingMessage[] = [];
  const live: string[] = [];
  const server = await serve(
    t,
    (req) => {
      requests.push(req);
      live.push(clientIp.bucket(req));
    },
    'unix',
  );
  const agent = new HttpAgent({ keepAlive: true, maxSockets: 1 });
  t.after(() => agent.destroy());
  const send = (path: string) => {
    const done = deferred<void>(`the response to ${path}`);
    const request = httpRequest({ agent, socketPath: server.address() as string, path, headers: FORGED }, (res) => {
      res.resume();
      res.on('end', () => done.resolve());
    });
    request.on('error', () => {});
    request.end();
    return done.promise;
  };
  await send('/first');
  await send('/second');
  const ip = FORGED['X-Real-IP'];
  assert.deepEqual(live, [ip, ip]);
  const [first, second] = requests;
  assert.equal(first?.socket, second?.socket, 'one connection');
  const gone = closed(first!.socket);
  agent.destroy();
  await gone;
  assert.deepEqual(
    requests.map((req) => clientIp.bucket(req)),
    [ip, ip],
  );
});

test("at: 'unix' keeps answering for a Unix connection it read open, after nginx's default HTTP/1.0 closes it", { skip: process.platform === 'win32' && 'Unix sockets' }, async (t) => {
  const clientIp = unixChain();
  const answers = deferred<{ open: string; closed: string; destroyed: boolean }>();
  const server = await serve(
    t,
    (req, res) => {
      const open = clientIp.bucket(req);
      // a logger that runs once the response is done, as Node.js closes the socket of an HTTP/1.0 request
      res.on('close', () => setImmediate(() => answers.resolve({ open, closed: clientIp.bucket(req), destroyed: req.socket.destroyed })));
    },
    'unix',
  );
  const client = connect(server.address() as string);
  client.on('error', () => {});
  client.resume();
  t.after(() => client.destroy());
  client.write(['GET / HTTP/1.0', 'Host: example.com', `X-Real-IP: ${FORGED['X-Real-IP']}`, '', ''].join('\r\n'));
  const { open, closed: late, destroyed } = await answers.promise;
  assert.equal(open, FORGED['X-Real-IP']);
  assert.equal(destroyed, true);
  // as a TCP socket keeps the address Node.js read
  assert.equal(late, FORGED['X-Real-IP']);
});

test("at: 'unix' on a Unix listener anchors a live connection, and one that closed before the peer was read is no-peer", { skip: process.platform === 'win32' && 'Unix sockets' }, async (t) => {
  const clientIp = unixChain();
  const live = deferred<{ explained: Explanation; port: unknown }>();
  const arrived = deferred<void>();
  const late = deferred<Explanation>();
  const server = await serve(
    t,
    async (req) => {
      if (req.url === '/live') {
        live.resolve({ explained: clientIp.explain(req), port: req.socket.localPort });
        return;
      }
      arrived.resolve();
      await closed(req.socket);
      late.resolve(clientIp.explain(req));
    },
    'unix',
  );
  const send = (path: string) => {
    const client = httpRequest({ socketPath: server.address() as string, path, headers: { ...FORGED, connection: 'close' } });
    client.on('error', () => {});
    client.on('response', (res) => res.resume());
    client.end();
    return client;
  };
  send('/live');
  const { explained: checked, port } = await live.promise;
  // no local port, the sign of TCP
  assert.equal(port, undefined);
  assert.equal(checked.kind === 'known' && checked.trust, 'checked', checked.summary);
  assert.equal(checked.kind === 'known' && checked.ip, FORGED['X-Real-IP']);
  const client = send('/late');
  await arrived.promise;
  client.destroy();
  const refused = await late.promise;
  assert.equal(refused.kind === 'unknown' && refused.reason, 'no-peer', refused.summary);
});

/** TLS with a pre-shared key, so the tests need no certificate. */
const PSK = Buffer.alloc(32, 7);
const TLS_SERVER: TlsOptions = { pskCallback: (_socket, identity) => (identity === 'client-ip' ? PSK : null), ciphers: 'ECDHE-PSK-CHACHA20-POLY1305', maxVersion: 'TLSv1.2' };
const TLS_CLIENT: ConnectionOptions = { pskCallback: () => ({ psk: PSK, identity: 'client-ip' }), ciphers: 'ECDHE-PSK-CHACHA20-POLY1305', maxVersion: 'TLSv1.2', checkServerIdentity: () => undefined };

type WrappingServer = 'http' | 'https' | 'h2c' | 'h2';

/**
 * A listener that hands a `server` a stream over its one connection with emit('connection'), as a multiplexer does;
 * `handle` gets the request and the socket under the stream.
 */
async function serveWrapped(
  t: { after(fn: () => unknown): void },
  server: WrappingServer,
  transport: 'tcp' | 'unix',
  handle: (req: IncomingMessage | Http2ServerRequest, socket: Socket) => void,
): Promise<NetServer> {
  let under: Socket | undefined;
  const listener = (req: IncomingMessage | Http2ServerRequest, res: { end(data: string): unknown }) => {
    handle(req, under!);
    res.end('ok');
  };
  const inner =
    server === 'http'
      ? createServer(listener)
      : server === 'https'
        ? createHttpsServer(TLS_SERVER, listener)
        : server === 'h2c'
          ? createHttp2Server(listener)
          : createSecureHttp2Server(TLS_SERVER, listener);
  for (const event of ['clientError', 'tlsClientError', 'sessionError']) inner.on(event, () => {});
  const sockets = new Set<Socket>();
  const outer = createNetServer((socket) => {
    under = socket;
    sockets.add(socket);
    socket.on('error', () => {});
    const stream = new Duplex({
      read: () => void socket.resume(),
      write: (chunk: Buffer, _encoding, callback) => void socket.write(chunk, callback),
      final: (callback) => void socket.end(callback),
      destroy: (error, callback) => {
        socket.destroy();
        callback(error);
      },
    });
    socket.on('data', (data) => stream.push(data) || socket.pause());
    socket.on('end', () => stream.push(null));
    inner.emit('connection', stream);
  });
  const dir = transport === 'unix' ? mkdtempSync(socketPrefix(tmpdir())) : undefined;
  t.after(async () => {
    for (const socket of sockets) socket.destroy();
    const stopped = once(outer, 'close');
    outer.close();
    await stopped;
    if (dir !== undefined) rmSync(dir, { recursive: true, force: true });
  });
  if (dir === undefined) outer.listen(0, '127.0.0.1');
  else outer.listen(join(dir, 'app.sock'));
  await once(outer, 'listening');
  return outer;
}

/** Sends one request with the forged X-Real-IP to `listener`, the way a client of `server` does. */
function askWrapped(t: { after(fn: () => unknown): void }, server: WrappingServer, listener: NetServer): void {
  const address = listener.address();
  const target = typeof address === 'string' ? { path: address } : { host: '127.0.0.1', port: (address as AddressInfo).port };
  const ignore = () => {};
  if (server === 'http') {
    const client = connect(target);
    client.on('error', ignore);
    t.after(() => client.destroy());
    client.write([`GET / HTTP/1.1`, 'Host: example.com', `X-Real-IP: ${FORGED['X-Real-IP']}`, 'Connection: close', '', ''].join('\r\n'));
  } else if (server === 'https') {
    const request = httpsRequest({ ...TLS_CLIENT, ...(typeof address === 'string' ? { socketPath: address } : target), agent: false, headers: { ...FORGED, connection: 'close' } });
    request.on('error', ignore);
    request.on('response', (res) => res.resume());
    t.after(() => request.destroy());
    request.end();
  } else {
    const createConnection = () => (server === 'h2c' ? connect(target) : connectTls({ ...TLS_CLIENT, ...target, ALPNProtocols: ['h2'] }));
    const session = connectHttp2(server === 'h2c' ? 'http://localhost' : 'https://localhost', { createConnection });
    session.on('error', ignore);
    t.after(() => session.destroy());
    const stream = session.request({ ':path': '/', 'x-real-ip': FORGED['X-Real-IP'] });
    stream.on('error', ignore);
    stream.resume();
    stream.end();
  }
}

test("emit('connection'): node:http refuses the stream; node:https and node:http2 wrap it in a socket that counts as unix; the socket under it passed as peer reads right", async (t) => {
  const clientIp = unixChain();
  const transports = process.platform === 'win32' ? (['tcp'] as const) : (['tcp', 'unix'] as const);
  for (const server of ['http', 'https', 'h2c', 'h2'] as const) {
    for (const transport of transports) {
      const where = `${server} over ${transport}`;
      const seen = deferred<{ stream: Explanation; socket: Explanation }>(`the request through ${where}`);
      const listener = await serveWrapped(t, server, transport, (req, socket) => {
        seen.resolve({ stream: clientIp.explain(req as IncomingMessage), socket: clientIp.explain(req as IncomingMessage, { peer: socket }) });
      });
      askWrapped(t, server, listener);
      const { stream, socket } = await seen.promise;
      if (server === 'http') {
        // the stream is no socket, whatever it carries
        assert.equal(stream.kind === 'unknown' && stream.reason, 'no-peer', `${where}: ${stream.summary}`);
        assert.match(stream.kind === 'unknown' ? stream.hint! : '', /pass the underlying socket as peer/);
      } else {
        // the documented limit: a TLSSocket or JSStreamSocket of the server's own around the stream counts as the Unix
        // socket, even over TCP
        assert.equal(stream.kind === 'known' && stream.trust, 'checked', `${where}: ${stream.summary}`);
        assert.equal(stream.kind === 'known' && stream.ip, FORGED['X-Real-IP'], where);
      }
      if (transport === 'tcp') {
        assert.equal(socket.kind === 'unknown' && socket.reason, 'peer-check-failed', `${where}: ${socket.summary}`);
      } else {
        assert.equal(socket.kind === 'known' && socket.trust, 'checked', `${where}: ${socket.summary}`);
        assert.equal(socket.kind === 'known' && socket.ip, FORGED['X-Real-IP'], where);
      }
    }
  }
});

test('an HTTP/2 request whose stream or connection resets before the peer is read leaves it lost', async (t) => {
  const server = createHttp2Server();
  const peers = new Map<string, { before: Peer | undefined; after: Peer | undefined }>();
  const done = deferred<void>();
  server.on('request', async (req: Http2ServerRequest) => {
    const mode = String(req.headers['x-mode']);
    // read in a fresh reader each time: the first sees the live stream, the second the reset one
    const before = mode === 'control' ? readRequest(req)?.peer() : undefined;
    await new Promise((resolve) => req.stream.once('close', resolve));
    peers.set(mode, { before, after: readRequest(req)?.peer() });
    if (peers.size === 3) done.resolve();
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(() => server.close());
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  for (const mode of ['stream', 'connection', 'control']) {
    const client = connectHttp2(url);
    client.on('error', () => {});
    t.after(() => client.destroy());
    const stream = client.request({ ':path': '/', 'x-mode': mode });
    stream.on('error', () => {});
    await once(client, 'remoteSettings');
    await new Promise((resolve) => setTimeout(resolve, 20));
    if (mode === 'stream') stream.close(http2Constants.NGHTTP2_CANCEL);
    else client.socket.resetAndDestroy();
  }
  await done.promise;
  assert.deepEqual(peers.get('stream')?.after, { state: 'lost', socket: true });
  assert.deepEqual(peers.get('connection')?.after, { state: 'lost', socket: true });
  assert.deepEqual(peers.get('control')?.before, { state: 'address', address: '127.0.0.1' });
  // req.socket is a new object once the stream closed, but the request keeps its first reading
  assert.deepEqual(peers.get('control')?.after, { state: 'address', address: '127.0.0.1' });
});

test('an HTTP/2 request over a Unix socket read while its stream is open stays Unix after; one first read after is lost', { skip: process.platform === 'win32' && 'Unix sockets' }, async (t) => {
  const server = createHttp2Server();
  const peers = new Map<string, { open: Peer | undefined; closed: Peer | undefined }>();
  const done = deferred<void>('both HTTP/2 requests and their streams closing');
  server.on('request', async (req: Http2ServerRequest) => {
    const mode = String(req.headers['x-mode']);
    const open = mode === 'read' ? readRequest(req)?.peer() : undefined;
    await new Promise((resolve) => req.stream.once('close', resolve));
    peers.set(mode, { open, closed: readRequest(req)?.peer() });
    if (peers.size === 2) done.resolve();
  });
  const dir = mkdtempSync(socketPrefix(tmpdir()));
  server.listen(join(dir, 'h2.sock'));
  await once(server, 'listening');
  const client = connectHttp2('http://localhost', { createConnection: () => connect(join(dir, 'h2.sock')) });
  client.on('error', () => {});
  t.after(async () => {
    // first: before Node.js 24, an HTTP/2 server waits for its sessions to end before it closes
    client.destroy();
    const stopped = once(server, 'close');
    server.close();
    await stopped;
    rmSync(dir, { recursive: true, force: true });
  });
  const streams = ['read', 'unread'].map((mode) => {
    const stream = client.request({ ':path': '/', 'x-mode': mode });
    stream.on('error', () => {});
    return stream;
  });
  await once(client, 'remoteSettings');
  await new Promise((resolve) => setTimeout(resolve, 20));
  for (const stream of streams) stream.close(http2Constants.NGHTTP2_CANCEL);
  await done.promise;
  // req.socket is a new object once the stream closed, which shows nothing
  assert.deepEqual(Object.fromEntries(peers), {
    read: { open: { state: 'unix' }, closed: { state: 'unix' } },
    unread: { open: undefined, closed: { state: 'lost', socket: true } },
  });
});

test('the hand-built Node.js header record matches what node:http makes of the same lines', async (t) => {
  const lines: [string, string][] = [['Host', 'example.com']];
  // content-length is left out: a duplicate makes Node.js refuse the request
  for (const name of [...NODE_DISCARDS_DUPLICATES.filter((n) => n !== 'content-length' && n !== 'host'), 'x-forwarded-for', 'x-real-ip', 'forwarded', 'cookie', 'set-cookie', 'x-origin-auth']) {
    lines.push([name.toUpperCase(), `${name}-1`], [name, `${name}-2`]);
  }
  lines.push(['Host', 'other.example'], ['Connection', 'close']);
  const seen = deferred<IncomingMessage>();
  const server = await serve(t, (req) => seen.resolve(req));
  const socket = raw(server, ['GET / HTTP/1.1', ...lines.map(([name, value]) => `${name}: ${value}`)].join('\r\n'));
  t.after(() => socket.destroy());
  const req = await seen.promise;
  assert.deepEqual({ ...nodeHeaders(lines) }, { ...req.headers });
  // and read through readRequest, the simulation and the real request agree
  const simulated = readRequest({ headers: nodeHeaders(lines) });
  for (const [name] of lines) assert.equal(simulated?.header(name.toLowerCase()), readRequest(req)?.header(name.toLowerCase()), name);
});
