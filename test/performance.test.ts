import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import { proxies, proxy } from '../src/hops/proxy';
import { parseIp } from '../src/ip';
import { listCursor } from '../src/list';
import { readRequest } from '../src/request';
import { edge, fakeSecret, SECRET } from './helpers/hops';

// Compare the cost of a call with a small parsing baseline, the reading every call here does too: resolve and parse
// the peer, read X-Forwarded-For and parse entries from the right. Reading other headers and checking hops are extra
// work for the call.

// Long batches can hit the runner's CPU quota every time while a shorter comparison runs uninterrupted.
// Interleave equal, short batches and take the median to limit the effect of scheduling and GC pauses.
function measurePair(first: () => unknown, second: () => unknown): [number, number] {
  const calls = 1500;
  const sample = (fn: () => unknown): number => {
    const start = performance.now();
    for (let i = 0; i < calls; i++) fn();
    return ((performance.now() - start) * 1000) / calls;
  };
  for (let i = 0; i < 2000; i++) {
    first();
    second();
  }
  const a: number[] = [];
  const b: number[] = [];
  for (let i = 0; i < 41; i++) {
    if (i % 2 === 0) {
      a.push(sample(first));
      b.push(sample(second));
    } else {
      b.push(sample(second));
      a.push(sample(first));
    }
  }
  const median = (values: number[]) => values.sort((x, y) => x - y)[Math.floor(values.length / 2)]!;
  return [median(a), median(b)];
}

const loopback = { peer: { address: '127.0.0.1' } };

interface Case {
  label: string;
  clientIp: ReturnType<typeof createClientIp>;
  /** The request for each call: the same one, or a new one, as a Node.js server makes. */
  request: () => { headers: Record<string, string>; socket?: { remoteAddress: string; localPort: number; destroyed: boolean } };
  options?: { peer: { address: string } };
  entries: number;
}

const always =
  <T>(value: T) =>
  (): T =>
    value;

test('a call costs a small multiple of parsing its request, and microseconds', (t) => {
  const cases: Case[] = [
    {
      label: 'chain []',
      clientIp: createClientIp({ chain: [], onWarning: false }),
      request: always({ headers: { 'x-forwarded-for': '203.0.113.5' } }),
      options: { peer: { address: '198.51.100.7' } },
      entries: 0,
    },
    {
      label: 'nginx at loopback',
      clientIp: createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' })], onWarning: false }),
      request: always({ headers: { 'x-forwarded-for': '203.0.113.5, 198.51.100.7' } }),
      options: loopback,
      entries: 1,
    },
    {
      // the request's own socket, first read: what every Express or Koa call does
      label: 'nginx at loopback, a new Node.js request each call',
      clientIp: createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' })], onWarning: false }),
      request: () => ({ headers: { 'x-forwarded-for': '203.0.113.5, 198.51.100.7' }, socket: { remoteAddress: '127.0.0.1', localPort: 3000, destroyed: false } }),
      entries: 1,
    },
    {
      label: 'a load balancer and a group',
      clientIp: createClientIp({ chain: [proxy({ name: 'lb', writes: 'x-forwarded-for', at: '192.0.2.10' }), proxies({ at: '10.42.0.0/16' })], onWarning: false }),
      request: always({ headers: { 'x-forwarded-for': '198.51.100.7, 192.0.2.10, 10.42.1.17, 10.42.0.5' } }),
      options: { peer: { address: '10.42.0.9' } },
      entries: 4,
    },
    {
      label: 'a Cloudflare-like edge with its secret, and an ingress',
      clientIp: createClientIp({ chain: [edge({ secret: fakeSecret('x-origin-auth') }), proxy({ name: 'ingress', writes: 'x-forwarded-for', at: '10.0.0.1' })], onWarning: false }),
      request: always({ headers: { 'cf-connecting-ip': '2001:db8::7', 'x-forwarded-for': '2001:db8::7,104.16.0.1', 'x-origin-auth': SECRET } }),
      options: { peer: { address: '10.0.0.1' } },
      entries: 2,
    },
  ];
  const lines: string[] = [];
  for (const { label, clientIp, request, options, entries } of cases) {
    const sample = request();
    assert.notEqual(clientIp.bucket(sample, options).startsWith('unknown:'), true, label);
    assert.ok(entries <= listCursor(sample.headers['x-forwarded-for']).remaining(), `${label}: too few forwarded entries`);
    assert.equal(readRequest(request(), options)!.peer().state, 'address', `${label}: the baseline parses the peer`);
    const parse = (): unknown => {
      const req = request();
      // the socket read as a peer: the same reading, without remembering it for the request
      const read = readRequest(req, options ?? { peer: req.socket })!;
      const peer = read.peer();
      let last: unknown = peer.state === 'address' ? parseIp(peer.address, 'peer') : peer;
      const value = read.header('x-forwarded-for');
      const cursor = listCursor(value);
      for (let i = 0; i < entries; i++) {
        const entry = cursor.next();
        if (entry?.ok === true) last = parseIp(entry.text, 'header');
      }
      return last;
    };
    const fast = (attempt: string): boolean => {
      const [baseline, call] = measurePair(parse, () => clientIp.bucket(request(), options));
      lines.push(`${label}${attempt}: ${call.toFixed(2)} µs a call, ${baseline.toFixed(2)} µs parsing (×${(call / baseline).toFixed(1)})`);
      return call < 50 && call < baseline * 6 + 2;
    };
    // a busy runner can slow one measurement down; a regression is slow both times
    assert.ok(fast('') || fast(', measured again'), `${label}: over 50 µs, or over 6 × parsing + 2 µs, twice\n${lines.join('\n')}`);
  }
  for (const line of lines) t.diagnostic(line);
});

test('bucket() is faster than building the explanation and its trace', (t) => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' })], onWarning: false });
  const request = { headers: { 'x-forwarded-for': '203.0.113.5, 198.51.100.7' } };
  const [bucket, explain] = measurePair(() => clientIp.bucket(request, loopback), () => clientIp.explain(request, loopback));
  const times = `bucket() ${bucket.toFixed(2)} µs, explain() ${explain.toFixed(2)} µs`;
  t.diagnostic(times);
  assert.ok(bucket < explain, times);
});
