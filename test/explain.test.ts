import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import type { Explanation } from '../src/explain';
import { cloudflare } from '../src/hops/cloudflare';
import { proxies, proxy } from '../src/hops/proxy';
import { traefik } from '../src/hops/traefik';
import { edge, fakeSecret, SECRET } from './helpers/hops';

// explain(): Known, Internal and Unknown, each with its summary and trace; plain JSON; safe to log.

const request = (headers: Record<string, string> = {}) => new Request('http://shop.example/', { headers });
const peer = (address: string) => ({ peer: { address } });
const silent = { onWarning: false } as const;

const nginx = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' })], ...silent });
const lb = createClientIp({ chain: [proxy({ name: 'lb', writes: 'x-forwarded-for', at: '192.0.2.10' }), proxies({ at: '10.42.0.0/16' })], ...silent });

/** JSON.parse(JSON.stringify(x)), which drops the keys whose value is undefined. */
function roundTrip(value: Explanation): unknown {
  return JSON.parse(JSON.stringify(value));
}

test('a checked answer: every field, the summary, and a trace line per hop', () => {
  const explained = nginx.explain(request({ 'x-forwarded-for': '198.51.100.7, 203.0.113.9' }), peer('127.0.0.1'));
  const { trace, ...rest } = explained;
  assert.deepEqual(rest, {
    kind: 'known',
    ip: '203.0.113.9',
    version: 4,
    key: '203.0.113.9',
    bucket: '203.0.113.9',
    trust: 'checked',
    anchor: 'peer',
    header: 'x-forwarded-for',
    usable: true,
    summary: '203.0.113.9 from x-forwarded-for[-1] · key 203.0.113.9 · checked by the peer ✓',
  });
  assert.deepEqual(trace.split('\n'), [
    explained.summary,
    '  hop 1 nginx  its address 127.0.0.1 (the peer) ∈ loopback ✓ anchors',
    '               x-forwarded-for[-1] 203.0.113.9',
    '  bucket       203.0.113.9',
  ]);
  assert.ok(Object.isFrozen(explained));
  assert.deepEqual(roundTrip(explained), explained);
});

test("an IPv6 answer's key is its network under ipv6Prefix, and an answer from the socket has no header", () => {
  const v6 = createClientIp({ chain: [], ...silent }).explain(request(), peer('2001:db8:1234:5678::9'));
  assert.equal(v6.kind, 'known');
  assert.equal(v6.version, 6);
  assert.equal(v6.key, '2001:db8:1234:5678::/64');
  assert.equal(v6.header, undefined);
  assert.equal('header' in v6, false);
  assert.match(v6.summary, /^2001:db8:1234:5678::9 from the peer · key 2001:db8:1234:5678::\/64 · checked by the peer ✓$/);
  const wide = createClientIp({ chain: [], ipv6Prefix: 48, ...silent }).explain(request(), peer('2001:db8:1234:5678::9'));
  assert.equal(wide.key, '2001:db8:1234::/48');
});

test('a declared answer says what is missing, and is not usable', () => {
  const explained = lb.explain(request({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10, 10.42.0.5' }), peer('10.42.0.9'));
  assert.equal(explained.kind, 'known');
  assert.equal(explained.trust, 'declared');
  assert.equal(explained.usable, false);
  assert.equal('anchor' in explained, false);
  assert.equal(explained.summary, '198.51.100.7 from x-forwarded-for[-3] · key 198.51.100.7 · declared: nothing vouches for hop 1 (lb) · not usable');
  assert.deepEqual(explained.trace.split('\n').slice(1), [
    '  hop 1 lb       its address 192.0.2.10 (x-forwarded-for[-2]) ∈ 192.0.2.10 ✓ consistent',
    '                 x-forwarded-for[-3] 198.51.100.7',
    '  hop 2 proxies  proxies at 10.42.0.9 (the peer), 10.42.0.5 (x-forwarded-for[-1]) ∈ 10.42.0.0/16',
    '  bucket         peer:10.42.0.9',
    '                 visitors with the same peer key share this limit',
  ]);
});

test('an internal request: its origin, always declared, and the hops it never passed', () => {
  const explained = lb.explain(request({ 'x-forwarded-for': '10.42.3.3' }), peer('10.42.0.9'));
  assert.deepEqual(roundTrip(explained), {
    kind: 'internal',
    origin: '10.42.3.3',
    bucket: 'internal',
    summary: 'internal (declared): started at 10.42.3.3 inside hop 2 (proxies); no witness present, so it never passed hop 1 (lb)',
    trace: [
      'internal (declared): started at 10.42.3.3 inside hop 2 (proxies); no witness present, so it never passed hop 1 (lb)',
      '  hop 1 lb       not reached',
      '  hop 2 proxies  proxies at 10.42.0.9 (the peer), 10.42.3.3 (x-forwarded-for[-1]) ∈ 10.42.0.0/16; the records end inside its range',
      '  bucket         internal',
    ].join('\n'),
  });
  assert.equal(explained.ip, undefined);
  assert.equal(explained.key, undefined);
  assert.ok('ip' in explained && 'key' in explained);
});

test('an unknown: its reason, message and hint, and the failing check in the trace', () => {
  const explained = nginx.explain(request({ 'x-forwarded-for': '203.0.113.9' }), peer('192.0.2.50'));
  assert.deepEqual(roundTrip(explained), {
    kind: 'unknown',
    reason: 'peer-check-failed',
    bucket: 'unknown:peer-check-failed',
    message: "the peer 192.0.2.50 is outside hop 1 (nginx)'s at loopback",
    hint: "Something reaches the app without passing hop 1 (nginx): is the app's port reachable from outside?",
    summary: "unknown (peer-check-failed): the peer 192.0.2.50 is outside hop 1 (nginx)'s at loopback",
    trace: [
      "unknown (peer-check-failed): the peer 192.0.2.50 is outside hop 1 (nginx)'s at loopback",
      "  hop 1 nginx  ✗ peer-check-failed: the peer 192.0.2.50 is outside hop 1 (nginx)'s at loopback",
      '  bucket       unknown:peer-check-failed',
    ].join('\n'),
  });
  const noHint = nginx.explain(request({ 'x-forwarded-for': '198.51.100.7' }), { peer: null });
  assert.equal(noHint.kind, 'unknown');
  assert.equal(noHint.reason, 'no-peer');
});

test('the headers deliberately not read are listed, after the hops', () => {
  const secret = fakeSecret('x-origin-auth');
  const cf = createClientIp({ chain: [edge({ secret }), proxy({ name: 'ingress', writes: 'x-forwarded-for', at: '10.0.0.1' })], ...silent });
  const explained = cf.explain(
    request({ 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.7,104.16.0.1', 'x-origin-auth': SECRET, 'x-real-ip': '192.0.2.99' }),
    peer('10.0.0.1'),
  );
  assert.equal(explained.kind, 'known');
  assert.equal(explained.anchor, 'secret');
  const lines = explained.trace.split('\n');
  assert.equal(lines.at(-1), "  not read       x-real-ip '192.0.2.99': the inner hop's peer, not the visitor");
  assert.ok(lines.includes('                 origin secret x-origin-auth valid ✓'), explained.trace);
});

test("a header another hop of the chain reads is never listed as 'not read', even when one hop's notRead names it", () => {
  const notRead = (trace: string, header: string) => trace.split('\n').filter((line) => line.trimStart().startsWith('not read') && line.includes(header));
  const auth = { header: 'x-proxy-auth', value: SECRET };
  const nginxRealIp = () => proxy({ name: 'nginx', writes: 'x-real-ip', at: '203.0.113.5', originSecret: auth });
  const socket = (remoteAddress: string) => ({ socket: { remoteAddress, destroyed: false } });

  // Traefik keeps a trusted peer's x-real-ip, so its notRead names it; here nginx in front writes it, and it is the answer
  const behindNginx = createClientIp({ chain: [nginxRealIp(), traefik({ at: '10.0.0.5' })], ...silent });
  const uncovered = behindNginx.explain({ headers: { 'x-real-ip': '8.8.4.4', 'x-forwarded-for': '203.0.113.5', 'x-proxy-auth': SECRET }, ...socket('10.0.0.5') } as never);
  assert.equal(uncovered.kind, 'known', uncovered.summary);
  assert.deepEqual([uncovered.ip, uncovered.header], ['8.8.4.4', 'x-real-ip']);
  assert.deepEqual(notRead(uncovered.trace, 'x-real-ip'), [], uncovered.trace);

  // the same with Traefik covered by the group
  const covered = createClientIp({ chain: [nginxRealIp(), 'traefik', proxies({ at: '10.42.0.0/16' })], ...silent });
  const coveredAnswer = covered.explain({ headers: { 'x-real-ip': '8.8.4.4', 'x-forwarded-for': '203.0.113.5, 10.42.0.1', 'x-proxy-auth': SECRET }, ...socket('10.42.1.17') } as never);
  assert.equal(coveredAnswer.kind, 'known', coveredAnswer.summary);
  assert.deepEqual([coveredAnswer.ip, coveredAnswer.header], ['8.8.4.4', 'x-real-ip']);
  assert.deepEqual(notRead(coveredAnswer.trace, 'x-real-ip'), [], coveredAnswer.trace);

  // Cloudflare never reads true-client-ip, but nginx behind it records Cloudflare's address there
  const cf = createClientIp({
    chain: [cloudflare({ originSecret: { header: 'x-origin-auth', value: SECRET } }), proxy({ name: 'nginx', writes: 'true-client-ip', at: '10.0.0.5' })],
    ...silent,
  });
  const cfAnswer = cf.explain({
    headers: { 'true-client-ip': '173.245.48.1', 'cf-connecting-ip': '8.8.4.4', 'x-forwarded-for': '8.8.4.4', 'x-origin-auth': SECRET, 'cf-ray': 'r' },
    ...socket('10.0.0.5'),
  } as never);
  assert.equal(cfAnswer.kind, 'known', cfAnswer.summary);
  assert.equal(cfAnswer.ip, '8.8.4.4');
  assert.deepEqual(notRead(cfAnswer.trace, 'true-client-ip'), [], cfAnswer.trace);
  // headers no hop reads are still listed
  const traefikAlone = createClientIp({ chain: [traefik({ at: '10.0.0.5' })], ...silent });
  const alone = traefikAlone.explain({ headers: { 'x-forwarded-for': '8.8.4.4', 'x-real-ip': '192.0.2.66' }, ...socket('10.0.0.5') } as never);
  assert.equal(notRead(alone.trace, 'x-real-ip').length, 1, alone.trace);
});

// Log safety: a request can't forge a line, flood a log, or make explain() print a secret.

const CONTROLS = '\u0000\u0007\u001b[31m\u007f\u0085  \ud800';
const LONG = '198.51.100.7'.padEnd(5000, '9');

/** Every string in `explained`, as a list. */
function strings(explained: Explanation): string[] {
  return Object.values(explained).filter((value): value is string => typeof value === 'string');
}

/** No line breaks but the trace's own, no control characters, nothing past visible ASCII but the trace's marks. */
function assertLogSafe(explained: Explanation): void {
  const allowed = new Set(['·', '✓', '✗', '∈', '∉', '…', '’']);
  for (const text of strings(explained)) {
    for (const line of text.split('\n')) {
      for (const char of line) {
        const code = char.codePointAt(0)!;
        assert.ok((code >= 0x20 && code <= 0x7e) || allowed.has(char), `${JSON.stringify(char)} in ${JSON.stringify(line)}`);
      }
      assert.ok(line.length < 400, `a line of ${line.length} characters: ${line.slice(0, 80)}…`);
    }
  }
  assert.equal(explained.summary.includes('\n'), false);
  for (const field of ['message', 'hint'] as const) {
    const value = (explained as Partial<Record<typeof field, string>>)[field];
    if (value !== undefined) assert.equal(value.includes('\n'), false);
  }
}

test('values a request sent are quoted, escaped and cut at 64 characters, wherever they appear', () => {
  // the fetch Headers class refuses NUL, CR and LF, so a plain headers object carries every control character
  const hostile = { 'x-forwarded-for': `${CONTROLS}${LONG}`, 'x-real-ip': `${CONTROLS}${LONG}` };
  const explained = nginx.explain({ headers: hostile }, peer('127.0.0.1'));
  assert.equal(explained.kind, 'unknown');
  assert.equal(explained.reason, 'not-an-ip');
  const shown = `'\\u0000\\u0007\\u001b[31m\\u007f\\u0085\\u2028\\u2029\\ud800${'198.51.100.7'.padEnd(64 - CONTROLS.length, '9')}…'`;
  assert.equal(explained.message, `x-forwarded-for[-1] is ${shown}, not an address, where hop 1 (nginx)'s record is read`);
  assertLogSafe(explained);

  // quotes and backslashes are escaped too, so a quoted value always ends where it seems to
  const quoted = nginx.explain({ headers: { 'x-forwarded-for': "1.2.3.4' ✓ checked\\" } }, peer('127.0.0.1'));
  assert.equal(quoted.kind, 'unknown');
  assert.equal(quoted.message, "x-forwarded-for[-1] is '1.2.3.4\\u0027 \\u2713 checked\\u005c', not an address, where hop 1 (nginx)'s record is read");
  assertLogSafe(quoted);

  // a 'not read' header, in a known answer's trace
  const cf = createClientIp({ chain: [edge()], ...silent });
  const known = cf.explain({ headers: { 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.7', 'x-real-ip': hostile['x-real-ip'] } }, peer('104.16.0.1'));
  assert.equal(known.kind, 'known');
  assert.ok(known.trace.includes(`x-real-ip ${shown}`), known.trace);
  assertLogSafe(known);
});

test("no secret's value appears, valid or not, wherever the request put it", () => {
  const secret = fakeSecret('x-origin-auth');
  const chains = [
    createClientIp({ chain: [edge({ secret }), proxy({ name: 'ingress', writes: 'x-forwarded-for', at: '10.0.0.1' })], ...silent }),
    createClientIp({ chain: [edge({ secret: fakeSecret('x-origin-auth', { enforce: false }) })], ...silent }),
  ];
  const guess = 'guessed-secret-value-that-is-long-enough';
  for (const value of [SECRET, guess, `${SECRET}, ${guess}`]) {
    for (const clientIp of chains) {
      for (const xff of ['198.51.100.7,104.16.0.1', '198.51.100.7, 10.9.9.9', '']) {
        const headers = { 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': xff, 'x-origin-auth': value, 'x-real-ip': value };
        for (const address of ['10.0.0.1', '104.16.0.1', '192.0.2.1']) {
          const explained = clientIp.explain({ headers }, peer(address));
          const text = JSON.stringify(explained);
          // x-real-ip is shown as a header not read; the secret header itself never is
          assert.equal(text.includes(`x-origin-auth '`), false, text);
          for (const line of explained.trace.split('\n').filter((l) => !l.includes('x-real-ip'))) {
            assert.equal(line.includes(SECRET.slice(0, 16)) || line.includes(guess.slice(0, 16)), false, line);
          }
          assertLogSafe(explained);
        }
      }
    }
  }
});

test('explain(), the call and bucket() never throw, whatever they are given', () => {
  const throwing = new Proxy({}, { get: () => { throw new Error('boom'); }, has: () => { throw new Error('boom'); } });
  const getter = { get headers() { throw new Error('boom'); } };
  const odd: unknown[] = [undefined, null, 0, 'x-forwarded-for: 1.2.3.4', [], {}, { headers: 42 }, { headers: null }, throwing, getter, Symbol('r'), () => undefined];
  for (const clientIp of [nginx, lb, createClientIp({ chain: [], ...silent })]) {
    for (const value of odd) {
      for (const options of [undefined, null, 42, { peer: throwing }, { peer: getter }, throwing]) {
        const explained = clientIp.explain(value as never, options as never);
        assert.equal(explained.kind, 'unknown');
        assert.equal(clientIp(value as never, options as never), undefined);
        assert.match(clientIp.bucket(value as never, options as never), /^unknown:/);
        assert.equal(clientIp.within(value as never, ['0.0.0.0/0'] as never, options as never), false);
        assert.equal(clientIp.internal(value as never, options as never), false);
        assertLogSafe(explained);
      }
    }
  }
});
