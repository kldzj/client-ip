import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import type { Explanation } from '../src/explain';
import { proxy } from '../src/hops/proxy';
import { parseIp } from '../src/ip';
import { ipRanges } from '../src/ranges';
import { random, SEED } from './helpers/fuzz';

// Hostile headers through the whole call, from the request to the answer and its reason.

const silent = { onWarning: false } as const;
const loopback = { peer: { address: '127.0.0.1' } };

/** nginx on the same host, appending the visitor to x-forwarded-for. */
const xff = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' })], ...silent });
/** nginx writing Forwarded. */
const forwarded = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'forwarded', at: 'loopback' })], ...silent });
/** nginx replacing x-real-ip. */
const realIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })], ...silent });

/** The answer, or `unknown:<reason>`, for a Node.js-style request (which carries any byte) through `clientIp`. */
function answer(clientIp: typeof xff, headers: Record<string, string | string[]>): string {
  const explained = clientIp.explain({ headers }, loopback);
  return explained.kind === 'known' ? explained.ip : explained.kind === 'unknown' ? `unknown:${explained.reason}` : 'internal';
}

test("x-forwarded-for: only the hop's own entry is read, however the header is written", () => {
  const cases: [string, string | string[], string][] = [
    ['a forged prefix, never parsed', 'unknown, _hidden, 0x7f.0.0.1, [1.2.3.4], 2001:DB8::1, 198.51.100.7', '198.51.100.7'],
    ["Cloudflare's bare comma", '203.0.113.5,198.51.100.7', '198.51.100.7'],
    ['extra spaces and tabs', ' \t 203.0.113.5 ,\t 198.51.100.7 \t', '198.51.100.7'],
    ['empty elements', '203.0.113.5,,198.51.100.7,,', '198.51.100.7'],
    ['a leading empty element', ', 198.51.100.7', '198.51.100.7'],
    ['two lines, as an array', ['203.0.113.5', '198.51.100.7'], '198.51.100.7'],
    ['two lines, the last empty', ['198.51.100.7', ''], '198.51.100.7'],
    ['a forged entry longer than 64 characters', `${'1'.repeat(100)}, 198.51.100.7`, '198.51.100.7'],
    ['a port (ALB, Azure)', '198.51.100.7:5678', '198.51.100.7'],
    ['a bracketed IPv6 address with a port', '[2001:db8::1]:443', '2001:db8::1'],
    ['an unbracketed IPv6 address ending like a port', '2001:db8::1:443', '2001:db8::1:443'],
    ['upper case', '2001:DB8::A', '2001:db8::a'],
    ['IPv4-mapped', '::ffff:198.51.100.7', '198.51.100.7'],
    ['IPv4-mapped, in hex', '::ffff:c633:6407', '198.51.100.7'],
    ['IPv4-compatible stays IPv6', '::198.51.100.7', '::c633:6407'],
    ['NAT64 stays IPv6', '64:ff9b::198.51.100.7', '64:ff9b::c633:6407'],
    ['the entry is the hop\'s, so an "unknown" there fails', 'unknown', 'unknown:not-an-ip'],
    ['an _identifier', '_hidden', 'unknown:not-an-ip'],
    ['a port past 65535', '198.51.100.7:65536', 'unknown:not-an-ip'],
    ['a port of six digits', '198.51.100.7:000080', 'unknown:not-an-ip'],
    ['an empty port', '198.51.100.7:', 'unknown:not-an-ip'],
    ['brackets around IPv4', '[198.51.100.7]', 'unknown:not-an-ip'],
    ['a zone', 'fe80::1%eth0', 'unknown:not-an-ip'],
    ['leading zeros', '010.1.1.1', 'unknown:not-an-ip'],
    ['hex', '0x7f.0.0.1', 'unknown:not-an-ip'],
    ['short IPv4', '127.1', 'unknown:not-an-ip'],
    ['a number', '2130706433', 'unknown:not-an-ip'],
    ['unspecified IPv4', '0.0.0.0', 'unknown:not-an-ip'],
    ['unspecified IPv6', '::', 'unknown:not-an-ip'],
    ['a space inside', '198.51. 100.7', 'unknown:not-an-ip'],
    ['a full-width digit', '198.51.100.７', 'unknown:not-an-ip'],
    ['a control character', '198.51.100.7\u0000', 'unknown:not-an-ip'],
    ['an entry longer than 64 characters', `198.51.100.7${' '.repeat(10)}x${'0'.repeat(60)}`, 'unknown:not-an-ip'],
    ['nothing', '', 'unknown:missing'],
    ['only commas', ' , ,, ', 'unknown:missing'],
  ];
  for (const [label, value, expected] of cases) {
    assert.equal(answer(xff, { 'x-forwarded-for': value }), expected, label);
  }
  // the fetch API joins repeated lines with ', ' too
  const headers = new Headers();
  headers.append('x-forwarded-for', '203.0.113.5');
  headers.append('x-forwarded-for', '198.51.100.7');
  assert.equal(xff(new Request('http://shop.example/', { headers }), loopback), '198.51.100.7');
});

test('NAT64 is keyed by the IPv4 address it carries; a mapped address is IPv4 throughout', () => {
  assert.equal(xff.bucket({ headers: { 'x-forwarded-for': '64:ff9b::198.51.100.7' } }, loopback), '198.51.100.7');
  const mapped = xff.explain({ headers: { 'x-forwarded-for': '::ffff:198.51.100.7' } }, loopback);
  assert.equal(mapped.kind === 'known' && mapped.version, 4);
  assert.equal(xff.within({ headers: { 'x-forwarded-for': '::ffff:198.51.100.7' } }, ipRanges('198.51.100.0/24'), loopback), true);
});

test('only the headers a hop writes are read: forged single headers, Forwarded and XFF never mix', () => {
  // no cf-* header: on a chain without a Cloudflare hop, those make the request 'edge-address' (test/edge-guard.test.ts)
  const forged = { 'x-real-ip': '203.0.113.66', forwarded: 'for=203.0.113.67', 'true-client-ip': '203.0.113.69' };
  assert.equal(answer(xff, { ...forged, 'x-forwarded-for': '198.51.100.7' }), '198.51.100.7');
  assert.equal(answer(forwarded, { ...forged, forwarded: 'for=198.51.100.7', 'x-forwarded-for': '203.0.113.70' }), '198.51.100.7');
  assert.equal(answer(realIp, { ...forged, 'x-real-ip': '198.51.100.7', 'x-forwarded-for': '203.0.113.70' }), '198.51.100.7');
  // chain [] reads no header at all
  const direct = createClientIp({ chain: [], ...silent });
  assert.equal(direct({ headers: { ...forged, 'x-forwarded-for': '203.0.113.70' } }, { peer: { address: '198.51.100.7' } }), '198.51.100.7');
});

test('a single-address header: several lines are not-single, OWS is trimmed, garbage is not-an-ip', () => {
  assert.equal(answer(realIp, { 'x-real-ip': ' 198.51.100.7\t' }), '198.51.100.7');
  assert.equal(answer(realIp, { 'x-real-ip': ['203.0.113.5', '198.51.100.7'] }), 'unknown:not-single');
  assert.equal(answer(realIp, { 'x-real-ip': '203.0.113.5, 198.51.100.7' }), 'unknown:not-single');
  assert.equal(answer(realIp, { 'x-real-ip': ['198.51.100.7', ''] }), 'unknown:not-single');
  assert.equal(answer(realIp, { 'x-real-ip': ' ' }), 'unknown:missing');
  assert.equal(answer(realIp, {}), 'unknown:missing');
  assert.equal(answer(realIp, { 'x-real-ip': 'unknown' }), 'unknown:not-an-ip');
  assert.equal(answer(realIp, { 'x-real-ip': '1'.repeat(65) }), 'unknown:not-an-ip');
  const headers = new Headers();
  headers.append('x-real-ip', '203.0.113.5');
  headers.append('x-real-ip', '198.51.100.7');
  assert.equal(realIp.bucket(new Request('http://shop.example/', { headers }), loopback), 'unknown:not-single');
});

test('Forwarded (RFC 7239): only the hop\'s element, its for, from the right', () => {
  const cases: [string, string, string][] = [
    ['quoted IPv6 with a port', 'for="[2001:db8:cafe::17]:4711"', '2001:db8:cafe::17'],
    ['case-insensitive names, OWS around ; and ,', 'for=203.0.113.5 , For=198.51.100.7 ; proto=https', '198.51.100.7'],
    ['the for among other parameters', 'by=10.0.0.1;for=198.51.100.7;host=shop.example;proto=https', '198.51.100.7'],
    ['an earlier element with quoted commas', 'for="[2001:db8::1]";host="a,b", for=198.51.100.7', '198.51.100.7'],
    ["nginx's unquoted IPv6, accepted", 'for=2001:db8::1', '2001:db8::1'],
    ['a forged element before it', 'for=_evil;by=x, for=198.51.100.7', '198.51.100.7'],
    ['for=unknown', 'for=unknown', 'unknown:not-an-ip'],
    ['for=_hidden', 'for=_hidden', 'unknown:not-an-ip'],
    ['two for', 'for=198.51.100.7;for=203.0.113.5', 'unknown:not-an-ip'],
    ['no for', 'proto=https;host=shop.example', 'unknown:not-an-ip'],
    ['a bracketed IPv4', 'for="[198.51.100.7]"', 'unknown:not-an-ip'],
    ['broken syntax', 'for=198.51.100.7;;=', 'unknown:not-an-ip'],
    ['absent', '', 'unknown:missing'],
  ];
  for (const [label, value, expected] of cases) {
    assert.equal(answer(forwarded, { forwarded: value }), expected, label);
  }
  const hidden = forwarded.explain({ headers: { forwarded: 'for=_hidden' } }, loopback);
  assert.equal(hidden.kind, 'unknown');
  assert.match(hidden.kind === 'unknown' ? hidden.hint ?? '' : '', /obfuscated identifier/);
});

test('more or fewer hops than declared', () => {
  const chain = createClientIp({
    chain: [proxy({ name: 'cdn', writes: 'x-forwarded-for', at: '192.0.2.0/24' }), proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' })],
    ...silent,
  });
  assert.equal(answer(chain, { 'x-forwarded-for': '198.51.100.7, 192.0.2.5' }), '198.51.100.7');
  // an undeclared hop between cdn and nginx: its entry is read as cdn's address, and fails cdn's range
  const more = chain.explain({ headers: { 'x-forwarded-for': '198.51.100.7, 192.0.2.5, 203.0.113.9' } }, loopback);
  assert.equal(more.kind === 'unknown' && more.reason, 'hop-check-failed');
  assert.match(more.kind === 'unknown' ? more.hint ?? '' : '', /^An undeclared hop between hop 1 \(cdn\) and the app/);
  // a request that skipped cdn: the visitor's address is read as cdn's
  assert.equal(answer(chain, { 'x-forwarded-for': '198.51.100.7' }), 'unknown:hop-check-failed');
  // a list too short
  assert.equal(answer(chain, { 'x-forwarded-for': '192.0.2.5' }), 'unknown:missing');
  // without an at, the extra proxy becomes the visitor: one shared key, not a bypass
  const loose = createClientIp({
    chain: [proxy({ name: 'cdn', writes: 'x-forwarded-for', at: 'unchecked' }), proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' })],
    ...silent,
  });
  assert.equal(loose.explain({ headers: { 'x-forwarded-for': '198.51.100.7, 192.0.2.5, 203.0.113.9' } }, loopback).key, '192.0.2.5');
  assert.equal(loose.bucket({ headers: { 'x-forwarded-for': '198.51.100.7, 192.0.2.5, 203.0.113.9' } }, loopback), 'peer:127.0.0.0/8');
});

test('a megabyte of forged x-forwarded-for costs one linear pass', () => {
  const forged = `${'203.0.113.5, '.repeat(80_000)}${'x'.repeat(100_000)}, 198.51.100.7`;
  const start = performance.now();
  for (let i = 0; i < 5; i++) assert.equal(xff({ headers: { 'x-forwarded-for': forged } }, loopback), '198.51.100.7');
  const explained = xff.explain({ headers: { 'x-forwarded-for': forged } }, loopback);
  const took = performance.now() - start;
  assert.equal(explained.kind, 'known');
  assert.ok(took < 2000, `${took.toFixed(0)} ms for six reads of a ${forged.length}-character header`);
  assert.ok(explained.trace.length < 1000, `a trace of ${explained.trace.length} characters`);
});

/** No line breaks but the trace's own, no control characters. */
function assertLogSafe(explained: Explanation, at: string): void {
  for (const text of Object.values(explained)) {
    if (typeof text !== 'string') continue;
    for (const char of text) {
      const code = char.codePointAt(0)!;
      assert.ok(code === 0x0a ? text === explained.trace : code >= 0x20 && (code < 0x7f || code > 0x9f) && code !== 0x2028 && code !== 0x2029, `${at}: ${JSON.stringify(char)} in ${JSON.stringify(text)}`);
    }
  }
}

test(`fuzz (FUZZ_SEED=${SEED}): any header gives the hop's last entry or a reason, never a throw or an unsafe line`, () => {
  const r = random(SEED ^ 0x40571e);
  const alphabet = '0123456789abcdef.:,;= \t[]%"_\\fFoOrRxX\u0000\u001bÿ \ud800';
  const pieces = ['198.51.100.7', '2001:db8::1', '::ffff:1.2.3.4', 'for=', '"[', ']:80', 'unknown', ', ', ',', ';', ':65535'];
  for (let i = 0; i < 3000; i++) {
    let value = '';
    for (let k = r.int(6); k >= 0; k--) value += r.next() < 0.5 ? r.pick(pieces) : r.string(r.int(12), alphabet);
    const at = `FUZZ_SEED=${SEED}, case ${i}: ${JSON.stringify(value)}`;
    for (const clientIp of [xff, forwarded, realIp]) {
      const headers = { 'x-forwarded-for': value, forwarded: value, 'x-real-ip': value };
      const explained = clientIp.explain({ headers }, loopback);
      assertLogSafe(explained, at);
      const ip = clientIp({ headers }, loopback);
      if (ip !== undefined) {
        assert.equal(explained.kind === 'known' && explained.ip, ip, at);
        const parsed = parseIp(ip, 'header');
        assert.ok(parsed.ok && parsed.text === ip, `${at}: ${ip} is not canonical`);
      }
      if (clientIp === xff && ip !== undefined) {
        // the answer is the last non-empty element, canonicalised
        const last = value.split(',').map((part) => part.trim()).filter((part) => part !== '').at(-1)!;
        const parsed = parseIp(last, 'header');
        assert.ok(parsed.ok && parsed.text === ip, `${at}: answered ${ip} for ${JSON.stringify(last)}`);
      }
    }
  }
});
