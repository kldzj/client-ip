import assert from 'node:assert/strict';
import { test } from 'node:test';
import { forwardedCursor } from '../src/forwarded';
import { random, SEED } from './helpers/fuzz';

/** Every element's `for` the cursor yields, in order, as text or `!problem`. */
function drain(value: string | undefined): string[] {
  const cursor = forwardedCursor(value);
  const out: string[] = [];
  for (let entry = cursor.next(); entry !== undefined; entry = cursor.next()) out.push(entry.ok ? entry.text : `!${entry.problem}`);
  return out;
}

test('Forwarded elements are read from the right, each for its for value', () => {
  assert.deepEqual(drain('for=192.0.2.43, for=198.51.100.17;by=203.0.113.60;proto=http;host=example.com'), ['198.51.100.17', '192.0.2.43']);
});

/** The one element's result. */
function one(value: string) {
  const cursor = forwardedCursor(value);
  const entry = cursor.next();
  assert.equal(cursor.next(), undefined, `${value} holds one element`);
  return entry;
}

test("RFC 7239's examples", () => {
  assert.deepEqual(one('for="_gazonk"'), { ok: false, reason: 'not-an-ip', problem: 'obfuscated', raw: '_gazonk' });
  assert.deepEqual(one('For="[2001:db8:cafe::17]:4711"'), { ok: true, text: '2001:db8:cafe::17', notes: [] });
  assert.deepEqual(one('for=192.0.2.60;proto=http;by=203.0.113.43'), { ok: true, text: '192.0.2.60', notes: [] });
  assert.deepEqual(drain('for=192.0.2.43, for=198.51.100.17'), ['198.51.100.17', '192.0.2.43']);
  assert.deepEqual(drain('for=192.0.2.43,for="[2001:db8:cafe::17]",for=unknown'), ['!obfuscated', '2001:db8:cafe::17', '192.0.2.43']);
});

test('parameter names are case-insensitive, and OWS around ";" and "," is allowed', () => {
  assert.deepEqual(drain(' FOR=192.0.2.1 ; Proto=https\t;\tBy=10.0.0.1 ,\tfOr=192.0.2.2 '), ['192.0.2.2', '192.0.2.1']);
});

test('empty elements and empty pairs are skipped', () => {
  assert.deepEqual(drain(',, for=192.0.2.1 ,, ,\t, for=192.0.2.2;;proto=http; ,'), ['192.0.2.2', '192.0.2.1']);
  assert.deepEqual(drain(' , ,'), []);
  assert.deepEqual(drain(''), []);
  assert.deepEqual(drain(undefined), []);
});

test('commas, semicolons and escaped quotes inside quoted strings do not split', () => {
  assert.deepEqual(drain('for=192.0.2.1;host="a,b;c", for=192.0.2.2'), ['192.0.2.2', '192.0.2.1']);
  assert.deepEqual(drain('for=192.0.2.1;host="a\\",b", for=192.0.2.2;host="x\\\\"'), ['192.0.2.2', '192.0.2.1']);
  // escapes in for itself are undone before the value is read
  assert.deepEqual(one('for="\\[2001:db8::1\\]:4\\43"'), { ok: true, text: '2001:db8::1', notes: [] });
});

test('a port is dropped: digits up to 65535, or an obfuscated _identifier', () => {
  assert.deepEqual(one('for="192.0.2.1:5678"'), { ok: true, text: '192.0.2.1', notes: [] });
  assert.deepEqual(one('for="[2001:db8::1]:65535"'), { ok: true, text: '2001:db8::1', notes: [] });
  assert.deepEqual(one('for="[2001:db8::1]:_p-1.x"'), { ok: true, text: '2001:db8::1', notes: [] });
  assert.deepEqual(one('for="192.0.2.1:_port"'), { ok: true, text: '192.0.2.1', notes: [] });
  for (const value of ['192.0.2.1:65536', '192.0.2.1:', '192.0.2.1:123456', '192.0.2.1:8a', '192.0.2.1:_', '192.0.2.1:_a!', '[2001:db8::1]:', '[2001:db8::1]443', '[2001:db8::1]:1:2']) {
    assert.deepEqual(one(`for="${value}"`), { ok: false, reason: 'not-an-ip', problem: 'malformed', raw: value }, value);
  }
});

test('brackets are for IPv6, and unbracketed IPv6 is taken whole', () => {
  assert.deepEqual(one('for="[192.0.2.1]"'), { ok: false, reason: 'not-an-ip', problem: 'malformed', raw: '[192.0.2.1]' });
  assert.deepEqual(one('for="[192.0.2.1]:80"'), { ok: false, reason: 'not-an-ip', problem: 'malformed', raw: '[192.0.2.1]:80' });
  assert.deepEqual(one('for="[2001:db8::1"'), { ok: false, reason: 'not-an-ip', problem: 'malformed', raw: '[2001:db8::1' });
  assert.deepEqual(one('for="[]"'), { ok: false, reason: 'not-an-ip', problem: 'malformed', raw: '[]' });
  // RFC 7239's nodename: "[" IPv6address "]", which an IPv4 address with a port inside the brackets is not
  for (const value of ['[1.2.3.4:80]', '[1.2.3.4:80]:443']) {
    assert.deepEqual(one(`for="${value}"`), { ok: false, reason: 'not-an-ip', problem: 'malformed', raw: value }, value);
  }
  assert.deepEqual(one('for=[1.2.3.4:80]'), { ok: false, reason: 'not-an-ip', problem: 'malformed', raw: '[1.2.3.4:80]' });
  // a blank inside a quoted node is malformed too, as it is inside an x-forwarded-for entry
  for (const value of ['[ 2001:db8::1 ]', '[2001:db8::1 ]:443', '1.2.3.4 :80', ' 192.0.2.1', '192.0.2.1\t', '2001:db8:: 1']) {
    assert.deepEqual(one(`for="${value}"`), { ok: false, reason: 'not-an-ip', problem: 'malformed', raw: value }, JSON.stringify(value));
  }
  // no port is ever split off unbracketed IPv6: 2001:db8::1:443 is an address of its own
  assert.deepEqual(one('for="2001:db8::1:443"'), { ok: true, text: '2001:db8::1:443', notes: ['ipv6-not-bracketed'] });
});

test("unquoted IPv6 (nginx's for=$remote_addr) is read, with notes", () => {
  assert.deepEqual(one('for=2001:db8::1'), { ok: true, text: '2001:db8::1', notes: ['not-quoted', 'ipv6-not-bracketed'] });
  assert.deepEqual(one('for=[2001:db8::1]:443'), { ok: true, text: '2001:db8::1', notes: ['not-quoted'] });
  assert.deepEqual(one('for=192.0.2.1:80'), { ok: true, text: '192.0.2.1', notes: ['not-quoted'] });
  assert.deepEqual(one('for=192.0.2.1'), { ok: true, text: '192.0.2.1', notes: [] });
});

test('unknown and _identifiers are obfuscated, with or without a port', () => {
  for (const value of ['unknown', 'UNKNOWN', 'Unknown', '_hidden', '_SEVKISEK', 'unknown:80', '_hidden:_port', '[_x]']) {
    const entry = one(`for="${value}"`);
    assert.ok(!entry?.ok && entry?.problem === 'obfuscated', `${value}: ${JSON.stringify(entry)}`);
  }
  assert.deepEqual(one('for=unknown;proto=http'), { ok: false, reason: 'not-an-ip', problem: 'obfuscated', raw: 'unknown' });
});

test('a duplicate for, or none, is not-an-ip; another repeated parameter is malformed', () => {
  assert.deepEqual(one('for=192.0.2.1;for=192.0.2.2'), { ok: false, reason: 'not-an-ip', problem: 'duplicate-for', raw: 'for=192.0.2.1;for=192.0.2.2' });
  assert.deepEqual(one('for=192.0.2.1;FOR="192.0.2.1"'), { ok: false, reason: 'not-an-ip', problem: 'duplicate-for', raw: 'for=192.0.2.1;FOR="192.0.2.1"' });
  assert.deepEqual(one('by=192.0.2.1;proto=http'), { ok: false, reason: 'not-an-ip', problem: 'no-for', raw: 'by=192.0.2.1;proto=http' });
  assert.deepEqual(one(';'), { ok: false, reason: 'not-an-ip', problem: 'no-for', raw: ';' });
  assert.deepEqual(one('for=192.0.2.1;by=a;BY=b'), { ok: false, reason: 'not-an-ip', problem: 'malformed', raw: 'for=192.0.2.1;by=a;BY=b' });
});

test("a garbage element's raw text leaves out the OWS around it", () => {
  assert.deepEqual(one(' \tby=192.0.2.1 \t'), { ok: false, reason: 'not-an-ip', problem: 'no-for', raw: 'by=192.0.2.1' });
  assert.deepEqual(one('  for=192.0.2.1;for=192.0.2.2\t'), { ok: false, reason: 'not-an-ip', problem: 'duplicate-for', raw: 'for=192.0.2.1;for=192.0.2.2' });
  const cursor = forwardedCursor('for=192.0.2.1, for="x\\"');
  assert.deepEqual(cursor.next(), { ok: false, reason: 'not-an-ip', problem: 'malformed', raw: 'for="x\\"' });
  assert.deepEqual(cursor.next(), { ok: true, text: '192.0.2.1', notes: [] });
});

test('syntax RFC 7239 does not allow is malformed', () => {
  for (const value of [
    'for',
    'for=',
    'for=""',
    'for =192.0.2.1',
    'for= 192.0.2.1',
    'for=192.0.2.1 proto=http',
    'for=192.0.2.1;=x',
    'for=192.0.2.1;proto',
    'for=192.0.2.1;proto=a"b"',
    'for=192.0.2.1;host=a/b',
    'for=192.0.2.1/24',
    'for="192.0.2.1"x',
    'for="192.0.2.1',
    'for="192.0.2.1\\"',
    'for="192.0.2.1\u0000"',
    'for="192.0.2.1\\\u0001"',
    'for="192.0.2.1Ā"',
    '"for=192.0.2.1"',
    'for=a[b',
  ]) {
    const entry = one(value);
    assert.ok(!entry?.ok && entry?.problem === 'malformed', `${JSON.stringify(value)}: ${JSON.stringify(entry)}`);
  }
});

test('a forged prefix with an unterminated quote leaves the elements right of it intact', () => {
  assert.deepEqual(drain('for="192.0.2.1, for=198.51.100.7'), ['198.51.100.7', '!malformed']);
  assert.deepEqual(drain('for=192.0.2.9, x="unterminated;for=192.0.2.1, for=198.51.100.7;by=10.0.0.1'), ['198.51.100.7', '!malformed']);
  assert.deepEqual(drain('for=192.0.2.9, for=192.0.2.1;host="a, b", for=198.51.100.7'), ['198.51.100.7', '192.0.2.1', '192.0.2.9']);
});

test('a backslash outside quotes in a forged prefix leaves the elements right of it intact', () => {
  assert.deepEqual(drain('for=\\"x, for="192.0.2.1", for=192.0.2.2;host="a\\"b", for="[2001:db8::1]:443"'), ['2001:db8::1', '192.0.2.2', '192.0.2.1', '!malformed']);
});

test('a for value over 64 characters is too-long; other parameters may be longer', () => {
  const long = `[2001:db8::1]:${'1'.repeat(51)}`;
  assert.equal(long.length, 65);
  assert.deepEqual(one(`for="${long}"`), { ok: false, reason: 'not-an-ip', problem: 'too-long', raw: long.slice(0, 64) });
  assert.deepEqual(one(`for=${'a'.repeat(1000)}`), { ok: false, reason: 'not-an-ip', problem: 'too-long', raw: 'a'.repeat(64) });
  // escapes count once unescaped
  assert.deepEqual(one(`for="${'\\1'.repeat(64)}"`), { ok: true, text: '1'.repeat(64), notes: [] });
  assert.deepEqual(one(`for=192.0.2.1;host="${'h'.repeat(5000)}"`), { ok: true, text: '192.0.2.1', notes: [] });
});

test('remaining() counts the elements left of the cursor, quoted commas included once', () => {
  const cursor = forwardedCursor('for=a;host="x,y", , for="b, c" ,for=192.0.2.1,');
  assert.equal(cursor.remaining(), 3);
  cursor.next();
  assert.equal(cursor.remaining(), 2);
  cursor.next();
  cursor.next();
  assert.equal(cursor.remaining(), 0);
  assert.equal(cursor.next(), undefined);
});

// Properties, fuzzing and hostile input

type Rng = ReturnType<typeof random>;

/** `text` as a quoted-string, with `"` and `\` escaped, and now and then another character escaped too. */
function quote(r: Rng, text: string): string {
  let out = '"';
  for (const char of text) out += char === '"' || char === '\\' || r.int(8) === 0 ? `\\${char}` : char;
  return `${out}"`;
}

/** A name in random case. */
const anyCase = (r: Rng, name: string): string => [...name].map((c) => (r.int(2) ? c.toUpperCase() : c)).join('');

/** A `for` value as a hop might write it, and what the cursor should yield for it. */
function forValue(r: Rng): { written: string; expected: string } {
  const v4 = `${r.int(256)}.${r.int(256)}.${r.int(256)}.${r.int(256)}`;
  const v6 = Array.from({ length: 8 }, () => r.int(0x10000).toString(16)).join(':');
  const port = r.pick([`${r.int(65536)}`, `_${r.string(1 + r.int(6), 'abcXYZ019._-')}`]);
  switch (r.int(7)) {
    case 0:
      return { written: v4, expected: v4 };
    case 1:
      return { written: quote(r, v4), expected: v4 };
    case 2:
      return { written: quote(r, `${v4}:${port}`), expected: v4 };
    case 3:
      return { written: quote(r, `[${v6}]`), expected: v6 };
    case 4:
      return { written: quote(r, `[${v6}]:${port}`), expected: v6 };
    case 5:
      return { written: r.pick(['unknown', quote(r, 'unknown'), `_${r.string(1 + r.int(8), 'abc019._-')}`]), expected: '!obfuscated' };
    default:
      // nginx's for=$remote_addr
      return { written: v6, expected: v6 };
  }
}

/** Another parameter: a token or a quoted string holding the characters that would split a naive reader. */
function otherPair(r: Rng, name: string): string {
  const value = r.int(2) ? r.string(1 + r.int(12), 'abcxyz019.-_~!') : quote(r, r.string(r.int(20), 'ab ,;="\\\t:[]'));
  return `${anyCase(r, name)}=${value}`;
}

test(`property (FUZZ_SEED=${SEED}): well-formed Forwarded headers come back element by element, right to left`, () => {
  const r = random(SEED);
  for (let i = 0; i < 2000; i++) {
    const elements = Array.from({ length: 1 + r.int(8) }, () => {
      const value = forValue(r);
      const pairs = [`${anyCase(r, 'for')}=${value.written}`];
      for (const name of ['by', 'proto', 'host', 'x-ext']) if (r.int(2)) pairs.splice(r.int(pairs.length + 1), 0, otherPair(r, name));
      const text = pairs.map((pair) => (r.int(5) === 0 ? `${pair};` : pair)).join(`${ows(r)};${ows(r)}`);
      return { text, expected: value.expected };
    });
    let header = r.string(r.int(3), ', \t');
    elements.forEach((element, k) => {
      if (k > 0) header += `${ows(r)},${r.int(4) === 0 ? `${ows(r)},` : ''}${ows(r)}`;
      header += element.text;
    });
    header += r.string(r.int(3), ', \t');
    const at = `FUZZ_SEED=${SEED}, case ${i}: ${JSON.stringify(header)}`;
    assert.equal(forwardedCursor(header).remaining(), elements.length, at);
    assert.deepEqual(drain(header), elements.map((element) => element.expected).reverse(), at);
  }
});

const ows = (r: Rng): string => r.string(r.int(3), ' \t');

/**
 * The elements of `header` split from the left, as RFC 7239 reads it: commas outside quoted strings, with `\` escaping
 * inside them. undefined when a quoted string is left open, or a backslash stands outside one: no element may hold
 * either, and only there do the two directions disagree (from the right, `\"` can't be told from an escaped quote).
 */
function splitFromLeft(header: string): string[] | undefined {
  const parts: string[] = [];
  let current = '';
  let quoted = false;
  for (let i = 0; i < header.length; i++) {
    const char = header[i]!;
    if (quoted && char === '\\' && i + 1 < header.length) {
      current += char + header[++i];
      continue;
    }
    if (!quoted && char === '\\') return undefined;
    if (char === '"') quoted = !quoted;
    if (char === ',' && !quoted) {
      parts.push(current);
      current = '';
    } else {
      current += char;
    }
  }
  if (quoted) return undefined;
  parts.push(current);
  return parts.filter((part) => part.replace(/[ \t]/g, '') !== '');
}

test(`fuzz (FUZZ_SEED=${SEED}): any text splits as it does from the left whenever its quotes close, and never throws`, () => {
  const r = random(SEED ^ 0xf0f0);
  let compared = 0;
  for (let i = 0; i < 10000; i++) {
    const header = r.int(2)
      ? r.string(r.int(60), 'for=;,"\\ \t1.:[]_unknowFOR\u0000ÿ')
      : Array.from({ length: 1 + r.int(4) }, () => `${r.pick(['for', 'by', 'FOR', 'for '])}=${r.string(r.int(12), '"\\1.:[]_, ;=')}`).join(r.pick([',', ', ', ';']));
    const at = `FUZZ_SEED=${SEED}, case ${i}: ${JSON.stringify(header)}`;
    const read = drain(header);
    assert.equal(forwardedCursor(header).remaining(), read.length, at);
    for (const entry of read) assert.ok(entry.length > 0 && (entry.startsWith('!') || entry.length <= 64), at);
    const parts = splitFromLeft(header);
    if (parts === undefined) continue;
    compared++;
    // each element alone reads the same as it does inside the header
    assert.deepEqual(read, parts.reverse().flatMap((part) => drain(part)), at);
  }
  assert.ok(compared > 2000, `FUZZ_SEED=${SEED}: only ${compared} texts had closed quotes`);
});

/** Runs `fn` and fails when it takes longer than `ms`. */
function within(ms: number, label: string, fn: () => void): void {
  const start = performance.now();
  fn();
  const took = performance.now() - start;
  assert.ok(took < ms, `${label} took ${took.toFixed(0)} ms (limit ${ms} ms)`);
}

test('hostile Forwarded headers of a megabyte are read in linear time', () => {
  const mb = 1 << 20;
  const inputs: [string, string][] = [
    ['commas', ','.repeat(mb)],
    ['quotes', '"'.repeat(mb)],
    ['backslashes then a quote', `${'\\'.repeat(mb)}"`],
    ['escaped quotes', '\\"'.repeat(mb / 2)],
    ['runs of backslashes before quotes', `${'\\'.repeat(1000)}"`.repeat(mb / 1001)],
    ['unterminated quote before many elements', `for="${', for=1.2.3.4'.repeat(mb / 14)}`],
    ['many elements', 'for=1.2.3.4;proto=http, '.repeat(mb / 24)],
    ['quoted commas', `for=1.2.3.4;host="${',;'.repeat(mb / 2)}"`],
    ['one long for', `for=${'a'.repeat(mb)}`],
    ['one long quoted for', `for="${'a'.repeat(mb)}"`],
    ['many distinct parameters', Array.from({ length: mb / 12 }, (_, i) => `x${i}=1`).join(';')],
    ['many fors in one element', 'for=1.2.3.4;'.repeat(mb / 12)],
    ['empty pairs', `for=1.2.3.4${';'.repeat(mb)}`],
    ['OWS', ' '.repeat(mb)],
  ];
  for (const [label, header] of inputs) {
    within(1000, label, () => {
      const cursor = forwardedCursor(header);
      cursor.remaining();
      while (cursor.next() !== undefined);
      cursor.remaining();
    });
  }
});
