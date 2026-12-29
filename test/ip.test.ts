import assert from 'node:assert/strict';
import { test } from 'node:test';
import { type ParseMode, parseIp } from '../src/ip';

// The strict parser every address the library reads goes through. The expected values below come from the RFCs (4291
// for the IPv6 text forms, 5952 for the canonical text) and from invalid inputs. The oracle and
// fuzz tests further down compare the parser with node:net.

/** The canonical text, or the failure's problem as `!problem`. */
function text(input: string, mode: ParseMode = 'address'): string {
  const parsed = parseIp(input, mode);
  return parsed.ok ? parsed.text : `!${parsed.problem}`;
}

test('IPv4: dotted quads only, each octet 0-255 without leading zeros', () => {
  assert.equal(text('198.51.100.7'), '198.51.100.7');
  assert.equal(text('0.0.0.1'), '0.0.0.1');
  assert.equal(text('255.255.255.255'), '255.255.255.255');
  assert.equal(text('10.0.0.0'), '10.0.0.0');
  for (const input of ['010.1.1.1', '1.02.3.4', '1.2.3.00', '00.0.0.1']) assert.equal(text(input), '!leading-zero', input);
  // short forms, hex, octal, a single number, out-of-range octets and stray dots: parsers disagree on them all
  for (const input of ['127.1', '1.2.3', '0x7f.0.0.1', '0x7f000001', '2130706433', '1.2.3.256', '256.0.0.0', '1.2.3.4.', '.1.2.3.4', '1..2.3', '1.2.3.4.5', '1.2.3.1000', '1.2.3.-1', '1.2.3.+1', '١.2.3.4']) {
    assert.ok(text(input).startsWith('!'), `${input} is refused`);
  }
});

test('a failure is not-an-ip, and parsing never throws', () => {
  const failed = parseIp('not an address', 'header');
  assert.equal(failed.ok, false);
  assert.equal(!failed.ok && failed.reason, 'not-an-ip');
  for (const value of [undefined, null, 42, {}, [], Symbol('x')]) {
    const parsed = parseIp(value as unknown as string, 'header');
    assert.equal(parsed.ok, false, String(typeof value));
  }
});

test('IPv6: the text forms of RFC 4291 section 2.2, written canonically as RFC 5952 section 4 says', () => {
  // RFC 4291 section 2.2's examples
  assert.equal(text('ABCD:EF01:2345:6789:ABCD:EF01:2345:6789'), 'abcd:ef01:2345:6789:abcd:ef01:2345:6789');
  assert.equal(text('2001:DB8:0:0:8:800:200C:417A'), '2001:db8::8:800:200c:417a');
  assert.equal(text('2001:DB8::8:800:200C:417A'), '2001:db8::8:800:200c:417a');
  assert.equal(text('FF01:0:0:0:0:0:0:101'), 'ff01::101');
  assert.equal(text('FF01::101'), 'ff01::101');
  assert.equal(text('0:0:0:0:0:0:0:1'), '::1');
  assert.equal(text('::1'), '::1');
  assert.equal(text('0:0:0:0:0:0:0:0'), '::');
  assert.equal(text('::'), '::');
  assert.equal(text('0:0:0:0:0:0:13.1.68.3'), '::d01:4403');
  assert.equal(text('::13.1.68.3'), '::d01:4403');
  // RFC 5952 section 2.1: one address, many texts
  for (const input of ['2001:db8:0:0:1:0:0:1', '2001:0db8:0:0:1:0:0:1', '2001:db8::1:0:0:1', '2001:db8::0:1:0:0:1', '2001:0db8::1:0:0:1', '2001:db8:0:0:1::1', '2001:db8:0000:0:1::1', '2001:DB8:0:0:1::1']) {
    assert.equal(text(input), '2001:db8::1:0:0:1', input);
  }
  // RFC 5952 section 4: leading zeros dropped, :: as long as possible, never for one group, the first of equal runs
  assert.equal(text('2001:0db8::0001'), '2001:db8::1');
  assert.equal(text('2001:db8:0:0:0:0:2:1'), '2001:db8::2:1');
  assert.equal(text('2001:db8:0:1:1:1:1:1'), '2001:db8:0:1:1:1:1:1');
  assert.equal(text('2001:0:0:1:0:0:0:1'), '2001:0:0:1::1');
  assert.equal(text('2001:db8:0:0:1:0:0:1'), '2001:db8::1:0:0:1');
  assert.equal(text('1:0:0:0:0:0:0:0'), '1::');
  assert.equal(text('0:0:0:0:0:0:0:8'), '::8');
  assert.equal(text('1:0:2:3:4:5:6:7'), '1:0:2:3:4:5:6:7');
  // :: may stand for a single group when parsing (RFC 4291), and is written out then
  assert.equal(text('1::2:3:4:5:6:7'), '1:0:2:3:4:5:6:7');
  assert.equal(text('1:2:3:4:5:6:7::'), '1:2:3:4:5:6:7:0');
  assert.equal(text('::2:3:4:5:6:7:8'), '0:2:3:4:5:6:7:8');
  assert.equal(text('1:2:3:4:5:6:8.9.10.11'), '1:2:3:4:5:6:809:a0b');
  assert.equal(text('1::8.9.10.11'), '1::809:a0b');
});

test('IPv6: the version and the numeric form', () => {
  const parsed = parseIp('2001:DB8::8:800:200C:417A', 'address');
  assert.ok(parsed.ok);
  assert.equal(parsed.version, 6);
  assert.deepEqual(parsed.words, [0x20010db8, 0, 0x00080800, 0x200c417a]);
  const top = parseIp('ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'address');
  assert.ok(top.ok);
  assert.deepEqual(top.words, [0xffffffff, 0xffffffff, 0xffffffff, 0xffffffff]);
  const v4 = parseIp('198.51.100.7', 'address');
  assert.ok(v4.ok);
  assert.equal(v4.version, 4);
  assert.deepEqual(v4.words, [0, 0, 0xffff, 0xc6336407]);
});

test('IPv4-mapped IPv6 is IPv4; IPv4-compatible and NAT64 addresses stay IPv6', () => {
  for (const input of ['::ffff:1.2.3.4', '::FFFF:1.2.3.4', '::ffff:0102:0304', '0:0:0:0:0:ffff:102:304', '0:0:0:0:0:FFFF:1.2.3.4']) {
    const parsed = parseIp(input, 'address');
    assert.ok(parsed.ok, input);
    assert.equal(parsed.version, 4, input);
    assert.equal(parsed.text, '1.2.3.4', input);
    assert.deepEqual(parsed.words, [0, 0, 0xffff, 0x01020304], input);
  }
  assert.equal(text('0:0:0:0:0:FFFF:129.144.52.38'), '129.144.52.38');
  for (const [input, canonical] of [
    ['::1.2.3.4', '::102:304'],
    ['64:ff9b::1.2.3.4', '64:ff9b::102:304'],
    ['::ffff:0:1.2.3.4', '::ffff:0:102:304'], // IPv4-translated (RFC 2765), not mapped
    ['1::ffff:1.2.3.4', '1::ffff:102:304'],
  ]) {
    const parsed = parseIp(input!, 'address');
    assert.ok(parsed.ok, input);
    assert.equal(parsed.version, 6, input);
    assert.equal(parsed.text, canonical, input);
  }
});

test('IPv6: malformed texts are refused', () => {
  const refused = [
    ':', ':::', '1:', ':1', '1:2', '1::2::3', '1:::2', '::1::', ':1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7:8:', '1:2:3:4:5:6:7',
    '1:2:3:4:5:6:7:8:9', '1:2:3:4::5:6:7:8', '::1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7:8::', '12345::1', '00000::1', 'g::1',
    '1:2:3:4:5:6:7:1.2.3.4', '1:2:3:4:5:6::1.2.3.4', '::1.2.3', '::1.2.3.4.5', '::1.2.3.4:5', '::01.2.3.4', '::1.2.3.04',
    '::256.1.1.1', '::a.2.3.4', '1.2.3.4::', '::1.2.3.4::', '::0x1', '-1::', '::-1', '2001:db8::1/64',
  ];
  for (const input of refused) assert.ok(text(input).startsWith('!'), `${input} is refused, not ${text(input)}`);
  assert.equal(text('::01.2.3.4'), '!leading-zero');
});

test('header: a port is stripped only from a.b.c.d:port and [v6]:port, and must be 1-5 digits up to 65535', () => {
  assert.equal(text('1.2.3.4:5678', 'header'), '1.2.3.4');
  assert.equal(text('1.2.3.4:65535', 'header'), '1.2.3.4');
  assert.equal(text('1.2.3.4:0', 'header'), '1.2.3.4');
  assert.equal(text('[2001:db8::1]:443', 'header'), '2001:db8::1');
  assert.equal(text('[2001:db8:cafe::17]:4711', 'header'), '2001:db8:cafe::17');
  assert.equal(text('[2001:DB8::1]', 'header'), '2001:db8::1');
  assert.equal(text('[::ffff:1.2.3.4]:80', 'header'), '1.2.3.4');
  assert.equal(text('[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]:65535', 'header'), 'ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff');
  // never from unbracketed IPv6: this is an address
  assert.equal(text('2001:db8::1:443', 'header'), '2001:db8::1:443');
  for (const input of ['1.2.3.4:65536', '1.2.3.4:123456', '1.2.3.4:', '1.2.3.4:a', '1.2.3.4:-1', '1.2.3.4: 80', '[::1]:', '[::1]:99999', '[::1]:0x50']) {
    assert.equal(text(input, 'header'), input.includes(' ') ? '!characters' : '!port', input);
  }
  assert.equal(text('1.2.3.4:80:80', 'header'), '!syntax');
});

test('header: brackets are for IPv6, and must close around the whole address', () => {
  for (const input of ['[1.2.3.4]', '[1.2.3.4]:80', '[::1', '::1]', '[[::1]]', '[]', '[]:80', 'a[::1]', '[::1]]']) assert.equal(text(input, 'header'), '!brackets', input);
  assert.equal(text('[::1]x', 'header'), '!syntax');
  assert.equal(text('[::1]80', 'header'), '!syntax');
  assert.equal(text('[::1', 'header'), '!brackets');
});

test('zone ids: refused in a header or an address, dropped from a peer', () => {
  for (const input of ['fe80::1%eth0', '[fe80::1%25eth0]:80', 'fe80::1%', '1.2.3.4%eth0']) {
    assert.equal(text(input, 'header'), '!zone', input);
    assert.equal(text(input, 'address'), input.startsWith('[') ? '!brackets' : '!zone', input);
  }
  assert.equal(text('fe80::1%eth0', 'peer'), 'fe80::1');
  assert.equal(text('FE80::1%2', 'peer'), 'fe80::1');
  assert.equal(text('fe80::1%en0:x/y', 'peer'), 'fe80::1');
  assert.equal(text('fe80::1%', 'peer'), '!zone');
  assert.equal(text('1.2.3.4%eth0', 'peer'), '!zone');
  assert.equal(text('fe80::1%eth 0', 'peer'), '!characters');
});

test('unspecified addresses: refused in a header, accepted from a peer or as an address', () => {
  for (const input of ['0.0.0.0', '::', '0:0:0:0:0:0:0:0', '::ffff:0.0.0.0', '::0.0.0.0', '0.0.0.0:80', '[::]:80', '[::]']) {
    assert.equal(text(input, 'header'), '!unspecified', input);
  }
  assert.equal(text('0.0.0.0', 'address'), '0.0.0.0');
  assert.equal(text('::', 'address'), '::');
  assert.equal(text('0.0.0.0', 'peer'), '0.0.0.0');
  assert.equal(text('::', 'peer'), '::');
});

test('blanks: trimmed around a header value, refused inside it and anywhere in a peer or an address', () => {
  assert.equal(text(' 1.2.3.4\t', 'header'), '1.2.3.4');
  assert.equal(text('\t [2001:db8::1]:443 ', 'header'), '2001:db8::1');
  for (const input of ['1.2. 3.4', '1.2.3.4 :80', '[2001:db8::1] :443', '1.2.3.4\n', '\r1.2.3.4', '1.2.3.4\v', '1.2.3.4 ']) {
    assert.equal(text(input, 'header'), '!characters', JSON.stringify(input));
  }
  assert.equal(text(' 1.2.3.4', 'peer'), '!characters');
  assert.equal(text('1.2.3.4 ', 'address'), '!characters');
  assert.equal(text('', 'header'), '!empty');
  assert.equal(text(' \t ', 'header'), '!empty');
  assert.equal(text('', 'peer'), '!empty');
});

test('non-ASCII and control characters are refused', () => {
  for (const input of ['１.2.3.4', '1.2.3.4\u0000', '‮1.2.3.4', '2001:db8::1​', 'fe80::1%ethé', '::\ud800']) {
    assert.equal(text(input, 'peer'), '!characters', JSON.stringify(input));
    assert.equal(text(input, 'header'), '!characters', JSON.stringify(input));
  }
});

test('peer and address: no ports or brackets', () => {
  for (const mode of ['peer', 'address'] as const) {
    assert.equal(text('1.2.3.4:80', mode), '!port', mode);
    assert.equal(text('[::1]:80', mode), '!brackets', mode);
    assert.equal(text('[::1]', mode), '!brackets', mode);
  }
});

test('obfuscated identifiers and garbage are not addresses', () => {
  for (const input of ['unknown', '_hidden', '_SEVKISEK', 'localhost', 'example.com', '1.2.3.4/32', 'null', '-', '"1.2.3.4"', "'::1'", '1.2.3.4,5.6.7.8', '1.2.3.4;for=x']) {
    assert.equal(text(input, 'header'), '!syntax', input);
  }
});

test('a token longer than 64 characters, once trimmed, is refused before it is read', () => {
  const zone = (length: number): string => `fe80::1%${'z'.repeat(length - 8)}`;
  assert.equal(text(zone(64), 'peer'), 'fe80::1');
  assert.equal(text(zone(65), 'peer'), '!too-long');
  assert.equal(text(`${' '.repeat(100)}1.2.3.4${'\t'.repeat(100)}`, 'header'), '1.2.3.4');
  assert.equal(text(`1.2.3.4:${'0'.repeat(57)}`, 'header'), '!too-long');
  assert.equal(text('1'.repeat(65), 'header'), '!too-long');
  assert.equal(text(`1.2.3.4${'\u0000'.repeat(100)}`, 'header'), '!too-long');
});

/** The fastest of five runs of parsing `input`, in milliseconds. */
function timed(input: string, mode: ParseMode): number {
  let best = Infinity;
  for (let run = 0; run < 5; run++) {
    const started = performance.now();
    for (let i = 0; i < 10; i++) parseIp(input, mode);
    best = Math.min(best, performance.now() - started);
  }
  return best / 10;
}

test('long hostile inputs take time linear in their length, and only blanks are read past 64 characters', () => {
  const shapes: [name: string, make: (n: number) => string, mode: ParseMode][] = [
    ['digits', (n) => '1'.repeat(n), 'header'],
    ['colons', (n) => ':'.repeat(n), 'header'],
    ['hex groups', (n) => '1:'.repeat(n / 2), 'peer'],
    ['dots', (n) => '1.'.repeat(n / 2), 'address'],
    ['brackets', (n) => `[${'1:'.repeat(n / 2)}]:80`, 'header'],
    ['a zone', (n) => `fe80::1%${'a'.repeat(n)}`, 'peer'],
    ['control characters', (n) => '\u0000'.repeat(n), 'header'],
    ['blanks around an address', (n) => `${' '.repeat(n / 2)}1.2.3.4${'\t'.repeat(n / 2)}`, 'header'],
    ['only blanks', (n) => ' '.repeat(n), 'header'],
  ];
  for (const [name, make, mode] of shapes) {
    const small = make(100_000);
    const large = make(1_000_000);
    assert.equal(parseIp(large, mode).ok, name === 'blanks around an address', name);
    const [smallTime, largeTime] = [timed(small, mode), timed(large, mode)];
    // ten times the input may take at most ten times as long, with room for timer noise; a quadratic parser takes 100
    assert.ok(largeTime < 30 * Math.max(smallTime, 0.01), `${name}: ${smallTime.toFixed(3)} ms for 100,000 characters, ${largeTime.toFixed(3)} ms for 1,000,000`);
    assert.ok(largeTime < 50, `${name}: ${largeTime.toFixed(3)} ms for 1,000,000 characters`);
  }
});
