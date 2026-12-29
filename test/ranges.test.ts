import assert from 'node:assert/strict';
import { BlockList, isIP } from 'node:net';
import { test } from 'node:test';
import { CLASS_CIDRS } from '../src/address-classes';
import { CLOUDFLARE_DATE, CLOUDFLARE_IPV4, CLOUDFLARE_IPV6 } from '../src/data/cloudflare';
import { ClientIpConfigError } from '../src/errors';
import { ipRanges, isEnvRanges, isIpRanges } from '../src/ranges';

test('a CIDR holds the addresses of its network and no others', () => {
  const ranges = ipRanges('10.0.0.0/8');
  assert.equal(ranges.has('10.0.0.0'), true);
  assert.equal(ranges.has('10.1.2.3'), true);
  assert.equal(ranges.has('10.255.255.255'), true);
  assert.equal(ranges.has('9.255.255.255'), false);
  assert.equal(ranges.has('11.0.0.0'), false);
});

test('IPv6 CIDRs and single addresses match as prefixes of 128 bits', () => {
  const ranges = ipRanges('2001:db8::/32', '2a06:98c0::/29', '::1', 'fe80::1');
  assert.equal(ranges.has('2001:db8::'), true);
  assert.equal(ranges.has('2001:DB8:ffff:ffff:ffff:ffff:ffff:ffff'), true);
  assert.equal(ranges.has('2001:db9::'), false);
  assert.equal(ranges.has('2001:db7:ffff:ffff:ffff:ffff:ffff:ffff'), false);
  // the Cloudflare Worker address, inside 2a06:98c0::/29
  assert.equal(ranges.has('2a06:98c0:3600::103'), true);
  assert.equal(ranges.has('2a06:98c8::'), false);
  assert.equal(ranges.has('::1'), true);
  assert.equal(ranges.has('::2'), false);
  assert.equal(ranges.has('fe80::1'), true);
  assert.equal(ranges.has('fe80::2'), false);
});

test('IPv4-mapped IPv6 is IPv4, on either side', () => {
  for (const ranges of [ipRanges('10.0.0.0/8'), ipRanges('::ffff:10.0.0.0/104'), ipRanges('::FFFF:a00:0/104')]) {
    assert.equal(ranges.has('10.1.2.3'), true);
    assert.equal(ranges.has('::ffff:10.1.2.3'), true);
    assert.equal(ranges.has('::ffff:a01:203'), true);
    assert.equal(ranges.has('11.0.0.0'), false);
    assert.equal(ranges.has('::ffff:11.0.0.0'), false);
    // IPv4-compatible and NAT64 addresses are IPv6, not the IPv4 address they hold
    assert.equal(ranges.has('::10.1.2.3'), false);
    assert.equal(ranges.has('64:ff9b::10.1.2.3'), false);
  }
  // an IPv6 prefix that holds the IPv4-mapped space holds every IPv4 address, as BlockList has it too
  assert.equal(ipRanges('::/80').has('198.51.100.7'), true);
  assert.equal(ipRanges('::ffff:0:0/96').has('198.51.100.7'), true);
  assert.equal(ipRanges('::/96').has('198.51.100.7'), false);
});

test('has() is false for anything but an address, and drops a zone as it does for a socket peer', () => {
  const ranges = ipRanges('0.0.0.0/0', '::/0');
  assert.equal(ranges.has('fe80::1%eth0'), true);
  for (const input of ['', ' 1.2.3.4', '1.2.3.4 ', '1.2.3.4:80', '[::1]', '[::1]:443', '010.1.1.1', '127.1', '1.2.3.4/32', 'unknown', 'a'.repeat(100_000)]) {
    assert.equal(ranges.has(input), false, input);
  }
  for (const input of [undefined, null, 42, {}, ['1.2.3.4'], { toString: () => '1.2.3.4' }]) assert.equal(ranges.has(input as unknown as string), false, String(input));
  assert.equal(ipRanges('fe80::/10').has('fe80::1%25eth0'), true);
});

/** The issues of the ClientIpConfigError that `make` throws, as [where, message] pairs. */
function issuesOf(make: () => unknown, subject = 'ipRanges()'): [string, string][] {
  try {
    make();
  } catch (error) {
    assert.ok(error instanceof ClientIpConfigError, String(error));
    assert.ok(error.message.includes(` in ${subject}:`), error.message);
    return error.issues.map((issue) => [issue.where, issue.message]);
  }
  assert.fail('no ClientIpConfigError');
}

test('host bits set are an error that names the network and the one address', () => {
  assert.deepEqual(issuesOf(() => ipRanges('10.0.0.1/8')), [
    ['entry 1', "'10.0.0.1/8' has host bits set. Write 10.0.0.0/8 for the network, or 10.0.0.1 for the one address."],
  ]);
  assert.deepEqual(issuesOf(() => ipRanges('2001:DB8::1/32')), [
    ['entry 1', "'2001:DB8::1/32' has host bits set. Write 2001:db8::/32 for the network, or 2001:db8::1 for the one address."],
  ]);
  assert.deepEqual(issuesOf(() => ipRanges('::ffff:10.0.0.1/104')), [
    ['entry 1', "'::ffff:10.0.0.1/104' has host bits set. Write 10.0.0.0/8 for the network, or 10.0.0.1 for the one address."],
  ]);
  // a prefix shorter than the IPv4-mapped space, on a mapped address: its ffff is host bits
  assert.deepEqual(issuesOf(() => ipRanges('::ffff:10.0.0.0/80')), [
    ['entry 1', "'::ffff:10.0.0.0/80' has host bits set. Write ::/80 for the network, or 10.0.0.0 for the one address."],
  ]);
});

test('zones, leading zeros, short and hex IPv4 forms, ports and brackets are errors', () => {
  assert.deepEqual(issuesOf(() => ipRanges('fe80::1%eth0', 'fe80::%eth0/10', '010.0.0.0/8', '10.0.0.01', '127.1', '0x7f.0.0.1', '2130706433', '1.2.3.4:80', '[2001:db8::]/32', '[::1]')), [
    ['entry 1', "'fe80::1%eth0' has a zone id, which means nothing off the host that wrote it. Leave it out."],
    ['entry 2', "'fe80::%eth0/10' has a zone id, which means nothing off the host that wrote it. Leave it out."],
    ['entry 3', "'010.0.0.0/8' has an octet with a leading zero, which some parsers read as octal. Write each octet without one."],
    ['entry 4', "'10.0.0.01' has an octet with a leading zero, which some parsers read as octal. Write each octet without one."],
    ['entry 5', "'127.1' isn't a dotted quad of four decimal octets. Parsers disagree on short, hex and numeric IPv4 forms."],
    ['entry 6', "'0x7f.0.0.1' isn't a dotted quad of four decimal octets. Parsers disagree on short, hex and numeric IPv4 forms."],
    ['entry 7', "'2130706433' isn't a dotted quad of four decimal octets. Parsers disagree on short, hex and numeric IPv4 forms."],
    ['entry 8', "'1.2.3.4:80' has a port. A range holds addresses only: leave it out."],
    ['entry 9', "'[2001:db8::]/32' has brackets. Write the address without them."],
    ['entry 10', "'[::1]' has brackets. Write the address without them."],
  ]);
});

test('prefix lengths are whole numbers within the family, without leading zeros', () => {
  assert.deepEqual(issuesOf(() => ipRanges('10.0.0.0/33', '::/129', '10.0.0.0/08', '10.0.0.0/', '10.0.0.0/x', '10.0.0.0/8/8', '10.0.0.0/-1', '10.0.0.0/ 8', '::ffff:10.0.0.0/1000')), [
    ['entry 1', "'10.0.0.0/33' has a prefix length over 32, the most an IPv4 address has."],
    ['entry 2', "'::/129' has a prefix length over 128, the most an IPv6 address has."],
    ['entry 3', "'10.0.0.0/08' has a prefix length with a leading zero. Write it without one."],
    ['entry 4', "'10.0.0.0/' has no prefix length after its slash."],
    ['entry 5', "'10.0.0.0/x' has a prefix length that isn't a whole number."],
    ['entry 6', "'10.0.0.0/8/8' has more than one slash."],
    ['entry 7', "'10.0.0.0/-1' has a prefix length that isn't a whole number."],
    ['entry 8', "'10.0.0.0/ 8' has a blank inside it."],
    ['entry 9', "'::ffff:10.0.0.0/1000' has a prefix length over 128, the most an IPv6 address has."],
  ]);
  assert.deepEqual(issuesOf(() => ipRanges('/8', '/')), [
    ['entry 1', "'/8' has no address before its slash."],
    ['entry 2', "'/' has no address before its slash."],
  ]);
  // the edges themselves are fine
  assert.deepEqual(ipRanges('0.0.0.0/0', '1.2.3.4/32', '::/0', '::1/128', '::ffff:0:0/96').cidrs, ['0.0.0.0/0', '1.2.3.4/32', '::/0', '::1/128']);
});

test('an empty entry is an error, so a trailing or doubled comma never means "nothing"', () => {
  const empty = 'is empty. A trailing or doubled comma is an error, not "nothing": remove it.';
  assert.deepEqual(issuesOf(() => ipRanges('10.0.0.0/8,')), [['entry 2', empty]]);
  assert.deepEqual(issuesOf(() => ipRanges('10.0.0.0/8,,192.168.0.0/16')), [['entry 2', empty]]);
  assert.deepEqual(issuesOf(() => ipRanges('')), [['entry 1', empty]]);
  assert.deepEqual(issuesOf(() => ipRanges(' \t ')), [['entry 1', empty]]);
  assert.deepEqual(issuesOf(() => ipRanges([',10.0.0.0/8'])), [['entry 1', empty]]);
});

test('other junk is an error that quotes it safely, and names sets that look alike', () => {
  assert.deepEqual(issuesOf(() => ipRanges('unknown', 'Cloudflare', 'cloudfare', 'PRIVATE', 'link_local', 'a\u0000b', '1.2.3.4 5', `x${'y'.repeat(100)}`, '10.0.0.0/8 #office')), [
    ['entry 1', "'unknown' isn't an address, a CIDR or a set ('cloudflare', 'private', 'loopback', 'link-local', 'cgnat')."],
    ['entry 2', "'Cloudflare' isn't an address, a CIDR or a set. Did you mean 'cloudflare'?"],
    ['entry 3', "'cloudfare' isn't an address, a CIDR or a set. Did you mean 'cloudflare'?"],
    ['entry 4', "'PRIVATE' isn't an address, a CIDR or a set. Did you mean 'private'?"],
    ['entry 5', "'link_local' isn't an address, a CIDR or a set. Did you mean 'link-local'?"],
    ['entry 6', "'a\\u0000b' has a character that isn't visible ASCII."],
    ['entry 7', "'1.2.3.4 5' has a blank inside it."],
    ['entry 8', `'x${'y'.repeat(63)}…' is longer than any address or CIDR.`],
    ['entry 9', "'10.0.0.0/8 #office' has a blank inside it."],
  ]);
});

test('every bad entry of every argument is in one error, numbered across them', () => {
  const issues = issuesOf(() => ipRanges('10.0.0.0/8, 10.0.0.1/8', ['192.168.0.0/16', 'nope'], 'fe80::1%lo'));
  assert.deepEqual(
    issues.map(([where]) => where),
    ['entry 2', 'entry 4', 'entry 5'],
  );
  assert.throws(() => ipRanges('10.0.0.1/8', 'nope'), /^ClientIpConfigError: 2 problems in ipRanges\(\):\n {2}entry 1 {2}'10\.0\.0\.1\/8' has host bits set/);
});

test('arguments that are neither strings, arrays of them nor IpRanges are errors', () => {
  assert.deepEqual(issuesOf(() => ipRanges(42 as never, null as never, undefined as never, [['10.0.0.0/8']] as never, {} as never, ['10.0.0.0/8', 7] as never)), [
    ['entry 1', 'is a number, not a string or an IpRanges.'],
    ['entry 2', 'is null, not a string or an IpRanges.'],
    ['entry 3', 'is undefined, not a string or an IpRanges.'],
    ['entry 4', 'is an array inside an array. Spread it, or join its entries.'],
    ['entry 5', 'is an object, not a string or an IpRanges.'],
    ['entry 7', 'is a number, not a string or an IpRanges.'],
  ]);
});

test('the named sets hold exactly their snapshot, as the address-class table and the Cloudflare list give it', () => {
  // the four classes, fixed by IANA's registries
  assert.deepEqual(ipRanges('private').cidrs, ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7']);
  assert.deepEqual(ipRanges('loopback').cidrs, ['127.0.0.0/8', '::1/128']);
  assert.deepEqual(ipRanges('link-local').cidrs, ['169.254.0.0/16', 'fe80::/10']);
  assert.deepEqual(ipRanges('cgnat').cidrs, ['100.64.0.0/10']);
  assert.deepEqual(ipRanges('private').cidrs, [...CLASS_CIDRS.private]);
  assert.equal(ipRanges('private').label, 'private');

  const cloudflare = ipRanges('cloudflare');
  assert.deepEqual(cloudflare.cidrs, [...CLOUDFLARE_IPV4, ...CLOUDFLARE_IPV6]);
  assert.equal(cloudflare.label, `Cloudflare (list of ${CLOUDFLARE_DATE})`);
  // Cloudflare's 104.16.0.0/13, and the address Workers on other zones arrive from
  assert.equal(cloudflare.has('104.16.0.1'), true);
  assert.equal(cloudflare.has('::ffff:104.16.0.1'), true);
  assert.equal(cloudflare.has('2a06:98c0:3600::103'), true);
  assert.equal(cloudflare.has('198.51.100.7'), false);
  assert.equal(cloudflare.has('10.0.0.1'), false);
});

test('the Cloudflare snapshot is dated, canonical, sorted and without overlaps', () => {
  assert.match(CLOUDFLARE_DATE, /^20\d\d-[01]\d-[0-3]\d$/);
  assert.ok(CLOUDFLARE_IPV4.length >= 8 && CLOUDFLARE_IPV6.length >= 4, 'a list this short is a bad fetch');
  for (const [list, family] of [
    [CLOUDFLARE_IPV4, 'ipv4'],
    [CLOUDFLARE_IPV6, 'ipv6'],
  ] as const) {
    // each entry is canonical, has no host bits (ipRanges() would throw) and is in its family
    assert.deepEqual(ipRanges(list).cidrs, list);
    for (const cidr of list) assert.equal(isIP(cidr.slice(0, cidr.indexOf('/'))), family === 'ipv4' ? 4 : 6, cidr);
    // sorted by address, none inside another
    const blockList = new BlockList();
    for (const cidr of list) {
      const [address, prefix] = cidr.split('/') as [string, string];
      assert.equal(blockList.check(address, family), false, `${cidr} overlaps an earlier range`);
      blockList.addSubnet(address, Number(prefix), family);
    }
    const sorted = [...list].sort((a, b) => compareAddresses(a, b));
    assert.deepEqual(list, sorted);
  }
});

/** Orders two CIDRs of one family by their first address, worked out with BigInt. */
function compareAddresses(a: string, b: string): number {
  const value = (cidr: string): bigint => {
    const address = cidr.slice(0, cidr.indexOf('/'));
    if (isIP(address) === 4) return address.split('.').reduce((n, octet) => (n << 8n) | BigInt(octet), 0n);
    const [left, right = ''] = address.split('::');
    const head = left === '' ? [] : left!.split(':');
    const tail = right === '' ? [] : right.split(':');
    const groups = address.includes('::') ? [...head, ...Array<string>(8 - head.length - tail.length).fill('0'), ...tail] : head;
    return groups.reduce((n, group) => (n << 16n) | BigInt(`0x${group}`), 0n);
  };
  const [x, y] = [value(a), value(b)];
  return x < y ? -1 : x > y ? 1 : 0;
}

test('cidrs are canonical and listed once, in the order given; the label names what was given', () => {
  const ranges = ipRanges('10.42.0.0/16');
  assert.equal(ranges.label, '10.42.0.0/16');
  assert.deepEqual(ranges.cidrs, ['10.42.0.0/16']);

  const mixed = ipRanges('::FFFF:a00:0/104, 2001:0DB8::/32 , 198.51.100.7', ['::ffff:198.51.100.7', '10.0.0.0/8']);
  assert.deepEqual(mixed.cidrs, ['10.0.0.0/8', '2001:db8::/32', '198.51.100.7/32']);
  assert.equal(mixed.label, '10.0.0.0/8, 2001:db8::/32, 198.51.100.7');
  assert.equal(ipRanges('::1').label, '::1');
  assert.deepEqual(ipRanges('::1').cidrs, ['::1/128']);

  // sets expand into their ranges; the label keeps the set's name
  const both = ipRanges('loopback, 10.0.0.0/8', 'private');
  assert.deepEqual(both.cidrs, ['127.0.0.0/8', '::1/128', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7']);
  assert.equal(both.label, 'loopback, 10.0.0.0/8, private');
  assert.equal(ipRanges('cloudflare', '203.0.113.0/24').label, `Cloudflare (list of ${CLOUDFLARE_DATE}), 203.0.113.0/24`);

  // a long list counts the rest
  assert.equal(ipRanges('10.0.0.1, 10.0.0.2, 10.0.0.3, 10.0.0.4').label, '10.0.0.1, 10.0.0.2, 10.0.0.3, 10.0.0.4');
  assert.equal(ipRanges('10.0.0.1, 10.0.0.2, 10.0.0.3, 10.0.0.4, 10.0.0.5, 10.0.0.6').label, '10.0.0.1, 10.0.0.2, 10.0.0.3 and 3 more');

  // nothing at all is allowed, and holds nothing
  const none = ipRanges([]);
  assert.deepEqual(none.cidrs, []);
  assert.equal(none.label, 'no addresses');
  assert.equal(none.has('10.0.0.1'), false);
});

test('an IpRanges is frozen, its has() works detached, and it nests in another', () => {
  const office = ipRanges('198.51.100.0/24');
  assert.ok(Object.isFrozen(office));
  assert.ok(Object.isFrozen(office.cidrs));
  assert.throws(() => (office.cidrs as string[]).push('10.0.0.0/8'), TypeError);
  assert.deepEqual(Object.keys(office), ['has', 'label', 'cidrs']);
  const { has } = office;
  assert.deepEqual(['198.51.100.9', '203.0.113.9'].filter(has), ['198.51.100.9']);

  const nested = ipRanges(office, ['loopback', office], '198.51.100.0/24');
  assert.deepEqual(nested.cidrs, ['198.51.100.0/24', '127.0.0.0/8', '::1/128']);
  assert.equal(nested.label, '198.51.100.0/24, loopback');
  assert.equal(nested.has('127.0.0.1'), true);
  assert.equal(nested.has('198.51.100.200'), true);
  assert.equal(isIpRanges(nested), true);
  assert.equal(isIpRanges({ has: () => true, label: 'fake', cidrs: [] }), false);
  assert.equal(isEnvRanges(nested), false);
});

test("an IpRanges of another copy of the library nests by its cidrs, and a forged one's cidrs are checked", () => {
  const brand = Symbol.for('@kldzj/client-ip IpRanges');
  const other = { has: () => true, label: 'other copy', cidrs: ['10.0.0.0/8'], [brand]: true };
  const ranges = ipRanges(other);
  assert.equal(ranges.has('10.1.1.1'), true);
  assert.equal(ranges.has('11.1.1.1'), false);
  assert.equal(ranges.label, 'other copy');

  assert.deepEqual(issuesOf(() => ipRanges({ ...other, cidrs: ['10.0.0.1/8'] })), [
    ['entry 1', "is marked as an IpRanges, but holds '10.0.0.1/8'. Make it with ipRanges()."],
  ]);
  assert.deepEqual(issuesOf(() => ipRanges({ ...other, cidrs: 'everything' } as never)), [
    ['entry 1', "is marked as an IpRanges, but its cidrs aren't a list of strings. Make it with ipRanges()."],
  ]);
  const hostile = new Proxy(other, {
    get(target, key) {
      if (key === brand) return true;
      throw new Error(`trap ${String(key)}`);
    },
  });
  assert.equal(issuesOf(() => ipRanges(hostile)).length, 1);
});

test('a long list is collected and matched quickly', () => {
  const entries = Array.from({ length: 50_000 }, (_, i) => `10.${(i >> 8) & 0xff}.${i & 0xff}.0/24`);
  const started = performance.now();
  const ranges = ipRanges(entries.join(','), entries);
  assert.equal(ranges.cidrs.length, 50_000);
  assert.equal(ranges.has('10.195.79.200'), true);
  assert.equal(ranges.has('11.0.0.0'), false);
  assert.ok(performance.now() - started < 5_000, 'took longer than linear time allows');
});
