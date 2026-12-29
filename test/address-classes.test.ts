import assert from 'node:assert/strict';
import { BlockList } from 'node:net';
import { test } from 'node:test';
import { ADDRESS_CLASSES_DATE, CLASS_CIDRS, classify } from '../src/address-classes';
import { IPV4_BLOCKS, IPV6_BLOCKS, IANA_DATE, IANA_SOURCES } from '../src/data/iana';
import { parseIp } from '../src/ip';
import { random, SEED } from './helpers/fuzz';

// The address classes, from the dated IANA table. The expected classes follow IANA's
// registries; the fuzz test checks the compiled lookup against a brute-force search with node:net's BlockList.

/** `reserved` or `global`, then the named class if there is one, e.g. 'reserved private'. */
function kind(address: string): string {
  const parsed = parseIp(address, 'address');
  assert.ok(parsed.ok, address);
  const found = classify(parsed);
  return [found.reserved ? 'reserved' : 'global', found.class].filter(Boolean).join(' ');
}

test('the four named classes: private, loopback, link-local and CGNAT', () => {
  const expected: [string, string][] = [
    ['10.0.0.0', 'reserved private'],
    ['10.255.255.255', 'reserved private'],
    ['172.16.0.1', 'reserved private'],
    ['172.31.255.255', 'reserved private'],
    ['192.168.1.1', 'reserved private'],
    ['fc00::1', 'reserved private'],
    ['fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', 'reserved private'],
    ['127.0.0.1', 'reserved loopback'],
    ['127.255.255.254', 'reserved loopback'],
    ['::1', 'reserved loopback'],
    ['169.254.169.254', 'reserved link-local'],
    ['fe80::1', 'reserved link-local'],
    ['febf:ffff::1', 'reserved link-local'],
    ['100.64.0.1', 'reserved cgnat'],
    ['100.127.255.255', 'reserved cgnat'],
  ];
  for (const [address, classes] of expected) assert.equal(kind(address), classes, address);
});

test('an address is classified in its canonical form: IPv4-mapped IPv6 as IPv4', () => {
  assert.equal(kind('::ffff:10.0.0.1'), 'reserved private');
  assert.equal(kind('::ffff:127.0.0.1'), 'reserved loopback');
  assert.equal(kind('::ffff:8.8.8.8'), 'global');
  // IPv4-compatible is IPv6, in the IETF-reserved ::/8
  assert.equal(kind('::10.0.0.1'), 'reserved');
  assert.equal(kind('::127.0.0.1'), 'reserved');
});

test('global: globally reachable blocks and addresses in no block', () => {
  for (const address of ['8.8.8.8', '1.1.1.1', '172.15.255.255', '172.32.0.0', '100.63.255.255', '100.128.0.0', '11.0.0.0', '223.255.255.255', '2606:4700::6810:84e5', '2a00:1450:4001::1', '3000::1', '2001:200::1']) {
    assert.equal(kind(address), 'global', address);
  }
  // NAT64's well-known prefix is globally reachable, its local-use prefix isn't
  assert.equal(kind('64:ff9b::1.2.3.4'), 'global');
  assert.equal(kind('64:ff9b:1::1'), 'reserved');
});

test('reserved: documentation, multicast, broadcast, unallocated and other special blocks', () => {
  for (const address of ['198.51.100.7', '192.0.2.1', '203.0.113.5', '2001:db8::1', '3fff::1', '224.0.0.1', '239.255.255.255', 'ff02::1', 'ff0e::1', '240.0.0.1', '255.255.255.255', '0.0.0.0', '0.1.2.3', '::', '198.18.0.1', '192.88.99.1', '2002::1', '2001::1', '4000::1', 'fec0::1', 'fe00::1', '100::1', '1000::1', 'e000::1']) {
    assert.equal(kind(address), 'reserved', address);
  }
});

test('the most specific block decides', () => {
  // 192.0.0.0/24 is reserved, 192.0.0.9/32 and 192.0.0.10/32 inside it are globally reachable
  assert.equal(kind('192.0.0.8'), 'reserved');
  assert.equal(kind('192.0.0.9'), 'global');
  assert.equal(kind('192.0.0.10'), 'global');
  assert.equal(kind('192.0.0.11'), 'reserved');
  assert.equal(kind('192.0.0.255'), 'reserved');
  // 2001::/23 is reserved, with globally reachable blocks inside
  assert.equal(kind('2001:1::1'), 'global');
  assert.equal(kind('2001:1::4'), 'reserved');
  assert.equal(kind('2001:3::1'), 'global');
  assert.equal(kind('2001:1ff:ffff::1'), 'reserved');
  // ::1 and :: are inside ::/8
  const loopback = parseIp('::1', 'address');
  assert.ok(loopback.ok);
  assert.deepEqual({ ...classify(loopback) }, { reserved: true, class: 'loopback', block: '::1/128', name: 'Loopback Address' });
  const doc = parseIp('198.51.100.7', 'address');
  assert.ok(doc.ok);
  assert.deepEqual({ ...classify(doc) }, { reserved: true, class: undefined, block: '198.51.100.0/24', name: 'Documentation (TEST-NET-2)' });
  const plain = parseIp('8.8.8.8', 'address');
  assert.ok(plain.ok);
  assert.deepEqual({ ...classify(plain) }, { reserved: false, class: undefined, block: undefined, name: undefined });
});

test('the named classes contain exactly the expected CIDRs', () => {
  assert.deepEqual(CLASS_CIDRS, {
    private: ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', 'fc00::/7'],
    loopback: ['127.0.0.0/8', '::1/128'],
    'link-local': ['169.254.0.0/16', 'fe80::/10'],
    cgnat: ['100.64.0.0/10'],
  });
  assert.ok(Object.isFrozen(CLASS_CIDRS) && Object.values(CLASS_CIDRS).every(Object.isFrozen));
});

test('the table is dated, sourced, and holds canonical CIDRs without host bits', () => {
  assert.match(IANA_DATE, /^\d{4}-\d{2}-\d{2}$/);
  assert.equal(ADDRESS_CLASSES_DATE, IANA_DATE);
  assert.equal(IANA_SOURCES.length, 5);
  for (const [cidr, name] of [...IPV4_BLOCKS, ...IPV6_BLOCKS]) {
    const [address, length] = cidr.split('/') as [string, string];
    const parsed = parseIp(address, 'address');
    assert.ok(parsed.ok && parsed.text === address, `${cidr} is canonical`);
    assert.ok(name.length > 0, cidr);
    const list = new BlockList();
    list.addSubnet(address, Number(length), parsed.version === 4 ? 'ipv4' : 'ipv6');
    assert.ok(list.check(address, parsed.version === 4 ? 'ipv4' : 'ipv6'), cidr);
  }
  // the IPv4-mapped block would swallow every IPv4 address; mapped addresses are classified as IPv4 instead
  assert.ok(!IPV6_BLOCKS.some(([cidr]) => cidr === '::ffff:0:0/96'));
  assert.ok(IPV4_BLOCKS.some(([cidr]) => cidr === '224.0.0.0/4'));
  assert.ok(IPV6_BLOCKS.some(([cidr]) => cidr === 'ff00::/8'));
});

test(`fuzz (FUZZ_SEED=${SEED}): the lookup finds the most specific block, as a brute-force search does`, () => {
  const r = random(SEED + 3);
  /** Each block as a BlockList, most specific first. */
  const lists = [...IPV4_BLOCKS.map((b) => [b, 'ipv4'] as const), ...IPV6_BLOCKS.map((b) => [b, 'ipv6'] as const)]
    .map(([[cidr, , blockKind], family]) => {
      const [address, length] = cidr.split('/') as [string, string];
      const list = new BlockList();
      list.addSubnet(address, Number(length), family);
      return { cidr, family, kind: blockKind, bits: Number(length) + (family === 'ipv4' ? 96 : 0), list };
    })
    .sort((a, b) => b.bits - a.bits);
  const hex = (n: number) => n.toString(16);
  for (let i = 0; i < 20000; i++) {
    // near a block's edges, or anywhere
    const [cidr] = r.pick([...IPV4_BLOCKS, ...IPV6_BLOCKS]);
    const base = parseIp(cidr.split('/')[0]!, 'address');
    assert.ok(base.ok);
    const words = [...base.words];
    const at = r.int(4);
    words[at] = (words[at]! + r.pick([0, 1, -1, 0x100, -0x100, r.int(0x10000)])) >>> 0;
    if (r.int(4) === 0) for (let w = 0; w < 4; w++) words[w] = r.int(2 ** 32) >>> 0;
    const text = words.flatMap((w) => [hex(w >>> 16), hex(w & 0xffff)]).join(':');
    const parsed = parseIp(text, 'address');
    assert.ok(parsed.ok, text);
    const family = parsed.version === 4 ? 'ipv4' : 'ipv6';
    // a mapped address is matched against the IPv4 blocks only, as the table says
    const match = lists.find((entry) => entry.family === family && entry.list.check(parsed.text, family));
    const found = classify(parsed);
    assert.equal(found.block, match?.cidr, `FUZZ_SEED=${SEED}, case ${i}: ${parsed.text}`);
    const expected = match === undefined || match.kind === 'global' ? undefined : match.kind;
    assert.equal(found.reserved, expected !== undefined, `FUZZ_SEED=${SEED}, case ${i}: ${parsed.text}`);
  }
});
