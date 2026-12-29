import assert from 'node:assert/strict';
import { BlockList } from 'node:net';
import { test } from 'node:test';
import { ipRanges } from '../src/ranges';
import { random, SEED } from './helpers/fuzz';

// ipRanges().has() against node:net's BlockList, which matches IPv4 and IPv4-mapped IPv6 against each other's rules the
// same way. The addresses are worked out here with BigInt, independently of src/ip.ts's numeric form.

const MAPPED = 0xffffn << 32n;
const ALL = (1n << 128n) - 1n;

function ipv4Text(value: bigint): string {
  return [24n, 16n, 8n, 0n].map((shift) => String((value >> shift) & 0xffn)).join('.');
}

/** All eight groups, in hex, without `::`: a form every parser reads alike. */
function ipv6Text(value: bigint): string {
  const groups: string[] = [];
  for (let shift = 112n; shift >= 0n; shift -= 16n) groups.push(((value >> shift) & 0xffffn).toString(16));
  return groups.join(':');
}

function isMapped(value: bigint): boolean {
  return value >> 32n === 0xffffn;
}

/** The text of a 128-bit address, and the family BlockList.check() takes it as. */
function probeText(value: bigint, dotted: boolean): [string, 'ipv4' | 'ipv6'] {
  if (isMapped(value)) return dotted ? [ipv4Text(value & 0xffffffffn), 'ipv4'] : [`::ffff:${ipv4Text(value & 0xffffffffn)}`, 'ipv6'];
  return [ipv6Text(value), 'ipv6'];
}

test('has() agrees with node:net BlockList on random ranges and the addresses around their edges', () => {
  const r = random(SEED);
  const bits = (n: number): bigint => {
    let value = 0n;
    for (let i = 0; i < n; i += 16) value = (value << 16n) | BigInt(r.int(0x10000));
    return value & ((1n << BigInt(n)) - 1n);
  };
  for (let round = 0; round < 300; round++) {
    const blockList = new BlockList();
    const entries: string[] = [];
    const edges: bigint[] = [];
    const count = 1 + r.int(12);
    for (let e = 0; e < count; e++) {
      const kind = r.int(3);
      let start: bigint;
      let prefix: number; // of 128
      if (kind === 0) {
        // IPv4, written dotted
        const length = r.int(33);
        const value = bits(32) & (((1n << BigInt(length)) - 1n) << BigInt(32 - length));
        start = MAPPED | value;
        prefix = 96 + length;
        entries.push(`${ipv4Text(value)}/${length}`);
        blockList.addSubnet(ipv4Text(value), length, 'ipv4');
      } else if (kind === 1) {
        // IPv4, written as IPv4-mapped IPv6
        const length = r.int(33);
        const value = bits(32) & (((1n << BigInt(length)) - 1n) << BigInt(32 - length));
        start = MAPPED | value;
        prefix = 96 + length;
        entries.push(`::ffff:${ipv4Text(value)}/${prefix}`);
        blockList.addSubnet(`::ffff:${ipv4Text(value)}`, prefix, 'ipv6');
      } else {
        // IPv6, often a short prefix, sometimes around the IPv4-mapped space
        const length = r.pick([0, 1, 3, 16, 29, 32, 48, 63, 64, 65, 80, 95, 96, 97, 112, 127, 128, r.int(129)]);
        const base = r.int(4) === 0 ? MAPPED | bits(32) : bits(128);
        const mask = length === 0 ? 0n : (ALL >> BigInt(128 - length)) << BigInt(128 - length);
        start = base & mask;
        prefix = length;
        entries.push(`${ipv6Text(start)}/${length}`);
        blockList.addSubnet(ipv6Text(start), length, 'ipv6');
      }
      const end = start | (ALL >> BigInt(prefix));
      edges.push(start, end, (start - 1n) & ALL, (end + 1n) & ALL);
    }
    const ranges = ipRanges(entries);
    const probes = [...edges, ...Array.from({ length: 20 }, () => (r.int(2) === 0 ? MAPPED | bits(32) : bits(128)))];
    for (const value of probes) {
      const [text, family] = probeText(value, r.int(2) === 0);
      // BlockList refuses nothing here; zero-address text is fine for both
      const expected = blockList.check(text, family);
      assert.equal(ranges.has(text), expected, `FUZZ_SEED=${SEED} round ${round}: ${text} in [${entries.join(', ')}]`);
    }
  }
});
