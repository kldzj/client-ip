// The address classes: whether an address is globally reachable or reserved, and the four named classes that the
// private address policy and the named sets use. It reads the dated table in src/data/iana.ts and classifies an address
// in its canonical form, so ::ffff:10.0.0.1 is 10.0.0.1.
//
// An address is global when the most specific block that holds it is globally reachable, or no block holds it. Any
// other address is reserved. Multicast, documentation and benchmarking ranges are reserved but in no named class, so a
// test address such as 198.51.100.7 stays usable. Each family's blocks compile at load into sorted intervals, each
// with the most specific block that covers it, which a lookup binary-searches.

import { IANA_DATE, type IanaBlock, type IanaKind, IPV4_BLOCKS, IPV6_BLOCKS } from './data/iana.js';
import { maskWords, type ParsedIp, parseIp, wordMask, type Words } from './ip.js';

export type AddressClass = 'private' | 'loopback' | 'link-local' | 'cgnat';

export interface Classification {
  /** True for every address that isn't globally reachable, the named classes included. */
  readonly reserved: boolean;
  /** The named class, if the address is in one. */
  readonly class: AddressClass | undefined;
  /** The most specific block that holds the address, as a CIDR ('198.51.100.0/24'), if there is one. */
  readonly block: string | undefined;
  /** IANA's name for that block ('Documentation (TEST-NET-2)'). */
  readonly name: string | undefined;
}

/** The day the table's registries were fetched, for describe(). */
export const ADDRESS_CLASSES_DATE: string = IANA_DATE;

/** An address in no block: global. */
const NO_BLOCK: Classification = Object.freeze({ reserved: false, class: undefined, block: undefined, name: undefined });

interface Compiled {
  /** The first address of each interval, four words each, in ascending order. */
  readonly starts: Uint32Array;
  /** What each interval is. */
  readonly results: readonly Classification[];
}

interface Block {
  readonly first: Words;
  readonly last: Words;
  readonly prefix: number;
  readonly result: Classification;
}

/** -1, 0 or 1 as a is below, equal to or above b. */
function compare(a: Words, b: Words): number {
  for (let i = 0; i < 4; i++) {
    if (a[i]! !== b[i]!) return a[i]! < b[i]! ? -1 : 1;
  }
  return 0;
}

function contains(block: Block, address: Words): boolean {
  return compare(block.first, address) <= 0 && compare(address, block.last) <= 0;
}

/** The address after `words`, or undefined after the last one. */
function next(words: Words): Words | undefined {
  const out = [...words] as [number, number, number, number];
  for (let i = 3; i >= 0; i--) {
    out[i] = (out[i]! + 1) >>> 0;
    if (out[i] !== 0) return out;
  }
  return undefined;
}

function compile(blocks: readonly IanaBlock[], version: 4 | 6): Compiled {
  const parsed: Block[] = blocks.map(([cidr, name, kind]) => {
    const slash = cidr.indexOf('/');
    const address = parseIp(cidr.slice(0, slash), 'address');
    if (!address.ok || address.version !== version) throw new Error(`The address-class table holds a bad block, ${cidr}`);
    const prefix = Number(cidr.slice(slash + 1)) + (version === 4 ? 96 : 0);
    const first = maskWords(address.words, prefix);
    const last: Words = [0, 1, 2, 3].map((i) => (first[i]! | ~wordMask(prefix, i)) >>> 0) as [number, number, number, number];
    const result = Object.freeze({ reserved: kind !== 'global', class: named(kind), block: cidr, name });
    return { first, last, prefix, result };
  });
  // every place where the most specific block can change: a block's first address and the one after its last
  const points: Words[] = [];
  for (const block of parsed) {
    points.push(block.first);
    const after = next(block.last);
    if (after !== undefined) points.push(after);
  }
  points.sort(compare);
  const starts: number[] = [];
  const results: Classification[] = [];
  for (const point of points) {
    let best: Block | undefined;
    for (const block of parsed) if (contains(block, point) && (best === undefined || block.prefix > best.prefix)) best = block;
    const result = best?.result ?? NO_BLOCK;
    // the same block as the interval before (a repeated point gives the same one): that interval goes on
    if (results.length > 0 && results[results.length - 1] === result) continue;
    starts.push(...point);
    results.push(result);
  }
  return { starts: Uint32Array.from(starts), results };
}

function named(kind: IanaKind): AddressClass | undefined {
  return kind === 'global' || kind === 'reserved' ? undefined : kind;
}

const IPV4 = compile(IPV4_BLOCKS, 4);
const IPV6 = compile(IPV6_BLOCKS, 6);

/** The CIDRs of each named class, from the table, for the named sets ('private', 'loopback', 'link-local', 'cgnat'). */
export const CLASS_CIDRS: Readonly<Record<AddressClass, readonly string[]>> = Object.freeze({
  private: cidrsOf('private'),
  loopback: cidrsOf('loopback'),
  'link-local': cidrsOf('link-local'),
  cgnat: cidrsOf('cgnat'),
});

function cidrsOf(kind: AddressClass): readonly string[] {
  return Object.freeze([...IPV4_BLOCKS, ...IPV6_BLOCKS].filter((block) => block[2] === kind).map((block) => block[0]));
}

/** Whether interval `i` of `table` starts after `words`. */
function startsAfter(table: Compiled, i: number, words: Words): boolean {
  const s = table.starts;
  const at = i * 4;
  for (let w = 0; w < 4; w++) {
    if (s[at + w] !== words[w]) return s[at + w]! > words[w]!;
  }
  return false;
}

/** The class of a parsed address. Returns one shared, frozen object per block, so it allocates nothing. */
export function classify(ip: ParsedIp): Classification {
  const table = ip.version === 4 ? IPV4 : IPV6;
  // the last interval that starts at or before the address
  let low = 0;
  let high = table.results.length;
  while (low < high) {
    const middle = (low + high) >>> 1;
    if (startsAfter(table, middle, ip.words)) high = middle;
    else low = middle + 1;
  }
  return low === 0 ? NO_BLOCK : table.results[low - 1]!;
}
