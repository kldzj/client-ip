#!/usr/bin/env node
// Fetches IANA's address registries and writes src/data/iana.ts, the dated address-class table. With --if-changed it
// writes only when a block changed, so a scheduled run makes no diff when only IANA's own dates moved.
//
// The table holds every block of the IPv4 and IPv6 Special-Purpose Address Registries except ::ffff:0:0/96, since a
// mapped address is classified as the IPv4 address it holds. It adds the multicast blocks those registries leave out,
// 224.0.0.0/4 (RFC 5771) and ff00::/8 (the IPv6 Address Space registry's "Multicast"), and every block outside 2000::/3
// that the IPv6 Address Space registry marks "Reserved by IETF".
//
// A block is 'global' when its Globally Reachable column is True, and reserved otherwise. The four named classes are
// fixed by CIDR below, and the script fails if a registry stops listing one or lists it as globally reachable, so that
// a human looks at the change.

import { readFileSync, writeFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const OUT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'src', 'data', 'iana.ts');
const BASE = 'https://www.iana.org/assignments';
const SOURCES = {
  ipv4Special: `${BASE}/iana-ipv4-special-registry/iana-ipv4-special-registry.xml`,
  ipv6Special: `${BASE}/iana-ipv6-special-registry/iana-ipv6-special-registry.xml`,
  ipv4Multicast: `${BASE}/multicast-addresses/multicast-addresses.xml`,
  ipv6Multicast: `${BASE}/ipv6-multicast-addresses/ipv6-multicast-addresses.xml`,
  ipv6Space: `${BASE}/ipv6-address-space/ipv6-address-space.xml`,
};

/** The four classes the library names, by the CIDRs that make them. */
const CLASSES = {
  '10.0.0.0/8': 'private',
  '172.16.0.0/12': 'private',
  '192.168.0.0/16': 'private',
  'fc00::/7': 'private',
  '127.0.0.0/8': 'loopback',
  '::1/128': 'loopback',
  '169.254.0.0/16': 'link-local',
  'fe80::/10': 'link-local',
  '100.64.0.0/10': 'cgnat',
};
const IPV4_MULTICAST = '224.0.0.0/4';
const IPV4_MAPPED = '::ffff:0:0/96';

function fail(message) {
  console.error(`iana.mjs: ${message}`);
  process.exit(1);
}

async function fetchText(url) {
  const response = await fetch(url, { signal: AbortSignal.timeout(60_000), headers: { 'user-agent': 'client-ip-snapshot' } });
  if (!response.ok) fail(`${url} answered ${response.status}`);
  return response.text();
}

/** The text of an XML fragment: tags dropped, entities decoded, whitespace collapsed. */
function textOf(fragment) {
  return fragment
    .replace(/<[^>]*>/g, ' ')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&apos;/g, "'")
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .trim();
}

/** The first `<tag>` of an XML fragment, as text, or undefined. */
function field(fragment, tag) {
  const match = new RegExp(`<${tag}(?:\\s[^>]*)?(?:/>|>([\\s\\S]*?)</${tag}>)`).exec(fragment);
  return match === null ? undefined : textOf(match[1] ?? '');
}

/** A registry document's title, last update and records (the inner XML of each <record>). */
function readRegistry(xml, url) {
  const title = field(xml, 'title');
  const updated = field(xml, 'updated');
  if (!title || !/^\d{4}-\d{2}-\d{2}$/.test(updated ?? '')) fail(`${url} has no title or update date`);
  const records = [...xml.matchAll(/<record\b[^>]*>([\s\S]*?)<\/record>/g)].map((match) => match[1]);
  if (records.length === 0) fail(`${url} has no records`);
  return { title, updated, url, records };
}

/** An address as BigInt, and its width in bits. */
function toBigInt(address) {
  const family = isIP(address);
  if (family === 4) return { value: address.split('.').reduce((n, octet) => (n << 8n) | BigInt(octet), 0n), bits: 32 };
  if (family === 6) {
    const hex = new URL(`http://[${address}]/`).hostname.slice(1, -1);
    const [left, right = ''] = hex.split('::');
    const head = left === '' ? [] : left.split(':');
    const tail = right === '' ? [] : right.split(':');
    const groups = hex.includes('::') ? [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail] : head;
    return { value: groups.reduce((n, group) => (n << 16n) | BigInt(`0x${group}`), 0n), bits: 128 };
  }
  return undefined;
}

/** A CIDR in canonical form (IPv6 lower case and compressed), checked to have no host bits; fails otherwise. */
function cidr(text, url) {
  const [address, length, extra] = text.split('/');
  const parsed = toBigInt(address ?? '');
  const prefix = Number(length);
  if (parsed === undefined || extra !== undefined || !/^\d{1,3}$/.test(length ?? '') || prefix > parsed.bits) fail(`${url}: ${JSON.stringify(text)} isn't a CIDR`);
  const hostBits = BigInt(parsed.bits - prefix);
  if (parsed.value & ((1n << hostBits) - 1n)) fail(`${url}: ${text} has host bits set`);
  const canonical = parsed.bits === 32 ? address : new URL(`http://[${address}]/`).hostname.slice(1, -1);
  return { cidr: `${canonical}/${prefix}`, start: parsed.value, prefix, bits: parsed.bits };
}

/** A registry's Globally Reachable value without its footnote: 'True', 'False', 'N/A' or ''. */
function reachable(record) {
  return (field(record, 'global') ?? '').replace(/\s*\[\d+\]$/, '').trim();
}

function specialBlocks(registry, bits) {
  const blocks = [];
  for (const record of registry.records) {
    const name = field(record, 'name');
    const addresses = field(record, 'address');
    if (!name || !addresses) fail(`${registry.url}: a record without a name or address`);
    const global = reachable(record);
    for (const text of addresses.split(',').map((part) => part.replace(/\[\d+\]/g, '').trim())) {
      const block = cidr(text, registry.url);
      if (block.bits !== bits) fail(`${registry.url}: ${text} is in the wrong registry`);
      if (block.cidr === IPV4_MAPPED) continue; // classified as the IPv4 address it holds
      const named = CLASSES[block.cidr];
      if (named && global === 'True') fail(`${registry.url}: ${block.cidr} (${named}) is now globally reachable`);
      blocks.push({ ...block, name, kind: named ?? (global === 'True' ? 'global' : 'reserved') });
    }
  }
  return blocks;
}

function ipv6SpaceBlocks(registry) {
  const blocks = [];
  let globalUnicast = false;
  let multicast = false;
  for (const record of registry.records) {
    const prefix = field(record, 'prefix');
    const description = field(record, 'description');
    if (!prefix || !description) fail(`${registry.url}: a record without a prefix or description`);
    const block = cidr(prefix, registry.url);
    if (block.cidr === '2000::/3') globalUnicast = description === 'Global Unicast';
    if (description === 'Reserved by IETF') blocks.push({ ...block, name: description, kind: 'reserved' });
    if (description === 'Multicast') {
      if (block.cidr !== 'ff00::/8') fail(`${registry.url}: multicast is ${block.cidr}, not ff00::/8`);
      multicast = true;
      blocks.push({ ...block, name: description, kind: 'reserved' });
    }
  }
  if (!globalUnicast || !multicast) fail(`${registry.url}: 2000::/3 Global Unicast or ff00::/8 Multicast is missing`);
  return blocks;
}

/** Checks that every address of a multicast registry is inside the multicast block. */
function checkMulticast(registry, inside) {
  let count = 0;
  for (const record of registry.records) {
    const addr = field(record, 'addr');
    if (!addr) continue;
    for (const end of addr.split('-')) {
      count++;
      if (!inside(end.trim())) fail(`${registry.url}: ${end} is outside the multicast block`);
    }
  }
  if (count < 100) fail(`${registry.url}: only ${count} addresses`);
}

function quote(text) {
  return `'${text.replace(/\\/g, '\\\\').replace(/'/g, "\\'")}'`;
}

function render(blocks) {
  return blocks.map((block) => `  [${quote(block.cidr)}, ${quote(block.name)}, ${quote(block.kind)}],`).join('\n');
}

const byAddress = (a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : a.prefix - b.prefix);

function checkUnique(blocks) {
  const seen = new Set();
  for (const block of blocks) {
    if (seen.has(block.cidr)) fail(`${block.cidr} is listed twice`);
    seen.add(block.cidr);
  }
}

const texts = Object.fromEntries(await Promise.all(Object.entries(SOURCES).map(async ([key, url]) => [key, await fetchText(url)])));
const registries = Object.fromEntries(Object.entries(texts).map(([key, xml]) => [key, readRegistry(xml, SOURCES[key])]));

checkMulticast(registries.ipv4Multicast, (address) => {
  const parsed = toBigInt(address);
  return parsed?.bits === 32 && parsed.value >> 28n === 0xen;
});
checkMulticast(registries.ipv6Multicast, (address) => /^ff/i.test(address));

const ipv4 = [...specialBlocks(registries.ipv4Special, 32), { ...cidr(IPV4_MULTICAST, 'RFC 5771'), name: 'Multicast', kind: 'reserved' }].sort(byAddress);
const ipv6 = [...specialBlocks(registries.ipv6Special, 128), ...ipv6SpaceBlocks(registries.ipv6Space)].sort(byAddress);
checkUnique(ipv4);
checkUnique(ipv6);
for (const [block, kind] of Object.entries(CLASSES)) {
  if (![...ipv4, ...ipv6].some((entry) => entry.cidr === block && entry.kind === kind)) fail(`the registries no longer list ${block} (${kind})`);
}

const body = `export const IPV4_BLOCKS: readonly IanaBlock[] = [
${render(ipv4)}
];

export const IPV6_BLOCKS: readonly IanaBlock[] = [
${render(ipv6)}
];
`;

if (process.argv.includes('--if-changed')) {
  let current = '';
  try {
    current = readFileSync(OUT, 'utf8');
  } catch {
    // no table yet
  }
  if (current.endsWith(body)) {
    console.log(`iana.mjs: no block changed; ${OUT} is left as it is`);
    process.exit(0);
  }
}

const date = new Date().toISOString().slice(0, 10);
const sources = Object.values(registries)
  .map((registry) => `  { title: ${quote(registry.title)}, updated: ${quote(registry.updated)}, url: ${quote(registry.url)} },`)
  .join('\n');

writeFileSync(
  OUT,
  `// Generated by scripts/snapshots/iana.mjs from IANA's registries. Don't edit it by hand: run the script again.
// src/address-classes.ts reads it; the script's header says what goes in and how each block's kind is decided.

/** The day the registries were fetched. */
export const IANA_DATE = ${quote(date)};

/** The registries the table was built from, each with the day IANA last updated it. */
export const IANA_SOURCES: readonly { readonly title: string; readonly updated: string; readonly url: string }[] = [
${sources}
];

/** 'global' when the block is globally reachable; anything else is reserved, the four named classes included. */
export type IanaKind = 'global' | 'reserved' | 'private' | 'loopback' | 'link-local' | 'cgnat';

/** A block: its CIDR (canonical), IANA's name for it, and its kind. */
export type IanaBlock = readonly [cidr: string, name: string, kind: IanaKind];

${body}`,
);
console.log(`iana.mjs: wrote ${OUT} (${ipv4.length} IPv4 and ${ipv6.length} IPv6 blocks, as of ${date})`);
