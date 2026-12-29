#!/usr/bin/env node
// Fetches Cloudflare's IP list from its API, which needs no account, and writes src/data/cloudflare.ts. With
// --if-changed it writes only when a range changed.
//
// Each range is checked and written canonical and sorted, so a diff of the file shows exactly what Cloudflare added
// and removed. The script fails without writing when the answer isn't a successful list, a range is malformed or
// listed twice, or a family has fewer ranges than a sanity floor, since a list that suddenly shrinks needs a human
// before it ships.

import { readFileSync, writeFileSync } from 'node:fs';
import { isIP } from 'node:net';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const OUT = join(dirname(fileURLToPath(import.meta.url)), '..', '..', 'src', 'data', 'cloudflare.ts');
const URL_IPS = 'https://api.cloudflare.com/client/v4/ips';
/** Fewer ranges than this in a family means the answer is wrong. Cloudflare listed 15 and 7 in 2026. */
const FLOOR = { 4: 8, 6: 4 };

function fail(message) {
  console.error(`cloudflare.mjs: ${message}`);
  process.exit(1);
}

/** An address as BigInt, and its width in bits; undefined if it isn't one. */
function toBigInt(address) {
  const family = isIP(address);
  if (family === 4) return { value: address.split('.').reduce((n, octet) => (n << 8n) | BigInt(octet), 0n), bits: 32 };
  if (family === 6 && !address.includes('%') && !address.includes('.')) {
    const [left, right = ''] = address.toLowerCase().split('::');
    const head = left === '' ? [] : left.split(':');
    const tail = right === '' ? [] : right.split(':');
    const groups = address.includes('::') ? [...head, ...Array(8 - head.length - tail.length).fill('0'), ...tail] : head;
    return { value: groups.reduce((n, group) => (n << 16n) | BigInt(`0x${group}`), 0n), bits: 128 };
  }
  return undefined;
}

/** A CIDR in canonical form, with its start and family; fails on anything else, host bits set included. */
function cidr(text) {
  if (typeof text !== 'string') fail(`a range is ${JSON.stringify(text)}, not a string`);
  const [address, length, extra] = text.split('/');
  const parsed = toBigInt(address ?? '');
  if (parsed === undefined || extra !== undefined || !/^(0|[1-9]\d{0,2})$/.test(length ?? '') || Number(length) > parsed.bits) {
    fail(`${JSON.stringify(text)} isn't a CIDR`);
  }
  const prefix = Number(length);
  if (parsed.value & ((1n << BigInt(parsed.bits - prefix)) - 1n)) fail(`${text} has host bits set`);
  // the WHATWG URL parser writes IPv6 as RFC 5952 does
  const canonical = parsed.bits === 32 ? address : new URL(`http://[${address}]/`).hostname.slice(1, -1);
  return { cidr: `${canonical}/${prefix}`, start: parsed.value, prefix, bits: parsed.bits };
}

const byAddress = (a, b) => (a.start < b.start ? -1 : a.start > b.start ? 1 : a.prefix - b.prefix);

function family(list, bits, name) {
  if (!Array.isArray(list)) fail(`the answer has no ${name} list`);
  const blocks = list.map(cidr).sort(byAddress);
  const seen = new Set();
  for (const block of blocks) {
    if (block.bits !== bits) fail(`${block.cidr} is in the ${name} list`);
    if (seen.has(block.cidr)) fail(`${block.cidr} is listed twice`);
    seen.add(block.cidr);
  }
  if (blocks.length < FLOOR[bits === 32 ? 4 : 6]) fail(`only ${blocks.length} ${name} ranges; refusing a list that shrank this much`);
  return blocks.map((block) => block.cidr);
}

const response = await fetch(URL_IPS, { signal: AbortSignal.timeout(60_000), headers: { 'user-agent': 'client-ip-snapshot' } });
if (!response.ok) fail(`${URL_IPS} answered ${response.status}`);
const answer = await response.json();
if (answer?.success !== true || typeof answer.result !== 'object' || answer.result === null) fail(`${URL_IPS} didn't answer with a list`);
const ipv4 = family(answer.result.ipv4_cidrs, 32, 'ipv4_cidrs');
const ipv6 = family(answer.result.ipv6_cidrs, 128, 'ipv6_cidrs');

const render = (list) => list.map((entry) => `  '${entry}',`).join('\n');
const body = `export const CLOUDFLARE_IPV4: readonly string[] = [
${render(ipv4)}
];

export const CLOUDFLARE_IPV6: readonly string[] = [
${render(ipv6)}
];
`;

let current = '';
try {
  current = readFileSync(OUT, 'utf8');
} catch {
  // no list yet
}
/** The entries of a family's array in the current file, for the report below. */
function entriesOf(name) {
  const start = current.indexOf(`export const ${name}`);
  if (start < 0) return [];
  const end = current.indexOf('];', start);
  return [...current.slice(start, end).matchAll(/^ {2}'([^']+)',$/gm)].map((match) => match[1]);
}
const before = [...entriesOf('CLOUDFLARE_IPV4'), ...entriesOf('CLOUDFLARE_IPV6')];
const after = [...ipv4, ...ipv6];
for (const entry of after) if (!before.includes(entry)) console.log(`cloudflare.mjs: added ${entry}`);
for (const entry of before) if (!after.includes(entry)) console.log(`cloudflare.mjs: removed ${entry}`);

if (process.argv.includes('--if-changed') && current.endsWith(body)) {
  console.log(`cloudflare.mjs: no range changed; ${OUT} is left as it is`);
  process.exit(0);
}

const date = new Date().toISOString().slice(0, 10);
writeFileSync(
  OUT,
  `// Generated by scripts/snapshots/cloudflare.mjs from Cloudflare's IP list API. Don't edit it by hand: run the script
// again. src/ranges.ts reads it for ipRanges('cloudflare'). Each list is canonical and sorted by address.

/** The day the list was fetched, which labels and messages show. */
export const CLOUDFLARE_DATE = '${date}';

/** Where the list comes from. */
export const CLOUDFLARE_SOURCE = '${URL_IPS}';

${body}`,
);
console.log(`cloudflare.mjs: wrote ${OUT} (${ipv4.length} IPv4 and ${ipv6.length} IPv6 ranges, as of ${date})`);
