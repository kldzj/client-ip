import assert from 'node:assert/strict';
import { BlockList, isIP, SocketAddress } from 'node:net';
import { test } from 'node:test';
import { formatIpv6, MAX_ADDRESS_LENGTH, type ParsedIp, type ParseMode, parseIp } from '../src/ip';
import { random, SEED } from './helpers/fuzz';

// Check src/ip.ts against node:net. isIP() recognizes addresses, BlockList compares them and SocketAddress reads an
// address and port with the help of the WHATWG URL parser. URL also checks the canonical IPv6 text against RFC 5952.
//
// Where the library is deliberately different from node:net:
// 1. Zone ids. isIP('fe80::1%eth0') is 6. A header value or an address with a zone is refused ('zone'), as a zone means
//    nothing off the host that wrote it; a peer's zone is dropped, whatever its characters (node:net allows only
//    [0-9a-zA-Z-.:]), since it is never read.
// 2. The unspecified addresses 0.0.0.0 and ::, which isIP accepts, are refused in a header ('unspecified').
// 3. Length. Nothing past 64 characters (after a header's blanks are trimmed) is read: isIP accepts a long zone id,
//    the library refuses it ('too-long'). No address without a zone is that long: the longest is 45 characters.
// 4. Header values: blanks around them are trimmed, and a port is stripped from a.b.c.d:port and [v6]:port, where isIP
//    refuses the whole value. SocketAddress.parse() reads those through the WHATWG URL parser, which also takes
//    inet_aton forms (010.1.1.1 is 8.1.1.1, 127.1 is 127.0.0.1, a trailing dot is dropped) and ports with leading
//    zeros beyond five digits; the library refuses those forms, as isIP does for the address.
// 5. Canonical text. SocketAddress (libuv's inet_ntop) writes IPv4-mapped and IPv4-compatible addresses in mixed
//    notation (::ffff:1.2.3.4, ::1.2.3.4). The library writes an IPv4-mapped address as IPv4, and every other IPv6
//    address all in hex (::102:304), as the WHATWG URL parser does.

const FAMILY = { 4: 'ipv4', 6: 'ipv6' } as const;

/** What node:net says `input` is: the family, or 0. */
function oracle(input: string): 0 | 4 | 6 {
  return isIP(input) as 0 | 4 | 6;
}

/** The RFC 5952 text the WHATWG URL parser writes for an IPv6 address. */
function whatwg(input: string): string {
  return new URL(`http://[${input}]/`).hostname.slice(1, -1);
}

// Early Node 22 has the constructor but no SocketAddress.parse(). For the inputs
// below that node:net must accept, use the same HTTP URL and libuv conversion.
function socketAddress(input: string): SocketAddress | undefined {
  if (typeof SocketAddress.parse === 'function') return SocketAddress.parse(input);
  const { hostname, port } = new URL(`http://${input}`);
  const v6 = hostname.startsWith('[');
  return new SocketAddress({ family: v6 ? 'ipv6' : 'ipv4', address: v6 ? hostname.slice(1, -1) : hostname, port: Number(port) });
}

/** Checks a parsed address against node:net and the URL parser, naming the input and the seed on failure. */
function agrees(input: string, parsed: ParsedIp, context: string): void {
  const family = oracle(input);
  if (family === 0) assert.fail(`${context}: node:net refuses ${JSON.stringify(input)}, the parser read ${parsed.text}`);
  // the same address: a BlockList holding only the canonical text, as one address, matches the input
  const list = new BlockList();
  list.addAddress(parsed.text, FAMILY[parsed.version]);
  assert.ok(list.check(input, FAMILY[family]), `${context}: ${JSON.stringify(input)} isn't ${parsed.text}`);
  if (family === 6) {
    const hex = whatwg(input);
    assert.equal(formatIpv6(parsed.words), hex, `${context}: the numeric form of ${JSON.stringify(input)}`);
    if (parsed.version === 6) assert.equal(parsed.text, hex, `${context}: the canonical text of ${JSON.stringify(input)}`);
    else assert.equal(socketAddress(`[${input}]:1`)?.address, `::ffff:${parsed.text}`, `${context}: ${JSON.stringify(input)} is IPv4-mapped`);
  } else {
    assert.equal(parsed.version, 4, context);
    // a dotted quad without leading zeros is its own canonical text
    assert.equal(parsed.text, input, context);
  }
}

/** The address mode accepts exactly what isIP accepts, less zone ids (difference 1), and agrees on what it reads. */
function compareAddress(input: string, context: string): void {
  const parsed = parseIp(input, 'address');
  const expected = oracle(input) !== 0 && !input.includes('%');
  assert.equal(parsed.ok, expected, `${context}: ${JSON.stringify(input)} ${expected ? 'is' : "isn't"} an address (${parsed.ok ? parsed.text : parsed.problem})`);
  if (parsed.ok) agrees(input, parsed, context);
}

const CORPUS = [
  '1.2.3.4', '255.255.255.255', '0.0.0.0', '010.1.1.1', '1.2.3', '127.1', '0x7f.0.0.1', '1.2.3.4.', '256.1.1.1', '1.2.3.04',
  '::', '::1', '1::', '1::2', '::ffff:1.2.3.4', '::FFFF:0102:0304', '::1.2.3.4', '64:ff9b::1.2.3.4', '::ffff:01.2.3.4',
  '1:2:3:4:5:6:7:8', '1:2:3:4:5:6:7::', '::2:3:4:5:6:7:8', '1::3:4:5:6:7:8', '1:2:3:4:5:6:1.2.3.4', '1:2:3:4:5::1.2.3.4',
  '1:2:3:4:5:6::1.2.3.4', '1:2:3:4:5:6:7:1.2.3.4', '1:2:3:4::5:6:7:8', '0000:0000:0000:0000:0000:0000:0000:0001',
  '00000::1', '1:::2', ':1::2', '1::2:', '::1.2.3', 'fe80::1%eth0', '2001:DB8::8:800:200C:417A', 'ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255',
  '::ffff:255.255.255.255', 'ff02::1', '2001:db8:0:0:1:0:0:1', '2001:0:0:1:0:0:0:1', '1:0:0:2:0:0:0:3', '0:0:1:0:0:1:0:0',
];

test('the address mode agrees with node:net on a corpus of edge cases', () => {
  for (const input of CORPUS) compareAddress(input, 'corpus');
});

/** A random IPv6 address in one of its many texts: groups with or without leading zeros, either case, maybe `::`. */
function randomIpv6(r: ReturnType<typeof random>): string {
  const groups = Array.from({ length: 8 }, () => {
    const kind = r.int(4);
    return kind === 0 ? 0 : kind === 1 ? r.int(16) : kind === 2 ? 0xffff : r.int(0x10000);
  });
  if (r.int(4) === 0) {
    // the IPv4-mapped prefix, so that those addresses come up often
    groups.fill(0, 0, 5);
    groups[5] = 0xffff;
  }
  const v4 = r.int(3) === 0;
  const parts = groups.map((group) => {
    let hex = group.toString(16);
    if (r.int(4) === 0) hex = hex.padStart(1 + r.int(4), '0');
    return r.int(3) === 0 ? hex.toUpperCase() : hex;
  });
  if (v4) parts.splice(6, 2, `${groups[6]! >> 8}.${groups[6]! & 255}.${groups[7]! >> 8}.${groups[7]! & 255}`);
  // compress a random run of zero groups (possibly a single one, as RFC 4291 allows)
  const zeros: [number, number][] = [];
  for (let i = 0; i < parts.length; i++) {
    if (groups[i] !== 0 || (v4 && i >= 6)) continue;
    let j = i;
    while (j + 1 < parts.length && groups[j + 1] === 0 && !(v4 && j + 1 >= 6)) j++;
    zeros.push([i, j]);
    i = j;
  }
  if (zeros.length > 0 && r.int(3) > 0) {
    const [from, to] = r.pick(zeros);
    const start = from + r.int(to - from + 1);
    const end = start + r.int(to - start + 1);
    const left = parts.slice(0, start).join(':');
    const right = parts.slice(end + 1).join(':');
    return `${left}::${right}`;
  }
  return parts.join(':');
}

function randomIpv4(r: ReturnType<typeof random>): string {
  return Array.from({ length: 4 }, () => String(r.pick([0, 1, 9, 10, 99, 100, 199, 249, 250, 255, r.int(256)]))).join('.');
}

const ALPHABET = '0123456789abcdefABCDEF:.%[] x/-';

/** `input` with one to three random characters inserted, deleted or replaced. */
function mutate(r: ReturnType<typeof random>, input: string): string {
  let out = input;
  for (let n = 1 + r.int(3); n > 0; n--) {
    const at = r.int(out.length + 1);
    const kind = r.int(3);
    const char = r.string(1, ALPHABET);
    out = kind === 0 ? out.slice(0, at) + char + out.slice(at) : kind === 1 ? out.slice(0, at) + out.slice(at + 1) : out.slice(0, at) + char + out.slice(at + 1);
  }
  return out;
}

test(`fuzz (FUZZ_SEED=${SEED}): valid addresses parse to what node:net reads`, () => {
  const r = random(SEED);
  for (let i = 0; i < 20000; i++) {
    const input = r.int(4) === 0 ? randomIpv4(r) : randomIpv6(r);
    const parsed = parseIp(input, 'address');
    assert.ok(parsed.ok, `FUZZ_SEED=${SEED}, case ${i}: ${JSON.stringify(input)} was refused (${parsed.ok || parsed.problem})`);
    agrees(input, parsed, `FUZZ_SEED=${SEED}, case ${i}`);
  }
});

test(`fuzz (FUZZ_SEED=${SEED}): mutated and random texts are accepted exactly when node:net accepts them`, () => {
  const r = random(SEED ^ 0x9e3779b9);
  let accepted = 0;
  for (let i = 0; i < 60000; i++) {
    const kind = r.int(3);
    const input =
      kind === 0 ? mutate(r, randomIpv6(r)) : kind === 1 ? mutate(r, randomIpv4(r)) : r.string(1 + r.int(20), r.int(2) === 0 ? '0123456789.:' : '0:f.1');
    compareAddress(input, `FUZZ_SEED=${SEED}, case ${i}`);
    if (oracle(input) !== 0) accepted++;
  }
  // the inputs must exercise both outcomes
  assert.ok(accepted > 3000, `FUZZ_SEED=${SEED}: only ${accepted} inputs were addresses`);
});

test(`fuzz (FUZZ_SEED=${SEED}): a peer's zone id is dropped, and the rest agrees with node:net`, () => {
  const r = random(SEED + 1);
  for (let i = 0; i < 5000; i++) {
    const address = randomIpv6(r);
    const zone = r.string(1 + r.int(12), 'abcdefghijklmnopqrstuvwxyz0123456789-.:');
    const input = `${address}%${zone}`;
    const context = `FUZZ_SEED=${SEED}, case ${i}`;
    const parsed = parseIp(input, 'peer');
    if (input.length > MAX_ADDRESS_LENGTH) {
      assert.equal(parsed.ok || parsed.problem, 'too-long', `${context}: ${input}`);
      continue;
    }
    assert.equal(oracle(input), 6, `${context}: node:net reads ${input}`);
    assert.ok(parsed.ok, `${context}: ${input} was refused (${parsed.ok || parsed.problem})`);
    agrees(address, parsed, context);
    assert.equal(parseIp(input, 'header').ok, false, `${context}: ${input} is refused in a header`);
  }
});

test(`fuzz (FUZZ_SEED=${SEED}): header values with ports agree with node:net and URL`, () => {
  const r = random(SEED + 2);
  const header: ParseMode = 'header';
  for (let i = 0; i < 10000; i++) {
    const v6 = r.int(2) === 0;
    const address = v6 ? randomIpv6(r) : randomIpv4(r);
    const port = r.pick([String(r.int(65536)), String(65536 + r.int(100000)), '0', '65535', '65536', '', '00080', '000080', String(r.int(10))]);
    const input = v6 ? `[${address}]:${port}` : `${address}:${port}`;
    const context = `FUZZ_SEED=${SEED}, case ${i}: ${JSON.stringify(input)}`;
    const parsed = parseIp(input, header);
    const portOk = port.length >= 1 && port.length <= 5 && Number(port) <= 65535;
    const unspecified = (() => {
      const bare = parseIp(address, 'address');
      return bare.ok && bare.words[0] === 0 && bare.words[1] === 0 && (bare.words[2] === 0 || bare.words[2] === 0xffff) && bare.words[3] === 0;
    })();
    assert.equal(parsed.ok, portOk && !unspecified, `${context}: ${parsed.ok ? parsed.text : parsed.problem}`);
    if (!parsed.ok) continue;
    const node = socketAddress(input);
    assert.ok(node, `${context}: node:net refuses it`);
    // The http: URL drops the default port, 80
    assert.equal(node.port, Number(port) === 80 ? 0 : Number(port), context);
    // the same address (libuv writes some IPv6 addresses in mixed notation, difference 5)
    const list = new BlockList();
    list.addAddress(parsed.text, FAMILY[parsed.version]);
    assert.ok(list.check(node.address, node.family as 'ipv4' | 'ipv6'), `${context}: node:net reads ${node.address}, the parser ${parsed.text}`);
  }
});

test('documented differences from node:net hold', () => {
  // 1. zones
  assert.equal(isIP('fe80::1%eth0'), 6);
  assert.equal(parseIp('fe80::1%eth0', 'header').ok, false);
  assert.equal(isIP('fe80::1%a/b'), 0);
  assert.equal(parseIp('fe80::1%a/b', 'peer').ok, true);
  // 2. unspecified
  assert.equal(isIP('0.0.0.0'), 4);
  assert.equal(isIP('::'), 6);
  assert.equal(parseIp('0.0.0.0', 'header').ok, false);
  assert.equal(parseIp('::', 'header').ok, false);
  // 3. length
  const long = `fe80::1%${'a'.repeat(100)}`;
  assert.equal(isIP(long), 6);
  assert.equal(parseIp(long, 'peer').ok, false);
  // 4. headers: ports, brackets and blanks; SocketAddress.parse()'s inet_aton forms
  assert.equal(isIP('1.2.3.4:80'), 0);
  assert.equal(isIP('[::1]'), 0);
  assert.equal(isIP(' 1.2.3.4'), 0);
  for (const input of ['1.2.3.4:80', '[::1]', ' 1.2.3.4']) assert.equal(parseIp(input, 'header').ok, true, input);
  assert.equal(socketAddress('010.1.1.1:80')?.address, '8.1.1.1');
  assert.equal(socketAddress('127.1:80')?.address, '127.0.0.1');
  assert.equal(socketAddress('1.2.3.4:000443')?.port, 443);
  for (const input of ['010.1.1.1:80', '127.1:80', '1.2.3.4:000443']) assert.equal(parseIp(input, 'header').ok, false, input);
  // 5. canonical text
  assert.equal(socketAddress('[::ffff:1.2.3.4]:1')?.address, '::ffff:1.2.3.4');
  assert.equal(socketAddress('[::1.2.3.4]:1')?.address, '::1.2.3.4');
  const mapped = parseIp('::ffff:1.2.3.4', 'address');
  const compatible = parseIp('::1.2.3.4', 'address');
  assert.deepEqual([mapped.ok && mapped.text, compatible.ok && compatible.text], ['1.2.3.4', '::102:304']);
});
