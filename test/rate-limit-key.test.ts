import assert from 'node:assert/strict';
import { BlockList } from 'node:net';
import { test } from 'node:test';
import { ClientIpConfigError } from '../src/errors';
import { parseIp } from '../src/ip';
import { DEFAULT_IPV6_PREFIX, ipv6PrefixProblem, keyOf, rateLimitKey } from '../src/rate-limit-key';
import { random, SEED } from './helpers/fuzz';

test('IPv4 is keyed as itself, IPv4-mapped IPv6 included, whatever the prefix', () => {
  assert.equal(rateLimitKey('198.51.100.7'), '198.51.100.7');
  assert.equal(rateLimitKey('::ffff:198.51.100.7'), '198.51.100.7');
  assert.equal(rateLimitKey('::FFFF:c633:6407'), '198.51.100.7');
  assert.equal(rateLimitKey('198.51.100.7', { ipv6Prefix: 8 }), '198.51.100.7');
  assert.equal(rateLimitKey('10.0.0.1', { ipv6Prefix: 128 }), '10.0.0.1');
});

test('IPv6 is keyed by its /64 network by default', () => {
  assert.equal(DEFAULT_IPV6_PREFIX, 64);
  assert.equal(rateLimitKey('2001:db8:1:2:3:4:5:6'), '2001:db8:1:2::/64');
  assert.equal(rateLimitKey('2001:DB8:1:2::1'), '2001:db8:1:2::/64');
  assert.equal(rateLimitKey('2001:db8:1:2:ffff:ffff:ffff:ffff'), '2001:db8:1:2::/64');
  assert.equal(rateLimitKey('2001:db8::1'), '2001:db8::/64');
  assert.equal(rateLimitKey('2001:db8::1', {}), '2001:db8::/64');
  assert.equal(rateLimitKey('2001:db8::1', undefined), '2001:db8::/64');
  assert.equal(rateLimitKey('2001:db8::1', { ipv6Prefix: undefined }), '2001:db8::/64');
  // IPv4-compatible addresses are IPv6
  assert.equal(rateLimitKey('::1.2.3.4'), '::/64');
  assert.equal(rateLimitKey('::1'), '::/64');
});

test('ipv6Prefix sets the IPv6 network, from 1 to 128 bits', () => {
  assert.equal(rateLimitKey('2001:db8:1:2ff::1', { ipv6Prefix: 56 }), '2001:db8:1:200::/56');
  assert.equal(rateLimitKey('2001:db8:1:2::', { ipv6Prefix: 48 }), '2001:db8:1::/48');
  assert.equal(rateLimitKey('2001:db8::1', { ipv6Prefix: 128 }), '2001:db8::1/128');
  assert.equal(rateLimitKey('2001:db8::1', { ipv6Prefix: 1 }), '::/1');
  assert.equal(rateLimitKey('8000::1', { ipv6Prefix: 1 }), '8000::/1');
  assert.equal(rateLimitKey('2001:db8:ffff:ffff::', { ipv6Prefix: 33 }), '2001:db8:8000::/33');
  assert.equal(rateLimitKey('2001:db8:1:2:3:4:5:6', { ipv6Prefix: 127 }), '2001:db8:1:2:3:4:5:6/127');
  assert.equal(rateLimitKey('2001:db8:1:2:3:4:5:7', { ipv6Prefix: 127 }), '2001:db8:1:2:3:4:5:6/127');
  assert.equal(rateLimitKey('2001:db8:1:2:3:4:5:7', { ipv6Prefix: 96 }), '2001:db8:1:2:3:4::/96');
});

test('NAT64 (64:ff9b::/96) is keyed by the IPv4 address it carries, so IPv4 clients behind it keep their own keys', () => {
  assert.equal(rateLimitKey('64:ff9b::1.2.3.4'), '1.2.3.4');
  assert.equal(rateLimitKey('64:ff9b::102:304'), '1.2.3.4');
  assert.equal(rateLimitKey('64:FF9B::C633:6407'), '198.51.100.7');
  assert.equal(rateLimitKey('64:ff9b::1.2.3.4', { ipv6Prefix: 128 }), '1.2.3.4');
  // outside the /96: the local-use prefix and other neighbours are plain IPv6
  assert.equal(rateLimitKey('64:ff9b:1::1.2.3.4'), '64:ff9b:1::/64');
  assert.equal(rateLimitKey('64:ff9b::1:1.2.3.4'), '64:ff9b::/64');
});

test('anything but an address has no key', () => {
  for (const input of ['', 'unknown', '1.2.3.4:80', '[::1]', '[::1]:80', 'fe80::1%eth0', ' 1.2.3.4', '010.1.1.1', '2001:db8::/64', '1.2.3.4/32']) {
    assert.equal(rateLimitKey(input), undefined, input);
  }
  for (const input of [undefined, null, 42, {}, ['1.2.3.4']]) assert.equal(rateLimitKey(input as unknown as string), undefined, String(input));
});

test('an ipv6Prefix outside 1-128 is a ClientIpConfigError, even for an IPv4 address', () => {
  for (const value of [0, 129, -1, 64.5, Number.NaN, Infinity, '64', null, true]) {
    assert.throws(
      () => rateLimitKey('198.51.100.7', { ipv6Prefix: value as number }),
      (error: unknown) => {
        assert.ok(error instanceof ClientIpConfigError, String(value));
        assert.equal(error.issues.length, 1);
        assert.equal(error.issues[0]!.where, 'ipv6Prefix');
        assert.match(error.issues[0]!.message, /^must be a whole number from 1 to 128, not .+\.$/);
        assert.match(error.message, /^1 problem in rateLimitKey\(\):/);
        return true;
      },
      String(value),
    );
  }
  assert.equal(ipv6PrefixProblem(64), undefined);
  assert.equal(ipv6PrefixProblem(1), undefined);
  assert.equal(ipv6PrefixProblem(128), undefined);
  assert.equal(ipv6PrefixProblem(0), 'must be a whole number from 1 to 128, not 0');
  assert.equal(ipv6PrefixProblem('64'), 'must be a whole number from 1 to 128, not the string "64"');
  assert.equal(ipv6PrefixProblem(null), 'must be a whole number from 1 to 128, not null');
  assert.equal(ipv6PrefixProblem(Number.NaN), 'must be a whole number from 1 to 128, not NaN');
  assert.equal(ipv6PrefixProblem({}), 'must be a whole number from 1 to 128, not an object');
  assert.equal(ipv6PrefixProblem(true), 'must be a whole number from 1 to 128, not a boolean');
});

test(`fuzz (FUZZ_SEED=${SEED}): an IPv6 key is the network node:net's BlockList puts the address in`, () => {
  const r = random(SEED + 4);
  const hex = () => r.int(0x10000).toString(16);
  for (let i = 0; i < 5000; i++) {
    const address = Array.from({ length: 8 }, hex).join(':');
    const parsed = parseIp(address, 'address');
    assert.ok(parsed.ok);
    if (parsed.version !== 6 || (parsed.words[0] === 0x0064ff9b && parsed.words[1] === 0 && parsed.words[2] === 0)) continue;
    const prefix = 1 + r.int(128);
    const key = keyOf(parsed, prefix);
    const context = `FUZZ_SEED=${SEED}, case ${i}: ${address}/${prefix} keyed ${key}`;
    const [network, length] = key.split('/') as [string, string];
    assert.equal(Number(length), prefix, context);
    const list = new BlockList();
    list.addSubnet(network, prefix, 'ipv6');
    assert.ok(list.check(address, 'ipv6'), context);
    // the network is canonical and has no host bits: keying it again gives itself
    assert.equal(keyOf(parseIp(network, 'address') as typeof parsed, prefix), key, context);
    assert.equal(new URL(`http://[${network}]/`).hostname, `[${network}]`, context);
  }
});

test("the README's examples give what the README says", () => {
  assert.equal(rateLimitKey('198.51.100.7'), '198.51.100.7');
  assert.equal(rateLimitKey('::ffff:198.51.100.7'), '198.51.100.7');
  assert.equal(rateLimitKey('2001:db8:1:2:3:4:5:6'), '2001:db8:1:2::/64');
  assert.equal(rateLimitKey('2001:db8:1:2ff::6', { ipv6Prefix: 56 }), '2001:db8:1:200::/56');
  assert.equal(rateLimitKey('64:ff9b::203.0.113.9'), '203.0.113.9');
  assert.equal(rateLimitKey('unknown'), undefined);
  for (const input of ['198.51.100.7:443', '[2001:db8::1]', 'fe80::1%eth0', ' 198.51.100.7', '010.1.1.1', '127.1']) assert.equal(rateLimitKey(input), undefined, input);
});
