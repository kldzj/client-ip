import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ClientIpConfigError, ClientIpWarning } from '../src/errors';
import { allEnvRanges } from '../src/internal/registry';
import { ipRanges, isEnvRanges, lookupEnvRanges, rangesFromEnv } from '../src/ranges';
import { createWarnings } from '../src/warnings';

// Each test uses variables of its own, since a variable's warnings are remembered across instances.

const HOUR = 60 * 60 * 1000;

test('the variable is read at first use, not at creation, and then kept', () => {
  delete process.env.RANGES_LAZY;
  const ranges = rangesFromEnv('RANGES_LAZY');
  assert.equal(ranges.label, 'RANGES_LAZY');
  process.env.RANGES_LAZY = '198.51.100.0/24, ::1';
  assert.equal(ranges.has('198.51.100.7'), true);
  assert.equal(ranges.has('::1'), true);
  assert.equal(ranges.has('203.0.113.7'), false);
  process.env.RANGES_LAZY = '203.0.113.0/24';
  assert.equal(ranges.has('203.0.113.7'), false);
  assert.equal(ranges.has('198.51.100.7'), true);
  ranges.check();
  // a new instance reads it again
  assert.equal(rangesFromEnv('RANGES_LAZY').has('203.0.113.7'), true);
  delete process.env.RANGES_LAZY;
});

test('the variable takes what ipRanges() takes: sets, IPv4-mapped forms, blanks and line breaks around entries', () => {
  process.env.RANGES_GRAMMAR = ' loopback,\n  ::ffff:10.0.0.0/104 ,\r\n2001:db8::/32 ';
  const ranges = rangesFromEnv('RANGES_GRAMMAR');
  ranges.check();
  for (const ip of ['127.0.0.1', '::1', '10.9.8.7', '::ffff:10.9.8.7', '2001:db8::1']) assert.equal(ranges.has(ip), true, ip);
  for (const ip of ['11.0.0.1', '2001:db9::1', 'not an ip', '']) assert.equal(ranges.has(ip), false, ip);
  delete process.env.RANGES_GRAMMAR;
});

test('check() throws a ClientIpConfigError when the variable is unset, empty or holds bad entries', () => {
  const issues = (name: string): [string, string][] => {
    try {
      rangesFromEnv(name).check();
    } catch (error) {
      assert.ok(error instanceof ClientIpConfigError);
      assert.match(error.message, new RegExp(`^\\d+ problems? in rangesFromEnv\\('${name}'\\):`));
      return error.issues.map((issue) => [issue.where, issue.message]);
    }
    assert.fail('check() did not throw');
  };
  delete process.env.RANGES_UNSET;
  assert.deepEqual(issues('RANGES_UNSET'), [['RANGES_UNSET', 'is not set. Set it to the addresses, CIDRs or sets to allow, comma-separated.']]);
  for (const value of ['', '  ', '\n']) {
    process.env.RANGES_EMPTY = value;
    assert.deepEqual(issues('RANGES_EMPTY'), [['RANGES_EMPTY', 'is empty. Set it to the addresses, CIDRs or sets to allow, comma-separated.']], JSON.stringify(value));
  }
  process.env.RANGES_BAD = '10.0.0.0/8, 10.0.0.1/8,, fe80::1%eth0';
  assert.deepEqual(issues('RANGES_BAD'), [
    ['RANGES_BAD entry 2', "'10.0.0.1/8' has host bits set. Write 10.0.0.0/8 for the network, or 10.0.0.1 for the one address."],
    ['RANGES_BAD entry 3', 'is empty. A trailing or doubled comma is an error, not "nothing": remove it.'],
    ['RANGES_BAD entry 4', "'fe80::1%eth0' has a zone id, which means nothing off the host that wrote it. Leave it out."],
  ]);
  delete process.env.RANGES_EMPTY;
  delete process.env.RANGES_BAD;
});

test('has() on a bad variable is false and warns through console.warn: at once, then at most hourly with a count', (t) => {
  const lines: unknown[][] = [];
  t.mock.method(console, 'warn', (...args: unknown[]) => void lines.push(args));
  t.mock.timers.enable({ apis: ['Date'], now: 10 * HOUR });
  process.env.RANGES_WARN = '10.0.0.1/8';
  const ranges = rangesFromEnv('RANGES_WARN');
  assert.equal(ranges.has('10.0.0.1'), false);
  assert.deepEqual(lines, [
    [
      "@kldzj/client-ip [misconfigured]: rangesFromEnv('RANGES_WARN') has 1 bad entry, so has() is false for every address: RANGES_WARN entry 1 '10.0.0.1/8' has host bits set. Write 10.0.0.0/8 for the network, or 10.0.0.1 for the one address.",
    ],
  ]);
  // within the hour: counted, not said; another instance for the same variable shares the count
  assert.equal(ranges.has('10.0.0.1'), false);
  t.mock.timers.tick(HOUR - 1);
  assert.equal(rangesFromEnv('RANGES_WARN').has('10.0.0.2'), false);
  assert.equal(lines.length, 1);
  t.mock.timers.tick(1);
  assert.equal(ranges.has('not an ip'), false);
  assert.equal(lines.length, 2);
  assert.match(String(lines[1]![0]), /^@kldzj\/client-ip \[misconfigured\]: rangesFromEnv\('RANGES_WARN'\) has 1 bad entry, .* \(3 calls since the last warning\)$/);
  // nothing for an hour after that line
  t.mock.timers.tick(HOUR - 1);
  ranges.has('10.0.0.1');
  assert.equal(lines.length, 2);
  delete process.env.RANGES_WARN;
});

test('has() on an unset variable warns that it is unset, and never throws, even when console.warn does', (t) => {
  delete process.env.RANGES_THROWING_WARN;
  let calls = 0;
  t.mock.method(console, 'warn', () => {
    calls++;
    throw new Error('a broken logger');
  });
  const ranges = rangesFromEnv('RANGES_THROWING_WARN');
  assert.equal(ranges.has('10.0.0.1'), false);
  assert.equal(calls, 1);

  const lines: unknown[] = [];
  t.mock.method(console, 'warn', (line: unknown) => void lines.push(line));
  delete process.env.RANGES_UNSET_WARN;
  assert.equal(rangesFromEnv('RANGES_UNSET_WARN').has('10.0.0.1'), false);
  assert.deepEqual(lines, [
    "@kldzj/client-ip [misconfigured]: rangesFromEnv('RANGES_UNSET_WARN'): RANGES_UNSET_WARN is not set, so has() is false for every address. Set it to the addresses, CIDRs or sets to allow, comma-separated.",
  ]);
});

test('lookupEnvRanges() answers without warning, for within() to warn through its own instance', (t) => {
  const lines: unknown[] = [];
  t.mock.method(console, 'warn', (line: unknown) => void lines.push(line));
  process.env.RANGES_LOOKUP = '198.51.100.0/24';
  const good = rangesFromEnv('RANGES_LOOKUP');
  assert.equal(lookupEnvRanges(good, '198.51.100.1'), true);
  assert.equal(lookupEnvRanges(good, '203.0.113.1'), false);
  delete process.env.RANGES_LOOKUP_UNSET;
  const bad = rangesFromEnv('RANGES_LOOKUP_UNSET');
  const result = lookupEnvRanges(bad, '198.51.100.1');
  assert.ok(result instanceof ClientIpWarning);
  assert.equal(result.code, 'misconfigured');
  assert.equal(result.variable, 'RANGES_LOOKUP_UNSET');
  assert.equal(result.count, 1);
  assert.match(result.message, /^rangesFromEnv\('RANGES_LOOKUP_UNSET'\): RANGES_LOOKUP_UNSET is not set/);
  assert.deepEqual(lines, []);
  // an EnvRanges of another copy of the library answers through the same method
  const brand = Symbol.for('@kldzj/client-ip EnvRanges lookup');
  assert.equal(typeof (good as unknown as Record<symbol, unknown>)[brand], 'function');
  delete process.env.RANGES_LOOKUP;
});

test('every instance is recorded in the shared registry, for describe() to check', () => {
  const before = allEnvRanges().length;
  const ranges = rangesFromEnv('RANGES_RECORDED');
  const all = allEnvRanges();
  assert.equal(all.length, before + 1);
  assert.equal(all[all.length - 1], ranges);
  assert.equal(isEnvRanges(ranges), true);
});

test('an EnvRanges is frozen, its methods work detached, and ipRanges() refuses it', () => {
  process.env.RANGES_SHAPE = '198.51.100.0/24';
  const ranges = rangesFromEnv('RANGES_SHAPE');
  assert.ok(Object.isFrozen(ranges));
  assert.deepEqual(Object.keys(ranges), ['label', 'has', 'check']);
  const { has, check } = ranges;
  assert.equal(has('198.51.100.1'), true);
  check();
  assert.ok(!('cidrs' in ranges));
  assert.throws(
    () => ipRanges(['10.0.0.0/8', ranges as never]),
    (error: unknown) => {
      assert.ok(error instanceof ClientIpConfigError);
      assert.deepEqual(
        error.issues.map((issue) => [issue.where, issue.message]),
        [
          [
            'entry 2',
            "is rangesFromEnv('RANGES_SHAPE'), which reads its variable at first use, but these ranges are needed now. Use it with has() or within(), or pass ipRanges() the addresses.",
          ],
        ],
      );
      return true;
    },
  );
  delete process.env.RANGES_SHAPE;
});

test('the variable name must be a non-empty name without = or blanks', () => {
  for (const name of ['', 'A=B', 'HAS SPACE', 'TAB\t', 'é', 42, undefined, null]) {
    assert.throws(
      () => rangesFromEnv(name as string),
      (error: unknown) => {
        assert.ok(error instanceof ClientIpConfigError, String(name));
        assert.equal(error.issues[0]!.where, 'name');
        assert.match(error.issues[0]!.message, /^must be the name of an environment variable/);
        return true;
      },
      String(name),
    );
  }
});

test('a warning lists the first five bad entries and counts the rest, which check() lists in full', (t) => {
  const lines: unknown[] = [];
  t.mock.method(console, 'warn', (line: unknown) => void lines.push(line));
  process.env.RANGES_MANY = 'a,b,c,d,e,f,g';
  const ranges = rangesFromEnv('RANGES_MANY');
  assert.equal(ranges.has('10.0.0.1'), false);
  const line = String(lines[0]);
  assert.match(line, /has 7 bad entries, so has\(\) is false for every address: RANGES_MANY entry 1 'a' /);
  assert.ok(line.includes("RANGES_MANY entry 5 'e'"), line);
  assert.ok(!line.includes("RANGES_MANY entry 6 'f'"), line);
  assert.ok(line.endsWith(' And 2 more: check() lists them all.'), line);
  assert.throws(() => ranges.check(), (error: unknown) => error instanceof ClientIpConfigError && error.issues.length === 7);
  delete process.env.RANGES_MANY;
});

test("a direct has() and an instance's warning for the same variable share one hourly count", (t) => {
  const lines: unknown[] = [];
  t.mock.method(console, 'warn', (line: unknown) => void lines.push(line));
  t.mock.timers.enable({ apis: ['Date'], now: 20 * HOUR });
  delete process.env.RANGES_SHARED_COUNT;
  const ranges = rangesFromEnv('RANGES_SHARED_COUNT');
  const got: ClientIpWarning[] = [];
  const instance = createWarnings((warning) => void got.push(warning));
  // what within() does with lookupEnvRanges()'s answer
  const viaInstance = (): void => {
    const result = lookupEnvRanges(ranges, '198.51.100.7');
    assert.ok(result instanceof ClientIpWarning);
    instance.warn({ code: 'misconfigured', variable: result.variable!, message: result.message, unit: 'calls' });
  };
  assert.equal(ranges.has('198.51.100.7'), false);
  viaInstance();
  viaInstance();
  assert.equal(lines.length, 1);
  assert.equal(got.length, 0);
  t.mock.timers.tick(HOUR);
  viaInstance();
  assert.deepEqual(
    got.map((warning) => [warning.variable, warning.count]),
    [['RANGES_SHARED_COUNT', 3]],
  );
  assert.equal(lines.length, 1);
});
