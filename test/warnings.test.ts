import assert from 'node:assert/strict';
import { join } from 'node:path';
import { test } from 'node:test';
import { ClientIpWarning } from '../src/errors';
import { createWarnings, forgetWarnings, maskVisitor, onWarningProblem } from '../src/warnings';

const HOUR = 60 * 60 * 1000;

// Warning state is shared by every copy of the library in the process, so each test uses keys (variables, scopes,
// hosts) of its own.

/** A clock the test moves by hand. */
function clock(start = 100 * HOUR) {
  let now = start;
  return { now: () => now, tick: (ms: number) => void (now += ms), set: (ms: number) => void (now = ms) };
}

test('the default sink writes one console.warn line, tagged with the code and reason', (t) => {
  const lines: unknown[][] = [];
  t.mock.method(console, 'warn', (...args: unknown[]) => void lines.push(args));
  const time = clock();
  const warnings = createWarnings(undefined, { now: time.now });
  warnings.warn({ code: 'misconfigured', reason: 'no-peer', scope: 'default sink', message: 'the peer is lost.' });
  assert.deepEqual(lines, [['@kldzj/client-ip [misconfigured: no-peer]: the peer is lost.']]);
});

test('hourly: the first occurrence, then the first after each hour with the count since the last line', (t) => {
  const lines: unknown[] = [];
  t.mock.method(console, 'warn', (line: unknown) => void lines.push(line));
  const time = clock();
  const a = createWarnings(undefined, { now: time.now });
  const b = createWarnings(undefined, { now: time.now });
  const event = { code: 'private-answer', scope: 'hourly', message: 'a private answer.', unit: 'requests' } as const;
  a.warn(event);
  b.warn(event); // another instance shares the count
  time.tick(HOUR - 1);
  a.warn(event);
  assert.deepEqual(lines, ['@kldzj/client-ip [private-answer]: a private answer.']);
  // no timer: nothing goes out until an occurrence after the hour, which is counted too
  time.tick(10 * HOUR);
  b.warn(event);
  assert.deepEqual(lines.slice(1), ['@kldzj/client-ip [private-answer]: a private answer. (3 requests since the last warning)']);
  // the hour starts again at that line
  time.tick(HOUR - 1);
  a.warn(event);
  assert.equal(lines.length, 2);
  time.tick(1);
  a.warn(event);
  assert.deepEqual(lines.slice(2), ['@kldzj/client-ip [private-answer]: a private answer. (2 requests since the last warning)']);
});

test('a function sink receives each ClientIpWarning, with its count, instead of console.warn', (t) => {
  const lines: unknown[] = [];
  t.mock.method(console, 'warn', (line: unknown) => void lines.push(line));
  const time = clock();
  const got: ClientIpWarning[] = [];
  const warnings = createWarnings((warning) => void got.push(warning), { now: time.now });
  const event = { code: 'misconfigured', reason: 'conflict', scope: 'function sink', message: () => 'the records disagree.' } as const;
  warnings.warn(event);
  warnings.warn(event);
  time.tick(HOUR);
  warnings.warn(event);
  assert.deepEqual(lines, []);
  assert.equal(got.length, 2);
  assert.ok(got[0] instanceof ClientIpWarning);
  assert.ok(Object.isFrozen(got[0]));
  assert.deepEqual({ ...got[0] }, { code: 'misconfigured', reason: 'conflict', count: 1, message: 'the records disagree.' });
  assert.deepEqual({ ...got[1] }, { code: 'misconfigured', reason: 'conflict', count: 2, message: 'the records disagree.' });
});

test('onWarning: false is silent and leaves the shared state alone, so it swallows no other instance\'s line', (t) => {
  const lines: unknown[] = [];
  t.mock.method(console, 'warn', (line: unknown) => void lines.push(line));
  const time = clock();
  let built = 0;
  const event = {
    code: 'misconfigured',
    reason: 'missing',
    scope: 'silent sink',
    message: () => {
      built++;
      return 'a record is missing.';
    },
  } as const;
  const silent = createWarnings(false, { now: time.now });
  assert.equal(silent.silent, true);
  assert.equal(createWarnings(undefined).silent, false);
  silent.warn(event);
  assert.equal(built, 0);
  createWarnings(undefined, { now: time.now }).warn(event);
  assert.deepEqual(lines, ['@kldzj/client-ip [misconfigured: missing]: a record is missing.']);
});

test('a sink or console.warn that throws never makes warn() throw', (t) => {
  const time = clock();
  const event = { code: 'misconfigured', reason: 'not-single', scope: 'throwing sinks', message: 'doubled.' } as const;
  assert.doesNotThrow(() =>
    createWarnings(
      () => {
        throw new Error('a broken sink');
      },
      { now: time.now },
    ).warn(event),
  );
  t.mock.method(console, 'warn', () => {
    throw new Error('a broken console');
  });
  assert.doesNotThrow(() => createWarnings(undefined, { now: time.now }).warn({ ...event, scope: 'throwing console' }));
  // a message function that throws is a bug in the caller, but the request still gets its answer
  assert.doesNotThrow(() =>
    createWarnings(undefined, { now: time.now }).warn({
      ...event,
      scope: 'throwing message',
      message: () => {
        throw new Error('a broken message');
      },
    }),
  );
});

test('onWarningProblem() says what is wrong with an onWarning that is not a function, false or left out', () => {
  assert.equal(onWarningProblem(undefined), undefined);
  assert.equal(onWarningProblem(false), undefined);
  assert.equal(onWarningProblem(() => {}), undefined);
  assert.equal(onWarningProblem(true), 'must be a function, false (silent) or left out (console.warn), not true');
  assert.equal(onWarningProblem(null), 'must be a function, false (silent) or left out (console.warn), not null');
  assert.equal(onWarningProblem('console'), 'must be a function, false (silent) or left out (console.warn), not a string');
  assert.equal(onWarningProblem({}), 'must be a function, false (silent) or left out (console.warn), not an object');
  assert.throws(() => createWarnings('console' as never), { name: 'TypeError', message: 'onWarning must be a function, false (silent) or left out (console.warn), not a string' });
});

test("misconfigured is keyed per reason or per variable, and every hourly code per scope", (t) => {
  const time = clock();
  const got: ClientIpWarning[] = [];
  const warnings = createWarnings((warning) => void got.push(warning), { now: time.now });
  warnings.warn({ code: 'misconfigured', reason: 'missing', scope: 'keys A', message: 'missing.' });
  warnings.warn({ code: 'misconfigured', reason: 'conflict', scope: 'keys A', message: 'conflict.' });
  warnings.warn({ code: 'misconfigured', reason: 'missing', scope: 'keys B', message: 'missing in B.' });
  warnings.warn({ code: 'misconfigured', variable: 'KEYS_VARIABLE', message: 'KEYS_VARIABLE is not set.' });
  warnings.warn({ code: 'misconfigured', variable: 'KEYS_OTHER_VARIABLE', message: 'KEYS_OTHER_VARIABLE is not set.' });
  warnings.warn({ code: 'proxy-suspected', scope: 'keys A', message: 'a proxy.' });
  warnings.warn({ code: 'cloudflare-range-miss', scope: 'keys A', message: 'a range miss.' });
  warnings.warn({ code: 'edge-address', variant: 'headers', scope: 'keys A', message: 'Cloudflare headers.' });
  // each again, within the hour: all counted, none said
  for (const warning of [...got]) {
    if (warning.code === 'misconfigured' && warning.variable !== undefined) {
      warnings.warn({ code: 'misconfigured', variable: warning.variable, message: warning.message });
    }
  }
  warnings.warn({ code: 'misconfigured', reason: 'missing', scope: 'keys A', message: 'missing.' });
  assert.deepEqual(
    got.map((warning) => ({ ...warning })),
    [
      { code: 'misconfigured', reason: 'missing', count: 1, message: 'missing.' },
      { code: 'misconfigured', reason: 'conflict', count: 1, message: 'conflict.' },
      { code: 'misconfigured', reason: 'missing', count: 1, message: 'missing in B.' },
      { code: 'misconfigured', variable: 'KEYS_VARIABLE', count: 1, message: 'KEYS_VARIABLE is not set.' },
      { code: 'misconfigured', variable: 'KEYS_OTHER_VARIABLE', count: 1, message: 'KEYS_OTHER_VARIABLE is not set.' },
      { code: 'proxy-suspected', count: 1, message: 'a proxy.' },
      { code: 'cloudflare-range-miss', count: 1, message: 'a range miss.' },
      { code: 'edge-address', count: 1, message: 'Cloudflare headers.' },
    ],
  );
});

test('the console line names the variant of edge-address, and a variable\'s warning only its code', (t) => {
  const lines: unknown[] = [];
  t.mock.method(console, 'warn', (line: unknown) => void lines.push(line));
  const warnings = createWarnings(undefined, { now: clock().now });
  warnings.warn({ code: 'edge-address', variant: 'headers', scope: 'console tags', message: 'cf-ray without a Cloudflare hop.' });
  warnings.warn({ code: 'misconfigured', variable: 'CONSOLE_TAG_VARIABLE', message: 'unset.' });
  assert.deepEqual(lines, [
    '@kldzj/client-ip [edge-address, Cloudflare headers]: cf-ray without a Cloudflare hop.',
    '@kldzj/client-ip [misconfigured]: unset.',
  ]);
});

test('once per process: edge-address from a Cloudflare address, dev-loopback, and header-pitfall per key', (t) => {
  const lines: unknown[] = [];
  t.mock.method(console, 'warn', (line: unknown) => void lines.push(line));
  const time = clock();
  const a = createWarnings(undefined, { now: time.now });
  const b = createWarnings(undefined, { now: time.now });
  for (const warnings of [a, b, a]) {
    warnings.warn({ code: 'edge-address', variant: 'address', scope: 'once', message: 'a Cloudflare address connected.' });
    warnings.warn({ code: 'dev-loopback', scope: 'once', message: 'loopback is trusted.' });
    warnings.warn({ code: 'header-pitfall', scope: 'once', key: 'fastly-client-ip', message: 'fastly-client-ip is kept.' });
    warnings.warn({ code: 'header-pitfall', scope: 'once', key: 'x-azure-clientip', message: 'x-azure-clientip is kept.' });
    time.tick(10 * HOUR);
  }
  assert.deepEqual(lines, [
    '@kldzj/client-ip [edge-address, Cloudflare address]: a Cloudflare address connected.',
    '@kldzj/client-ip [dev-loopback]: loopback is trusted.',
    '@kldzj/client-ip [header-pitfall]: fastly-client-ip is kept.',
    '@kldzj/client-ip [header-pitfall]: x-azure-clientip is kept.',
  ]);
});

test('never-checked: once per instance and key (the request shape)', (t) => {
  const time = clock();
  const got: ClientIpWarning[] = [];
  const sink = (warning: ClientIpWarning): void => void got.push(warning);
  const a = createWarnings(sink, { now: time.now });
  const b = createWarnings(sink, { now: time.now });
  for (const warnings of [a, a, b, b]) {
    warnings.warn({ code: 'never-checked', key: 'no peer', message: 'no anchor without a peer.' });
    warnings.warn({ code: 'never-checked', key: 'peer', message: 'no anchor with a peer.' });
  }
  assert.deepEqual(
    got.map((warning) => [warning.message, warning.count]),
    [
      ['no anchor without a peer.', 1],
      ['no anchor with a peer.', 1],
      ['no anchor without a peer.', 1],
      ['no anchor with a peer.', 1],
    ],
  );
});

test('a code stores at most 1,000 keys in the process; later keys are counted together under "other"', () => {
  forgetWarnings();
  const time = clock();
  const got: ClientIpWarning[] = [];
  const warnings = createWarnings((warning) => void got.push(warning), { now: time.now });
  for (let i = 0; i < 1000; i++) warnings.warn({ code: 'proxy-suspected', scope: `cap ${i}`, message: `scope ${i}.` });
  assert.equal(got.length, 1000);
  // the first key past the cap is said, as "other"; the next ones count under it
  warnings.warn({ code: 'proxy-suspected', scope: 'cap 1000', message: 'scope 1000.' });
  warnings.warn({ code: 'proxy-suspected', scope: 'cap 1001', message: 'scope 1001.' });
  // a stored key keeps its own count
  warnings.warn({ code: 'proxy-suspected', scope: 'cap 5', message: 'scope 5.' });
  assert.deepEqual(
    got.slice(1000).map((warning) => [warning.message, warning.count]),
    [['scope 1000.', 1]],
  );
  time.tick(HOUR);
  warnings.warn({ code: 'proxy-suspected', scope: 'cap 1002', message: 'scope 1002.' });
  warnings.warn({ code: 'proxy-suspected', scope: 'cap 5', message: 'scope 5.' });
  assert.deepEqual(
    got.slice(1001).map((warning) => [warning.message, warning.count]),
    [
      ['scope 1002.', 2],
      ['scope 5.', 2],
    ],
  );
  // other codes have caps of their own
  warnings.warn({ code: 'private-answer', scope: 'cap 1000', message: 'private.' });
  assert.deepEqual([got.at(-1)!.code, got.at(-1)!.message], ['private-answer', 'private.']);
  forgetWarnings();
  warnings.warn({ code: 'proxy-suspected', scope: 'cap 1001', message: 'scope 1001, forgotten.' });
  assert.equal(got.at(-1)!.message, 'scope 1001, forgotten.');
});

test('maskVisitor() hides the last octet of IPv4 and all but the /48 of IPv6', () => {
  assert.equal(maskVisitor('198.51.100.7'), '198.51.100.x');
  assert.equal(maskVisitor('::ffff:198.51.100.7'), '198.51.100.x');
  assert.equal(maskVisitor('2001:db8:1:2::7'), '2001:db8:1:x:x:x:x:x');
  assert.equal(maskVisitor('2001:db8::1'), '2001:db8:0:x:x:x:x:x');
  assert.equal(maskVisitor('::1'), '0:0:0:x:x:x:x:x');
  assert.equal(maskVisitor('fe80::1%eth0'), 'fe80:0:0:x:x:x:x:x');
  // what isn't an address is never echoed
  assert.equal(maskVisitor('<script>'), 'an unreadable address');
  assert.equal(maskVisitor(42 as never), 'an unreadable address');
});

/** A secret-rule-missing event for a pair, as the Cloudflare hop gives it. */
function secretFailure(scope: string, host: string | null, cfWorker: string | null, signed = true) {
  return {
    code: 'secret-rule-missing',
    scope,
    signed,
    host,
    cfWorker,
    message: (pair: string) => `a request with cf-ray failed the secret (${pair}).`,
    summary: (listing: string, unsigned: number) => `requests with cf-ray failed the secret: ${listing}. +${unsigned} without Cloudflare signs.`,
  } as const;
}

test('secret-rule-missing: each Host / CF-Worker pair at once, then an hourly line counting every pair', (t) => {
  const lines: unknown[] = [];
  t.mock.method(console, 'warn', (line: unknown) => void lines.push(line));
  const time = clock();
  const got: ClientIpWarning[] = [];
  const sink = createWarnings((warning) => void got.push(warning), { now: time.now });
  const quiet = createWarnings(undefined, { now: time.now });
  sink.warn(secretFailure('pairs', 'Shop.Example.COM:8443', null));
  sink.warn(secretFailure('pairs', 'flash.example', 'Other-Zone.example'));
  // the same pairs, however they are written, are counted; failures without signs only counted
  quiet.warn(secretFailure('pairs', 'shop.example.com', null));
  quiet.warn(secretFailure('pairs', 'SHOP.example.com:443', undefined as never));
  sink.warn(secretFailure('pairs', 'flash.example', 'other-zone.example'));
  sink.warn(secretFailure('pairs', 'scanned.example', null, false));
  sink.warn(secretFailure('pairs', null, null, false));
  time.tick(HOUR - 1);
  sink.warn(secretFailure('pairs', 'shop.example.com', null));
  assert.deepEqual(lines, []);
  assert.deepEqual(
    got.map((warning) => ({ ...warning })),
    [
      { code: 'secret-rule-missing', host: 'shop.example.com', count: 1, message: 'a request with cf-ray failed the secret (shop.example.com / none).' },
      {
        code: 'secret-rule-missing',
        host: 'flash.example',
        cfWorker: 'other-zone.example',
        count: 1,
        message: 'a request with cf-ray failed the secret (flash.example / other-zone.example).',
      },
    ],
  );
  // the first occurrence after the hour sends the hourly line, most frequent pair first, with every failure counted
  time.tick(1);
  sink.warn(secretFailure('pairs', 'flash.example', 'other-zone.example'));
  assert.deepEqual({ ...got[2] }, {
    code: 'secret-rule-missing',
    host: 'shop.example.com',
    count: 7,
    message: 'requests with cf-ray failed the secret: shop.example.com / none ×3, flash.example / other-zone.example ×2. +2 without Cloudflare signs.',
  });
  // the next hour starts at that line; a failure without signs after it carries the line out too
  time.tick(HOUR - 1);
  sink.warn(secretFailure('pairs', 'shop.example.com', null));
  time.tick(1);
  quiet.warn(secretFailure('pairs', 'unsigned.example', null, false));
  assert.deepEqual(lines, ['@kldzj/client-ip [secret-rule-missing]: requests with cf-ray failed the secret: shop.example.com / none ×1. +1 without Cloudflare signs.']);
  // failures without signs alone send nothing, even after the hour
  time.tick(2 * HOUR);
  sink.warn(secretFailure('pairs', 'shop.example.com', null, false));
  assert.equal(got.length, 3);
});

test('secret-rule-missing: a Host is lower-cased, loses its port, is cut at 64 characters and shows no control character', () => {
  const time = clock();
  const got: ClientIpWarning[] = [];
  const warnings = createWarnings((warning) => void got.push(warning), { now: time.now });
  const long = `${'a'.repeat(70)}.example`;
  for (const [host, cfWorker] of [
    ['[2001:DB8::1]:443', null],
    [long, null],
    ['evil.example\r\nX-Injected: 1', 'zone\u001b[31m.example'],
    ['', ''],
    ['ÄRGER.example', null],
  ] as const) {
    warnings.warn(secretFailure('normalised', host, cfWorker));
  }
  assert.deepEqual(
    got.map((warning) => [warning.host, warning.cfWorker]),
    [
      ['[2001:db8::1]', undefined],
      [`${'a'.repeat(64)}…`, undefined],
      ['evil.example\\u000d\\u000ax-injected', 'zone\\u001b[31m.example'],
      ['(empty)', '(empty)'],
      ['\\u00c4rger.example', undefined],
    ],
  );
  assert.equal(got[2]!.message, 'a request with cf-ray failed the secret (evil.example\\u000d\\u000ax-injected / zone\\u001b[31m.example).');
  assert.equal(got[3]!.message, 'a request with cf-ray failed the secret ((empty) / (empty)).');
});

test('secret-rule-missing: at most 10 new pairs an hour warn at once; the rest wait for the hourly line, which lists 10', () => {
  const time = clock();
  const got: ClientIpWarning[] = [];
  const warnings = createWarnings((warning) => void got.push(warning), { now: time.now });
  for (let i = 1; i <= 13; i++) warnings.warn(secretFailure('ten new', `host-${i}.example`, null));
  assert.equal(got.length, 10);
  assert.equal(got[9]!.host, 'host-10.example');
  // hosts 11-13 are counted; host-13 twice more makes it the most frequent
  warnings.warn(secretFailure('ten new', 'host-13.example', null));
  warnings.warn(secretFailure('ten new', 'host-13.example', null));
  time.tick(HOUR);
  warnings.warn(secretFailure('ten new', 'host-12.example', null));
  assert.equal(got.length, 11);
  assert.deepEqual({ ...got[10] }, {
    code: 'secret-rule-missing',
    host: 'host-13.example',
    count: 6,
    message: 'requests with cf-ray failed the secret: host-13.example / none ×3, host-12.example / none ×2, host-11.example / none ×1. +0 without Cloudflare signs.',
  });
  // a new hour of new pairs: ten more warn at once
  for (let i = 14; i <= 25; i++) warnings.warn(secretFailure('ten new', `host-${i}.example`, null));
  assert.equal(got.length, 21);
  // an hourly line names 10 pairs and counts the rest
  for (let i = 1; i <= 25; i++) warnings.warn(secretFailure('ten new', `host-${i}.example`, null));
  time.tick(HOUR);
  warnings.warn(secretFailure('ten new', 'host-1.example', null));
  assert.equal(got.length, 22);
  assert.equal(got[21]!.count, 28);
  // ties keep the order the pairs were first seen in
  assert.equal(
    got[21]!.message,
    `requests with cf-ray failed the secret: host-1.example / none ×2, host-24.example / none ×2, host-25.example / none ×2, ${[2, 3, 4, 5, 6, 7, 8]
      .map((i) => `host-${i}.example / none ×1`)
      .join(', ')}, 15 more ×15. +0 without Cloudflare signs.`,
  );
});

test('secret-rule-missing: past 1,000 stored pairs, new pairs are counted under "other" and never said alone', () => {
  forgetWarnings();
  const time = clock();
  const got: ClientIpWarning[] = [];
  const warnings = createWarnings((warning) => void got.push(warning), { now: time.now });
  for (let i = 0; i < 1000; i++) {
    warnings.warn(secretFailure('cap', `cap-${i}.example`, null));
    if (i % 10 === 9) time.tick(HOUR);
  }
  assert.equal(got.length, 1000);
  // the hour since the group's last line is long over, so the first pair past the cap goes out in an hourly line
  warnings.warn(secretFailure('cap', 'cap-1000.example', null));
  warnings.warn(secretFailure('cap', 'cap-1001.example', 'zone.example'));
  // a scope of its own shares the code's cap
  warnings.warn(secretFailure('cap, another scope', 'cap-1002.example', null));
  time.tick(HOUR);
  warnings.warn(secretFailure('cap', 'cap-1003.example', null));
  warnings.warn(secretFailure('cap, another scope', 'cap-1004.example', null));
  assert.deepEqual(
    got.slice(1000).map((warning) => ({ ...warning })),
    [
      { code: 'secret-rule-missing', count: 1, message: 'requests with cf-ray failed the secret: other ×1. +0 without Cloudflare signs.' },
      { code: 'secret-rule-missing', count: 2, message: 'requests with cf-ray failed the secret: other ×2. +0 without Cloudflare signs.' },
      { code: 'secret-rule-missing', count: 2, message: 'requests with cf-ray failed the secret: other ×2. +0 without Cloudflare signs.' },
    ],
  );
  forgetWarnings();
});

/** An edge-address event for a Worker on `zone`. */
function workerCall(scope: string, zone: string | null) {
  return {
    code: 'edge-address',
    variant: 'worker',
    scope,
    cfWorker: zone,
    message: (shownZone: string) => `a Worker on zone ${shownZone} is calling.`,
    summary: (listing: string) => `Workers on more zones are calling: ${listing}.`,
  } as const;
}

test('edge-address from a Worker: once per zone, at most 10 new zones an hour, the rest in one line an hour', (t) => {
  const lines: unknown[] = [];
  t.mock.method(console, 'warn', (line: unknown) => void lines.push(line));
  const time = clock();
  const warnings = createWarnings(undefined, { now: time.now });
  for (let i = 1; i <= 12; i++) warnings.warn(workerCall('zones', `Zone-${i}.example`));
  // said zones are never counted again; the waiting ones are
  for (let i = 1; i <= 12; i++) warnings.warn(workerCall('zones', `zone-${i}.example`));
  assert.equal(lines.length, 10);
  assert.equal(lines[0], '@kldzj/client-ip [edge-address, Worker]: a Worker on zone zone-1.example is calling.');
  time.tick(HOUR);
  warnings.warn(workerCall('zones', 'zone-1.example'));
  assert.deepEqual(lines.slice(10), ['@kldzj/client-ip [edge-address, Worker]: Workers on more zones are calling: zone-11.example ×2, zone-12.example ×2.']);
  // each zone was said once: nothing more, however long
  time.tick(5 * HOUR);
  for (let i = 1; i <= 12; i++) warnings.warn(workerCall('zones', `zone-${i}.example`));
  assert.equal(lines.length, 11);
});

test('edge-address from a Worker: a function sink gets the zone in cfWorker, and the hourly line the first zone it lists', () => {
  const time = clock();
  const got: ClientIpWarning[] = [];
  const warnings = createWarnings((warning) => void got.push(warning), { now: time.now });
  for (let i = 1; i <= 11; i++) warnings.warn(workerCall('zone fields', `fields-${i}.example`));
  time.tick(HOUR);
  warnings.warn(workerCall('zone fields', 'fields-1.example'));
  assert.deepEqual({ ...got[0] }, { code: 'edge-address', cfWorker: 'fields-1.example', count: 1, message: 'a Worker on zone fields-1.example is calling.' });
  assert.deepEqual({ ...got[10] }, { code: 'edge-address', cfWorker: 'fields-11.example', count: 1, message: 'Workers on more zones are calling: fields-11.example ×1.' });
});

/**
 * Another copy of the library, as an app that loads two builds or two versions has: every module of src/ loaded again,
 * with module state of its own, which finds the registry on globalThis.
 */
function anotherCopy(): typeof import('../src/warnings') {
  const src = join(__dirname, '..', 'src');
  const ours = Object.keys(require.cache).filter((file) => file.startsWith(src));
  const saved = ours.map((file) => [file, require.cache[file]] as const);
  for (const file of ours) delete require.cache[file];
  try {
    return require(join(src, 'warnings.js')) as typeof import('../src/warnings');
  } finally {
    for (const [file, module] of saved) require.cache[file] = module;
  }
}

test('copies of the library share what warnings remember, through the registry on globalThis', () => {
  const copy = anotherCopy();
  assert.notEqual(copy.createWarnings, createWarnings);
  const time = clock();
  const got: string[] = [];
  const ours = createWarnings((warning) => void got.push(`ours: ${warning.message} ×${warning.count}`), { now: time.now });
  const theirs = copy.createWarnings((warning) => void got.push(`theirs: ${warning.message} ×${warning.count}`), { now: time.now });
  ours.warn({ code: 'misconfigured', reason: 'missing', scope: 'copies', message: 'missing.' });
  theirs.warn({ code: 'misconfigured', reason: 'missing', scope: 'copies', message: 'missing.' });
  theirs.warn({ code: 'edge-address', variant: 'address', scope: 'copies', message: 'an edge address.' });
  ours.warn({ code: 'edge-address', variant: 'address', scope: 'copies', message: 'an edge address.' });
  time.tick(HOUR);
  theirs.warn({ code: 'misconfigured', reason: 'missing', scope: 'copies', message: 'missing.' });
  assert.deepEqual(got, ['ours: missing. ×1', 'theirs: an edge address. ×1', 'theirs: missing. ×2']);
  // forgetting is shared too
  copy.forgetWarnings();
  ours.warn({ code: 'edge-address', variant: 'address', scope: 'copies', message: 'an edge address.' });
  assert.equal(got.at(-1), 'ours: an edge address. ×1');
});

test('a message stays on one line: line breaks and other control characters are escaped', (t) => {
  const lines: unknown[] = [];
  t.mock.method(console, 'warn', (line: unknown) => void lines.push(line));
  const got: ClientIpWarning[] = [];
  const time = clock();
  const message = 'one\nline\r only\u001b[31m, tab\there.';
  createWarnings((warning) => void got.push(warning), { now: time.now }).warn({ code: 'private-answer', scope: 'one line, sink', message });
  createWarnings(undefined, { now: time.now }).warn({ code: 'private-answer', scope: 'one line, console', message });
  const safe = 'one\\u000aline\\u000d\\u2028only\\u001b[31m, tab\\u0009here.';
  assert.equal(got[0]!.message, safe);
  assert.deepEqual(lines, [`@kldzj/client-ip [private-answer]: ${safe}`]);
});

test('a sink that throws on one line still gets the next one the same occurrence sends', () => {
  const time = clock();
  const got: string[] = [];
  const warnings = createWarnings(
    (warning) => {
      got.push(warning.message);
      if (warning.count === 1) throw new Error('a sink that fails on first lines');
    },
    { now: time.now },
  );
  warnings.warn(secretFailure('throwing sink', 'a.example', null));
  warnings.warn(secretFailure('throwing sink', 'a.example', null));
  time.tick(HOUR);
  // this occurrence sends two lines: the new pair at once, then the hourly line
  warnings.warn(secretFailure('throwing sink', 'b.example', null));
  assert.deepEqual(got, [
    'a request with cf-ray failed the secret (a.example / none).',
    'a request with cf-ray failed the secret (b.example / none).',
    'requests with cf-ray failed the secret: a.example / none ×1. +0 without Cloudflare signs.',
  ]);
});
