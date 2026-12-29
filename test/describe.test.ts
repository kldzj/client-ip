import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ADDRESS_CLASSES_DATE } from '../src/address-classes';
import { createClientIp } from '../src/client-ip';
import { CLOUDFLARE_DATE } from '../src/data/cloudflare';
import { ClientIpConfigError } from '../src/errors';
import { failure } from '../src/hop';
import { proxies, proxy } from '../src/hops/proxy';
import { addEnvRanges } from '../src/internal/registry';
import { rangesFromEnv } from '../src/ranges';
import { edge, fakeSecret, hop, platform, SECRET, secretProxy } from './helpers/hops';

// describe(): the boot log. What is read, what vouches, what is assumed, and the snapshot dates; it runs the first-use
// checks and every rangesFromEnv() made so far, and throws one ClientIpConfigError for whatever fails.
//
// The tests that pin whole outputs come first: rangesFromEnv() registers for the whole process, so the tests that make
// some come last.

const silent = { onWarning: false } as const;
const dates = `address classes of ${ADDRESS_CLASSES_DATE} · Cloudflare list of ${CLOUDFLARE_DATE}`;
const buckets = "  buckets   Declared visitors share a 'peer:<key>' bucket per peer key, or one 'declared' bucket without a peer key.";
const guard =
  "  guard     no Cloudflare hop: a request with cf-connecting-ip, cf-ray or cf-worker, or answered from Cloudflare's ranges, is unknown 'edge-address'.";

test('address mode describes only the declared side of a mixed deployment', () => {
  const clientIp = createClientIp({
    chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })],
    declaredBuckets: 'address',
    ...silent,
  });
  const request = new Headers({ 'x-real-ip': '198.51.100.7' });
  assert.equal(clientIp.bucket(request, { peer: { address: '127.0.0.1' } }), '198.51.100.7');
  assert.equal(clientIp.bucket(request), 'declared:198.51.100.7');
  assert.match(clientIp.describe(), /buckets +For declared answers, bucket\(\) uses 'declared:<key>'/);
});

test('chain [] can use the socket or a peer passed by the application', () => {
  assert.equal(
    createClientIp({ chain: [], ...silent }).describe(),
    [
      '@kldzj/client-ip: chain [], no HTTP proxy hops',
      '  visitor   ← the address from the request socket or the peer you supply',
      "  checked   by the peer. Without a peer address the answer is unknown ('no-peer').",
      guard,
      "  buckets   The checked visitor's address key, or 'unknown:<reason>'.",
      `  ranges    ${dates}`,
    ].join('\n'),
  );
});

test("a proxy at 'loopback': checked by the peer, declared without one, and loopback is an assumption", () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })], ...silent });
  assert.equal(
    clientIp.describe(),
    [
      '@kldzj/client-ip: 1 hop, internet first',
      '  1 nginx   sets x-real-ip · at loopback',
      '  visitor   ← x-real-ip, which hop 1 (nginx) sets',
      '  checked   by the peer: hop 1 (nginx) connects from loopback, on runtimes that hand over the peer. Without a peer (Next.js route handlers, Server Actions, middleware): declared.',
      "  assumes   hop 1 (nginx) at 'loopback': anything else that connects from loopback on this host can pose as it (ssh -R/-L forwards, socat, Tailscale serve, a cloudflared on the host, rootless Docker's port forwarder, any local process).",
      guard,
      buckets,
      `  ranges    ${dates}`,
    ].join('\n'),
  );
});

test('proxies(): the group line, never checked, and the internal result with no witness to rule it out', () => {
  const clientIp = createClientIp({ chain: [proxy({ name: 'lb', writes: 'x-forwarded-for', at: '192.0.2.10' }), proxies({ name: 'pod network', at: '10.42.0.0/16' })], ...silent });
  assert.equal(
    clientIp.describe(),
    [
      '@kldzj/client-ip: 2 hops, internet first',
      '  1 lb            appends x-forwarded-for · at 192.0.2.10',
      '  2 pod network   any number of proxies at 10.42.0.0/16, each appending x-forwarded-for',
      '  visitor   ← x-forwarded-for, the entry hop 1 (lb) appends',
      "  checked   never: hop 2 (pod network) is a group, any number of proxies inside 10.42.0.0/16, which proves nothing about who wrote what. Every visitor address is 'declared', so clientIp() returns undefined and within() returns false.",
      '  internal  x-forwarded-for ends inside 10.42.0.0/16, and nothing could show it passed hop 1 (lb) (an origin secret there would).',
      "            Declared: whatever reaches the app's port can claim it; NodePort/LoadBalancer SNAT or a hostPort lets the internet in.",
      guard,
      buckets,
      `  ranges    ${dates}`,
    ].join('\n'),
  );
});

test("an edge's secret vouches for a chain with witnesses that rule out the internal result", () => {
  const traefik = hop({ name: 'traefik', named: 'traefik', writes: { list: 'x-forwarded-for' }, notes: ['PROXY protocol trusted only from the load balancer.'] });
  const secret = { ...fakeSecret('x-origin-auth'), source: 'from CF_ORIGIN_SECRET' };
  const clientIp = createClientIp({ chain: [edge({ secret }), traefik, proxies({ name: 'pod network', at: '10.42.0.0/16' })], ...silent });
  const list = `Cloudflare (list of ${CLOUDFLARE_DATE})`;
  assert.equal(
    clientIp.describe(),
    [
      '@kldzj/client-ip: 3 hops, internet first',
      `  1 edge          sets cf-connecting-ip, appends x-forwarded-for · at ${list}`,
      '  2 traefik       appends x-forwarded-for · covered by hop 3',
      '                  PROXY protocol trusted only from the load balancer.',
      '  3 pod network   any number of proxies at 10.42.0.0/16, each appending x-forwarded-for',
      "  visitor   ← cf-connecting-ip, cross-checked with hop 1 (edge)'s x-forwarded-for entry",
      "  checked   by a valid origin secret x-origin-auth from CF_ORIGIN_SECRET (enforced), which hop 1 (edge) sets. Without it: unknown.",
      '  internal  x-forwarded-for ends inside 10.42.0.0/16 and none of x-origin-auth, cf-connecting-ip, cf-ray is present.',
      "            Declared: whatever reaches the app's port can claim it; NodePort/LoadBalancer SNAT or a hostPort lets the internet in.",
      '  assumes   hop 2 (traefik) as the README lists it under "Each named hop assumes".',
      buckets,
      `  ranges    ${dates}`,
    ].join('\n'),
  );
});

test('the peer vouches outward through single addresses; a loopback address is an assumption under any name', () => {
  const chain = [proxy({ name: 'edge', writes: 'x-forwarded-for', at: '192.0.2.1' }), proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '127.0.0.1' })];
  const lines = createClientIp({ chain, ...silent }).describe().split('\n');
  assert.deepEqual(lines.slice(1, 6), [
    '  1 edge    appends x-forwarded-for · at 192.0.2.1',
    '  2 nginx   appends x-forwarded-for · at 127.0.0.1',
    '  visitor   ← x-forwarded-for, the entry hop 1 (edge) appends',
    '  checked   by the peer: hop 2 (nginx) connects from 127.0.0.1, and each hop out records the next at its single address, on runtimes that hand over the peer. Without a peer (Next.js route handlers, Server Actions, middleware): declared.',
    "  assumes   hop 2 (nginx) at 127.0.0.1, on loopback: anything else that connects from loopback on this host can pose as it (ssh -R/-L forwards, socat, Tailscale serve, a cloudflared on the host, rootless Docker's port forwarder, any local process).",
  ]);
});

test("at: 'unix' vouches by the socket file, which is an assumption", () => {
  const lines = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'unix' })], ...silent }).describe().split('\n');
  assert.deepEqual(lines.slice(1, 5), [
    '  1 nginx   sets x-real-ip · over a Unix socket',
    '  visitor   ← x-real-ip, which hop 1 (nginx) sets',
    '  checked   by the peer: hop 1 (nginx) connects over the Unix socket, on runtimes that hand over the peer. Without a peer (Next.js route handlers, Server Actions, middleware): declared.',
    "  assumes   hop 1 (nginx) at 'unix': anything that can open the socket file can pose as it. Give the file a mode that admits only the proxy's user, and listen only on the socket, since a peer passed without an address (Bun's requestIP() on a closed TCP request) counts as it.",
  ]);
});

test("'unchecked' and a missing at are assumptions, and stop the proof; privateVisitors is one too", () => {
  const chain = [proxy({ name: 'cdn', writes: 'x-forwarded-for', at: 'unchecked' }), proxy({ name: 'nginx', writes: 'x-forwarded-for' })];
  const lines = createClientIp({ chain, privateVisitors: true, ...silent }).describe().split('\n');
  assert.deepEqual(lines.slice(1, 9), [
    "  1 cdn     appends x-forwarded-for · at 'unchecked'",
    "  2 nginx   appends x-forwarded-for · no at: its peer isn't checked",
    '  visitor   ← x-forwarded-for, the entry hop 1 (cdn) appends',
    "  checked   never: hop 1 (cdn) is at: 'unchecked'. Every visitor address is 'declared', so clientIp() returns undefined and within() returns false.",
    "  assumes   hop 1 (cdn) at 'unchecked': a request that bypasses or loses hop 1 (cdn) chooses the answer.",
    "            hop 2 (nginx) has no at: anything that reaches the app's port can pose as hop 2 (nginx).",
    '            privateVisitors: private, loopback, link-local and CGNAT answers are usable, as on a LAN or VPN.',
    guard,
  ]);
});

test("a report-only secret that doesn't vouch for hop 1 still affects the bucket", () => {
  const inner = secretProxy({ name: 'traefik', writes: 'x-forwarded-for', at: '10.0.0.0/8', secret: { ...fakeSecret('x-proxy-auth', { enforce: false }), source: 'from PROXY_SECRET' } });
  const lines = createClientIp({ chain: [edge(), inner], ...silent }).describe().split('\n');
  assert.deepEqual(lines.slice(3, 6), [
    "  visitor   ← cf-connecting-ip, cross-checked with hop 1 (edge)'s x-forwarded-for entry",
    `  checked   never: hop 1 (edge) connects from Cloudflare (list of ${CLOUDFLARE_DATE}), which every customer of that edge shares. Every visitor address is 'declared', so clientIp() returns undefined and within() returns false.`,
    "  secret    origin secret x-proxy-auth from PROXY_SECRET (REPORT-ONLY, a failed check leaves any known answer declared), which hop 2 (traefik) sets.",
  ]);
  assert.equal(lines.includes(guard), false, 'a chain with a Cloudflare hop has no edge guard');
});

test('report-only on the secret that vouches: no "Without it: unknown"', () => {
  const secret = fakeSecret('x-proxy-auth', { enforce: false });
  const lines = createClientIp({ chain: [secretProxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback', secret })], ...silent }).describe().split('\n');
  assert.equal(lines[3], "  checked   by a valid origin secret x-proxy-auth (REPORT-ONLY, a failed check leaves any known answer declared), which hop 1 (nginx) sets.");
  assert.ok(lines.some((line) => line.includes("'unverified:peer:<key>' or 'unverified' without a peer key")));
  const chain = [secretProxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback', secret })];
  assert.match(createClientIp({ chain, declaredBuckets: 'address', ...silent }).describe(), /known answers use 'unverified:<key>' instead/);
});

test('a platform: what it reads, and its first-use check, run by describe()', () => {
  assert.deepEqual(createClientIp({ chain: [platform({ onPlatform: true })], ...silent }).describe().split('\n'), [
    '@kldzj/client-ip: chain [platform], the platform is the whole chain',
    '  1 platform   the whole chain: reads x-client-ip',
    '  visitor   ← x-client-ip, as hop 1 (platform) reads them',
    "  checked   by the platform: hop 1 (platform)'s first-use check passed ✓",
    guard,
    buckets,
    `  ranges    ${dates}`,
  ]);
});

test("'next-dev' vouches only for loopback, in development", () => {
  const dev = hop({ name: 'next-dev', named: 'next-dev', kind: 'platform', position: 'alone', reads: ['x-forwarded-for', 'host'], platformCheck: () => undefined, read: () => failure('missing', 'unused') });
  const lines = createClientIp({ chain: [dev], ...silent }).describe().split('\n');
  assert.equal(lines[3], "  checked   by loopback, in development only: a loopback answer under hop 1 (next-dev)'s conditions. Any other answer is declared.");
});

test("an inner hop's secret vouches outward through hop 1's single address", () => {
  const inner = secretProxy({ name: 'traefik', writes: 'x-forwarded-for', at: '10.0.0.0/8', secret: fakeSecret('x-proxy-auth') });
  const lines = createClientIp({ chain: [proxy({ name: 'edge', writes: 'x-forwarded-for', at: '192.0.2.1' }), inner], ...silent }).describe().split('\n');
  assert.equal(lines[4], '  checked   by a valid origin secret x-proxy-auth (enforced), which hop 2 (traefik) sets, and each hop out records the next at its single address. Without it: unknown.');
});

// ---- Failures: everything at once, in one ClientIpConfigError ----

function issuesOf(run: () => unknown): readonly { where: string; message: string }[] {
  try {
    run();
  } catch (error) {
    assert.ok(error instanceof ClientIpConfigError, String(error));
    assert.match(error.message, /in describe\(\):/);
    return error.issues;
  }
  assert.fail('describe() did not throw');
}

test('an unset secret and a failed platform check throw, each under its hop, and calls answer unknown meanwhile', () => {
  const unset = fakeSecret('x-proxy-auth', { unset: "the origin secret's variable PROXY_SECRET is not set in this process." });
  const clientIp = createClientIp({ chain: [secretProxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback', secret: unset })], ...silent });
  assert.deepEqual(issuesOf(() => clientIp.describe()), [
    { where: 'hop 1 (nginx)', message: "the origin secret's variable PROXY_SECRET is not set in this process. Calls answer 'unknown:secret-unset' meanwhile." },
  ]);
  assert.equal(clientIp.bucket(new Request('http://shop.example/', { headers: { 'x-real-ip': '198.51.100.7' } }), { peer: { address: '127.0.0.1' } }), 'unknown:secret-unset');

  const elsewhere = createClientIp({ chain: [platform({ onPlatform: false })], ...silent });
  assert.deepEqual(issuesOf(() => elsewhere.describe()), [
    { where: 'hop 1 (platform)', message: "PLATFORM is not set, so this is not the platform. Calls answer 'unknown:not-on-platform' meanwhile." },
  ]);
});

test('describe() never shows a secret value', () => {
  const secret = { ...fakeSecret('x-origin-auth'), source: 'given in code' };
  const text = createClientIp({ chain: [edge({ secret })], ...silent }).describe();
  assert.match(text, /origin secret x-origin-auth given in code \(enforced\)/);
  assert.equal(text.includes(SECRET), false);
});

// rangesFromEnv() registers for the whole process: these come last, and the one that leaves a bad one behind is the last.

test('every rangesFromEnv() made so far is checked and listed', () => {
  process.env.CIP_DESCRIBE_ADMINS = '203.0.113.0/24, 2001:db8::/48';
  process.env.CIP_DESCRIBE_OFFICE = 'private';
  rangesFromEnv('CIP_DESCRIBE_ADMINS');
  rangesFromEnv('CIP_DESCRIBE_OFFICE');
  // a variable read twice (a second module calling rangesFromEnv() with the same name) is listed once
  rangesFromEnv('CIP_DESCRIBE_ADMINS');
  const lines = createClientIp({ chain: [], ...silent }).describe().split('\n');
  assert.equal(lines.at(-1), `  ranges    CIP_DESCRIBE_ADMINS ✓ · CIP_DESCRIBE_OFFICE ✓ · ${dates}`);
});

test("an unset or bad variable fails describe(), with every problem, and so does another copy's", () => {
  delete process.env.CIP_DESCRIBE_UNSET;
  process.env.CIP_DESCRIBE_BAD = '10.0.0.1/8, 300.1.2.3';
  rangesFromEnv('CIP_DESCRIBE_UNSET');
  rangesFromEnv('CIP_DESCRIBE_BAD');
  rangesFromEnv('CIP_DESCRIBE_BAD');
  // what another copy of the library records: an object with a label and a check() that throws its own error
  addEnvRanges({
    label: 'CIP_OTHER_COPY',
    check() {
      throw Object.assign(new Error('bad'), { issues: [{ where: 'CIP_OTHER_COPY', message: 'is empty.' }] });
    },
  });
  addEnvRanges({
    label: 'CIP_BROKEN',
    check() {
      throw new TypeError('oops');
    },
  });
  const unset = fakeSecret('x-proxy-auth', { unset: 'the origin secret is unset.' });
  const issues = issuesOf(() => createClientIp({ chain: [secretProxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback', secret: unset })], ...silent }).describe());
  const wheres = issues.map((issue) => issue.where);
  assert.equal(wheres[0], 'hop 1 (nginx)');
  assert.ok(wheres.includes('CIP_DESCRIBE_UNSET'), wheres.join(' | '));
  assert.equal(wheres.filter((where) => where.startsWith('CIP_DESCRIBE_BAD')).length, 2, wheres.join(' | '));
  assert.deepEqual(issues.find((issue) => issue.where === 'CIP_OTHER_COPY'), { where: 'CIP_OTHER_COPY', message: 'is empty.' });
  assert.deepEqual(issues.find((issue) => issue.where === 'CIP_BROKEN'), { where: 'CIP_BROKEN', message: 'check() failed.' });
});

test('every rangesFromEnv() of one variable is checked, though the variable is listed once: one read before it changed passes, a later one fails', () => {
  process.env.CIP_DESCRIBE_DRIFT = '192.0.2.0/24';
  const before = rangesFromEnv('CIP_DESCRIBE_DRIFT');
  assert.equal(before.has('192.0.2.1'), true);
  // a dev reload: the variable changes, and a second call reads it again
  process.env.CIP_DESCRIBE_DRIFT = 'not a range';
  const after = rangesFromEnv('CIP_DESCRIBE_DRIFT');
  rangesFromEnv('CIP_DESCRIBE_DRIFT');
  assert.throws(() => after.check(), ClientIpConfigError);
  const issues = issuesOf(() => createClientIp({ chain: [], ...silent }).describe());
  const drift = issues.filter((issue) => issue.where.startsWith('CIP_DESCRIBE_DRIFT'));
  // the two calls that read the bad value give the same problem, listed once
  assert.equal(drift.length, 1, issues.map((issue) => `${issue.where}: ${issue.message}`).join(' | '));
});
