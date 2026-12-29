import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import { ClientIpConfigError, type ClientIpWarning } from '../src/errors';
import { proxies, proxy } from '../src/hops/proxy';
import { ipRanges, rangesFromEnv } from '../src/ranges';
import type { RequestLike } from '../src/request';
import { forgetWarnings } from '../src/warnings';
import { edge, fakeSecret, SECRET } from './helpers/hops';

// The instance: the bare call, bucket(), within(), internal(), and the warnings the walk sends.

const quiet = { onWarning: false } as const;
const peer = (address: string) => ({ peer: { address } });
const loopback = peer('127.0.0.1');
const nginx = (options: object = quiet) => createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' })], ...options });
const behindLb = (options: object = quiet) =>
  createClientIp({ chain: [proxy({ name: 'lb', writes: 'x-forwarded-for', at: '192.0.2.10' }), proxies({ at: '10.42.0.0/16' })], ...options });

/** A sink that keeps every warning. */
function collect(): { warnings: ClientIpWarning[]; onWarning: (warning: ClientIpWarning) => void } {
  const warnings: ClientIpWarning[] = [];
  return { warnings, onWarning: (warning) => void warnings.push(warning) };
}

test('chain [] answers the peer supplied by the app', () => {
  const clientIp = createClientIp({ chain: [], ...quiet });
  const request = new Request('https://app.example/', { headers: { 'x-forwarded-for': '1.2.3.4' } });
  const peer = { address: '198.51.100.7' };
  assert.equal(clientIp(request, { peer }), '198.51.100.7');
  assert.equal(clientIp.bucket(request, { peer }), '198.51.100.7');
  const explained = clientIp.explain(request, { peer });
  assert.equal(explained.kind, 'known');
  assert.equal(explained.kind === 'known' && explained.trust, 'checked');
  assert.equal(explained.kind === 'known' && explained.anchor, 'peer');
  assert.equal(explained.kind === 'known' && explained.header, undefined);
});

test('the instance is a frozen function with its helpers', () => {
  const clientIp = nginx();
  assert.equal(typeof clientIp, 'function');
  assert.ok(Object.isFrozen(clientIp));
  for (const name of ['bucket', 'within', 'internal', 'explain', 'describe'] as const) assert.equal(typeof clientIp[name], 'function', name);
});

test('the bare call returns only usable answers: checked, and not private unless privateVisitors', () => {
  const headers = (xff: string) => ({ headers: { 'x-forwarded-for': xff } });
  assert.equal(nginx()(headers('198.51.100.7'), loopback), '198.51.100.7');
  // declared: a group vouches for nothing
  assert.equal(behindLb()(headers('198.51.100.7, 192.0.2.10'), peer('10.42.0.9')), undefined);
  // private, loopback, link-local and CGNAT answers
  for (const address of ['172.18.0.1', '10.1.2.3', '127.0.0.2', '169.254.1.1', '100.64.0.1', 'fd00::1', 'fe80::1', '::1']) {
    assert.equal(nginx()(headers(address), loopback), undefined, address);
    assert.equal(nginx({ ...quiet, privateVisitors: true })(headers(address), loopback), address, address);
  }
  // unknown
  assert.equal(nginx()(headers('198.51.100.7'), peer('203.0.113.1')), undefined);
});

test('bucket(): the key, ipv6Prefix, internal, unverified:peer:<key> and unknown:<reason>', () => {
  const headers = (xff: string) => ({ headers: { 'x-forwarded-for': xff } });
  assert.equal(nginx().bucket(headers('198.51.100.7'), loopback), '198.51.100.7');
  assert.equal(nginx().bucket(headers('2001:db8:aaaa:bbbb:cccc::1'), loopback), '2001:db8:aaaa:bbbb::/64');
  assert.equal(nginx({ ...quiet, ipv6Prefix: 56 }).bucket(headers('2001:db8:aaaa:bbbb:cccc::1'), loopback), '2001:db8:aaaa:bb00::/56');
  assert.equal(nginx({ ...quiet, ipv6Prefix: 128 }).bucket(headers('2001:db8:aaaa:bbbb:cccc::1'), loopback), '2001:db8:aaaa:bbbb:cccc::1/128');
  // a declared answer uses its peer, a checked private answer keeps its address key
  assert.equal(behindLb().bucket(headers('198.51.100.7, 192.0.2.10'), peer('10.42.0.9')), 'peer:10.42.0.9');
  assert.equal(nginx().bucket(headers('10.1.2.3'), loopback), '10.1.2.3');
  assert.equal(behindLb().bucket(headers('10.42.3.3'), peer('10.42.0.9')), 'internal');
  assert.equal(nginx().bucket(headers('198.51.100.7'), peer('203.0.113.1')), 'unknown:peer-check-failed');
  assert.equal(nginx().bucket(headers('nope'), loopback), 'unknown:not-an-ip');
  // a report-only secret that failed: the answer keeps a bucket apart from the real visitor's
  const soft = createClientIp({ chain: [edge({ secret: fakeSecret('x-origin-auth', { enforce: false }) })], ...quiet });
  const forged = { headers: { 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.7', 'x-origin-auth': 'a guess' } };
  assert.equal(soft.bucket(forged, peer('104.16.0.1')), 'unverified:peer:104.16.0.1');
  assert.equal(soft(forged, peer('104.16.0.1')), undefined);
  assert.equal(soft.bucket({ headers: { ...forged.headers, 'x-origin-auth': SECRET } }, peer('104.16.0.1')), '198.51.100.7');
});

test('within(): usable answers inside IpRanges or a rangesFromEnv() list; never a declared or private one', () => {
  const headers = (xff: string) => ({ headers: { 'x-forwarded-for': xff } });
  const ranges = ipRanges('198.51.100.0/24, 2001:db8::/32');
  assert.equal(nginx().within(headers('198.51.100.7'), ranges, loopback), true);
  assert.equal(nginx().within(headers('2001:db8::7'), ranges, loopback), true);
  assert.equal(nginx().within(headers('203.0.113.7'), ranges, loopback), false);
  assert.equal(behindLb().within(headers('198.51.100.7, 192.0.2.10'), ranges, peer('10.42.0.9')), false);
  assert.equal(nginx().within(headers('10.1.2.3'), ipRanges('10.0.0.0/8'), loopback), false);
  assert.equal(nginx({ ...quiet, privateVisitors: true }).within(headers('10.1.2.3'), ipRanges('10.0.0.0/8'), loopback), true);
  assert.equal(behindLb().within(headers('10.42.3.3'), ipRanges('10.0.0.0/8'), peer('10.42.0.9')), false);

  process.env.KLDZJ_CORE_TEST_ADMINS = '198.51.100.7, 2001:db8::/48';
  const admins = rangesFromEnv('KLDZJ_CORE_TEST_ADMINS');
  assert.equal(nginx().within(headers('198.51.100.7'), admins, loopback), true);
  assert.equal(nginx().within(headers('198.51.100.8'), admins, loopback), false);
  delete process.env.KLDZJ_CORE_TEST_ADMINS;
  // read once, at first use
  assert.equal(nginx().within(headers('2001:db8:0:1::1'), admins, loopback), true);
});

test("within() with a rangesFromEnv() list that is unset is false, and warns 'misconfigured' with the variable", () => {
  forgetWarnings();
  const { warnings, onWarning } = collect();
  const clientIp = nginx({ onWarning });
  const unset = rangesFromEnv('KLDZJ_CORE_TEST_UNSET');
  for (let i = 0; i < 3; i++) assert.equal(clientIp.within({ headers: { 'x-forwarded-for': '198.51.100.7' } }, unset, loopback), false);
  assert.equal(warnings.length, 1);
  assert.equal(warnings[0]!.code, 'misconfigured');
  assert.equal(warnings[0]!.variable, 'KLDZJ_CORE_TEST_UNSET');
  // a request without a usable answer never reads the list
  assert.equal(clientIp.within({ headers: {} }, rangesFromEnv('KLDZJ_CORE_TEST_UNSET_2'), loopback), false);
  assert.deepEqual(
    warnings.map((warning) => warning.variable ?? warning.reason),
    ['KLDZJ_CORE_TEST_UNSET', 'missing'],
  );
});

test('internal(): a request that started inside the group, nothing else', () => {
  assert.equal(behindLb().internal({ headers: { 'x-forwarded-for': '10.42.3.3' } }, peer('10.42.0.9')), true);
  assert.equal(behindLb().internal({ headers: {} }, peer('10.42.0.9')), true);
  assert.equal(behindLb().internal({ headers: { 'x-forwarded-for': '198.51.100.7, 192.0.2.10' } }, peer('10.42.0.9')), false);
  assert.equal(behindLb().internal({ headers: { 'x-forwarded-for': '10.42.3.3' } }, peer('203.0.113.1')), false);
  assert.equal(nginx().internal({ headers: { 'x-forwarded-for': '10.1.2.3' } }, loopback), false);
});

test("'misconfigured': the reason, the chain, the hint, a visitor's global address masked; then hourly with a count", () => {
  forgetWarnings();
  const { warnings, onWarning } = collect();
  const clientIp = createClientIp({
    chain: [proxy({ name: 'cdn', writes: 'x-forwarded-for', at: '192.0.2.0/24' }), proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' })],
    onWarning,
  });
  // a request that skipped cdn: the visitor's address stands where cdn's should
  for (let i = 0; i < 5; i++) assert.equal(clientIp.bucket({ headers: { 'x-forwarded-for': '8.8.4.4' } }, loopback), 'unknown:hop-check-failed');
  // cdn's /24 anchors nothing, so the instance also says once that it can never answer 'checked'
  assert.deepEqual(
    warnings.map((item) => item.code),
    ['never-checked', 'misconfigured'],
  );
  const warning = warnings[1];
  assert.equal(warning!.code, 'misconfigured');
  assert.equal(warning!.reason, 'hop-check-failed');
  assert.equal(
    warning!.message,
    "in chain [cdn, nginx], x-forwarded-for[-1] is 8.8.4.x, a global address outside 192.0.2.0/24, where hop 1 (cdn)'s address should be. An undeclared hop between hop 1 (cdn) and the app, a hop missing from the path, or a request that bypassed hop 1 (cdn)?",
  );
  // explain() shows the address in full: it is for the app's own logs
  const explained = clientIp.explain({ headers: { 'x-forwarded-for': '8.8.4.4' } }, loopback);
  assert.ok(explained.kind === 'unknown' && explained.message.includes('8.8.4.4'), explained.summary);
  // a hop that writes garbage is misconfigured too, like every record failure
  forgetWarnings();
  clientIp.bucket({ headers: { 'x-forwarded-for': 'garbage, 192.0.2.5' } }, loopback);
  assert.deepEqual(
    warnings.map((item) => item.reason),
    [undefined, 'hop-check-failed', 'not-an-ip'],
  );
  // a failed secret is the secret's to report ('secret-rule-missing'), never 'misconfigured'
  forgetWarnings();
  const secret = fakeSecret('x-origin-auth');
  const sink = collect();
  const cf = createClientIp({ chain: [edge({ secret })], onWarning: sink.onWarning });
  assert.equal(cf.bucket({ headers: { 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.7' } }, peer('104.16.0.1')), 'unknown:secret-failed');
  assert.equal(sink.warnings.length, 0);
  assert.equal(secret.failures.length, 1);
});

test("'private-answer': the first private answer warns, with what to do; privateVisitors silences it", () => {
  forgetWarnings();
  const { warnings, onWarning } = collect();
  const clientIp = createClientIp({ chain: [proxy({ name: 'traefik-like', writes: 'x-forwarded-for', at: 'loopback' })], onWarning });
  for (let i = 0; i < 3; i++) clientIp({ headers: { 'x-forwarded-for': '172.18.0.1' } }, loopback);
  assert.equal(warnings.length, 1);
  assert.equal(warnings[0]!.code, 'private-answer');
  assert.match(warnings[0]!.message, /^hop 1 \(traefik-like\) recorded 172\.18\.0\.1, a private address\. If your visitors come from the internet, something relays them from a gateway: docker-proxy/);
  assert.match(warnings[0]!.message, /set privateVisitors: true\.$/);
  const lan = collect();
  createClientIp({ chain: [proxy({ name: 'lan', writes: 'x-forwarded-for', at: 'loopback' })], privateVisitors: true, onWarning: lan.onWarning })({ headers: { 'x-forwarded-for': '172.18.0.1' } }, loopback);
  assert.deepEqual(lan.warnings, []);
});

test("'proxy-suspected': chain [] reached from loopback or a private peer with forwarding headers", () => {
  forgetWarnings();
  const { warnings, onWarning } = collect();
  const clientIp = createClientIp({ chain: [], onWarning });
  assert.equal(clientIp({ headers: { 'x-forwarded-for': '198.51.100.7' } }, loopback), undefined);
  assert.deepEqual(
    warnings.map((warning) => [warning.code, warning.message]),
    [
      [
        'proxy-suspected',
        "chain [] received a request from 127.0.0.1 with x-forwarded-for. A client or framework can add forwarding headers to a direct request. If nginx forwards to the app, configure proxy() with at: 'loopback' and the header nginx writes.",
      ],
    ],
  );
  forgetWarnings();
  warnings.length = 0;
  clientIp({ headers: { 'x-real-ip': '198.51.100.7' } }, peer('10.0.0.5'));
  assert.equal(warnings[0]!.message, "chain [] received a request from 10.0.0.5 with x-real-ip. A client or framework can add forwarding headers to a direct request. If nginx forwards to the app, configure proxy() with at: '10.0.0.5' and the header nginx writes.");
  // with cf-connecting-ip it is the edge guard's, which names the tunnel instead
  forgetWarnings();
  warnings.length = 0;
  clientIp({ headers: { 'cf-connecting-ip': '198.51.100.7' } }, peer('10.0.0.5'));
  assert.equal(warnings[0]!.code, 'edge-address');
  assert.match(warnings[0]!.message, /cloudflareTunnel\(\{ at: '10\.0\.0\.5', originSecret \}\)/);
  // without forwarding headers it is a private answer
  forgetWarnings();
  warnings.length = 0;
  clientIp({ headers: {} }, loopback);
  assert.equal(warnings[0]!.code, 'private-answer');
});

/** A Node.js request as Next.js hands it to a Pages Router API route after a direct connection from `address`. */
function nextDirect(address: string, xff: string | string[] = address): { socket: { remoteAddress: string }; headers: Record<string, string | string[]> } {
  return {
    socket: { remoteAddress: address },
    headers: { host: 'localhost:3000', 'x-forwarded-host': 'localhost:3000', 'x-forwarded-port': '3000', 'x-forwarded-proto': 'http', 'x-forwarded-for': xff },
  };
}

/** The codes of the warnings one request gives on a fresh chain []. */
function directWarnings(request: RequestLike): string[] {
  forgetWarnings();
  const { warnings, onWarning } = collect();
  createClientIp({ chain: [], onWarning }).bucket(request);
  return warnings.map(({ code }) => code);
}

test('a direct request whose x-forwarded-for a framework filled with the socket peer gets the private-answer warning', () => {
  const buckets = [['127.0.0.1', '127.0.0.1'], ['::1', '::/64'], ['10.0.0.5', '10.0.0.5'], ['fd00::5', 'fd00::/64']] as const;
  for (const [address, bucket] of buckets) {
    forgetWarnings();
    const request = nextDirect(address);
    const { warnings, onWarning } = collect();
    const clientIp = createClientIp({ chain: [], onWarning });
    assert.equal(clientIp(request), undefined);
    assert.equal(clientIp.bucket(request), bucket);
    const answer = clientIp.explain(request);
    assert.equal(answer.kind, 'known');
    assert.deepEqual([answer.ip, answer.trust, answer.anchor, answer.header, answer.usable], [address, 'checked', 'peer', undefined, false]);
    assert.deepEqual(warnings.map(({ code }) => code), ['private-answer'], address);
    assert.match(warnings[0]!.message, new RegExp(`^the peer is ${address.replace(/\./g, '\\.')}, a (loopback|private) address\\.`));

    forgetWarnings();
    const allowed = collect();
    const direct = createClientIp({ chain: [], privateVisitors: true, onWarning: allowed.onWarning });
    assert.equal(direct(request), address);
    assert.deepEqual(allowed.warnings, []);
  }
});

test('an IPv4-mapped peer and its IPv4 address in x-forwarded-for are the same address', () => {
  // a dual-stack listener reports an IPv4 client as ::ffff:a.b.c.d, which Next.js copies as it is
  assert.deepEqual(directWarnings(nextDirect('::ffff:127.0.0.1')), ['private-answer']);
  assert.deepEqual(directWarnings(nextDirect('::ffff:127.0.0.1', '127.0.0.1')), ['private-answer']);
  assert.deepEqual(directWarnings(nextDirect('127.0.0.1', '::ffff:127.0.0.1')), ['private-answer']);
  assert.deepEqual(directWarnings(nextDirect('::ffff:10.0.0.5', '10.0.0.5')), ['private-answer']);
});

test("an undeclared proxy whose client shares the peer's address gets 'proxy-suspected' at the first other client", () => {
  // nginx on the app's host, tested with curl on loopback, then reached from another address
  const viaNginx = (client: string): RequestLike => ({
    socket: { remoteAddress: '127.0.0.1' },
    headers: { host: 'localhost', 'x-forwarded-for': client, 'x-forwarded-proto': 'http' },
  });
  forgetWarnings();
  const { warnings, onWarning } = collect();
  const clientIp = createClientIp({ chain: [], onWarning });
  clientIp.bucket(viaNginx('127.0.0.1'));
  clientIp.bucket(viaNginx('127.0.0.1'));
  assert.deepEqual(warnings.map(({ code }) => code), ['private-answer']);
  clientIp.bucket(viaNginx('127.0.0.2'));
  assert.deepEqual(warnings.map(({ code }) => code), ['private-answer', 'proxy-suspected']);
});

test("'proxy-suspected' still fires when the forwarding headers record more than the peer itself", () => {
  const cases: [string, RequestLike][] = [
    ['one entry for another address', nextDirect('127.0.0.1', '198.51.100.7')],
    ['one entry for another loopback address', nextDirect('127.0.0.1', '127.0.0.2')],
    ['one IPv6 entry for an IPv4 peer', nextDirect('127.0.0.1', '::1')],
    ['several entries ending in the peer', nextDirect('127.0.0.1', '198.51.100.7, 127.0.0.1')],
    ['the peer twice', nextDirect('127.0.0.1', '127.0.0.1, 127.0.0.1')],
    ['two lines with the peer', nextDirect('127.0.0.1', ['127.0.0.1', '127.0.0.1'])],
    ['an empty element after the peer', nextDirect('127.0.0.1', '127.0.0.1,')],
    ['the peer with a port', nextDirect('127.0.0.1', '127.0.0.1:3000')],
    ['an entry that is not an address', nextDirect('127.0.0.1', 'unknown')],
    ['an empty header', nextDirect('127.0.0.1', '')],
    ['the peer and x-real-ip', { ...nextDirect('127.0.0.1'), headers: { ...nextDirect('127.0.0.1').headers, 'x-real-ip': '198.51.100.7' } }],
    ['forwarded naming the peer', { socket: { remoteAddress: '127.0.0.1' }, headers: { forwarded: 'for=127.0.0.1' } }],
    ['x-real-ip naming the peer', { socket: { remoteAddress: '10.0.0.5' }, headers: { 'x-real-ip': '10.0.0.5' } }],
  ];
  for (const [name, request] of cases) assert.deepEqual(directWarnings(request), ['proxy-suspected'], name);
});

test("'header-pitfall': a proxy writing a header its product keeps from the visitor warns once, at first use", () => {
  forgetWarnings();
  const { warnings, onWarning } = collect();
  const clientIp = createClientIp({ chain: [proxy({ name: 'fastly', writes: 'fastly-client-ip', at: 'unchecked' })], onWarning });
  assert.equal(warnings.length, 0);
  for (let i = 0; i < 3; i++) clientIp({ headers: { 'fastly-client-ip': '198.51.100.7' } });
  assert.deepEqual(
    warnings.map((warning) => warning.code),
    ['header-pitfall'],
  );
  assert.match(warnings[0]!.message, /fastly-client-ip/);
});

test('onWarning: false sends nothing; a throwing sink costs no answer', () => {
  forgetWarnings();
  assert.equal(createClientIp({ chain: [], onWarning: false })({ headers: { 'x-forwarded-for': '1.2.3.4' } }, loopback), undefined);
  const throwing = createClientIp({
    chain: [],
    onWarning: () => {
      throw new Error('sink');
    },
  });
  assert.equal(throwing.bucket({ headers: { 'x-forwarded-for': '1.2.3.4' } }, loopback), '127.0.0.1');
});

test('describe() checks every rangesFromEnv() made so far: the unset ones above fail it', () => {
  assert.throws(
    () => nginx().describe(),
    (error: unknown) => error instanceof ClientIpConfigError && error.issues.some((issue) => issue.where === 'KLDZJ_CORE_TEST_UNSET'),
  );
});
