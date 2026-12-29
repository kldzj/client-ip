import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import { ClientIpConfigError, type ClientIpWarning } from '../src/errors';
import type { Explanation, Known, Unknown } from '../src/explain';
import { caddy } from '../src/hops/caddy';
import { cloudflare, cloudflareTunnel } from '../src/hops/cloudflare';
import { proxies, proxy } from '../src/hops/proxy';
import { traefik } from '../src/hops/traefik';
import { CLOUDFLARE_DATE } from '../src/data/cloudflare';
import { ipRanges, rangesFromEnv } from '../src/ranges';
import { fromEnv } from '../src/secret';
import { forgetWarnings } from '../src/warnings';

// The hops 'cloudflare' and 'cloudflare-tunnel', through createClientIp() and its helpers: cf-connecting-ip as the
// record, the cross-check with Cloudflare's x-forwarded-for entry, the exceptions for Cloudflare's own address when the
// secret is valid, pseudo IPv4, the Worker address, `ranges`, describe(), and the README's chains with Traefik, Caddy
// or nginx inside Cloudflare.

const quiet = { onWarning: false } as const;
/** base64url, 43 characters: what `crypto.randomBytes(32).toString('base64url')` gives. */
const SECRET = 'q8Zr0dWm3Yk1Jx7Vb2Nc5Hs9Tf4Lp6Ge0Ua8Oi2Ey1R';
const originSecret = { header: 'x-origin-auth', value: SECRET };
/** Sample visitor and Cloudflare edge inside the shipped list. */
const VISITOR = '198.51.100.7';
const EDGE = '172.70.34.12';

const fetch = (headers: Record<string, string> | [string, string][]): Request => new Request('https://app.example/', { headers });

function known(explained: Explanation): Known {
  assert.equal(explained.kind, 'known', explained.summary);
  return explained as Known;
}
function unknown(explained: Explanation): Unknown {
  assert.equal(explained.kind, 'unknown', explained.summary);
  return explained as Unknown;
}

/** An instance that collects its warnings. */
function collecting(chain: unknown[], extra: Record<string, unknown> = {}) {
  forgetWarnings();
  const warnings: ClientIpWarning[] = [];
  const clientIp = createClientIp({ chain: chain as never, onWarning: (warning) => void warnings.push(warning), ...extra });
  return { clientIp, warnings };
}

// ---- cf-connecting-ip, cross-checked with Cloudflare's x-forwarded-for entry ----

test('cloudflare alone, no peer: cf-connecting-ip agreeing with x-forwarded-for[-1] is the visitor, checked by the secret', () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret })], ...quiet });
  const request = fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': VISITOR, 'cf-ray': '8f1e2d3c4b5a6978-FRA', 'x-origin-auth': SECRET });
  assert.equal(clientIp(request), VISITOR);
  const explained = known(clientIp.explain(request));
  assert.deepEqual([explained.trust, explained.anchor, explained.header, explained.usable], ['checked', 'secret', 'cf-connecting-ip', true]);
  assert.match(explained.trace, /x-forwarded-for\[-1\] agrees ✓/);
});

test("cloudflare: a cf-connecting-ip that differs from Cloudflare's x-forwarded-for entry, or an entry that isn't an address, is 'conflict'", () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret })], ...quiet });
  const cases: [string, string, RegExp][] = [
    ['another address', '203.0.113.66', /^cf-connecting-ip 198\.51\.100\.7 and x-forwarded-for\[-1\] 203\.0\.113\.66 disagree/],
    ['garbage', 'unknown', /^cf-connecting-ip 198\.51\.100\.7 and x-forwarded-for\[-1\] 'unknown' disagree/],
  ];
  for (const [label, entry, message] of cases) {
    const refused = unknown(clientIp.explain(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': entry, 'x-origin-auth': SECRET })));
    assert.equal(refused.reason, 'conflict', label);
    assert.match(refused.message, message, label);
    assert.equal(clientIp.bucket(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': entry, 'x-origin-auth': SECRET })), 'unknown:conflict', label);
  }
});

test('cloudflare: the cross-check compares canonical forms, and reads the bare comma Cloudflare appends with', () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret })], ...quiet });
  const agree: [string, string, string][] = [
    // Cloudflare appends its entry after a visitor's with a bare comma
    ['bare comma', '203.0.113.10,198.51.100.7', VISITOR],
    ['upper-case IPv6', '2001:DB8::1', '2001:db8::1'],
    ['IPv4-mapped', '::ffff:198.51.100.7', VISITOR],
    ['empty elements', ',198.51.100.7,', VISITOR],
  ];
  for (const [label, xff, answer] of agree) {
    const request = fetch({ 'cf-connecting-ip': label === 'upper-case IPv6' ? '2001:db8:0::1' : VISITOR, 'x-forwarded-for': xff, 'x-origin-auth': SECRET });
    assert.equal(clientIp(request), answer, label);
  }
});

/** nginx inside Cloudflare, appending its peer to x-forwarded-for; its own peer isn't checked. */
const nginxXff = () => proxy({ name: 'nginx', writes: 'x-forwarded-for' });
/** nginx inside Cloudflare with realip, sending $realip_remote_addr (Cloudflare's address) in x-real-ip. */
const nginxRealIp = () => proxy({ name: 'nginx', writes: 'x-real-ip' });

test("cloudflare: its x-forwarded-for entry is the one left of the inner hops' entries, or [-1] when they write only a single header", () => {
  const appended = createClientIp({ chain: [cloudflare({ originSecret }), nginxXff()], ...quiet });
  const request = fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `10.42.0.5, ${VISITOR}, ${EDGE}`, 'x-origin-auth': SECRET });
  const explained = known(appended.explain(request));
  assert.equal(explained.ip, VISITOR);
  assert.equal(explained.trust, 'checked');
  assert.match(explained.trace, /its address 172\.70\.34\.12 \(x-forwarded-for\[-1\]\) ∈ Cloudflare \(list of [\d-]+\) ✓ consistent/);
  assert.match(explained.trace, /its x-forwarded-for\[-2\] agrees ✓/);
  // the forged 10.42.0.5 sits left of Cloudflare's entry and is never read
  assert.equal(unknown(appended.explain(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `${VISITOR}, 10.42.0.5, ${EDGE}`, 'x-origin-auth': SECRET }))).reason, 'conflict');

  const realIp = createClientIp({ chain: [cloudflare({ originSecret }), nginxRealIp()], ...quiet });
  const viaRealIp = known(realIp.explain(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `203.0.113.10, ${VISITOR}`, 'x-real-ip': EDGE, 'x-origin-auth': SECRET })));
  assert.equal(viaRealIp.ip, VISITOR);
  assert.match(viaRealIp.trace, /its x-forwarded-for\[-1\] agrees ✓/);
});

test('cloudflare: a list too short to hold its entry skips the cross-check, with a note', () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret }), nginxXff()], ...quiet });
  const explained = known(clientIp.explain(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': EDGE, 'x-origin-auth': SECRET })));
  assert.equal(explained.ip, VISITOR);
  assert.match(explained.trace, /x-forwarded-for has no entry left for Cloudflare's: cross-check skipped/);
});

/** A pod network containing Traefik and any sidecar. */
const pods = () => proxies({ name: 'pod network', at: '10.42.0.0/16' });

test('cloudflare before a group: with a peer, without one (read by range), and a list that ends at the address read by range', () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret }), pods()], ...quiet });
  const headers = { 'cf-connecting-ip': VISITOR, 'x-origin-auth': SECRET, 'cf-ray': '8f1e2d3c4b5a6978-FRA' };
  // a peer: Traefik's pod appended the edge
  const withPeer = known(clientIp.explain(fetch({ ...headers, 'x-forwarded-for': `${VISITOR}, ${EDGE}` }), { peer: { address: '10.42.1.17' } }));
  assert.deepEqual([withPeer.ip, withPeer.trust], [VISITOR, 'checked']);
  // no peer (Next.js): a sidecar's entry, then the edge inside Cloudflare's ranges, read as Cloudflare's address
  const byRange = known(clientIp.explain(fetch({ ...headers, 'x-forwarded-for': `${VISITOR}, ${EDGE}, 10.42.1.17` })));
  assert.deepEqual([byRange.ip, byRange.trust], [VISITOR, 'checked']);
  assert.match(byRange.trace, /its x-forwarded-for\[-3\] agrees ✓/);
  // no peer, and no entry inside Cloudflare's ranges: the last entry outside the group is Cloudflare's own
  const own = known(clientIp.explain(fetch({ ...headers, 'x-forwarded-for': `203.0.113.10, ${VISITOR}` })));
  assert.equal(own.ip, VISITOR);
  // read by range, then nothing left: a Worker inside Cloudflare's ranges, say, that sent its own list
  const short = unknown(clientIp.explain(fetch({ ...headers, 'x-forwarded-for': EDGE })));
  assert.equal(short.reason, 'conflict');
  assert.match(short.message, /^x-forwarded-for has no entry left for Cloudflare's, after an entry inside Cloudflare's ranges was read as hop 1 \(cloudflare\)'s address$/);
});

// ---- Cloudflare's own address outside its ranges ----

test("cloudflare: its address outside Cloudflare's ranges is 'hop-check-failed' without a secret, and 'secret-failed' with an invalid one", () => {
  const request = (auth?: string) => fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `${VISITOR}, 203.0.113.66`, ...(auth === undefined ? {} : { 'x-origin-auth': auth }) });
  const bare = createClientIp({ chain: [cloudflare(), nginxXff()], ...quiet });
  const failed = unknown(bare.explain(request()));
  assert.equal(failed.reason, 'hop-check-failed');
  assert.match(failed.message, /^x-forwarded-for\[-1\] is 203\.0\.113\.66, a reserved address outside Cloudflare \(list of [\d-]+\), where hop 1 \(cloudflare\)'s address should be$/);
  const guarded = createClientIp({ chain: [cloudflare({ originSecret }), nginxXff()], ...quiet });
  assert.equal(unknown(guarded.explain(request('guess'))).reason, 'secret-failed');
  assert.equal(unknown(guarded.explain(request())).reason, 'secret-failed');
});

test('cloudflare, valid secret, case 1: its address equal to cf-connecting-ip keeps the answer, skips the cross-check and warns misconfigured, masked', () => {
  const { clientIp, warnings } = collecting([cloudflare({ originSecret }), nginxXff()]);
  // Caddy's `header_up X-Forwarded-For {http.request.header.CF-Connecting-IP}` replaced the list with the visitor
  const explained = known(clientIp.explain(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': VISITOR, 'x-origin-auth': SECRET })));
  assert.deepEqual([explained.ip, explained.trust, explained.anchor], [VISITOR, 'checked', 'secret']);
  assert.match(explained.trace, /cross-check skipped: Cloudflare's own entry was overwritten/);
  assert.equal(warnings.length, 1);
  const [warning] = warnings;
  assert.deepEqual([warning!.code, warning!.reason], ['misconfigured', 'hop-check-failed']);
  assert.equal(
    warning!.message,
    "in chain [cloudflare, nginx], x-forwarded-for[-1] is 198.51.100.x, the visitor in cf-connecting-ip, where nginx should have recorded a Cloudflare address: the hop recorded the visitor. A header_up X-Forwarded-For line, or a trusted Unix socket? The origin secret was valid, so cf-connecting-ip was still answered.",
  );
  assert.equal(warning!.message.includes(VISITOR), false);
});

test('cloudflare, valid secret, case 2: a reserved address keeps the answer, cross-checks the entry left of it, and warns with the PROXY protocol hint', () => {
  const { clientIp, warnings } = collecting([cloudflare({ originSecret }), nginxXff()]);
  // PROXY protocol off: the inner proxy recorded the load balancer
  const explained = known(clientIp.explain(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `${VISITOR}, 10.0.0.254`, 'x-origin-auth': SECRET })));
  assert.deepEqual([explained.ip, explained.trust], [VISITOR, 'checked']);
  assert.match(explained.trace, /its x-forwarded-for\[-2\] agrees ✓/);
  assert.equal(warnings.length, 1);
  assert.deepEqual([warnings[0]!.code, warnings[0]!.reason], ['misconfigured', 'hop-check-failed']);
  assert.equal(
    warnings[0]!.message,
    'in chain [cloudflare, nginx], x-forwarded-for[-1] is 10.0.0.254, a private address, where nginx should have recorded a Cloudflare address. Most often the load balancer\'s PROXY protocol is off. The origin secret was valid, so cf-connecting-ip was still answered.',
  );
  // the cross-check still runs on the entry left of that position
  assert.equal(unknown(clientIp.explain(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `203.0.113.66, 10.0.0.254`, 'x-origin-auth': SECRET }))).reason, 'conflict');
});

test("cloudflare, valid secret, case 3: a global address outside the list keeps the answer and warns cloudflare-range-miss, offering ranges", () => {
  const { clientIp, warnings } = collecting([cloudflare({ originSecret }), nginxXff()]);
  const explained = known(clientIp.explain(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `${VISITOR}, 104.30.0.9`, 'x-origin-auth': SECRET })));
  assert.deepEqual([explained.ip, explained.trust], [VISITOR, 'checked']);
  assert.match(explained.trace, /its x-forwarded-for\[-2\] agrees ✓/);
  assert.equal(warnings.length, 1);
  assert.equal(warnings[0]!.code, 'cloudflare-range-miss');
  assert.match(
    warnings[0]!.message,
    /^hop 1 \(cloudflare\) connected from 104\.30\.0\.9 \(x-forwarded-for\[-1\]\), a global address outside the shipped list of \d{4}-\d{2}-\d{2}\. The secret was valid, so the answer was kept\. Update the package, or add the range with cloudflare\(\{ ranges \}\)\.$/,
  );
  assert.equal(unknown(clientIp.explain(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `203.0.113.66, 104.30.0.9`, 'x-origin-auth': SECRET }))).reason, 'conflict');
});

test('cloudflare, valid secret: the peer outside its ranges takes the same exceptions', () => {
  const { clientIp, warnings } = collecting([cloudflare({ originSecret })]);
  const headers = { 'cf-connecting-ip': VISITOR, 'x-forwarded-for': VISITOR, 'x-origin-auth': SECRET };
  assert.equal(known(clientIp.explain(fetch(headers), { peer: { address: '172.18.0.1' } })).ip, VISITOR);
  assert.match(warnings[0]!.message, /^in chain \[cloudflare\], the peer is 172\.18\.0\.1, a private address, where Cloudflare should connect\. Most often the load balancer's PROXY protocol is off\./);
  assert.equal(known(clientIp.explain(fetch(headers), { peer: { address: '104.30.0.9' } })).ip, VISITOR);
  assert.match(warnings[1]!.message, /^hop 1 \(cloudflare\) connected from 104\.30\.0\.9 \(the peer\)/);
  // without the secret, the peer check fails
  const bare = createClientIp({ chain: [cloudflare()], ...quiet });
  assert.equal(unknown(bare.explain(fetch(headers), { peer: { address: '104.30.0.9' } })).reason, 'peer-check-failed');
});

// ---- Pseudo IPv4 'Overwrite' ----

/** A Class E pseudo IPv4 address, as Cloudflare writes for an IPv6 visitor, and that visitor's IPv6 address. */
const PSEUDO = '240.17.92.3';
const VISITOR6 = '2001:db8:4:5::77';

test("cloudflare: a Class E cf-connecting-ip that equals Cloudflare's entry is answered from cf-connecting-ipv6", () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret })], ...quiet });
  const request = fetch({ 'cf-connecting-ip': PSEUDO, 'x-forwarded-for': `203.0.113.10,${PSEUDO}`, 'cf-connecting-ipv6': '2001:DB8:4:5::77', 'cf-pseudo-ipv4': PSEUDO, 'x-origin-auth': SECRET });
  const explained = known(clientIp.explain(request));
  assert.deepEqual([explained.ip, explained.version, explained.header, explained.trust], [VISITOR6, 6, 'cf-connecting-ipv6', 'checked']);
  assert.match(explained.trace, /cf-connecting-ip 240\.17\.92\.3 is pseudo IPv4 \(Class E\): answered from cf-connecting-ipv6 2001:db8:4:5::77/);
  assert.equal(clientIp.bucket(request), '2001:db8:4:5::/64');
});

test("cloudflare: pseudo IPv4 that disagrees with Cloudflare's entry is 'conflict'; without cf-connecting-ipv6 it is 'missing'", () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret })], ...quiet });
  const conflict = unknown(clientIp.explain(fetch({ 'cf-connecting-ip': PSEUDO, 'x-forwarded-for': '240.17.92.4', 'cf-connecting-ipv6': VISITOR6, 'x-origin-auth': SECRET })));
  assert.equal(conflict.reason, 'conflict');
  const missing = unknown(clientIp.explain(fetch({ 'cf-connecting-ip': PSEUDO, 'x-forwarded-for': PSEUDO, 'x-origin-auth': SECRET })));
  assert.equal(missing.reason, 'missing');
  assert.match(missing.message, /^cf-connecting-ip 240\.17\.92\.3 is pseudo IPv4 \(Class E\), and cf-connecting-ipv6 is absent/);
  assert.equal(missing.hint, "Pseudo IPv4 is on, but cf-connecting-ipv6 is absent: Cloudflare's 'Overwrite headers' sets both. A request that didn't come through Cloudflare?");
});

test("cloudflare: under pseudo IPv4, a cf-connecting-ipv6 that isn't one IPv6 address is refused", () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret })], ...quiet });
  const cases: [string, string | [string, string][], string][] = [
    ['an IPv4 address', '198.51.100.7', 'not-an-ip'],
    ['IPv4-mapped', '::ffff:198.51.100.7', 'not-an-ip'],
    ['garbage', 'unknown', 'not-an-ip'],
    ['two lines', [['cf-connecting-ipv6', VISITOR6], ['cf-connecting-ipv6', '2001:db8::66']], 'not-single'],
  ];
  for (const [label, value, reason] of cases) {
    const base: [string, string][] = [['cf-connecting-ip', PSEUDO], ['x-forwarded-for', PSEUDO], ['x-origin-auth', SECRET]];
    const headers = typeof value === 'string' ? [...base, ['cf-connecting-ipv6', value] as [string, string]] : [...base, ...value];
    assert.equal(unknown(clientIp.explain(fetch(headers))).reason, reason, label);
  }
});

test('cloudflare: without a Class E cf-connecting-ip, cf-connecting-ipv6 is never read; true-client-ip and cf-pseudo-ipv4 never are', () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret })], ...quiet });
  const request = fetch({
    'cf-connecting-ip': VISITOR,
    'x-forwarded-for': VISITOR,
    'cf-connecting-ipv6': '2001:db8::66',
    'cf-pseudo-ipv4': PSEUDO,
    // a visitor's True-Client-IP reaches the origin unchanged on the Free plan
    'true-client-ip': '10.0.0.1',
    'x-origin-auth': SECRET,
  });
  const explained = known(clientIp.explain(request));
  assert.deepEqual([explained.ip, explained.header], [VISITOR, 'cf-connecting-ip']);
  assert.match(explained.trace, /not read +true-client-ip '10\.0\.0\.1': a visitor's value reaches the app unchanged on Cloudflare's Free plan, so it is never read/);
  assert.match(explained.trace, /not read +cf-pseudo-ipv4 '240\.17\.92\.3': only a Class E address in cf-connecting-ip triggers the IPv6 lookup/);
  assert.equal(explained.trace.includes('cf-connecting-ipv6'), false);
});

// ---- Cloudflare's Worker address ----

const WORKER = '2a06:98c0:3600::103';

test("cloudflare: the Worker address is 'declared' even with a valid secret, and shares the peerless bucket", () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret })], ...quiet });
  // a workers.dev Worker fetching the hostname arrives as the Worker address, and the entry agrees
  const request = fetch({ 'cf-connecting-ip': WORKER, 'x-forwarded-for': WORKER, 'cf-worker': 'someone.workers.dev', 'x-origin-auth': SECRET });
  const explained = known(clientIp.explain(request));
  assert.deepEqual([explained.ip, explained.trust, explained.usable], [WORKER, 'declared', false]);
  assert.equal(explained.anchor, undefined);
  assert.match(explained.trace, /2a06:98c0:3600::103 is Cloudflare's Worker address, which every Worker on another zone shares: declared, never checked/);
  assert.equal(clientIp(request), undefined);
  assert.equal(clientIp.bucket(request), 'declared');
  // any other address in Cloudflare's ranges is an ordinary answer
  assert.equal(known(clientIp.explain(fetch({ 'cf-connecting-ip': '2a06:98c0:3600::104', 'x-forwarded-for': '2a06:98c0:3600::104', 'x-origin-auth': SECRET }))).trust, 'checked');
});

// ---- ranges ----

/** The problems createClientIp() reports for a chain, joined; fails the test when the chain is accepted. */
function refusal(chain: unknown[]): string {
  try {
    createClientIp({ chain: chain as never, ...quiet });
  } catch (error) {
    assert.ok(error instanceof ClientIpConfigError, String(error));
    return error.issues.map((issue) => `${issue.where}: ${issue.message}`).join('\n');
  }
  assert.fail('the chain was accepted');
}

test("cloudflare({ ranges }): added to the shipped list, so an address in them passes without cloudflare-range-miss", () => {
  const { clientIp, warnings } = collecting([cloudflare({ originSecret, ranges: '104.30.0.0/16' }), nginxXff()]);
  const explained = known(clientIp.explain(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `${VISITOR}, 104.30.0.9`, 'x-origin-auth': SECRET })));
  assert.equal(explained.ip, VISITOR);
  assert.match(explained.trace, /its address 104\.30\.0\.9 \(x-forwarded-for\[-1\]\) ∈ Cloudflare \(list of [\d-]+\), 104\.30\.0\.0\/16 ✓ consistent/);
  // the shipped list is still there
  assert.equal(known(clientIp.explain(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `${VISITOR}, ${EDGE}`, 'x-origin-auth': SECRET }))).ip, VISITOR);
  assert.deepEqual(warnings, []);
  // ipRanges() and lists of either are accepted too
  for (const ranges of [ipRanges('104.30.0.0/16'), ['104.30.0.0/16', '2a09:bac0::/29'], '104.30.0.0/16, 2a09:bac0::/29']) {
    assert.equal(createClientIp({ chain: [cloudflare({ originSecret, ranges: ranges as never })], ...quiet })(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': VISITOR, 'x-origin-auth': SECRET }), { peer: { address: '104.30.0.9' } }), VISITOR);
  }
});

test('cloudflare({ ranges }): refused when every address, empty, reserved, not addresses, or read from the environment', () => {
  // every describe() in this process checks each rangesFromEnv() made so far: give this one a valid variable
  process.env.CF_EXTRA_RANGES = '104.30.0.0/16';
  const cases: [string, unknown, RegExp][] = [
    ['/0', '0.0.0.0/0', /^hop 1 \(cloudflare\): ranges '0\.0\.0\.0\/0' is every address, so Cloudflare's address would check nothing: add only ranges Cloudflare connects from\.$/],
    ['::/0', ['104.30.0.0/16', '::/0'], /ranges '::\/0' is every address/],
    ['an empty list', [], /^hop 1 \(cloudflare\): ranges is empty: leave it out to use Cloudflare's shipped list alone\.$/],
    ['private', '10.0.0.0/8', /^hop 1 \(cloudflare\): ranges '10\.0\.0\.0\/8' holds reserved addresses \(private\), and Cloudflare connects only from global ones\. A load balancer or gateway in front of the app is a hop of its own, or its PROXY protocol is off\.$/],
    ['a named set', 'loopback', /ranges '127\.0\.0\.0\/8' holds reserved addresses \(loopback\)/],
    ['documentation', '192.0.2.0/24', /ranges '192\.0\.2\.0\/24' holds reserved addresses \(Documentation \(TEST-NET-1\)\)/],
    ['a wide range that ends in reserved space', '128.0.0.0/1', /ranges '128\.0\.0\.0\/1' holds reserved addresses/],
    ['host bits', '104.30.0.1/16', /^hop 1 \(cloudflare\): ranges entry 1 '104\.30\.0\.1\/16' has host bits set/],
    ['unix', 'unix', /^hop 1 \(cloudflare\): ranges takes the addresses and CIDRs Cloudflare connects from, not 'unix'\.$/],
    ['unchecked', ['104.30.0.0/16', 'unchecked'], /ranges takes the addresses and CIDRs Cloudflare connects from, not 'unchecked'\./],
    ['rangesFromEnv()', rangesFromEnv('CF_EXTRA_RANGES'), /^hop 1 \(cloudflare\): ranges can't be a rangesFromEnv\(\): Cloudflare's addresses are needed when the chain is created\. Pass the CIDRs, or ipRanges\(\)\.$/],
    ['a number', 7, /^hop 1 \(cloudflare\): ranges entry /],
  ];
  for (const [label, ranges, message] of cases) assert.match(refusal([cloudflare({ ranges: ranges as never })]), message, label);
});

test('cloudflare(): refuses options it does not know, and anything but an object', () => {
  assert.match(refusal([cloudflare({ originSecret, at: '10.0.0.1' } as never)]), /^hop 1 \(cloudflare\): cloudflare\(\) has no option 'at'; it takes 'originSecret', 'ranges'\.$/);
  assert.match(refusal([cloudflare('x-origin-auth' as never)]), /^hop 1 \(cloudflare\): cloudflare\(\) takes \{ originSecret, ranges \}, not 'x-origin-auth'\.$/);
  assert.match(refusal([cloudflare({ originSecret: { header: 'x-real-ip', value: SECRET } })]), /^hop 1 \(cloudflare\): .*x-real-ip/);
  assert.match(refusal([cloudflare({ originSecret: { header: 'x-origin-auth', value: 'short' } })]), /^hop 1 \(cloudflare\): /);
  // undefined options are none
  assert.equal(createClientIp({ chain: [cloudflare(undefined)], ...quiet })(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': VISITOR })), undefined);
});

test("the shared-edge check uses the union: another hop's at inside cloudflare({ ranges }) is refused", () => {
  const found = refusal([cloudflare({ originSecret, ranges: '104.30.0.0/16' }), proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '104.30.1.1' })]);
  assert.match(found, /^hop 2 \(nginx\): at '104\.30\.1\.1' overlaps Cloudflare's ranges/);
  // and the shipped list, the Worker address included
  assert.match(refusal([cloudflare({ originSecret }), proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '2a06:98c0:3600::103' })]), /overlaps Cloudflare's ranges/);
});

// ---- secret-rule-missing: signed only with Cloudflare's signs, from Cloudflare's ranges ----

test("cloudflare: a failed secret warns secret-rule-missing at once only with cf-ray or cf-connecting-ip, from inside Cloudflare's ranges", () => {
  const bypass = (xff: string, signs: boolean) =>
    new Request('https://shop.example.com/', { headers: { host: 'shop.example.com', 'x-forwarded-for': xff, ...(signs ? { 'cf-connecting-ip': '203.0.113.10', 'cf-ray': '8f1e2d3c4b5a6978-FRA' } : {}) } });
  // from inside Cloudflare's ranges, with the expected headers
  const signed = collecting([cloudflare({ originSecret }), nginxXff()]);
  assert.equal(signed.clientIp.bucket(bypass(`203.0.113.10, ${EDGE}`, true)), 'unknown:secret-failed');
  assert.deepEqual(signed.warnings.map((w) => [w.code, w.host]), [['secret-rule-missing', 'shop.example.com']]);
  // the same from outside Cloudflare's ranges, or without the signs: counted, not said
  for (const [label, xff, signs] of [['outside the ranges', '203.0.113.10, 203.0.113.66', true], ['no signs', `203.0.113.10, ${EDGE}`, false]] as const) {
    const quietly = collecting([cloudflare({ originSecret }), nginxXff()]);
    assert.equal(quietly.clientIp.bucket(bypass(xff, signs)), 'unknown:secret-failed', label);
    assert.deepEqual(quietly.warnings, [], label);
  }
  // no peer and nothing that records Cloudflare's address (Next.js, Cloudflare innermost): the signs alone
  const alone = collecting([cloudflare({ originSecret })]);
  alone.clientIp.bucket(bypass('203.0.113.10', true));
  assert.deepEqual(alone.warnings.map((w) => w.code), ['secret-rule-missing']);
  const aloneUnsigned = collecting([cloudflare({ originSecret })]);
  aloneUnsigned.clientIp.bucket(bypass('203.0.113.10', false));
  assert.deepEqual(aloneUnsigned.warnings, []);
});

// ---- cf-connecting-ip itself, and forged inputs ----

test("cloudflare: cf-connecting-ip absent is 'missing', naming 'Remove visitor IP headers'; two values are 'not-single'", () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret })], ...quiet });
  const absent = unknown(clientIp.explain(fetch({ 'x-forwarded-for': VISITOR, 'cf-ray': '8f1e2d3c4b5a6978-FRA', 'x-origin-auth': SECRET })));
  assert.equal(absent.reason, 'missing');
  assert.equal(absent.message, 'cf-connecting-ip is absent, where hop 1 (cloudflare) records the visitor');
  assert.equal(absent.hint, "Cloudflare sets cf-connecting-ip on every request it proxies, unless the Managed Transform 'Remove visitor IP headers' is on (turn it off), or the request didn't come through Cloudflare.");
  const twice = unknown(clientIp.explain(fetch([['cf-connecting-ip', VISITOR], ['cf-connecting-ip', '10.0.0.1'], ['x-forwarded-for', VISITOR], ['x-origin-auth', SECRET]])));
  assert.equal(twice.reason, 'not-single');
  assert.equal(twice.hint, 'Cloudflare refuses a request that carries its own cf-connecting-ip, and writes one line: a proxy inside added another.');
});

test('cloudflare: forged headers are read only where Cloudflare wrote, and refused where they reach a read', () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret })], ...quiet });
  // what Cloudflare passes on from the visitor: X-Real-IP, Forwarded and True-Client-IP are never read, and
  // the forged list sits left of Cloudflare's entry
  const passed = fetch({
    'cf-connecting-ip': '203.0.113.66',
    'x-forwarded-for': '10.42.0.5, 203.0.113.66',
    'x-real-ip': '10.0.0.1',
    forwarded: 'for=10.0.0.1',
    'true-client-ip': '10.0.0.1',
    'x-origin-auth': SECRET,
  });
  const explained = known(clientIp.explain(passed));
  assert.deepEqual([explained.ip, explained.trust], ['203.0.113.66', 'checked']);
  // several x-forwarded-for lines are one list, Cloudflare's entry last
  assert.equal(clientIp(fetch([['cf-connecting-ip', VISITOR], ['x-forwarded-for', '10.42.0.5'], ['x-forwarded-for', VISITOR], ['x-origin-auth', SECRET]])), VISITOR);
  const cases: [string, Record<string, string> | [string, string][], string][] = [
    // a bypass that forges everything but the secret
    ['a guessed secret', { 'cf-connecting-ip': VISITOR, 'x-forwarded-for': VISITOR, 'x-origin-auth': 'guess' }, 'secret-failed'],
    ['a second secret line', [['cf-connecting-ip', VISITOR], ['x-forwarded-for', VISITOR], ['x-origin-auth', SECRET], ['x-origin-auth', SECRET]], 'secret-failed'],
    ['no secret', { 'cf-connecting-ip': VISITOR, 'x-forwarded-for': VISITOR, 'cf-ray': '8f1e2d3c4b5a6978-FRA' }, 'secret-failed'],
    ['garbage', { 'cf-connecting-ip': 'unknown', 'x-forwarded-for': 'unknown', 'x-origin-auth': SECRET }, 'not-an-ip'],
    ['a port', { 'cf-connecting-ip': '198.51.100.7:99999', 'x-forwarded-for': VISITOR, 'x-origin-auth': SECRET }, 'not-an-ip'],
    ['a zone', { 'cf-connecting-ip': 'fe80::1%eth0', 'x-forwarded-for': 'fe80::1', 'x-origin-auth': SECRET }, 'not-an-ip'],
    ['octal', { 'cf-connecting-ip': '010.1.1.1', 'x-forwarded-for': '010.1.1.1', 'x-origin-auth': SECRET }, 'not-an-ip'],
    ['unspecified', { 'cf-connecting-ip': '0.0.0.0', 'x-forwarded-for': '0.0.0.0', 'x-origin-auth': SECRET }, 'not-an-ip'],
    ['very long', { 'cf-connecting-ip': `1${'1'.repeat(5000)}`, 'x-forwarded-for': VISITOR, 'x-origin-auth': SECRET }, 'not-an-ip'],
    ['IPv4 in brackets', { 'cf-connecting-ip': '[198.51.100.7]', 'x-forwarded-for': VISITOR, 'x-origin-auth': SECRET }, 'not-an-ip'],
  ];
  for (const [label, headers, reason] of cases) assert.equal(unknown(clientIp.explain(fetch(headers))).reason, reason, label);
  // a port Cloudflare never writes, but a valid one, is stripped like any header address
  assert.equal(clientIp(fetch({ 'cf-connecting-ip': '198.51.100.7:443', 'x-forwarded-for': VISITOR, 'x-origin-auth': SECRET })), VISITOR);
});

test('cloudflare before a group: a request that ran out inside the group is internal without witnesses, and missing with one', () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret }), pods()], ...quiet });
  // an in-cluster cron job: Next.js filled x-forwarded-for from the socket
  const cron = clientIp.explain(fetch({ 'x-forwarded-for': '10.42.3.9' }));
  assert.deepEqual([cron.kind, cron.kind === 'internal' ? cron.origin : undefined], ['internal', '10.42.3.9']);
  // a valid secret shows the request passed Cloudflare: a proxy inside replaced the list
  const replaced = unknown(clientIp.explain(fetch({ 'x-forwarded-for': '10.42.3.9', 'x-origin-auth': SECRET })));
  assert.equal(replaced.reason, 'missing');
  assert.match(replaced.message, /but x-origin-auth shows the request passed hop 1 \(cloudflare\)/);
  // with an enforced secret, Cloudflare's headers without it fail the secret first
  assert.equal(unknown(clientIp.explain(fetch({ 'x-forwarded-for': '10.42.3.9', 'cf-ray': 'anything' }))).reason, 'secret-failed');
  const bare = createClientIp({ chain: [cloudflare(), pods()], ...quiet });
  for (const witness of ['cf-connecting-ip', 'cf-ray']) {
    const refused = unknown(bare.explain(fetch({ 'x-forwarded-for': '10.42.3.9', [witness]: 'anything' })));
    assert.equal(refused.reason, 'missing', witness);
    assert.match(refused.message, new RegExp(`but ${witness} shows the request passed hop 1 \\(cloudflare\\)`), witness);
  }
});

// ---- More than one proxy: Traefik, Caddy or nginx on the app's host, inside Cloudflare ----

// The README's chains, with the secret from CF_ORIGIN_SECRET. Each request is what reached the app in the live check:
// cf-connecting-ip and Cloudflare's x-forwarded-for entry are the visitor's, the inner proxy recorded the edge, and the
// edge connected over IPv4 for visitors of either family. Traefik also sets X-Real-Ip to its peer, since Cloudflare
// strips a visitor's.

process.env.CF_ORIGIN_SECRET = SECRET;
const readmeEdge = () => cloudflare({ originSecret: { header: 'x-origin-auth', value: fromEnv('CF_ORIGIN_SECRET') } });
const node = (headers: Record<string, string>, remoteAddress?: string) => ({ headers, socket: { remoteAddress, destroyed: false } }) as never;
const sent = (visitor: string) => ({ 'cf-connecting-ip': visitor, 'cf-ray': '8f1e2d3c4b5a6978-FRA', 'x-origin-auth': SECRET });
const OTHER = '203.0.113.9';

interface Inner {
  readonly name: string;
  /** Hop 2 as the README's table gives it. */
  readonly hop: () => unknown;
  /** Hop 2 as the live check had it, without `at`. */
  readonly live: () => unknown;
  /** What the proxy adds or keeps with its setting, given Cloudflare's x-forwarded-for entry, and where that stands. */
  readonly kept: (entry: string) => Record<string, string>;
  readonly entry: string;
  /** The same request with the setting missing or wrong, what the trace says then, and whether it warns. */
  readonly without: (visitor: string) => Record<string, string>;
  readonly skipped: RegExp;
  readonly warns: boolean;
}

const INNER: readonly Inner[] = [
  {
    name: 'Traefik, trustedIPs',
    hop: () => traefik({ at: 'loopback' }),
    live: () => traefik(),
    kept: (entry) => ({ 'x-forwarded-for': `${entry}, ${EDGE}`, 'x-real-ip': EDGE }),
    entry: 'x-forwarded-for[-2]',
    // Cloudflare outside trustedIPs: the list is replaced with the edge
    without: () => ({ 'x-forwarded-for': EDGE, 'x-real-ip': EDGE }),
    skipped: /no entry left for Cloudflare's: cross-check skipped[^]*Traefik replaces the list from a peer outside forwardedHeaders\.trustedIPs/,
    warns: false,
  },
  {
    name: 'Caddy, trusted_proxies',
    hop: () => caddy({ at: 'loopback' }),
    live: () => caddy(),
    kept: (entry) => ({ 'x-forwarded-for': `${entry}, ${EDGE}` }),
    entry: 'x-forwarded-for[-2]',
    without: () => ({ 'x-forwarded-for': EDGE }),
    skipped: /no entry left for Cloudflare's: cross-check skipped[^]*Caddy replaces the list from a peer outside trusted_proxies/,
    warns: false,
  },
  {
    name: 'nginx, $proxy_add_x_forwarded_for',
    hop: () => proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' }),
    live: () => proxy({ name: 'nginx', writes: 'x-forwarded-for' }),
    kept: (entry) => ({ 'x-forwarded-for': `${entry}, ${EDGE}` }),
    entry: 'x-forwarded-for[-2]',
    // realip from CF-Connecting-IP turned on: $remote_addr, which nginx appends, is the visitor
    without: (visitor) => ({ 'x-forwarded-for': `${visitor}, ${visitor}` }),
    skipped: /cross-check skipped: Cloudflare's own entry was overwritten/,
    warns: true,
  },
  {
    name: 'nginx, realip and $realip_remote_addr',
    hop: () => proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' }),
    live: () => proxy({ name: 'nginx', writes: 'x-real-ip' }),
    kept: (entry) => ({ 'x-forwarded-for': entry, 'x-real-ip': EDGE }),
    entry: 'x-forwarded-for[-1]',
    // X-Real-IP $remote_addr after realip is the visitor
    without: (visitor) => ({ 'x-forwarded-for': visitor, 'x-real-ip': visitor }),
    skipped: /cross-check skipped: Cloudflare's own entry was overwritten/,
    warns: true,
  },
];

/** The row whose name starts with `prefix`. */
function inner(prefix: string): Inner {
  const found = INNER.find((row) => row.name.startsWith(prefix));
  assert.ok(found, prefix);
  return found;
}
const NGINX_APPEND = inner('nginx, $proxy_add_x_forwarded_for');
const NGINX_REALIP = inner('nginx, realip');

test('more than one proxy: Cloudflare in front of each inner proxy on loopback is checked by the secret, for either family, as without at', () => {
  for (const inner of INNER) {
    for (const [visitor, key] of [[VISITOR, VISITOR], [VISITOR6, '2001:db8:4:5::/64']] as const) {
      const label = `${inner.name}, ${visitor}`;
      const request = () => node({ ...sent(visitor), ...inner.kept(visitor) }, '127.0.0.1');
      const { clientIp, warnings } = collecting([readmeEdge(), inner.hop()]);
      const explained = known(clientIp.explain(request()));
      assert.deepEqual([explained.ip, explained.trust, explained.anchor, explained.header], [visitor, 'checked', 'secret', 'cf-connecting-ip'], label);
      assert.match(explained.trace, /hop 2 \S+ +its address 127\.0\.0\.1 \(the peer\) ∈ loopback ✓ anchors/, label);
      assert.match(explained.trace, /its address 172\.70\.34\.12 \(\S+\) ∈ Cloudflare \(list of [\d-]+\) ✓ consistent/, label);
      assert.ok(explained.trace.includes(`its ${inner.entry} agrees ✓`), label);
      assert.equal(clientIp(request()), visitor, label);
      assert.equal(clientIp.bucket(request()), key, label);
      assert.deepEqual(warnings, [], label);
      // the chain of the live check, without at, gives the same answer
      const live = collecting([readmeEdge(), inner.live()]);
      const answered = known(live.clientIp.explain(request()));
      assert.deepEqual([answered.ip, answered.trust, answered.anchor, live.clientIp.bucket(request())], [visitor, 'checked', 'secret', key], label);
      assert.deepEqual(live.warnings, [], label);
    }
  }
});

test("more than one proxy: Cloudflare's entry is compared with cf-connecting-ip, and a disagreeing one is a conflict", () => {
  for (const inner of INNER) {
    const clientIp = createClientIp({ chain: [readmeEdge(), inner.hop()] as never, ...quiet });
    const explained = unknown(clientIp.explain(node({ ...sent(VISITOR), ...inner.kept(OTHER) }, '127.0.0.1')));
    assert.equal(explained.reason, 'conflict', inner.name);
    assert.equal(explained.message, `cf-connecting-ip ${VISITOR} and ${inner.entry} ${OTHER} disagree, where hop 1 (cloudflare) writes the visitor in both`, inner.name);
  }
});

test("more than one proxy: the inner proxy's at refuses a peer outside loopback, even with the secret; a local caller with it passes", () => {
  for (const inner of INNER) {
    const clientIp = createClientIp({ chain: [readmeEdge(), inner.hop()] as never, ...quiet });
    const live = createClientIp({ chain: [readmeEdge(), inner.live()] as never, ...quiet });
    // the secret leaked, and the app's port is reachable: the caller chooses every other header
    const forged = node({ ...sent(OTHER), ...inner.kept(OTHER) }, '203.0.113.66');
    assert.equal(unknown(clientIp.explain(forged)).reason, 'peer-check-failed', inner.name);
    assert.deepEqual([known(live.explain(forged)).ip, known(live.explain(forged)).trust], [OTHER, 'checked'], inner.name);
    // Cloudflare's origin points at the app instead of the proxy
    const straight = node({ ...sent(VISITOR), 'x-forwarded-for': VISITOR }, EDGE);
    assert.equal(unknown(clientIp.explain(straight)).reason, 'peer-check-failed', inner.name);
    // any local process is inside loopback: with the secret, its forged records are checked
    for (const local of ['127.0.0.2', '::1']) {
      const caller = known(clientIp.explain(node({ ...sent(OTHER), ...inner.kept(OTHER) }, local)));
      assert.deepEqual([caller.ip, caller.trust, caller.anchor], [OTHER, 'checked', 'secret'], `${inner.name}, ${local}`);
    }
    // without the Transform Rule's header, both refuse
    const unsigned = node({ ...inner.kept(VISITOR), 'cf-connecting-ip': VISITOR, 'cf-ray': '8f1e2d3c4b5a6978-FRA' }, '127.0.0.1');
    assert.equal(clientIp.bucket(unsigned), 'unknown:secret-failed', inner.name);
    assert.equal(live.bucket(unsigned), 'unknown:secret-failed', inner.name);
  }
});

test('more than one proxy: without a peer, as on Next.js App Router, the inner at is skipped and the secret still vouches', () => {
  for (const inner of INNER) {
    const clientIp = createClientIp({ chain: [readmeEdge(), inner.hop()] as never, ...quiet });
    const explained = known(clientIp.explain(fetch({ ...sent(VISITOR), ...inner.kept(VISITOR) })));
    assert.deepEqual([explained.ip, explained.trust, explained.anchor], [VISITOR, 'checked', 'secret'], inner.name);
    assert.match(explained.trace, /no peer on this runtime, so its address is not checked/, inner.name);
  }
});

test("more than one proxy: without the inner proxy's setting, the secret still vouches, and the trace or a warning says what is wrong", () => {
  for (const inner of INNER) {
    const { clientIp, warnings } = collecting([readmeEdge(), inner.hop()]);
    const explained = known(clientIp.explain(node({ ...sent(VISITOR), ...inner.without(VISITOR) }, '127.0.0.1')));
    assert.deepEqual([explained.ip, explained.trust, explained.anchor], [VISITOR, 'checked', 'secret'], inner.name);
    assert.doesNotMatch(explained.trace, /agrees ✓/, inner.name);
    assert.match(explained.trace, inner.skipped, inner.name);
    assert.deepEqual(warnings.map((w) => [w.code, w.reason]), inner.warns ? [['misconfigured', 'hop-check-failed']] : [], inner.name);
  }
});

test("more than one proxy: with the visitor where nginx records Cloudflare, the comparison is skipped, so an earlier entry that disagrees doesn't count", () => {
  for (const [inner, request] of [
    [NGINX_APPEND, { 'x-forwarded-for': `${OTHER}, ${VISITOR}` }],
    [NGINX_REALIP, { 'x-forwarded-for': OTHER, 'x-real-ip': VISITOR }],
  ] as const) {
    const { clientIp, warnings } = collecting([readmeEdge(), inner.hop()]);
    const explained = known(clientIp.explain(node({ ...sent(VISITOR), ...request }, '127.0.0.1')));
    assert.deepEqual([explained.ip, explained.trust, explained.anchor], [VISITOR, 'checked', 'secret'], inner.name);
    assert.match(explained.trace, /cross-check skipped: Cloudflare's own entry was overwritten/, inner.name);
    assert.deepEqual(warnings.map((w) => [w.code, w.reason]), [['misconfigured', 'hop-check-failed']], inner.name);
  }
});

test("more than one proxy, nginx: without an X-Forwarded-For line Cloudflare's list passes on and its entry stands in nginx's place; the realip row without its X-Real-IP line is missing", () => {
  // nginx passes the header as it came: Cloudflare's entry, the visitor, is read as nginx's record of Cloudflare
  const appended = collecting([readmeEdge(), NGINX_APPEND.hop()]);
  const passed = known(appended.clientIp.explain(node({ ...sent(VISITOR), 'x-forwarded-for': VISITOR }, '127.0.0.1')));
  assert.deepEqual([passed.ip, passed.trust, passed.anchor], [VISITOR, 'checked', 'secret']);
  assert.match(passed.trace, /cross-check skipped: Cloudflare's own entry was overwritten/);
  assert.deepEqual(appended.warnings.map((w) => [w.code, w.reason]), [['misconfigured', 'hop-check-failed']]);
  // proxy_set_header X-Forwarded-For $remote_addr replaces the list, as Traefik and Caddy do from an untrusted peer
  const replaced = collecting([readmeEdge(), NGINX_APPEND.hop()]);
  const lost = known(replaced.clientIp.explain(node({ ...sent(VISITOR), 'x-forwarded-for': EDGE }, '127.0.0.1')));
  assert.deepEqual([lost.ip, lost.trust, lost.anchor], [VISITOR, 'checked', 'secret']);
  assert.match(lost.trace, /x-forwarded-for has no entry left for Cloudflare's: cross-check skipped/);
  assert.deepEqual(replaced.warnings, []);
  // Cloudflare strips a visitor's X-Real-IP, so without nginx's line there is none
  const clientIp = createClientIp({ chain: [readmeEdge(), NGINX_REALIP.hop()] as never, ...quiet });
  const missing = unknown(clientIp.explain(node({ ...sent(VISITOR), 'x-forwarded-for': VISITOR }, '127.0.0.1')));
  assert.equal(missing.reason, 'missing');
  assert.equal(missing.message, "x-real-ip is absent, where hop 2 (nginx) records hop 1 (cloudflare)'s address");
});

// ---- describe() ----

test('cloudflare: describe() says what it sets, where it connects from, its notes, and the cross-check', () => {
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret, ranges: '104.30.0.0/16' }), pods()], ...quiet });
  const lines = clientIp.describe().split('\n');
  assert.deepEqual(lines.slice(1, 5), [
    `  1 cloudflare    sets cf-connecting-ip, appends x-forwarded-for · at Cloudflare (list of ${CLOUDFLARE_DATE}), 104.30.0.0/16`,
    "                  pseudo IPv4 'Overwrite headers': a Class E cf-connecting-ip is answered from cf-connecting-ipv6.",
    "                  2a06:98c0:3600::103, the address of every Worker on another zone that calls, is declared, never checked.",
    '  2 pod network   any number of proxies at 10.42.0.0/16, each appending x-forwarded-for',
  ]);
  assert.ok(lines.includes("  visitor   ← cf-connecting-ip, cross-checked with hop 1 (cloudflare)'s x-forwarded-for entry"));
  assert.ok(lines.includes('  checked   by a valid origin secret x-origin-auth given in code, 1 value (enforced), which hop 1 (cloudflare) sets. Without it: unknown.'));
  // without a secret, Cloudflare's shared ranges vouch for nothing
  const bare = createClientIp({ chain: ['cloudflare'], ...quiet }).describe();
  assert.match(bare, /\n  checked   never: hop 1 \(cloudflare\) connects from Cloudflare \(list of [\d-]+\), which every customer of that edge shares\./);
});

// ---- 'cloudflare-tunnel' ----

/** cloudflared's address on the app's network. */
const CLOUDFLARED = '10.0.0.5';
/** What a request through the tunnel carries: cloudflared adds no x-forwarded-for entry, so the last is Cloudflare's. */
const tunnelled = (visitor = VISITOR, auth: string | null = SECRET) =>
  fetch({ 'cf-connecting-ip': visitor, 'x-forwarded-for': `203.0.113.10,${visitor}`, 'cf-ray': '8f1e2d3c4b5a6978-FRA', ...(auth === null ? {} : { 'x-origin-auth': auth }) });

test('cloudflareTunnel: cf-connecting-ip, cross-checked with the last x-forwarded-for entry, checked by the secret or by the peer at its single address', () => {
  const secret = createClientIp({ chain: [cloudflareTunnel({ at: CLOUDFLARED, originSecret })], ...quiet });
  const bySecret = known(secret.explain(tunnelled(), { peer: { address: CLOUDFLARED } }));
  assert.deepEqual([bySecret.ip, bySecret.trust, bySecret.anchor, bySecret.header], [VISITOR, 'checked', 'secret', 'cf-connecting-ip']);
  assert.match(bySecret.trace, /its x-forwarded-for\[-1\] agrees ✓/);
  // no peer (Next.js): the secret alone
  assert.equal(known(secret.explain(tunnelled())).trust, 'checked');
  // no secret: the peer at cloudflared's single address, or loopback
  const peer = createClientIp({ chain: [cloudflareTunnel({ at: CLOUDFLARED })], ...quiet });
  const byPeer = known(peer.explain(tunnelled(VISITOR, null), { peer: { address: CLOUDFLARED } }));
  assert.deepEqual([byPeer.trust, byPeer.anchor], ['checked', 'peer']);
  assert.equal(known(peer.explain(tunnelled(VISITOR, null))).trust, 'declared');
  const loopback = createClientIp({ chain: [cloudflareTunnel({ at: 'loopback' })], ...quiet });
  assert.equal(known(loopback.explain(tunnelled(VISITOR, null), { peer: { address: '127.0.0.1' } })).trust, 'checked');
  // the name in a chain is cloudflareTunnel() without options: nothing vouches
  const named = createClientIp({ chain: ['cloudflare-tunnel'], ...quiet });
  assert.deepEqual([known(named.explain(tunnelled(VISITOR, null))).ip, known(named.explain(tunnelled(VISITOR, null))).trust], [VISITOR, 'declared']);
});

test("cloudflareTunnel: a peer outside at is 'peer-check-failed' even with a valid secret; a disagreeing entry is 'conflict'", () => {
  const clientIp = createClientIp({ chain: [cloudflareTunnel({ at: CLOUDFLARED, originSecret })], ...quiet });
  assert.equal(unknown(clientIp.explain(tunnelled(), { peer: { address: '10.0.0.6' } })).reason, 'peer-check-failed');
  const conflict = unknown(clientIp.explain(fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': `${VISITOR},203.0.113.10`, 'x-origin-auth': SECRET }), { peer: { address: CLOUDFLARED } }));
  assert.equal(conflict.reason, 'conflict');
  assert.equal(unknown(clientIp.explain(tunnelled(VISITOR, 'guess'), { peer: { address: CLOUDFLARED } })).reason, 'secret-failed');
});

test('cloudflareTunnel: the Worker address is declared and pseudo IPv4 is answered from cf-connecting-ipv6, as through Cloudflare', () => {
  const clientIp = createClientIp({ chain: [cloudflareTunnel({ at: CLOUDFLARED, originSecret })], ...quiet });
  assert.equal(known(clientIp.explain(tunnelled(WORKER), { peer: { address: CLOUDFLARED } })).trust, 'declared');
  const request = fetch({ 'cf-connecting-ip': PSEUDO, 'x-forwarded-for': PSEUDO, 'cf-connecting-ipv6': VISITOR6, 'x-origin-auth': SECRET });
  assert.equal(clientIp(request, { peer: { address: CLOUDFLARED } }), VISITOR6);
});

test('cloudflareTunnel: refused just outside a group, and with options it does not take', () => {
  const sidecar = () => proxy({ name: 'sidecar', writes: 'x-forwarded-for' });
  for (const chain of [[cloudflareTunnel({ at: CLOUDFLARED, originSecret }), pods()], [cloudflareTunnel({ at: CLOUDFLARED, originSecret }), sidecar(), pods()]]) {
    assert.match(refusal(chain), /^hop 1 \(cloudflare-tunnel\): can't be the hop just outside a group \(hop \d \(pod network\)\) in this version: name the proxies after it with proxy\(\), or put a hop with its own at between them\.$/m);
  }
  // a hop with its own at between them is fine
  createClientIp({ chain: [cloudflareTunnel({ at: CLOUDFLARED, originSecret }), proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '10.0.1.1' }), pods()], ...quiet });
  assert.match(refusal([cloudflareTunnel({ at: CLOUDFLARED, ranges: '104.30.0.0/16' } as never)]), /^hop 1 \(cloudflare-tunnel\): cloudflareTunnel\(\) has no option 'ranges'; it takes 'at', 'originSecret'\.$/);
  assert.match(refusal([cloudflareTunnel({ at: '0.0.0.0/0' })]), /^hop 1 \(cloudflare-tunnel\): at '0\.0\.0\.0\/0' is every address/);
  assert.match(refusal([cloudflareTunnel({ at: '104.16.0.1' })]), /^hop 1 \(cloudflare-tunnel\): at '104\.16\.0\.1' overlaps Cloudflare's ranges/);
  assert.match(refusal([proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '10.0.1.1' }), cloudflareTunnel({ at: CLOUDFLARED })]), /^hop 2 \(cloudflare-tunnel\): must be hop 1/m);
});

test('cloudflareTunnel: describe() says cloudflared adds no entry, and the peer or the secret vouches', () => {
  const lines = createClientIp({ chain: [cloudflareTunnel({ at: CLOUDFLARED })], ...quiet }).describe().split('\n');
  assert.deepEqual(lines.slice(1, 5), [
    '  1 cloudflare-tunnel   sets cf-connecting-ip, appends x-forwarded-for · at 10.0.0.5',
    "                        cloudflared adds no x-forwarded-for entry: the entry cross-checked is the one Cloudflare's edge appends.",
    "                        pseudo IPv4 'Overwrite headers': a Class E cf-connecting-ip is answered from cf-connecting-ipv6.",
    '                        2a06:98c0:3600::103, the address of every Worker on another zone that calls, is declared, never checked.',
  ]);
  assert.ok(lines.includes("  visitor   ← cf-connecting-ip, cross-checked with hop 1 (cloudflare-tunnel)'s x-forwarded-for entry"));
  assert.match(lines.find((line) => line.startsWith('  checked'))!, /^  checked   by the peer: hop 1 \(cloudflare-tunnel\) connects from 10\.0\.0\.5, on runtimes that hand over the peer\./);
  const none = createClientIp({ chain: ['cloudflare-tunnel'], ...quiet }).describe();
  assert.match(none, /1 cloudflare-tunnel   sets cf-connecting-ip, appends x-forwarded-for · no at: its peer isn't checked/);
});

test("cloudflareTunnel: secret-rule-missing is signed by Cloudflare's signs from cloudflared's address", () => {
  const signed = collecting([cloudflareTunnel({ at: CLOUDFLARED, originSecret })]);
  signed.clientIp.bucket(tunnelled(VISITOR, null), { peer: { address: CLOUDFLARED } });
  assert.deepEqual(signed.warnings.map((w) => w.code), ['secret-rule-missing']);
  const outside = collecting([cloudflareTunnel({ at: CLOUDFLARED, originSecret }), nginxXff()]);
  outside.clientIp.bucket(fetch({ 'cf-connecting-ip': VISITOR, 'cf-ray': 'x', 'x-forwarded-for': `${VISITOR}, 10.0.0.9` }));
  assert.deepEqual(outside.warnings.map((w) => w.code), []);
});
