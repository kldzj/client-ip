import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import type { ClientIpWarning } from '../src/errors';
import type { Explanation, Known, Unknown } from '../src/explain';
import { ipRanges } from '../src/ranges';

// The platform hops 'vercel', 'cloudflare-worker' and 'next-dev', through createClientIp() and its helpers.

const VISITOR = '198.51.100.7';
const quiet = { onWarning: false } as const;
const fetch = (headers: Record<string, string>, url = 'https://app.example/'): Request => new Request(url, { headers });

function known(explained: Explanation): Known {
  assert.equal(explained.kind, 'known', explained.summary);
  return explained as Known;
}
function unknown(explained: Explanation): Unknown {
  assert.equal(explained.kind, 'unknown', explained.summary);
  return explained as Unknown;
}

/** Runs `fn` with these environment variables set (undefined: unset), then puts the old values back. */
function withEnv<T>(vars: Record<string, string | undefined>, fn: () => T): T {
  const saved = Object.keys(vars).map((name) => [name, process.env[name]] as const);
  const put = (name: string, value: string | undefined): void => {
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  };
  for (const [name, value] of Object.entries(vars)) put(name, value);
  try {
    return fn();
  } finally {
    for (const [name, value] of saved) put(name, value);
  }
}

// ---- 'vercel' ----

const DEPLOYED = { VERCEL: '1', VERCEL_ENV: 'production', VERCEL_REGION: 'fra1' };

test("vercel: on a deployment, x-real-ip agreeing with x-forwarded-for is the visitor, checked by the platform", () => {
  withEnv(DEPLOYED, () => {
    const clientIp = createClientIp({ chain: ['vercel'], ...quiet });
    const request = fetch({ 'x-real-ip': VISITOR, 'x-forwarded-for': VISITOR, 'x-vercel-forwarded-for': VISITOR });
    assert.equal(clientIp(request), VISITOR);
    const explained = known(clientIp.explain(request));
    assert.deepEqual([explained.trust, explained.anchor, explained.header, explained.usable], ['checked', 'platform', 'x-real-ip', true]);
    assert.equal(clientIp.bucket(request), VISITOR);
  });
});

test('vercel: the platform check wants all three variables, and VERCEL_ENV production or preview', () => {
  const request = fetch({ 'x-real-ip': VISITOR, 'x-forwarded-for': VISITOR });
  const cases: [string, Record<string, string | undefined>, RegExp][] = [
    // Model a local environment with all three variables present.
    ['vercel dev', { VERCEL: '1', VERCEL_ENV: 'development', VERCEL_REGION: 'dev1' }, /VERCEL_ENV is 'development', not 'production' or 'preview' \(vercel dev\)/],
    // A production env pull can omit the region even when it supplies both other variables.
    ['next start with a pulled env file', { VERCEL: '1', VERCEL_ENV: 'production', VERCEL_REGION: undefined }, /VERCEL_REGION is unset\. This check needs a nonempty region at runtime/],
    ['system variables not exposed', { VERCEL: undefined, VERCEL_ENV: undefined, VERCEL_REGION: undefined }, /all unset.*Automatically expose System Environment Variables/],
    ['VERCEL not 1', { VERCEL: 'true', VERCEL_ENV: 'production', VERCEL_REGION: 'fra1' }, /VERCEL is 'true', not '1'/],
    ['VERCEL_ENV unset', { VERCEL: '1', VERCEL_ENV: undefined, VERCEL_REGION: 'fra1' }, /VERCEL_ENV is unset, not 'production' or 'preview'/],
    ['VERCEL_ENV in capitals', { VERCEL: '1', VERCEL_ENV: 'Production', VERCEL_REGION: 'fra1' }, /VERCEL_ENV is 'Production'/],
    ['VERCEL_REGION empty', { VERCEL: '1', VERCEL_ENV: 'preview', VERCEL_REGION: '' }, /VERCEL_REGION is ''/],
  ];
  for (const [label, vars, message] of cases) {
    withEnv(vars, () => {
      const clientIp = createClientIp({ chain: ['vercel'], ...quiet });
      const refused = unknown(clientIp.explain(request));
      assert.equal(refused.reason, 'not-on-platform', label);
      assert.match(refused.message, /^hop 1 \(vercel\): /, label);
      assert.match(refused.message, message, label);
      assert.equal(clientIp(request), undefined, label);
      assert.equal(clientIp.bucket(request), 'unknown:not-on-platform', label);
      assert.throws(() => clientIp.describe(), { name: 'ClientIpConfigError' }, label);
    });
  }
  withEnv({ ...DEPLOYED, VERCEL_ENV: 'preview' }, () => {
    assert.equal(createClientIp({ chain: ['vercel'], ...quiet })(request), VISITOR);
  });
});

test('vercel: describe lists the required and optional records and the full runtime check', () => {
  withEnv(DEPLOYED, () => {
    const description = createClientIp({ chain: ['vercel'], ...quiet }).describe();
    assert.match(description, /x-real-ip and x-forwarded-for must each hold the same single address/);
    assert.match(description, /x-vercel-forwarded-for must agree when present/);
    assert.match(description, /VERCEL is '1', VERCEL_ENV is 'production' or 'preview', and VERCEL_REGION is set and nonempty/);
  });
});

test('vercel: the check runs at first use, not at creation, and its result is kept', () => {
  const clientIp = withEnv({ VERCEL: undefined, VERCEL_ENV: undefined, VERCEL_REGION: undefined }, () => createClientIp({ chain: ['vercel'], ...quiet }));
  const request = fetch({ 'x-real-ip': VISITOR, 'x-forwarded-for': VISITOR });
  withEnv(DEPLOYED, () => assert.equal(clientIp(request), VISITOR));
  // a later change of the environment changes nothing: a new value needs a new instance (a redeploy)
  withEnv({ VERCEL: undefined, VERCEL_ENV: undefined, VERCEL_REGION: undefined }, () => assert.equal(clientIp(request), VISITOR));
});

test('vercel: x-real-ip must hold one address and agree with the one x-forwarded-for entry', () => {
  withEnv(DEPLOYED, () => {
    const clientIp = createClientIp({ chain: ['vercel'], ...quiet });
    const reason = (headers: Record<string, string>): string => {
      const explained = clientIp.explain(fetch(headers));
      return explained.kind === 'unknown' ? explained.reason : explained.kind;
    };
    assert.equal(reason({ 'x-forwarded-for': VISITOR }), 'missing');
    assert.match(unknown(clientIp.explain(fetch({ 'x-forwarded-for': VISITOR }))).hint!, /^For Vercel, x-real-ip and x-forwarded-for must each hold the same single address/);
    assert.equal(reason({ 'x-real-ip': VISITOR }), 'missing');
    assert.equal(reason({ 'x-real-ip': '', 'x-forwarded-for': VISITOR }), 'missing');
    assert.equal(reason({ 'x-real-ip': 'nope', 'x-forwarded-for': VISITOR }), 'not-an-ip');
    assert.equal(reason({ 'x-real-ip': `${VISITOR}, 203.0.113.9`, 'x-forwarded-for': VISITOR }), 'not-single');
    assert.equal(unknown(clientIp.explain(fetch({ 'x-real-ip': `${VISITOR}, 203.0.113.9` }))).message,
      'x-real-ip holds more than one value. Expected a single address for hop 1 (vercel)');
    assert.equal(reason({ 'x-real-ip': VISITOR, 'x-forwarded-for': `203.0.113.9, ${VISITOR}` }), 'not-single');
    assert.equal(reason({ 'x-real-ip': VISITOR, 'x-forwarded-for': '203.0.113.9' }), 'conflict');
    assert.equal(reason({ 'x-real-ip': VISITOR, 'x-forwarded-for': 'unknown' }), 'conflict');
    // compared as parsed addresses: the same address written two ways agrees
    assert.equal(reason({ 'x-real-ip': '2001:db8::1', 'x-forwarded-for': '2001:0db8:0:0::1' }), 'known');
    assert.equal(reason({ 'x-real-ip': VISITOR, 'x-forwarded-for': `::ffff:${VISITOR}` }), 'known');
    const conflict = unknown(clientIp.explain(fetch({ 'x-real-ip': VISITOR, 'x-forwarded-for': '203.0.113.9' })));
    assert.equal(conflict.message, `x-real-ip ${VISITOR} and x-forwarded-for[-1] 203.0.113.9 disagree. Expected the same address for hop 1 (vercel)`);
  });
});

test('vercel: x-vercel-forwarded-for, when present, must agree too', () => {
  withEnv(DEPLOYED, () => {
    const clientIp = createClientIp({ chain: ['vercel'], ...quiet });
    const base = { 'x-real-ip': VISITOR, 'x-forwarded-for': VISITOR };
    const reason = (value: string): string => {
      const explained = clientIp.explain(fetch({ ...base, 'x-vercel-forwarded-for': value }));
      return explained.kind === 'unknown' ? explained.reason : explained.kind;
    };
    assert.equal(reason(VISITOR), 'known');
    assert.equal(reason('203.0.113.9'), 'conflict');
    assert.equal(reason(`203.0.113.9, ${VISITOR}`), 'not-single');
    assert.equal(unknown(clientIp.explain(fetch({ ...base, 'x-vercel-forwarded-for': `203.0.113.9, ${VISITOR}` }))).message,
      'x-vercel-forwarded-for holds more than one value. Expected a single address for hop 1 (vercel)');
    assert.equal(reason('garbage'), 'conflict');
    assert.equal(reason(''), 'conflict');
    assert.match(known(clientIp.explain(fetch({ ...base, 'x-vercel-forwarded-for': VISITOR }))).trace, /x-vercel-forwarded-for agrees ✓/);
    const garbage = unknown(clientIp.explain(fetch({ ...base, 'x-vercel-forwarded-for': 'garbage' })));
    assert.equal(garbage.message, "x-vercel-forwarded-for is 'garbage', not an address. Expected the address from x-real-ip for hop 1 (vercel)");
    assert.match(garbage.hint!, /^For Vercel, x-real-ip and x-forwarded-for must each hold the same single address\. x-vercel-forwarded-for must agree when present\./);
  });
});

test('vercel: the peer is ignored, and a private answer is not usable', () => {
  withEnv(DEPLOYED, () => {
    const clientIp = createClientIp({ chain: ['vercel'], ...quiet });
    const request = fetch({ 'x-real-ip': VISITOR, 'x-forwarded-for': VISITOR });
    assert.equal(clientIp(request, { peer: { address: '203.0.113.9' } }), VISITOR);
    assert.equal(clientIp(request, { peer: null }), VISITOR);
    const node = { headers: { 'x-real-ip': VISITOR, 'x-forwarded-for': VISITOR }, socket: { remoteAddress: '10.0.0.1', destroyed: true } };
    assert.equal(clientIp(node), VISITOR);
    const lan = fetch({ 'x-real-ip': '10.0.0.5', 'x-forwarded-for': '10.0.0.5' });
    assert.equal(known(clientIp.explain(lan)).usable, false);
    assert.equal(clientIp.internal(lan), false);
  });
});

test('vercel: one per chain, with nothing in front of it or behind it', () => {
  assert.throws(() => createClientIp({ chain: ['cloudflare', 'vercel'] }), (error: { issues: { where: string; message: string }[] }) =>
    error.issues.some((issue) => /is the whole chain/.test(issue.message)),
  );
  assert.throws(() => createClientIp({ chain: ['vercel', 'vercel'] }), { name: 'ClientIpConfigError' });
});

// ---- 'cloudflare-worker' ----

/** Runs `fn` with globalThis.navigator replaced by `navigator` (a descriptor's getter, or a value), then restores it. */
function withNavigator<T>(navigator: PropertyDescriptor, fn: () => T): T {
  const saved = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  Object.defineProperty(globalThis, 'navigator', { configurable: true, enumerable: true, ...navigator });
  try {
    return fn();
  } finally {
    if (saved === undefined) delete (globalThis as { navigator?: unknown }).navigator;
    else Object.defineProperty(globalThis, 'navigator', saved);
  }
}
const WORKERS = { value: { userAgent: 'Cloudflare-Workers' } };
const WORKER_ADDRESS = '2a06:98c0:3600::103';

test('cloudflare-worker: in a Worker, cf-connecting-ip is the visitor, checked by the platform', () => {
  withNavigator(WORKERS, () => {
    const clientIp = createClientIp({ chain: ['cloudflare-worker'], ...quiet });
    const request = fetch({ 'cf-connecting-ip': VISITOR, 'cf-ray': '8f0c2a1b3c4d5e6f-FRA' });
    assert.equal(clientIp(request), VISITOR);
    const explained = known(clientIp.explain(request));
    assert.deepEqual([explained.trust, explained.anchor, explained.header, explained.usable], ['checked', 'platform', 'cf-connecting-ip', true]);
    assert.equal(clientIp.bucket(fetch({ 'cf-connecting-ip': '2001:db8:1:2:3:4:5:6' })), '2001:db8:1:2::/64');
  });
});

test("cloudflare-worker: anywhere navigator.userAgent isn't 'Cloudflare-Workers', calls answer not-on-platform", () => {
  const request = fetch({ 'cf-connecting-ip': VISITOR });
  const cases: [string, PropertyDescriptor, RegExp][] = [
    ['Node.js', { value: { userAgent: 'Node.js/24' } }, /navigator\.userAgent is 'Node\.js\/24', not 'Cloudflare-Workers'/],
    ['no navigator', { value: undefined }, /there is no navigator\.userAgent/],
    ['a userAgent that is not a string', { value: { userAgent: 42 } }, /there is no navigator\.userAgent/],
    ['a navigator whose getter throws', { get: () => { throw new Error('denied'); } }, /there is no navigator\.userAgent/],
    ['close, but not equal', { value: { userAgent: 'cloudflare-workers' } }, /'cloudflare-workers', not 'Cloudflare-Workers'/],
  ];
  for (const [label, navigator, message] of cases) {
    withNavigator(navigator, () => {
      const clientIp = createClientIp({ chain: ['cloudflare-worker'], ...quiet });
      const refused = unknown(clientIp.explain(request));
      assert.equal(refused.reason, 'not-on-platform', label);
      assert.match(refused.message, /^hop 1 \(cloudflare-worker\): /, label);
      assert.match(refused.message, message, label);
      assert.equal(clientIp(request), undefined, label);
    });
  }
});

test('cloudflare-worker: the check runs at first use and is kept', () => {
  const clientIp = withNavigator({ value: undefined }, () => createClientIp({ chain: ['cloudflare-worker'], ...quiet }));
  const request = fetch({ 'cf-connecting-ip': VISITOR });
  withNavigator(WORKERS, () => assert.equal(clientIp(request), VISITOR));
  withNavigator({ value: undefined }, () => assert.equal(clientIp(request), VISITOR));
});

test("cloudflare-worker: Cloudflare's shared Worker address is declared, never checked", () => {
  withNavigator(WORKERS, () => {
    const clientIp = createClientIp({ chain: ['cloudflare-worker'], ...quiet });
    const request = fetch({ 'cf-connecting-ip': WORKER_ADDRESS, 'cf-worker': 'other.example' });
    const explained = known(clientIp.explain(request));
    assert.deepEqual([explained.ip, explained.trust, explained.usable], [WORKER_ADDRESS, 'declared', false]);
    assert.equal(clientIp(request), undefined);
    assert.equal(clientIp.within(request, ipRanges('2a06:98c0::/29')), false);
    assert.equal(clientIp.bucket(request), 'declared');
    // written another way, it is the same address
    assert.equal(known(clientIp.explain(fetch({ 'cf-connecting-ip': '2a06:98c0:3600:0:0:0:0:103' }))).trust, 'declared');
  });
});

test('cloudflare-worker: cf-connecting-ip must hold one address; the peer and other headers do not give the visitor', () => {
  withNavigator(WORKERS, () => {
    const clientIp = createClientIp({ chain: ['cloudflare-worker'], ...quiet });
    const reason = (headers: Record<string, string>): string => {
      const explained = clientIp.explain(fetch(headers));
      return explained.kind === 'unknown' ? explained.reason : explained.kind;
    };
    assert.equal(reason({ 'x-forwarded-for': VISITOR, 'x-real-ip': VISITOR }), 'missing');
    assert.match(unknown(clientIp.explain(fetch({}))).hint!, /^Cloudflare replaces cf-connecting-ip on every request a deployed Worker receives/);
    assert.equal(reason({ 'cf-connecting-ip': '' }), 'missing');
    assert.equal(reason({ 'cf-connecting-ip': 'garbage' }), 'not-an-ip');
    assert.equal(reason({ 'cf-connecting-ip': `${VISITOR}, 203.0.113.9` }), 'not-single');
    const request = fetch({ 'cf-connecting-ip': VISITOR, 'x-forwarded-for': '203.0.113.9', 'x-real-ip': '203.0.113.10' });
    assert.equal(clientIp(request, { peer: { address: '203.0.113.11' } }), VISITOR);
    assert.match(known(clientIp.explain(request)).trace, /not read\s+x-real-ip '203\.0\.113\.10'/);
  });
});

// ---- 'next-dev' ----

const DEV = { NODE_ENV: 'development' };
/** A next-dev instance, made and used in development. */
function nextDev(onWarning: ((warning: ClientIpWarning) => void) | false = false) {
  return withEnv(DEV, () => createClientIp({ chain: ['next-dev'], onWarning }));
}
/** What `next dev -H 127.0.0.1` hands the app for a browser on this machine: Next.js filled x-forwarded-for. */
const local = (headers: Record<string, string> = {}): Record<string, string> => ({ 'x-forwarded-for': '127.0.0.1', host: 'localhost:3000', ...headers });
const LOOPBACK = ipRanges('127.0.0.1, ::1');

test("next-dev: refused at creation unless NODE_ENV is 'development'", () => {
  for (const value of [undefined, 'production', 'test', 'Development', '']) {
    withEnv({ NODE_ENV: value }, () => {
      assert.throws(
        () => createClientIp({ chain: ['next-dev'], ...quiet }),
        (error: { name: string; issues: { where: string; message: string }[] }) => {
          assert.equal(error.name, 'ClientIpConfigError');
          assert.equal(error.issues.length, 1, String(value));
          assert.equal(error.issues[0]!.where, 'hop 1 (next-dev)');
          assert.match(error.issues[0]!.message, value === undefined ? /NODE_ENV is unset, not 'development'/ : /NODE_ENV is '.*', not 'development'/);
          return true;
        },
      );
    });
  }
  assert.doesNotThrow(() => nextDev());
});

test("next-dev: at first use NODE_ENV must still be 'development'", () => {
  const clientIp = nextDev();
  const refused = withEnv({ NODE_ENV: 'production' }, () => unknown(clientIp.explain(fetch(local()))));
  assert.equal(refused.reason, 'not-on-platform');
  assert.match(refused.message, /^hop 1 \(next-dev\): NODE_ENV is 'production'/);
});

test('next-dev: a loopback answer from localhost is checked, usable, internal and within 127.0.0.1 and ::1', () => {
  const clientIp = nextDev();
  withEnv(DEV, () => {
    for (const address of ['127.0.0.1', '::1', '::ffff:127.0.0.1', '127.0.0.53']) {
      const request = fetch(local({ 'x-forwarded-for': address }));
      const explained = known(clientIp.explain(request));
      assert.deepEqual([explained.trust, explained.anchor, explained.header, explained.usable], ['checked', 'dev-loopback', 'x-forwarded-for', true], address);
      assert.match(explained.trace, /loopback, Host and available request metadata passed their checks/);
      assert.doesNotMatch(explained.trace, /sent from a page/);
      assert.equal(clientIp(request), explained.ip, address);
      assert.equal(clientIp.internal(request), true, address);
      assert.equal(clientIp.within(request, LOOPBACK), address !== '127.0.0.53', address);
      assert.equal(clientIp.bucket(request), explained.key, address);
      assert.equal(explained.bucket, explained.key, address);
    }
  });
});

test('next-dev: Host must be localhost, 127.0.0.1 or [::1], in any case, with an optional port', () => {
  const clientIp = nextDev();
  withEnv(DEV, () => {
    const loopback = ['localhost', 'localhost:3000', 'LocalHost:3000', '127.0.0.1', '127.0.0.1:65535', '[::1]', '[::1]:3000', 'localhost:1', 'localhost:08080'];
    const other = [
      'localhost.', 'localhost.:3000', 'app.localhost', 'localhost.evil.example', 'evil.example', '127.0.0.2', '[0:0:0:0:0:0:0:1]', '::1', '[::1',
      'localhost:', 'localhost:65536', 'localhost:123456', 'localhost:3000:1', 'localhost:+80', 'localhost:3e3', 'localhost:30 00', 'localhost, evil.example',
      '127.0.0.1.nip.io', 'localhost%00', '',
    ];
    for (const host of loopback) assert.equal(known(clientIp.explain(fetch(local({ host })))).trust, 'checked', host);
    for (const host of other) {
      const explained = known(clientIp.explain(fetch(local({ host }))));
      assert.deepEqual([explained.trust, explained.usable], ['declared', false], host);
      assert.equal(clientIp.internal(fetch(local({ host }))), false, host);
      assert.equal(explained.key, '127.0.0.1', host);
      assert.equal(clientIp.bucket(fetch(local({ host }))), 'declared', host);
    }
    // a request without Host (HTTP/1.0, or a Node request object without one)
    const node = { headers: { 'x-forwarded-for': '127.0.0.1' }, socket: { remoteAddress: '127.0.0.1' } };
    assert.equal(known(clientIp.explain(node)).trust, 'declared');
    const rebinding = known(clientIp.explain(fetch(local({ host: 'rebind.evil.example:3000' }))));
    assert.match(rebinding.trace, /Host 'rebind\.evil\.example:3000' isn't localhost, 127\.0\.0\.1 or \[::1\]/);
  });
});

test('next-dev: Sec-Fetch-Site, when present, must be same-origin or none', () => {
  const clientIp = nextDev();
  withEnv(DEV, () => {
    for (const site of ['same-origin', 'none']) assert.equal(known(clientIp.explain(fetch(local({ 'sec-fetch-site': site })))).trust, 'checked', site);
    for (const site of ['cross-site', 'same-site', 'Same-Origin', '', 'same-origin, cross-site']) {
      assert.equal(known(clientIp.explain(fetch(local({ 'sec-fetch-site': site })))).trust, 'declared', site);
    }
    assert.match(known(clientIp.explain(fetch(local({ 'sec-fetch-site': 'cross-site' })))).trace, /Sec-Fetch-Site 'cross-site' isn't same-origin or none/);
  });
});

test('next-dev: Origin and Referer, when present, must be loopback origins', () => {
  const clientIp = nextDev();
  withEnv(DEV, () => {
    const origins = ['http://localhost:3000', 'https://localhost', 'http://127.0.0.1:3000', 'http://[::1]:3000', 'HTTP://LOCALHOST:3000'];
    const badOrigins = ['null', 'http://evil.example', 'http://localhost.evil.example', 'http://localhost:3000/', 'ftp://localhost', 'http://user@localhost', 'localhost:3000', 'http://', 'http://localhost:99999', 'http://localhost:3000, http://evil.example'];
    for (const origin of origins) assert.equal(known(clientIp.explain(fetch(local({ origin })))).trust, 'checked', origin);
    for (const origin of badOrigins) assert.equal(known(clientIp.explain(fetch(local({ origin })))).trust, 'declared', origin);

    const referers = ['http://localhost:3000/', 'http://localhost:3000', 'http://localhost:3000/admin?x=1#top', 'http://127.0.0.1:3000?x', 'https://[::1]/#a'];
    const badReferers = ['http://evil.example/', 'http://evil.example/?http://localhost:3000/', 'http://localhost@evil.example/', 'http://evil.example@localhost/', 'https://localhost.:3000/', 'about:client', '/relative', 'http://localhost.evil.example/'];
    for (const referer of referers) assert.equal(known(clientIp.explain(fetch(local({ referer })))).trust, 'checked', referer);
    for (const referer of badReferers) assert.equal(known(clientIp.explain(fetch(local({ referer })))).trust, 'declared', referer);

    const post = fetch(local({ 'sec-fetch-site': 'cross-site', origin: 'https://evil.example', referer: 'https://evil.example/form' }));
    assert.equal(clientIp(post), undefined);
    assert.equal(clientIp.internal(post), false);
    assert.equal(clientIp.within(post, LOOPBACK), false);
    assert.match(known(clientIp.explain(fetch(local({ origin: 'null' })))).trace, /Origin 'null' isn't a loopback origin/);
  });
});

test('next-dev: every other answer is known but declared, with a shared bucket without a peer', () => {
  const clientIp = nextDev();
  withEnv(DEV, () => {
    for (const address of ['192.168.1.20', VISITOR, '2001:db8::7']) {
      const request = fetch(local({ 'x-forwarded-for': address }));
      const explained = known(clientIp.explain(request));
      assert.deepEqual([explained.trust, explained.usable, explained.anchor], ['declared', false, undefined], address);
      assert.equal(clientIp(request), undefined, address);
      assert.equal(clientIp.internal(request), false, address);
      assert.equal(clientIp.bucket(request), 'declared', address);
      assert.equal(clientIp.explain(request, { peer: { address: '::1' } }).bucket, 'peer:::1', address);
    }
  });
});

test('next-dev: x-forwarded-for must hold exactly one address; the peer does not give the visitor', () => {
  const clientIp = nextDev();
  withEnv(DEV, () => {
    const reason = (headers: Record<string, string>): string => {
      const explained = clientIp.explain(fetch(headers));
      return explained.kind === 'unknown' ? explained.reason : explained.kind;
    };
    assert.equal(reason({ host: 'localhost:3000' }), 'missing');
    // an empty X-Forwarded-For: suppresses Next.js's fill
    assert.equal(reason(local({ 'x-forwarded-for': '' })), 'missing');
    assert.equal(reason(local({ 'x-forwarded-for': '203.0.113.9, 127.0.0.1' })), 'not-single');
    assert.equal(reason(local({ 'x-forwarded-for': 'localhost' })), 'not-an-ip');
    const request = fetch(local());
    assert.equal(clientIp(request, { peer: { address: '203.0.113.9' } }), '127.0.0.1');
    assert.equal(clientIp(fetch(local({ 'x-forwarded-for': VISITOR })), { peer: { address: '127.0.0.1' } }), undefined);
  });
});

test('next-dev: the first call warns dev-loopback once, saying what is trusted and when', () => {
  const warnings: ClientIpWarning[] = [];
  const clientIp = nextDev((warning) => warnings.push(warning));
  assert.equal(warnings.length, 0, 'nothing at creation');
  withEnv(DEV, () => {
    clientIp(fetch(local()));
    clientIp(fetch(local()));
    clientIp.explain(fetch(local()));
    // a declared loopback answer (a cross-site page) is no gateway either
    clientIp(fetch(local({ 'sec-fetch-site': 'cross-site', origin: 'https://evil.example' })));
  });
  const devLoopback = warnings.filter((warning) => warning.code === 'dev-loopback');
  assert.equal(devLoopback.length, 1);
  assert.equal(devLoopback[0]!.count, 1);
  assert.match(devLoopback[0]!.message, /loopback/);
  assert.match(devLoopback[0]!.message, /localhost, 127\.0\.0\.1 or \[::1\]/);
  assert.match(devLoopback[0]!.message, /Sec-Fetch-Site/);
  assert.match(devLoopback[0]!.message, /next dev -H 127\.0\.0\.1/);
  // loopback answers, checked or declared, are exempt from private-answer
  assert.equal(warnings.filter((warning) => warning.code === 'private-answer').length, 0);
});
