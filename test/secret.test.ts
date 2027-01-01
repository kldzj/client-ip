import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import { ClientIpConfigError, type ClientIpWarning } from '../src/errors';
import type { Explanation, Known, Unknown } from '../src/explain';
import type { SecretCheck, SecretFailure } from '../src/hop';
import { proxy } from '../src/hops/proxy';
import { traefik } from '../src/hops/traefik';
import { equalsAny, fromEnv, originSecretCheck } from '../src/secret';
import type { WarningEvent } from '../src/warnings';
import { edge } from './helpers/hops';

// The origin secret through its users: proxy({ originSecret }) in a chain, and the SecretCheck contract (src/hop.ts)
// that every hop function builds from its option.

const quiet = { onWarning: false } as const;
/** base64url, 43 characters: what `crypto.randomBytes(32).toString('base64url')` gives. */
const SECRET = 'q8Zr0dWm3Yk1Jx7Vb2Nc5Hs9Tf4Lp6Ge0Ua8Oi2Ey1R';
const NEXT = 'M1n2B3v4C5x6Z7l8K9j0H1g2F3d4S5a6P7o8I9u0Y1t';
const VISITOR = '198.51.100.7';

const fetch = (headers: Record<string, string> | [string, string][]): Request => new Request('https://app.example/', { headers });
/** A Node.js-shaped request, whose duplicate lines a framework may keep apart as an array. */
const node = (headers: Record<string, string | string[]>) => ({ headers, socket: { remoteAddress: '192.0.2.1', destroyed: false } }) as never;

function known(explained: Explanation): Known {
  assert.equal(explained.kind, 'known', explained.summary);
  return explained as Known;
}
function unknown(explained: Explanation): Unknown {
  assert.equal(explained.kind, 'unknown', explained.summary);
  return explained as Unknown;
}

/** nginx with `proxy_set_header X-Proxy-Auth`, read on a runtime without a peer: only the secret anchors. */
function nginx(value: unknown, extra: Record<string, unknown> = {}, options: { name?: string; onWarning?: (warning: ClientIpWarning) => void } = {}) {
  return createClientIp({
    chain: [proxy({ name: options.name ?? 'nginx', writes: 'x-real-ip', originSecret: { header: 'X-Proxy-Auth', value, ...extra } as never })],
    onWarning: options.onWarning ?? false,
  });
}

/** The SecretCheck for an option, failing the test when the option is refused. */
function checkOf(option: unknown): SecretCheck {
  const made = originSecretCheck(option, 'proxy()');
  assert.ok('check' in made, 'problems' in made ? made.problems.join(' ') : '');
  return made.check;
}

/** The problems with an option, failing the test when it is accepted. */
function problemsOf(option: unknown): string {
  const made = originSecretCheck(option, 'proxy()');
  assert.ok('problems' in made, 'the option was accepted');
  return made.problems.join(' ');
}

/** A ClientIpConfigError's issues, unwrapped. */
const issuesOf = (error: ClientIpConfigError): string => error.issues.map((issue) => issue.message).join(' ');

/** Runs `fn` with environment variables set (undefined: unset), restoring them after. */
function withEnv<T>(variables: Record<string, string | undefined>, fn: () => T): T {
  const saved = Object.fromEntries(Object.keys(variables).map((name) => [name, process.env[name]]));
  const apply = (values: Record<string, string | undefined>) => {
    for (const [name, value] of Object.entries(values)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  };
  apply(variables);
  try {
    return fn();
  } finally {
    apply(saved);
  }
}

// ---- Verification ----

test('a valid secret anchors its hop: the answer is checked by the secret', () => {
  const clientIp = nginx(SECRET);
  const explained = known(clientIp.explain(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET })));
  assert.deepEqual([explained.ip, explained.trust, explained.anchor], [VISITOR, 'checked', 'secret']);
  assert.equal(unknown(clientIp.explain(fetch({ 'x-real-ip': VISITOR }))).reason, 'secret-failed');
  assert.equal(unknown(clientIp.explain(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': NEXT }))).reason, 'secret-failed');
});

test('rotation: every configured value is accepted, from code and from fromEnv()', () => {
  const inCode = nginx([SECRET, NEXT]);
  withEnv({ CIP_TEST_ROTATE: SECRET, CIP_TEST_ROTATE_NEXT: NEXT }, () => {
    const fromVariables = nginx(fromEnv('CIP_TEST_ROTATE', 'CIP_TEST_ROTATE_NEXT'));
    for (const clientIp of [inCode, fromVariables]) {
      for (const value of [SECRET, NEXT]) assert.equal(clientIp(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': value })), VISITOR);
      assert.equal(clientIp.bucket(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': `${SECRET.slice(0, -1)}S` })), 'unknown:secret-failed');
    }
  });
});

test('a duplicate line or a comma list is invalid, even when every value in it is valid', () => {
  const clientIp = nginx([SECRET, NEXT]);
  const invalid = [
    fetch([['x-real-ip', VISITOR], ['x-proxy-auth', SECRET], ['x-proxy-auth', SECRET]]),
    fetch([['x-real-ip', VISITOR], ['x-proxy-auth', 'guess'], ['x-proxy-auth', SECRET]]),
    fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': `${SECRET}, ${NEXT}` }),
    fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': `${SECRET},` }),
    fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': `,${SECRET}` }),
    node({ 'x-real-ip': VISITOR, 'x-proxy-auth': [SECRET, SECRET] }),
    node({ 'x-real-ip': VISITOR, 'x-proxy-auth': [SECRET, NEXT] }),
  ];
  for (const request of invalid) {
    const explained = unknown(clientIp.explain(request));
    assert.equal(explained.reason, 'secret-failed');
    assert.equal(explained.trace.includes(SECRET.slice(0, 12)), false, explained.trace);
  }
  // one line, in either runtime's shape, with the whitespace around a field value that HTTP allows
  assert.equal(clientIp(node({ 'x-real-ip': VISITOR, 'x-proxy-auth': [SECRET] })), VISITOR);
  assert.equal(clientIp(node({ 'x-real-ip': VISITOR, 'x-proxy-auth': ` ${NEXT}\t` })), VISITOR);
});

test('a prefix, an extension or a near miss of a value is invalid', () => {
  const check = checkOf({ header: 'x-proxy-auth', value: [SECRET, NEXT] });
  assert.equal(check.ready(), undefined);
  for (const value of [SECRET, NEXT]) assert.equal(check.matches(value), true);
  for (const value of [undefined, '', SECRET.slice(0, -1), `${SECRET}A`, `${SECRET}${NEXT}`, SECRET.toLowerCase(), `${SECRET}\u0000`, `x${SECRET.slice(1)}`, 'A'.repeat(43)]) {
    assert.equal(check.matches(value), false, String(value));
  }
});

// ---- enforce: false ----

test("enforce: false (report-only): a known answer on failure shares 'unverified' without a peer", () => {
  const clientIp = nginx(SECRET, { enforce: false });
  const failed = known(clientIp.explain(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': 'guess' })));
  assert.deepEqual([failed.ip, failed.trust, failed.usable], [VISITOR, 'declared', false]);
  assert.equal(clientIp.bucket(fetch({ 'x-real-ip': VISITOR })), 'unverified');
  assert.equal(clientIp(fetch({ 'x-real-ip': VISITOR })), undefined);
  // a valid secret still anchors
  const valid = known(clientIp.explain(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET })));
  assert.deepEqual([valid.trust, valid.anchor], ['checked', 'secret']);
  assert.equal(clientIp.bucket(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET })), VISITOR);
  assert.equal(checkOf({ header: 'x-proxy-auth', value: SECRET, enforce: false }).mode(), 'report-only');
  assert.equal(checkOf({ header: 'x-proxy-auth', value: SECRET }).mode(), 'enforced');
});

test('enforce: false never softens an unset secret: it fails closed as secret-unset', () => {
  const clientIp = nginx(undefined, { enforce: false });
  assert.equal(clientIp.bucket(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET })), 'unknown:secret-unset');
});

// ---- Values ----

test('a value given in code is checked when the hop is made: base64url, at least 32 characters, never shown', () => {
  const cases: [unknown, string][] = [
    ['c2hvcnQ', 'shorter than 32 characters'],
    [`${SECRET.slice(0, 40)}+/=`, 'outside base64url'],
    [`${SECRET}=`, 'outside base64url'],
    [`${SECRET}\n`, 'trailing newline'],
    [`${SECRET} `, 'trailing newline'],
    [`${SECRET.slice(0, 20)}é${SECRET.slice(20)}`, 'outside base64url'],
    [[SECRET, 'c2hvcnQ'], 'entry 2 of 2, is shorter'],
    [[SECRET, 42], 'at entry 2'],
    [[undefined, 'c2hvcnQ'], 'entry 2 of 2, is shorter'],
    [42, 'must be a string'],
    [{ value: SECRET }, 'must be a string'],
  ];
  for (const [value, expected] of cases) {
    const problems = problemsOf({ header: 'x-proxy-auth', value });
    assert.ok(problems.includes(expected), `${problems} (for ${String(value)})`);
    assert.equal(problems.includes(SECRET.slice(0, 12)), false, problems);
    assert.throws(() => nginx(value), (error: unknown) => error instanceof ClientIpConfigError && issuesOf(error).includes(expected) && !error.message.includes(SECRET.slice(0, 12)));
  }
  // exactly 32 characters is enough
  assert.equal(checkOf({ header: 'x-proxy-auth', value: SECRET.slice(0, 32) }).ready(), undefined);
});

test('a value that is not a string is named by its type, never shown: a numeric token, or the secret given as the option', () => {
  const TOKEN = 123456789012345;
  const cases: [unknown, string][] = [
    [{ header: 'x-proxy-auth', value: TOKEN }, 'originSecret.value for x-proxy-auth is a number: it must be a string'],
    [{ header: 'x-proxy-auth', value: [SECRET, TOKEN] }, 'originSecret.value for x-proxy-auth has a number at entry 2: every value is a string'],
    [{ header: 'x-proxy-auth', value: true }, 'originSecret.value for x-proxy-auth is a boolean: it must be a string'],
    [SECRET, 'proxy() takes originSecret as { header, value, enforce }'],
  ];
  for (const [option, expected] of cases) {
    const problems = problemsOf(option);
    assert.ok(problems.includes(expected), problems);
    assert.equal(problems.includes(String(TOKEN)), false, problems);
    assert.equal(problems.includes(SECRET.slice(0, 12)), false, problems);
  }
  // a function's result at first use
  const explained = unknown(nginx(() => TOKEN).explain(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET })));
  assert.equal(explained.reason, 'secret-unset');
  assert.ok(explained.message.includes('is a number'), explained.message);
  assert.equal(explained.message.includes(String(TOKEN)), false, explained.message);
});

test("a missing value, or a missing array entry, is 'secret-unset' at first use, not a startup error", () => {
  for (const value of [undefined, null, '', [], [SECRET, undefined], [SECRET, ''], ['', NEXT]]) {
    const clientIp = nginx(value);
    const explained = unknown(clientIp.explain(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET })));
    assert.equal(explained.reason, 'secret-unset', String(value));
    assert.ok(explained.message.startsWith('hop 1 (nginx): originSecret.value for x-proxy-auth '), explained.message);
    assert.equal(explained.message.includes('Transform Rule'), false, explained.message);
  }
});

test('a function runs once, at first use, and its result is kept; a bad result is secret-unset, never shown', () => {
  let calls = 0;
  let next: unknown = SECRET;
  const clientIp = nginx(() => {
    calls++;
    return next;
  });
  assert.equal(calls, 0, 'not run when the hop is made');
  assert.equal(clientIp(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET })), VISITOR);
  next = NEXT;
  assert.equal(clientIp(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET })), VISITOR);
  assert.equal(clientIp.bucket(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': NEXT })), 'unknown:secret-failed');
  assert.equal(calls, 1);

  const results: [() => unknown, string][] = [
    [() => undefined, 'returned is undefined'],
    [() => 'c2hvcnQ', 'is shorter than 32'],
    [() => `${SECRET}\n`, 'trailing newline'],
    [() => [SECRET, undefined], 'no value at entry 2 of 2'],
    [() => Promise.resolve(SECRET), 'is a Promise'],
    [
      () => {
        throw new Error(`boom ${SECRET}`);
      },
      'threw',
    ],
  ];
  for (const [fn, expected] of results) {
    const explained = unknown(nginx(fn).explain(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET })));
    assert.equal(explained.reason, 'secret-unset');
    assert.ok(explained.message.includes(expected), explained.message);
    assert.ok(explained.message.includes('x-proxy-auth'), explained.message);
    assert.equal(explained.message.includes(SECRET.slice(0, 12)), false, explained.message);
  }
});

// ---- fromEnv ----

test('fromEnv reads its variables at first use, not when it is called or the chain is made', () => {
  withEnv({ CIP_TEST_LATE: undefined }, () => {
    const clientIp = nginx(fromEnv('CIP_TEST_LATE'));
    process.env.CIP_TEST_LATE = SECRET;
    assert.equal(clientIp(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET })), VISITOR);
    // kept: a new value needs a new process
    process.env.CIP_TEST_LATE = NEXT;
    assert.equal(clientIp.bucket(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': NEXT })), 'unknown:secret-failed');
  });
});

test('fromEnv itself returns the value, the values of a rotation, or undefined when any variable is unset or empty', () => {
  withEnv({ CIP_TEST_A: SECRET, CIP_TEST_B: NEXT, CIP_TEST_EMPTY: '', CIP_TEST_UNSET: undefined }, () => {
    assert.equal(fromEnv('CIP_TEST_A')(), SECRET);
    assert.deepEqual(fromEnv('CIP_TEST_A', 'CIP_TEST_B')(), [SECRET, NEXT]);
    assert.equal(fromEnv('CIP_TEST_A', 'CIP_TEST_UNSET')(), undefined);
    assert.equal(fromEnv('CIP_TEST_EMPTY')(), undefined);
    assert.equal(fromEnv(42 as never)(), undefined);
  });
});

test('an unset variable is secret-unset, naming every unset variable and no Transform Rule; a rotation needs them all', () => {
  withEnv({ CIP_TEST_SET: SECRET, CIP_TEST_GONE: undefined, CIP_TEST_GONE_TOO: '' }, () => {
    const one = unknown(nginx(fromEnv('CIP_TEST_GONE')).explain(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET })));
    assert.equal(one.reason, 'secret-unset');
    assert.equal(one.message, "hop 1 (nginx): the origin secret's variable CIP_TEST_GONE is not set in this process. Set it, or remove originSecret (every answer is then 'declared')");

    const rotation = unknown(nginx(fromEnv('CIP_TEST_SET', 'CIP_TEST_GONE', 'CIP_TEST_GONE_TOO')).explain(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET })));
    assert.equal(rotation.reason, 'secret-unset');
    assert.ok(rotation.message.includes('variables CIP_TEST_GONE and CIP_TEST_GONE_TOO are not set'), rotation.message);
    assert.ok(rotation.message.includes('a rotation needs every variable it names'), rotation.message);
    assert.equal(rotation.message.includes('CIP_TEST_SET'), false, rotation.message);
  });
});

test('a malformed variable is secret-unset, naming the variable and never its value', () => {
  withEnv({ CIP_TEST_SHORT: 'c2hvcnQ', CIP_TEST_NEWLINE: `${SECRET}\n` }, () => {
    const short = unknown(nginx(fromEnv('CIP_TEST_SHORT')).explain(fetch({ 'x-real-ip': VISITOR })));
    assert.equal(short.reason, 'secret-unset');
    assert.ok(short.message.includes("variable CIP_TEST_SHORT is shorter than 32 characters"), short.message);
    assert.equal(short.message.includes('c2hvcnQ'), false);
    const newline = unknown(nginx(fromEnv('CIP_TEST_NEWLINE')).explain(fetch({ 'x-real-ip': VISITOR })));
    assert.ok(newline.message.includes('CIP_TEST_NEWLINE ends with a line break'), newline.message);
    assert.equal(newline.message.includes(SECRET.slice(0, 12)), false);
  });
});

test('fromEnv names that are not variable names are refused when the hop is made', () => {
  assert.ok(problemsOf({ header: 'x-proxy-auth', value: fromEnv('') }).includes("fromEnv() takes the names of environment variables, not ''"));
  assert.ok(problemsOf({ header: 'x-proxy-auth', value: fromEnv('OK', 'NOT OK', 7 as never) }).includes("not 'NOT OK', 7"));
});

test('the misconfigured warning for an unset secret names the variable, never a value or the Transform Rule', () => {
  const warnings: ClientIpWarning[] = [];
  withEnv({ CIP_TEST_WARN: undefined }, () => {
    const clientIp = nginx(fromEnv('CIP_TEST_WARN'), {}, { name: 'nginx-warn-unset', onWarning: (warning) => warnings.push(warning) });
    clientIp.bucket(fetch({ 'x-real-ip': VISITOR, 'x-proxy-auth': SECRET }));
  });
  assert.equal(warnings.length, 1);
  assert.deepEqual([warnings[0]!.code, warnings[0]!.reason], ['misconfigured', 'secret-unset']);
  assert.ok(warnings[0]!.message.includes('CIP_TEST_WARN is not set'), warnings[0]!.message);
  assert.equal(warnings[0]!.message.includes('Transform Rule'), false);
});

// ---- Header names ----

test('header names: the header is lower-cased, and names a visitor could hide a duplicate line in are refused on every hop', () => {
  assert.equal(checkOf({ header: 'X-Proxy-Auth', value: SECRET }).header, 'x-proxy-auth');
  const context = { reads: new Set<string>(), cloudflare: false };
  const refused: [string, string][] = [
    ['Host', 'routes the request'],
    ['connection', 'hop-by-hop'],
    ['keep-alive', 'hop-by-hop'],
    ['te', 'hop-by-hop'],
    ['trailer', 'hop-by-hop'],
    ['transfer-encoding', 'hop-by-hop'],
    ['upgrade', 'hop-by-hop'],
    ['proxy-authorization', 'hop-by-hop'],
    ['Proxy-Secret', 'hop-by-hop'],
    ['cf-origin-auth', 'Cloudflare header'],
    ['CF-Ray', 'Cloudflare header'],
    ['cookie', 'holds cookies'],
    ['set-cookie', 'holds cookies'],
  ];
  for (const name of ['age', 'authorization', 'content-length', 'content-type', 'etag', 'expires', 'from', 'if-modified-since', 'if-unmodified-since', 'last-modified', 'location', 'max-forwards', 'referer', 'retry-after', 'server', 'user-agent']) {
    refused.push([name, 'keeps only the first line']);
  }
  for (const [name, expected] of refused) {
    for (const cloudflare of [false, true]) {
      const problems = checkOf({ header: name, value: SECRET }).problems({ ...context, cloudflare });
      assert.equal(problems.length, 1, `${name}: ${problems.join(' ')}`);
      assert.ok(problems[0]!.includes(expected) && problems[0]!.includes(`'${name.toLowerCase()}'`), problems[0]);
    }
  }
  for (const name of ['x-origin-auth', 'x-proxy-auth', 'x-cf-secret', 'origin', 'via', 'sec-secret', 'x-forwarded-proto']) {
    assert.deepEqual(checkOf({ header: name, value: SECRET }).problems(context), [], name);
  }
});

test("header names: a header the chain reads is refused, at startup with the chain's other problems", () => {
  const check = checkOf({ header: 'x-real-ip', value: SECRET });
  assert.ok(check.problems({ reads: new Set(['x-real-ip']), cloudflare: false })[0]!.includes('is a header this chain reads'));
  assert.throws(
    () => createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', originSecret: { header: 'X-Real-IP', value: SECRET } })], ...quiet }),
    (error: unknown) => error instanceof ClientIpConfigError && error.message.includes("hop 1 (nginx)") && error.message.includes("originSecret.header 'x-real-ip' is a header this chain reads"),
  );
  // what a hop writes, and its witnesses and other headers it reads, count as read
  assert.throws(() => createClientIp({ chain: [edge({ secret: checkOf({ header: 'x-forwarded-for', value: SECRET }) })], ...quiet }), /'x-forwarded-for' is a header this chain reads/);
  assert.throws(() => createClientIp({ chain: [edge({ secret: checkOf({ header: 'cf-connecting-ipv6', value: SECRET }) })], ...quiet }), /'cf-connecting-ipv6' is a Cloudflare header/);
  // so do the headers a hop carries that are never read, which the trace shows: Traefik sets x-real-ip itself
  assert.throws(
    () => createClientIp({ chain: [traefik({ at: '172.18.0.2', originSecret: { header: 'x-real-ip', value: SECRET } })], ...quiet }),
    (error: unknown) => error instanceof ClientIpConfigError && error.message.includes("hop 1 (traefik)") && error.message.includes("originSecret.header 'x-real-ip' is a header this chain reads"),
  );
  assert.throws(
    () => createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '192.0.2.10', originSecret: { header: 'x-real-ip', value: SECRET } }), traefik({ at: '172.18.0.2' })], ...quiet }),
    /hop 1 \(nginx\).*originSecret\.header 'x-real-ip' is a header this chain reads/s,
  );
});

test("header names: on a Cloudflare hop, names a Transform Rule can't set are refused", () => {
  const cloudflare = { reads: new Set<string>(), cloudflare: true };
  const names = ['x-cf-secret', 'X-CF-Visitor', 'x-forwarded-for', 'x-forwarded-proto', 'true-client-ip', 'x-real-ip'];
  // the Fetch standard's forbidden request-header names, other than those refused on every hop
  names.push('accept-charset', 'accept-encoding', 'access-control-request-headers', 'access-control-request-method', 'cookie2', 'date', 'dnt', 'expect', 'origin', 'via', 'sec-fetch-site', 'sec-secret');
  for (const name of names) {
    const problems = checkOf({ header: name, value: SECRET }).problems(cloudflare);
    assert.deepEqual(problems, [`originSecret.header '${name.toLowerCase()}' is one a Transform Rule can't set: use 'x-origin-auth'.`], name);
  }
  assert.deepEqual(checkOf({ header: 'x-origin-auth', value: SECRET }).problems(cloudflare), []);
  // through createClientIp, with a hop that declares itself a Cloudflare hop
  assert.throws(() => createClientIp({ chain: [edge({ secret: checkOf({ header: 'x-forwarded-proto', value: SECRET }) })], ...quiet }), /one a Transform Rule can't set/);
});

test('the option itself: an object with a header name, a value and a boolean enforce, and no other keys', () => {
  assert.ok(problemsOf('x-origin-auth').includes("proxy() takes originSecret as { header, value, enforce }"));
  assert.ok(problemsOf(null).includes('not null'));
  assert.ok(problemsOf([SECRET]).includes('not an array'));
  assert.ok(problemsOf({ header: 'x-origin-auth', value: SECRET, enforced: false }).includes("originSecret has no option 'enforced'"));
  assert.ok(problemsOf({ value: SECRET }).includes('originSecret.header must be a header name'));
  assert.ok(problemsOf({ header: 'x origin auth', value: SECRET }).includes("not 'x origin auth'"));
  assert.ok(problemsOf({ header: 'x-origin-auth', value: SECRET, enforce: 'false' }).includes("originSecret.enforce is true or false, not 'false'"));
  // through a hop function: reported by createClientIp() with the chain's other problems, never thrown by the factory
  const hop = proxy({ name: 'nginx', writes: 'x-real-ip', originSecret: { header: 'x-proxy-auth', value: 'short' } });
  assert.throws(() => createClientIp({ chain: [hop], ...quiet }), (error: unknown) => error instanceof ClientIpConfigError && error.message.includes('shorter than 32'));
});

// ---- describe()'s source ----

test("source says how the value is given and how many values there are, for describe()", () => {
  withEnv({ CIP_TEST_SRC: SECRET, CIP_TEST_SRC_NEXT: NEXT }, () => {
    assert.equal(checkOf({ header: 'x-a', value: fromEnv('CIP_TEST_SRC') }).source, 'from CIP_TEST_SRC, 1 value');
    assert.equal(checkOf({ header: 'x-a', value: fromEnv('CIP_TEST_SRC', 'CIP_TEST_SRC_NEXT') }).source, 'from CIP_TEST_SRC and CIP_TEST_SRC_NEXT, 2 values');
  });
  assert.equal(checkOf({ header: 'x-a', value: [SECRET, NEXT] }).source, 'given in code, 2 values');
  assert.equal(checkOf({ header: 'x-a', value: undefined }).source, 'given in code');
  const fn = checkOf({ header: 'x-a', value: () => [SECRET, NEXT] });
  assert.equal(fn.source, 'from a function');
  fn.ready();
  assert.equal(fn.source, 'from a function, 2 values');
});

// ---- secret-rule-missing ----

/** failed() with a context, collecting what it warns. */
function failedWith(check: SecretCheck, context: Partial<SecretFailure>): WarningEvent[] {
  const events: WarningEvent[] = [];
  check.failed({ signed: true, host: 'shop.example', cfWorker: undefined, where: 'hop 1 (cloudflare)', scope: '[cloudflare]', enforce: check.mode() === 'enforced', warn: (event) => events.push(event), ...context });
  return events;
}

test('secret-rule-missing: a failure goes to the warnings with the signals the walk and the hop pass in', () => {
  const check = checkOf({ header: 'x-origin-auth', value: SECRET });
  check.problems({ reads: new Set(), cloudflare: true });
  const [event] = failedWith(check, { signed: true, host: 'Shop.Example:443', cfWorker: 'other.example' });
  assert.ok(event !== undefined && event.code === 'secret-rule-missing');
  assert.deepEqual([event.scope, event.signed, event.host, event.cfWorker], ['[cloudflare]', true, 'Shop.Example:443', 'other.example']);
  const first = event.message('shop.example / other.example');
  assert.ok(first.includes("failed the x-origin-auth check for hop 1 (cloudflare) (Host / CF-Worker zone: shop.example / other.example); enforced, so answered as unknown."), first);
  assert.match(first, /If your Worker builds a new request/);
  assert.match(first, /forward the incoming x-origin-auth only to your verified origin/);
  const noZone = failedWith(check, { cfWorker: undefined })[0]!;
  assert.ok(noZone.code === 'secret-rule-missing' && noZone.message('shop.example / none').includes("Check that the Transform Rule that sets x-origin-auth covers that hostname."));
  const summary = event.summary('shop.example / none ×12, flash.example / other.example ×3', 214);
  assert.ok(summary.includes('This hour, by Host / CF-Worker zone: shop.example / none ×12, flash.example / other.example ×3.'), summary);
  assert.ok(summary.endsWith('+214 without Cloudflare signs.'), summary);
  assert.match(summary, /Host and CF-Worker are clues only/);
  assert.doesNotMatch(summary, /reached hop|a Worker on it fetched/);
  assert.equal(event.summary('a / none ×1', 0).includes('without Cloudflare signs'), false);

  const unsigned = failedWith(check, { signed: false })[0]!;
  assert.ok(unsigned.code === 'secret-rule-missing' && unsigned.signed === false);
});

test('secret-rule-missing report-only says so; on other hops it names the line that sets the header', () => {
  const soft = checkOf({ header: 'x-origin-auth', value: SECRET, enforce: false });
  soft.problems({ reads: new Set(), cloudflare: true });
  const softEvent = failedWith(soft, {})[0]!;
  assert.ok(softEvent.code === 'secret-rule-missing' && softEvent.message('p').includes("report-only, so any known answer is declared and its bucket starts with 'unverified'"));

  const traefik = checkOf({ header: 'x-proxy-auth', value: SECRET });
  traefik.problems({ reads: new Set(), cloudflare: false });
  const event = failedWith(traefik, { where: 'hop 1 (traefik)' })[0]!;
  assert.ok(event.code === 'secret-rule-missing');
  const message = event.message('shop.example / none');
  assert.ok(message.includes("If it came through hop 1 (traefik), check the line that sets x-proxy-auth"), message);
  assert.equal(message.includes('Transform Rule') || message.includes('Cloudflare'), false, message);
});

test('secret-rule-missing through the walk: the Host warns at once, and no value appears', () => {
  const warnings: ClientIpWarning[] = [];
  const clientIp = nginx(SECRET, {}, { name: 'nginx-rule-missing', onWarning: (warning) => warnings.push(warning) });
  clientIp.bucket(fetch({ host: 'shop.example', 'x-real-ip': VISITOR, 'x-proxy-auth': `${SECRET.slice(0, 20)}guess` }));
  const found = warnings.filter((warning) => warning.code === 'secret-rule-missing');
  assert.equal(found.length, 1, warnings.map((warning) => warning.message).join('\n'));
  assert.equal(found[0]!.host, 'shop.example');
  assert.ok(found[0]!.message.includes('failed the x-proxy-auth check for hop 1 (nginx-rule-missing)'), found[0]!.message);
  for (const warning of warnings) assert.equal(warning.message.includes(SECRET.slice(0, 12)), false, warning.message);
});

// ---- Constant time ----

test('constant time, by construction: the comparison reads the same characters whatever the request sent', () => {
  const values = [SECRET, NEXT, SECRET.slice(0, 32)];
  const expected = 2 * values.reduce((sum, value) => sum + value.length, 0);
  const inputs = ['', 'x', SECRET, NEXT, `x${SECRET.slice(1)}`, `${SECRET.slice(0, -1)}x`, SECRET.slice(0, 32), `${SECRET}${SECRET}`, 'é'.repeat(43), '\u0000'.repeat(500)];
  const original = String.prototype.charCodeAt;
  let reads = 0;
  const counts: number[] = [];
  const results: boolean[] = [];
  String.prototype.charCodeAt = function (this: string, index: number) {
    reads++;
    return original.call(this, index);
  };
  try {
    for (const input of inputs) {
      reads = 0;
      results.push(equalsAny(input, values));
      counts.push(reads);
    }
  } finally {
    String.prototype.charCodeAt = original;
  }
  assert.deepEqual(counts, inputs.map(() => expected));
  assert.deepEqual(results, [false, false, true, true, false, false, true, false, false, false]);
});

test('constant time, measured: a match, an early and a late mismatch take about as long (generous bound)', () => {
  // A long value makes an early exit visible: a comparison that stopped at the first difference would be far faster.
  // It times the comparison itself, since matches() first scans the whole header for a comma, which hides the rest.
  const long = 'Ab0_-'.repeat(820);
  const values = [NEXT, long];
  const inputs = { match: long, early: `Z${long.slice(1)}`, late: `${long.slice(0, -1)}Z` };
  const samples: Record<keyof typeof inputs, number[]> = { match: [], early: [], late: [] };
  const names = Object.keys(inputs) as (keyof typeof inputs)[];
  let sink = 0;
  for (let round = 0; round < 41; round++) {
    for (const name of names) {
      const input = inputs[name];
      const start = process.hrtime.bigint();
      for (let i = 0; i < 100; i++) sink += equalsAny(input, values) ? 1 : 0;
      samples[name].push(Number(process.hrtime.bigint() - start));
    }
  }
  assert.equal(sink, 41 * 100);
  const median = (values: number[]) => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)]!;
  const medians = names.map((name) => median(samples[name]));
  const ratio = Math.max(...medians) / Math.min(...medians);
  assert.ok(ratio < 2, `medians ${names.map((name, i) => `${name} ${medians[i]}ns`).join(', ')}: ratio ${ratio.toFixed(2)}`);
});
