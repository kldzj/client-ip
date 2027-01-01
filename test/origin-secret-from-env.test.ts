import assert from 'node:assert/strict';
import { test } from 'node:test';
import { type ClientIp, type ClientIpOptions, createClientIp } from '../src/client-ip';
import { ClientIpConfigError, type ClientIpWarning } from '../src/errors';
import { caddy } from '../src/hops/caddy';
import { cloudflare, cloudflareTunnel } from '../src/hops/cloudflare';
import { proxies, proxy } from '../src/hops/proxy';
import { traefik } from '../src/hops/traefik';
import { lookupEnv } from '../src/internal/env';
import { ipRanges } from '../src/ranges';
import type { PeerOption } from '../src/request';
import { fromEnv, originSecretCheck, originSecretFromEnv } from '../src/secret';
import { simulate } from '../src/simulate';
import { forgetWarnings } from '../src/warnings';
import { fakeSecret, hop } from './helpers/hops';

// originSecretFromEnv(), clientIp.refuses() and untilEnforced: the origin secret's rollout, driven by the environment.

const SECRET = 'q8Zr0dWm3Yk1Jx7Vb2Nc5Hs9Tf4Lp6Ge0Ua8Oi2Ey1R';
const NEXT = 'M1n2B3v4C5x6Z7l8K9j0H1g2F3d4S5a6P7o8I9u0Y1t';
const HEADER = 'x-origin-proof';
const VISITOR = '198.51.100.7';
const EDGE = '173.245.48.1';
const WORKER = '2a06:98c0:3600::103';
const quiet = { onWarning: false } as const;

const ONE = 'CIP_TEST_ORIGIN_SECRET';
const TWO = 'CIP_TEST_ORIGIN_SECRET_NEXT';
const SWITCH = 'CIP_TEST_ORIGIN_ENFORCE';
const fromVariables = () => originSecretFromEnv({ header: HEADER, value: [ONE, TWO], enforce: SWITCH });

type Variables = readonly [one: string | undefined, two: string | undefined, enforce: string | undefined];
const OFF: Variables = [undefined, undefined, undefined];
const REPORT: Variables = [SECRET, NEXT, undefined];
const ENFORCED: Variables = [SECRET, NEXT, 'true'];

/** Runs `fn` with the three variables set (undefined: unset), and any others in `more`, restoring them after. */
function withEnv<T>([one, two, enforce]: Variables, fn: () => T, more: Record<string, string | undefined> = {}): T {
  const variables: Record<string, string | undefined> = { [ONE]: one, [TWO]: two, [SWITCH]: enforce, ...more };
  const saved = Object.fromEntries(Object.keys(variables).map((name) => [name, process.env[name]]));
  const put = (values: Record<string, string | undefined>): void => {
    for (const [name, value] of Object.entries(values)) {
      if (value === undefined) delete process.env[name];
      else process.env[name] = value;
    }
  };
  put(variables);
  try {
    return fn();
  } finally {
    put(saved);
  }
}

/** Runs `fn` with globalThis.process replaced by `replacement`, or removed when it is undefined. */
function withProcess<T>(replacement: object | undefined, fn: () => T): T {
  const original = Object.getOwnPropertyDescriptor(globalThis, 'process')!;
  if (replacement === undefined) delete (globalThis as { process?: unknown }).process;
  else Object.defineProperty(globalThis, 'process', { value: replacement, configurable: true, writable: true });
  try {
    return fn();
  } finally {
    Object.defineProperty(globalThis, 'process', original);
  }
}

const DENIED = {
  env: new Proxy(
    {},
    {
      get() {
        throw new Error('NotCapable: Requires env access');
      },
    },
  ),
};

/** Cloudflare in front of Traefik, as Next.js or Hono sees it: no peer. */
const chain = (originSecret: unknown = fromVariables()): ClientIpOptions['chain'] => [cloudflare({ originSecret: originSecret as never }), traefik()];
const make = (options: Partial<ClientIpOptions> = {}): ClientIp => createClientIp({ chain: chain(), ...quiet, ...options });

/** What Cloudflare and Traefik hand on for a visitor, with an origin header when one is given. */
function visit(proof?: string, ip = VISITOR): Headers {
  return new Headers({ 'cf-connecting-ip': ip, 'cf-ray': '8f00c0ffee000001-AMS', 'x-forwarded-for': `${ip}, ${EDGE}`, ...(proof === undefined ? {} : { [HEADER]: proof }) });
}

function configError(fn: () => unknown): ClientIpConfigError {
  try {
    fn();
  } catch (error) {
    assert.ok(error instanceof ClientIpConfigError, String(error));
    return error;
  }
  assert.fail('expected a ClientIpConfigError');
}

/** A config error's or explanation's text without its line wraps. */
const flat = (text: string): string => text.replace(/\s+/g, ' ');

function hidesValues(text: string, values: Variables): void {
  for (const value of [SECRET, NEXT, ...values]) {
    // shorter ones, such as 'true' and '1', are in the advice and the dates
    if (value === undefined || value.length < 10) continue;
    assert.equal(text.includes(value.slice(0, 12)), false, `${text} shows a value`);
  }
}

// ---- The table ----

const OFF_ROWS: Variables[] = [OFF, [undefined, undefined, 'false'], ['', '', ''], [undefined, '', 'false']];
const REPORT_ROWS: Variables[] = [REPORT, [SECRET, NEXT, ''], [SECRET, NEXT, 'false']];
const ERROR_ROWS: [Variables, RegExp][] = [
  [[undefined, undefined, 'true'], new RegExp(`${SWITCH} is true, but ${ONE} and ${TWO} are not set`)],
  [['', '', 'true'], new RegExp(`${SWITCH} is true, but ${ONE} and ${TWO} are not set`)],
  [[SECRET, undefined, undefined], new RegExp(`${TWO} is not set, but ${ONE} is`)],
  [[undefined, NEXT, 'false'], new RegExp(`${ONE} is not set, but ${TWO} is`)],
  [[SECRET, '', 'true'], new RegExp(`${TWO} is not set, but ${ONE} is`)],
  [['c2hvcnR0b2tlbg', NEXT, undefined], new RegExp(`${ONE} is shorter than 32 characters`)],
  [[SECRET, `${NEXT}\n`, 'true'], new RegExp(`${TWO} ends with a line break`)],
  [[SECRET, `${NEXT}=`, 'false'], new RegExp(`${TWO} has a character outside base64url`)],
  ...['True', 'TRUE', '1', '0', 'yes-please-do', ' true', 'true\n', ' ', 'False'].flatMap((word): [Variables, RegExp][] => [
    [[SECRET, NEXT, word], new RegExp(`${SWITCH} must be exactly true or false, or unset`)],
    [[undefined, undefined, word], new RegExp(`${SWITCH} must be exactly true or false, or unset`)],
  ]),
];
const shownRow = (row: Variables): string => JSON.stringify(row.map((value) => (value === SECRET || value === NEXT ? 'set' : (value ?? 'unset'))));

test('all secrets unset and the switch unset or false: off', () => {
  for (const row of OFF_ROWS) {
    withEnv(row, () => {
      const clientIp = make();
      assert.ok(clientIp.describe().includes(`origin secret ${HEADER} from ${ONE} and ${TWO} is OFF`), clientIp.describe());
      for (const request of [visit(), visit(SECRET), visit('guess')]) {
        assert.equal(clientIp(request), undefined, shownRow(row));
        assert.equal(clientIp.refuses(request), false, shownRow(row));
        assert.equal(clientIp.bucket(request), 'declared', shownRow(row));
      }
    });
  }
});

test('all secrets set and the switch unset or false: report-only', () => {
  for (const row of REPORT_ROWS) {
    withEnv(row, () => {
      const clientIp = make();
      const text = clientIp.describe();
      assert.ok(text.includes(`origin secret ${HEADER} from ${ONE} and ${TWO}, 2 values (REPORT-ONLY until ${SWITCH} is true,`), text);
      hidesValues(text, row);
      for (const value of [SECRET, NEXT]) {
        assert.equal(clientIp(visit(value)), VISITOR);
        assert.equal(clientIp.bucket(visit(value)), VISITOR);
      }
      for (const request of [visit(), visit('guess')]) {
        assert.equal(clientIp(request), undefined, shownRow(row));
        assert.equal(clientIp.refuses(request), false, shownRow(row));
        assert.equal(clientIp.bucket(request), 'unverified', shownRow(row));
      }
    });
  }
});

test('all secrets set and the switch true: enforced', () => {
  withEnv(ENFORCED, () => {
    const clientIp = make();
    const text = clientIp.describe();
    assert.ok(text.includes(`origin secret ${HEADER} from ${ONE} and ${TWO}, 2 values (enforced by ${SWITCH}), which hop 1 (cloudflare) sets. Without it: unknown.`), text);
    hidesValues(text, ENFORCED);
    for (const value of [SECRET, NEXT]) {
      assert.equal(clientIp(visit(value)), VISITOR);
      assert.equal(clientIp.refuses(visit(value)), false);
      assert.equal(clientIp.bucket(visit(value)), VISITOR);
    }
    for (const request of [visit(), visit('guess')]) {
      assert.equal(clientIp(request), undefined);
      assert.equal(clientIp.refuses(request), true);
      assert.equal(clientIp.bucket(request), 'unknown:secret-failed');
    }
  });
});

test('every other combination is an error: describe() throws, every request is refused as secret-unset, no value is shown', () => {
  for (const [row, expected] of ERROR_ROWS) {
    withEnv(row, () => {
      const warnings: ClientIpWarning[] = [];
      forgetWarnings();
      const clientIp = make({ untilEnforced: 'accept-declared', onWarning: (warning) => void warnings.push(warning) });
      const error = configError(() => clientIp.describe());
      assert.deepEqual(error.issues.map(({ where }) => where), ['hop 1 (cloudflare)'], shownRow(row));
      assert.match(error.issues[0]!.message, expected);
      hidesValues(error.message, row);
      for (const request of [visit(), visit(SECRET), visit(NEXT)]) {
        assert.equal(clientIp(request), undefined, shownRow(row));
        assert.equal(clientIp.refuses(request), true, shownRow(row));
        assert.equal(clientIp.bucket(request), 'unknown:secret-unset', shownRow(row));
        const explained = clientIp.explain(request);
        assert.match(explained.summary, expected);
        hidesValues(JSON.stringify(explained), row);
      }
      assert.deepEqual(warnings.map(({ code, reason }) => [code, reason]), [['misconfigured', 'secret-unset']]);
      hidesValues(warnings[0]!.message, row);
    });
  }
});

test('several mistakes are reported together', () => {
  withEnv(['short-value-here', undefined, 'on'], () => {
    const [issue] = configError(() => make().describe()).issues;
    for (const expected of [`${SWITCH} must be`, `${ONE} is shorter`, `${TWO} is not set, but ${ONE} is`]) assert.ok(issue!.message.includes(expected), issue!.message);
  });
});

test('a variable that cannot be read hides no other mistake', () => {
  const env = (values: Record<string, string>, denied: string) => ({ env: new Proxy({}, { get: (_, name) => { if (name === denied) throw new Error('NotCapable'); return values[String(name)]; } }) });
  const message = (values: Record<string, string>, denied: string): string => withProcess(env(values, denied), () => flat(configError(() => make().describe()).message));
  const both = message({ [ONE]: 'short-value-here', [SWITCH]: 'on' }, TWO);
  for (const expected of [`${TWO} can't be read`, `${ONE} is shorter`, `${SWITCH} must be exactly`]) assert.ok(both.includes(expected), both);
  assert.equal(both.includes(`${TWO} is not set`), false, both);
  const half = message({ [ONE]: SECRET }, SWITCH);
  for (const expected of [`${SWITCH} can't be read`, `${TWO} is not set, but ${ONE} is`]) assert.ok(half.includes(expected), half);
  // the denied one may be set, so nothing is said about it
  const on = message({ [SWITCH]: 'true' }, ONE);
  assert.ok(on.includes(`${ONE} can't be read`), on);
  assert.equal(on.includes(`${ONE} is not set`) || on.includes(`${ONE} and ${TWO} are not set`), false, on);
});

test('one variable name without a list is a secret of its own', () => {
  const single = () => make({ chain: chain(originSecretFromEnv({ header: 'X-Origin-Proof', value: ONE, enforce: SWITCH })) });
  withEnv([SECRET, undefined, 'true'], () => {
    assert.ok(single().describe().includes(`from ${ONE}, 1 value (enforced by ${SWITCH})`));
    assert.equal(single()(visit(SECRET)), VISITOR);
  });
  withEnv([undefined, undefined, 'true'], () => assert.match(configError(() => single().describe()).message, new RegExp(`${SWITCH} is true, but ${ONE} is not set`)));
});

// ---- Reading the environment ----

test('a variable that cannot be read is an error, never off: no process, no process.env, a denied or odd read', () => {
  const unreadable: [string, object | undefined][] = [
    ['no process', undefined],
    ['no process.env', {}],
    ['a null process.env', { env: null }],
    ['Deno without --allow-env', DENIED],
    ['a value that is not text', { env: { [ONE]: { secret: SECRET } } }],
  ];
  for (const [what, replacement] of unreadable) {
    const clientIp = make({ untilEnforced: 'accept-declared' });
    withProcess(replacement, () => {
      assert.equal(clientIp.refuses(visit(SECRET)), true, what);
      assert.equal(clientIp(visit()), undefined, what);
      assert.equal(clientIp.bucket(visit()), 'unknown:secret-unset', what);
      const message = flat(configError(() => clientIp.describe()).message);
      assert.match(message, /can't be read in this process/, what);
      assert.ok(message.includes(ONE), message);
    });
  }
  // permission for some of the variables only
  const partly = { env: new Proxy({}, { get: (_, name) => { if (name === SWITCH) throw new Error('NotCapable'); } }) };
  const clientIp = make();
  withProcess(partly, () => {
    const message = flat(configError(() => clientIp.describe()).message);
    assert.ok(message.includes(`${SWITCH} can't be read`), message);
    assert.equal(message.includes(ONE), false, message);
  });
});

/** Runs `fn` with a global replaced by `value`, or removed when it is undefined. */
function withGlobal<T>(name: string, value: unknown, fn: () => T): T {
  const original = Object.getOwnPropertyDescriptor(globalThis, name);
  if (value === undefined) delete (globalThis as Record<string, unknown>)[name];
  else Object.defineProperty(globalThis, name, { value, configurable: true });
  try {
    return fn();
  } finally {
    if (original === undefined) delete (globalThis as Record<string, unknown>)[name];
    else Object.defineProperty(globalThis, name, original);
  }
}

/** Runs `fn` as a Cloudflare Worker whose process.env is `env`. */
function asWorker(env: Record<string, string>, fn: () => void): void {
  withGlobal('navigator', { userAgent: 'Cloudflare-Workers' }, () => withProcess({ env }, fn));
}

test('a Worker without navigator is recognised by the globals only Workers have', () => {
  const env = { NODE_ENV: 'production' };
  const refuses = (): boolean => withProcess({ env }, () => make().refuses(visit()));
  for (const navigator of [undefined, { userAgent: 'other' }]) {
    withGlobal('navigator', navigator, () => {
      assert.equal(refuses(), false);
      assert.equal(withGlobal('Cloudflare', { compatibilityFlags: { nodejs_compat: true } }, refuses), true);
      assert.equal(withGlobal('WebSocketPair', class {}, refuses), true);
      assert.equal(withGlobal('Cloudflare', 'a library of that name', refuses), false);
    });
  }
});

test('on Deno, a variable --ignore-env hides is one that cannot be read', () => {
  const deno = (states: Record<string, string>) => ({ permissions: { querySync: ({ variable }: { variable: string }) => ({ state: states[variable] ?? 'granted' }) } });
  const refuses = (env: Record<string, string>): boolean => withProcess({ env }, () => make().refuses(visit()));
  assert.equal(withGlobal('Deno', deno({}), () => refuses({})), false);
  for (const name of [ONE, TWO, SWITCH]) {
    withGlobal('Deno', deno({ [name]: 'denied' }), () => {
      assert.equal(refuses({}), true);
      withProcess({ env: {} }, () => assert.match(flat(configError(() => make().describe()).message), new RegExp(`${name} can't be read in this process. Deno reads variables only with --allow-env`)));
    });
  }
  withGlobal('Deno', {}, () => assert.equal(refuses({}), false));
});

test('on Workers, where process.env can lack the bindings, only a switch on false means off', () => {
  for (const env of [{}, { NODE_ENV: 'production' }, { NODE_ENV: 'production', [ONE]: '', [TWO]: '', [SWITCH]: '' }] as Record<string, string>[]) {
    asWorker(env, () => {
      const clientIp = make({ untilEnforced: 'accept-declared' });
      const message = flat(configError(() => clientIp.describe()).message);
      assert.match(message, new RegExp(`${ONE}, ${TWO} and ${SWITCH} can't be read in this process or are not set.*nodejs_compat.*2025-04-01.*set ${SWITCH} to false`));
      for (const request of [visit(), visit(SECRET)]) {
        assert.equal(clientIp.refuses(request), true);
        assert.equal(clientIp(request), undefined);
        assert.equal(clientIp.bucket(request), 'unknown:secret-unset');
      }
    });
    // elsewhere the same environment is off
    withProcess({ env }, () => assert.equal(make().refuses(visit()), false));
  }
  asWorker({ [SWITCH]: 'false' }, () => {
    assert.ok(make().describe().includes('is OFF'));
    assert.equal(make().refuses(visit()), false);
  });
  asWorker({ [ONE]: SECRET, [TWO]: NEXT }, () => assert.ok(make().describe().includes('REPORT-ONLY')));
  asWorker({ [ONE]: SECRET, [TWO]: NEXT, [SWITCH]: 'true' }, () => assert.deepEqual([make().refuses(visit()), make()(visit(NEXT))], [true, VISITOR]));
});

test("fromEnv() on a Worker without its bindings stays 'secret-unset' and accepts nothing", () => {
  for (const env of [{}, { NODE_ENV: 'production' }] as Record<string, string>[]) {
    asWorker(env, () => {
      for (const enforce of [true, false]) {
        const clientIp = make({ chain: chain({ header: HEADER, value: fromEnv(ONE, TWO), enforce }) });
        for (const request of [visit(), visit(''), visit(SECRET), visit('undefined')]) {
          assert.equal(clientIp(request), undefined);
          assert.equal(clientIp.bucket(request), 'unknown:secret-unset');
          assert.equal(clientIp.refuses(request), enforce);
        }
        assert.match(flat(configError(() => clientIp.describe()).message), new RegExp(`${ONE} and ${TWO} are not set`));
      }
    });
  }
});

test('lookupEnv tells an unset variable from one that cannot be read', () => {
  withEnv(REPORT, () => {
    assert.deepEqual(lookupEnv(ONE), { value: SECRET });
    assert.deepEqual(lookupEnv(SWITCH), { value: undefined });
  });
  for (const replacement of [undefined, {}, { env: null }, { env: 'text' }, DENIED, { env: { [ONE]: 1 } }, { env: { [ONE]: null } }]) assert.equal(withProcess(replacement, () => lookupEnv(ONE)), undefined);
});

test('making an instance reads no variable; the first use reads each once and keeps the answer', () => {
  const reads: string[] = [];
  const values: Record<string, string> = { [ONE]: SECRET, [TWO]: NEXT };
  const env = new Proxy({}, { get: (_, name) => { reads.push(String(name)); return values[String(name)]; } });
  withProcess({ env }, () => {
    const clientIp = make({ untilEnforced: 'accept-declared' });
    assert.deepEqual(reads, []);
    assert.equal(clientIp(visit()), VISITOR);
    assert.deepEqual([...reads].sort(), [ONE, TWO, SWITCH].sort());
    values[SWITCH] = 'true';
    delete values[ONE];
    assert.equal(clientIp.refuses(visit()), false, 'a new value needs a new process');
    clientIp.describe();
    assert.equal(reads.length, 3);
    // the off mode is kept too
    for (const name of Object.keys(values)) delete values[name];
    const off = make();
    assert.equal(off.refuses(visit()), false);
    Object.assign(values, { [ONE]: SECRET, [TWO]: NEXT, [SWITCH]: 'true' });
    assert.equal(off.refuses(visit()), false);
  });
});

// ---- Options ----

test('bad options are collected with the chain, and text that may be the secret itself is never shown', () => {
  const hex = '0123456789abcdef'.repeat(4);
  const cases: [unknown, RegExp][] = [
    [undefined, /originSecretFromEnv\(\) takes \{ header, value, enforce \}/],
    [SECRET, /originSecretFromEnv\(\) takes \{ header, value, enforce \}.*not a string/],
    [{}, /originSecretFromEnv\(\): header must be a header name.*value is the name.*enforce is the name/],
    [{ header: HEADER, value: ONE }, /enforce is the name of the variable/],
    [{ header: HEADER, value: [], enforce: SWITCH }, /value is the name of a variable, or a list of names.*not an empty array/],
    [{ header: HEADER, value: [ONE, undefined], enforce: SWITCH }, /value.*not undefined/],
    [{ header: HEADER, value: 'NOT A NAME', enforce: SWITCH }, /value.*not text of 10 characters/],
    [{ header: HEADER, value: SECRET, enforce: SWITCH }, /value.*not text of 43 characters.*the secret itself/],
    [{ header: HEADER, value: [ONE, hex], enforce: SWITCH }, /value.*not text of 64 characters.*the secret itself/],
    [{ header: HEADER, value: `${SECRET}=`, enforce: SWITCH }, /value.*not text of 44 characters/],
    [{ header: HEADER, value: ONE, enforce: true }, /enforce is the name of the variable.*not true/],
    [{ header: HEADER, value: ONE, enforce: 'true' }, /enforce is the name of the variable.*not 'true'/],
    [{ header: HEADER, value: ONE, enforce: 'false' }, /enforce is the name of the variable.*not 'false'/],
    ...['True', 'FALSE', 'yes', 'No', 'on', 'OFF', 'enabled', 'Disabled'].flatMap((word): [unknown, RegExp][] => [
      [{ header: HEADER, value: ONE, enforce: word }, new RegExp(`enforce is the name of the variable.*not '${word}'`)],
      [{ header: HEADER, value: word, enforce: SWITCH }, new RegExp(`value is the name of a variable.*not '${word}'`)],
    ]),
    ...['1', '0', '', 'origin-secret', 'ORIGIN.SECRET', '9LIVES', 'A=B', 'NAMÉ'].flatMap((word): [unknown, RegExp][] => [
      [{ header: HEADER, value: ONE, enforce: word }, /enforce is the name of the variable/],
      [{ header: HEADER, value: [ONE, word], enforce: SWITCH }, /value is the name of a variable/],
    ]),
    [{ header: SECRET, value: ONE, enforce: SWITCH }, /header must be a header name.*not text of 43 characters.*the secret itself/],
    [{ header: hex, value: ONE, enforce: SWITCH }, /header must be a header name.*not text of 64 characters/],
    [{ header: HEADER, value: [ONE, ONE], enforce: SWITCH }, new RegExp(`names ${ONE} twice`)],
    [{ header: HEADER, value: ONE, enforce: ONE }, new RegExp(`names ${ONE} twice`)],
    [{ header: HEADER, value: ONE, enforce: SWITCH, enforced: true }, /has no option 'enforced'/],
  ];
  for (const [options, expected] of cases) {
    const error = configError(() => make({ chain: chain(originSecretFromEnv(options as never)), untilEnforced: 'accept-declared' }));
    const text = error.issues.map(({ where, message }) => `${where} ${message}`).join(' ');
    assert.match(text, expected);
    assert.ok(error.issues.every(({ where }) => where === 'hop 1 (cloudflare)'), text);
    assert.equal(text.includes(SECRET.slice(0, 12)) || text.includes(hex.slice(0, 12)), false, text);
  }
});

test('text given as a name is shown only where it is plainly a name', () => {
  const given = (value: string, enforce = SWITCH, header = HEADER) => chain(originSecretFromEnv({ header, value, enforce }));
  // refused at once: it has the shape of a generated value
  const shaped = [`sk_${'0123456789abcdef'.repeat(2)}`, `SK_${'0123456789ABCDEF'.repeat(2)}`, `prod_${SECRET.slice(0, 20)}`, 'whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw', `a_${'kqjxzvwplmrtyhgbnfdsacue'}`];
  for (const text of shaped) {
    for (const build of [() => given(text), () => given(ONE, text), () => given(ONE, SWITCH, text)]) {
      const { message } = configError(() => make({ chain: build() }));
      assert.match(flat(message), /not text of \d+ characters, which may be the secret itself/);
      assert.equal(flat(message).includes(text.slice(0, 12)), false, message);
    }
  }
  // accepted as names, but no such variable is set
  for (const text of ['correct_horse_battery_staple', 'hunter2hunter2', 'Tr0ubador_and_3']) {
    for (const [build, row] of [[() => given(text), OFF], [() => given(text), [undefined, undefined, 'true']], [() => given(ONE, text), OFF], [() => given(ONE, text), REPORT], [() => given(text, text), OFF]] as [() => ClientIpOptions['chain'], Variables][]) {
      withEnv(row, () => {
        const said: string[] = [];
        forgetWarnings();
        const attempt = (fn: () => unknown): void => {
          try { said.push(JSON.stringify(fn())); } catch (error) { said.push(String(error), JSON.stringify((error as ClientIpConfigError).issues)); }
        };
        attempt(() => {
          const clientIp = make({ chain: build(), untilEnforced: 'accept-declared', onWarning: (warning) => void said.push(warning.message, JSON.stringify(warning)) });
          attempt(() => clientIp.describe());
          attempt(() => clientIp.explain(visit()));
          attempt(() => simulate(clientIp, { visitor: VISITOR, server: 'next' }).request.url);
          return clientIp.bucket(visit());
        });
        assert.ok(said.length > 0);
        assert.equal(flat(said.join(' ')).includes(text), false, said.join('\n'));
      });
    }
  }
  // a lower-case name that is set is a name
  withEnv(OFF, () => {
    const clientIp = make({ chain: given('cip_test_lower') });
    assert.ok(clientIp.describe().includes(`from cip_test_lower, 1 value (REPORT-ONLY until ${SWITCH} is true`), clientIp.describe());
  }, { cip_test_lower: SECRET });
  withEnv(OFF, () => {
    const message = flat(configError(() => make({ chain: chain(originSecretFromEnv({ header: HEADER, value: [ONE, 'cip_test_lower'], enforce: SWITCH })) }).describe()).message);
    assert.match(message, new RegExp(`variable value\\[1\\] \\(name not shown, 14 characters\\) is not set, but ${ONE} is.*lower-case letters`));
  }, { [ONE]: SECRET });
  // long words without a separator are names, and stay hidden while unset if they have lower-case letters
  for (const name of ['cloudflareOriginSecretCurrent', 'CLOUDFLAREORIGINSECRETKEY', 'Cloudflare_Origin_Secret_Production', 'Cloudflare_K8s_Eu1_Origin_Secret_Production', 'cloudflareOriginSecretCurrent2', 'myAppOriginSecretNextValue']) {
    for (const header of [HEADER, 'X-CloudflareOriginAuthentication', 'X-Company-Eu1-Origin-Authentication-Next']) {
      withEnv(OFF, () => assert.ok(make({ chain: given(name, SWITCH, header) }).describe().includes(`from ${name}, 1 value`)), { [name]: SECRET });
      withEnv(OFF, () => assert.doesNotThrow(() => make({ chain: given(ONE, name, header) }).describe()));
    }
  }
  // refused, with the reason and a way out
  for (const [build, advice] of [
    [() => given('K8S_S3_V2_EU1_A1_KEY'), /value is .*not text of 20 characters, which may be the secret itself.*looks generated.*letters, digits and cases.*short words separated by _\./],
    [() => given(ONE, 'K8S_S3_V2_EU1_A1_KEY'), /enforce is .*looks generated.*letters, digits and cases.*short words separated by _\./],
    [() => given(ONE, SWITCH, 'x-proof-a1b2c3d4'), /header must .*not text of 16 characters, which may be the secret itself.*looks generated.*letters, digits and cases.*short words separated by -\./],
  ] as [() => ClientIpOptions['chain'], RegExp][]) assert.match(flat(configError(() => make({ chain: build() })).message), advice);
  // usual names, long and with digits, are never taken for a secret
  for (const name of ['ORIGIN_SECRET_20270101_NEXT', 'K8S_R2_S3_ORIGIN_SECRET_PRODUCTION', 'CF_ORIGIN_SECRET_EU_WEST_1_PRODUCTION_NEXT', '_ORIGIN']) {
    withEnv(OFF, () => assert.ok(make({ chain: given(name) }).describe().includes(`from ${name} is OFF`)));
  }
});

test('fromEnv() hides text with the shape of a secret in its messages, and still takes every name it took', () => {
  const literal = (...names: [string, ...string[]]) => chain({ header: HEADER, value: fromEnv(...names) });
  for (const text of [SECRET, `sk_${'0123456789abcdef'.repeat(2)}`]) {
    const clientIp = make({ chain: literal(text) });
    const said = [configError(() => clientIp.describe()).message, JSON.stringify(clientIp.explain(visit()))].map(flat).join(' ');
    assert.match(said, /variable \(name not shown, since its \d+ characters may be the secret itself\) is not set/);
    assert.equal(said.includes(text.slice(0, 12)), false, said);
  }
  const padded = `${SECRET}=`;
  const refused = flat(configError(() => make({ chain: literal(padded) })).message);
  assert.match(refused, /fromEnv\(\) takes the names of environment variables, not text of 44 characters/);
  assert.equal(refused.includes(SECRET.slice(0, 12)), false);
  for (const name of ['origin-secret', 'origin.secret', 'my-app-origin-secret-for-production-next']) {
    withEnv(OFF, () => assert.equal(make({ chain: literal(name) })(visit(SECRET)), VISITOR), { [name]: SECRET });
    assert.ok(flat(configError(() => make({ chain: literal(name) }).describe()).message).includes(`variable ${name} is not set`));
  }
});

test('the header follows the same rules as a literal one, also while the secret is off', () => {
  for (const header of ['cookie', 'x-forwarded-for', 'cf-origin']) {
    withEnv(OFF, () => assert.match(configError(() => make({ chain: chain(originSecretFromEnv({ header, value: ONE, enforce: SWITCH })) })).message, /originSecret\.header/));
  }
});

test('the options are copied, and the result holds nothing a spread or a log would carry on', () => {
  const options = { header: HEADER, value: [ONE, TWO], enforce: SWITCH };
  const made = originSecretFromEnv(options);
  options.enforce = 'OTHER';
  options.value.length = 0;
  assert.ok(Object.isFrozen(made));
  assert.equal(JSON.stringify(made), '{}');
  assert.match(configError(() => make({ chain: chain({ ...made, enforce: false }) })).message, /originSecret\.header must be a header name/);
  withEnv(ENFORCED, () => assert.equal(make({ chain: chain(made) }).refuses(visit()), true));
});

test('every hop function that takes originSecret takes it', () => {
  const origin = fromVariables();
  const hops = [cloudflare({ originSecret: origin }), cloudflareTunnel({ originSecret: origin }), traefik({ originSecret: origin }), caddy({ originSecret: origin }), proxy({ name: 'nginx', writes: 'x-forwarded-for', originSecret: origin })];
  withEnv(ENFORCED, () => {
    for (const first of hops) {
      const clientIp = make({ chain: [first] });
      const headers = { 'cf-connecting-ip': VISITOR, 'x-forwarded-for': VISITOR };
      const sent = first === hops[0] || first === hops[1] ? headers : { 'x-forwarded-for': VISITOR };
      assert.equal(clientIp(new Headers({ ...sent, [HEADER]: NEXT })), VISITOR);
      assert.equal(clientIp.refuses(new Headers(sent)), true);
    }
  });
});

// ---- Off is the chain without originSecret ----

test('off gives the answers and warnings of the same chain without originSecret', () => {
  const pod = '10.42.0.5';
  const nginx = (originSecret?: unknown) => proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback', ...(originSecret === undefined ? {} : { originSecret: originSecret as never }) });
  const edge = (originSecret?: unknown) => cloudflare(originSecret === undefined ? {} : { originSecret: originSecret as never });
  const lb = (originSecret?: unknown) => proxy({ name: 'lb', writes: 'x-forwarded-for', at: '192.0.2.10', ...(originSecret === undefined ? {} : { originSecret: originSecret as never }) });
  const chains: ((originSecret?: unknown) => ClientIpOptions['chain'])[] = [
    (secret) => [edge(secret), traefik()],
    (secret) => [edge(secret), traefik(), proxies({ at: '10.42.0.0/16' })],
    (secret) => [nginx(secret)],
    (secret) => [lb(secret), proxies({ at: '10.42.0.0/16' })],
    (secret) => [lb(), proxy({ name: 'inner', writes: 'x-real-ip', at: 'loopback', ...(secret === undefined ? {} : { originSecret: secret as never }) })],
  ];
  const requests = [
    visit(),
    new Headers({ 'x-real-ip': VISITOR }),
    new Headers({ 'x-real-ip': '192.0.2.10', 'x-forwarded-for': VISITOR }),
    new Headers({ 'x-forwarded-for': '10.42.0.9' }),
    new Headers({ 'x-forwarded-for': `${VISITOR}, 192.0.2.10` }),
    new Headers({ 'x-forwarded-for': `${VISITOR}, ${pod}` }),
    new Headers(),
  ];
  const peers: (PeerOption | undefined)[] = [undefined, { peer: { address: '127.0.0.1' } }, { peer: { address: pod } }, { peer: { address: EDGE } }, { peer: null }];
  let internal = 0;
  let checked = 0;
  withEnv(OFF, () => {
    for (const build of chains) {
      const warned: [ClientIpWarning[], ClientIpWarning[]] = [[], []];
      const run = (i: 0 | 1, originSecret: unknown): unknown[] => {
        forgetWarnings();
        const clientIp = createClientIp({ chain: build(originSecret), onWarning: (warning) => void warned[i].push(warning) });
        return requests.flatMap((request) =>
          ['', SECRET].flatMap((proof) => {
            const headers = new Headers(request);
            if (proof !== '') headers.set(HEADER, proof);
            return peers.map((peer) => [clientIp(headers, peer), clientIp.bucket(headers, peer), clientIp.internal(headers, peer), clientIp.refuses(headers, peer), clientIp.explain(headers, peer)]);
          }),
        );
      };
      const without = run(0, undefined);
      assert.deepEqual(run(1, fromVariables()), without);
      for (const result of without as [string | undefined, string, boolean][]) {
        if (result[0] !== undefined) checked++;
        if (result[2]) internal++;
      }
      const codes = (list: ClientIpWarning[]) => list.map(({ code, reason, count }) => [code, reason, count]);
      assert.deepEqual(codes(warned[1]), codes(warned[0]));
    }
  });
  assert.ok(checked > 0 && internal > 0, `${checked} checked, ${internal} internal`);
});

test('never-checked while off names the variables to set', () => {
  withEnv(OFF, () => {
    const warnings: ClientIpWarning[] = [];
    make({ onWarning: (warning) => void warnings.push(warning) })(visit());
    const said = warnings.filter(({ code }) => code === 'never-checked').map(({ message }) => message);
    assert.equal(said.length, 1);
    assert.ok(said[0]!.includes("so clientIp() returns undefined and within() returns false."), said[0]);
    assert.ok(said[0]!.endsWith(`Set ${ONE} and ${TWO}, the origin secret of hop 1 (cloudflare).`), said[0]);
  });
  // once the secret is there, it can vouch
  for (const row of [REPORT, ENFORCED]) {
    withEnv(row, () => {
      const warnings: ClientIpWarning[] = [];
      forgetWarnings();
      make({ onWarning: (warning) => void warnings.push(warning) })(visit());
      assert.deepEqual(warnings.map(({ code }) => code), ['secret-rule-missing']);
    });
  }
});

// ---- refuses() ----

test('refuses(): missing, wrong and doubled headers, and both values of a rotation, for a literal secret too', () => {
  withEnv(ENFORCED, () => {
    const literal = { header: HEADER, value: [SECRET, NEXT] };
    for (const originSecret of [fromVariables(), literal, { header: HEADER, value: fromEnv(ONE, TWO) }]) {
      const clientIp = make({ chain: chain(originSecret) });
      const doubled = visit(SECRET);
      doubled.append(HEADER, SECRET);
      for (const request of [visit(), visit(''), visit(SECRET.slice(1)), visit(`${SECRET}, ${NEXT}`), doubled]) assert.equal(clientIp.refuses(request), true);
      for (const value of [SECRET, NEXT]) assert.equal(clientIp.refuses(visit(value)), false);
    }
    assert.equal(make({ chain: chain({ ...literal, enforce: false }) }).refuses(visit()), false);
  });
  assert.equal(make({ chain: [cloudflare()] }).refuses(visit()), false, 'no secret');
  assert.equal(make({ chain: [] }).refuses(visit()), false, 'chain []');
});

test('refuses() looks at the secret, whatever reason comes first', () => {
  withEnv(ENFORCED, () => {
    // no-peer: nginx in front of a group, without a peer
    const grouped = make({ chain: [proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '192.0.2.10', originSecret: fromVariables() }), proxies({ at: '10.42.0.0/16' })] });
    const forwarded = { 'x-forwarded-for': `${VISITOR}, 192.0.2.10` };
    assert.equal(grouped.bucket(new Headers(forwarded)), 'unknown:no-peer');
    assert.equal(grouped.refuses(new Headers(forwarded)), true);
    assert.equal(grouped.refuses(new Headers({ ...forwarded, [HEADER]: SECRET })), false);
    // a lost peer
    const pinned = make({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback', originSecret: fromVariables() })] });
    assert.equal(pinned.bucket(new Headers({ 'x-real-ip': VISITOR }), { peer: null }), 'unknown:no-peer');
    assert.equal(pinned.refuses(new Headers({ 'x-real-ip': VISITOR }), { peer: null }), true);
    // edge-address: Cloudflare's headers in front of a chain without it
    const withRay = { 'x-real-ip': VISITOR, 'cf-ray': '8f00c0ffee000001-AMS' };
    assert.equal(pinned.bucket(new Headers(withRay)), 'unknown:edge-address');
    assert.equal(pinned.refuses(new Headers(withRay)), true);
    assert.equal(pinned.refuses(new Headers({ ...withRay, [HEADER]: NEXT })), false);
  });
});

test('refuses() leaves a valid secret with broken records to the app', () => {
  withEnv(ENFORCED, () => {
    const clientIp = make();
    const conflict = visit(SECRET);
    conflict.set('x-forwarded-for', `203.0.113.9, ${EDGE}`);
    for (const request of [conflict, new Headers({ [HEADER]: SECRET })]) {
      assert.equal(clientIp(request), undefined);
      assert.equal(clientIp.refuses(request), false);
    }
    assert.equal(clientIp.refuses(new Headers()), true);
  });
});

test('refuses() an internal result without the secret too, since a caller can claim one; the app opts out', () => {
  const inside = new Headers({ 'x-forwarded-for': '10.1.1.1' });
  const peer = { peer: { address: '10.42.0.5' } };
  const literal = { header: HEADER, value: SECRET };
  withEnv(ENFORCED, () => {
    for (const originSecret of [fromVariables(), literal]) {
      const clientIp = make({ chain: [cloudflare({ originSecret }), proxies({ at: ['10.0.0.0/8'] })] });
      for (const option of [undefined, peer]) {
        assert.equal(clientIp.bucket(inside, option), 'internal');
        assert.equal(clientIp.refuses(inside, option), true);
        // the opt-out of the README
        assert.equal(!clientIp.internal(inside, option) && clientIp.refuses(inside, option), false);
        assert.equal(!clientIp.internal(visit(), option) && clientIp.refuses(visit(), option), true);
      }
    }
  });
  const grouped = () => make({ chain: [cloudflare({ originSecret: fromVariables() }), proxies({ at: ['10.0.0.0/8'] })] });
  for (const row of [OFF, REPORT]) withEnv(row, () => assert.equal(grouped().refuses(inside, peer), false));
  // variables in error: no answer is internal, so the opt-out refuses as well
  withEnv([SECRET, undefined, undefined], () => assert.deepEqual([grouped().internal(inside, peer), grouped().refuses(inside, peer)], [false, true]));
});

test('refuses() is true when the check itself throws', () => {
  const secret = fakeSecret(HEADER, { enforce: true, value: SECRET });
  let calls = 0;
  const flaky = { ...secret, matches: (value: string | undefined) => { if (++calls > 1) throw new Error('a bug'); return secret.matches(value); } };
  const clientIp = createClientIp({ chain: [hop({ name: 'flaky', writes: { single: 'x-real-ip' }, secret: flaky })], ...quiet });
  assert.equal(clientIp.refuses(new Headers({ [HEADER]: SECRET, 'x-real-ip': VISITOR })), true);
  assert.equal(calls, 2);
});

test('refuses() for an unset fromEnv(): yes by default, no with a literal enforce: false', () => {
  withEnv(OFF, () => {
    assert.equal(make({ chain: chain({ header: HEADER, value: fromEnv(ONE) }) }).refuses(visit(SECRET)), true);
    assert.equal(make({ chain: chain({ header: HEADER, value: fromEnv(ONE), enforce: false }) }).refuses(visit(SECRET)), false);
  });
});

test('refuses() is true when reading a request fails under an enforced secret, and false otherwise', () => {
  const hostile = {
    get headers(): never {
      throw new Error('hostile');
    },
  };
  const bad = [hostile, undefined, null, 42, 'text', {}] as never[];
  withEnv(ENFORCED, () => { const clientIp = make(); for (const request of bad) assert.equal(clientIp.refuses(request), true); });
  for (const row of [OFF, REPORT]) withEnv(row, () => { const clientIp = make(); for (const request of bad) assert.equal(clientIp.refuses(request), false); });
  // a bug in a hop, with the secret valid
  const broken = (enforce: boolean) =>
    createClientIp({
      chain: [hop({ name: 'broken', writes: { single: 'x-real-ip' }, secret: fakeSecret(HEADER, { enforce, value: SECRET }), read: () => { throw new Error('a bug'); } })],
      ...quiet,
    });
  assert.equal(broken(true).refuses(new Headers({ [HEADER]: SECRET })), true);
  assert.equal(broken(false).refuses(new Headers({ [HEADER]: SECRET })), false);
});

test('two secrets: each refuses alone', () => {
  const INNER = 'CIP_TEST_INNER';
  const INNER_SWITCH = 'CIP_TEST_INNER_ENFORCE';
  const two = () => make({ chain: [cloudflare({ originSecret: fromVariables() }), traefik({ originSecret: originSecretFromEnv({ header: 'x-proxy-auth', value: INNER, enforce: INNER_SWITCH }) })] });
  const both = visit(SECRET);
  both.set('x-proxy-auth', SECRET);
  const innerOnly = visit();
  innerOnly.set('x-proxy-auth', SECRET);
  const expectations: [Variables, Record<string, string>, outer: boolean, inner: boolean, none: boolean][] = [
    [ENFORCED, { [INNER]: SECRET, [INNER_SWITCH]: 'true' }, true, true, true],
    [ENFORCED, { [INNER]: SECRET, [INNER_SWITCH]: 'false' }, false, true, true],
    [REPORT, { [INNER]: SECRET, [INNER_SWITCH]: 'true' }, true, false, true],
    [OFF, { [INNER]: SECRET, [INNER_SWITCH]: 'true' }, true, false, true],
    [REPORT, { [INNER]: SECRET }, false, false, false],
    // one in error refuses everything
    [REPORT, { [INNER_SWITCH]: 'true' }, true, true, true],
  ];
  for (const [row, more, outer, inner, none] of expectations) {
    withEnv(
      row,
      () => {
        const clientIp = two();
        assert.deepEqual([clientIp.refuses(visit(SECRET)), clientIp.refuses(innerOnly), clientIp.refuses(visit())], [outer, inner, none], JSON.stringify(more));
        assert.equal(clientIp.refuses(both), more[INNER] === undefined);
      },
      { [INNER]: undefined, [INNER_SWITCH]: undefined, ...more },
    );
  }
});

// ---- untilEnforced ----

const ANY = ipRanges('0.0.0.0/0, ::/0');
const results = (clientIp: ClientIp, request: Headers) => {
  const explained = clientIp.explain(request);
  return [clientIp(request), clientIp.bucket(request), clientIp.within(request, ANY), explained.kind === 'known' ? [explained.trust, explained.usable] : explained.kind];
};

test("untilEnforced: 'accept-declared' answers declared addresses until the secret is enforced, and changes nothing after", () => {
  const until = { untilEnforced: 'accept-declared' } as const;
  withEnv(OFF, () => {
    for (const request of [visit(), visit(SECRET)]) {
      assert.deepEqual(results(make(until), request), [VISITOR, `declared:${VISITOR}`, false, ['declared', false]]);
      assert.deepEqual(results(make(), request), [undefined, 'declared', false, ['declared', false]]);
    }
  });
  withEnv(REPORT, () => {
    assert.deepEqual(results(make(until), visit()), [VISITOR, `unverified:${VISITOR}`, false, ['declared', false]]);
    assert.deepEqual(results(make(), visit()), [undefined, 'unverified', false, ['declared', false]]);
    for (const clientIp of [make(until), make()]) assert.deepEqual(results(clientIp, visit(SECRET)), [VISITOR, VISITOR, true, ['checked', true]]);
  });
  withEnv(ENFORCED, () => {
    for (const request of [visit(), visit(SECRET), visit('guess'), visit(SECRET, WORKER), visit(undefined, WORKER)]) {
      for (const declaredBuckets of ['peer', 'address'] as const) {
        assert.deepEqual(make({ ...until, declaredBuckets }).explain(request), make({ declaredBuckets }).explain(request));
        assert.deepEqual(results(make({ ...until, declaredBuckets }), request), results(make({ declaredBuckets }), request));
      }
    }
  });
});

test('untilEnforced: an unknown answer stays unknown, and an internal one internal', () => {
  const until = { untilEnforced: 'accept-declared' } as const;
  for (const row of [OFF, REPORT]) {
    withEnv(row, () => {
      assert.equal(make(until)(new Headers()), undefined);
      const grouped = make({ ...until, chain: [cloudflare({ originSecret: fromVariables() }), traefik(), proxies({ at: '10.42.0.0/16' })] });
      const inside = new Headers({ 'x-forwarded-for': '10.42.0.9' });
      assert.deepEqual([grouped(inside, { peer: { address: '10.42.0.5' } }), grouped.bucket(inside, { peer: { address: '10.42.0.5' } })], [undefined, 'internal']);
    });
  }
});

test('untilEnforced: private addresses follow the same rule as checked ones', () => {
  for (const row of [OFF, REPORT]) {
    withEnv(row, () => {
      const lan = '10.1.2.3';
      const until = { untilEnforced: 'accept-declared' } as const;
      assert.equal(make(until)(visit(undefined, lan)), undefined);
      assert.match(make(until).explain(visit(undefined, lan)).trace, /not usable/);
      assert.doesNotMatch(make(until).explain(visit(undefined, lan)).trace, /clientIp\(\) returns/);
      assert.equal(make({ ...until, privateVisitors: true })(visit(undefined, lan)), lan);
      assert.equal(make({ ...until, privateVisitors: true }).within(visit(undefined, lan), ANY), false);
    });
  }
});

test("a Worker on another zone: its shared address counts until the switch, and declaredBuckets decides after", () => {
  const request = visit(SECRET, WORKER);
  const network = '2a06:98c0:3600::/64';
  withEnv(REPORT, () => {
    const clientIp = make({ untilEnforced: 'accept-declared' });
    assert.deepEqual([clientIp(request), clientIp.bucket(request)], [WORKER, `declared:${network}`]);
  });
  withEnv(ENFORCED, () => {
    const byPeer = make({ untilEnforced: 'accept-declared' });
    assert.deepEqual([byPeer(request), byPeer.refuses(request), byPeer.bucket(request)], [undefined, false, 'declared']);
    assert.equal(make({ untilEnforced: 'accept-declared', declaredBuckets: 'address' }).bucket(request), `declared:${network}`);
  });
});

test('untilEnforced needs exactly one secret, from originSecretFromEnv()', () => {
  const literal = { header: HEADER, value: SECRET };
  const inner = originSecretFromEnv({ header: 'x-proxy-auth', value: 'CIP_TEST_INNER', enforce: 'CIP_TEST_INNER_ENFORCE' });
  const refused: [ClientIpOptions['chain'], RegExp][] = [
    [[], /no hop has one/],
    [[cloudflare(), traefik()], /no hop has one/],
    [chain(literal), /hop 1 \(cloudflare\)'s is given another way/],
    [chain({ ...literal, enforce: false }), /is given another way/],
    [chain({ header: HEADER, value: fromEnv(ONE) }), /is given another way/],
    [[cloudflare({ originSecret: fromVariables() }), traefik({ originSecret: inner })], /hop 1 \(cloudflare\) and hop 2 \(traefik\) have one each/],
    [[cloudflare({ originSecret: fromVariables() }), traefik({ originSecret: { header: 'x-proxy-auth', value: SECRET } })], /have one each/],
  ];
  for (const [given, expected] of refused) {
    const error = configError(() => createClientIp({ chain: given, untilEnforced: 'accept-declared', ...quiet }));
    assert.deepEqual(error.issues.map(({ where }) => where), ['untilEnforced']);
    assert.match(error.issues[0]!.message, expected);
  }
  for (const bad of [true, false, null, 'accept', '', {}]) {
    const error = configError(() => make({ untilEnforced: bad as never }));
    assert.deepEqual(error.issues.map(({ where }) => where), ['untilEnforced']);
    assert.match(error.issues[0]!.message, /must be 'accept-declared' or left out/);
  }
  // the chain's own mistakes speak first
  assert.deepEqual(configError(() => make({ chain: ['cloudflaer' as never], untilEnforced: 'accept-declared' })).issues.map(({ where }) => where), ["hop 1 ('cloudflaer')"]);
  make({ untilEnforced: undefined as never, chain: [] });
});

test('describe(), the trace and never-checked say while untilEnforced is in effect', () => {
  const until = { untilEnforced: 'accept-declared' } as const;
  const line = `  declared  accepted by clientIp() until ${SWITCH} is true (untilEnforced). Whoever reaches the app past the proxy can choose the address.`;
  withEnv(OFF, () => {
    const warnings: ClientIpWarning[] = [];
    const clientIp = make({ ...until, onWarning: (warning) => void warnings.push(warning) });
    const text = clientIp.describe();
    assert.ok(text.split('\n').includes(line), text);
    assert.doesNotMatch(text, /returns undefined/);
    assert.match(text, /buckets +For declared answers, bucket\(\) uses 'declared:<key>'/);
    assert.match(clientIp.explain(visit()).trace, new RegExp(`clientIp\\(\\) returns this address until ${SWITCH} is true`));
    const [said] = warnings.filter(({ code }) => code === 'never-checked');
    assert.ok(said!.message.includes(`Every visitor address there is 'declared'. clientIp() returns it until ${SWITCH} is true (untilEnforced), and within() returns false.`), said!.message);
    assert.ok(said!.message.includes("bucket() uses 'declared:<key>'"), said!.message);
  });
  withEnv(REPORT, () => {
    const text = make(until).describe();
    assert.ok(text.split('\n').includes(line), text);
    assert.match(text, /known answers use 'unverified:<key>' instead/);
  });
  withEnv(ENFORCED, () => assert.equal(make(until).describe(), make().describe()));
});

test('describe() while off: what the same chain says without a secret, and the secret that is off', () => {
  withEnv(OFF, () => {
    const off = make().describe().split('\n');
    const secret = off.findIndex((line) => line.startsWith('  secret'));
    assert.equal(off[secret], `  secret    origin secret ${HEADER} from ${ONE} and ${TWO} is OFF, since no value is set, so the header isn't checked. Set ${ONE} and ${TWO}, then ${SWITCH} to true to enforce it.`);
    off.splice(secret, 1);
    assert.deepEqual(off, make({ chain: [cloudflare(), traefik()] }).describe().split('\n'));
  });
});

test('while off, a peer that vouches is still said to, and internal() is not said to look at the header', () => {
  withEnv(OFF, () => {
    const pinned = make({ chain: [traefik({ at: 'loopback', originSecret: fromVariables() })] });
    const text = pinned.describe();
    assert.match(text, /checked +by the peer: hop 1 \(traefik\) connects from loopback/);
    assert.match(text, new RegExp(`is OFF, since no value is set, so the header isn't checked\\. Set ${ONE} and ${TWO}, then ${SWITCH} to true`));
    assert.doesNotMatch(text, /[Nn]othing checks/);
    assert.equal(pinned.within(new Headers({ 'x-forwarded-for': VISITOR }), ANY, { peer: { address: '127.0.0.1' } }), true);
  });
  const internal = (row: Variables): string => withEnv(row, () => make({ chain: [cloudflare({ originSecret: fromVariables() }), proxies({ at: '10.0.0.0/8' })] }).describe().split('\n').find((line) => line.startsWith('  internal'))!);
  assert.equal(internal(OFF).includes(HEADER), false, internal(OFF));
  assert.ok(internal(REPORT).includes(`none of ${HEADER}, `), internal(REPORT));
});

test('never-checked names the switched-off secret that would restore the proof', () => {
  const inner = originSecretFromEnv({ header: 'x-proxy-auth', value: 'CIP_TEST_INNER', enforce: 'CIP_TEST_INNER_ENFORCE' });
  const edge = (originSecret?: unknown) => proxy({ name: 'edge', writes: 'x-forwarded-for', at: '192.0.2.10', ...(originSecret === undefined ? {} : { originSecret: originSecret as never }) });
  const wide = (originSecret?: unknown) => proxy({ name: 'inner', writes: 'x-forwarded-for', at: '10.0.0.0/8', ...(originSecret === undefined ? {} : { originSecret: originSecret as never }) });
  const fix = (given: ClientIpOptions['chain']): string => {
    const warnings: ClientIpWarning[] = [];
    forgetWarnings();
    createClientIp({ chain: given, onWarning: (warning) => void warnings.push(warning) })(new Headers({ 'x-forwarded-for': `${VISITOR}, 192.0.2.10` }), { peer: { address: '10.0.0.2' } });
    return warnings.find(({ code }) => code === 'never-checked')!.message;
  };
  withEnv(OFF, () => {
    assert.ok(fix([edge(), wide(inner)]).endsWith('Set CIP_TEST_INNER, the origin secret of hop 2 (inner).'));
    assert.ok(fix([edge(fromVariables()), wide(inner)]).endsWith(`Set ${ONE} and ${TWO}, the origin secret of hop 1 (edge).`));
    assert.ok(fix([edge(), wide()]).endsWith('Give hop 1 (edge) an origin secret.'));
    // the inner secret would not help behind an outer hop that nothing pins
    const unpinned = proxy({ name: 'outer', writes: 'x-forwarded-for', at: 'unchecked' });
    assert.ok(fix([unpinned, wide(inner)]).endsWith('Give hop 1 (outer) an origin secret.'));
  }, { CIP_TEST_INNER: undefined, CIP_TEST_INNER_ENFORCE: undefined });
});

test('a name that is not shown comes with the reason, outside errors too', () => {
  const why = /A name with lower-case letters is shown only if its variable is set, since it could be the secret itself\./;
  const warnings: ClientIpWarning[] = [];
  const lower = (value: string, enforce: string) => make({ chain: chain(originSecretFromEnv({ header: HEADER, value, enforce })), untilEnforced: 'accept-declared', onWarning: (warning) => void warnings.push(warning) });
  withEnv(OFF, () => {
    const clientIp = lower('origin_secret', SWITCH);
    assert.match(clientIp.describe(), why);
    forgetWarnings();
    clientIp(visit());
    assert.match(warnings.find(({ code }) => code === 'never-checked')!.message, why);
    assert.doesNotMatch(make().describe(), why);
  });
  // report-only, with the switch unset
  withEnv(REPORT, () => assert.match(lower(ONE, 'origin_enforce').describe(), why));
});

// ---- Another version's hops ----

test('a hop of another version: the mode is readable as a boolean for an older client, and a check without mode() is refused', () => {
  const check = (originSecret: unknown) => {
    const result = originSecretCheck(originSecret, 'cloudflare()');
    assert.ok('check' in result);
    return result.check;
  };
  const literal = { header: HEADER, value: SECRET };
  assert.deepEqual([check(literal).enforce, check({ ...literal, enforce: false }).enforce], [true, false]);
  for (const [row, enforce] of [[ENFORCED, true], [[undefined, undefined, 'true'], true], [[SECRET, undefined, undefined], true], [REPORT, false], [OFF, false]] as [Variables, boolean][]) {
    withEnv(row, () => assert.equal(check(fromVariables()).enforce, enforce, shownRow(row)));
  }

  const { mode: _, ...old } = fakeSecret(HEADER, { value: SECRET });
  for (const untilEnforced of [{}, { untilEnforced: 'accept-declared' }] as const) {
    const error = configError(() => make({ chain: [hop({ name: 'old', writes: { single: 'x-real-ip' }, secret: old as never })], ...untilEnforced }));
    assert.deepEqual(error.issues.map(({ where }) => where), ['hop 1 (old)']);
    assert.match(error.issues[0]!.message, /another version of @kldzj\/client-ip.*Install one version/);
  }

  // simulate() of this version with an instance of another one
  const chain = { hops: [{ index: 1, where: 'hop 1 (old)', definition: { name: 'old', kind: 'hop', at: { kind: 'none' }, writes: { single: 'x-real-ip' }, secret: old }, coveredBy: undefined }] };
  const instance = Object.defineProperty(() => undefined, Symbol.for('@kldzj/client-ip chain'), { value: chain }) as unknown as ClientIp;
  const error = configError(() => simulate(instance, { visitor: VISITOR, server: 'next' }));
  assert.deepEqual(error.issues.map(({ where }) => where), ['hop 1 (old)']);
  assert.match(error.issues[0]!.message, /another version of @kldzj\/client-ip.*Install one version/);
});

// ---- simulate() ----

test('simulate() sets the secret when there is one, and leaves the header alone while off', () => {
  const visitor = { visitor: VISITOR, server: 'next' } as const;
  for (const row of [REPORT, ENFORCED]) {
    withEnv(row, () => {
      const clientIp = make();
      const simulated = simulate(clientIp, { ...visitor, sends: [[HEADER, 'guess']] });
      assert.equal(simulated.request.headers.get(HEADER), SECRET);
      assert.equal(clientIp(simulated.request, simulated), VISITOR);
    });
  }
  withEnv(OFF, () => {
    const clientIp = make({ untilEnforced: 'accept-declared' });
    assert.equal(simulate(clientIp, visitor).request.headers.get(HEADER), null);
    const sent = simulate(clientIp, { ...visitor, sends: [[HEADER, 'guess']] });
    assert.equal(sent.request.headers.get(HEADER), 'guess');
    assert.equal(clientIp(sent.request, sent), VISITOR);
  });
  withEnv([SECRET, undefined, undefined], () => assert.match(flat(configError(() => simulate(make(), visitor)).message), new RegExp(`${TWO} is not set, but ${ONE} is`)));
});
