import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ClientIpConfigError, ClientIpWarning } from '../src/index';

test('ClientIpConfigError counts its issues and lists each one aligned, its issues frozen copies', () => {
  const issues = [
    { where: 'hop 2 (cloudflare)', message: 'must be hop 1.' },
    { where: "hop 4 ('traefic')", message: "is not a hop. Did you mean 'traefik'?" },
  ];
  const error = new ClientIpConfigError(issues);
  assert.ok(error instanceof Error);
  assert.ok(error instanceof ClientIpConfigError);
  assert.equal(error.name, 'ClientIpConfigError');
  assert.equal(
    error.message,
    ['2 problems in the chain:', '  hop 2 (cloudflare)  must be hop 1.', "  hop 4 ('traefic')   is not a hop. Did you mean 'traefik'?"].join('\n'),
  );
  assert.deepEqual(error.issues, issues);
  assert.notEqual(error.issues[0], issues[0]);
  assert.ok(Object.isFrozen(error.issues) && error.issues.every(Object.isFrozen));
  issues[0]!.message = 'changed';
  assert.equal(error.issues[0]!.message, 'must be hop 1.');
  assert.match(String(error.stack), /^ClientIpConfigError: 2 problems in the chain:/);
});

test('ClientIpConfigError names what it checked, and says "problem" for one', () => {
  const error = new ClientIpConfigError([{ where: 'ADMIN_IPS', message: "'10.0.0.1/8' has host bits set." }], "rangesFromEnv('ADMIN_IPS')");
  assert.equal(error.message, "1 problem in rangesFromEnv('ADMIN_IPS'):\n  ADMIN_IPS  '10.0.0.1/8' has host bits set.");
});

test('ClientIpConfigError wraps a long message under itself, at spaces', () => {
  const words = Array.from({ length: 40 }, (_, i) => `word${i}`).join(' ');
  const [, ...lines] = new ClientIpConfigError([{ where: 'hop 1 (edge)', message: words }]).message.split('\n');
  assert.ok(lines.length > 1);
  assert.ok(lines.every((line) => line.length <= 120), lines.join('\n'));
  assert.ok(lines.slice(1).every((line) => line.startsWith(' '.repeat('  hop 1 (edge)  '.length) + 'word')));
  assert.equal(lines.map((line) => line.trim()).join(' '), `hop 1 (edge)  ${words}`);
  // a word longer than the line stays whole
  const long = 'x'.repeat(200);
  assert.equal(new ClientIpConfigError([{ where: 'a', message: long }]).message, `1 problem in the chain:\n  a  ${long}`);
});

test("ClientIpConfigError keeps each issue on its own lines: a quoted value can't forge a line", () => {
  const error = new ClientIpConfigError([{ where: 'hop 1\n(x)', message: '\nbad value\r\n  hop 2  forged\u001b[31m\ttab\u0000' }]);
  assert.equal(error.message, '1 problem in the chain:\n  hop 1 (x)  bad value hop 2  forged\\u001b[31m\\u0009tab\\u0000');
  // the issues themselves are as given
  assert.equal(error.issues[0]!.where, 'hop 1\n(x)');
});

test('ClientIpConfigError needs at least one issue', () => {
  assert.throws(() => new ClientIpConfigError([]), { name: 'TypeError', message: 'A ClientIpConfigError needs at least one issue' });
  // @ts-expect-error not a list
  assert.throws(() => new ClientIpConfigError('hop 1: bad'), TypeError);
});

test('ClientIpWarning holds the fields that apply, in order, frozen', () => {
  const warning = new ClientIpWarning({ code: 'misconfigured', reason: 'hop-check-failed', count: 3, message: 'm' });
  assert.ok(warning instanceof ClientIpWarning);
  assert.ok(!(warning instanceof Error));
  assert.deepEqual(Object.keys(warning), ['code', 'reason', 'count', 'message']);
  assert.equal(JSON.stringify(warning), '{"code":"misconfigured","reason":"hop-check-failed","count":3,"message":"m"}');
  assert.ok(Object.isFrozen(warning));
  assert.throws(() => {
    (warning as { count: number }).count = 4;
  }, TypeError);
  const full = new ClientIpWarning({ code: 'secret-rule-missing', host: 'shop.example', cfWorker: 'other.example', variable: 'X', count: 1, message: 'm' });
  assert.deepEqual(Object.keys(full), ['code', 'variable', 'host', 'cfWorker', 'count', 'message']);
  assert.equal(full.reason, undefined);
  assert.equal('reason' in full, false);
});

test('ClientIpWarning refuses what no warning has', () => {
  const base = { code: 'misconfigured', count: 1, message: 'm' } as const;
  // @ts-expect-error not a code
  assert.throws(() => new ClientIpWarning({ ...base, code: 'other' }), { name: 'TypeError', message: 'Unknown ClientIpWarning code: other' });
  // @ts-expect-error not a reason
  assert.throws(() => new ClientIpWarning({ ...base, reason: 'nope' }), { message: 'Unknown ClientIpWarning reason: nope' });
  for (const count of [0, -1, 1.5, Number.NaN, 2 ** 53]) {
    assert.throws(() => new ClientIpWarning({ ...base, count }), { message: `A ClientIpWarning's count is a whole number from 1, not ${count}` });
  }
  // @ts-expect-error not a string
  assert.throws(() => new ClientIpWarning({ ...base, message: 1 }), { message: "A ClientIpWarning's message is a string" });
  // @ts-expect-error not a string
  assert.throws(() => new ClientIpWarning({ ...base, host: 1 }), { message: "A ClientIpWarning's host is a string" });
  assert.throws(() => new ClientIpWarning({ ...base, code: 'x\ny' as 'misconfigured' }), { message: 'Unknown ClientIpWarning code: x y' });
});

test('instanceof goes by a brand both builds share, and works as always for subclasses', () => {
  const brand = Symbol.for('@kldzj/client-ip ClientIpConfigError');
  // what another copy's error looks like: its own prototype, with the shared brand
  const other = Object.create(Error.prototype, { [brand]: { value: true } }) as object;
  assert.ok(other instanceof ClientIpConfigError);
  assert.ok(!({} instanceof ClientIpConfigError));
  assert.ok(!((null as unknown) instanceof ClientIpConfigError));
  assert.ok(!(('x' as unknown) instanceof ClientIpConfigError));
  const throwing = new Proxy({}, { get: () => assert.fail('read') });
  assert.ok(!(new Proxy(throwing, { get: () => { throw new Error('trap'); } }) instanceof ClientIpConfigError));
  class Sub extends ClientIpConfigError {}
  const sub = new Sub([{ where: 'a', message: 'b' }]);
  assert.ok(sub instanceof Sub && sub instanceof ClientIpConfigError);
  assert.ok(!(new ClientIpConfigError([{ where: 'a', message: 'b' }]) instanceof Sub));
  assert.ok(!(other instanceof Sub));
  const warning = Object.create(null, { [Symbol.for('@kldzj/client-ip ClientIpWarning')]: { value: true } }) as object;
  assert.ok(warning instanceof ClientIpWarning);
  assert.ok(!(warning instanceof ClientIpConfigError));
  // narrowing, which the type tests check too
  const value: unknown = new ClientIpConfigError([{ where: 'a', message: 'b' }]);
  if (value instanceof ClientIpConfigError) assert.equal(value.issues.length, 1);
  else assert.fail('not narrowed');
});
