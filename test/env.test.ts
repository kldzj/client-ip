import assert from 'node:assert/strict';
import { test } from 'node:test';
import { readEnv } from '../src/internal/env';

/** Runs `fn` with globalThis.process replaced by `replacement` (removed when it is the string 'none'). */
function withProcess<T>(replacement: unknown, fn: () => T): T {
  const original = Object.getOwnPropertyDescriptor(globalThis, 'process')!;
  if (replacement === 'none') delete (globalThis as { process?: unknown }).process;
  else Object.defineProperty(globalThis, 'process', { value: replacement, configurable: true, writable: true });
  try {
    return fn();
  } finally {
    Object.defineProperty(globalThis, 'process', original);
  }
}

test('readEnv reads the environment when called', () => {
  process.env.KLDZJ_CLIENT_IP_TEST = 'one';
  try {
    assert.equal(readEnv('KLDZJ_CLIENT_IP_TEST'), 'one');
    process.env.KLDZJ_CLIENT_IP_TEST = 'two';
    assert.equal(readEnv('KLDZJ_CLIENT_IP_TEST'), 'two');
    process.env.KLDZJ_CLIENT_IP_TEST = '';
    assert.equal(readEnv('KLDZJ_CLIENT_IP_TEST'), '');
  } finally {
    delete process.env.KLDZJ_CLIENT_IP_TEST;
  }
  assert.equal(readEnv('KLDZJ_CLIENT_IP_TEST'), undefined);
});

test('readEnv is undefined where there is no process, as on Workers', () => {
  assert.equal(
    withProcess('none', () => readEnv('PATH')),
    undefined,
  );
  assert.equal(
    withProcess(undefined, () => readEnv('PATH')),
    undefined,
  );
  assert.equal(
    withProcess({}, () => readEnv('PATH')),
    undefined,
  );
  assert.equal(
    withProcess({ env: null }, () => readEnv('PATH')),
    undefined,
  );
});

test('readEnv is undefined where reading throws, as in Deno without --allow-env', () => {
  const denied = new Proxy(
    {},
    {
      get() {
        throw new Error('NotCapable: Requires env access');
      },
    },
  );
  assert.equal(
    withProcess({ env: denied }, () => readEnv('NODE_ENV')),
    undefined,
  );
  const throwingProcess = Object.defineProperty({}, 'env', {
    get() {
      throw new Error('denied');
    },
  });
  assert.equal(
    withProcess(throwingProcess, () => readEnv('NODE_ENV')),
    undefined,
  );
});

test('readEnv returns strings only', () => {
  assert.equal(
    withProcess({ env: { A: 1, B: { toString: () => 'x' }, C: 'c' } }, () => [readEnv('A'), readEnv('B'), readEnv('C')]).join(','),
    ',,c',
  );
});
