import assert from 'node:assert/strict';
import { test } from 'node:test';
import { random, rng, seedFrom } from './helpers/fuzz';

test('the fuzz generator repeats for a seed, and differs between seeds', () => {
  const take = (seed: number) => Array.from({ length: 5 }, rng(seed));
  assert.deepEqual(take(1), take(1));
  assert.notDeepEqual(take(1), take(2));
  // mulberry32's first outputs for seed 1 (the first is the widely quoted 0.6270739405881613), so that a change to the
  // generator, which would change every fuzz test's inputs, is deliberate
  assert.deepEqual(
    take(1).map((n) => Math.floor(n * 2 ** 32)),
    [2693262067, 11749833, 2265367787, 4213581821, 4159151403],
  );
  for (const n of take(0x5eed1234)) assert.ok(n >= 0 && n < 1);
});

test('FUZZ_SEED takes decimal and hex, and refuses anything else', () => {
  assert.equal(seedFrom(undefined), 0x5eed1234);
  assert.equal(seedFrom(''), 0x5eed1234);
  assert.equal(seedFrom('42'), 42);
  assert.equal(seedFrom('0xff'), 255);
  assert.equal(seedFrom('-1'), 0xffffffff);
  assert.throws(() => seedFrom('abc'), /FUZZ_SEED must be a whole number/);
  assert.throws(() => seedFrom('1.5'), /FUZZ_SEED must be a whole number/);
});

test('random() picks within its bounds', () => {
  const r = random(7);
  for (let i = 0; i < 1000; i++) {
    const n = r.int(10);
    assert.ok(Number.isInteger(n) && n >= 0 && n < 10);
  }
  assert.ok(['a', 'b'].includes(r.pick(['a', 'b'])));
  assert.equal(r.string(8, 'x').length, 8);
  assert.equal(r.string(8, 'x'), 'xxxxxxxx');
});
