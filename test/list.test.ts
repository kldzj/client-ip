import assert from 'node:assert/strict';
import { test } from 'node:test';
import { listCursor, readSingle } from '../src/list';
import { random, SEED } from './helpers/fuzz';

/** Every entry the cursor yields, in order, as text or `!problem`. */
function drain(value: string | undefined): string[] {
  const cursor = listCursor(value);
  const out: string[] = [];
  for (let entry = cursor.next(); entry !== undefined; entry = cursor.next()) out.push(entry.ok ? entry.text : `!${entry.problem}`);
  return out;
}

test('the list cursor yields entries from the right', () => {
  assert.deepEqual(drain('203.0.113.7, 10.0.0.1, 10.0.0.2'), ['10.0.0.2', '10.0.0.1', '203.0.113.7']);
});

test('empty elements are skipped and OWS around an entry is trimmed, inner whitespace kept', () => {
  assert.deepEqual(drain(' a ,, \t,b\t,  c d  , '), ['c d', 'b', 'a']);
  assert.deepEqual(drain(',,, , \t'), []);
  assert.deepEqual(drain(''), []);
  assert.deepEqual(drain(undefined), []);
  // only SP and HTAB are OWS: other whitespace stays, for the parser to refuse
  assert.deepEqual(drain(' 1.2.3.4\v'), [' 1.2.3.4\v']);
});

test('an entry longer than 64 characters is garbage before parsing, cut in raw', () => {
  const long = 'a'.repeat(65);
  const cursor = listCursor(`${long}, ${'b'.repeat(64)}`);
  assert.deepEqual(cursor.next(), { ok: true, text: 'b'.repeat(64), notes: [] });
  assert.deepEqual(cursor.next(), { ok: false, reason: 'not-an-ip', problem: 'too-long', raw: 'a'.repeat(64) });
  assert.equal(cursor.next(), undefined);
});

test('remaining() counts the non-empty entries left of the cursor', () => {
  const cursor = listCursor('x, , y,z,, 1.2.3.4 ,');
  assert.equal(cursor.remaining(), 4);
  cursor.next();
  assert.equal(cursor.remaining(), 3);
  cursor.next();
  cursor.next();
  assert.equal(cursor.remaining(), 1);
  cursor.next();
  assert.equal(cursor.remaining(), 0);
  assert.equal(cursor.next(), undefined);
  assert.equal(cursor.remaining(), 0);
});

test('a single-address header holds exactly one value', () => {
  assert.deepEqual(readSingle('198.51.100.7'), { ok: true, text: '198.51.100.7', notes: [] });
  assert.deepEqual(readSingle(' \t2001:db8::1 '), { ok: true, text: '2001:db8::1', notes: [] });
  // garbage is still one value: the parser refuses it
  assert.deepEqual(readSingle('unknown'), { ok: true, text: 'unknown', notes: [] });
});

test('a single-address header that arrives as a list, or doubled, is not-single', () => {
  // Node.js and Headers.get() join a duplicate line with ', '; an empty duplicate still leaves the comma
  for (const value of ['198.51.100.7, 198.51.100.7', '198.51.100.7, ', ', 198.51.100.7', '1.2.3.4,5.6.7.8', ',']) {
    assert.deepEqual(readSingle(value), { ok: false, reason: 'not-single' }, value);
  }
});

test('a single-address header that is absent, or holds only OWS, is missing', () => {
  for (const value of [undefined, '', '  ', '\t']) assert.deepEqual(readSingle(value), { ok: false, reason: 'missing' }, String(value));
});

test('a single-address value longer than 64 characters is garbage before parsing', () => {
  assert.deepEqual(readSingle(` ${'f'.repeat(65)} `), { ok: false, reason: 'not-an-ip', problem: 'too-long', raw: 'f'.repeat(64) });
  assert.deepEqual(readSingle('f'.repeat(64)), { ok: true, text: 'f'.repeat(64), notes: [] });
});

// Properties, fuzzing and hostile input

/** OWS around a separator, or none. */
const ows = (r: ReturnType<typeof random>): string => r.string(r.int(3), ' \t');

test(`property (FUZZ_SEED=${SEED}): well-formed lists come back entry by entry, right to left`, () => {
  const r = random(SEED);
  for (let i = 0; i < 2000; i++) {
    const entries = Array.from({ length: 1 + r.int(12) }, () => {
      // inner spaces stay; OWS at either end would be trimmed, so entries start and end with something else
      const inner = r.string(r.int(r.int(10) === 0 ? 80 : 20), '0123456789abcdef.:[]%_- ');
      return `${r.pick(['1', 'a', ':', '['])}${inner}${r.pick(['9', 'f', ']', '_'])}`;
    });
    let header = r.string(r.int(3), ', \t');
    entries.forEach((entry, k) => {
      if (k > 0) header += `${ows(r)},${r.int(4) === 0 ? `${ows(r)},` : ''}${ows(r)}`;
      header += entry;
    });
    header += r.string(r.int(3), ', \t');
    const expected = entries.reverse().map((entry) => (entry.length > 64 ? `!too-long` : entry));
    const at = `FUZZ_SEED=${SEED}, case ${i}: ${JSON.stringify(header)}`;
    assert.equal(listCursor(header).remaining(), entries.length, at);
    assert.deepEqual(drain(header), expected, at);
  }
});

test(`fuzz (FUZZ_SEED=${SEED}): any text reads as a naive split would, and remaining() agrees`, () => {
  const r = random(SEED ^ 0x1157);
  for (let i = 0; i < 5000; i++) {
    const header = r.string(r.int(60), ',,  \t\t1a:."\\[]%\u0000\u00ff\n');
    const at = `FUZZ_SEED=${SEED}, case ${i}: ${JSON.stringify(header)}`;
    const naive = header
      .split(',')
      .map((part) => part.replace(/^[ \t]+|[ \t]+$/g, ''))
      .filter((part) => part !== '')
      .reverse()
      .map((part) => (part.length > 64 ? '!too-long' : part));
    assert.equal(listCursor(header).remaining(), naive.length, at);
    assert.deepEqual(drain(header), naive, at);
    assert.deepEqual(readSingle(header).ok, !header.includes(',') && naive.length === 1 && naive[0] !== '!too-long', at);
  }
});

/** Runs `fn` and fails when it takes longer than `ms`. */
function within(ms: number, label: string, fn: () => void): void {
  const start = performance.now();
  fn();
  const took = performance.now() - start;
  assert.ok(took < ms, `${label} took ${took.toFixed(0)} ms (limit ${ms} ms)`);
}

test('hostile lists of a megabyte are read in linear time', () => {
  const mb = 1 << 20;
  const inputs: [string, string][] = [
    ['commas', ','.repeat(mb)],
    ['OWS and commas', ' \t,'.repeat(mb / 3)],
    ['one long entry', 'a'.repeat(mb)],
    ['many entries', '1.2.3.4, '.repeat(mb / 9)],
    ['OWS', ' '.repeat(mb)],
  ];
  for (const [label, header] of inputs) {
    within(1000, label, () => {
      const cursor = listCursor(header);
      cursor.remaining();
      while (cursor.next() !== undefined);
      cursor.remaining();
      readSingle(header);
    });
  }
});
