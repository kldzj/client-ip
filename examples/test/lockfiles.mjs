// Every package in the lockfiles comes from npm and has an integrity hash.
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { test } from 'node:test';

const examples = new URL('../', import.meta.url);
const names = readdirSync(examples, { withFileTypes: true })
  .filter((entry) => entry.isDirectory() && entry.name !== 'test')
  .map((entry) => entry.name);
assert.equal(names.length, 3);

for (const name of names) {
  test(`${name}/package-lock.json has an integrity hash for every package`, () => {
    const { packages } = JSON.parse(readFileSync(new URL(`${name}/package-lock.json`, examples), 'utf8'));
    const entries = Object.entries(packages).filter(([path]) => path !== '');
    assert.ok(entries.length > 0);
    for (const [path, { resolved, integrity }] of entries) {
      assert.match(resolved ?? '', /^https:\/\/registry\.npmjs\.org\//, path);
      assert.match(integrity ?? '', /^sha512-[\w+/]{86}==$/, path);
    }
  });
}
