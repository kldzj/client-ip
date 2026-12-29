// Check the actual archive that the consumer tests install and the release job stages.
'use strict';
const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const { mkdtempSync, readFileSync, readdirSync, rmSync } = require('node:fs');
const { tmpdir } = require('node:os');
const { join, posix, resolve, sep } = require('node:path');

const root = join(__dirname, '..');
const archive = resolve(process.argv[2]);
const files = ['CHANGELOG.md', 'LICENSE', 'README.md', 'package.json'];
const sources = new Map();
for (const build of ['cjs', 'esm']) {
  files.push(`dist/${build}/package.json`);
  for (const file of readdirSync(join(root, 'src'), { recursive: true })) {
    if (!file.endsWith('.ts') || file.endsWith('.d.ts')) continue;
    const source = file.split(sep).join('/');
    const base = `dist/${build}/${source.slice(0, -3)}`;
    files.push(base + '.js', base + '.d.ts', base + '.js.map');
    sources.set(base + '.js.map', 'src/' + source);
  }
}

function list(flags) {
  return execFileSync('tar', [flags, archive], { encoding: 'utf8' }).trimEnd().split(/\r?\n/);
}

assert.deepEqual(list('-tzf').sort(), files.map((name) => 'package/' + name).sort(), 'unexpected archive contents');
assert.ok(list('-tvzf').every((line) => line.startsWith('-')), 'the archive may contain only regular files');
const dir = mkdtempSync(join(tmpdir(), 'client-ip-check-'));
try {
  execFileSync('tar', ['-xzf', archive, '-C', dir]);
  for (const file of files) {
    const data = readFileSync(join(dir, 'package', file));
    assert.ok(data.equals(readFileSync(join(root, file))), `${file} differs from the checkout`);
    const text = data.toString('utf8');
    if (file.endsWith('.md')) assert.ok(!text.includes('<!--'), `${file} contains unpublished comments`);
    assert.ok(!/\bgates?([/\\]|\s+[A-Z]\d\b)/i.test(text), `${file} refers to private test material`);
    if (sources.has(file)) {
      const source = sources.get(file);
      const map = JSON.parse(text);
      assert.deepEqual(map.sources, [posix.relative(posix.dirname(file), source)], file);
      assert.ok(map.sourcesContent?.length === 1 && map.sourcesContent[0] === readFileSync(join(root, source), 'utf8'),
        `${file} must embed the corresponding source`);
    }
  }
} finally {
  rmSync(dir, { recursive: true, force: true });
}
