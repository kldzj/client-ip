import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { installPacked, packedFiles, ROOT, runJson } from './helpers/package';

// These tests pack the built package and install the tarball, then load it by its name, as an app would. They need
// `pnpm build` first (pretest runs it).

const MAIN = [
  'ClientIpConfigError',
  'ClientIpWarning',
  'caddy',
  'cloudflare',
  'cloudflareTunnel',
  'createClientIp',
  'fromEnv',
  'ipRanges',
  'originSecretFromEnv',
  'proxies',
  'proxy',
  'proxyProtocolPeer',
  'rangesFromEnv',
  'rateLimitKey',
  'traefik',
];
const TESTING = ['simulate'];

let app: ReturnType<typeof installPacked>;
before(() => {
  app = installPacked();
});
after(() => app?.remove());

test('require loads both entries, each with exactly its public API', async () => {
  const result = await runJson(
    app.dir,
    'load.cjs',
    `
    const main = require('@kldzj/client-ip');
    const testing = require('@kldzj/client-ip/testing');
    console.log(JSON.stringify({
      main: Object.keys(main).sort(),
      testing: Object.keys(testing).sort(),
      types: Object.values(main).map((value) => typeof value),
      file: require.resolve('@kldzj/client-ip'),
      testingFile: require.resolve('@kldzj/client-ip/testing'),
    }));
    `,
  );
  assert.deepEqual(result.main, MAIN);
  assert.deepEqual(result.testing, TESTING);
  assert.deepEqual(result.types, MAIN.map(() => 'function'));
  assert.match(result.file, /[\\/]dist[\\/]cjs[\\/]index\.js$/);
  assert.match(result.testingFile, /[\\/]dist[\\/]cjs[\\/]testing\.js$/);
});

test('import loads both entries as ES modules, each with exactly its public API', async () => {
  const result = await runJson(
    app.dir,
    'load.mjs',
    `
    const main = await import('@kldzj/client-ip');
    const testing = await import('@kldzj/client-ip/testing');
    console.log(JSON.stringify({
      main: Object.keys(main).sort(),
      testing: Object.keys(testing).sort(),
      file: import.meta.resolve('@kldzj/client-ip'),
      testingFile: import.meta.resolve('@kldzj/client-ip/testing'),
    }));
    `,
  );
  // an ES module namespace has no default export unless the module declares one
  assert.deepEqual(result.main, MAIN);
  assert.deepEqual(result.testing, TESTING);
  assert.match(result.file, /\/dist\/esm\/index\.js$/);
  assert.match(result.testingFile, /\/dist\/esm\/testing\.js$/);
});

test('an error thrown by one build passes instanceof against the class of the other', async () => {
  const result = await runJson(
    app.dir,
    'classes.mjs',
    `
    import { createRequire } from 'node:module';
    const esm = await import('@kldzj/client-ip');
    const cjs = createRequire(import.meta.url)('@kldzj/client-ip');
    const issues = [{ where: 'hop 1', message: 'is wrong' }];
    const warning = { code: 'misconfigured', count: 1, message: 'm' };
    console.log(JSON.stringify([
      esm.ClientIpConfigError !== cjs.ClientIpConfigError,
      new cjs.ClientIpConfigError(issues) instanceof esm.ClientIpConfigError,
      new esm.ClientIpConfigError(issues) instanceof cjs.ClientIpConfigError,
      new cjs.ClientIpWarning(warning) instanceof esm.ClientIpWarning,
      new esm.ClientIpWarning(warning) instanceof cjs.ClientIpWarning,
      new Error('x') instanceof esm.ClientIpConfigError,
      new cjs.ClientIpWarning(warning) instanceof esm.ClientIpConfigError,
    ]));
    `,
  );
  assert.deepEqual(result, [true, true, true, true, true, false, false]);
});

test('deep imports are blocked, for require and for import', async () => {
  const deep = [
    '@kldzj/client-ip/dist/cjs/index.js',
    '@kldzj/client-ip/dist/esm/index.js',
    '@kldzj/client-ip/dist/cjs/internal/registry.js',
    '@kldzj/client-ip/dist/esm/errors',
    '@kldzj/client-ip/errors',
    '@kldzj/client-ip/internal/registry',
    '@kldzj/client-ip/src/index.ts',
    '@kldzj/client-ip/testing/index',
  ];
  const result = await runJson(
    app.dir,
    'deep.mjs',
    `
    import { createRequire } from 'node:module';
    const require = createRequire(import.meta.url);
    const codes = [];
    for (const specifier of ${JSON.stringify(deep)}) {
      let required = 'loaded';
      try { require(specifier); } catch (error) { required = error.code; }
      let imported = 'loaded';
      try { await import(specifier); } catch (error) { imported = error.code; }
      codes.push([specifier, required, imported]);
    }
    console.log(JSON.stringify(codes));
    `,
  );
  for (const [specifier, required, imported] of result as [string, string, string][]) {
    assert.equal(required, 'ERR_PACKAGE_PATH_NOT_EXPORTED', `require('${specifier}')`);
    assert.equal(imported, 'ERR_PACKAGE_PATH_NOT_EXPORTED', `import('${specifier}')`);
  }
});

test('package.json is exported, and is the one in the tarball', async () => {
  const result = await runJson(
    app.dir,
    'pkg.cjs',
    "const pkg = require('@kldzj/client-ip/package.json'); console.log(JSON.stringify([pkg.name, pkg.version]));",
  );
  const own = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as { name: string; version: string };
  assert.deepEqual(result, [own.name, own.version]);
});

test('the tarball holds only dist, the README, the CHANGELOG, the LICENSE and package.json', () => {
  const files = packedFiles();
  const top = ['CHANGELOG.md', 'LICENSE', 'README.md', 'package.json'];
  for (const name of top) assert.ok(files.includes(name), `${name} is missing`);
  const others = files.filter((file) => !top.includes(file) && !file.startsWith('dist/'));
  assert.deepEqual(others, []);
  // both builds, each marked with its module format, with declarations and source maps
  for (const build of ['cjs', 'esm']) {
    for (const file of ['index.js', 'index.d.ts', 'index.js.map', 'testing.js', 'testing.d.ts', 'package.json']) {
      assert.ok(files.includes(`dist/${build}/${file}`), `dist/${build}/${file} is missing`);
    }
  }
  const unexpected = files.filter((file) => file.startsWith('dist/') && !/^dist\/(cjs|esm)\/[\w/-]+\.(js|d\.ts|js\.map)$/.test(file) && !/^dist\/(cjs|esm)\/package\.json$/.test(file));
  assert.deepEqual(unexpected, []);
});

test('each build folder names its module format', () => {
  assert.deepEqual(JSON.parse(readFileSync(join(ROOT, 'dist/cjs/package.json'), 'utf8')), { type: 'commonjs' });
  assert.deepEqual(JSON.parse(readFileSync(join(ROOT, 'dist/esm/package.json'), 'utf8')), { type: 'module' });
});

test('the installed tarball matches the source modules, inline sources and public documents', () => {
  execFileSync(process.execPath, [join(ROOT, 'scripts/check-package.cjs'), app.tarball], { stdio: 'pipe' });
});

test('every file the manifest points to is in the tarball', () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'));
  const files = packedFiles();
  const targets = new Set<string>([pkg.main, pkg.types]);
  const walk = (value: unknown): void => {
    if (typeof value === 'string') targets.add(value.replace(/^\.\//, ''));
    else if (value !== null && typeof value === 'object') Object.values(value).forEach(walk);
  };
  walk(pkg.exports);
  walk(pkg.typesVersions);
  for (const target of targets) assert.ok(files.includes(target), `${target} is not in the tarball`);
});

test('no runtime dependencies', () => {
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')) as Record<string, unknown>;
  for (const field of ['dependencies', 'peerDependencies', 'optionalDependencies', 'bundleDependencies']) assert.equal(pkg[field], undefined, field);
});
