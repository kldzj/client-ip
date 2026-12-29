import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { after, before, test } from 'node:test';
import { installPacked, ROOT, runJson } from './helpers/package';

// The library keeps what its copies share (simulated requests, warning state, environment ranges, the peer each
// request was first read with) in one registry at globalThis[Symbol.for('@kldzj/client-ip')]. An app can load the ES
// module build and the CommonJS build in one process, which are two copies of every module, so both must find the same
// registry, and neither may take over a key that holds something else.

const FIXTURE = join(__dirname, 'fixtures', 'registry-copies.js');
const DIST = join(ROOT, 'dist');

interface Outcome {
  status: [string, string];
  refusal: [string | null, string | null];
  shared: { simulated: boolean; warnings: string | null; envRanges: [number, number]; requestPeers: boolean };
  keyUntouched: boolean;
  key: { writable: boolean | null; configurable: boolean; enumerable: boolean } | null;
  members: [string, boolean, boolean, boolean][] | null;
  extensible: boolean | null;
}

function run(scenario: string): Promise<Outcome> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ['--enable-source-maps', FIXTURE, scenario, DIST], { stdio: ['ignore', 'pipe', 'pipe'], timeout: 20_000 });
    let stdout = '';
    let stderr = '';
    child.stdout.setEncoding('utf8').on('data', (d: string) => (stdout += d));
    child.stderr.setEncoding('utf8').on('data', (d: string) => (stderr += d));
    child.once('error', reject);
    child.once('close', (code) => {
      if (code !== 0 || stderr !== '') reject(new Error(`${scenario}: exited with ${code}\n${stderr}`));
      else resolve(JSON.parse(stdout) as Outcome);
    });
  });
}

const SHARED = { simulated: true, warnings: 'from esm', envRanges: [2, 2], requestPeers: true };
const SEPARATE = { simulated: false, warnings: null, envRanges: [1, 1], requestPeers: false };
const MEMBERS = [
  ['simulated', false, false, false],
  ['warnings', false, false, false],
  ['envRanges', false, false, false],
  ['requestPeers', false, false, false],
];

test('the CommonJS and the ES module build share one registry, which the first of them makes', async () => {
  const outcome = await run('empty');
  assert.deepEqual(outcome.status, ['shared', 'shared']);
  assert.deepEqual(outcome.refusal, [null, null]);
  assert.deepEqual(outcome.shared, SHARED);
  // fixed for good, so nothing can swap it, and open to members a later version adds
  assert.deepEqual(outcome.key, { writable: false, configurable: false, enumerable: false });
  assert.deepEqual(outcome.members, MEMBERS);
  assert.equal(outcome.extensible, true);
});

test('both builds join a registry another copy made', async () => {
  for (const scenario of ['existing', 'proxy registry']) {
    const outcome = await run(scenario);
    assert.deepEqual(outcome.status, ['shared', 'shared'], scenario);
    assert.deepEqual(outcome.shared, SHARED, scenario);
    assert.equal(outcome.keyUntouched, true, scenario);
  }
});

test('where the global scope takes no new properties, each copy keeps a registry of its own', async () => {
  const outcome = await run('frozen');
  assert.deepEqual(outcome.status, ['alone', 'alone']);
  assert.deepEqual(outcome.refusal, [null, null]);
  assert.deepEqual(outcome.shared, SEPARATE);
  assert.equal(outcome.key, null);
});

test('something other than a registry at the key is refused and left as it is', async () => {
  for (const scenario of [
    'a number',
    'a writable key',
    'a configurable key',
    'a getter',
    'a member missing',
    'a member of the wrong type',
    'a plain object as a member',
    'a Proxy member',
    'a writable member',
    'a Proxy that throws',
  ]) {
    const outcome = await run(scenario);
    assert.deepEqual(outcome.status, ['refused', 'refused'], scenario);
    for (const refusal of outcome.refusal) {
      assert.equal(
        refusal,
        "test() found something other than its registry at globalThis[Symbol.for('@kldzj/client-ip')], so it can't share warnings, environment ranges, simulated requests and request peers with other copies of the library. Leave that key to the library",
        scenario,
      );
    }
    assert.deepEqual(outcome.shared, SEPARATE, scenario);
    assert.equal(outcome.keyUntouched, true, scenario);
  }
});

// The same, through the packed package as an app installs it: the ES module main entry and the CommonJS testing entry.
let app: { dir: string; remove: () => void };
before(() => {
  app = installPacked();
});
after(() => app?.remove());

test('the ES module main entry and the CommonJS testing entry of the installed package share the registry', async () => {
  const result = await runJson(
    app.dir,
    'mixed.mjs',
    `
    import { createRequire } from 'node:module';
    import { fileURLToPath } from 'node:url';
    const require = createRequire(import.meta.url);
    const KEY = Symbol.for('@kldzj/client-ip');
    await import('@kldzj/client-ip');
    require('@kldzj/client-ip/testing');
    const made = Object.hasOwn(globalThis, KEY);
    // each build's own copy of the registry module, by file, as the entries loaded them
    const root = new URL('./node_modules/@kldzj/client-ip/dist/', import.meta.url);
    const esm = await import(new URL('esm/internal/registry.js', root).href);
    const cjs = require(fileURLToPath(new URL('cjs/internal/registry.js', root)));
    const request = new Request('https://example.com/');
    cjs.markSimulated(request);
    console.log(JSON.stringify({ made, two: esm !== cjs, status: [esm.registryStatus, cjs.registryStatus], seen: esm.isSimulated(request) }));
    `,
  );
  assert.deepEqual(result, { made: true, two: true, status: ['shared', 'shared'], seen: true });
});

test('a request that one build read on an open Unix socket still counts in the other build after the socket closes', async () => {
  const result = await runJson(
    app.dir,
    'unix-mixed.mjs',
    `
    import { createRequire } from 'node:module';
    const require = createRequire(import.meta.url);
    const esm = await import('@kldzj/client-ip');
    const cjs = require('@kldzj/client-ip');
    const headers = { 'x-real-ip': '198.51.100.7' };
    const read = (lib, request) => lib.createClientIp({ chain: [lib.proxy({ name: 'nginx', writes: 'x-real-ip', at: 'unix' })], onWarning: false }).bucket(request);
    const answers = [];
    for (const [first, second] of [[esm, cjs], [cjs, esm]]) {
      const socket = { remoteAddress: undefined, destroyed: false };
      const request = { headers, socket };
      answers.push(read(first, request));
      socket.destroyed = true;
      // the same request, then another one on the closed socket
      answers.push(read(second, request), read(second, { headers, socket }));
    }
    console.log(JSON.stringify(answers));
    `,
  );
  assert.deepEqual(result, ['198.51.100.7', '198.51.100.7', 'unknown:no-peer', '198.51.100.7', '198.51.100.7', 'unknown:no-peer']);
});

test("simulate() from one build makes Requests whose platform check the other build's instances skip", async () => {
  const result = await runJson(
    app.dir,
    'simulate-mixed.mjs',
    `
    import { createRequire } from 'node:module';
    const require = createRequire(import.meta.url);
    for (const name of ['VERCEL', 'VERCEL_ENV', 'VERCEL_REGION']) delete process.env[name];
    const esm = { main: await import('@kldzj/client-ip'), testing: await import('@kldzj/client-ip/testing') };
    const cjs = { main: require('@kldzj/client-ip'), testing: require('@kldzj/client-ip/testing') };
    const answers = [];
    for (const [made, simulated] of [[esm, cjs], [cjs, esm]]) {
      const clientIp = made.main.createClientIp({ chain: ['vercel'], onWarning: false });
      const { request } = simulated.testing.simulate(clientIp, { visitor: '198.51.100.7', server: 'next' });
      answers.push(clientIp(request), clientIp.bucket(new Request(request.url, { headers: request.headers })));
    }
    console.log(JSON.stringify({ two: esm.testing.simulate !== cjs.testing.simulate, answers }));
    `,
  );
  assert.deepEqual(result, { two: true, answers: ['198.51.100.7', 'unknown:not-on-platform', '198.51.100.7', 'unknown:not-on-platform'] });
});
