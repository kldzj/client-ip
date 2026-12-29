// The smoke run for Node.js and Bun through require, then with both builds in one process: the ES module main entry
// and the CommonJS testing entry must share the registry. Argument: as script.mjs.
'use strict';
const path = require('node:path');

process.on('warning', (warning) => {
  console.error(warning);
  process.exit(1);
});

const runtime = globalThis.Bun ? `Bun ${globalThis.Bun.version}` : `Node.js ${process.version}`;
const internal = path.join(__dirname, 'node_modules', '@kldzj', 'client-ip', 'dist', 'cjs', 'internal');

(async () => {
  const { run } = await import('./checks.mjs');
  const checked = run(
    {
      main: require('@kldzj/client-ip'),
      testing: require('@kldzj/client-ip/testing'),
      env: require(path.join(internal, 'env.js')),
      registry: require(path.join(internal, 'registry.js')),
    },
    process.argv[2] === 'yes' ? 'yes' : undefined,
  );
  // the other build, in the same process
  const esmMain = await import('@kldzj/client-ip');
  const esmRegistry = await import(require('node:url').pathToFileURL(path.join(internal, '..', '..', 'esm', 'internal', 'registry.js')).href);
  const cjsRegistry = require(path.join(internal, 'registry.js'));
  const request = new Request('https://example.com/');
  cjsRegistry.markSimulated(request);
  const cjsMain = require('@kldzj/client-ip');
  const issues = [{ where: 'a', message: 'b' }];
  if (esmMain.ClientIpConfigError === cjsMain.ClientIpConfigError) throw new Error('smoke check failed: the two builds are one module');
  if (esmRegistry.registryStatus !== 'shared' || !esmRegistry.isSimulated(request)) throw new Error('smoke check failed: the builds share no registry');
  if (!(new cjsMain.ClientIpConfigError(issues) instanceof esmMain.ClientIpConfigError)) throw new Error('smoke check failed: instanceof across builds');
  // an ES module instance answers a request the CommonJS testing entry simulated, platform check skipped
  const vercel = esmMain.createClientIp({ chain: ['vercel'], onWarning: false });
  const simulated = require('@kldzj/client-ip/testing').simulate(vercel, { visitor: '198.51.100.7', server: 'next' });
  if (vercel(simulated.request) !== '198.51.100.7') throw new Error('smoke check failed: simulate() across builds');
  console.log(`cjs ok on ${runtime}: ${[...checked, 'both builds'].join(', ')}`);
})().catch((error) => {
  console.error(error);
  process.exit(1);
});
