// Runs the smoke checks in workerd through Miniflare, as a Worker with no `process`, as Workers whose process.env holds
// their text bindings and as ones whose process.env lacks them (see configs). Run by scripts/smoke.sh workerd.
// Argument: the project the packed package is installed in.
import { copyFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { convertV4MiniflareOptions, Miniflare } from 'miniflare';

const here = dirname(fileURLToPath(import.meta.url));
const app = process.argv[2];
if (!app) throw new Error('usage: node smoke/workerd/run.mjs <project with the package installed>');
copyFileSync(join(here, 'worker.mjs'), join(app, 'worker.mjs'));

const bundle = await build({
  entryPoints: [join(app, 'worker.mjs')],
  absWorkingDir: app,
  bundle: true,
  write: false,
  format: 'esm',
  platform: 'neutral',
  target: 'es2022',
  conditions: ['workerd', 'worker', 'browser'],
  logLevel: 'warning',
});

// Workers got a `process` without nodejs_compat at a later compatibility date, with the text bindings in process.env,
// so the checks run on both sides of it, and with nodejs_compat at the earlier date.
const configs = [
  {
    name: 'workerd (compatibility date 2025-06-01, no process)',
    compatibilityDate: '2025-06-01',
    compatibilityFlags: [],
    bindings: {},
    process: 'undefined',
  },
  {
    name: 'workerd (compatibility date 2026-12-01, process.env from bindings)',
    compatibilityDate: '2026-12-01',
    compatibilityFlags: [],
    bindings: { KLDZJ_CLIENT_IP_SMOKE: 'yes', EXPECT_ENV: 'yes' },
    process: 'object',
  },
  {
    name: 'workerd (compatibility date 2025-03-01, nodejs_compat, empty process.env)',
    compatibilityDate: '2025-03-01',
    compatibilityFlags: ['nodejs_compat'],
    bindings: { KLDZJ_CLIENT_IP_SMOKE: 'yes' },
    process: 'object',
  },
  {
    name: 'workerd (compatibility date 2025-03-01, nodejs_compat, process.env without the bindings)',
    compatibilityDate: '2025-03-01',
    compatibilityFlags: ['nodejs_compat'],
    bindings: { KLDZJ_CLIENT_IP_SMOKE: 'yes', PROCESS_ENV_EXTRA: 'set by code' },
    process: 'object',
  },
  {
    name: 'workerd (compatibility date 2025-03-01, nodejs_compat, no navigator, process.env without the bindings)',
    compatibilityDate: '2025-03-01',
    compatibilityFlags: ['nodejs_compat', 'no_global_navigator'],
    bindings: { KLDZJ_CLIENT_IP_SMOKE: 'yes', PROCESS_ENV_EXTRA: 'set by code' },
    process: 'object',
  },
  {
    name: 'workerd (compatibility date 2025-06-01, nodejs_compat)',
    compatibilityDate: '2025-06-01',
    compatibilityFlags: ['nodejs_compat'],
    bindings: { KLDZJ_CLIENT_IP_SMOKE: 'yes', EXPECT_ENV: 'yes' },
    process: 'object',
  },
];

let failed = false;
for (const config of configs) {
  // these options are in Miniflare 4's shape, which Miniflare 5 converts
  const options = convertV4MiniflareOptions({
    modules: true,
    script: bundle.outputFiles[0].text,
    compatibilityDate: config.compatibilityDate,
    compatibilityFlags: config.compatibilityFlags,
    bindings: config.bindings,
  });
  const mf = new Miniflare(options);
  try {
    const response = await mf.dispatchFetch('http://localhost/');
    const body = await response.json();
    if (!body.ok) throw new Error(body.error);
    if (body.process !== config.process) throw new Error(`smoke check failed: process is ${body.process}, expected ${config.process}`);
    console.log(`esm ok on ${config.name}: ${body.checked.join(', ')}`);
  } catch (error) {
    failed = true;
    console.error(`${config.name}: ${error.message}`);
  } finally {
    await mf.dispose();
  }
}
process.exitCode = failed ? 1 : 0;
