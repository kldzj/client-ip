// Run by `pnpm build` after both tsc builds. Gives each build folder a package.json naming its module format, so that
// Node.js, Bun, Deno, bundlers and TypeScript read dist/esm as ES modules and dist/cjs as CommonJS, each with its own
// declarations.
'use strict';
const fs = require('node:fs');
const path = require('node:path');

const dist = path.join(__dirname, '..', 'dist');
for (const [folder, type] of [
  ['cjs', 'commonjs'],
  ['esm', 'module'],
]) {
  const dir = path.join(dist, folder);
  for (const entry of ['index.js', 'index.d.ts', 'testing.js', 'testing.d.ts']) {
    if (!fs.existsSync(path.join(dir, entry))) throw new Error(`dist/${folder}/${entry} is missing: did tsc build ${folder}?`);
  }
  fs.writeFileSync(path.join(dir, 'package.json'), `${JSON.stringify({ type }, null, 2)}\n`);
}
