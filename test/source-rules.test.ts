import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { type Token, tokenize } from './helpers/scan';

// src/ runs on Node.js, Bun, Deno, Cloudflare Workers and the Edge runtime, and reads hostile input. These rules keep
// it to what every one of them has, and keep regular expressions out of it entirely: every parser is hand-written.

// compiled tests run from build/test, so the sources are two levels up
const srcDir = join(__dirname, '..', '..', 'src');
/** The one module that may read `process`, guarded for runtimes without one. */
const ENV_MODULE = 'internal/env.ts';
const OWN_SYMBOL = '@kldzj/client-ip';

/** What breaks the rules in `source`, the file `file` (relative to src/, with forward slashes), as `line: problem`. */
export function violations(file: string, source: string): string[] {
  const tokens = tokenize(source);
  const found: string[] = [];
  const report = (token: Token, problem: string): void => {
    found.push(`${file}:${token.line} ${problem}`);
  };
  tokens.forEach((token, i) => {
    const previous = tokens[i - 1];
    const following = tokens[i + 1];
    const property = previous?.kind === 'punctuator' && previous.value === '.';
    if (token.kind === 'regex') report(token, `regex literal ${token.value}`);
    if (token.kind === 'string' || token.kind === 'template') {
      if (token.value.startsWith('node:')) report(token, `Node.js module '${token.value}'`);
    }
    if (token.kind !== 'identifier') return;
    switch (token.value) {
      case 'RegExp':
        report(token, 'RegExp');
        break;
      case 'require':
        report(token, 'require');
        break;
      case 'Buffer':
        report(token, 'Buffer, which only Node.js and Bun have: use Uint8Array');
        break;
      case 'process':
        if (file !== ENV_MODULE) report(token, `process, which only src/${ENV_MODULE} may read`);
        break;
      case 'eval':
        if (!property) report(token, 'eval, which Workers refuse');
        break;
      case 'Function':
        if (previous?.value === 'new' || (following?.kind === 'punctuator' && following.value === '(')) report(token, 'Function(), which Workers refuse');
        break;
      case 'internalBinding':
        report(token, 'internalBinding');
        break;
    }
    // import … from '…', export … from '…', import '…' and import('…')
    const specifier =
      (token.value === 'from' || token.value === 'import') && following?.kind === 'string'
        ? following
        : token.value === 'import' && following?.value === '(' && tokens[i + 2]?.kind === 'string'
          ? tokens[i + 2]
          : undefined;
    if (specifier !== undefined && !property && !specifier.value.startsWith('node:')) {
      const relative = specifier.value.startsWith('./') || specifier.value.startsWith('../');
      if (!relative) report(specifier, `import of '${specifier.value}': src/ imports only its own modules`);
      else if (!specifier.value.endsWith('.js')) report(specifier, `import of '${specifier.value}', which ES modules can't resolve: name the .js file`);
    }
    // the library's own Symbol.for keys only
    if (token.value === 'Symbol' && following?.value === '.' && tokens[i + 2]?.value === 'for') {
      const key = tokens[i + 4];
      const own = key?.kind === 'string' && (key.value === OWN_SYMBOL || key.value.startsWith(`${OWN_SYMBOL} `));
      if (!own) report(token, `Symbol.for() with a key that isn't '${OWN_SYMBOL}' or '${OWN_SYMBOL} <name>'`);
    }
    // another module's private members
    if (property && token.value.startsWith('_')) report(token, `private member .${token.value}`);
  });
  return found;
}

test('src/ follows the source rules: no regex, no Node.js modules or globals, process only through the env module', () => {
  const files = readdirSync(srcDir, { recursive: true, encoding: 'utf8' })
    .map((file) => file.split('\\').join('/'))
    .filter((file) => file.endsWith('.ts'));
  assert.ok(files.includes('index.ts') && files.includes(ENV_MODULE), `src/ not found at ${srcDir}`);
  const found = files.flatMap((file) => violations(file, readFileSync(join(srcDir, file), 'utf8')));
  assert.deepEqual(found, []);
});

test('src/ holds only TypeScript modules', () => {
  const others = readdirSync(srcDir, { recursive: true, withFileTypes: true })
    .filter((entry) => entry.isFile() && !entry.name.endsWith('.ts'))
    .map((entry) => entry.name);
  assert.deepEqual(others, []);
});

// The rules are only as good as the tokenizer, so these check that each rule catches what it is for, and that comments,
// strings and division don't set them off.
test('the rules catch each thing they forbid', () => {
  const cases: [source: string, problem: string][] = [
    ['const r = /a+b/g;', 'regex literal /a+b/g'],
    ['f(/x/);', 'regex literal /x/'],
    ['return /x/.test(s);', 'regex literal /x/'],
    ['if (!/x/.test(s)) {}', 'regex literal /x/'],
    ['const ok = [/[/]/];', 'regex literal /[/]/'],
    ['const t = `${/x/.source}`;', 'regex literal /x/'],
    ['const t = `a${`b${/x/}`}c`;', 'regex literal /x/'],
    ["const r = new RegExp('x');", 'RegExp'],
    ["s.split(RegExp('x'));", 'RegExp'],
    ["import { createHash } from 'node:crypto';", "Node.js module 'node:crypto'"],
    ["import type { Socket } from 'node:net';", "Node.js module 'node:net'"],
    ["const fs = await import('node:fs');", "Node.js module 'node:fs'"],
    ["import net from 'net';", "import of 'net': src/ imports only its own modules"],
    ["export { x } from 'some-package';", "import of 'some-package': src/ imports only its own modules"],
    ["import { x } from './x';", "import of './x', which ES modules can't resolve: name the .js file"],
    ["import './side-effect';", "import of './side-effect', which ES modules can't resolve: name the .js file"],
    ["const x = require('./x.js');", 'require'],
    ['const b = Buffer.from(s);', 'Buffer, which only Node.js and Bun have: use Uint8Array'],
    ['const e = process.env.X;', 'process, which only src/internal/env.ts may read'],
    ['const e = globalThis.process;', 'process, which only src/internal/env.ts may read'],
    ['eval(code);', 'eval, which Workers refuse'],
    ["const f = new Function('return 1');", 'Function(), which Workers refuse'],
    ["const s = Symbol.for('other');", "Symbol.for() with a key that isn't '@kldzj/client-ip' or '@kldzj/client-ip <name>'"],
    ["const s = Symbol.for('@kldzj/client-ipx');", "Symbol.for() with a key that isn't '@kldzj/client-ip' or '@kldzj/client-ip <name>'"],
    ['const h = server._handle;', 'private member ._handle'],
  ];
  for (const [source, problem] of cases) assert.deepEqual(violations('x.ts', source), [`x.ts:1 ${problem}`], source);
});

test('the rules leave comments, strings, template text, property names and division alone', () => {
  const allowed = [
    '// a comment about /regex/ and process.env, require and Buffer',
    '/* RegExp, node:fs and eval() */ const x = 1;',
    "const s = 'process.env /x/ require(\"node:fs\")';",
    'const t = `/x/ ${a / b} RegExp`;',
    'const half = a / 2 / b;',
    'const q = (a + b) / c;',
    'const r = values[0] / values[1];',
    'const i = n++ / 2;',
    'const k = 1e-3 / 2;',
    "import { x } from './x.js';",
    "export { y } from '../y.js';",
    "import './side-effect.js';",
    "const key = Symbol.for('@kldzj/client-ip');",
    "const brand = Symbol.for('@kldzj/client-ip ClientIpWarning');",
    'const hasInstance = Function.prototype[Symbol.hasInstance];',
    'const list = Array.from(values);',
    'const item = obj.eval;',
    'type T = { from: string; import: number };',
  ];
  for (const source of allowed) assert.deepEqual(violations('x.ts', source), [], source);
  assert.deepEqual(violations(ENV_MODULE, 'const e = globalThis.process?.env;'), []);
});

test('the tokenizer counts lines through comments, strings and templates', () => {
  const source = "/*\n\n*/ const a = 'x';\nconst b = `\n${c}\n`;\nconst d = /x/;";
  assert.deepEqual(violations('x.ts', source), ['x.ts:7 regex literal /x/']);
});
