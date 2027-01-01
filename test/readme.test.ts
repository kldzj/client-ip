import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { test } from 'node:test';
import { compileFunction } from 'node:vm';
import { type ClientIp, type ClientIpOptions, cloudflare, createClientIp, originSecretFromEnv, proxy, traefik } from '../src/index';
import { simulate } from '../src/testing';

// test-types/readme.ts compiles every TypeScript block of the README (pnpm test:types). These tests check that it holds
// exactly those blocks, so that an edit to one of the two files can't leave the other behind.

const root = join(__dirname, '../..');

function read(file: string): string {
  return readFileSync(join(root, file), 'utf8').replace(/\r\n/g, '\n');
}

/** An import statement, which may span lines, with the line break after it. */
const IMPORT = /^import [^;]*;$\n?/gm;

/**
 * The README's TypeScript blocks, in order: each one's section, its import statements, and the rest without its
 * leading blank lines.
 */
function readmeBlocks(): { section: string; imports: string[]; code: string }[] {
  const readme = read('README.md');
  return [...readme.matchAll(/^```ts\n([\s\S]*?)^```$/gm)].map((match) => {
    const headings = [...readme.slice(0, match.index).matchAll(/^#+ (.*)$/gm)];
    const block = match[1]!.replace(/\n$/, '');
    const rest = block.replace(IMPORT, '').split('\n');
    while (rest[0] === '') rest.shift();
    return { section: headings.at(-1)?.[1] ?? '', imports: block.match(IMPORT) ?? [], code: rest.join('\n') };
  });
}

/** The blocks of test-types/readme.ts: the lines between `// #region README: …` and `// #endregion`, dedented. */
function compiledBlocks(): { section: string; code: string }[] {
  const pattern = /^( *)\/\/ #region README: (.*)\n([\s\S]*?)^ *\/\/ #endregion$/gm;
  return [...read('test-types/readme.ts').matchAll(pattern)].map(([, indent, section, block]) => ({
    section: section!,
    code: block!
      .replace(/\n$/, '')
      .split('\n')
      .map((line) => line.slice(indent!.length))
      .join('\n'),
  }));
}

/**
 * Each name a file's imports bring in, as `name from module`, with `default ` before a default import's and `type `
 * before a type-only import's, mapped to the identifier it binds. Imports of the reader's own files (`./…`) are left
 * out.
 */
function importedNames(source: string): Map<string, string> {
  const names = new Map<string, string>();
  for (const [statement, type = '', clause, module] of source.matchAll(/^import (type )?([^;]*?) from '([^']+)';$/gm)) {
    if (module!.startsWith('.')) continue;
    const parts = /^(?:([\w$]+)(?:,\s*)?)?(?:\{([^}]*)\})?$/.exec(clause!.trim());
    assert.ok(parts, `can't read ${statement}`);
    const [, name, list = ''] = parts;
    if (name !== undefined) names.set(`${type}default ${name} from ${module}`, name);
    for (const entry of list.replace(/\/\/.*$/gm, '').split(',').map((part) => part.trim())) {
      if (entry === '') continue;
      const [imported, local = imported] = entry.replace(/^type /, '').split(/\s+as\s+/) as [string, string?];
      names.set(`${type}${entry.replace(/\s+as\s+.*$/, '')} from ${module}`, local);
    }
  }
  return names;
}

/**
 * Whether `code`, without its line comments and its single- and double-quoted strings, uses `identifier` other than as
 * a property name: `ipRanges('cloudflare')` doesn't use `cloudflare`.
 */
function uses(code: string, identifier: string): boolean {
  const escaped = identifier.replace(/\$/g, '\\$');
  const bare = code.replace(/\/\/.*$/gm, '').replace(/'(?:[^'\\\n]|\\.)*'|"(?:[^"\\\n]|\\.)*"/g, "''");
  return new RegExp(`(?<![\\w$.])${escaped}(?![\\w$])`).test(bare);
}

/** GitHub's anchor for a heading: lower case, without punctuation other than `-` and `_`, spaces as `-`. */
function slug(heading: string): string {
  return heading
    .toLowerCase()
    .replace(/[^\p{L}\p{M}\p{N}\p{Pc} -]/gu, '')
    .replace(/ /g, '-');
}

/** The anchors of a Markdown file's headings, outside code blocks, with GitHub's suffix for repeated ones. */
function anchors(markdown: string): Set<string> {
  const seen = new Map<string, number>();
  const out = new Set<string>();
  for (const [, text] of markdown.replace(/^```[\s\S]*?^```$/gm, '').matchAll(/^#{1,6} (.*)$/gm)) {
    const base = slug(text!);
    const count = seen.get(base) ?? 0;
    seen.set(base, count + 1);
    out.add(count === 0 ? base : `${base}-${count}`);
  }
  return out;
}

test('test-types/readme.ts holds every TypeScript block of the README, in order, as the README has it', () => {
  const expected = readmeBlocks();
  const compiled = compiledBlocks();
  assert.ok(expected.length > 0, 'the README has no TypeScript block');
  for (const [i, { section, code }] of expected.entries()) {
    assert.equal(compiled[i]?.code, code, `block ${i + 1} of the README, under "${section}"`);
    assert.equal(compiled[i]?.section, section, `the region of block ${i + 1} names its section`);
  }
  assert.equal(compiled.length, expected.length, 'test-types/readme.ts has more blocks than the README');
});

test('the Quick start output matches the nginx configuration and Node.js socket', () => {
  const section = read('README.md').split('## Quick start\n')[1]?.split('\n## ')[0];
  assert.ok(section, 'missing Quick start');
  const examples = [...section.matchAll(/^```text\n([\s\S]*?)\n^```$/gm)].map(([, output]) => output);
  const clientIp = createClientIp({
    chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })],
  });
  const request = { headers: { 'x-real-ip': '198.51.100.7' }, socket: { remoteAddress: '127.0.0.1' } };
  const explanation = clientIp.explain(request);
  assert.deepEqual(examples, [
    clientIp.describe().split('\n').slice(0, 3).join('\n'),
    explanation.trace,
  ]);
  assert.equal(explanation.bucket, clientIp.bucket(request));
});

test('the opening table shows what the first entry, the last entry and clientIp() give for a forged header', () => {
  const opening = read('README.md').split('\n## ')[0]!;
  const table = [...opening.matchAll(/^\|(.*)\|$/gm)].map(([, row]) => row!.split('|').map((cell) => cell.trim()));
  // The Docker row for $proxy_add_x_forwarded_for.
  const clientIp = createClientIp({
    chain: [proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '172.18.0.2' })],
    onWarning: false,
  });
  const [visitor, forged] = ['198.51.100.7', '203.0.113.66'];
  assert.ok(opening.includes(`\`${visitor}\` sends \`X-Forwarded-For: ${forged}\``), 'the opening names both addresses');
  const row = (label: string, via?: 'app') => {
    const { request, peer } = simulate(clientIp, { visitor, server: 'socket', via, sends: [['x-forwarded-for', forged]] });
    const entries = request.headers.get('x-forwarded-for')!.split(',').map((entry) => entry.trim());
    return [label, ...[entries[0], entries.at(-1), clientIp(request, { peer })].map((value) => `\`${value}\``)];
  };
  assert.deepEqual(table, [
    ['Request', 'First entry', 'Last entry', '`clientIp(req)`'],
    ['---', '---', '---', '---'],
    row('Through nginx'),
    row('Straight to the app', 'app'),
  ]);
});

/** Run the README's direct and Fly HTTP setups with a warning collector. */
function setup(section: string): { clientIp: ClientIp; warnings: string[] } {
  const block = readmeBlocks().find((example) => example.section === section);
  assert.ok(block, `missing example under "${section}"`);
  const warnings: string[] = [];
  const create = (options: ClientIpOptions) => createClientIp({ ...options, onWarning: (warning) => warnings.push(warning.code) });
  const run = compileFunction(`${block.code}\nreturn clientIp;`, ['createClientIp', 'proxy']);
  return { clientIp: run(create, proxy), warnings };
}

test('the direct connection example needs the peer even when a forwarding header is present', () => {
  const { clientIp } = setup('Direct connections and loopback');
  const visitor = '198.51.100.7';
  const headers = { 'x-forwarded-for': '203.0.113.9' };
  const request = { headers, socket: { remoteAddress: visitor } };
  assert.equal(clientIp(request), visitor);
  const fetchRequest = new Request('https://example.com', { headers });
  assert.equal(clientIp(fetchRequest, { peer: { address: visitor } }), visitor);
  assert.equal(clientIp(fetchRequest, { peer: { transport: 'tcp', hostname: visitor } }), visitor);
  const result = clientIp.explain(fetchRequest);
  assert.equal(result.kind, 'unknown');
  assert.equal(result.reason, 'no-peer');
});

test('the Fly HTTP example declares the visitor and groups by peer when available', () => {
  const { clientIp, warnings } = setup('Fly.io');
  const visitor = '198.51.100.7';
  const headers = { 'fly-client-ip': visitor };
  const request = { headers, socket: { remoteAddress: '192.0.2.10' } };
  const result = clientIp.explain(request);
  assert.equal(result.kind, 'known');
  assert.equal(result.trust, 'declared');
  assert.equal(result.ip, visitor);
  assert.equal(result.bucket, 'peer:192.0.2.10');
  assert.equal(clientIp(request), undefined);
  assert.deepEqual(warnings, ['never-checked']);
  assert.equal(clientIp.bucket(new Headers(headers)), 'declared');
  const simulated = simulate(clientIp, { visitor, server: 'socket' });
  assert.equal(clientIp.bucket(simulated.request, simulated), 'peer:192.0.2.1');
});

test('the App Router example shows the forwarded suffix and the comparison under the Cloudflare hop', () => {
  const section = read('README.md').split('### App Router behind Cloudflare and Traefik\n')[1]?.split('\n## ')[0];
  assert.ok(section, 'missing App Router example');
  const example = section.match(/^```text\n([\s\S]*?)\n^```$/m)?.[1];
  const clientIp = createClientIp({
    chain: [
      cloudflare({ originSecret: { header: 'x-origin-auth', value: 'a'.repeat(32) } }),
      traefik(),
    ],
  });
  const visitor = '198.51.100.7';
  const { request } = simulate(clientIp, { visitor, server: 'next' });
  const result = clientIp.explain(request);
  assert.equal(clientIp(request), visitor);
  assert.equal(result.bucket, visitor);
  const suffix = request.headers.get('x-forwarded-for');
  assert.ok(suffix && section.includes(`\`${suffix}\``), 'missing forwarded suffix');
  const hop = result.trace.split('hop 1 cloudflare')[1]?.split('hop 2 traefik')[0];
  const agreement = hop?.split('\n').find((line) => line.includes('agrees ✓'));
  assert.ok(agreement, 'missing comparison under hop 1');
  assert.equal(example, agreement.trim());
});

const ROLLOUT = ['CF_ORIGIN_SECRET', 'CF_ORIGIN_SECRET_NEXT', 'CF_ORIGIN_ENFORCE'] as const;
const GOOD = 'q8Zr0dWm3Yk1Jx7Vb2Nc5Hs9Tf4Lp6Ge0Ua8Oi2Ey1R';
const MODES = { off: [], 'report-only': [GOOD, GOOD], enforced: [GOOD, GOOD, 'true'] } as const;

/** Runs `fn` with the instance of "Rolling out the secret" in each mode. */
async function inEachMode(fn: (clientIp: ClientIp, mode: keyof typeof MODES) => unknown): Promise<void> {
  const [instance] = readmeBlocks().filter(({ section }) => section === 'Rolling out the secret');
  const create = (options: ClientIpOptions) => createClientIp({ ...options, onWarning: false });
  const saved = ROLLOUT.map((name) => process.env[name]);
  const put = (values: readonly (string | undefined)[]): void => ROLLOUT.forEach((name, i) => {
    const value = values[i];
    if (value === undefined) delete process.env[name];
    else process.env[name] = value;
  });
  try {
    for (const mode of Object.keys(MODES) as (keyof typeof MODES)[]) {
      put(MODES[mode]);
      const clientIp = compileFunction(`${instance!.code.replace('export const', 'const')}\nreturn clientIp;`, ['createClientIp', 'cloudflare', 'originSecretFromEnv', 'traefik'])(create, cloudflare, originSecretFromEnv, traefik) as ClientIp;
      await fn(clientIp, mode);
    }
  } finally {
    put(saved);
  }
}

const CF = { 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.7, 173.245.48.1' };

test('the 403 examples refuse in a Fetch handler and on node:http once the secret is enforced, and only then', async () => {
  const [, fetchGuard, nodeGuard] = readmeBlocks().filter(({ section }) => section === 'Rolling out the secret');
  const onFetch = compileFunction(`${fetchGuard!.code}\nreturn new Response(visitor);`, ['clientIp', 'request']);
  const onNode = compileFunction(`${nodeGuard!.code}\nres.end(visitor);`, ['clientIp', 'req', 'res']);
  await inEachMode(async (clientIp, mode) => {
    const server = createServer((req, res) => onNode(clientIp, req, res));
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/`;
      for (const [sent, valid] of [[{}, false], [{ 'x-origin-auth': 'guess' }, false], [{ 'x-origin-auth': GOOD }, true]] as const) {
        const headers = { ...CF, ...sent };
        for (const response of [onFetch(clientIp, new Request(url, { headers })) as Response, await fetch(url, { headers })]) {
          const expected = mode === 'enforced' && !valid ? [403, 'Forbidden'] : [200, '198.51.100.7'];
          assert.deepEqual([response.status, await response.text()], expected, mode);
        }
      }
    } finally {
      server.closeAllConnections();
      await new Promise((resolve) => server.close(resolve));
    }
  });
});

test('the proxy.ts example refuses all but the exempt paths, and its matcher leaves out only what the text names', async () => {
  const block = readmeBlocks().find(({ code }) => code.startsWith('// proxy.ts'));
  assert.ok(block);
  const code = block.code.replace(/export /g, '').replace('request: Request', 'request');
  const [proxyFile, config] = compileFunction(`${code}\nreturn [(clientIpOfMode) => (clientIp = clientIpOfMode, proxy), config];`, ['clientIp'])() as [(clientIp: ClientIp) => (request: Request) => Response | undefined, { matcher: string[] }];
  await inEachMode((clientIp, mode) => {
    const run = proxyFile(clientIp);
    const status = (path: string, secret?: string) => run(new Request(`https://example.com${path}`, { headers: { ...CF, ...(secret === undefined ? {} : { 'x-origin-auth': secret }) } }))?.status;
    for (const path of ['/', '/api/health/', '/api/health2', '/API/health', '/api/cron/cleanup', '/api/upload']) {
      assert.equal(status(path), mode === 'enforced' ? 403 : undefined, path);
      assert.equal(status(path, GOOD), undefined);
    }
    for (const path of ['/api/health', '/api/health?x=1']) assert.equal(status(path), undefined);
  });
  const matches = (path: string) => config.matcher.some((pattern) => new RegExp(`^${pattern}$`).test(path));
  for (const path of ['/', '/account', '/_next/image', '/_next/staticky', '/api/upload', '/x/_next/static/a.js']) assert.ok(matches(path), path);
  assert.ok(!matches('/_next/static/a.js'));

  // the exception that the text offers for uploads
  const exceptions = /such as `(_next\/static\/\|[^`]+)`/.exec(read('README.md'))?.[1];
  assert.ok(exceptions);
  const streaming = new RegExp(`^/((?!${exceptions}).*)$`);
  for (const path of ['/', '/api/uploads', '/api/upload/x']) assert.ok(streaming.test(path), path);
  for (const path of ['/_next/static/a.js', '/api/upload']) assert.ok(!streaming.test(path), path);
});

test('the upload route refuses by itself', async () => {
  const block = readmeBlocks().find(({ code }) => code.startsWith('// app/api/upload/route.ts'));
  assert.ok(block);
  const code = block.code.replace(/^import .*$/gm, '').replace('export ', '').replace('request: Request', 'request');
  const post = compileFunction(`${code}\nreturn POST(request);`, ['clientIp', 'request', 'saveUpload']);
  await inEachMode(async (clientIp, mode) => {
    for (const [sent, valid] of [[{}, false], [{ 'x-origin-auth': GOOD }, true]] as const) {
      let saved = 0;
      const request = new Request('https://example.com/api/upload', { method: 'POST', headers: { ...CF, ...sent } });
      const response = (await post(clientIp, request, async () => void saved++)) as Response;
      assert.deepEqual([response.status, saved], mode === 'enforced' && !valid ? [403, 0] : [204, 1], mode);
    }
  });
});

test('the account and network example accepts only checked addresses in every mode of the rollout', async () => {
  const example = readmeBlocks().find(({ section }) => section === 'Combining account and network limits')!;
  const report = compileFunction(`return (async () => {\n${example.code}\nreturn new Response(null, { status: 204 });\n})();`,
    ['clientIp', 'request', 'getVerifiedSession', 'accountLimit', 'networkLimit']);
  await inEachMode(async (clientIp, mode) => {
    const counted: string[] = [];
    const limit = { allow: async (key: string) => counted.push(key) > 0 };
    const send = async (secret?: string): Promise<number> => {
      const request = new Request('https://example.com/', { headers: { ...CF, ...(secret === undefined ? {} : { 'x-origin-auth': secret }) } });
      return ((await report(clientIp, request, async () => ({ user: { id: 'u' } }), limit, limit)) as Response).status;
    };
    assert.deepEqual([await send(), await send('guess'), await send(GOOD)], [403, 403, mode === 'off' ? 403 : 204], mode);
    assert.deepEqual(counted, mode === 'off' ? [] : ['report:account:u', 'report:network:198.51.100.7']);
  });
});

test('the account and network limits in the README apply independently', async () => {
  const example = readmeBlocks().find(({ section }) => section === 'Combining account and network limits');
  assert.ok(example);
  // This block is also valid JavaScript. Run it verbatim with a single window for each limit.
  const report = compileFunction(`return (async () => {\n${example.code}\nreturn new Response(null, { status: 204 });\n})();`,
    ['clientIp', 'request', 'getVerifiedSession', 'accountLimit', 'networkLimit']);
  const clientIp = createClientIp({ chain: [cloudflare({ originSecret: { header: 'x-origin-auth', value: 'a'.repeat(32) } }), traefik()], onWarning: false });
  function limit(max: number) {
    const used = new Map<string, number>();
    return {
      used,
      async allow(key: string) {
        const n = (used.get(key) ?? 0) + 1;
        used.set(key, n);
        return n <= max;
      },
    };
  }
  const accounts = limit(10);
  const networks = limit(100);
  async function send(id: string | null, visitor: string, signed = true) {
    const { request } = simulate(clientIp, { visitor, server: 'next' });
    if (!signed) request.headers.delete('x-origin-auth');
    const session = async () => {
      request.headers.delete('x-origin-auth');
      return id === null ? null : { user: { id } };
    };
    const response: Response = await report(clientIp, request, session, accounts, networks);
    return response.status;
  }
  const ip = '198.51.100.7';
  assert.equal(await send(null, ip), 401);
  assert.equal(await send('first', ip, false), 403);
  assert.equal(await send('first', '10.0.0.1'), 403);
  assert.deepEqual([accounts.used.size, networks.used.size], [0, 0]);
  for (let i = 0; i < 10; i++) assert.equal(await send('first', ip), 204);
  assert.equal(await send('first', '203.0.113.9'), 429);
  assert.equal(accounts.used.get('report:account:first'), 11);
  assert.equal(networks.used.size, 1);
  for (let i = 0; i < 90; i++) assert.equal(await send('user-' + i, ip), 204);
  assert.equal(await send('new', ip), 429);
  assert.equal(networks.used.get('report:network:' + ip), 101);
  assert.equal(await send('new', '203.0.113.9'), 204);
});

test('the nginx opt-in example gives the documented bucket for a declared visitor', () => {
  const section = read('README.md').split('### Using declared addresses\n')[1]?.split('\n### ')[0];
  assert.ok(section, 'missing declared address example');
  const warnings: string[] = [];
  const clientIp = createClientIp({
    chain: [proxy({ name: 'nginx', writes: 'x-real-ip' })],
    declaredBuckets: 'address',
    onWarning: (warning) => warnings.push(warning.code),
  });
  const visitor = simulate(clientIp, { visitor: '198.51.100.7', server: 'socket' });
  const result = clientIp.explain(visitor.request, visitor);
  assert.deepEqual(warnings, ['never-checked']);
  assert.equal(result.kind, 'known');
  assert.equal(result.trust, 'declared');
  assert.equal(result.bucket, `declared:${result.key}`);
  assert.ok(section.includes(`\`${result.bucket}\``));
});

test('TypeScript blocks are fenced as ts, the fence the other tests read', () => {
  const fences = [...read('README.md').matchAll(/^```(.*)$/gm)].map(([, info]) => info!);
  for (const info of fences) {
    if (/^(ts|typescript|tsx|mts|cts)\b/i.test(info)) assert.equal(info, 'ts', `fence \`\`\`${info} as \`\`\`ts`);
  }
});

test("test-types/readme.ts imports everything the README's blocks import, from the same module", () => {
  const imported = importedNames(read('test-types/readme.ts'));
  for (const { imports } of readmeBlocks()) {
    for (const name of importedNames(imports.join('')).keys()) {
      assert.ok(imported.has(name), `test-types/readme.ts doesn't import ${name}`);
    }
  }
});

test('each README block imports exactly what its code uses', () => {
  const known = importedNames(read('test-types/readme.ts'));
  for (const { section, imports, code } of readmeBlocks()) {
    const own = importedNames(imports.join(''));
    for (const [name, identifier] of known) {
      // a function the block declares itself
      if (code.includes(`function ${identifier}(`)) continue;
      if (uses(code, identifier)) assert.ok(own.has(name), `the block under "${section}" uses ${identifier} without importing it`);
    }
    for (const [name, identifier] of own) assert.ok(uses(code, identifier), `the block under "${section}" imports ${name} but doesn't use it`);
  }
});

// The publish workflow takes the release notes from the first section.
function newestChanges(changelog: string): string {
  return changelog.split(/^(?=## )/m).find((part) => part.startsWith('## ')) ?? '';
}

test("the first CHANGELOG section is package.json's version, with a date only once released", () => {
  const { version } = JSON.parse(read('package.json')) as { version: string };
  const headings = read('CHANGELOG.md').split('\n').filter((line) => line.startsWith('## '));
  const [first = ''] = headings;
  const match = /^## (\S+)(?: — (\d{4}-\d{2}-\d{2}))?$/.exec(first);
  assert.ok(match, `"${first}" must be "## <version>" or "## <version> — YYYY-MM-DD"`);
  assert.equal(match[1], version, `the first CHANGELOG heading names ${match[1]}, package.json ${version}`);
  const date = match[2];
  if (date !== undefined) {
    assert.ok(new Date(`${date}T00:00:00Z`).toISOString().startsWith(date), `${date} isn't a date`);
  }
  assert.ok(!headings.some((line) => /^## unreleased\b/i.test(line)), 'CHANGELOG.md has an "## Unreleased" section');
});

test('every link to a section of the README, from the README or the newest CHANGELOG section, has its heading', () => {
  const readme = read('README.md');
  const known = anchors(readme);
  const newest = newestChanges(read('CHANGELOG.md'));
  const links = [
    ...[...readme.matchAll(/\]\(#([^)]+)\)/g)].map(([, anchor]) => ({ anchor: anchor!, from: 'README.md' })),
    ...[...newest.matchAll(/\]\(https:\/\/github\.com\/kldzj\/client-ip#([^)]+)\)/g)].map(([, anchor]) => ({
      anchor: anchor!,
      from: 'CHANGELOG.md',
    })),
  ];
  assert.ok(links.length > 0, 'no links to check');
  for (const { anchor, from } of links) assert.ok(known.has(anchor), `${from} links to #${anchor}, which the README lacks`);
});
