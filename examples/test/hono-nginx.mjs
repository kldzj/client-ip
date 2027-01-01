import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { test } from 'node:test';
import { nodeImage, startExample } from './lib.mjs';

const client = `
    image: ${nodeImage('hono-nginx')}
    command: [sleep, "600"]
    init: true
    cap_drop: [ALL]
    mem_limit: 128m`;

const example = startExample('hono-nginx', {
  // The visitors get addresses from a documentation range, which counts as public.
  override: `
services:
  nginx:
    ports: !override ["127.0.0.1::8080"]
    networks:
      internet: {}
  visitor:${client}
    networks:
      internet:
        ipv4_address: 198.51.100.7
  other:${client}
    networks:
      internet:
        ipv4_address: 198.51.100.8
  neighbour:${client}
    networks: [web]
networks:
  internet:
    internal: true
    ipam:
      config:
        - subnet: 198.51.100.0/24
`,
});

const url = 'http://nginx:8080/';

test('a visitor is counted by address, whatever headers they send', async () => {
  const forged = [
    {},
    { 'x-forwarded-for': '203.0.113.66' },
    { 'x-real-ip': '203.0.113.67' },
    { 'x-real-ip': '203.0.113.68', 'x-forwarded-for': '203.0.113.68', forwarded: 'for=203.0.113.68' },
    { 'cf-ray': 'x', 'cf-connecting-ip': '203.0.113.69', 'cf-worker': 'example.com' },
  ];
  for (const [i, headers] of forged.entries()) {
    assert.deepEqual(await example.request('visitor', url, headers), {
      status: 200,
      body: `198.51.100.7 has used ${i + 1} of 10 requests\n`,
    });
  }
});

test('the limit holds for one visitor and leaves the others alone', async () => {
  const source = `
    const statuses = [];
    for (let i = 0; i < 12; i++) {
      const response = await fetch('${url}', { headers: { 'x-real-ip': '203.0.113.' + i } });
      statuses.push(response.status);
      if (response.status === 429 && !(Number(response.headers.get('retry-after')) > 0)) throw new Error('no Retry-After');
    }
    console.log(JSON.stringify(statuses));`;
  assert.equal((await example.run('visitor', source)).at(-1), 429);
  assert.equal((await example.request('other', url)).body, '198.51.100.8 has used 1 of 10 requests\n');
});

test('callers that bypass nginx share one bucket and cannot pick an address', async () => {
  for (const [i, address] of ['198.51.100.8', '203.0.113.66'].entries()) {
    const { body } = await example.request('neighbour', 'http://app:3000/', { 'x-real-ip': address });
    assert.equal(body, `unknown:peer-check-failed has used ${i + 1} of 10 requests\n`);
  }
});

test('the published port leads to nginx', async () => {
  const address = await example.published('nginx', 8080);
  assert.match(address, /^127\.0\.0\.1:/);
  const response = await fetch(`http://${address}/`, { headers: { 'x-forwarded-for': '203.0.113.66' } });
  assert.match(await response.text(), /^(10|198)\.[\d.]+ has used 1 of 10 requests\n$/);
});

// A second instance in the app's container, with a short window, room for two visitors and no nginx in front.
test('the counts start again after the window, and a full map makes new visitors share one', async () => {
  const source = `
    import { spawn } from 'node:child_process';
    import { readFileSync } from 'node:fs';
    import { setTimeout as sleep } from 'node:timers/promises';
    let code = readFileSync('server.ts', 'utf8');
    for (const [from, to] of [['60_000', '5_000'], ['100_000', '2'], ["'10.87.1.2'", "'127.0.0.1'"], ['port: 3000', 'port: 3001']]) {
      if (!code.includes(from)) throw new Error('server.ts no longer contains ' + from);
      code = code.replace(from, to);
    }
    const server = spawn('node', ['--input-type=module-typescript', '-e', code], { stdio: ['ignore', 'ignore', 'inherit'] });
    const ask = async (address) => {
      const response = await fetch('http://127.0.0.1:3001/', { headers: { 'x-real-ip': address } });
      return [response.status, (await response.text()).trim()];
    };
    while (!(await fetch('http://127.0.0.1:3001/health').catch(() => false))) await sleep(50);
    const answers = [];
    for (const last of [1, 2, 3, 4, 1]) answers.push((await ask('203.0.113.' + last))[1]);
    while ((await ask('203.0.113.1'))[0] !== 429);
    const deadline = Date.now() + 20_000;
    let again;
    do {
      await sleep(100);
      again = await ask('203.0.113.1');
    } while (again[0] === 429 && Date.now() < deadline);
    server.kill();
    console.log(JSON.stringify([...answers, again[1]]));`;
  assert.deepEqual(await example.run('app', source), [
    '203.0.113.1 has used 1 of 10 requests',
    '203.0.113.2 has used 1 of 10 requests',
    '203.0.113.3 has used 1 of 10 requests',
    '203.0.113.4 has used 2 of 10 requests',
    '203.0.113.1 has used 2 of 10 requests',
    '203.0.113.1 has used 1 of 10 requests',
  ]);
});

// Node.js strips the types without checking them.
test('server.ts type-checks', () => {
  for (const args of [['ci', '--ignore-scripts', '--no-audit', '--no-fund'], ['run', 'typecheck']]) {
    execFileSync('npm', args, { cwd: example.dir, stdio: ['ignore', 'ignore', 'inherit'] });
  }
});
