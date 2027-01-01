import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { request as httpsRequest } from 'node:https';
import { connect } from 'node:net';
import { join } from 'node:path';
import { test } from 'node:test';
import { connect as connectTls } from 'node:tls';
import { edit, nodeImage, startExample } from './lib.mjs';

const VISITOR = '198.51.100.7'; // on ADMIN_IPS in .env.example
const FORGED = '203.0.113.66';
const EDGE = '173.245.48.1'; // in Cloudflare's ranges, and not specific to one customer
const GATEWAY = '10.87.3.1'; // where Traefik sees this machine

const secrets = { current: randomBytes(32).toString('hex'), next: randomBytes(32).toString('hex') };
const env = (enforce) => ({ CF_ORIGIN_SECRET: secrets.current, CF_ORIGIN_SECRET_NEXT: secrets.next, CF_ORIGIN_ENFORCE: enforce });

function writeEnv(dir, values) {
  const lines = Object.entries(values).map(([name, value]) => `${name}=${value}\n`);
  writeFileSync(join(dir, '.env'), readFileSync(join(dir, '.env.example'), 'utf8') + lines.join(''));
}

const example = startExample('nextjs-cloudflare-traefik', {
  override: `
services:
  traefik:
    ports: !override ["127.0.0.1::8443"]
  neighbour:
    image: ${nodeImage('nextjs-cloudflare-traefik')}
    command: [sleep, "1200"]
    init: true
    cap_drop: [ALL]
    mem_limit: 128m
networks:
  default:
    ipam:
      config:
        - subnet: 10.87.3.0/24
          gateway: ${GATEWAY}
`,
  prepare(dir) {
    writeEnv(dir, {});
    writeFileSync(join(dir, '.env.production'), 'PRIVATE_VALUE=1\n');
    // A PROXY header lets the tests connect from any address.
    edit(dir, 'traefik/traefik.yaml', '    forwardedHeaders:\n', `    proxyProtocol:\n      trustedIPs: ["${GATEWAY}/32"]\n    forwardedHeaders:\n`);
  },
});

/** What Cloudflare makes of a request: it replaces its own headers, appends the visitor and applies the Transform Rule. */
function cloudflare(headers = {}, secret = secrets.current) {
  const { 'x-forwarded-for': list, 'x-real-ip': _, ...rest } = headers;
  return {
    ...rest,
    'cf-connecting-ip': VISITOR,
    'cf-ray': '8f0000000000000-FRA',
    'x-forwarded-for': list ? `${list}, ${VISITOR}` : VISITOR,
    ...(secret === undefined ? {} : { 'x-origin-auth': secret }),
  };
}

let origin;
/** Requests `path` from Traefik, which sees the connection come from `from`. */
function send(path, headers, from = EDGE) {
  const [host, port] = origin.split(':');
  const socket = connect(Number(port), host);
  socket.write(`PROXY TCP4 ${from} ${GATEWAY} 40000 8443\r\n`);
  return new Promise((resolve, reject) => {
    const options = {
      path,
      headers: { host: 'localhost', ...headers },
      // Traefik's own certificate
      createConnection: () => connectTls({ socket, servername: 'localhost', rejectUnauthorized: false }),
    };
    httpsRequest(options, (response) => {
      let body = '';
      response.setEncoding('utf8').on('data', (data) => (body += data));
      response.on('end', () => {
        socket.destroy();
        resolve({ status: response.statusCode, body });
      });
    }).on('error', reject).end();
  });
}

/** The address the page shows, or the status if it isn't 200. */
async function shown(headers, from) {
  const { status, body } = await send('/', headers, from);
  return status === 200 ? /Your address is ([^<]+)</.exec(body)?.[1] : status;
}

async function restart(values) {
  writeEnv(example.dir, values);
  await example.compose('up', '-d', '--wait', '--wait-timeout', '120');
  origin = await example.published('traefik', 8443);
}

test('off: the app works, and another Cloudflare customer can pick the address', async () => {
  origin = await example.published('traefik', 8443);
  assert.match(origin, /^127\.0\.0\.1:/);
  assert.equal(await shown(cloudflare({}, undefined)), VISITOR);
  assert.equal(await shown({ 'cf-connecting-ip': FORGED }), FORGED);
  assert.equal(await shown({ 'cf-connecting-ip': FORGED }, '192.0.2.50'), 'unknown');
  assert.equal((await send('/api/admin', { 'cf-connecting-ip': VISITOR })).status, 403);
});

test('no .env file reaches the image', async () => {
  const source = "import { readdirSync } from 'node:fs'; console.log(JSON.stringify(readdirSync('/app', { recursive: true }).filter((path) => !path.includes('node_modules') && /(^|[/])[.]env/.test(path))));";
  assert.deepEqual(await example.run('app', source), []);
});

test('report-only: nobody is refused, and only the secret opens the address list', async () => {
  await restart(env('false'));
  assert.equal(await shown(cloudflare()), VISITOR);
  assert.equal(await shown({ 'cf-connecting-ip': FORGED }), FORGED);
  assert.equal(await shown({ 'cf-connecting-ip': FORGED }, '192.0.2.50'), 'unknown');
  assert.deepEqual(await send('/api/admin', cloudflare()), { status: 200, body: `Welcome, ${VISITOR}\n` });
  assert.equal((await send('/api/admin', { 'cf-connecting-ip': VISITOR })).status, 403);
  assert.match(await example.compose('logs', 'app'), /secret-rule-missing/);
});

test('enforced: requests through Cloudflare pass with either secret', async () => {
  await restart(env('true'));
  for (const secret of Object.values(secrets)) {
    assert.equal(await shown(cloudflare({}, secret)), VISITOR);
    assert.deepEqual(await send('/api/admin', cloudflare({}, secret)), { status: 200, body: `Welcome, ${VISITOR}\n` });
  }
});

test('enforced: headers a visitor forges through Cloudflare change nothing', async () => {
  const headers = { 'cf-connecting-ip': FORGED, 'x-forwarded-for': FORGED, 'x-real-ip': FORGED, 'x-origin-auth': 'guess' };
  assert.equal(await shown(cloudflare(headers)), VISITOR);
});

test('enforced: requests that skip Cloudflare are refused on every path but the health check', async () => {
  const wrong = { 'x-origin-auth': randomBytes(32).toString('hex') };
  for (const path of ['/', '/api/admin', '/nowhere', '/api/health/x', '/api/healthz', '/_next/image']) {
    for (const headers of [{}, { 'x-forwarded-for': FORGED }, { 'cf-connecting-ip': VISITOR }, { ...cloudflare(), ...wrong }]) {
      for (const from of [EDGE, '192.0.2.50']) assert.equal((await send(path, headers, from)).status, 403, path);
    }
  }
  const repeated = { ...cloudflare(), 'x-origin-auth': [secrets.current, secrets.current] };
  assert.equal((await send('/', repeated)).status, 403);
  assert.deepEqual(await send('/api/health', {}), { status: 200, body: 'ok\n' });
});

test('enforced: requests that skip Traefik are refused too', async () => {
  for (const headers of [{}, { 'x-forwarded-for': `${VISITOR}, 173.245.48.1`, 'cf-connecting-ip': VISITOR }]) {
    assert.equal((await example.request('neighbour', 'http://app:3000/api/admin', headers)).status, 403);
  }
});

test('Traefik keeps the entry Cloudflare appended, so two records that disagree give no address', async () => {
  assert.equal(await shown({ ...cloudflare(), 'x-forwarded-for': FORGED }), 'unknown');
});

test('a hostname Traefik does not know gets no answer from the app', async () => {
  assert.equal((await send('/api/health', { host: 'other.example' })).status, 404);
});

test('a broken configuration stops the app at startup', async () => {
  for (const values of [
    { CF_ORIGIN_SECRET: secrets.current },
    { CF_ORIGIN_ENFORCE: 'true' },
    { ...env('True') },
    { ADMIN_IPS: '10.0.0.1/8' },
  ]) {
    writeEnv(example.dir, values);
    await assert.rejects(example.compose('run', '--rm', '--no-deps', 'app'), { code: 1 }, JSON.stringify(Object.keys(values)));
  }
});

test('traefik.yaml lists the ranges the package ships', { skip: process.argv.includes('--published') }, () => {
  const source = "import { ipRanges } from '@kldzj/client-ip'; console.log(JSON.stringify(ipRanges('cloudflare').cidrs));";
  const shipped = JSON.parse(execFileSync('node', ['--input-type=module', '-e', source], { cwd: new URL('.', import.meta.url), encoding: 'utf8' }));
  const text = readFileSync(new URL('../nextjs-cloudflare-traefik/traefik/traefik.yaml', import.meta.url), 'utf8');
  assert.deepEqual([...text.matchAll(/^ +- "(.*)"$/gm)].map(([, range]) => range).sort(), shipped.sort());
});
