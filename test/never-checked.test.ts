import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import type { ClientIpWarning } from '../src/errors';
import { proxies, proxy } from '../src/hops/proxy';
import { forgetWarnings } from '../src/warnings';
import { edge, fakeSecret, platform, secretProxy } from './helpers/hops';

// 'never-checked': judged per instance and request shape, the first time an instance meets a shape on which no answer
// can be 'checked': no secret, no platform, no anchoring peer that reaches hop 1.

const fetchRequest = (headers: Record<string, string> = {}) => new Request('http://shop.example/', { headers });
const peer = (address: string) => ({ peer: { address } });

function collecting(chain: Parameters<typeof createClientIp>[0]['chain']) {
  forgetWarnings();
  const warnings: ClientIpWarning[] = [];
  const clientIp = createClientIp({ chain, onWarning: (warning) => void warnings.push(warning) });
  const neverChecked = () => warnings.filter((warning) => warning.code === 'never-checked').map((warning) => warning.message);
  return { clientIp, neverChecked };
}

const NGINX = { name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' } as const;

test('the warning and the boot log describe the chosen fallback, including a Unix peer', () => {
  for (const declaredBuckets of ['peer', 'address'] as const) {
    const warnings: ClientIpWarning[] = [];
    const chain = [proxy({ name: 'nginx', writes: 'x-real-ip' })];
    const clientIp = createClientIp({ chain, declaredBuckets, onWarning: (warning) => warnings.push(warning) });
    const request = fetchRequest({ 'x-real-ip': '198.51.100.7' });
    const address = declaredBuckets === 'address';
    const answer = clientIp.explain(request, { peer: { transport: 'unix' } });
    assert.equal(answer.bucket, address ? 'declared:198.51.100.7' : 'declared');
    assert.match(answer.trace, address ? /control the declared address can choose this key/ : /without a peer key share this limit/);
    const policy = address ? /'declared:<key>'.*can choose that key/ : /'peer:<key>'.*'declared' bucket without a peer key/;
    assert.match(warnings.find((event) => event.code === 'never-checked')!.message, policy);
    assert.match(clientIp.describe(), policy);
  }
});

test('a peer-anchored row without a peer (App Router) warns once, naming the shape, the reason and the fix', () => {
  const { clientIp, neverChecked } = collecting([proxy(NGINX)]);
  const forwarded = fetchRequest({ 'x-forwarded-for': '1.2.3.4, 198.51.100.7' });
  assert.equal(clientIp.explain(forwarded).kind, 'known');
  clientIp.bucket(forwarded);
  clientIp(fetchRequest({ 'x-forwarded-for': '203.0.113.9' }));
  assert.deepEqual(neverChecked(), [
    "chain [nginx] can never answer 'checked' on requests without a peer (Fetch requests, as in Next.js route handlers, Server Actions and middleware): hop 1 (nginx) is vouched for only by its peer at loopback, and these requests have no peer. Every visitor address there is 'declared', so clientIp() returns undefined and within() returns false. Declared visitors here share the 'declared' bucket. Give hop 1 (nginx) an origin secret, or read the address where the runtime hands over the peer.",
  ]);
  // with a peer, the same chain anchors: nothing more
  assert.equal(clientIp(fetchRequest({ 'x-forwarded-for': '198.51.100.7' }), peer('127.0.0.1')), '198.51.100.7');
  assert.equal(neverChecked().length, 1);
});

test('a lost peer is no shape: it never warns, and the shapes still warn later', () => {
  const { clientIp, neverChecked } = collecting([edge()]);
  assert.equal(clientIp.bucket(fetchRequest({ 'cf-connecting-ip': '198.51.100.7' }), { peer: null }), 'unknown:no-peer');
  assert.deepEqual(neverChecked(), []);
  clientIp.bucket(fetchRequest({ 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.7' }), peer('172.70.34.12'));
  clientIp.bucket(fetchRequest({ 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.7' }));
  const said = neverChecked();
  assert.equal(said.length, 2);
  assert.match(said[0]!, /^chain \[edge\] can never answer 'checked' on requests with a peer: hop 1 \(edge\) connects from Cloudflare \(list of [0-9-]+\), which every customer of that edge shares\./);
  assert.match(said[0]!, /Give hop 1 \(edge\) an origin secret\.$/);
  assert.match(said[1]!, /^chain \[edge\] can never answer 'checked' on requests without a peer/);
});

test('each instance warns for itself', () => {
  const first = collecting([proxy(NGINX)]);
  first.clientIp.bucket(fetchRequest({ 'x-forwarded-for': '198.51.100.7' }));
  const second = createClientIp({ chain: [proxy(NGINX)], onWarning: (warning) => void said.push(warning) });
  const said: ClientIpWarning[] = [];
  second.bucket(fetchRequest({ 'x-forwarded-for': '198.51.100.7' }));
  assert.equal(first.neverChecked().length, 1);
  assert.equal(said.filter((warning) => warning.code === 'never-checked').length, 1);
});

test('wide ranges, groups, an inner secret and a missing at never reach hop 1, even with a peer', () => {
  const cases = [
    { chain: [proxy({ name: 'lb', writes: 'x-forwarded-for', at: '10.0.0.0/16' })], why: "hop 1 (lb)'s at 10.0.0.0/16 is a range, and only single addresses, 'loopback' or 'unix' anchor" },
    { chain: [proxy({ name: 'lb', writes: 'x-forwarded-for', at: '192.0.2.10' }), proxies({ at: '10.42.0.0/16' })], why: 'hop 2 (proxies) is a group, any number of proxies inside 10.42.0.0/16, which proves nothing about who wrote what' },
    { chain: [edge(), secretProxy({ name: 'inner', writes: 'x-forwarded-for', at: '127.0.0.1', secret: fakeSecret('x-proxy-auth') })], why: 'hop 1 (edge) connects from Cloudflare' },
    { chain: [proxy({ name: 'nginx', writes: 'x-real-ip' })], why: "hop 1 (nginx) has no at, so its peer isn't checked" },
  ];
  for (const { chain, why } of cases) {
    const { clientIp, neverChecked } = collecting(chain);
    clientIp.bucket(fetchRequest({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10' }), peer('10.42.0.9'));
    const said = neverChecked();
    assert.equal(said.length, 1, why);
    assert.ok(said[0]!.includes(`on requests with a peer: ${why}`), said[0]);
  }
});

test('nothing to warn: a secret on hop 1, a platform, chain [] with a peer, and chain [] without one (no-peer says it)', () => {
  const chains = [
    [secretProxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback', secret: fakeSecret('x-proxy-auth') })],
    [edge({ secret: fakeSecret('x-origin-auth') })],
    [platform({ onPlatform: true })],
    [],
  ];
  for (const chain of chains) {
    const { clientIp, neverChecked } = collecting(chain);
    clientIp.bucket(fetchRequest({ 'x-forwarded-for': '198.51.100.7', 'x-client-ip': '198.51.100.7' }));
    clientIp.bucket(fetchRequest({ 'x-forwarded-for': '198.51.100.7', 'x-client-ip': '198.51.100.7' }), peer('127.0.0.1'));
    assert.deepEqual(neverChecked(), []);
  }
});

test("a hop with its own at in front of a group answers 'no-peer' without a peer, so only the peer shape warns", () => {
  const { clientIp, neverChecked } = collecting([proxy({ name: 'lb', writes: 'x-forwarded-for', at: '192.0.2.10' }), proxies({ at: '10.42.0.0/16' })]);
  assert.equal(clientIp.bucket(fetchRequest({ 'x-forwarded-for': '198.51.100.7' })), 'unknown:no-peer');
  assert.deepEqual(neverChecked(), []);
});
