import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import { CLOUDFLARE_DATE } from '../src/data/cloudflare';
import type { ClientIpWarning } from '../src/errors';
import type { Explanation } from '../src/explain';
import { proxy } from '../src/hops/proxy';
import { forgetWarnings } from '../src/warnings';
import { edge, fakeSecret, SECRET, secretProxy } from './helpers/hops';

// The edge guard: a chain without a Cloudflare hop answers 'edge-address' to a request that carries Cloudflare's
// signs, or whose answer is a Cloudflare address, and says which of the three cases it was.

const request = (headers: Record<string, string> = {}) => new Request('http://shop.example/', { headers });
const peer = (address: string) => ({ peer: { address } });

/** An instance of `chain` that collects its warnings; each test starts with no shared warning state. */
function collecting(chain: Parameters<typeof createClientIp>[0]['chain']) {
  forgetWarnings();
  const warnings: ClientIpWarning[] = [];
  const clientIp = createClientIp({ chain, onWarning: (warning) => void warnings.push(warning) });
  return { clientIp, warnings };
}

function unknown(explained: Explanation): Extract<Explanation, { kind: 'unknown' }> {
  assert.equal(explained.kind, 'unknown', explained.summary);
  return explained as Extract<Explanation, { kind: 'unknown' }>;
}

test("Cloudflare's headers on a chain without a Cloudflare hop: 'edge-address', and an hourly warning that suggests cloudflare()", () => {
  const { clientIp, warnings } = collecting([]);
  const signed = request({ 'cf-ray': '8f1c2a3b4d5e6f70-FRA', 'cf-connecting-ip': '203.0.113.66' });
  const explained = unknown(clientIp.explain(signed, peer('198.51.100.7')));
  assert.equal(explained.reason, 'edge-address');
  assert.equal(explained.message, 'the request carries cf-connecting-ip and cf-ray, which Cloudflare sets, and chain [] has no Cloudflare hop');
  assert.equal(
    explained.hint,
    'If Cloudflare is in front, start the chain with cloudflare(), or with cloudflareTunnel() where cloudflared forwards to the app. Those hops read these headers, checked by an origin secret.',
  );
  assert.equal(clientIp.bucket(signed, peer('198.51.100.7')), 'unknown:edge-address');
  assert.equal(clientIp(signed, peer('198.51.100.7')), undefined);
  assert.deepEqual(
    warnings.map((warning) => ({ ...warning })),
    [
      {
        code: 'edge-address',
        count: 1,
        message:
          "chain [] has no Cloudflare hop, but a request carried cf-connecting-ip and cf-ray without cf-worker, answered 'unknown:edge-address'. If Cloudflare is in front, start the chain with cloudflare(), or with cloudflareTunnel() where cloudflared forwards to the app.",
      },
    ],
  );
});

test('the headers warning repeats hourly, not per request; one header is enough, even empty', () => {
  const { clientIp, warnings } = collecting([proxy({ name: 'front', writes: 'x-forwarded-for', at: '172.18.0.2' })]);
  for (const headers of [{ 'cf-ray': '' }, { 'cf-connecting-ip': '1.2.3.4' }, { 'cf-ray': 'x', 'cf-connecting-ip': 'garbage' }] as Record<string, string>[]) {
    const explained = unknown(clientIp.explain(request({ ...headers, 'x-forwarded-for': '198.51.100.7' }), peer('172.18.0.2')));
    assert.equal(explained.reason, 'edge-address');
  }
  assert.equal(warnings.length, 1);
  assert.match(warnings[0]!.message, /^chain \[front\] has no Cloudflare hop, but a request carried cf-ray without cf-worker/);
});

test('on chain [], a loopback or private peer with Cloudflare\'s headers is likely cloudflared: the tunnel is suggested with its at', () => {
  for (const [address, at] of [
    ['127.0.0.1', "'loopback'"],
    ['10.0.0.5', "'10.0.0.5'"],
  ]) {
    const { clientIp, warnings } = collecting([]);
    assert.equal(clientIp.bucket(request({ 'cf-connecting-ip': '198.51.100.7' }), peer(address!)), 'unknown:edge-address');
    assert.equal(warnings.length, 1, address);
    assert.ok(warnings[0]!.message.endsWith(`start the chain with cloudflare(), or with cloudflareTunnel({ at: ${at}, originSecret }) where cloudflared forwards to the app.`), warnings[0]!.message);
  }
});

test('cf-worker: a Worker is calling, said once per zone, naming it, and never suggesting cloudflare()', () => {
  const { clientIp, warnings } = collecting([]);
  const fromWorker = (zone: string) => request({ 'cf-worker': zone, 'cf-ray': '8f1c2a3b4d5e6f70-FRA', 'cf-connecting-ip': '2a06:98c0:3600::103' });
  const explained = unknown(clientIp.explain(fromWorker('other-zone.example'), peer('2a06:98c0:3600::103')));
  assert.equal(explained.reason, 'edge-address');
  assert.equal(explained.message, `the request carries cf-worker 'other-zone.example': a Cloudflare Worker is calling, and chain [] has no Cloudflare hop`);
  assert.equal(
    explained.hint,
    'Workers are legitimate clients; this is not a misconfiguration. Cloudflare sets cf-worker on every Worker subrequest, but a client can send it straight to the app, so it names no one for sure.',
  );
  clientIp.bucket(fromWorker('Other-Zone.example'), peer('2a06:98c0:3600::103'));
  clientIp.bucket(fromWorker('my-account.workers.dev'), peer('2a06:98c0:3600::103'));
  assert.deepEqual(
    warnings.map((warning) => ({ ...warning })),
    ['other-zone.example', 'my-account.workers.dev'].map((zone) => ({
      code: 'edge-address',
      cfWorker: zone,
      count: 1,
      message: `a Worker on ${zone} is calling this app (chain [] has no Cloudflare hop), answered 'unknown:edge-address'. Workers are legitimate clients; this is not a misconfiguration. CF-Worker names the Worker's zone, or '<name>.workers.dev', though a client can send it too. Said once for this zone.`,
    })),
  );
  for (const warning of warnings) assert.equal(warning.message.includes('cloudflare()'), false);
});

test('a hostile cf-worker value is quoted in explain() and escaped and cut in the warning', () => {
  const { clientIp, warnings } = collecting([]);
  const zone = `evil.example\u001b[31m${'x'.repeat(100)}`;
  const explained = unknown(clientIp.explain({ headers: { 'cf-worker': zone } }, peer('198.51.100.7')));
  assert.equal(explained.reason, 'edge-address');
  assert.equal(explained.message.includes('\u001b'), false);
  assert.ok(explained.message.length < 220, explained.message);
  assert.equal(warnings.length, 1);
  assert.equal(warnings[0]!.cfWorker!.includes('\u001b'), false);
  assert.ok(warnings[0]!.cfWorker!.endsWith('…'), warnings[0]!.cfWorker);
});

test("an answer in Cloudflare's ranges without its headers: 'edge-address', said once, with the address in full", () => {
  const { clientIp, warnings } = collecting([]);
  for (const address of ['104.16.0.1', '2a06:98c0:3600::103', '172.70.34.12']) {
    const explained = unknown(clientIp.explain(request(), peer(address)));
    assert.equal(explained.reason, 'edge-address', address);
    assert.equal(explained.message, `the answer ${address} is in Cloudflare (list of ${CLOUDFLARE_DATE}), which every Cloudflare customer shares, and chain [] has no Cloudflare hop`);
  }
  assert.deepEqual(
    warnings.map((warning) => ({ ...warning })),
    [
      {
        code: 'edge-address',
        count: 1,
        message: `chain [] has no Cloudflare hop, and answered 104.16.0.1, an address in Cloudflare (list of ${CLOUDFLARE_DATE}), on a request without Cloudflare's headers: 'unknown:edge-address'. Another Cloudflare service connected; only if Cloudflare proxies this app, start the chain with cloudflare(). Said once.`,
      },
    ],
  );
});

test("the answer's range is checked wherever it was read, and an address outside the shipped list passes", () => {
  const { clientIp } = collecting([proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })]);
  assert.equal(clientIp.bucket(request({ 'x-real-ip': '172.70.34.12' }), peer('127.0.0.1')), 'unknown:edge-address');
  assert.equal(clientIp(request({ 'x-real-ip': '198.51.100.7' }), peer('127.0.0.1')), '198.51.100.7');
  // a forger loses only their own request
  assert.equal(clientIp.bucket(request({ 'x-real-ip': '198.51.100.7', 'cf-ray': 'x' }), peer('127.0.0.1')), 'unknown:edge-address');
  assert.equal(clientIp(request({ 'x-real-ip': '203.0.113.66' }), peer('127.0.0.1')), '203.0.113.66');
});

test('precedence: step 1 outranks the signs, the signs outrank secret-failed, a failing record outranks the address', () => {
  const { clientIp } = collecting([]);
  assert.equal(clientIp.bucket(request({ 'cf-ray': 'x' }), { peer: null }), 'unknown:no-peer');
  const guarded = collecting([secretProxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback', secret: fakeSecret('x-proxy-auth') })]).clientIp;
  assert.equal(guarded.bucket(request({ 'x-real-ip': '198.51.100.7', 'cf-ray': 'x' }), peer('127.0.0.1')), 'unknown:edge-address');
  assert.equal(guarded.bucket(request({ 'x-real-ip': '198.51.100.7' }), peer('127.0.0.1')), 'unknown:secret-failed');
  assert.equal(guarded.bucket(request({ 'x-real-ip': '104.16.0.1' }), peer('127.0.0.1')), 'unknown:secret-failed');
  assert.equal(guarded.bucket(request({ 'x-real-ip': '104.16.0.1', 'x-proxy-auth': SECRET }), peer('127.0.0.1')), 'unknown:edge-address');
  assert.equal(guarded.bucket(request({ 'x-real-ip': '104.16.0.1', 'x-proxy-auth': SECRET }), peer('10.0.0.1')), 'unknown:peer-check-failed');
});

test('a chain with a Cloudflare hop has no guard', () => {
  const { clientIp, warnings } = collecting([edge({ secret: fakeSecret('x-origin-auth') })]);
  const passed = request({ 'cf-connecting-ip': '198.51.100.7', 'x-forwarded-for': '198.51.100.7', 'cf-ray': 'x', 'cf-worker': 'zone.example', 'x-origin-auth': SECRET });
  assert.equal(clientIp(passed, peer('172.70.34.12')), '198.51.100.7');
  assert.deepEqual(warnings, []);
});
