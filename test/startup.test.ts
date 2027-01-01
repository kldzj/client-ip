import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createClientIp } from '../src/client-ip';
import { ClientIpConfigError } from '../src/errors';
import { proxies, proxy } from '../src/hops/proxy';
import { rangesFromEnv } from '../src/ranges';
import { edge, fakeSecret, hop, platform } from './helpers/hops';

// createClientIp()'s checks: every problem collected into one ClientIpConfigError, the options checked too.

type Issues = readonly { readonly where: string; readonly message: string }[];

/** The issues createClientIp() throws for `options`. */
function issues(options: unknown): Issues {
  try {
    createClientIp(options as never);
  } catch (error) {
    assert.ok(error instanceof ClientIpConfigError, String(error));
    return error.issues;
  }
  assert.fail('createClientIp() accepted it');
}

/** The one issue at `where`, whose message must match `pattern`. */
function issue(found: Issues, where: string, pattern: RegExp): void {
  const at = found.filter((item) => item.where === where);
  assert.ok(at.some((item) => pattern.test(item.message)), `no issue at ${where} matching ${pattern}; got ${JSON.stringify(found, null, 1)}`);
}

const xff = (name: string, at?: unknown) => proxy({ name, writes: 'x-forwarded-for', ...(at === undefined ? {} : { at: at as never }) });

test('the options: an object, known keys, ipv6Prefix 1-128, privateVisitors a boolean, onWarning a function or false', () => {
  assert.deepEqual(issues(undefined), [{ where: 'options', message: 'must be an object with a chain, such as { chain: [] }, not undefined.' }]);
  const found = issues({ chain: 'traefik', ipv6prefix: 56, ipv6Prefix: 0, privateVisitors: 'yes', onWarning: 'log' });
  issue(found, "'ipv6prefix'", /Did you mean ipv6Prefix\?/);
  issue(found, 'ipv6Prefix', /whole number from 1 to 128, not 0/);
  issue(found, 'privateVisitors', /true or false/);
  issue(found, 'onWarning', /function, false/);
  issue(found, 'chain', /must be an array of hops/);
  for (const prefix of [129, 1.5, '64']) issue(issues({ chain: [], ipv6Prefix: prefix }), 'ipv6Prefix', /whole number/);
  assert.doesNotThrow(() => createClientIp({ chain: [], ipv6Prefix: 1, privateVisitors: true, onWarning: () => undefined }));
  assert.doesNotThrow(() => createClientIp({ chain: [], ipv6Prefix: 128, onWarning: false }));
});

test('option messages end in one punctuation mark and name each type with its article', () => {
  assert.deepEqual(issues({ chain: [], declaredBucket: 'peer' }), [{ where: "'declaredBucket'", message: "isn't an option. Did you mean declaredBuckets?" }]);
  assert.deepEqual(issues({ chain: [], buckets: 'peer' }), [
    { where: "'buckets'", message: "isn't an option: createClientIp() takes chain, ipv6Prefix, declaredBuckets, untilEnforced, privateVisitors, onWarning." },
  ]);
  for (const [value, shown] of [
    [{}, 'an object'], [() => 'peer', 'a function'], [1n, 'a bigint'], [Symbol('peer'), 'a symbol'], [['peer'], 'an array'],
  ] as const) {
    assert.deepEqual(issues({ chain: [], declaredBuckets: value }), [{ where: 'declaredBuckets', message: `must be 'peer' or 'address', received ${shown}.` }]);
  }
  assert.deepEqual(issues({ chain: [], ipv6Prefix: {} }), [{ where: 'ipv6Prefix', message: 'must be a whole number from 1 to 128, not an object.' }]);
  assert.deepEqual(issues({ chain: [{}] }), [{ where: 'hop 1 (?)', message: "is an object, not a hop: use a hop name such as 'traefik', or a hop function such as proxy()." }]);
  assert.deepEqual(issues({ chain: [proxy({ name: 'nginx', writes: {} as never })] }), [{ where: 'hop 1 (nginx)', message: 'writes must be a header name, not an object.' }]);
});

test('every problem is collected into one error, hop by hop, in chain order', () => {
  const secret = fakeSecret('x-real-ip', { problems: ["originSecret.header 'x-real-ip' is one a Transform Rule can't set: use 'x-origin-auth'."] });
  let error: unknown;
  try {
    createClientIp({ chain: [xff('lb', '10.0.0.1'), edge({ secret }), 'nginx', 'traefic'] as never });
  } catch (caught) {
    error = caught;
  }
  assert.ok(error instanceof ClientIpConfigError);
  assert.deepEqual(
    error.issues.map((item) => item.where),
    ['hop 2 (edge)', 'hop 2 (edge)', "hop 3 ('nginx')", "hop 4 ('traefic')"],
  );
  issue(error.issues, 'hop 2 (edge)', /^must be hop 1: the chain runs from the internet inward, and edge is outermost/);
  issue(error.issues, 'hop 2 (edge)', /Transform Rule can't set/);
  issue(error.issues, "hop 3 ('nginx')", /isn't a named hop: what nginx writes depends on one config line\. Copy it: proxy\(\{ name: 'nginx', writes: 'x-real-ip' \}\)/);
  issue(error.issues, "hop 4 ('traefic')", /^is not a hop\. Did you mean 'traefik'\?$/);
  assert.match(error.message, /^4 problems in the chain:\n {2}hop 2 \(edge\) {7}must be hop 1/);
});

test('order: groups innermost, platforms alone, named copies told apart by range, at most 16 hops', () => {
  issue(issues({ chain: [proxies({ at: '10.42.0.0/16' }), xff('edge', '192.0.2.1')] }), 'hop 1 (proxies)', /must be the innermost hop/);
  issue(issues({ chain: [xff('edge', '192.0.2.1'), proxies({ at: '10.42.0.0/16' }), proxies({ at: '10.43.0.0/16' })] }), 'hop 2 (proxies)', /followed by another group.*merge them/);
  issue(issues({ chain: [platform({ onPlatform: true }), xff('nginx', 'loopback')] }), 'hop 1 (platform)', /is the whole chain: use \['platform'\] alone/);
  issue(issues({ chain: [xff('nginx', '10.0.0.1'), xff('nginx', '10.0.0.1')] }), 'hop 2 (nginx)', /appears twice with the same range as hop 1 \(nginx\)/);
  issue(issues({ chain: [xff('nginx', 'unchecked'), xff('nginx', 'unchecked')] }), 'hop 2 (nginx)', /appears twice/);
  // copies with different ranges, or one covered by the group, are told apart
  assert.doesNotThrow(() => createClientIp({ chain: [xff('nginx', '192.0.2.1'), xff('nginx', '127.0.0.1')] }));
  assert.doesNotThrow(() => createClientIp({ chain: [xff('ingress', '192.0.2.5'), xff('ingress'), proxies({ at: '10.42.0.0/16' })] }));
  const many = Array.from({ length: 17 }, (_, i) => xff(`hop${i}`, `10.0.0.${i + 1}`));
  issue(issues({ chain: many }), 'chain', /17 hops; at most 16/);
});

test('names: did-you-mean, and what proxy() may write', () => {
  issue(issues({ chain: ['haproxy'] }), "hop 1 ('haproxy')", /option forwardfor/);
  issue(issues({ chain: ['Traefik'] }), "hop 1 ('Traefik')", /Did you mean 'traefik'\?/);
  issue(issues({ chain: ['squid'] }), "hop 1 ('squid')", /is not a hop: use one of 'cloudflare'/);
  issue(issues({ chain: [42] }), 'hop 1 (?)', /is 42, not a hop/);
  issue(issues({ chain: [proxy({ name: 'traefik', writes: 'x-forwarded-for', at: '10.0.0.1' })] }), 'hop 1 (traefik)', /named hop's: use 'traefik', or traefik\(\{ at, originSecret \}\)/);
  issue(issues({ chain: [xff('edge', '192.0.2.1'), proxies({ name: 'vercel', at: '10.0.0.0/8' })] }), 'hop 2 (vercel)', /named hop's/);
  issue(issues({ chain: [proxy({ name: 'cdn', writes: 'CF-Connecting-IP', at: '10.0.0.1' })] }), 'hop 1 (cdn)', /'cf-connecting-ip' is a Cloudflare header.*Use cloudflare\(\)/);
  issue(issues({ chain: [proxy({ name: 'nginx', writes: ['x-forwarded-for', 'x-real-ip'] as never, at: '10.0.0.1' })] }), 'hop 1 (nginx)', /\[single, list\]/);
  issue(issues({ chain: [proxy({ name: 'nginx', writes: ['x-real-ip', 'x-real-ip'] as never, at: '10.0.0.1' })] }), 'hop 1 (nginx)', /\[single, list\]/);
  issue(issues({ chain: [proxy({ name: 'nginx', writes: 'x real ip', at: '10.0.0.1' })] }), 'hop 1 (nginx)', /must be a header name/);
  issue(issues({ chain: [proxy({ name: 'nginx', at: '10.0.0.1' } as never)] }), 'hop 1 (nginx)', /needs writes/);
  issue(issues({ chain: [proxy({ name: '', writes: 'x-real-ip', at: '10.0.0.1' })] }), 'hop 1 (proxy)', /name must be a short label/);
  issue(issues({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: '10.0.0.1', trust: true } as never)] }), 'hop 1 (nginx)', /has no option 'trust'/);
  // writes names are lower-cased before they are classified
  assert.doesNotThrow(() => createClientIp({ chain: [proxy({ name: 'nginx', writes: 'X-Forwarded-For', at: '10.0.0.1' })] }));
});

test("names: 'fly' points to the HTTP handler's declared answer and distinguishes TCP", () => {
  const found = issues({ chain: ['fly'] });
  issue(found, "hop 1 ('fly')", /isn't a named hop.*HTTP handler.*proxy\(\{ name: 'Fly Proxy', writes: 'fly-client-ip' \}\).*'declared'/);
  issue(found, "hop 1 ('fly')", /Plain TCP adds no Fly-Client-IP/);
  issue(found, "hop 1 ('fly')", /HTTP over TCP.*PROXY protocol only from Fly Proxy.*decoded source is the visitor.*chain: \[\].*proxyProtocolPeer\(\) as peer/);
});

test('the named hops resolve through their functions, and a problem there is an issue of the chain', () => {
  // each name is its function called without options
  assert.doesNotThrow(() => createClientIp({ chain: ['cloudflare', 'traefik'] }));
  // what is wrong with a named hop where it stands is an issue under its name, never a crash
  issue(issues({ chain: ['traefik', 'cloudflare'] }), 'hop 2 (cloudflare)', /must be hop 1/);
});

test('ranges: a hop recorded in a header needs a range or unchecked; unix only innermost and alone; no /0, no empty, no EnvRanges', () => {
  issue(issues({ chain: [xff('cdn'), xff('nginx', '127.0.0.1')] }), 'hop 1 (cdn)', /recorded in x-forwarded-for by hop 2 \(nginx\), so it needs a range/);
  issue(issues({ chain: [xff('cdn', 'unix'), xff('nginx', '127.0.0.1')] }), 'hop 1 (cdn)', /'unix' is only for the innermost hop/);
  issue(issues({ chain: [xff('nginx', 'unix, 127.0.0.1')] }), 'hop 1 (nginx)', /'unix' stands alone/);
  issue(issues({ chain: [xff('nginx', ['unix'])] }), 'hop 1 (nginx)', /'unix' stands alone/);
  issue(issues({ chain: [xff('nginx', '0.0.0.0/0')] }), 'hop 1 (nginx)', /every address/);
  issue(issues({ chain: [xff('nginx', '::/0')] }), 'hop 1 (nginx)', /every address/);
  issue(issues({ chain: [xff('nginx', [])] }), 'hop 1 (nginx)', /is empty/);
  issue(issues({ chain: [xff('nginx', rangesFromEnv('KLDZJ_STARTUP_UNUSED'))] }), 'hop 1 (nginx)', /rangesFromEnv\(\)/);
  issue(issues({ chain: [xff('nginx', '10.0.0.1/8')] }), 'hop 1 (nginx)', /host bits set/);
  // the innermost hop may omit at, and 'unchecked' is accepted anywhere
  assert.doesNotThrow(() => createClientIp({ chain: [xff('cdn', 'unchecked'), xff('nginx')] }));
});

test('groups: a group needs a hop outside it with a real range of its own, recorded in x-forwarded-for', () => {
  const sample = issues({
    chain: [xff('edge', 'unchecked'), hop({ name: 'traefik', named: 'traefik', writes: { list: 'x-forwarded-for' }, at: '10.0.5.0/24' }), proxies({ at: '10.0.0.0/8, 104.16.0.0/13' })],
  });
  assert.deepEqual(
    sample.map((item) => item.where),
    ['hop 1 (edge)', 'hop 2 (traefik)', 'hop 3 (proxies)'],
  );
  issue(sample, 'hop 1 (edge)', /is the hop just outside the group \(hop 3 \(proxies\)\), so it needs its own address in at.*'unchecked' can't be used here/);
  issue(sample, 'hop 2 (traefik)', /at '10\.0\.5\.0\/24' lies inside the group's 10\.0\.0\.0\/8, 104\.16\.0\.0\/13, which already covers it\. Remove the at\./);
  issue(sample, 'hop 3 (proxies)', /overlaps Cloudflare's ranges, which every Cloudflare customer shares\. If Cloudflare is in front, start the chain with cloudflare\(\)\./);

  issue(issues({ chain: [proxies({ at: '10.42.0.0/16' })] }), 'hop 1 (proxies)', /can't be the outermost hop/);
  issue(issues({ chain: [xff('ingress'), proxies({ at: '10.42.0.0/16' })] }), 'hop 1 (ingress)', /a hop outside both must stand in front of it/);
  issue(issues({ chain: [xff('edge', '192.0.2.1'), proxy({ name: 'ingress', writes: 'x-real-ip' }), proxies({ at: '10.42.0.0/16' })] }), 'hop 2 (ingress)', /record must be in x-forwarded-for/);
  issue(issues({ chain: [xff('edge', '10.42.0.0/24'), proxies({ at: '10.42.0.0/16' })] }), 'hop 1 (edge)', /lies inside the group's/);
  issue(issues({ chain: [xff('edge', '10.0.0.0/8'), proxies({ at: '10.42.0.0/16' })] }), 'hop 1 (edge)', /overlaps the group's/);
  issue(issues({ chain: [xff('edge', '192.0.2.1'), xff('lb', 'unchecked'), proxies({ at: '10.42.0.0/16' })] }), 'hop 2 (lb)', /'unchecked' can't be used here/);
  issue(issues({ chain: [xff('edge', '192.0.2.1'), proxies({ at: 'unchecked' as never })] }), 'hop 2 (proxies)', /can't be a group's/);
  issue(issues({ chain: [xff('edge', '192.0.2.1'), proxies({} as never)] }), 'hop 2 (proxies)', /needs at/);
  assert.doesNotThrow(() => createClientIp({ chain: [xff('edge', '192.0.2.0/24'), xff('ingress'), proxies({ at: '10.42.0.0/16' })] }));
  assert.doesNotThrow(() => createClientIp({ chain: [edge(), proxies({ at: '10.42.0.0/16' })] }));
});

test("shared edges: no hop but the edge's own may overlap Cloudflare's ranges, the edge's added ranges and the Worker address included", () => {
  issue(issues({ chain: [xff('cdn', '104.16.0.0/13')] }), 'hop 1 (cdn)', /overlaps Cloudflare's ranges/);
  issue(issues({ chain: [xff('cdn', '104.16.5.5')] }), 'hop 1 (cdn)', /overlaps Cloudflare's ranges/);
  issue(issues({ chain: [xff('cdn', '2a06:98c0:3600::103')] }), 'hop 1 (cdn)', /overlaps Cloudflare's ranges/);
  issue(issues({ chain: [xff('cdn', '104.0.0.0/8')] }), 'hop 1 (cdn)', /overlaps Cloudflare's ranges/);
  issue(issues({ chain: [edge({ ranges: '192.0.2.0/24' }), xff('ingress', '192.0.2.77')] }), 'hop 2 (ingress)', /overlaps Cloudflare's ranges/);
  assert.doesNotThrow(() => createClientIp({ chain: [edge({ ranges: '192.0.2.0/24' }), xff('ingress', '10.0.0.1')] }));
});

test('single headers: no inner hop writes the single-address header an outer one writes', () => {
  const chain = [proxy({ name: 'cdn', writes: 'x-real-ip', at: '192.0.2.1' }), proxy({ name: 'nginx', writes: 'x-real-ip', at: '127.0.0.1' })];
  issue(issues({ chain }), 'hop 2 (nginx)', /writes x-real-ip, which hop 1 \(cdn\) writes too/);
  // a pair writes its single header too
  issue(issues({ chain: [chain[0], proxy({ name: 'nginx', writes: ['x-real-ip', 'x-forwarded-for'], at: '127.0.0.1' })] }), 'hop 2 (nginx)', /writes x-real-ip/);
});

test("secret headers: each secret's problems(), given what the chain reads; and two hops can't set one secret header", () => {
  let given: { reads: ReadonlySet<string>; cloudflare: boolean } | undefined;
  const secret = { ...fakeSecret('x-origin-auth'), problems: (context: { reads: ReadonlySet<string>; cloudflare: boolean }) => ((given = context), ['is wrong.']) };
  issue(issues({ chain: [edge({ secret }), xff('ingress')] }), 'hop 1 (edge)', /^is wrong\.$/);
  assert.equal(given?.cloudflare, true);
  // its writes, reads, witnesses and notRead header (x-real-ip)
  assert.deepEqual([...given!.reads].sort(), ['cf-connecting-ip', 'cf-connecting-ipv6', 'cf-ray', 'x-forwarded-for', 'x-real-ip']);
  const one = fakeSecret('x-proxy-auth');
  issue(
    issues({ chain: [hop({ name: 'cdn', writes: { list: 'x-forwarded-for' }, at: '192.0.2.1', secret: one }), hop({ name: 'nginx', writes: { list: 'x-forwarded-for' }, at: '127.0.0.1', secret: one })] }),
    'hop 2 (nginx)',
    /sets the origin secret header x-proxy-auth, which hop 1 \(cdn\) sets too/,
  );
});

test("a hop's startup hook adds what only it knows, with the whole chain in view", () => {
  const dev = hop({ name: 'dev', kind: 'platform', position: 'alone', at: { kind: 'none' }, startup: (context) => (context.chain.privateVisitors ? [] : ["is refused unless NODE_ENV is 'development'."]) });
  issue(issues({ chain: [dev] }), 'hop 1 (dev)', /NODE_ENV/);
  assert.doesNotThrow(() => createClientIp({ chain: [dev], privateVisitors: true }));
});
