// The smoke checks every runtime runs against the installed package: Node.js, Bun and Deno through script.mjs (and Node.js
// and Bun through script.cjs too), workerd through workerd/worker.mjs. Plain JavaScript that uses only what all of them
// have. `run` throws on the first failed check and returns what it checked.
//
// Besides the two public entries, the checks load two internal modules by file: the environment accessor, which must
// not throw on any runtime, and the registry, which every copy of the library in a global scope shares.

const KEY = Symbol.for('@kldzj/client-ip');

function check(condition, message) {
  if (!condition) throw new Error(`smoke check failed: ${message}`);
}

function same(actual, expected, message) {
  const [a, e] = [JSON.stringify(actual), JSON.stringify(expected)];
  check(a === e, `${message}: expected ${e}, got ${a}`);
}

/**
 * @param {{ main: object, testing: object, env: { readEnv(name: string): string | undefined },
 *   registry: { registryStatus: string, isSimulated(o: object): boolean, markSimulated(o: object): void } }} modules
 * @param {string | undefined} expectedEnv what KLDZJ_CLIENT_IP_SMOKE reads as here: 'yes' where the runner set it and
 *   the runtime lets the library read it, undefined where there is no process or no permission
 */
export function run(modules, expectedEnv) {
  const { main, testing, env, registry } = modules;
  const checked = [];

  same(
    Object.keys(main).sort(),
    ['ClientIpConfigError', 'ClientIpWarning', 'caddy', 'cloudflare', 'cloudflareTunnel', 'createClientIp', 'fromEnv', 'ipRanges', 'originSecretFromEnv', 'proxies', 'proxy', 'proxyProtocolPeer', 'rangesFromEnv', 'rateLimitKey', 'traefik'],
    'the main entry exports',
  );
  same(
    Object.keys(testing).filter((name) => name !== 'default' && name !== '__esModule' && name !== 'module.exports'),
    ['simulate'],
    'the testing entry exports',
  );
  checked.push('entries');

  const { ClientIpConfigError, ClientIpWarning } = main;
  const error = new ClientIpConfigError([
    { where: 'hop 1 (edge)', message: 'needs an address.' },
    { where: 'hop 2', message: 'is unknown.' },
  ]);
  check(error instanceof Error && error instanceof ClientIpConfigError, 'ClientIpConfigError is an Error');
  same(error.name, 'ClientIpConfigError', 'ClientIpConfigError name');
  same(error.message, '2 problems in the chain:\n  hop 1 (edge)  needs an address.\n  hop 2         is unknown.', 'ClientIpConfigError message');
  check(Object.isFrozen(error.issues), 'ClientIpConfigError issues are frozen');
  checked.push('ClientIpConfigError');

  const warning = new ClientIpWarning({ code: 'misconfigured', reason: 'no-peer', count: 2, message: 'm' });
  same(warning, { code: 'misconfigured', reason: 'no-peer', count: 2, message: 'm' }, 'ClientIpWarning fields');
  check(Object.isFrozen(warning) && warning instanceof ClientIpWarning, 'ClientIpWarning is frozen');
  let refused = false;
  try {
    new ClientIpWarning({ code: 'nope', count: 1, message: 'm' });
  } catch (e) {
    refused = e instanceof TypeError;
  }
  check(refused, 'ClientIpWarning refuses an unknown code');
  checked.push('ClientIpWarning');

  const { rateLimitKey } = main;
  same(rateLimitKey('::FFFF:198.51.100.7'), '198.51.100.7', 'rateLimitKey of IPv4-mapped IPv6');
  same(rateLimitKey('2001:DB8:1:2::7'), '2001:db8:1:2::/64', 'rateLimitKey of IPv6');
  same(rateLimitKey('2001:db8:1:2ff::7', { ipv6Prefix: 56 }), '2001:db8:1:200::/56', 'rateLimitKey with ipv6Prefix');
  same(rateLimitKey('64:ff9b::1.2.3.4'), '1.2.3.4', 'rateLimitKey of NAT64');
  same(rateLimitKey('010.1.1.1'), undefined, 'rateLimitKey of a non-address');
  let badPrefix = false;
  try {
    rateLimitKey('198.51.100.7', { ipv6Prefix: 0 });
  } catch (e) {
    badPrefix = e instanceof ClientIpConfigError;
  }
  check(badPrefix, 'rateLimitKey refuses ipv6Prefix 0');
  checked.push('rateLimitKey');

  const { ipRanges, rangesFromEnv } = main;
  const ranges = ipRanges('10.0.0.0/8, 2001:db8::/32', ['loopback']);
  same(ranges.cidrs, ['10.0.0.0/8', '2001:db8::/32', '127.0.0.0/8', '::1/128'], 'ipRanges cidrs');
  same(
    ['::ffff:10.1.2.3', '2001:DB8::1', '127.0.0.1', '11.0.0.1', 'nope'].map((ip) => ranges.has(ip)),
    [true, true, true, false, false],
    'ipRanges has',
  );
  check(/^Cloudflare \(list of \d{4}-\d{2}-\d{2}\)$/.test(ipRanges('cloudflare').label), 'the Cloudflare list is dated');
  check(ipRanges('cloudflare').has('2a06:98c0:3600::103'), 'the Cloudflare list holds the Worker address');
  let badRanges;
  try {
    ipRanges('10.0.0.1/8,');
  } catch (e) {
    badRanges = e;
  }
  check(badRanges instanceof ClientIpConfigError && badRanges.issues.length === 2, 'ipRanges refuses host bits and a trailing comma');
  checked.push('ipRanges');

  // a variable no runner sets: unset everywhere, and unreadable without permission, which reads the same
  const fromEnv = rangesFromEnv('KLDZJ_CLIENT_IP_SMOKE_RANGES');
  same(fromEnv.label, 'KLDZJ_CLIENT_IP_SMOKE_RANGES', 'rangesFromEnv label');
  let unset;
  try {
    fromEnv.check();
  } catch (e) {
    unset = e;
  }
  check(unset instanceof ClientIpConfigError && unset.issues[0].message.startsWith('is not set'), 'rangesFromEnv check() refuses an unset variable');
  checked.push('rangesFromEnv');

  // the walk on this runtime's own Request and Headers
  const { createClientIp, proxy, proxies } = main;
  const direct = createClientIp({ chain: [], onWarning: false });
  same(direct(new Request('http://app.example/', { headers: { 'x-forwarded-for': '203.0.113.5' } }), { peer: { address: '198.51.100.7' } }), '198.51.100.7', 'chain [] answers the peer');
  same(direct.bucket(new Headers(), { peer: null }), 'unknown:no-peer', 'chain [] without a peer');
  const tcp = { version: 2, command: 'proxy', family: 'ipv6', transport: 'tcp', source: { address: '::ffff:198.51.100.7', port: 3456 } };
  same(direct(new Headers(), { peer: main.proxyProtocolPeer(tcp) }), '198.51.100.7', 'TCP source from a decoded PROXY record');
  same(main.proxyProtocolPeer({ ...tcp, command: 'local' }), null, 'LOCAL carries no peer');
  checked.push('proxyProtocolPeer');
  const nginx = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' })], onWarning: false });
  const forwarded = new Request('http://app.example/', { headers: { 'x-forwarded-for': '203.0.113.5, 2001:DB8:1:2::7' } });
  same(nginx(forwarded, { peer: { address: '127.0.0.1' } }), '2001:db8:1:2::7', 'a proxy at loopback is checked by the peer');
  same(nginx.bucket(forwarded, { peer: { address: '192.0.2.1' } }), 'unknown:peer-check-failed', 'a peer outside the proxy');
  const explained = nginx.explain(forwarded, { peer: { address: '127.0.0.1' } });
  same([explained.kind, explained.trust, explained.anchor, explained.key], ['known', 'checked', 'peer', '2001:db8:1:2::/64'], 'explain()');
  same(JSON.parse(JSON.stringify(explained)).summary, explained.summary, 'explain() is JSON');
  const lb = createClientIp({ chain: [proxy({ name: 'lb', writes: 'x-forwarded-for', at: '192.0.2.10' }), proxies({ at: '10.42.0.0/16' })], onWarning: false });
  same(lb.internal(new Headers({ 'x-forwarded-for': '10.42.3.3' }), { peer: { address: '10.42.0.9' } }), true, 'internal() inside a group');
  check(lb.within(new Headers({ 'x-forwarded-for': '198.51.100.7, 192.0.2.10' }), ipRanges('198.51.100.0/24'), { peer: { address: '10.42.0.9' } }) === false, 'within() refuses a declared answer');
  let badChain;
  try {
    createClientIp({ chain: ['traefic'] });
  } catch (e) {
    badChain = e;
  }
  check(badChain instanceof ClientIpConfigError && badChain.issues[0].message === "is not a hop. Did you mean 'traefik'?", 'createClientIp refuses an unknown hop');
  checked.push('createClientIp');

  // simulate(): this runtime's Request, round-tripped to a checked answer
  const { simulate } = testing;
  const { cloudflare } = main;
  const secret = 'c21va2Utc2VjcmV0LXZhbHVlLWZvci10aGUtcnVudGltZXM';
  const behind = createClientIp({ chain: [cloudflare({ originSecret: { header: 'x-origin-auth', value: secret } }), 'traefik', proxies({ at: '10.42.0.0/16' })], onWarning: false });
  const socket = simulate(behind, { visitor: '198.51.100.7', server: 'socket', sends: [['x-forwarded-for', '203.0.113.9']] });
  check(socket.request instanceof Request, 'simulate() makes a Request');
  same(socket.peer, { address: '10.42.0.1' }, 'simulate() peer under a socket server');
  same(socket.request.headers.get('x-forwarded-for'), '203.0.113.9, 198.51.100.7, 173.245.48.1', 'simulate() x-forwarded-for');
  same(behind.explain(socket.request, socket).trust, 'checked', 'a simulated request through Cloudflare and Traefik is checked');
  const next = simulate(behind, { visitor: '2001:DB8:1:2::7', server: 'next' });
  check(!('peer' in next), 'simulate() under Next.js hands over no peer');
  same(behind(next.request, next), '2001:db8:1:2::7', 'a simulated request under Next.js');
  same(behind.bucket(simulate(behind, { visitor: '198.51.100.7', server: 'socket', via: 2 }).request), 'unknown:secret-failed', 'a simulated bypass');
  // the platform check is skipped for simulate()'s Requests and nothing else; no smoke runner is a Vercel deployment
  const vercel = createClientIp({ chain: ['vercel'], onWarning: false });
  const onVercel = simulate(vercel, { visitor: '198.51.100.7', server: 'next' });
  same(vercel(onVercel.request), '198.51.100.7', 'a simulated request skips the platform check');
  same(vercel.bucket(new Request('https://app.example/', { headers: onVercel.request.headers })), 'unknown:not-on-platform', 'a copied request runs the platform check');
  const unix = simulate(createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'unix' })], onWarning: false }), { visitor: '198.51.100.7', server: 'socket' });
  same(unix.peer, { transport: 'unix' }, 'simulate() gives a Unix peer for at: unix');
  let badVisitor;
  try {
    simulate(behind, { visitor: 'nope', server: 'socket' });
  } catch (e) {
    badVisitor = e;
  }
  check(badVisitor instanceof ClientIpConfigError && badVisitor.issues[0].where === 'visitor', 'simulate() refuses a visitor that is not an address');
  checked.push('simulate');

  const descriptor = Object.getOwnPropertyDescriptor(globalThis, KEY);
  check(descriptor !== undefined && typeof descriptor.value === 'object', 'the registry is at its key');
  same([descriptor.writable, descriptor.configurable, descriptor.enumerable], [false, false, false], 'the registry key is fixed');
  same(Reflect.ownKeys(descriptor.value), ['simulated', 'warnings', 'envRanges', 'requestPeers'], 'the registry members');
  same(registry.registryStatus, 'shared', 'the registry status');
  const marked = {};
  registry.markSimulated(marked);
  check(descriptor.value.simulated.has(marked), 'the registry module records in the shared registry');
  check(descriptor.value.envRanges.has(fromEnv), 'rangesFromEnv records its instance in the shared registry');
  const unixSocket = { remoteAddress: undefined, destroyed: false };
  const overUnix = createClientIp({ chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'unix' })], onWarning: false });
  const unixRequest = { headers: { 'x-real-ip': '198.51.100.7' }, socket: unixSocket };
  same(overUnix(unixRequest), '198.51.100.7', 'an open Unix socket anchors the answer');
  same(descriptor.value.requestPeers.get(unixRequest), { state: 'unix' }, "a request's first peer is recorded in the shared registry");
  checked.push('registry');

  same(env.readEnv('KLDZJ_CLIENT_IP_SMOKE'), expectedEnv, 'the environment variable KLDZJ_CLIENT_IP_SMOKE');
  same(env.readEnv('KLDZJ_CLIENT_IP_SMOKE_UNSET'), undefined, 'an unset environment variable');
  // 'yes' is too short for a secret, and a variable that can't be read is an error of its own, never "off"
  const switched = createClientIp({
    chain: [cloudflare({ originSecret: main.originSecretFromEnv({ header: 'x-origin-auth', value: 'KLDZJ_CLIENT_IP_SMOKE', enforce: 'KLDZJ_CLIENT_IP_SMOKE_UNSET' }) })],
    onWarning: false,
  });
  let unfit;
  try {
    switched.describe();
  } catch (e) {
    unfit = e;
  }
  const why = expectedEnv === 'yes' ? 'KLDZJ_CLIENT_IP_SMOKE is shorter' : "can't be read in this process";
  check(unfit instanceof ClientIpConfigError && unfit.issues[0].message.includes(why), `originSecretFromEnv() in error says "${why}"`);
  same(switched.refuses(new Headers()), true, 'refuses() with variables in error');
  if (expectedEnv === 'yes') {
    const off = createClientIp({
      chain: [cloudflare({ originSecret: main.originSecretFromEnv({ header: 'x-origin-auth', value: 'KLDZJ_CLIENT_IP_SMOKE_UNSET', enforce: 'KLDZJ_CLIENT_IP_SMOKE_RANGES' }) })],
      untilEnforced: 'accept-declared',
      onWarning: false,
    });
    const visit = new Headers({ 'cf-connecting-ip': '198.51.100.7' });
    // on Workers only a switch on false means off
    const workers = typeof globalThis.WebSocketPair === 'function';
    same([off.refuses(visit), off(visit) ?? null, off.bucket(visit)], workers ? [true, null, 'unknown:secret-unset'] : [false, '198.51.100.7', 'declared:198.51.100.7'], 'an origin secret without variables');
  }
  checked.push('env');

  return checked;
}
