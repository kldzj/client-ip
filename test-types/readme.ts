// Every TypeScript block of README.md, so that each one compiles against the built package, as a reader would use it.
// Each block sits in a function of its own, or in a namespace if it exports, between `// #region README: <its section>`
// and `// #endregion`, as it is in the README but for its import statements, which are gathered here;
// test/readme.test.ts checks that the two agree. A block that imports the reader's own module (`./lib/client-ip`) gets
// what it imports from the namespace that stands for that module, just before its region.
import assert from 'node:assert/strict';
import { createHash, timingSafeEqual } from 'node:crypto';
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http';
import { test } from 'node:test';
import {
  ClientIpConfigError,
  cloudflare,
  createClientIp,
  fromEnv,
  ipRanges,
  originSecretFromEnv,
  proxy,
  proxyProtocolPeer,
  rangesFromEnv,
  rateLimitKey,
  traefik,
} from '@kldzj/client-ip';
import { simulate } from '@kldzj/client-ip/testing';
import { attach, proxyHeader } from '@kldzj/proxy-protocol';

// What the blocks take from the text around them.
declare function startApp(): void;
declare function saveUpload(request: Request): Promise<void>;
declare function cleanUp(): Promise<void>;
declare const limiter: { consume(key: string): Promise<unknown> };
declare function getVerifiedSession(request: Request): Promise<{ user: { id: string } } | null>;
declare const accountLimit: { allow(key: string): Promise<boolean> };
declare const networkLimit: { allow(key: string): Promise<boolean> };
declare const log: { info(fields: object): void; warn(fields: object, message: string): void };

export namespace quickStartModule {
  // #region README: Quick start
  // lib/client-ip.ts

  export const clientIp = createClientIp({
    chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })],
  });
  // #endregion
}

export function quickStartServer(): void {
  const { clientIp } = quickStartModule;
  // #region README: Quick start
  // server.ts

  console.info(clientIp.describe());

  createServer((req, res) => {
    const visitor = clientIp(req);
    res.end(`${visitor ?? 'unknown'}\n`);
  }).listen(3000, '127.0.0.1');
  // #endregion
}

export function directConnection(): void {
  // #region README: Direct connections and loopback
  const clientIp = createClientIp({ chain: [] });
  // #endregion
}

export function proxyProtocolServer(): void {
  // #region README: PROXY protocol on Node.js
  const clientIp = createClientIp({ chain: [] });
  const server = createServer((req, res) => {
    const header = proxyHeader(req.socket);
    if (header?.command === 'local') {
      res.end('ok\n');
      return;
    }
    const peer = proxyProtocolPeer(header);
    if (peer === null) {
      res.writeHead(400).end();
      return;
    }
    const visitor = clientIp(req, { peer });
    res.end(`${visitor ?? 'unknown'}\n`);
  });
  attach(server, { from: ['192.0.2.10'], overrideRemote: false });
  server.listen(8080, '0.0.0.0');
  // #endregion
}

export namespace rolloutModule {
  // #region README: Rolling out the secret
  // lib/client-ip.ts

  export const clientIp = createClientIp({
    chain: [
      cloudflare({
        originSecret: originSecretFromEnv({
          header: 'x-origin-auth',
          value: ['CF_ORIGIN_SECRET', 'CF_ORIGIN_SECRET_NEXT'],
          enforce: 'CF_ORIGIN_ENFORCE',
        }),
      }),
      traefik(),
    ],
    untilEnforced: 'accept-declared',
  });
  // #endregion
}

export function rolloutGuard(request: Request): Response | undefined {
  const { clientIp } = rolloutModule;
  // #region README: Rolling out the secret
  if (clientIp.refuses(request)) return new Response('Forbidden', { status: 403 });
  const visitor = clientIp(request);
  // #endregion
  void visitor;
  return undefined;
}

export function rolloutNodeGuard(req: IncomingMessage, res: ServerResponse): void {
  const { clientIp } = rolloutModule;
  // #region README: Rolling out the secret
  if (clientIp.refuses(req)) {
    res.writeHead(403).end('Forbidden');
    return;
  }
  const visitor = clientIp(req);
  // #endregion
  res.end(visitor);
}

export function cloudflareInFront(): void {
  // #region README: More than one proxy
  const clientIp = createClientIp({
    chain: [
      cloudflare({ originSecret: { header: 'x-origin-auth', value: fromEnv('CF_ORIGIN_SECRET') } }),
      traefik({ at: 'loopback' }),
    ],
  });
  // #endregion
}

export function loadBalancerInFront(): void {
  // #region README: More than one proxy
  const clientIp = createClientIp({
    chain: [
      proxy({ name: 'load balancer', writes: 'x-forwarded-for', at: '192.0.2.10' }),
      proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '172.18.0.2' }),
    ],
  });
  // #endregion
}

export function ingressPolicy(): void {
  // #region README: When the proxy's address changes
  // INGRESS_RANGES=10.42.0.0/16, the cluster's Pod CIDR
  const clientIp = createClientIp({
    chain: [proxy({ name: 'ingress', writes: 'x-forwarded-for', at: ipRanges(process.env.INGRESS_RANGES!) })],
  });
  // #endregion
}

export function ingressSecret(): void {
  // #region README: When the proxy's address changes
  const clientIp = createClientIp({
    chain: [
      proxy({
        name: 'ingress',
        writes: 'x-forwarded-for',
        at: ipRanges(process.env.INGRESS_RANGES!),
        originSecret: { header: 'x-proxy-auth', value: fromEnv('INGRESS_SECRET') },
      }),
    ],
  });
  // #endregion
}

export function flyHttp(): void {
  // #region README: Fly.io
  const clientIp = createClientIp({
    chain: [proxy({ name: 'Fly Proxy', writes: 'fly-client-ip' })],
  });
  // #endregion
}

export namespace nextDevModule {
  // #region README: Next.js
  // lib/client-ip.ts for next dev only

  export const clientIp = createClientIp({ chain: ['next-dev'] });
  export const adminIps = rangesFromEnv('ADMIN_IPS');
  // #endregion
}

export namespace nextDevRoute {
  const { adminIps, clientIp } = nextDevModule;
  // #region README: Next.js
  // app/api/report/route.ts

  export async function POST(request: Request) {
    await limiter.consume(clientIp.bucket(request));
    if (!clientIp.within(request, adminIps)) return new Response(null, { status: 403 });
    log.info({ client: clientIp.explain(request).summary });
    return new Response(null, { status: 204 });
  }
  // #endregion
}

export function nextStartup(): void {
  const { clientIp } = nextDevModule;
  // #region README: Next.js
  // instrumentation-node.ts

  try {
    console.info(clientIp.describe());
  } catch (error) {
    console.error(String(error));
    process.exit(1);
  }
  // #endregion
}

export namespace nextProductionModule {
  // #region README: App Router behind Cloudflare and Traefik
  // lib/client-ip.ts

  export const clientIp = createClientIp({
    chain: [
      cloudflare({ originSecret: { header: 'x-origin-auth', value: fromEnv('CF_ORIGIN_SECRET') } }),
      traefik(),
    ],
  });
  // #endregion
}

export namespace nextProxy {
  const { clientIp } = nextProductionModule;
  // #region README: App Router behind Cloudflare and Traefik
  // proxy.ts

  // called without passing Cloudflare, and open to anyone who can reach the app
  const exempt = new Set(['/api/health']);

  export function proxy(request: Request) {
    if (exempt.has(new URL(request.url).pathname)) return;
    if (clientIp.refuses(request)) return new Response('Forbidden', { status: 403 });
  }

  export const config = { matcher: ['/((?!_next/static/).*)'] };
  // #endregion
}

export namespace nextUpload {
  const { clientIp } = nextProductionModule;
  // #region README: App Router behind Cloudflare and Traefik
  // app/api/upload/route.ts

  export async function POST(request: Request) {
    // proxy.ts doesn't run here
    if (clientIp.refuses(request)) return new Response('Forbidden', { status: 403 });
    await saveUpload(request);
    return new Response(null, { status: 204 });
  }
  // #endregion
}

export namespace cronRoute {
  // #region README: In-cluster calls
  // app/api/cron/cleanup/route.ts

  const digest = (s: string) => createHash('sha256').update(s).digest();
  const safeEqual = (a: string, b: string) => timingSafeEqual(digest(a), digest(b));

  export async function GET(request: Request) {
    const secret = process.env.CRON_SECRET;
    if (!secret || !safeEqual(request.headers.get('authorization') ?? '', `Bearer ${secret}`)) {
      return new Response(null, { status: 401 });
    }
    await cleanUp();
    return new Response(null, { status: 204 });
  }
  // #endregion
}

export function addressRanges(): void {
  // #region README: Address ranges
  const office = ipRanges('198.51.100.0/24, 2001:db8:42::/48');
  office.has('198.51.100.7');        // true
  office.has('::ffff:198.51.100.7'); // true: an IPv4-mapped address is the IPv4 address
  office.has('203.0.113.9');         // false
  office.has('unknown');             // false

  const trusted = ipRanges('loopback', office);
  trusted.cidrs;                     // ['127.0.0.0/8', '::1/128', '198.51.100.0/24', '2001:db8:42::/48']
  ipRanges('cloudflare').label;      // 'Cloudflare (list of …)', with the day the list was fetched

  const admins = rangesFromEnv('ADMIN_IPS'); // ADMIN_IPS=198.51.100.7,2001:db8:42::/48
  admins.has('198.51.100.7');        // true
  // #endregion
}

export function rateLimitKeys(): void {
  // #region README: Rate-limit keys
  rateLimitKey('198.51.100.7');                          // '198.51.100.7'
  rateLimitKey('::ffff:198.51.100.7');                   // '198.51.100.7'
  rateLimitKey('2001:db8:1:2:3:4:5:6');                  // '2001:db8:1:2::/64'
  rateLimitKey('2001:db8:1:2ff::6', { ipv6Prefix: 56 }); // '2001:db8:1:200::/56'
  rateLimitKey('64:ff9b::203.0.113.9');                  // '203.0.113.9'
  rateLimitKey('unknown');                               // undefined
  // #endregion
}

export namespace declaredAddressModule {
  // #region README: Using declared addresses
  export const clientIp = createClientIp({
    chain: [proxy({ name: 'nginx', writes: 'x-real-ip' })],
    declaredBuckets: 'address',
  });
  // #endregion
}

export async function report(request: Request) {
  const { clientIp } = nextProductionModule;
  // #region README: Combining account and network limits
  const result = clientIp.explain(request);
  const network = `report:network:${result.bucket}`;

  const session = await getVerifiedSession(request);
  if (!session) return new Response(null, { status: 401 });
  if (result.kind !== 'known' || !result.usable) return new Response(null, { status: 403 });

  const account = `report:account:${session.user.id}`;
  if (!(await accountLimit.allow(account)) || !(await networkLimit.allow(network))) {
    return new Response(null, { status: 429 });
  }
  // #endregion
}

export namespace warnings {
  // #region README: Warnings
  export const clientIp = createClientIp({
    chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })],
    onWarning: (warning) => log.warn({ code: warning.code, reason: warning.reason, count: warning.count }, warning.message),
  });
  // #endregion
}

export function testing(): void {
  const { clientIp } = quickStartModule;
  // #region README: Testing
  test('nginx over loopback and a direct connection from another address', () => {
    const visitor = simulate(clientIp, { visitor: '198.51.100.7', server: 'socket' });
    assert.equal(clientIp(visitor.request, visitor), '198.51.100.7');

    const direct = simulate(clientIp, {
      visitor: '203.0.113.66',
      server: 'socket',
      via: 'app',
      sends: [['x-real-ip', '198.51.100.7']],
    });
    assert.equal(clientIp(direct.request, direct), undefined);
    assert.equal(clientIp.bucket(direct.request, direct), 'unknown:peer-check-failed');
  });
  // #endregion
}

export function errors(): void {
  // #region README: Errors
  try {
    startApp();
  } catch (error) {
    if (!(error instanceof ClientIpConfigError)) throw error;
    for (const { where, message } of error.issues) console.error(`${where}: ${message}`);
    process.exitCode = 1;
  }
  // #endregion
}
