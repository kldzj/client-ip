# @kldzj/client-ip

Get the visitor's IP from a Node.js or Fetch request. Tell the library which proxies stand in front of your app.
`clientIp(request)` returns the address your proxy recorded, or `undefined` when the library can't check who
recorded it. Use `clientIp.explain(request)` to see why.

With nginx's `$proxy_add_x_forwarded_for`, a visitor can write the start of `req.headers['x-forwarded-for']`. Here
the visitor at `198.51.100.7` sends `X-Forwarded-For: 203.0.113.66`, first through nginx and then straight to the app.

| Request | First entry | Last entry | `clientIp(req)` |
|---|---|---|---|
| Through nginx | `203.0.113.66` | `198.51.100.7` | `198.51.100.7` |
| Straight to the app | `203.0.113.66` | `203.0.113.66` | `undefined` |

A visitor who picks the address also picks their rate-limit key and can pass an IP allowlist. If you already set
Express's `trust proxy` or run on Vercel, check [when you don't need this package](#when-reqip-is-enough).

[Find your setup](#find-your-setup) · [Next.js](#nextjs) · [Rate-limit keys](#rate-limit-keys) · [API](#api)

## Install

```sh
npm install @kldzj/client-ip
pnpm add @kldzj/client-ip
yarn add @kldzj/client-ip
bun add @kldzj/client-ip
```

### Requirements

- Node.js 22 or later, Bun 1.4 or later, Deno, Cloudflare Workers or the Edge runtime (Vercel, Next.js middleware).
  Earlier Bun versions keep only the last line of a repeated `X-Forwarded-For` or `X-Real-IP` header. The package uses
  no Node.js modules and no runtime dependencies. On Deno, install it with `deno add npm:@kldzj/client-ip`.
- TypeScript 5.2 or later, if you use TypeScript. ES modules and CommonJS both work, and so do the `nodenext`,
  `bundler` and `node10` module resolutions.

## Quick start

This example is for nginx on the same host as Node.js. For anything else, start at
[Find your setup](#find-your-setup), [Next.js](#nextjs) or [Fly.io](#flyio). Three
[example apps](https://github.com/kldzj/client-ip/tree/main/examples) start with Docker Compose. They run Next.js behind
Cloudflare and Traefik, Hono behind nginx, and Node.js behind a load balancer with the PROXY protocol.

Here nginx receives the visitor's connection directly. It connects to Node.js over IPv4 loopback in the same
network namespace. The socket at the app gives you nginx's address. To pass on the visitor's address, leave
nginx's `$remote_addr` unchanged (no realip) and replace `X-Real-IP` on every request.

```nginx
location / {
    proxy_set_header X-Real-IP $remote_addr;
    proxy_pass http://127.0.0.1:3000;
}
```

Use this chain only if you trust everything that can reach the app over loopback, since another local process or a
port forwarder can connect from there too. See [Find your setup](#find-your-setup) for other paths.

```ts
// lib/client-ip.ts
import { createClientIp, proxy } from '@kldzj/client-ip';

export const clientIp = createClientIp({
  chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })],
});
```

```ts
// server.ts
import { createServer } from 'node:http';
import { clientIp } from './lib/client-ip.js';

console.info(clientIp.describe());

createServer((req, res) => {
  const visitor = clientIp(req);
  res.end(`${visitor ?? 'unknown'}\n`);
}).listen(3000, '127.0.0.1');
```

Read the [peer](#where-the-peer-exists) before the first `await`. A client can disconnect while you wait.

- `clientIp(req)` checks the socket and returns the visitor's address when it is [checked](#checked-and-declared)
  and usable. For an [allowlist](#address-ranges), use `clientIp.within(req, ranges)`.
- `clientIp.bucket(req)` gives you a [rate-limit key](#rate-limit-keys) even when the address is unknown.
- [`clientIp.explain(req)`](#explain) shows what the library checked, the bucket and why it accepted or refused
  an address.

For a local test where the visitor also connects over loopback, expect `undefined` and an `unknown` response.
The default [private address policy](#private-answers) applies to the visitor independently of the connection
from nginx.

`describe()` returns the configuration and checks it for [errors](#errors) at startup. Here are the first three lines.

```text
@kldzj/client-ip: 1 hop, internet first
  1 nginx   sets x-real-ip · at loopback
  visitor   ← x-real-ip, which hop 1 (nginx) sets
```

For the example in [Testing](#testing), `clientIp.explain(req).trace` shows how nginx recorded the visitor.

```text
198.51.100.7 from x-real-ip · key 198.51.100.7 · checked by the peer ✓
  hop 1 nginx  its address 127.0.0.1 (the peer) ∈ loopback ✓ anchors
               x-real-ip 198.51.100.7
  bucket       198.51.100.7
```

### When `req.ip` is enough

You don't need this package if one of these gives you the address you want.

| Your setup | Read | Watch for |
|---|---|---|
| Express with your proxies' addresses in `trust proxy` | `req.ip` | If the proxy sends no `X-Forwarded-For`, you get the proxy's address. |
| Express with `trust proxy` set to `true` | `req.ip` | Every request has to pass a proxy that replaces `X-Forwarded-For`. nginx's `$proxy_add_x_forwarded_for` keeps the visitor's entry, and `req.ip` returns it. |
| Express with a number in `trust proxy` | `req.ip` | A request that skips a proxy can choose the address. |
| Vercel with nothing in front | `x-forwarded-for` | Vercel [overwrites it](https://vercel.com/docs/headers/request-headers#x-forwarded-for) with the client's public IP address. |
| Fly.io with no other proxy in front, for logs | `Fly-Client-IP` | A caller that bypasses Fly Proxy can send its own. This package only [declares](#checked-and-declared) it too. |

In the Express rows, your proxy has to set `X-Forwarded-For`. If your nginx configuration doesn't, nginx passes on
the header the visitor sent and `req.ip` can return a forged address.

Use this package where the app can't see the socket, such as self-hosted [App Router](#nextjs). Behind
[Cloudflare](#is-your-origin-locked-to-cloudflare), an origin secret can show that a request came through your zone.
An address range can't. The package also gives you [rate-limit keys](#rate-limit-keys) that group IPv6 visitors
by /64.

### Checked and declared

When `explain()` finds a visitor, it reports `trust: 'checked'` or `trust: 'declared'`. A checked answer needs an
anchor, which is evidence for the hop that recorded the visitor.

- A valid [origin secret](#a-secret-your-proxy-sets) in a header the hop sets.
- The peer, when it is a direct caller or a proxy whose [`at`](#at-loopback-and-unix) names only its own addresses, `'loopback'`
  or [`'unix'`](#a-unix-socket).
  If you [supply the peer](#where-the-peer-exists), the library trusts that choice. For multiple proxies, each link
  back to the visitor must also be trusted.
- A platform, under [its own assumptions](#each-named-hop-assumes). The library checks runtime signals at first use.
- Loopback under [`next dev`](#next-dev), for a local request in development only.

A checked address means the evidence available to the library satisfies your configured trust assumptions.
The library cannot establish whether those assumptions hold in your deployment.

You still have to trust the intermediaries. An origin secret proves possession of the secret. It doesn't bind the
visitor's address to the request. A compromised Traefik behind Cloudflare could pass the secret on and rewrite both
`CF-Connecting-IP` and `X-Forwarded-For` to agree. The records and the peer could pass every check.

An address can pass every range check and still be `'declared'`. For example, a subnet can include other callers
besides your proxy. The bare call and `within()` require a checked, usable address. Only
[`untilEnforced`](#rolling-out-the-secret) lets the bare call return a declared one for a while. By default,
[`bucket()`](#rate-limit-keys) groups declared answers by peer. Without a peer key they share a bucket.
Report-only secret failures have their own buckets. `explain()` shows both kinds of answer, internal requests
and the reason for an unknown result.

## Find your setup

Choose the call for your runtime, then set `chain` for the path to your app.

### Where the peer exists

The peer is the other end of the app's connection. Pass it where the runtime exposes it. Use the same request
and peer with [`bucket()`, `within()` and `explain()`](#the-instance).

| Runtime | Call |
|---|---|
| Node.js HTTP/1.1 or HTTP/2, Express, [Next.js Pages Router](#nextjs) API routes | `clientIp(req)` reads the request's socket |
| Koa | `clientIp(ctx.req)` |
| Fastify | `clientIp(request.raw)` |
| Hono on Node.js | `clientIp(c.env.incoming)` |
| Bun | `clientIp(request, { peer: server.requestIP(request) })` |
| Deno | `clientIp(request, { peer: info.remoteAddr })` |
| Hono with a connection adapter | `clientIp(c.req.raw, { peer: getConnInfo(c).remote })` |
| [Next.js App Router](#nextjs) route handlers, `middleware.ts`, `proxy.ts` | `clientIp(request)` without a peer |
| Next.js Server Components and Server Actions | `clientIp(await headers())` without a peer |

If your Fetch `Request` or `Headers` has no peer, check the [platforms](#platforms) first. A proxy chain needs [a secret
your proxy sets](#a-secret-your-proxy-sets) to give checked answers without a peer. If it can only give [declared
answers](#checked-and-declared), the instance warns [`never-checked`](#warnings). `clientIp(request)` returns
`undefined`, or the declared address [while `untilEnforced` applies](#rolling-out-the-secret). By default those visitors
share the `declared` bucket. If a [report-only secret check fails](#rate-limit-keys), they share `unverified` instead.

Read the peer before the first `await`. A reset can leave Node.js without the socket address, and Bun's
`requestIP()` can return `null` on a closed request. A socket passed as `peer` is read afresh on each call. If you
need the same bucket after an `await`, save `clientIp.bucket(request, { peer })` or
`clientIp.explain(request, { peer }).bucket` first. Omit the second argument to use the request's own socket.

A lost peer gives `'no-peer'` for `[]`, a group or an innermost address check (including Cloudflare's ranges).
With [`at: 'unix'`](#a-unix-socket) a Node.js request whose socket closed before the library first read it also
gives `'no-peer'`, while Bun's `null` counts as the Unix connection. An innermost hop with no `at` or
`at: 'unchecked'` skips the peer check. [`bucket()`](#rate-limit-keys) can still use that peer for declared answers.

List HTTP hops in `chain` from the visitor inward. For a [direct connection](#direct-connections-and-loopback)
or a [single proxy in Docker](#docker), use the socket peer. For [multiple proxies](#more-than-one-proxy)
or a [Kubernetes ingress](#when-the-proxys-address-changes), check which addresses each proxy can use.
Verify the source at each hop and compare `explain()` with the actual headers. Review
[what each named hop assumes](#each-named-hop-assumes).

### Direct connections and loopback

When the visitor connects straight to your app, use an empty chain and the
[call for your runtime](#where-the-peer-exists).

```ts
import { createClientIp } from '@kldzj/client-ip';

const clientIp = createClientIp({ chain: [] });
```

With a direct connection from `198.51.100.7`, `clientIp(req)` on Node.js returns `198.51.100.7`. Without a peer
address, `clientIp.explain(req)` gives the reason `'no-peer'`. Both paths below were checked locally with the
actual socket peer.

| Path | `chain` | What the library checks |
|---|---|---|
| Direct loopback to Node.js, Bun or Deno | `[]` | The socket address, subject to [private address policy](#private-answers) |
| nginx to Node.js over shared loopback, as in [Quick start](#quick-start) | `[proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })]` | Loopback peer and the address nginx sets |

### Docker

Put the app and proxy on a network only they share. Pin the proxy with `ipv4_address`, exclude that address from
the dynamic `ip_range` and keep the app's port unpublished. Keep containers with `NET_RAW` off the network or
drop the capability (`cap_drop: [NET_RAW]`). A container with this capability could take over the pinned address.

In these examples the proxy receives the visitor directly. Replace `172.18.0.2` with its pinned address on the
isolated bridge. The local checks used a Node.js origin with the actual socket peer. They covered Traefik 3.7.20
and 3.8.2, Caddy 2.11.9, nginx 1.30.9 and HAProxy 3.4.9.

| Path | `chain` | What the library checks |
|---|---|---|
| Docker · Traefik with default forwarding | `[traefik({ at: '172.18.0.2' })]` | Pinned peer and the last `X-Forwarded-For` entry |
| Docker · Caddy `reverse_proxy` with default headers | `[caddy({ at: '172.18.0.2' })]` | Pinned peer and the last `X-Forwarded-For` entry |
| Docker · nginx with `proxy_set_header X-Real-IP $remote_addr;` | `[proxy({ name: 'nginx', writes: 'x-real-ip', at: '172.18.0.2' })]` | Pinned peer and the address nginx sets |
| Docker · nginx with `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` | `[proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '172.18.0.2' })]` | Pinned peer and the last entry |
| Docker · nginx with both lines above | `[proxy({ name: 'nginx', writes: ['x-real-ip', 'x-forwarded-for'], at: '172.18.0.2' })]` | Pinned peer and agreement between both records |
| Docker · HAProxy `option forwardfor` without `if-none` or `except` | `[proxy({ name: 'haproxy', writes: 'x-forwarded-for', at: '172.18.0.2' })]` | Pinned peer and the last `X-Forwarded-For` entry |
| Docker · HAProxy `option forwarded` | `[proxy({ name: 'haproxy', writes: 'forwarded', at: '172.18.0.2' })]` | Pinned peer and the last RFC 7239 `for` address |

On an IPv4 bridge, both IPv4 and IPv6 host-loopback clients can arrive at a published port as the bridge gateway.
In that case a proxy can record the gateway correctly and still lose the visitor's address. Check the source seen
by the proxy separately for each network path and address family. Test from outside the host as well.

### Platforms

Use a [platform hop](#each-named-hop-assumes) on its own. Its checks work without a socket peer.
The local development checks used Next.js 15.5.29 and 16.5.1. The live Vercel checks ran on 2026-12-17
with Next.js 16.5.1.

| Path | `chain` | What the library checks |
|---|---|---|
| Next.js App Router with `next dev -H 127.0.0.1` | `['next-dev']` | [Development loopback checks](#next-dev) |
| Vercel with nothing in front, in a Node.js or Edge function or in middleware | `['vercel']` | The [deployment check](#other-proxies-and-platforms) at first use, and one address in both `x-real-ip` and `x-forwarded-for` that `x-vercel-forwarded-for` matches when present |

For a deployed Cloudflare Worker receiving requests directly from the edge, see
[`'cloudflare-worker'`](#each-named-hop-assumes) and the [shared Worker address](#workers).
[Fly.io](#flyio) has separate recipes for HTTP and TCP. For [self-hosted Next.js](#nextjs), choose the chain
for the proxies in front of your app.

### PROXY protocol on Node.js

If a TCP load balancer sends PROXY protocol, [`@kldzj/proxy-protocol`](https://github.com/kldzj/proxy-protocol)
reads the record before Node.js reads HTTP. Pass the decoded source to `client-ip` on each request. When the visitor
connected directly to the load balancer, there are no HTTP proxy hops, so use `chain: []`. The decoder isn't a
dependency of this package. Install it in your app.

```sh
npm install '@kldzj/proxy-protocol@^2.0.0-rc.1'
```

Use a dedicated listener and restrict who can send PROXY records, because a record can't prove who sent it. Replace
the example `192.0.2.10` in `from` with the load balancer's address as the app sees it, and keep the decoder's
default `strict: true`. As with a proxy's [`at`](#at-loopback-and-unix), list only the load balancer's own addresses
in `from`. Anything else in a listed range can send a record that chooses the visitor.

```ts
import { createServer } from 'node:http';
import { attach, proxyHeader } from '@kldzj/proxy-protocol';
import { createClientIp, proxyProtocolPeer } from '@kldzj/client-ip';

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
```

A `LOCAL` header marks the load balancer's own connections, such as HAProxy's v2 health checks. The handler answers such
a connection before looking up a visitor.

`overrideRemote: false` keeps the load balancer's address on the socket. Even with the default `overrideRemote: true`,
a record without IP addresses leaves that address in place. These are v1 `UNKNOWN`, v2 `LOCAL`, and v2 records for a
Unix socket or with an unspecified family or transport. Handle [`null`](#proxyprotocolpeerheader) before looking up
the visitor. Omitting `peer` would read the socket again.

The decoder reads one record per connection, so the recipe assumes that each connection carries one visitor, as it
does from a TCP load balancer. An HTTP proxy that sends PROXY records on upstream connections it reuses for other
visitors would give their requests the first visitor's address.

If an HTTP proxy connected to the load balancer, the source is that proxy. Put it in `chain` and check its address
with `at` as usual, and leave the TCP load balancer out of the chain. For a service that doesn't speak HTTP, use the
decoder directly. You can still use `rateLimitKey(peer.address)` or `ranges.has(peer.address)` with a valid peer.

### A secret your proxy sets

On a runtime without a peer, such as Next.js App Router, configure the proxy to overwrite a header with a secret.
Use a random base64url value of at least 32 characters.

```sh
node -e "console.log(crypto.randomBytes(32).toString('base64url'))"
```

That alphabet has no `$` for nginx and no `%` for HAProxy to interpret. Use a separate secret for each app, keep it
out of the repository and secure the connection to the app. Check every route, including what happens when the
incoming request already has that header.

- Traefik can set `customRequestHeaders: { X-Proxy-Auth: "<secret>" }` in a Headers middleware on the app's router.
  Labels and CRDs hold the literal value. Protect the manifest and restrict who can inspect the configuration.
- Caddy can set `header_up X-Proxy-Auth {$PROXY_SECRET}` inside `reverse_proxy`.
- nginx can set `proxy_set_header X-Proxy-Auth "${PROXY_SECRET}";` in a template under `/etc/nginx/templates/` in
  the official image, rendered by `envsubst`. A location with any `proxy_set_header` lines inherits none of those
  directives from its server block. Repeat the origin header there.
- HAProxy can set `http-request set-header X-Proxy-Auth "${PROXY_SECRET}"`.

Add `originSecret: { header: 'x-proxy-auth', value: fromEnv('PROXY_SECRET') }` to that hop. With a secret configured,
only the secret can vouch for the hop, and a configured address check still tests consistency.

Secret headers may not be `cf-*`, `cookie`, `host`, a header the chain reads, a hop-by-hop header, or a name Node.js
keeps only the first of (`authorization`, `user-agent`, `from`, `referer` and the rest of Node's list), because a
visitor's duplicate line must stay visible. On Cloudflare hops they also may not be a header a Transform Rule can't set
(`x-cf-*`, `x-forwarded-for`, `true-client-ip`, `x-real-ip` and the like). `createClientIp()` names the rule a header
breaks.

### Is your origin locked to Cloudflare?

Every Cloudflare customer shares Cloudflare's ranges. An origin reachable directly can see a Cloudflare peer and
untrusted visitor headers even when the request never crossed your zone. That is why `cloudflare()` requires a
valid `originSecret` for checked answers. Range checks alone can give at most `'declared'`.

Follow Cloudflare's [HTTP headers reference](https://developers.cloudflare.com/fundamentals/reference/http-headers/)
and authenticate the connection to the origin. Restrict direct access as well. Options include Authenticated Origin
Pulls with your own zone certificate (the global certificate is shared) and Cloudflare Tunnel with direct public
access blocked. See the [tunnel assumptions](#each-named-hop-assumes) before trusting cloudflared's address.

### Rolling out the secret

`originSecretFromEnv()` lets environment variables switch the check on, so the code below can ship before the secret
exists. Each later step is a variable and a restart.

```ts
// lib/client-ip.ts
import { cloudflare, createClientIp, originSecretFromEnv, traefik } from '@kldzj/client-ip';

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
```

Call `clientIp.describe()` at startup, as in [Quick start](#quick-start). It throws if the variables don't fit
together. Refuse a request before anything else handles it. In a handler that returns a Fetch `Response`, as on Bun,
Deno and Hono:

```ts
if (clientIp.refuses(request)) return new Response('Forbidden', { status: 403 });
const visitor = clientIp(request);
```

In a Node.js handler, as with `node:http` and Express:

```ts
if (clientIp.refuses(req)) {
  res.writeHead(403).end('Forbidden');
  return;
}
const visitor = clientIp(req);
```

For Next.js, see the [`proxy.ts` example](#app-router-behind-cloudflare-and-traefik). Leave out paths that are called
without passing the proxy, such as health probes and cron jobs in the cluster. Match them exactly.

| Secrets | `CF_ORIGIN_ENFORCE` | Mode |
|---|---|---|
| All unset | Unset or `false` | Off. The chain works as it does without `originSecret`. [Cloudflare Workers](#hops) need `false`. |
| All set | Unset or `false` | Report-only. A missing or wrong header makes an otherwise known answer `'declared'`. |
| All set | `true` | Enforced. A missing or wrong header gives `'secret-failed'`. |
| Anything else | | Error. `describe()` throws and `refuses()` is true for every request. |

An empty variable counts as unset. Typical errors are a second secret left unset, a malformed value, the switch on
`true` without any secret, or `True` in place of `true`. A variable the runtime can't read is an error too.

1. Deploy the code without the variables, or on Cloudflare Workers with only `CF_ORIGIN_ENFORCE=false`. `describe()`
   shows the secret as `OFF`.
2. Generate two [secrets](#a-secret-your-proxy-sets) and set both variables in one deploy. With only one of them set,
   every request is refused, whatever the switch says. Scope a request header Transform Rule to the app's hostnames and
   use *Set static* to replace `x-origin-auth` with the first one. Use Full (strict) TLS to the origin. The check is now
   report-only.
3. Check real requests to each hostname. Look for `anchor: 'secret'` in `explain()` and the correct hop in the trace.
   Watch [`secret-rule-missing`](#warnings) for at least a day to find hostnames the rule missed. Resolve any gaps,
   including [Workers](#workers) on your own route. Treat `Host` and `CF-Worker` as diagnostic clues only. A request
   can reach an exposed origin with either header supplied by the caller. Look for callers inside your network too.
   Once the check is enforced, their failures are counted without a line of their own.
4. Set `CF_ORIGIN_ENFORCE=true`. To go back, set it to `false`.

By default a declared address is no answer. During the first three steps the bare call would return `undefined` for
requests without a valid secret, and [`bucket()`](#rate-limit-keys) would count all visitors behind one proxy together.
`untilEnforced: 'accept-declared'` is for an app that already has traffic. Until the check is enforced, the bare call
also returns declared addresses, and `bucket()` counts as with `declaredBuckets: 'address'`. Anyone who can reach the
app past the proxy can choose the address during that time. `within()` still needs a checked address, and [private
addresses](#private-answers) are still rejected by default. Once the check is enforced, the option has no effect. It
needs a chain with exactly one secret, given by `originSecretFromEnv()`.

To rotate, keep both variables set the whole time.

1. Put a fresh value into the variable the rule doesn't use and restart. The app accepts both values.
2. Switch the rule to the fresh value and wait until requests arrive with it.
3. Replace the retired value with another fresh one and restart. Until then the app accepts the retired value. Send it
   to the app and check that the request is refused.

If you don't need the switch, give the secret as `{ header: 'x-origin-auth', value: fromEnv('CF_ORIGIN_SECRET') }`. It
is enforced unless you add `enforce: false`. Remove `untilEnforced`, which needs the switch. Any unset variable of
`fromEnv()` gives `'secret-unset'`, even during a rotation.

Anything that records or forwards request headers can leak the secret. Redact it in logs, error trackers,
Cloudflare Logpush and Instant Logs. Avoid copying all incoming headers into outbound requests, Worker subrequests
or Next.js rewrites to another host.

### Workers

A Worker on your route is part of what you trust. In requests measured at an origin, `fetch(request)` and
`fetch(new Request(request))` preserved the secret and both address records. A fresh request to the same zone can
lose the secret. The library treats an absent enforced secret as `'secret-failed'`. Preserve it only for requests
to your verified origin, and never log or echo it.

A same-zone Worker can change `X-Real-IP` on a fresh request and affect both `cf-connecting-ip` and Cloudflare's
`X-Forwarded-For` entry. Agreement between those fields cannot detect that change.

A Worker on another zone can be on another account, on another zone of yours or on `workers.dev`. Requests through a
proxied hostname can carry the zone's valid secret and the shared address `2a06:98c0:3600::103`. When `cloudflare()`,
`cloudflareTunnel()` or `'cloudflare-worker'` gives that address as the answer, it is `'declared'`. The bare call
returns `undefined` and `within()` is false. Before the secret is enforced, [`untilEnforced`](#rolling-out-the-secret)
makes the bare call return the address, even with a valid secret. By default these requests share their peer's bucket or
`declared` without a peer key. With [`declaredBuckets: 'address'`](#rate-limit-keys) and the default prefix they share
`declared:2a06:98c0:3600::/64`. A failed report-only secret puts a known answer in an unverified bucket instead. An
unknown result keeps its `unknown:<reason>` bucket.

Warnings can include `CF-Worker`, such as a zone name or a `workers.dev` subdomain. The label can vary across
accounts. It does not get its own rate-limit key or establish who called the origin.

### `at`, `'loopback'` and `'unix'`

A proxy's `at` can anchor the answer when every entry is a single address (/32 or /128) or within loopback, or when
`at` is `'unix'`. A mixed list such as a /32 plus a /16 cannot anchor because other callers can share the /16.
A pinned address identifies the proxy only if nothing else on the network can use that address.

Loopback includes other local processes, SSH port forwarding, socat, Tailscale Serve or Funnel, a local cloudflared
and rootless Docker port forwarding. Any of them could connect in place of the proxy. `describe()` flags this
assumption.

### A Unix socket

`at: 'unix'` is valid only on the innermost hop, by itself. Listen only on that socket and restrict its file
permissions to the proxy's user.

The library counts these peers as the Unix socket:

- An open `node:net` socket without an address, which is how Node.js and Bun's `node:http` show a Unix connection.
  It can be the request's own socket or one passed as `peer`. A Node.js request read while its socket was open
  keeps that answer after the socket closes, as Node.js keeps a TCP address it read. The answer stays with the object
  passed, so pass the same one each time, such as Koa's `ctx.req` or Fastify's `request.raw`. A socket passed as
  `peer` is read afresh each time, so once it closes it gives `'no-peer'`.
- Deno's `info.remoteAddr` with `transport: 'unix'`.
- A `peer` of `null` or `undefined`, or an object without an address, `transport`, `destroyed` or `localPort`.
  Bun's `requestIP()` and Hono's `getConnInfo(c).remote` give these on a Unix socket.

Anything else gives `'no-peer'`, or fails the check if it has an address. A request whose socket closed before the
library first read it gives `'no-peer'`. A TCP client that resets can look the same, so the library refuses both. Read
the peer before the first `await`. A Node.js request without a socket, a `peer` that is a string or a number, and a
Fetch request with no `peer` key never count.

A stream that `node:http` gets through `emit('connection')`, such as a multiplexer's channel, isn't a socket and gives
`'no-peer'`, even when it carries the Unix connection. `node:https` and `node:http2` wrap such a stream in a socket of
their own, which counts as the Unix socket whatever the stream carries. Pass the underlying socket as `peer` with any
of these servers. `node:https` and `node:http2` are also safe when they get only connections from the Unix listener.

Bun's `requestIP()` returns `null` on a closed TCP request too, so on Bun the library can't tell a TCP client that
closed its connection from the proxy. Listening only on the socket is what keeps the check sound there. Hono's
`getConnInfo(c).remote` on Node.js copies only the address and has the same limit. Pass the Node.js request instead,
`clientIp(c.env.incoming)`, which keeps its first answer after the connection closes.

A Unix connection cannot satisfy a loopback check. For a live Unix socket Node.js and Deno give
`'peer-check-failed'` under `at: 'loopback'`, and Bun's `null` gives `'no-peer'`. Both outcomes refuse the address.
The direct chain `[]` also gives `'no-peer'` on Unix.

### More than one proxy

List both proxies in `chain` with the outer one first. Use the [call for your runtime](#where-the-peer-exists).
On Node.js, `clientIp.explain(req).trace` shows how the library checks each hop.

When the peer is available, the library checks it against the inner proxy's `at` if configured. It then reads
the inner proxy's record of the outer proxy's address and checks it against the outer proxy's `at`. The outer
proxy's record gives the visitor.

The answer is `'checked'` when a valid [origin secret](#a-secret-your-proxy-sets) vouches for the outer proxy. The
[shared Worker address](#workers) stays `'declared'` even then. A failed enforced secret gives `'secret-failed'`.
A failed [report-only](#rolling-out-the-secret) secret makes an otherwise known answer `'declared'`. For an outer
proxy without a secret, both proxies' addresses have to pass an `at` that [anchors](#at-loopback-and-unix).
A valid secret on the inner proxy can stand in for its peer.

Cloudflare in front of Traefik, Caddy or nginx on the app's host needs the secret, because
[every Cloudflare customer shares its ranges](#is-your-origin-locked-to-cloudflare). Set it up as in
[Rolling out the secret](#rolling-out-the-secret).

```ts
import { cloudflare, createClientIp, fromEnv, traefik } from '@kldzj/client-ip';

const clientIp = createClientIp({
  chain: [
    cloudflare({ originSecret: { header: 'x-origin-auth', value: fromEnv('CF_ORIGIN_SECRET') } }),
    traefik({ at: 'loopback' }),
  ],
});
```

| Inner proxy | Inner proxy setting | Hop 2 |
|---|---|---|
| Traefik | Cloudflare's ranges in the entry point's `forwardedHeaders.trustedIPs` | `traefik({ at: 'loopback' })` |
| Caddy | Cloudflare's ranges in `trusted_proxies` | `caddy({ at: 'loopback' })` |
| nginx | `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` with `$remote_addr` unchanged | `proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' })` |
| nginx | realip with `set_real_ip_from` for each Cloudflare range and `real_ip_header CF-Connecting-IP;`, plus `proxy_set_header X-Real-IP $realip_remote_addr;` | `proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })` |

With these settings the inner proxy records Cloudflare's address and keeps Cloudflare's `X-Forwarded-For` entry for
the [comparison](#each-named-hop-assumes). Without its setting, Traefik or Caddy replaces the list, which skips the
comparison. If nginx records `$remote_addr` after realip changed it, or the first nginx row lacks its `X-Forwarded-For`
line, the visitor's address stands where Cloudflare's should be, and the library warns [`misconfigured`](#warnings).
In each of these cases `cf-connecting-ip` still arrives, and the secret keeps the answer checked. The second nginx row
without its `X-Real-IP` line gives `'missing'`.

`at: 'loopback'` refuses a peer outside loopback, such as Cloudflare connecting to the app directly, even with the
secret. Other local processes and port forwarders [pass it](#at-loopback-and-unix). With the inner proxy in Docker,
give hop 2 its pinned address, as in [Docker](#docker). On a runtime without a peer the secret alone vouches.
See [App Router behind Cloudflare and Traefik](#app-router-behind-cloudflare-and-traefik) for a TCP load balancer
between the proxies.

On 2026-12-14 these four setups gave checked answers for live IPv4 and IPv6 visitors through Cloudflare, with and
without a Worker that passes the request on with `fetch(request)`, using Traefik 3.8.2, Caddy 2.11.9 and nginx 1.30.9
on the app's host. Those chains had no inner `at`. For requests through a proxy that connects over loopback, the
chains above give the same answers.

A load balancer at a fixed address needs no secret. With nginx pinned in [Docker](#docker) behind it, the peer vouches
for both proxies.

```ts
import { createClientIp, proxy } from '@kldzj/client-ip';

const clientIp = createClientIp({
  chain: [
    proxy({ name: 'load balancer', writes: 'x-forwarded-for', at: '192.0.2.10' }),
    proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '172.18.0.2' }),
  ],
});
```

Hop 1's `at` has to name the addresses the inner proxy records for the load balancer, and nothing else may reach the
inner proxy from them. The [bridge gateway](#docker), which clients of a published port can arrive as, fails this, so
put the load balancer on the bridge at a pinned address of its own. Outgoing addresses that a managed load balancer
shares with other customers fail it too. The load balancer also has to record the address that connected to it on every
request. One that passes a visitor's list on unchanged, as HAProxy's `if-none` can, lets the visitor choose the answer.

Hop 1's `writes` names the header the load balancer writes. In the rows below it appends to `X-Forwarded-For`, except
in the `option forwarded` row, where it writes `Forwarded`. If it adds the source port, IPv6 addresses need brackets,
as in `[2001:db8::1]:443`, or the port is read as part of the address.

| Inner proxy in Docker | Inner proxy setting | Hop 2 |
|---|---|---|
| nginx | `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;` with `$remote_addr` unchanged | `proxy({ name: 'nginx', writes: 'x-forwarded-for', at: '172.18.0.2' })` |
| nginx | realip with `set_real_ip_from 192.0.2.10;` and `real_ip_header X-Forwarded-For;`, plus `proxy_set_header X-Real-IP $realip_remote_addr;` | `proxy({ name: 'nginx', writes: 'x-real-ip', at: '172.18.0.2' })` |
| Traefik | The load balancer's address in the entry point's `forwardedHeaders.trustedIPs` | `traefik({ at: '172.18.0.2' })` |
| Caddy | The load balancer's address in `trusted_proxies` | `caddy({ at: '172.18.0.2' })` |
| HAProxy | `option forwardfor` without `if-none` or `except` | `proxy({ name: 'haproxy', writes: 'x-forwarded-for', at: '172.18.0.2' })` |
| HAProxy | `option forwarded` | `proxy({ name: 'haproxy', writes: 'forwarded', at: '172.18.0.2' })` |

Without the setting, Traefik and Caddy replace the list and the answer is `'missing'`. If nginx records
`$remote_addr` after realip changed it, the visitor stands where the load balancer's address should be, which gives
`'hop-check-failed'`. These rows were checked in Docker with a test client at a fixed address in place of the load
balancer, on the versions under [Docker](#docker).

### When the proxy's address changes

An ingress controller in Kubernetes gets a new address whenever its Pod is replaced, so `at` has to name the ranges
the network plugin gives Pods. Every other Pod in those ranges could connect in the ingress's place. Something else
has to keep them out, or prove which requests came through the ingress.

Both examples take those ranges from `INGRESS_RANGES`, separated by commas, and read the last `X-Forwarded-For`
entry, which the ingress writes. A missing or malformed variable makes `ipRanges()` throw, and the app stops at
startup. If the ingress is Traefik or Caddy, `traefik()` or `caddy()` take the same `at` and `originSecret`.

A NetworkPolicy can let only the ingress controller's Pods reach the app.

```ts
import { createClientIp, ipRanges, proxy } from '@kldzj/client-ip';

// INGRESS_RANGES=10.42.0.0/16, the cluster's Pod CIDR
const clientIp = createClientIp({
  chain: [proxy({ name: 'ingress', writes: 'x-forwarded-for', at: ipRanges(process.env.INGRESS_RANGES!) })],
});
```

```yaml
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: my-app-from-ingress
  namespace: my-app
spec:
  podSelector:
    matchLabels:
      app: my-app
  policyTypes: [Ingress]
  ingress:
    - from:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: ingress-system
          podSelector:
            matchLabels:
              app.kubernetes.io/name: ingress-controller
      ports:
        - protocol: TCP
          port: 8080
```

Replace the names and labels with your own. Set `port` to the port the app's container listens on. A NetworkPolicy
matches that port, whatever port the Service exposes. Both selectors sit in one `from` entry, so the rest of the
controller's namespace stays out. The policy needs a network plugin that enforces NetworkPolicy. Without such a plugin
the policy is stored and ignored, so check that a request to the app's Pod IP from a Pod in another namespace fails.

The Pod range can't [anchor the hop](#at-loopback-and-unix). `explain()` shows the visitor's address as
[`'declared'`](#checked-and-declared). The bare call returns `undefined`, `within()` is false and the instance warns
[`never-checked`](#warnings). When the app sees the ingress Pod at `10.42.0.5`, visitors through that Pod share
the bucket `peer:10.42.0.5` by default.

Check that other policies keep the same restrictions. Keep workloads that use host networking off the app's node
and drop `NET_RAW` from all Pods on the app's and controller's nodes (see [Docker](#docker)). Other Pods could
otherwise choose the visitor's address.

If you can enforce that isolation, you can count by visitor address with
[`declaredBuckets: 'address'`](#using-declared-addresses) alongside `chain`. A Pod that can bypass the ingress
could then change the forwarded address on every request to evade the limit.

For checked answers, have the ingress set an [origin secret](#a-secret-your-proxy-sets) on every request and replace any
copy the visitor sends. The secret crosses the cluster network in plain HTTP unless you secure the connection to the
app. Call `describe()` at startup, as in [Quick start](#quick-start), so an unset `INGRESS_SECRET` stops the app there
too.

```ts
import { createClientIp, fromEnv, ipRanges, proxy } from '@kldzj/client-ip';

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
```

Other Pods can still reach the app. A request without the header or with a wrong one gets `unknown` with reason
`'secret-failed'`.

Both chains ran in a local k3s v1.35.5+k3s1 cluster (k3d 5.9.0) with its bundled Traefik 3.6.13 and NetworkPolicy
controller, and Node.js 22.24.0 in the app's Pods. A public load balancer, PROXY protocol and other network plugins
weren't part of the check.

The ingress also has to see the visitor. In that cluster, Traefik behind a NodePort with
`externalTrafficPolicy: Cluster` recorded an address of its own node, and the app warned
[`private-answer`](#warnings). With `Local` it recorded the outside caller. A load balancer in front can pass the
visitor with PROXY protocol instead, trusted only from that load balancer (see
[Each named hop assumes](#each-named-hop-assumes)). [In-cluster calls](#in-cluster-calls) covers Pods that call a
NodePort.

### Private answers

A private, loopback, link-local or CGNAT address might identify a gateway. The bare call and `within()` reject
it by default, even if `explain()` shows `'checked'`. The first occurrence warns [`private-answer`](#warnings),
or `proxy-suspected` when the forwarding headers on a direct private or loopback connection suggest a proxy.
For checked answers, `bucket()` still uses the address key. Many visitors may share that key. Declared answers
follow the [declared bucket policy](#rate-limit-keys).

Use `privateVisitors: true` only when these are real visitor addresses, as on a LAN or VPN. The answer must still be
checked, except [while `untilEnforced` applies](#rolling-out-the-secret). A checked `'next-dev'` loopback address works
without this option.

## Each named hop assumes

These are the conditions the readers depend on. A request alone cannot establish that the infrastructure meets
them. The [examples](#find-your-setup) cover only the paths listed there.

| Hop | Required behaviour | What to watch for |
|---|---|---|
| `'traefik'` | Traefik appends its peer to `X-Forwarded-For`. For an earlier proxy, include only trusted sources in `forwardedHeaders.trustedIPs` so Traefik preserves the earlier entries. | `forwardedHeaders.notAppendXForwardedFor: true` or a Headers middleware that replaces or deletes the list can lose a record. Restrict PROXY protocol to the load balancer with `proxyProtocol.trustedIPs`. Never use `proxyProtocol.insecure: true`. |
| `'caddy'` | Use `reverse_proxy` with default headers. Include an earlier proxy in `trusted_proxies` to preserve its entries. | Avoid rewriting `X-Forwarded-For` with `header_up`. When Caddy receives a trusted Unix connection it has no peer address to append. Caddy connecting to the app over Unix is a separate choice. Restrict a PROXY protocol listener with `listener_wrappers { proxy_protocol { allow <lb> } }`. |
| `proxy()` with nginx | Use `$proxy_add_x_forwarded_for` with `$remote_addr` unchanged. For PROXY protocol, trust only the load balancer with `real_ip_header proxy_protocol` and `set_real_ip_from <lb>`. | realip from another header can replace the peer with the visitor. To keep both hops, preserve the earlier list and set `X-Real-IP` to `$realip_remote_addr`, the original peer. |
| `proxy()` with a single-address header | Replace it on every request, e.g. nginx `proxy_set_header` with the original peer or HAProxy `http-request set-header` with `src` unchanged. | A second line from `add-header` gives `'not-single'`. Keeping an existing header lets the caller supply the value. |
| `proxy()` with HAProxy | Use `option forwardfor` for `X-Forwarded-For` or `option forwarded` for RFC 7239. With a load balancer, limit PROXY protocol to its source, e.g. `tcp-request connection expect-proxy layer4 if { src <lb> }`. | `if-none` can leave a caller's header intact. `except` omits the entry for those sources. Never put `accept-proxy` on a public bind. |
| `'cloudflare'` | The edge supplies `CF-Connecting-IP`, strips the visitor's `X-Real-IP` and appends the visitor to `X-Forwarded-For`. A Transform Rule must overwrite the [origin secret](#rolling-out-the-secret) header for a checked result. | “Remove visitor IP headers” can remove `cf-connecting-ip` while leaving `cf-ray` and the address in the forwarded list. The reader needs `cf-connecting-ip` and reports `'missing'` without it. Review [Workers](#workers) on the route. |
| `'cloudflare-tunnel'` | Only public hostnames route through cloudflared to the app. The reader expects cloudflared to add no entry to `X-Forwarded-For`. | Do not rely on cloudflared's address if a private route can also reach the app. WARP-to-Tunnel private routing remains unverified. |
| `'cloudflare-worker'` | Only a deployed Worker receiving requests directly from the edge should rely on `cf-connecting-ip`. At first use the library requires `navigator.userAgent === 'Cloudflare-Workers'`. | `wrangler dev`, Miniflare and local workerd also pass this check, so keep them away from real traffic. The [shared Worker address](#workers) is declared. |
| `'vercel'` | The reader assumes Vercel is the only way in, with nothing in front. It compares `x-real-ip` with the single `x-forwarded-for` entry and, when present, `x-vercel-forwarded-for`. | An upstream proxy can change these headers. Another Vercel deployment can relay requests that [carry its own visitors' addresses](#other-proxies-and-platforms). |
| `'next-dev'` | Use `next dev -H 127.0.0.1` with `localhost` or `127.0.0.1`. | Development only. Check the [host and request metadata](#next-dev). |

For `cloudflare()` and `cloudflareTunnel()`, the library compares `cf-connecting-ip` with Cloudflare's
`X-Forwarded-For` entry when available. A mismatch gives `'conflict'`. If an inner proxy dropped the earlier entry,
a valid origin header can still give a checked answer. Look for the comparison or a skipped check in
`explain().trace`. If a group without a peer identified the edge by its range in the list, a missing visitor entry
also gives `'conflict'`.

The reader ignores `True-Client-IP` and `CF-Pseudo-IPv4`. With Pseudo IPv4 “Overwrite headers”, a Class E
`cf-connecting-ip` (`240.0.0.0/4`) tells it to read the real IPv6 address from `cf-connecting-ipv6`. An absent
IPv6 header then gives `'missing'`. When `cf-connecting-ip` already contains IPv6 it is used directly. Verify the
actual headers before relying on “Add header” mode.

### `next dev`

`'next-dev'` requires `NODE_ENV=development` at creation and again at first use. A checked request needs all of the
following.

- `X-Forwarded-For` has exactly one entry, a loopback address.
- `Host` is `localhost`, `127.0.0.1` or `[::1]`, optionally with a port. An IPv4-only listener cannot accept an IPv6
  connection.
- `Sec-Fetch-Site`, when sent, is `same-origin` or `none`.
- `Origin` and `Referer`, when sent, use HTTP or HTTPS on a loopback host.

With one valid address, a different host, cross-site metadata or a non-loopback address makes the answer
`'declared'`. The handler still receives the request. The bare call gives `undefined`, and `within()` and
`internal()` give `false`. A missing entry gives `'missing'` and multiple entries give `'not-single'`.

Next.js can keep an incoming `X-Forwarded-For`. Bind to `127.0.0.1` and keep the listener off the LAN. Avoid
TCP forwarders (including SSH and editor port forwarding), public development tunnels and proxies that rewrite
`Host`. They can make remote traffic look local. Requests without Fetch Metadata, `Origin` or `Referer` can pass
the loopback checks. The absence of those headers tells you nothing about which page initiated a request.

Publishing a Docker port also changes the path. In local tests, a request from host loopback reached the container
as the bridge gateway and gave a declared answer. Never serve real traffic with `next dev`.

## Other proxies and platforms

At first use, `'vercel'` requires all three conditions together.

- `VERCEL` is exactly `1`.
- `VERCEL_ENV` is `production` or `preview`.
- `VERCEL_REGION` is set and nonempty.

In local checks, `vercel dev` set all three variables but `VERCEL_ENV` was neither `production` nor `preview`.
With a pulled production environment, `next start` lacked a region. A failed check gives
`'not-on-platform'` on requests and a configuration error from `describe()`. Passing the check cannot establish
the request's route.

A live check ran `'vercel'` in Node.js and Edge functions and in middleware. Requests reached it over IPv4, directly and
from a project on a second, independent Vercel account. That project relayed them with fetches from its Node.js and Edge
functions and its middleware, and with rewrites in `vercel.json` and in middleware. The test client and the other
project put addresses of their own choosing in `x-real-ip`, `x-forwarded-for` and `x-vercel-forwarded-for`. The client
also sent addresses in `forwarded`, `true-client-ip`, `x-client-ip` and `x-vercel-proxied-for` on its direct requests,
and the other project added them to its relays through Edge functions, middleware rewrites and `vercel.json` header
transforms. None of these addresses became the answer. A proxy in front of Vercel wasn't part of the check.

A fetch made on the other project's Node.js runtime, in a function or in middleware, came from the outbound address of
the code that made it. When another Vercel deployment relays a request to yours through an Edge function or a rewrite,
your app gets the address of that deployment's visitor, as Vercel measured it, and the answer is `'checked'`. The
relaying deployment can set the rest of the request and can read your response. A rate limit or block on that address
then applies to that visitor.

For other proxies use `proxy({ name, writes, at, originSecret })` with the header your configuration actually
writes.

- Fastly can keep a visitor's `Fastly-Client-IP`. Require replacement at the first visit and an origin
  secret. Do not rely on `X-Forwarded-For` being appended on non-TLS connections.
- Azure Front Door can pass an untrusted `X-Azure-ClientIP`. Check which socket or forwarded address is written,
  and use a separate origin secret. The visible `X-Azure-FDID` cannot serve as one.
- CloudFront, Akamai and AWS ALB have no verified setup here. A subnet alone cannot anchor a proxy, even if an
  external access policy restricts who can connect. `proxy()` has no `exclusive` option.

A chain that writes `fastly-client-ip` or `x-azure-clientip` gets a [`header-pitfall`](#warnings) warning at first use.

### Fly.io

Choose by the handler in `fly.toml`. These examples follow Fly's documentation and haven't been verified on a Fly
deployment.

With `[http_service]` or the `http` handler, [`Fly-Client-IP`](https://docs.fly.io/networking/request-headers)
names whoever connected to Fly Proxy. If visitors connect directly to Fly, read that one header.

```ts
import { createClientIp, proxy } from '@kldzj/client-ip';

const clientIp = createClientIp({
  chain: [proxy({ name: 'Fly Proxy', writes: 'fly-client-ip' })],
});
```

Use the [call for your runtime](#where-the-peer-exists). The library can't check who wrote this header.
Expect a [`never-checked`](#warnings) warning. On Node.js, a valid visitor gives `trust: 'declared'` in
`clientIp.explain(req)`. The bare call returns `undefined` and `within()` returns `false`. By default
`bucket()` groups visitors by the peer your app sees. Without a peer key they all share `declared`.

If only Fly Proxy can reach the app, you can count by `Fly-Client-IP` with
[`declaredBuckets: 'address'`](#using-declared-addresses) alongside `chain`. A caller that can bypass Fly Proxy can
rotate the header to evade the limit. Fly's Machine environment variables say where the app runs but nothing
about the route a request took, so they can't vouch for the header.

If another proxy sits in front of Fly, the header names that proxy. Don't pair the header with the last
`X-Forwarded-For` entry or fall back to that entry. Fly documents it as one of your app's own IP addresses.

With no handlers, Fly forwards the TCP stream unchanged. To carry the source address, use Fly's
[`proxy_proto` handler](https://docs.fly.io/networking/services) if you can restrict the receiving listener
to Fly Proxy. For example, this TCP service sends PROXY v2 to the [Node.js listener above](#proxy-protocol-on-nodejs).

```toml
[[services]]
  protocol = "tcp"
  internal_port = 8080

  [[services.ports]]
    port = 5000
    handlers = ["proxy_proto"]
    proxy_proto_options = { version = "v2" }
```

Omit `proxy_proto_options` for v1. This port uses IPv6 or a dedicated IPv4 address and leaves TLS to your app, and
the Node.js example speaks plain HTTP. Verify the immediate peer at the listener before setting `from`. Your app's
public IP is where visitors connect to. It doesn't belong in `from`. If you can't isolate the sender, leave the
visitor unknown. Fly's service checks haven't been tried against this listener. A strict listener closes every
connection that doesn't start with a PROXY header. Confirm that your checks pass.

## Next.js

On [Vercel](#platforms) with nothing in front, use `chain: ['vercel']`. If you host Next.js yourself, check
which router handles the request. App Router exposes no socket. See
[App Router behind Cloudflare and Traefik](#app-router-behind-cloudflare-and-traefik) for a production setup.

In a Pages Router API route, `clientIp(req)` can read the socket. On direct loopback requests to production builds
of Next.js 15.5.29 and 16.5.1, Next.js filled in `X-Forwarded-For` with the peer address. With `chain: []` the socket
supplies the address, and the [private address policy](#private-answers) applies as on any direct connection.
[`proxy-suspected`](#warnings) stays silent when the only forwarding header is one `X-Forwarded-For` entry equal to the
peer. A proxy you haven't declared sends the same header when its client connects from the peer's address, such as curl
on loopback through nginx on the same host. The warning appears once the proxy forwards a request from another address.

For a local development App Router project, run `next dev -H 127.0.0.1` with `ADMIN_IPS=127.0.0.1`. The
[development checks](#next-dev) apply. This example uses your own `limiter` and `log` and keeps the instance in a
separate module so the route file exports only its handler.

```ts
// lib/client-ip.ts for next dev only
import { createClientIp, rangesFromEnv } from '@kldzj/client-ip';

export const clientIp = createClientIp({ chain: ['next-dev'] });
export const adminIps = rangesFromEnv('ADMIN_IPS');
```

```ts
// app/api/report/route.ts
import { adminIps, clientIp } from '../../../lib/client-ip';

export async function POST(request: Request) {
  await limiter.consume(clientIp.bucket(request));
  if (!clientIp.within(request, adminIps)) return new Response(null, { status: 403 });
  log.info({ client: clientIp.explain(request).summary });
  return new Response(null, { status: 204 });
}
```

Before building for deployment, replace the development chain with the chain for your actual path and set the
deployed allowlist. `'next-dev'` is refused outside development. App Router exposes no socket peer, so the
loopback chain from [Quick start](#quick-start) would give only declared addresses in this route. They would all
share the `declared` bucket by default. A proxy chain here needs [a secret the proxy sets](#a-secret-your-proxy-sets)
to give checked answers.

Call `describe()` at startup to check the configuration. In `instrumentation.ts`, import the following module
inside `register()` when `process.env.NEXT_RUNTIME === 'nodejs'`.

```ts
// instrumentation-node.ts
import { clientIp } from './lib/client-ip';

try {
  console.info(clientIp.describe());
} catch (error) {
  console.error(String(error));
  process.exit(1);
}
```

- Next.js only logs an error thrown in `instrumentation.ts` and keeps running. `process.exit(1)` is what stops it.
- `createClientIp()` validates the chain immediately. Secret functions and platform checks run on the first
  `describe()` or request and keep their result. Restart the process to pick up a new value.
- `rangesFromEnv()` reads on first use. Create allowlists in the module imported at startup, so `describe()` checks
  them. Edge middleware has a separate global scope. Allowlists created only there need their own checks.
- In middleware or `proxy.ts`, use `NextResponse.next({ request: { headers } })` to forward request headers.
  `NextResponse.next({ headers })` sends them to the client and can expose a secret.
- Run `within()` where the data is read. A layout can be reused across navigations.

### App Router behind Cloudflare and Traefik

This production example assumes the path visitor → Cloudflare → TCP load balancer → Traefik → Next.js App Router.
Until `CF_ORIGIN_SECRET` is set, `refuses()` is true for every request. During a rollout, keep the `lib/client-ip.ts`
from [Rolling out the secret](#rolling-out-the-secret) instead. The rest of this section works with either file.

```ts
// lib/client-ip.ts
import { createClientIp, cloudflare, fromEnv, traefik } from '@kldzj/client-ip';

export const clientIp = createClientIp({
  chain: [
    cloudflare({ originSecret: { header: 'x-origin-auth', value: fromEnv('CF_ORIGIN_SECRET') } }),
    traefik(),
  ],
});
```

- Scope a [Cloudflare Transform Rule](#rolling-out-the-secret) to the app's hostnames. Use *Set static* to replace
  any incoming `x-origin-auth` with the secret. Use Full (strict) TLS to the origin and secure the path to the app.
- Have the TCP load balancer send Cloudflare's edge address to Traefik with PROXY protocol. It adds no HTTP record.
  Traefik consumes the PROXY record, so the load balancer stays out of `chain`.
- On Traefik's entry point, limit `proxyProtocol.trustedIPs` to the load balancer and `forwardedHeaders.trustedIPs`
  to Cloudflare's ranges. Traefik must keep the secret and Cloudflare's forwarded entry and append the edge address.

App Router exposes no socket peer, so the library can't check Traefik's address against `at`. Put `originSecret`
on the hop that sets the header. Here Cloudflare vouches for the visitor. If Traefik set the value that this
configuration attributes to Cloudflare, even a request that bypassed Cloudflare could get a `'checked'` answer.

Compare `clientIp.explain(request).trace` with the address records on your path. `X-Forwarded-For` should end in
the visitor followed by the Cloudflare edge, for example `198.51.100.7, 173.245.48.1`. When `CF-Connecting-IP`
matches the visitor, look for this line under hop 1.

```text
its x-forwarded-for[-2] agrees ✓
```

For this checked visitor, `clientIp(request)` and `clientIp.bucket(request)` both return `198.51.100.7`
without any `declaredBuckets` option. A missing origin secret header gives `unknown:secret-failed`.
With a valid secret, conflicting visitor records give `unknown:conflict`. If Traefik drops Cloudflare's
forwarded entry, the trace shows a skipped comparison and the secret can still give a checked answer.

Call [`refuses()`](#the-instance) in `proxy.ts` to answer 403 before a page or route runs. In Next.js 15 the file is
`middleware.ts` and the function `middleware`.

```ts
// proxy.ts
import { clientIp } from './lib/client-ip';

// called without passing Cloudflare, and open to anyone who can reach the app
const exempt = new Set(['/api/health']);

export function proxy(request: Request) {
  if (exempt.has(new URL(request.url).pathname)) return;
  if (clientIp.refuses(request)) return new Response('Forbidden', { status: 403 });
}

export const config = { matcher: ['/((?!_next/static/).*)'] };
```

Nothing checks a path that the matcher leaves out. Here it leaves out only the build's static files, which are public
anyway. Keep the exempt paths as few as possible too. A job among them needs a check of its own, as in
[In-cluster calls](#in-cluster-calls).

Next.js buffers the request bodies of all paths the matcher covers and cuts them off at 10 MB. For larger uploads, raise
`experimental.proxyClientMaxBodySize` (`middlewareClientMaxBodySize` in Next.js 15). If a route has to stream its
uploads, add the route to the matcher's exceptions, such as `_next/static/|api/upload$`. It is then unprotected until it
calls `refuses()` itself. This example uses your own `saveUpload`.

```ts
// app/api/upload/route.ts
import { clientIp } from '../../../lib/client-ip';

export async function POST(request: Request) {
  // proxy.ts doesn't run here
  if (clientIp.refuses(request)) return new Response('Forbidden', { status: 403 });
  await saveUpload(request);
  return new Response(null, { status: 204 });
}
```

- The image optimizer fetches local files through the middleware without any headers. Imported images work because the
  matcher leaves out `_next/static/`. For files in `public/`, `next/image` fails unless their paths are left out too.
- If `proxy.ts` removes the secret before it forwards the request headers, `refuses()` in a route refuses valid requests
  as well. So does the check of the page that Next.js fetches from itself after a server action redirects.

## In-cluster calls

Apart from a checked `'next-dev'` loopback answer, `clientIp.internal(request)` requires a `proxies({ at })` group. It
recognises records that end inside the group's range without evidence of the outermost hop. Evidence includes that hop's
secret header, unless the secret is [off](#rolling-out-the-secret), and, for Cloudflare, `cf-connecting-ip` or `cf-ray`.
If the records end there with any of those headers present, the group reports `'missing'`. An enforced secret failure
takes precedence.

An internal result is declared. Always authenticate the caller separately. A caller that can reach the app's
port, or a load balancer that changes the apparent source, can make external traffic look internal. Check NodePort,
LoadBalancer, `hostPort`, source address translation and PROXY protocol settings on the actual path.

[`refuses()`](#the-instance) therefore refuses an internal result too if an enforced secret is missing. To let your own
services in, write `!clientIp.internal(request) && clientIp.refuses(request)`. That is safe only if every outside
request passes a proxy that appends the caller's real address to `X-Forwarded-For`. An exposed port or translated source
address breaks it.

In a local Kubernetes test, a Pod that called a NodePort appeared as a node, even with
`externalTrafficPolicy: Local`. [When the proxy's address changes](#when-the-proxys-address-changes) covers what the
ingress sees from outside the cluster.

This example checks a bearer token without a proxy group. Supply your own `cleanUp()` function and keep
`CRON_SECRET` private.

```ts
// app/api/cron/cleanup/route.ts
import { createHash, timingSafeEqual } from 'node:crypto';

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
```

## Address ranges

`ipRanges()` turns addresses, CIDRs and named sets into ranges you can test an address against. A string may hold
several entries, separated by commas. The sets are `'cloudflare'`, Cloudflare's published ranges as of the date in
the label, and `'private'`, `'loopback'`, `'link-local'` and `'cgnat'`, the address classes IANA's registries define.
`rangesFromEnv()` reads the same from an environment variable, at first use.

```ts
import { ipRanges, rangesFromEnv } from '@kldzj/client-ip';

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
```

`ipRanges()` throws one `ClientIpConfigError` listing all invalid entries. It rejects CIDRs with host bits set
(`10.0.0.1/8`), zone IDs (`fe80::1%eth0`), leading zeros (`010.0.0.1`), short or hex IPv4 forms (`127.1`,
`0x7f.0.0.1`), ports, brackets and empty entries such as a trailing comma. `cidrs` lists each range once in
canonical form. For example, `::ffff:10.0.0.0/104` becomes `10.0.0.0/8`, and a single address gets a `/32` or
`/128`. When checking an address with `has()`, an IPv6 zone ID is ignored as it would be on a socket peer.

To validate a variable at startup, call `check()` on the returned ranges, or use `describe()` to check every
`rangesFromEnv()` created so far in the same global scope. Both throw a `ClientIpConfigError` on a bad value.
If an unset, empty or invalid variable is first read during a request, `has()` returns `false` and warns at once,
then at most hourly. The result is cached.

The dated address classes and Cloudflare ranges ship with the package. `describe()` prints both dates. There is no
runtime fetch. With a valid origin secret, `cloudflare()` warns [`cloudflare-range-miss`](#warnings) for a global
edge address outside its list. Update the package or add a verified range with `cloudflare({ ranges })`.

## Rate-limit keys

Use `clientIp.bucket(request)` to group requests that should share a limit. If you also need the evidence,
`clientIp.explain(request).bucket` gives the same string as long as the request and peer stay unchanged.
For authenticated endpoints, see [Combining account and network limits](#combining-account-and-network-limits).

The `declaredBuckets` option on `createClientIp()` controls how to count [declared answers](#checked-and-declared).
[`untilEnforced`](#rolling-out-the-secret) uses `'address'` until the secret is enforced.
In both modes, declared traffic has separate buckets and can't spend a checked visitor's allowance. For a known
answer with a failed [report-only secret](#rolling-out-the-secret), use the unverified rows below.

| Outcome | `'peer'` (default) | `'address'` (opt-in) |
|---|---|---|
| Checked | `<key>` | `<key>` |
| Declared with a peer key | `peer:<peer key>` | `declared:<key>` |
| Declared without a peer key | `declared` | `declared:<key>` |
| Failed report-only secret with a peer key | `unverified:peer:<peer key>` | `unverified:<key>` |
| Failed report-only secret without a peer key | `unverified` | `unverified:<key>` |
| Internal | `internal` | `internal` |
| Unknown | `unknown:<reason>` | `unknown:<reason>` |

By default, rotating a declared address can't give a caller a fresh bucket. This holds for known answers with
the same peer key (or none) and the same report-only result. A malformed record can still move a request into an
unknown bucket. If an enforced rule misses a hostname, its visitors can all fall into `unknown:secret-failed`.
Watch for [warnings](#warnings) when rolling out a rule.

On a chain without a Cloudflare hop, anyone can send `CF-Ray`, `CF-Worker` or `CF-Connecting-IP` and be counted under
`unknown:edge-address`. That is one more allowance, which all such requests share. If your proxy removes the three
headers, those requests count under the visitor's address. In nginx, add
`proxy_set_header CF-Ray "";` and the same line for the other two.

The peer is the [socket address](#where-the-peer-exists) or the `peer` you pass in its place. This includes a
[decoded PROXY source](#proxy-protocol-on-nodejs). The library never takes the peer from an HTTP header. A Unix
socket or a missing, lost or invalid address gives no peer key. If a check requires the address, it can still fail
with `'no-peer'` or `'not-an-ip'`.

Grouping by peer is a fallback. Visitors behind one proxy can share a limit. A visitor routed through several proxy
instances can get several limits. For the same report-only result, a caller who bypasses the proxy gets a separate
bucket only if the peer keys differ. A shared NAT or relay, the loopback range, IPv6 prefix grouping or an
equivalent NAT64 address can produce the same key.

`<key>` is the visitor's address key. `Known.key` and `rateLimitKey()` give you that key with the same `ipv6Prefix`.
Using either directly for declared traffic bypasses the bucket policy.

An IPv4 address is its own key. An IPv6 visitor usually holds a whole /64 network and can take a fresh address from
it for every request, so an IPv6 address is keyed by its /64. A NAT64 address (`64:ff9b::/96`) is keyed by the IPv4
address inside it, so IPv4-only visitors behind the same NAT64 gateway keep keys of their own.

```ts
import { rateLimitKey } from '@kldzj/client-ip';

rateLimitKey('198.51.100.7');                          // '198.51.100.7'
rateLimitKey('::ffff:198.51.100.7');                   // '198.51.100.7'
rateLimitKey('2001:db8:1:2:3:4:5:6');                  // '2001:db8:1:2::/64'
rateLimitKey('2001:db8:1:2ff::6', { ipv6Prefix: 56 }); // '2001:db8:1:200::/56'
rateLimitKey('64:ff9b::203.0.113.9');                  // '203.0.113.9'
rateLimitKey('unknown');                               // undefined
```

Some providers give customers a /56 or a /48. A shorter `ipv6Prefix` can catch address rotation across a wider
network but groups more unrelated visitors under one key. Values outside the whole numbers from 1 to 128 throw a
`ClientIpConfigError`.

Use a bare address. A port, brackets, a zone ID (`%eth0`), surrounding spaces or an ambiguous IPv4 form such as
`010.1.1.1` or `127.1` give `undefined`.

Peer keys follow the same rules as visitor keys except for loopback, link-local and unique local addresses. A local process can
connect from 127.0.0.1 like a local proxy, and on Linux from any other address in `127.0.0.0/8`. Every IPv4
loopback peer therefore gets the key `127.0.0.0/8`. A unique local IPv6 peer (`fc00::/7`) or `::1` keeps its full
address. On a private IPv6 network, a proxy and another Pod in its /64 then have separate limits. Where Pods have
global IPv6 addresses, a Pod in the ingress's /64 shares the ingress's peer key. It can then use up the allowance of
every declared visitor that comes through the ingress.

Every host assigns its own link-local address, so all link-local peers share one key, `fe80::/10` for IPv6 and
`169.254.0.0/16` for IPv4. The peer parser drops the zone ID, so `fe80::1%eth0` and `fe80::2%eth1` both give
`peer:fe80::/10`. A proxy that reaches the app over a link-local address therefore shares its peer key with every
other host on that link. Pin it with [`at`](#at-loopback-and-unix) or require an
[origin secret](#a-secret-your-proxy-sets).

On some LANs, hosts choose their own unique local IPv6 addresses through automatic addressing (SLAAC) or set a
static IPv4 address in the subnet. A direct caller on such a LAN can rotate its address and get a fresh peer key for
each one. Pinning the proxy with [`at`](#at-loopback-and-unix) or requiring an
[origin secret](#a-secret-your-proxy-sets) stops that.

A checked [private answer](#private-answers) keeps its address key even when `usable` is false. A checked
[`'next-dev'`](#next-dev) loopback answer also keeps its address key even though `internal()` returns true.
The `internal` bucket is for [group results](#in-cluster-calls) with `kind: 'internal'`.

### Using declared addresses

Suppose you control access to the app but can't change nginx's configuration. If only nginx can reach the app
and it replaces `X-Real-IP` with the visitor's address on every request, you can count by that address.

```ts
import { createClientIp, proxy } from '@kldzj/client-ip';

export const clientIp = createClientIp({
  chain: [proxy({ name: 'nginx', writes: 'x-real-ip' })],
  declaredBuckets: 'address',
});
```

For `X-Real-IP: 198.51.100.7`, the bucket is `declared:198.51.100.7`. Anyone who can reach the app directly can
rotate the header to evade the limit or use up another declared visitor's allowance. The answer stays `'declared'`.

### Combining account and network limits

On an authenticated endpoint, use two independent limits. For example, allow 10 reports per minute per account
and 100 per minute per network. The account limit follows a user across networks. The network limit bounds traffic
across accounts. Give it more room because offices, households and mobile networks can share an address.

Call `explain()` before the first `await`. Use a verified account ID and your app's session and limiter
functions. Share the limiter state across replicas. In your request handler, check both limits before accepting
the report.

```ts
const result = clientIp.explain(request);
const network = `report:network:${result.bucket}`;

const session = await getVerifiedSession(request);
if (!session) return new Response(null, { status: 401 });
if (result.kind !== 'known' || !result.usable) return new Response(null, { status: 403 });

const account = `report:account:${session.user.id}`;
if (!(await accountLimit.allow(account)) || !(await networkLimit.allow(network))) {
  return new Response(null, { status: 429 });
}
```

This endpoint requires a checked, usable address, also [while `untilEnforced`](#rolling-out-the-secret) lets the bare
call return declared ones. A setup that gives only declared answers rejects every request here. Using only a combined
`${userId}:${bucket}` key would give the account a fresh allowance each time its network changes.

## Warnings

Traffic can reveal problems that static checks miss. The default is one `console.warn` line per warning. Pass
`onWarning` to send `ClientIpWarning` objects to your own logger, or `false` to silence this instance.

```ts
import { createClientIp, proxy } from '@kldzj/client-ip';

export const clientIp = createClientIp({
  chain: [proxy({ name: 'nginx', writes: 'x-real-ip', at: 'loopback' })],
  onWarning: (warning) => log.warn({ code: warning.code, reason: warning.reason, count: warning.count }, warning.message),
});
```

| Code | When | How often |
|---|---|---|
| `misconfigured` | A required peer, platform check, secret value or address record failed (`reason`), or an allowlist variable is unset or invalid (`variable`). A valid Cloudflare secret can also preserve an answer despite an unexpected address in the edge's place. | First occurrence, then at most hourly with a count per reason or variable |
| `secret-rule-missing` | An origin header failed. Cloudflare hops look for `cf-ray` or `cf-connecting-ip` and, when checked, a matching hop address. Failures without those signs are counted only. Other proxies report every failed comparison. | Each secret rule reports up to 10 new `Host` and `CF-Worker` pairs immediately per hour, then an hourly summary of the busiest pairs |
| `cloudflare-range-miss` | The secret was valid, and Cloudflare connected from a global address outside the shipped list | First occurrence, then hourly |
| `private-answer` | A private, loopback, link-local or CGNAT result, except with `privateVisitors: true` or a `'next-dev'` loopback address | First occurrence, then hourly |
| `proxy-suspected` | With private visitors disabled, `[]` saw a private or loopback peer and forwarding headers. Silent when the only forwarding header is one `X-Forwarded-For` entry equal to the peer. [Next.js](#nextjs) adds that entry on a direct request, and so does an undeclared proxy whose client connects from the peer's address, such as curl on loopback through nginx on the same host. | First occurrence, then hourly |
| `edge-address` | A chain without a Cloudflare hop saw `cf-worker`, `cf-ray`, `cf-connecting-ip` or an answer in the shipped Cloudflare ranges. A Worker can be a legitimate client. | Once per `CF-Worker` value (up to 10 immediately per hour), hourly for the other headers, once for an address alone |
| `header-pitfall` | The chain writes `fastly-client-ip` or `x-azure-clientip` | Once, at first use |
| `never-checked` | The instance cannot anchor an answer for this request shape, e.g. a proxy with only a peer check on App Router | Once per instance and request shape |
| `dev-loopback` | The first `'next-dev'` request explains the assumptions for trusting loopback | Once |

`count` tracks occurrences since the last warning for that key. Every call reads the request again, so a failing
request counts once for `refuses()` and once more for `clientIp()`. Warnings are deduplicated across package copies
in one global scope. Edge middleware counts separately. Each code stores at most 1,000 keys and groups further
keys as “other”. Hourly warnings wait for a new occurrence after the interval. There are no timers.

Some diagnostics mask visitor addresses (`198.51.100.x`). Others, including private-address warnings and proxy
or edge diagnostics, can contain full addresses. Treat these logs and `explain()` output as potentially sensitive.

## Testing

`simulate()` from the testing entry point builds the request the declared chain would deliver. Use it to test the
app's wiring. Verify the actual proxy and network path separately. Here the [Quick start](#quick-start) instance
reads the forwarded address only from a loopback peer.

```ts
import assert from 'node:assert/strict';
import { test } from 'node:test';
import { simulate } from '@kldzj/client-ip/testing';
import { clientIp } from '../lib/client-ip.js';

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
```

The direct call above produces a `misconfigured` warning with reason `'peer-check-failed'`. A direct connection
from loopback itself would pass that peer check. The app depends on local isolation.

Pass the returned request and peer together as `clientIp(simulated.request, simulated)`.

| Option | What it does |
|---|---|
| `visitor` | Required. The visitor's address. |
| `server` | Required. `'socket'` returns a peer. `'next'` omits the `peer` key and fills a missing `x-forwarded-for` from the connection address when available. |
| `sends` | The visitor's own headers as ordered `[name, value]` pairs. Duplicates are allowed. |
| `via` | Enter at a hop by number (1 for the outermost), or use `'app'` to go straight to the app. Defaults to 1. |

The simulator gives `cloudflare()` the fixed address `173.245.48.1`. Both Cloudflare edge hops add a `cf-ray`.
An address range supplies its first host (`10.42.0.1` for `10.42.0.0/16`, the network address for a /31 or /127).
A hop covered by a group uses that group's range. Other proxy addresses default to `192.0.2.N`, where *N* is the
hop number. For example, the simulator gives [Fly Proxy](#flyio) the address `192.0.2.1` in the HTTP recipe.
A `proxies()` group adds no members. `'next-dev'` supplies `Host: localhost:3000` if missing. With
`server: 'socket'`, a `'unix'` hop gives a Unix peer.

Use test credentials, because `simulate()` puts the configured origin secret into the request. It refuses an unset
secret, and adds none while [`originSecretFromEnv()`](#rolling-out-the-secret) is off. Keep the output out of logs and
snapshots. The specific `Request` it creates skips platform checks at request time. A copy does not. Configuration
checks still run, including the development requirement when creating a `'next-dev'` instance. `simulate()` throws a
`ClientIpConfigError` when `NODE_ENV` is `production`.

## API

### `createClientIp(options)`

Checks the chain and returns the instance. Every problem in the chain is collected into one
[`ClientIpConfigError`](#errors).

| Option | Type | Default |
|---|---|---|
| `chain` | `readonly Hop[]` in order from visitor to app. With no HTTP proxy hops use `[]` and pass the peer | required |
| `ipv6Prefix` | Groups IPv6 visitors and global IPv6 peers by prefix, 1–128 | `64` |
| `declaredBuckets` | [Count declared answers](#rate-limit-keys) by `'peer'` or `'address'` | `'peer'` |
| `untilEnforced` | `'accept-declared'` lets the bare call return declared addresses [until the secret is enforced](#rolling-out-the-secret) | none |
| `privateVisitors` | Accept private, loopback, link-local and CGNAT answers, for a LAN-only or VPN-only app | `false` |
| `onWarning` | `(warning: ClientIpWarning) => void`, or `false` for none | `console.warn` |

### The instance

The request methods take the request and, where your runtime has one, the peer as `{ peer }`. None throws for
anything a request holds. `describe()` takes no request.

| Method | Returns |
|---|---|
| `clientIp(request, options?)` | The canonical address (RFC 5952, IPv4-mapped as IPv4) for a checked result allowed by the [private address policy](#private-answers). Otherwise `undefined`. [`untilEnforced`](#rolling-out-the-secret) adds declared addresses for a while. |
| `bucket(request, options?)` | The [rate-limit bucket](#rate-limit-keys) for this outcome. |
| `within(request, ranges, options?)` | True only for a checked address that the bare call returns and that is inside `ranges` (an `IpRanges` or `EnvRanges`). |
| `refuses(request, options?)` | True if the request lacks a valid [enforced origin secret](#rolling-out-the-secret) or the variables of `originSecretFromEnv()` are in error. Answer it with 403. |
| `internal(request, options?)` | True for an [internal group result](#in-cluster-calls) or a checked `'next-dev'` loopback answer. It doesn't authenticate the caller. |
| `explain(request, options?)` | [The answer or reason, evidence and bucket](#explain). |
| `describe()` | A configuration summary with assumptions, bucket policy and snapshot dates. |

`refuses()` checks the secret itself. `'no-peer'` and `'edge-address'` [come before](#explain) `'secret-failed'`, so
comparing the reason in `explain()` can miss a request without the secret. With several secrets, each one can refuse.
A report-only secret never does. An [internal group result](#in-cluster-calls) without the secret is refused. A valid
secret with broken address records isn't, and the address is `undefined`.

`explain()` includes declared addresses. Its result is JSON-serialisable. Traces can contain full IP addresses.

`describe()` runs secret functions and platform checks and validates every `rangesFromEnv()` in the same scope.
It throws a `ClientIpConfigError` on failure.

The request may be a Node.js request (`IncomingMessage`, Express, Koa's `ctx.req`, Fastify's `request.raw`, a Pages
Router API route), a Fetch `Request` (`NextRequest`, Hono's `c.req.raw`) or a `Headers` object (Next.js's
`await headers()`). Use the [runtime's peer](#where-the-peer-exists), a `node:net` socket or the result of
[`proxyProtocolPeer()`](#proxyprotocolpeerheader).

Omitting `peer` lets the library read a Node.js request's socket. Fetch requests and `Headers` without a `peer`
key have no socket. Passing `peer: null`, `peer: undefined` or an unrecognised addressless peer explicitly
signals a [lost peer](#where-the-peer-exists). See [Unix sockets](#a-unix-socket) for the exception.

### `proxyProtocolPeer(header)`

Takes a decoded [PROXY protocol](#proxy-protocol-on-nodejs) v1 or v2 header (`ProxyProtocolHeader`), `null` or
`undefined`. Returns `{ address }` with the canonical TCP source IP, including IPv4 for mapped IPv6. Returns
`null` for a missing header, `UNKNOWN`, `LOCAL`, Unix sockets, UDP, or a missing, invalid or unspecified address.
The decoder allows a v1 line to mix address families. A v2 source must match its declared family before
normalisation. The helper relies on the decoder to restrict senders. It never reads HTTP headers.

### Hops

| Hop | Use it for |
|---|---|
| `cloudflare({ originSecret?, ranges? })`, or `'cloudflare'` | Cloudflare's edge, always hop 1. Reads `cf-connecting-ip` and [compares the forwarded entry when available](#each-named-hop-assumes). `ranges` adds global ranges to the shipped list. Only a valid origin secret can anchor this hop. |
| `cloudflareTunnel({ at?, originSecret? })`, or `'cloudflare-tunnel'` | The same edge records through cloudflared, always hop 1. `at` is cloudflared's address. This hop cannot stand immediately outside a group. |
| `traefik({ at?, originSecret? })`, or `'traefik'` | Traefik's appended `X-Forwarded-For` entry. This hop ignores `X-Real-IP`. |
| `caddy({ at?, originSecret? })`, or `'caddy'` | The `X-Forwarded-For` entry Caddy's `reverse_proxy` writes. |
| `proxy({ name, writes, at?, originSecret? })` | Another proxy. Set `writes` to `'x-forwarded-for'`, `'forwarded'`, a single-address header such as `'x-real-ip'` or a `[single, list]` pair. A pair requires both records to agree. |
| `proxies({ at, name? })` | Zero or more proxies in one range, each appending its peer to `X-Forwarded-For`. The group must come last. |
| `'vercel'`, `'cloudflare-worker'`, `'next-dev'` | Each [platform](#each-named-hop-assumes) stands alone as the whole chain. |

`at` names a hop's own addresses. It accepts address ranges as [`ipRanges()`](#address-ranges) does, or the special
values `'unix'` and `'unchecked'`. A group requires a range. Omitting `at` on the innermost proxy or setting it to
`'unchecked'` skips the address check. Without another anchor, anyone who reaches the app can choose the declared
address. A proxy recorded by another hop needs its own range or an explicit `'unchecked'`, unless a group covers it.

A group can cover the immediately preceding proxy when it has no `at` and writes `X-Forwarded-For`. The hop just
outside the group needs its own disjoint range. Groups cannot anchor the chain. For a group without a peer, an
ordinary proxy immediately outside it with its own `at` gives `'no-peer'`, since its own address and its record
cannot be distinguished. See [In-cluster calls](#in-cluster-calls) for internal results.

`originSecret` is `{ header, value, enforce? }` or the result of `originSecretFromEnv()`. The value is a secret, a list
for rotation or a function that returns one of these. The function runs once, at first use. Each value must be base64url
and at least 32 characters long. The incoming header must contain exactly one matching value. A duplicate line is
invalid. The default is `enforce: true`. With `enforce: false`, a failed comparison makes an otherwise known answer
`'declared'` and puts it in an [unverified bucket](#rate-limit-keys) for [rollout](#rolling-out-the-secret).

`fromEnv(name, ...rotation)` returns such a function. It reads the named environment variables at first use.
Messages name the variables and omit their values. An unset, empty or unreadable variable (for example, in Deno
without environment access) gives `'secret-unset'`, even during a rotation or report-only rollout.

`originSecretFromEnv({ header, value, enforce })` reads the secret and the switch that enforces it from the environment.
`value` is the name of a variable or a list of names, and `enforce` is the name of the switch. The
[table of modes](#rolling-out-the-secret) shows how they combine. All variables are read once, at first use, so a build
doesn't need them.

- Deno needs `--allow-env` for the variables.
- On Cloudflare Workers, `process.env` holds them with `nodejs_compat` and a compatibility date from 2025-04-01. The
  library can't tell an unset variable from a missing one there, so leaving all of them unset is an error. Set the
  switch to `false` to keep the check off.
- A name consists of letters, digits and `_`, and doesn't start with a digit. Words such as `true` and `off` are
  refused, because `enforce: process.env.NAME` passes the switch's value. Names and headers that look generated, such as
  `x-proof-a1b2c3d4`, are refused too. Use short words separated by `_`, or by `-` in a header.
- Messages omit the variables' values. If you pass the secret itself as a name, they hide it when it looks generated or
  has lower-case letters. A short secret in capitals is shown, and so is a short one given as `header`.
- All hops of a chain have to come from the same version of this package as `createClientIp()`.

`createClientIp()` checks the chain as a whole. Proxy ranges cannot overlap Cloudflare's edge ranges, and `/0`
is invalid as a hop range. Unknown names can get spelling suggestions. For nginx and HAProxy use `proxy()` with
the actual header configuration.

### `explain()`

Switch on `kind` to distinguish the three possible results. Each has a read-only `bucket` string, a one-line
`summary` and a `trace` showing the summary, each hop, the bucket and any headers deliberately ignored. Quoted
request values are escaped and cut at 64 characters. Origin secret checks show the outcome without revealing the
configured value. For a known answer, `key` is the visitor's [address key](#rate-limit-keys) and can differ from
`bucket`.

| Kind | Fields |
|---|---|
| `'known'` | `ip`, `version` (4 or 6), `key`, `trust` (`'checked'` or `'declared'`), `anchor` when checked (`'peer'`, `'secret'`, `'platform'` or `'dev-loopback'`), `header` (absent for an answer from the peer), and `usable`, which is true for a checked address that the [private address policy](#private-answers) allows. |
| `'internal'` | `origin` gives the apparent source inside your network. Always declared. |
| `'unknown'` | `reason`, `message`, and a `hint` when there is one. |

| Reason | What happened |
|---|---|
| `'missing'` | A necessary record is absent. Examples include a header, a list entry, `cf-connecting-ipv6` under Pseudo IPv4, or records ending inside a group despite evidence of the outermost hop. |
| `'not-an-ip'` | A record contains an invalid address, `unknown`, an obfuscated `Forwarded` identifier, a zone ID or an ambiguous IPv4 form. |
| `'not-single'` | A single-address header has multiple values, or a platform expected exactly one forwarded entry and found more. |
| `'conflict'` | Two records disagree, or a group inferred Cloudflare's address by range and no visitor entry remains. |
| `'hop-check-failed'` | A hop's address, as the hop inside it recorded it, isn't in its `at`. |
| `'peer-check-failed'` | The peer isn't in the innermost hop's `at`. |
| `'secret-failed'` | The enforced origin header is absent, wrong or doubled. Check the proxy rule and the path to the app. |
| `'edge-address'` | A chain without a Cloudflare hop saw `cf-worker`, `cf-ray`, `cf-connecting-ip` or an answer in the shipped Cloudflare ranges. |
| `'no-peer'` | A required peer is absent or lost. See [Unix sockets](#a-unix-socket) for addressless peers. |
| `'not-on-platform'` | The platform's first-use check failed. |
| `'secret-unset'` | The secret's value is missing or malformed in this process. |

When multiple checks fail, `bucket()` and `explain()` use the same order of precedence.

1. `'no-peer'`, `'not-on-platform'` or `'secret-unset'`.
2. `'edge-address'` from request headers.
3. `'secret-failed'`.
4. The innermost failing record.
5. `'edge-address'` from the resulting address.

These failures give `unknown:<reason>` even when a report-only secret also fails. Internal group results keep
`internal`. For a known address, a failed report-only secret takes precedence over other reasons to declare it,
including the [shared Worker address](#workers). See the [bucket table](#rate-limit-keys).

### Exports

`@kldzj/client-ip` exports `createClientIp`, the hop functions `cloudflare`, `cloudflareTunnel`, `traefik`, `caddy`,
`proxy` and `proxies`, `proxyProtocolPeer`, `fromEnv`, `originSecretFromEnv`, `ipRanges`, `rangesFromEnv`,
`rateLimitKey`, and the classes `ClientIpConfigError` and `ClientIpWarning`. The types are `ClientIp`,
`ClientIpOptions`, `Hop`, `HopName`, `HopSpec`, `At`, `Writes`, `ListHeader`, `SingleHeader`, `OriginSecret`,
`EnvOriginSecret`, `Secret`, `Explanation`, `Known`, `Internal`, `Unknown`, `UnknownReason`, `IpRanges`, `EnvRanges`,
`RangeInput`, `RequestLike`, `PeerOption`, `PeerLike`, `SocketLike` and `ProxyProtocolHeader`.

`@kldzj/client-ip/testing` exports `simulate` and the types `SimulateOptions` and `Simulated`.

## Errors

A setup mistake throws a `ClientIpConfigError` that lists every problem at once, each with where it is and what to do
about it. No message shows a secret.

```text
4 problems in the chain:
  hop 1 (traefik)     is recorded in cf-connecting-ip by hop 2 (cloudflare), so it needs a range: its own addresses in
                      at, or at: 'unchecked' (a request that bypasses it then chooses the answer).
  hop 2 (cloudflare)  must be hop 1: the chain runs from the internet inward, and cloudflare is outermost. Did you mean
                      [cloudflare({ originSecret }), …]?
  hop 3 ('nginx')     isn't a named hop: what nginx writes depends on one config line. Copy it: proxy({ name: 'nginx',
                      writes: 'x-real-ip' }) for `proxy_set_header X-Real-IP $remote_addr;`, writes: 'x-forwarded-for'
                      for `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`, with its address in at.
  hop 4 ('traefic')   is not a hop. Did you mean 'traefik'?
```

`createClientIp()`, `ipRanges()`, `rateLimitKey()` with a bad `ipv6Prefix`, `describe()`, `check()` and `simulate()`
throw it. Catch it at startup to log the individual issues.

```ts
import { ClientIpConfigError } from '@kldzj/client-ip';

try {
  startApp();
} catch (error) {
  if (!(error instanceof ClientIpConfigError)) throw error;
  for (const { where, message } of error.issues) console.error(`${where}: ${message}`);
  process.exitCode = 1;
}
```

`instanceof` works even when your app loads the package twice, as an ES module and through `require`.

## History

[CHANGELOG.md](CHANGELOG.md) lists the changes in each version.

## License

MIT
