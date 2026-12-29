# Changelog

All notable changes to this package are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the package uses
[Semantic Versioning](https://semver.org/).

## 1.0.0-rc.0 — 2026-12-29

### Added

- [`createClientIp()`](https://github.com/kldzj/client-ip#quick-start) reads Node.js requests, Fetch requests and
  `Headers` using a chain of hops listed from the visitor inward. The bare call and `within()` require a checked,
  usable address. `internal()` recognises internal requests, `explain()` traces a decision and `describe()` checks
  the configuration at startup. The Node.js request and peer types support TypeScript's `exactOptionalPropertyTypes`.
- [`bucket()`](https://github.com/kldzj/client-ip#rate-limit-keys) returns the address key for a checked visitor.
  The default `declaredBuckets: 'peer'` groups declared answers by peer key or uses `declared` without a peer key.
  Every IPv4 loopback peer shares the key `127.0.0.0/8`. Unique local IPv6 peers and `::1` keep their full address.
  Link-local peers share `fe80::/10` or `169.254.0.0/16`. `declaredBuckets: 'address'` opts into
  `declared:<key>` by visitor address. If a report-only secret fails, otherwise known answers follow the same policy
  in separate unverified buckets. `explain().bucket` and the trace show the chosen bucket.
- [`proxyProtocolPeer()`](https://github.com/kldzj/client-ip#proxy-protocol-on-nodejs) takes a TCP source from
  a PROXY v1 or v2 header decoded by `@kldzj/proxy-protocol`. The decoder is optional. The
  [Fly.io examples](https://github.com/kldzj/client-ip#flyio) cover TCP listeners and declared HTTP addresses.
- [Hop definitions](https://github.com/kldzj/client-ip#hops) include `proxy()`, `proxies()`, `traefik()`, `caddy()`,
  `cloudflare()` and `cloudflareTunnel()`, plus the standalone `'vercel'`, `'cloudflare-worker'` and `'next-dev'`
  chains. Each reader has [assumptions](https://github.com/kldzj/client-ip#each-named-hop-assumes) about the
  connection and headers. [Setup examples](https://github.com/kldzj/client-ip#find-your-setup) show specific paths.
  [`at: 'unix'`](https://github.com/kldzj/client-ip#a-unix-socket) accepts a live Unix socket, and a Node.js request
  read on one keeps that answer after the socket closes. It gives `'no-peer'` for a stream handed to `node:http`
  that isn't a socket, and for a request whose socket closed before its peer was first read, since a TCP client that
  resets can look the same.
- [Origin secrets](https://github.com/kldzj/client-ip#rolling-out-the-secret) let a proxy vouch for a request
  without a socket peer. `fromEnv()` supports rotation.
- Cloudflare edge readers compare the forwarded entry when available and handle Pseudo IPv4. Chains without a
  Cloudflare hop refuse requests with `cf-worker`, `cf-ray`, `cf-connecting-ip` or a result in the shipped Cloudflare
  ranges.
- [`ipRanges()` and `rangesFromEnv()`](https://github.com/kldzj/client-ip#address-ranges) support addresses, CIDRs,
  named sets and allowlists from the environment. The package includes dated address classes and Cloudflare ranges.
- [`rateLimitKey()`](https://github.com/kldzj/client-ip#rate-limit-keys) groups IPv6 by a configurable prefix
  (default /64) and uses the embedded IPv4 address for mapped IPv6 and the well-known NAT64 prefix.
- [Warnings](https://github.com/kldzj/client-ip#warnings) report problems seen in traffic through `console.warn` or
  `onWarning`. `proxy-suspected` flags forwarding headers on a direct private or loopback connection, unless the only
  one is a single `X-Forwarded-For` entry equal to the peer, which Next.js adds itself.
  [`ClientIpConfigError`](https://github.com/kldzj/client-ip#errors) aggregates setup issues.
  `instanceof` works across ES module and CommonJS builds for both errors and `ClientIpWarning`.
- [`simulate()`](https://github.com/kldzj/client-ip#testing) in `@kldzj/client-ip/testing` builds synthetic requests
  for testing how an app uses its declared chain.
