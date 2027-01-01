# Examples

Three small apps that read the visitor's address with
[`@kldzj/client-ip`](https://github.com/kldzj/client-ip#readme). Pick the one whose path to your app looks like yours,
copy its folder and change what its README lists. Each one starts with Docker Compose.

| Example | The path to your app | What it shows |
|---|---|---|
| [nextjs-cloudflare-traefik](nextjs-cloudflare-traefik) | Cloudflare → Traefik → Next.js App Router | An origin secret, switched on in steps, and a 403 for requests that skip Cloudflare |
| [hono-nginx](hono-nginx) | nginx → Hono | A rate limit per visitor |
| [node-proxy-protocol](node-proxy-protocol) | TCP load balancer → Node.js | The visitor's address from the PROXY protocol |

If none of them fits, start at [Find your setup](https://github.com/kldzj/client-ip#find-your-setup).

## Tests

The scripts in [`test/`](test) start each example with the package built from this repository and send it real and
forged requests. They need Docker and a built package (`pnpm install && pnpm build`).

```sh
node examples/test/hono-nginx.mjs
```

With `--published` a script runs the example with the version of the package that its lockfile names.

`node examples/test/lockfiles.mjs` checks that every package in the lockfiles has an integrity hash. It needs no Docker.
