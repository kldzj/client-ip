# Hono behind nginx

A rate limit per visitor for a Hono app on Node.js with one nginx in front. Use it if visitors connect to your nginx
directly, without a CDN or another load balancer before it.

```text
visitor ──▶ nginx ─────────────────────▶ Hono
            X-Real-IP: visitor's address  trusts that header from nginx's address only
```

## Start it

```sh
docker compose up --build -d --wait
```

An ordinary request is counted under your address. On your own machine that is the address of Docker's gateway.

```console
$ curl http://127.0.0.1:8080/
10.87.1.1 has used 1 of 10 requests
```

Forged headers don't get you a fresh allowance. nginx replaces `X-Real-IP` and removes Cloudflare's headers, and the app
reads no others.

```console
$ curl -H 'X-Real-IP: 203.0.113.66' -H 'X-Forwarded-For: 203.0.113.66' http://127.0.0.1:8080/
10.87.1.1 has used 2 of 10 requests
```

After ten requests in a minute the answer is `429 Too Many Requests`. `docker compose down` stops the example.

## Change it for your setup

- To let visitors in, publish nginx on your server's public address, with `"80:8080"` and `"443:8443"` in
  `compose.yaml`.
- For HTTPS, mount the folder with your certificate next to `nginx.conf` in `compose.yaml`, such as
  `./certs:/etc/nginx/certs:ro`. In `nginx.conf`, add `listen 8443 ssl;` and name the two files with `ssl_certificate`
  and `ssl_certificate_key`. nginx runs as user 101, which has to be able to read the key.
- Every `location` that passes requests on needs all the `proxy_set_header` lines.
- If `10.87.1.0/24` is taken on your network, change it in `compose.yaml` and change nginx's address in `server.ts` too.
- Set `LIMIT` and `WINDOW_MS` in `server.ts`. The counts live in memory, so several app processes need a shared store
  such as Redis.
- With another proxy or a CDN in front of nginx, every visitor would be counted under that proxy's address. See
  [More than one proxy](https://github.com/kldzj/client-ip#more-than-one-proxy).

## What it doesn't protect against

- People who share an address, such as an office or a mobile network, also share a limit. An IPv6 visitor is counted
  by their /64 network.
- Someone with many addresses gets a limit for each of them. Limit logins per account as well. After 100,000 addresses in
  one minute, new visitors share a single limit until the minute ends.
- Docker can hide the address of IPv6 visitors and show its gateway's for all of them. Test from outside over IPv6, or
  publish IPv4 only. The app logs a `private-answer` warning when it happens, and you'll see it on your own machine too.
