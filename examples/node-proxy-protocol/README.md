# Node.js behind a load balancer with the PROXY protocol

A plain Node.js server behind a TCP load balancer. Use it if your load balancer passes connections on without reading
HTTP, so it can't add a header such as `X-Forwarded-For`. HAProxy stands in for it here, and AWS Network Load Balancer,
nginx and Traefik can send the same protocol.

```text
visitor ──▶ HAProxy ────────────────────────────────────▶ Node.js
            a PROXY header at the start of the connection  accepts it from HAProxy's address only
```

[`@kldzj/proxy-protocol`](https://github.com/kldzj/proxy-protocol) reads the PROXY header, and `@kldzj/client-ip`
turns it into the visitor's address.

## Start it

```sh
PRIVATE_VISITORS=true docker compose up --build -d --wait
```

On your own machine you reach HAProxy through Docker's gateway, which has a private address. The server answers
`unknown` for those unless `PRIVATE_VISITORS` is `true`. Leave the variable out on a server on the internet.

```console
$ curl http://127.0.0.1:8080/
Your address is 10.87.2.1
```

A visitor can send a PROXY header too. HAProxy puts its own in front, so the forged one arrives where the HTTP request
should start, and Node.js refuses it.

```console
$ curl -i --haproxy-clientip 203.0.113.66 http://127.0.0.1:8080/
HTTP/1.1 400 Bad Request
Connection: close
```

`docker compose down` stops the example.

## Change it for your setup

- Put your load balancer's address, as the app sees it, into `from` in `server.js`. List only addresses that nobody else
  can use, because whoever connects from them chooses the visitor's address.
- Some load balancers connect from the visitor's own address, so no list fits. On an AWS Network Load Balancer, turn off
  *Preserve client IP addresses* for the target group. It then connects from its private addresses, and the PROXY header
  still carries the visitor's. If those addresses change, give the load balancer a subnet of its own, list that subnet
  and let a firewall keep everyone else away from the app's port.
- Switch the PROXY protocol on at the load balancer and deploy both together. Until it sends the header, the server
  closes its connections.
- If `10.87.2.0/24` is taken on your network, change it in `compose.yaml` and in `server.js`.
- For HTTPS, give `node:https` your certificate. The load balancer passes the encrypted connection on, and its health
  check then needs TLS as well.
- If an HTTP proxy or a CDN connects to the load balancer, the address you get is that proxy's. List it in `chain`, as
  [PROXY protocol on Node.js](https://github.com/kldzj/client-ip#proxy-protocol-on-nodejs) describes.

## What it doesn't protect against

- A visitor can hide their address by sending one of Cloudflare's headers, such as `CF-Ray`. The server then answers
  `unknown`. They can't pick another address this way. In a rate limit, `clientIp.bucket()` counts such requests
  together, apart from the visitor's own limit, so refuse them if you need a strict one.
- A PROXY header doesn't prove who sent it. The address check and the closed port are all that keeps others out.
- The header is read once per connection. A load balancer that reuses one connection for several visitors would give
  them all the first one's address.
- Docker can hide the address of IPv6 visitors and show its gateway's for all of them. Test from outside over IPv6, or
  publish IPv4 only.
