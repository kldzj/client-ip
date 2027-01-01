# Next.js behind Cloudflare and Traefik

A Next.js App Router app that knows its visitors' addresses and refuses requests that don't come through your
Cloudflare zone. Use it if you host Next.js yourself with Traefik in front and your domain is proxied by Cloudflare.

```text
visitor ──▶ Cloudflare ──────────────▶ Traefik ──────────────────▶ Next.js
            CF-Connecting-IP: visitor   keeps Cloudflare's headers  403 without the secret
            X-Origin-Auth: secret
```

Anyone can reach your server through a Cloudflare account of their own, so a connection from Cloudflare proves little.
The secret header proves that a request passed your zone, because only your zone adds it.

## Start it

```sh
cp .env.example .env
echo "CF_ORIGIN_SECRET=$(openssl rand -hex 32)" >> .env
echo "CF_ORIGIN_SECRET_NEXT=$(openssl rand -hex 32)" >> .env
echo "CF_ORIGIN_ENFORCE=true" >> .env
docker compose up --build -d --wait
```

Your machine has no Cloudflare in front, so curl sends what Cloudflare would. `-k` accepts the certificate Traefik made
for itself.

```console
$ . ./.env
$ curl -k -H "X-Origin-Auth: $CF_ORIGIN_SECRET" -H 'CF-Connecting-IP: 198.51.100.7' https://localhost:8443/api/admin
Welcome, 198.51.100.7
```

Without the secret the same request is refused.

```console
$ curl -k -H 'CF-Connecting-IP: 198.51.100.7' https://localhost:8443/api/admin
Forbidden
```

The app logs a `hop-check-failed` warning for the first of these requests, because curl doesn't connect from Cloudflare's
addresses.

`/` shows the visitor's address, and `/api/admin` lets in only the addresses in `ADMIN_IPS`. `docker compose down`
stops the example.

## Put it behind your Cloudflare zone

In `.env`, set `APP_HOST` to your hostname and `ADMIN_IPS` to your own address. Remove the three `CF_ORIGIN_…` lines, so
that the check starts switched off. After each change to `.env`, run `docker compose up -d --wait`.

1. Create an origin certificate at Cloudflare under SSL/TLS → Origin Server. Save it as `traefik/certs/origin.pem` and
   its key as `traefik/certs/origin.key`, and uncomment the last lines of `traefik/routes.yaml`. Publish Traefik with
   `"443:8443"` in `compose.yaml`. Traefik runs as user 65532 and has to be able to read the key.

   ```sh
   sudo chown 65532 traefik/certs/origin.key && sudo chmod 400 traefik/certs/origin.key
   ```

   If it can't, it still starts and uses its own certificate, which Full (strict) refuses. `docker compose logs traefik`
   then shows an error that names the file.
2. Add a proxied DNS record for your hostname and set the SSL/TLS mode to Full (strict).
3. Generate the two secrets as above and add them to `.env` with `CF_ORIGIN_ENFORCE=false`. The app now only logs
   requests without the secret.
4. Under Rules, create a Request Header Transform Rule for your hostname. Choose *Set static*, the header
   `x-origin-auth` and the value of `CF_ORIGIN_SECRET`.
5. Read `docker compose logs app` for at least a day. A `secret-rule-missing` warning names the hostname of a request
   that came without the secret. Find out why before you go on.
6. Set `CF_ORIGIN_ENFORCE=true`. Requests without the secret now get a 403. `false` takes you back.

If these variables don't fit together, the app logs the reason and stops at startup. The second secret lets you
[replace the first one](https://github.com/kldzj/client-ip#rolling-out-the-secret) without downtime.

## Change it for your app

- Copy `lib/client-ip.ts`, `proxy.ts` and both `instrumentation` files into your app.
- List paths that are called without passing Cloudflare, such as cron jobs, in `exempt` in `proxy.ts`. Anyone can call
  those, so they have to check their callers themselves.
- With a load balancer between Cloudflare and Traefik, see
  [the setup with PROXY protocol](https://github.com/kldzj/client-ip#app-router-behind-cloudflare-and-traefik).

## What it doesn't protect against

- Until step 6, someone who reaches your server around your zone can choose the address `/` shows. `/api/admin` needs
  the secret in every mode, so it refuses everyone until Cloudflare sends it.
- Whoever learns the secret can pick any address. Keep it out of logs and error reports, and out of requests your app
  sends to others.
- Refused requests still reach your server. A firewall that admits only
  [Cloudflare's ranges](https://www.cloudflare.com/ips/) keeps most of them away.
- Docker can hide who connects over IPv6 and show Traefik its gateway instead of Cloudflare. The app then can't compare
  Cloudflare's two records of the visitor, and before step 6 it shows `unknown`. Give Cloudflare only your server's IPv4
  address, as an A record.
- An address isn't a login. Ask for one on real admin pages.
