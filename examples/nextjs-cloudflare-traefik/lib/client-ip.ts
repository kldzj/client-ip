import { cloudflare, createClientIp, originSecretFromEnv, rangesFromEnv, traefik } from '@kldzj/client-ip';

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

export const adminIps = rangesFromEnv('ADMIN_IPS');
