// The types of cloudflare() and cloudflareTunnel(), as a reader uses them. Compiled as CommonJS against the built
// package, with the other consumers in this folder.
import { cloudflare, cloudflareTunnel, createClientIp, fromEnv, type Hop, type HopSpec, ipRanges, type OriginSecret, proxies } from '@kldzj/client-ip';

const originSecret: OriginSecret = { header: 'x-origin-auth', value: fromEnv('CF_ORIGIN_SECRET') };

const edges: HopSpec[] = [
  cloudflare(),
  cloudflare({}),
  cloudflare({ originSecret }),
  cloudflare({ originSecret: { ...originSecret, enforce: false } }),
  // ranges: a string (comma-separated), an IpRanges, or a list of either, added to the shipped list
  cloudflare({ originSecret, ranges: '104.30.0.0/16' }),
  cloudflare({ originSecret, ranges: ['104.30.0.0/16', '2a09:bac0::/29'] }),
  cloudflare({ originSecret, ranges: ipRanges('104.30.0.0/16') }),
  cloudflareTunnel(),
  cloudflareTunnel({ at: '10.0.0.5' }),
  cloudflareTunnel({ at: 'loopback', originSecret }),
  cloudflareTunnel({ at: 'unix' }),
  cloudflareTunnel({ at: ['10.0.0.5', '10.0.0.6'], originSecret }),
];

const chain: Hop[] = [cloudflare({ originSecret }), 'traefik', proxies({ name: 'pod network', at: '10.42.0.0/16' })];
const named: Hop[] = ['cloudflare', 'cloudflare-tunnel'];
createClientIp({ chain });

// @ts-expect-error cloudflare() has Cloudflare's ranges as its addresses: add more with `ranges`, never `at`
cloudflare({ at: '104.30.0.0/16' });
// @ts-expect-error the tunnel's own address is `at`: Cloudflare's ranges are cloudflare()'s
cloudflareTunnel({ ranges: '104.30.0.0/16' });
// @ts-expect-error ranges are addresses and CIDRs, not a number
cloudflare({ ranges: 7 });
// @ts-expect-error Cloudflare writes cf-connecting-ip: there is nothing to choose
cloudflare({ writes: 'cf-connecting-ip' });
// @ts-expect-error an origin secret is an object with its header and value
cloudflareTunnel({ originSecret: 'x-origin-auth' });

void edges;
void named;
