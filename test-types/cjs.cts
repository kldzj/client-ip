// A CommonJS consumer under moduleResolution nodenext: it gets dist/cjs's declarations through the `require` condition.
import { ClientIpConfigError, ClientIpWarning, type UnknownReason } from '@kldzj/client-ip';
import type {} from '@kldzj/client-ip/testing';
import testing = require('@kldzj/client-ip/testing');
import main = require('@kldzj/client-ip');

const error: Error = new ClientIpConfigError([{ where: 'a', message: 'b' }]);
const warning: ClientIpWarning = new main.ClientIpWarning({ code: 'dev-loopback', count: 1, message: 'm' });
const reason: UnknownReason = 'no-peer';
const key: string | undefined = main.rateLimitKey('2001:db8::1', { ipv6Prefix: 48 });
const ranges: main.IpRanges = main.ipRanges('loopback', ['10.0.0.0/8']);
const admins: main.EnvRanges = main.rangesFromEnv('ADMIN_IPS');
const clientIp: main.ClientIp = main.createClientIp({ chain: [main.proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' })] });
const decoded: main.PeerOption = { peer: main.proxyProtocolPeer(undefined) };
const explained: main.Explanation = clientIp.explain(new Headers(), { peer: { address: '127.0.0.1' } });
const hop: main.Hop = main.cloudflare({ originSecret: { header: 'x-origin-auth', value: main.fromEnv('CF_ORIGIN_SECRET') } });
const simulated: testing.Simulated = testing.simulate(clientIp, { visitor: '127.0.0.1', server: 'socket' });
const answered: string | undefined = clientIp(simulated.request, simulated);
void [answered, error, warning, reason, key, ranges.has('::1'), admins.has('::1'), explained.kind, hop, decoded];

// @ts-expect-error only the two entries are exported
import type {} from '@kldzj/client-ip/dist/cjs/errors.js';
// @ts-expect-error only the two entries are exported
import type {} from '@kldzj/client-ip/internal/registry';
