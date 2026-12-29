// An ES module consumer: under nodenext it gets dist/esm's declarations through the `import` condition, which
// test-types/bundler/ checks under moduleResolution bundler too.
import { ClientIpConfigError, ClientIpWarning, type UnknownReason } from '@kldzj/client-ip';
import * as main from '@kldzj/client-ip';
import * as testing from '@kldzj/client-ip/testing';

const error: Error = new ClientIpConfigError([{ where: 'a', message: 'b' }]);
const warning: ClientIpWarning = new main.ClientIpWarning({ code: 'never-checked', count: 1, message: 'm' });
const reason: UnknownReason = 'secret-unset';
const key: string | undefined = main.rateLimitKey('198.51.100.7');
const ranges: main.IpRanges = main.ipRanges('cloudflare');
const input: main.RangeInput = [ranges, '2001:db8::/32'];
const admins: main.EnvRanges = main.rangesFromEnv('ADMIN_IPS');
const header: main.ProxyProtocolHeader = { version: 2, command: 'local', family: 'unspec', transport: 'unspec' };
const decoded: main.PeerOption = { peer: main.proxyProtocolPeer(header) };
const clientIp: main.ClientIp = main.createClientIp({ chain: [main.traefik({ at: '10.0.0.0/8' }), main.proxies({ at: '10.42.0.0/16' })] });
const bucket: string = clientIp.bucket(new Request('https://app.example/'), { peer: { address: '10.42.0.9' } });
const explained: main.Known | main.Internal | main.Unknown = clientIp.explain(new Headers());
const caught: unknown = error;
if (caught instanceof main.ClientIpConfigError) void caught.issues;
const simulated: testing.Simulated = testing.simulate(clientIp, { visitor: '198.51.100.7', server: 'socket', sends: [['x-forwarded-for', '203.0.113.9']], via: 'app' });
const request: Request = simulated.request;
const options: testing.SimulateOptions = { visitor: '2001:db8::7', server: 'next', via: 1 };
// @ts-expect-error server is required
testing.simulate(clientIp, { visitor: '198.51.100.7' });
// @ts-expect-error server is 'next' or 'socket'
testing.simulate(clientIp, { visitor: '198.51.100.7', server: 'node' });
const answered: string | undefined = clientIp(request, simulated);
void [error, warning, reason, options, answered, key, input, admins.has('::1'), bucket, explained.summary, decoded];


// @ts-expect-error only the two entries are exported
import type {} from '@kldzj/client-ip/dist/esm/index.js';
// @ts-expect-error only the two entries are exported
import type {} from '@kldzj/client-ip/errors';
