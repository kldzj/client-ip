import { ClientIpConfigError, ClientIpWarning, createClientIp, type Explanation, proxies, proxy } from '@kldzj/client-ip';
import { type Simulated, simulate } from '@kldzj/client-ip/testing';

const error: Error = new ClientIpConfigError([{ where: 'a', message: 'b' }]);
const warning = new ClientIpWarning({ code: 'private-answer', count: 2, message: 'm' });
// @ts-expect-error only the two entries are exported
import type {} from '@kldzj/client-ip/dist/esm/errors';
const explained: Explanation = createClientIp({ chain: [proxy({ name: 'lb', writes: 'x-forwarded-for', at: '192.0.2.10' }), proxies({ at: '10.42.0.0/16' })] }).explain(new Headers());
const simulated: Simulated = simulate(createClientIp({ chain: ['vercel'] }), { visitor: '198.51.100.7', server: 'next' });
void [error, warning, explained.kind, simulated.peer];
