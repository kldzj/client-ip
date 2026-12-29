// scripts/check-types-ts5.sh compiles this as a CommonJS project under moduleResolution node10, without
// esModuleInterop and skipLibCheck: it resolves the package through `types` and `typesVersions`, which ignore
// `exports`, so the declarations must not need interop.
import {
  type ClientIp,
  ClientIpConfigError,
  ClientIpWarning,
  createClientIp,
  type Explanation,
  type IpRanges,
  ipRanges,
  proxy,
  rangesFromEnv,
  type UnknownReason,
} from '@kldzj/client-ip';
import { type SimulateOptions, simulate } from '@kldzj/client-ip/testing';

const error: Error = new ClientIpConfigError([{ where: 'a', message: 'b' }], 'the chain');
const warning = new ClientIpWarning({ code: 'misconfigured', reason: 'hop-check-failed', count: 1, message: 'm' });
const reason: UnknownReason | undefined = warning.reason;
const ranges: IpRanges = ipRanges('private', ['::1']);
const allowed: boolean = rangesFromEnv('ADMIN_IPS').has('::1');
const clientIp: ClientIp = createClientIp({ chain: [proxy({ name: 'nginx', writes: ['x-real-ip', 'x-forwarded-for'], at: 'loopback' })] });
const explained: Explanation = clientIp.explain({ headers: { 'x-real-ip': '198.51.100.7' } });
const options: SimulateOptions = { visitor: '198.51.100.7', server: 'socket' };
const answered: string | undefined = clientIp(simulate(clientIp, options).request);
void [error, reason, ranges, allowed, explained.trace, answered];
