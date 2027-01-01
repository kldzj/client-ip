// The public API's types, as a reader uses them. Compiled as CommonJS and, in scripts/check-types-ts5.sh, on
// TypeScript 5.2 and 5.9 too.
import {
  type At,
  caddy,
  type ClientIp,
  ClientIpConfigError,
  type ClientIpOptions,
  ClientIpWarning,
  cloudflare,
  cloudflareTunnel,
  createClientIp,
  type EnvOriginSecret,
  type EnvRanges,
  type Explanation,
  fromEnv,
  type Hop,
  type HopName,
  type HopSpec,
  type Internal,
  type IpRanges,
  ipRanges,
  type Known,
  type ListHeader,
  type OriginSecret,
  originSecretFromEnv,
  type PeerLike,
  type PeerOption,
  proxies,
  proxy,
  type ProxyProtocolHeader,
  proxyProtocolPeer,
  type RangeInput,
  rangesFromEnv,
  rateLimitKey,
  type RequestLike,
  type Secret,
  type SingleHeader,
  type SocketLike,
  traefik,
  type Unknown,
  type UnknownReason,
  type Writes,
} from '@kldzj/client-ip';
import { type Simulated, type SimulateOptions, simulate } from '@kldzj/client-ip/testing';

const error = new ClientIpConfigError([{ where: 'hop 1 (cloudflare)', message: 'is wrong' }]);
const issues: readonly { readonly where: string; readonly message: string }[] = error.issues;
const named = new ClientIpConfigError(issues, 'ipRanges()');
const asError: Error = named;
// @ts-expect-error the issues are read-only
error.issues[0].message = 'changed';
// @ts-expect-error an issue has a place and a message
new ClientIpConfigError([{ message: 'no place' }]);
// @ts-expect-error a list of issues, not a string
new ClientIpConfigError('hop 1: bad');

const caught: unknown = error;
if (caught instanceof ClientIpConfigError) {
  const narrowed: readonly { where: string; message: string }[] = caught.issues;
  void narrowed;
}

const warning = new ClientIpWarning({ code: 'misconfigured', reason: 'no-peer', count: 1, message: 'the client may have reset' });
const code: 'misconfigured' | 'secret-rule-missing' | 'cloudflare-range-miss' | 'private-answer' | 'proxy-suspected' | 'edge-address' | 'header-pitfall' | 'never-checked' | 'dev-loopback' =
  warning.code;
const reason: UnknownReason | undefined = warning.reason;
const fields: [string | undefined, string | undefined, string | undefined, number, string] = [warning.variable, warning.host, warning.cfWorker, warning.count, warning.message];
// @ts-expect-error a warning is read-only
warning.count = 2;
// @ts-expect-error not a warning code
new ClientIpWarning({ code: 'other', count: 1, message: 'm' });
// @ts-expect-error not a reason
new ClientIpWarning({ code: 'misconfigured', reason: 'other', count: 1, message: 'm' });
// @ts-expect-error count and message are required
new ClientIpWarning({ code: 'misconfigured' });

const reasons: UnknownReason[] = ['missing', 'not-an-ip', 'not-single', 'conflict', 'hop-check-failed', 'peer-check-failed', 'secret-failed', 'edge-address', 'no-peer', 'not-on-platform', 'secret-unset'];
// @ts-expect-error not a reason
const notReason: UnknownReason = 'timeout';
const key: string | undefined = rateLimitKey('2001:db8:1:2::7');
const wider: string | undefined = rateLimitKey('2001:db8:1:2::7', { ipv6Prefix: 56 });
rateLimitKey('198.51.100.7', {});
// @ts-expect-error a key may be undefined, for a non-address
const always: string = rateLimitKey('198.51.100.7');
// @ts-expect-error the address is a string
rateLimitKey(3325256711);
// @ts-expect-error ipv6Prefix is a number
rateLimitKey('2001:db8::1', { ipv6Prefix: '56' });
// @ts-expect-error no other options
rateLimitKey('2001:db8::1', { ipv4Prefix: 24 });
void [asError, code, reason, fields, reasons, notReason, key, wider, always];

const office: IpRanges = ipRanges('198.51.100.0/24');
const input: RangeInput = ['loopback', office];
const combined: IpRanges = ipRanges('cloudflare, 10.0.0.0/8', input, office);
const inside: boolean = combined.has('10.0.0.1');
const rangesLabel: string = combined.label;
const cidrs: readonly string[] = combined.cidrs;
const filtered: string[] = ['10.0.0.1', '203.0.113.9'].filter(combined.has);
// @ts-expect-error cidrs are read-only
combined.cidrs.push('10.0.0.0/8');
// @ts-expect-error the ranges are read-only
combined.label = 'other';
// @ts-expect-error at least one input
ipRanges();
// @ts-expect-error a number isn't a range
ipRanges(167772160);
// @ts-expect-error a list holds strings and IpRanges, not lists
ipRanges([['10.0.0.0/8']]);
const admins: EnvRanges = rangesFromEnv('ADMIN_IPS');
const allowed: boolean = admins.has('198.51.100.7');
const variable: string = admins.label;
const checked: void = admins.check();
// @ts-expect-error an EnvRanges is read at first use, so it has no cidrs and isn't an IpRanges
const notRanges: IpRanges = admins;
// @ts-expect-error ipRanges() needs its ranges at creation
ipRanges(admins);
// @ts-expect-error the name is a string
rangesFromEnv(['ADMIN_IPS']);
void [inside, rangesLabel, cidrs, filtered, allowed, variable, checked, notRanges];

// ---- createClientIp(), the hops and the answers ----

const hopNames: HopName[] = ['cloudflare', 'cloudflare-tunnel', 'cloudflare-worker', 'traefik', 'caddy', 'vercel', 'next-dev'];
// @ts-expect-error nginx isn't a named hop: proxy() says what it writes
const notHopName: HopName = 'nginx';
const originSecret: OriginSecret = { header: 'x-origin-auth', value: fromEnv('CF_ORIGIN_SECRET', 'CF_ORIGIN_SECRET_PREVIOUS') };
const rotating: OriginSecret = { header: 'x-proxy-auth', value: ['a-new-value', 'an-old-value'], enforce: false };
const secretValue: Secret | undefined = fromEnv('PROXY_SECRET')();
const switched: EnvOriginSecret = originSecretFromEnv({ header: 'x-origin-auth', value: ['ORIGIN_SECRET', 'ORIGIN_SECRET_NEXT'], enforce: 'ORIGIN_ENFORCE' });
originSecretFromEnv({ header: 'x-origin-auth', value: 'ORIGIN_SECRET', enforce: 'ORIGIN_ENFORCE' });
// @ts-expect-error every variable is named: there is no default
originSecretFromEnv({ header: 'x-origin-auth', value: 'ORIGIN_SECRET' });
// @ts-expect-error enforce is the variable's name, not its value
originSecretFromEnv({ header: 'x-origin-auth', value: 'ORIGIN_SECRET', enforce: true });
// @ts-expect-error a spread loses the variables
cloudflare({ originSecret: { ...switched } });
// @ts-expect-error the switch decides, so enforce can't be added
cloudflare({ originSecret: { ...switched, enforce: false } });
// @ts-expect-error only originSecretFromEnv() makes one
const handmade: EnvOriginSecret = {};
// @ts-expect-error originSecretFromEnv() makes the whole option, not its value
const nestedSecret: OriginSecret = { header: 'x-origin-auth', value: switched };
const hops: Hop[] = [
  cloudflare({ originSecret: switched }),
  cloudflareTunnel({ originSecret: switched }),
  traefik({ originSecret: switched }),
  caddy({ originSecret: switched }),
  proxy({ name: 'cdn', writes: 'x-forwarded-for', originSecret: switched }),
  ...hopNames,
  cloudflare(),
  cloudflare({ originSecret, ranges: ['192.0.2.0/24'] }),
  cloudflareTunnel({ at: 'loopback', originSecret }),
  traefik({ at: '10.0.0.0/8' }),
  traefik(),
  traefik({ at: '172.18.0.2', originSecret }),
  caddy({ at: 'unix', originSecret: rotating }),
  caddy(),
  caddy({ at: ['10.0.0.2', '10.0.0.3'] }),
  proxy({ name: 'nginx', writes: 'x-forwarded-for', at: 'loopback' }),
  proxy({ name: 'envoy', writes: ['x-envoy-external-address', 'x-forwarded-for'], at: 'unchecked', originSecret }),
  proxies({ at: '10.42.0.0/16', name: 'pod network' }),
];
const writes: Writes[] = ['x-forwarded-for', 'forwarded', 'x-real-ip', 'fly-client-ip', ['true-client-ip', 'x-forwarded-for']];
const listHeader: ListHeader = 'forwarded';
const singleHeader: SingleHeader = 'x-client-ip';
const at: At[] = ['unix', 'unchecked', 'loopback', '10.0.0.1', ['private', ipRanges('cloudflare')], office];
const spec: HopSpec = proxies({ at: office });
// @ts-expect-error a HopSpec is made only by the hop functions
const forgedSpec: HopSpec = { name: 'nginx' };
// @ts-expect-error a pair is [single, list]
proxy({ name: 'nginx', writes: ['x-forwarded-for', 'x-real-ip'] });
// @ts-expect-error proxy() needs what the proxy writes
proxy({ name: 'nginx', at: 'loopback' });
// @ts-expect-error a group needs its range
proxies({ name: 'pod network' });
// @ts-expect-error traefik() takes at and originSecret: trustedIPs belongs in Traefik's own config
traefik({ trustedIPs: ['10.0.0.1'] });
// @ts-expect-error caddy() always writes x-forwarded-for: a different header is proxy()'s
caddy({ writes: 'x-real-ip' });
// @ts-expect-error an origin secret needs its header
cloudflare({ originSecret: { value: 'v' } });
// @ts-expect-error a secret is text, a list of text, or a function
const numberSecret: OriginSecret = { header: 'x-origin-auth', value: 42 };

const options: ClientIpOptions = { chain: hops, ipv6Prefix: 56, privateVisitors: false, onWarning: (w: ClientIpWarning) => void w.message };
const clientIp: ClientIp = createClientIp(options);
createClientIp({ ...options, declaredBuckets: 'peer' });
createClientIp({ ...options, declaredBuckets: 'address' });
// @ts-expect-error only 'peer' and 'address' are supported
createClientIp({ ...options, declaredBuckets: 'per-address' });
createClientIp({ ...options, untilEnforced: 'accept-declared' });
// @ts-expect-error the only value is 'accept-declared'
createClientIp({ ...options, untilEnforced: true });
createClientIp({ chain: [], onWarning: false });
// the platforms are named only, and each is the whole chain
const platformChains: ClientIpOptions['chain'][] = [['vercel'], ['cloudflare-worker'], ['next-dev']];
// @ts-expect-error a platform is a name: there is no vercel() hop function to pass options to
createClientIp({ chain: [{ name: 'vercel' }] });
// @ts-expect-error the chain is required
createClientIp({ ipv6Prefix: 64 });
// @ts-expect-error not a hop
createClientIp({ chain: [42] });
// @ts-expect-error ipv6Prefix is a number
createClientIp({ chain: [], ipv6Prefix: '64' });
// @ts-expect-error onWarning is a function or false
createClientIp({ chain: [], onWarning: true });

const fetchRequest: RequestLike = new Request('https://app.example/');
const nodeRequest: RequestLike = { headers: { 'x-forwarded-for': '198.51.100.7', 'set-cookie': ['a', 'b'], host: undefined }, socket: { remoteAddress: '127.0.0.1' } };
const headersOnly: RequestLike = new Headers();
const socket: SocketLike = { remoteAddress: '::1', localPort: 8080, destroyed: false };
const disconnected: SocketLike = { remoteAddress: undefined, destroyed: true };
const peers: PeerLike[] = [{ address: '::1' }, socket, { transport: 'unix' }, { transport: 'tcp', hostname: '::1' }];
const peerOptions: PeerOption[] = [{}, { peer: null }, { peer: undefined }, ...peers.map((peer) => ({ peer }))];
const tcp: ProxyProtocolHeader = { version: 1, command: 'proxy', transport: 'tcp', family: 'ipv4', source: { address: '198.51.100.7', port: 443 } };
const decoded: { readonly address: string } | null = proxyProtocolPeer(tcp);
peerOptions.push({ peer: decoded }, { peer: proxyProtocolPeer(undefined) });
clientIp({ headers: {}, socket: disconnected });
// @ts-expect-error a decoder may have no TCP source
const guaranteed: PeerLike = proxyProtocolPeer(tcp);
// @ts-expect-error an HTTP header value is not a decoded PROXY protocol record
proxyProtocolPeer('198.51.100.7');
const answer: string | undefined = clientIp(fetchRequest);
const answerFromPeer: string | undefined = clientIp(headersOnly, { peer: { address: '198.51.100.7' } });
const bucket: string = clientIp.bucket(nodeRequest);
const allowedHere: boolean = clientIp.within(fetchRequest, office, { peer: null });
const allowedByEnv: boolean = clientIp.within(fetchRequest, admins);
const isInternal: boolean = clientIp.internal(nodeRequest, { peer: socket });
const refused: boolean = clientIp.refuses(nodeRequest, { peer: socket });
const description: string = clientIp.describe();
// @ts-expect-error a request, not an address
clientIp('198.51.100.7');
// @ts-expect-error the peer is an object, never a header's text
clientIp(fetchRequest, { peer: '198.51.100.7' });
// @ts-expect-error within() takes ipRanges() or rangesFromEnv(), made once at startup
clientIp.within(fetchRequest, '10.0.0.0/8');
// @ts-expect-error the call always returns text or undefined
const alwaysText: string = clientIp(fetchRequest);

const explained: Explanation = clientIp.explain(nodeRequest);
const explainedBucket: string = explained.bucket;
// @ts-expect-error the bucket is read-only on the union
explained.bucket = 'other';
void explainedBucket;
const lines: [string, string] = [explained.summary, explained.trace];
switch (explained.kind) {
  case 'known': {
    const known: Known = explained;
    const fieldsOfKnown: [string, 4 | 6, string, 'checked' | 'declared', boolean] = [known.ip, known.version, known.key, known.trust, known.usable];
    const anchor: 'peer' | 'secret' | 'platform' | 'dev-loopback' | undefined = known.anchor;
    const header: string | undefined = known.header;
    void [fieldsOfKnown, anchor, header];
    break;
  }
  case 'internal': {
    const internal: Internal = explained;
    const origin: string = internal.origin;
    const noAnswer: [undefined, undefined] = [internal.ip, internal.key];
    void [origin, noAnswer];
    break;
  }
  case 'unknown': {
    const unknown: Unknown = explained;
    const why: [UnknownReason, string, string | undefined] = [unknown.reason, unknown.message, unknown.hint];
    void why;
    break;
  }
  default: {
    const exhaustive: never = explained;
    void exhaustive;
  }
}
// @ts-expect-error an explanation is read-only
explained.summary = 'changed';
// @ts-expect-error only a known answer has an ip of its own
const explainedIp: string = explained.ip;
void [notHopName, secretValue, writes, listHeader, singleHeader, at, spec, forgedSpec, numberSecret, nestedSecret, handmade, platformChains, peerOptions, answer, answerFromPeer, bucket];
void [allowedHere, allowedByEnv, isInternal, refused, description, alwaysText, lines, explainedIp];

// ---- The testing entry ----
const simulateOptions: SimulateOptions = { visitor: '198.51.100.7', server: 'socket', sends: [['x-forwarded-for', '203.0.113.9']], via: 'app' };
const simulated: Simulated = simulate(clientIp, simulateOptions);
// the result is the PeerOption to pass on: no peer key under server 'next'
const simulatedAnswer: string | undefined = clientIp(simulated.request, simulated);
const simulatedPeer: PeerLike | undefined = simulated.peer;
// @ts-expect-error via is a hop number or 'app'
simulate(clientIp, { visitor: '198.51.100.7', server: 'next', via: 'cloudflare' });
// @ts-expect-error sends is a list of [name, value] pairs
simulate(clientIp, { visitor: '198.51.100.7', server: 'next', sends: { 'x-forwarded-for': '203.0.113.9' } });
// @ts-expect-error the result is read-only
simulated.request = new Request('https://app.example/');
void [simulatedAnswer, simulatedPeer];
