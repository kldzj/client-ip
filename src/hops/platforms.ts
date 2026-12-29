// The platform hops, named only: 'vercel', 'cloudflare-worker' and 'next-dev'. Each is the whole chain and reads the
// request itself. A peer can supply the bucket for a declared answer but never the platform's visitor address.

import { classify } from '../address-classes.js';
import { defineHop, failure, type HopDefinition, type HopSpec, quote, type ReadContext, type Reading, type ReadResult, shownAddress } from '../hop.js';
import { readEnv } from '../internal/env.js';
import { type ParsedIp, parseIp } from '../ip.js';

/** A platform check that runs once, at its first call, and keeps its result. */
function once(check: () => string | undefined): () => string | undefined {
  let done = false;
  let result: string | undefined;
  return () => {
    if (!done) {
      result = check();
      done = true;
    }
    return result;
  };
}

/** A failed reading with the platform's own hint, which says more than the generic one. */
function hinted(result: ReadResult, hint: string): ReadResult {
  return result.ok ? result : failure(result.reason, result.message, hint);
}

/** An environment variable as a message shows it: quoted, or 'unset'. */
function shownVariable(name: string, value: string | undefined): string {
  return value === undefined ? `${name} is unset` : `${name} is ${quote(value)}`;
}

// ---- 'vercel' ----

const VERCEL_ENVS: readonly string[] = ['production', 'preview'];

/**
 * Check the values as well as their presence. `vercel dev` can set all three with VERCEL_ENV 'development'.
 * A pulled production environment can have the first two without VERCEL_REGION.
 */
function vercelCheck(): string | undefined {
  const vercel = readEnv('VERCEL');
  const env = readEnv('VERCEL_ENV');
  const region = readEnv('VERCEL_REGION');
  if (vercel === undefined && env === undefined && region === undefined) {
    return (
      "VERCEL, VERCEL_ENV and VERCEL_REGION are all unset, so this isn't a Vercel deployment, or the project doesn't expose Vercel's system environment variables. " +
      "Turn on 'Automatically expose System Environment Variables' in the project's environment variable settings and redeploy, or use another chain off Vercel"
    );
  }
  const problems: string[] = [];
  if (vercel !== '1') problems.push(`${shownVariable('VERCEL', vercel)}, not '1'`);
  if (env === undefined || !VERCEL_ENVS.includes(env)) {
    problems.push(`${shownVariable('VERCEL_ENV', env)}, not 'production' or 'preview'${env === 'development' ? ' (vercel dev)' : ''}`);
  }
  if (region === undefined || region === '') {
    problems.push(`${shownVariable('VERCEL_REGION', region)}. This check needs a nonempty region at runtime`);
  }
  if (problems.length === 0) return undefined;
  return `${problems.join('. ')}. The deployment check failed, so nothing vouches for x-real-ip. Use another chain off Vercel, such as ['next-dev'] with next dev`;
}

const VERCEL_RECORDS = 'For Vercel, x-real-ip and x-forwarded-for must each hold the same single address. x-vercel-forwarded-for must agree when present.';
const VERCEL_HINT = VERCEL_RECORDS + ' Check that the request reached Vercel directly and the app received the original headers.';

function multipleVercelAddresses(header: string, where: string): ReadResult {
  return failure('not-single', `${header} holds more than one value. Expected a single address for ${where}`, VERCEL_HINT);
}

/** Reads x-real-ip, which must equal the one entry of x-forwarded-for, and of x-vercel-forwarded-for when present. */
function vercelRead(context: ReadContext): ReadResult {
  const where = context.hop.where;
  const real = context.single('x-real-ip');
  if (!real.ok && real.reason === 'not-single') return multipleVercelAddresses('x-real-ip', where);
  if (!real.ok) return hinted(real, VERCEL_HINT);
  const cursor = context.cursor('x-forwarded-for');
  const entry = cursor.next();
  if (entry === undefined) {
    return failure(
      'missing',
      `x-forwarded-for is absent or empty, where ${where} requires the same address as x-real-ip`,
      VERCEL_HINT,
    );
  }
  if (cursor.remaining() > 0) {
    return failure(
      'not-single',
      `x-forwarded-for holds ${cursor.remaining() + 1} entries, where ${where} requires exactly one`,
      VERCEL_HINT,
    );
  }
  if (!entry.ok || entry.ip.text !== real.ip.text) {
    const shown = entry.ok ? (mask: boolean) => shownAddress(entry.ip, mask) : () => entry.shown;
    return failure(
      'conflict',
      (mask) => `x-real-ip ${shownAddress(real.ip, mask)} and ${entry.source} ${shown(mask)} disagree. Expected the same address for ${where}`,
      VERCEL_HINT,
    );
  }
  context.note(`its ${entry.source} agrees ✓`);
  const value = context.request.header('x-vercel-forwarded-for');
  if (value !== undefined) {
    const vercel = context.single('x-vercel-forwarded-for');
    if (!vercel.ok && vercel.reason === 'not-single') return multipleVercelAddresses('x-vercel-forwarded-for', where);
    if (!vercel.ok) {
      return failure('conflict', `x-vercel-forwarded-for is ${quote(value)}, not an address. Expected the address from x-real-ip for ${where}`, VERCEL_HINT);
    }
    if (vercel.ip.text !== real.ip.text) {
      return failure(
        'conflict',
        (mask) => `x-real-ip ${shownAddress(real.ip, mask)} and x-vercel-forwarded-for ${shownAddress(vercel.ip, mask)} disagree. Expected the same address for ${where}`,
        VERCEL_HINT,
      );
    }
    context.note('its x-vercel-forwarded-for agrees ✓');
  }
  return { ...real, vouched: true, anchor: 'platform' };
}

/** 'vercel': x-real-ip, compared with the single x-forwarded-for entry; checked by the platform at first use. */
export function vercel(): HopSpec {
  const definition: HopDefinition = {
    name: 'vercel',
    named: 'vercel',
    kind: 'platform',
    position: 'alone',
    at: { kind: 'none' },
    reads: ['x-real-ip', 'x-forwarded-for', 'x-vercel-forwarded-for'],
    notes: [
      VERCEL_RECORDS,
      'Assumes visitors connect directly to Vercel. A proxy in front can change the address Vercel sees.',
      "Checked at first use: VERCEL is '1', VERCEL_ENV is 'production' or 'preview', and VERCEL_REGION is set and nonempty.",
    ],
    platformCheck: once(vercelCheck),
    read: vercelRead,
  };
  return defineHop(Object.freeze(definition));
}

// ---- 'cloudflare-worker' ----

const WORKERS_AGENT = 'Cloudflare-Workers';

/** The Worker address Cloudflare gives every Worker on another zone (another account's, or workers.dev) that calls. */
const SHARED_WORKER = parseIp('2a06:98c0:3600::103', 'address') as ParsedIp;

/** navigator.userAgent, or undefined where there is none or reading it throws. */
function userAgent(): string | undefined {
  try {
    const agent = (globalThis as { readonly navigator?: { readonly userAgent?: unknown } }).navigator?.userAgent;
    return typeof agent === 'string' ? agent : undefined;
  } catch {
    return undefined;
  }
}

/** Cloudflare documents navigator.userAgent 'Cloudflare-Workers' as the way to tell code runs in a Worker. */
function workerCheck(): string | undefined {
  const agent = userAgent();
  if (agent === WORKERS_AGENT) return undefined;
  const found = agent === undefined ? 'there is no navigator.userAgent' : `navigator.userAgent is ${quote(agent)}, not '${WORKERS_AGENT}'`;
  return (
    `${found}, so this isn't a Cloudflare Worker and nothing vouches for cf-connecting-ip. ` +
    "In a Worker, keep the global_navigator compatibility flag on (the default since 2022-03-21); elsewhere, use the chain for that runtime"
  );
}

const WORKER_SETS = "Cloudflare replaces cf-connecting-ip on every request a deployed Worker receives from its edge: a request from elsewhere, such as a local workerd or a test?";

/** cf-connecting-ip, which Cloudflare replaces before the Worker runs; its shared Worker address is declared. */
function workerRead(context: ReadContext): ReadResult {
  const single = context.single('cf-connecting-ip');
  if (!single.ok) return hinted(single, WORKER_SETS);
  if (single.ip.text === SHARED_WORKER.text) {
    context.note(`${SHARED_WORKER.text} is the address of every Worker on another zone that calls: declared, never checked`);
    return { ...single, declared: true };
  }
  return { ...single, vouched: true, anchor: 'platform' };
}

const WORKER_NOT_READ = "a Worker reads the visitor from cf-connecting-ip, which Cloudflare sets; this header isn't read";

/** 'cloudflare-worker': cf-connecting-ip; checked by navigator.userAgent at first use. */
export function cloudflareWorker(): HopSpec {
  const definition: HopDefinition = {
    name: 'cloudflare-worker',
    named: 'cloudflare-worker',
    kind: 'platform',
    cloudflare: true,
    position: 'alone',
    at: { kind: 'none' },
    reads: ['cf-connecting-ip'],
    notRead: [
      { header: 'x-forwarded-for', why: WORKER_NOT_READ },
      { header: 'x-real-ip', why: WORKER_NOT_READ },
      { header: 'true-client-ip', why: WORKER_NOT_READ },
    ],
    notes: [
      "Cloudflare replaces a visitor's cf-connecting-ip before the Worker runs.",
      `A Worker on another zone (workers.dev included) that calls arrives as ${SHARED_WORKER.text}, which is declared, never checked.`,
      `Checked at first use: navigator.userAgent is '${WORKERS_AGENT}'. wrangler dev, Miniflare and self-hosted workerd report it too: never serve real traffic from them.`,
    ],
    platformCheck: once(workerCheck),
    read: workerRead,
  };
  return defineHop(Object.freeze(definition));
}

// ---- 'next-dev' ----

/** 'next-dev' runs only where NODE_ENV is 'development', checked at creation and again at first use. */
function nodeEnvProblem(when: string): string | undefined {
  const value = readEnv('NODE_ENV');
  if (value === 'development') return undefined;
  return `${shownVariable('NODE_ENV', value)}${when}, not 'development': 'next-dev' is for next dev only. Use the chain of your deployment everywhere else`;
}

/** ASCII letters lower-cased, nothing else: Host and URL schemes compare case-insensitively, and only in ASCII. */
function asciiLower(text: string): string {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    out += code >= 0x41 && code <= 0x5a ? String.fromCharCode(code + 0x20) : text[i];
  }
  return out;
}

/** A port: 1 to 5 digits, at most 65535. */
function isPort(text: string): boolean {
  if (text.length === 0 || text.length > 5) return false;
  for (let i = 0; i < text.length; i++) {
    const code = text.charCodeAt(i);
    if (code < 0x30 || code > 0x39) return false;
  }
  return Number(text) <= 65535;
}

const LOOPBACK_HOSTS: readonly string[] = ['localhost', '127.0.0.1', '[::1]'];

/** Whether a Host value or URL authority is localhost, 127.0.0.1 or [::1], with an optional port; nothing else. */
function isLoopbackHost(authority: string): boolean {
  const lower = asciiLower(authority);
  for (const host of LOOPBACK_HOSTS) {
    if (!lower.startsWith(host)) continue;
    const rest = lower.slice(host.length);
    return rest === '' || (rest.charCodeAt(0) === 0x3a && isPort(rest.slice(1)));
  }
  return false;
}

/**
 * Whether an Origin (`whole`: nothing may follow the authority) or a Referer is an http or https URL on a loopback
 * host. A user name or password in it never is.
 */
function isLoopbackOrigin(value: string, whole: boolean): boolean {
  const lower = asciiLower(value);
  const start = lower.startsWith('http://') ? 7 : lower.startsWith('https://') ? 8 : 0;
  if (start === 0) return false;
  let end = value.length;
  for (let i = start; i < value.length; i++) {
    const code = value.charCodeAt(i);
    if (code === 0x2f || code === 0x3f || code === 0x23) {
      end = i;
      break;
    }
  }
  if (whole && end !== value.length) return false;
  const authority = value.slice(start, end);
  return authority.indexOf('@') < 0 && isLoopbackHost(authority);
}

/**
 * Check the required loopback Host and any Sec-Fetch-Site, Origin and Referer values supplied.
 * The optional headers can be absent, so passing these checks does not identify a browser or page.
 */
function loopbackRefusal(request: ReadContext['request']): string | undefined {
  const host = request.header('host');
  if (host === undefined) return 'the request has no Host';
  if (!isLoopbackHost(host)) return `Host ${quote(host)} isn't localhost, 127.0.0.1 or [::1]`;
  const site = request.header('sec-fetch-site');
  if (site !== undefined && site !== 'same-origin' && site !== 'none') return `Sec-Fetch-Site ${quote(site)} isn't same-origin or none`;
  const origin = request.header('origin');
  if (origin !== undefined && !isLoopbackOrigin(origin, true)) return `Origin ${quote(origin)} isn't a loopback origin`;
  const referer = request.header('referer');
  if (referer !== undefined && !isLoopbackOrigin(referer, false)) return `Referer ${quote(referer)} isn't on a loopback origin`;
  return undefined;
}

/** The one x-forwarded-for entry, which Next.js fills in from the socket unless the client sent the header. */
function nextDevRead(context: ReadContext): ReadResult {
  const where = context.hop.where;
  const cursor = context.cursor('x-forwarded-for');
  const entry = cursor.next();
  if (entry === undefined) {
    return failure(
      'missing',
      `x-forwarded-for is absent or empty, where ${where} reads the address Next.js fills in from the socket`,
      'Next.js fills it in only when the request has no X-Forwarded-For: an empty one stops it.',
    );
  }
  if (cursor.remaining() > 0) {
    return failure(
      'not-single',
      `x-forwarded-for holds ${cursor.remaining() + 1} entries, where Next.js fills in one, the socket's address`,
      'Next.js keeps an X-Forwarded-For the client sent: something in front of next dev, or a forged header.',
    );
  }
  if (!entry.ok) return failure('not-an-ip', `${entry.source} is ${entry.shown}, not an address, where ${where} reads the socket's address`);
  context.note(`${entry.source} ${entry.ip.text}`);
  const reading: Reading = { ok: true, ip: entry.ip, source: entry.source, header: 'x-forwarded-for' };
  if (classify(entry.ip).class !== 'loopback') {
    context.note('not loopback: declared, as anything that reaches next dev can send it');
    return reading;
  }
  // Development loopback is exempt from private-answer whether checked or declared.
  const refusal = loopbackRefusal(context.request);
  if (refusal !== undefined) {
    context.note(`loopback, but ${refusal}: declared`);
    return { ...reading, privateExempt: true };
  }
  context.note('loopback, Host and available request metadata passed their checks ✓');
  return { ...reading, vouched: true, anchor: 'dev-loopback', privateExempt: true, internal: true };
}

const DEV_LOOPBACK =
  "chain ['next-dev'] trusts loopback in development: a loopback x-forwarded-for is checked only when Host is localhost, 127.0.0.1 or [::1] " +
  '(any port), Sec-Fetch-Site (when sent) is same-origin or none, and Origin and Referer (when sent) are loopback origins; every other answer is declared. ' +
  'Run next dev -H 127.0.0.1: on the default all-interfaces bind anyone on your network can send those headers, and anything that connects from ' +
  'loopback (ssh -L, socat, editor port forwarding, a dev tunnel) can pose as this machine. Never serve real traffic with next dev.';

/** 'next-dev': the one x-forwarded-for entry; loopback checked under the development conditions. */
export function nextDev(): HopSpec {
  const definition: HopDefinition = {
    name: 'next-dev',
    named: 'next-dev',
    kind: 'platform',
    position: 'alone',
    at: { kind: 'none' },
    reads: ['x-forwarded-for'],
    notes: [
      'Development only: NODE_ENV must be development. Run next dev -H 127.0.0.1.',
      'A loopback x-forwarded-for is checked when Host is localhost, 127.0.0.1 or [::1] and the available Sec-Fetch-Site, Origin and Referer values pass the loopback checks. Other addresses are declared.',
      'Anything that connects from loopback (ssh -L, socat, editor port forwarding) can pose as this machine.',
    ],
    startup: () => {
      const problem = nodeEnvProblem('');
      return problem === undefined ? [] : [`${problem}.`];
    },
    firstUse: (context) => context.warn({ code: 'dev-loopback', message: DEV_LOOPBACK }),
    platformCheck: once(() => nodeEnvProblem(' at first use')),
    read: nextDevRead,
  };
  return defineHop(Object.freeze(definition));
}
