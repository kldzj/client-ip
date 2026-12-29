// The origin secret: a header a hop sets to a value only it knows, so a request that carries the value passed that hop.
// A missing or malformed value makes the whole secret 'secret-unset', which never falls back to the other values. A
// duplicate header line arrives comma-joined, so a value with a comma is invalid. The comparison is written by hand,
// since Workers and the Edge runtime have no node:crypto.

import { isHeaderName, type OriginSecret, quote, type Secret, type SecretCheck, type SecretFailure, shownOption } from './hop.js';
import { readEnv } from './internal/env.js';

/** The shortest value accepted: 32 characters of base64url carry 192 bits. */
const MIN_LENGTH = 32;

/** Where fromEnv() keeps its variable names on the function it returns, readable by every copy of the library. */
const FROM_ENV = Symbol.for('@kldzj/client-ip fromEnv');

const GENERATE = `node -e "console.log(crypto.randomBytes(32).toString('base64url'))"`;

// ---- fromEnv ----

/**
 * A function for originSecret.value that reads the named environment variables at first use. Messages name the
 * variables, never their values. An unset, empty or unreadable variable (Deno without --allow-env) gives
 * 'secret-unset', even with `enforce: false`. A rotation needs every variable it names.
 */
export function fromEnv(name: string, ...rotation: string[]): () => Secret | undefined {
  const names: readonly unknown[] = Object.freeze([name, ...rotation]);
  const read = (): Secret | undefined => {
    const values: string[] = [];
    for (const variable of names) {
      const value = typeof variable === 'string' ? readEnv(variable) : undefined;
      if (value === undefined || value === '') return undefined;
      values.push(value);
    }
    return values.length === 1 ? values[0] : Object.freeze(values);
  };
  Object.defineProperty(read, FROM_ENV, { value: names, enumerable: false, writable: false, configurable: false });
  return read;
}

/** The variable names of a function fromEnv() made, by any copy of the library, or undefined for any other value. */
function envNames(value: unknown): readonly unknown[] | undefined {
  if (typeof value !== 'function') return undefined;
  try {
    const names = (value as unknown as Record<symbol, unknown>)[FROM_ENV];
    return Array.isArray(names) ? names : undefined;
  } catch {
    return undefined;
  }
}

/** Whether `name` can be an environment variable's name: printable ASCII, no '=' or space. */
function isVariableName(name: unknown): name is string {
  if (typeof name !== 'string' || name.length === 0 || name.length > 256) return false;
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    if (c <= 0x20 || c > 0x7e || c === 0x3d) return false;
  }
  return true;
}

// ---- Values ----

function isBase64Url(code: number): boolean {
  return (code >= 0x41 && code <= 0x5a) || (code >= 0x61 && code <= 0x7a) || (code >= 0x30 && code <= 0x39) || code === 0x2d || code === 0x5f;
}

/** What is wrong with one value, as the end of a sentence about it, or undefined. Never shows any of it. */
function valueProblem(value: string): string | undefined {
  for (let i = 0; i < value.length; i++) {
    if (isBase64Url(value.charCodeAt(i))) continue;
    const last = value.charCodeAt(value.length - 1);
    if (last === 0x0a || last === 0x0d || last === 0x20 || last === 0x09) {
      return 'ends with a line break or a space (a file saved with a trailing newline?); a value is base64url alone';
    }
    return `has a character outside base64url (A–Z, a–z, 0–9, - and _). Generate one with ${GENERATE}`;
  }
  if (value.length < MIN_LENGTH) return `is shorter than ${MIN_LENGTH} characters. Generate one with ${GENERATE}`;
  return undefined;
}

/** What a value that should hold a secret is, by its type alone: a numeric token or a string must never be shown. */
function kindOf(value: unknown): string {
  if (value === null || value === undefined) return String(value);
  if (Array.isArray(value)) return 'an array';
  return typeof value === 'object' ? 'an object' : `a ${typeof value}`;
}

/** A value as code or a function gave it: its values, or why the secret is unset; `missing` when no value was given. */
type Resolved = { readonly values: readonly string[] } | { readonly problem: string; readonly missing?: true };

const UNSET_ADVICE = "Set it, or remove originSecret (every answer is then 'declared')";

/**
 * Resolves a Secret that code gave, or a function returned. `what` names it for messages ('originSecret.value for
 * x-proxy-auth', 'the value the function given as originSecret.value returned'). Malformed strings are problems too.
 */
function resolveGiven(value: unknown, what: string): Resolved {
  if (isMissing(value)) {
    return { problem: `${what} is ${value === '' ? 'empty' : String(value)}, so the origin secret is unset. ${UNSET_ADVICE}`, missing: true };
  }
  if (typeof value === 'string') {
    const problem = valueProblem(value);
    return problem === undefined ? { values: Object.freeze([value]) } : { problem: `${what} ${problem}` };
  }
  if (Array.isArray(value)) {
    if (value.length === 0) return { problem: `${what} is an empty array, so the origin secret is unset. ${UNSET_ADVICE}`, missing: true };
    // malformed entries first: they are mistakes in code, which a missing entry mustn't hide
    for (let i = 0; i < value.length; i++) {
      const entry: unknown = value[i];
      if (isMissing(entry)) continue;
      if (typeof entry !== 'string') return { problem: `${what} has ${kindOf(entry)} at entry ${i + 1}: every value is a string` };
      const problem = valueProblem(entry);
      if (problem !== undefined) return { problem: `${what}, entry ${i + 1} of ${value.length}, ${problem}` };
    }
    const at = (value as unknown[]).findIndex(isMissing);
    if (at >= 0) {
      return { problem: `${what} has no value at entry ${at + 1} of ${value.length}, so the origin secret is unset: a rotation needs every value. ${UNSET_ADVICE}`, missing: true };
    }
    return { values: Object.freeze([...(value as string[])]) };
  }
  if (typeof (value as { then?: unknown }).then === 'function') return { problem: `${what} is a Promise: it must be the value itself` };
  return { problem: `${what} is ${kindOf(value)}: it must be a string, or an array of strings during a rotation` };
}

/** Resolves fromEnv()'s variables, naming each that is unset or malformed. */
function resolveEnv(names: readonly string[]): Resolved {
  const values: string[] = [];
  const unset: string[] = [];
  for (const name of names) {
    const value = readEnv(name);
    if (value === undefined || value === '') unset.push(name);
    else {
      const problem = valueProblem(value);
      if (problem !== undefined) return { problem: `the origin secret's variable ${name} ${problem}` };
      values.push(value);
    }
  }
  if (unset.length > 0) {
    const deno = typeof (globalThis as { Deno?: unknown }).Deno !== 'undefined' ? ' (Deno reads variables only with --allow-env)' : '';
    const which = unset.length === 1 ? `variable ${unset[0]} is` : `variables ${listed(unset)} are`;
    const rotation = names.length > 1 ? ', and a rotation needs every variable it names' : '';
    return { problem: `the origin secret's ${which} not set in this process${deno}${rotation}. ${UNSET_ADVICE}` };
  }
  return { values: Object.freeze(values) };
}

function listed(items: readonly string[]): string {
  return items.length <= 2 ? items.join(' and ') : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`;
}

// ---- The comparison ----

/**
 * Whether `given` equals one of `values`, in time that depends on the values' lengths and not on `given`: every value
 * is compared in full, character by character, with no early exit and no branch on what was compared. Characters past
 * the end of `given` compare as 0, and a length difference fails the comparison.
 */
export function equalsAny(given: string, values: readonly string[]): boolean {
  let found = 0;
  for (let v = 0; v < values.length; v++) {
    const value = values[v]!;
    let diff = given.length ^ value.length;
    for (let i = 0; i < value.length; i++) diff |= value.charCodeAt(i) ^ (given.charCodeAt(i) | 0);
    // 1 when diff is 0, else 0, without a branch: diff | -diff has its sign bit set for any non-zero diff
    found |= ((diff | -diff) >>> 31) ^ 1;
  }
  return found === 1;
}

/** A header value without the optional whitespace around it (RFC 9110 §5.5), as Fetch and Node.js already trim. */
function trimOws(value: string): string {
  let start = 0;
  let end = value.length;
  while (start < end && (value.charCodeAt(start) === 0x20 || value.charCodeAt(start) === 0x09)) start++;
  while (end > start && (value.charCodeAt(end - 1) === 0x20 || value.charCodeAt(end - 1) === 0x09)) end--;
  return start === 0 && end === value.length ? value : value.slice(start, end);
}

// ---- Header names ----

const HOP_BY_HOP = new Set(['connection', 'keep-alive', 'te', 'trailer', 'transfer-encoding', 'upgrade']);
/** Headers Node.js keeps only the first line of (node:http's message.headers), and cookies, which it joins its own way. */
const FIRST_LINE_ONLY = new Set([
  'age',
  'authorization',
  'content-length',
  'content-type',
  'etag',
  'expires',
  'from',
  'if-modified-since',
  'if-unmodified-since',
  'last-modified',
  'location',
  'max-forwards',
  'referer',
  'retry-after',
  'server',
  'user-agent',
]);
/** Headers Cloudflare's Transform Rules can't set: the visitor's address and protocol. */
const CLOUDFLARE_RESERVED = new Set(['x-forwarded-for', 'x-forwarded-proto', 'true-client-ip', 'x-real-ip']);
/** The Fetch standard's forbidden request-header names, which Transform Rules can't set either (sec-* and proxy-* too). */
const FORBIDDEN = new Set([
  'accept-charset',
  'accept-encoding',
  'access-control-request-headers',
  'access-control-request-method',
  'connection',
  'content-length',
  'cookie',
  'cookie2',
  'date',
  'dnt',
  'expect',
  'host',
  'keep-alive',
  'origin',
  'referer',
  'set-cookie',
  'te',
  'trailer',
  'transfer-encoding',
  'upgrade',
  'via',
]);

const SUGGESTION = "Use a header of its own, such as 'x-origin-auth'.";

/** Why a secret can't use a lower-cased header name, as a sentence, or undefined. */
function secretHeaderProblem(header: string, context: { readonly reads: ReadonlySet<string>; readonly cloudflare: boolean }): string | undefined {
  const shown = `originSecret.header ${quote(header)}`;
  if (header === 'host') return `${shown} routes the request, so it can't carry a secret. ${SUGGESTION}`;
  if (HOP_BY_HOP.has(header) || header.startsWith('proxy-')) return `${shown} is a hop-by-hop header, which proxies consume or drop. ${SUGGESTION}`;
  if (header.startsWith('cf-')) return `${shown} is a Cloudflare header: only Cloudflare sets cf-* headers. ${SUGGESTION}`;
  if (header === 'cookie' || header === 'set-cookie') return `${shown} holds cookies, which runtimes join their own way, so a visitor's second line wouldn't stay visible. ${SUGGESTION}`;
  if (FIRST_LINE_ONLY.has(header)) {
    return `${shown} is one Node.js keeps only the first line of, so a visitor's duplicate line wouldn't stay visible. ${SUGGESTION}`;
  }
  if (context.reads.has(header)) return `${shown} is a header this chain reads, so its value would be read for two things. ${SUGGESTION}`;
  if (context.cloudflare && (header.startsWith('x-cf-') || CLOUDFLARE_RESERVED.has(header) || FORBIDDEN.has(header) || header.startsWith('sec-'))) {
    return `${shown} is one a Transform Rule can't set: use 'x-origin-auth'.`;
  }
  return undefined;
}

// ---- The check ----

const OPTIONS = ['header', 'value', 'enforce'];

/**
 * The check for a hop's `originSecret` option, as given to the hop function `called` ('traefik()'): the SecretCheck,
 * or the problems with the option, as sentences, which the hop reports among its issues. Never throws for a bad option.
 */
export function originSecretCheck(value: unknown, called: string): { readonly check: SecretCheck } | { readonly problems: readonly string[] } {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return { problems: [`${called} takes originSecret as { header, value, enforce }, such as { header: 'x-origin-auth', value: fromEnv('ORIGIN_SECRET') }, not ${kindOf(value)}.`] };
  }
  const option = value as Partial<Record<keyof OriginSecret, unknown>> & Record<string, unknown>;
  const problems: string[] = [];
  for (const key of Object.keys(option)) {
    if (!OPTIONS.includes(key)) problems.push(`originSecret has no option ${quote(key)}; it takes 'header', 'value' and 'enforce'.`);
  }

  let header: string | undefined;
  if (!isHeaderName(option.header)) problems.push(`originSecret.header must be a header name, such as 'x-origin-auth', not ${shownOption(option.header)}.`);
  else header = option.header.toLowerCase();

  if (option.enforce !== undefined && typeof option.enforce !== 'boolean') problems.push(`originSecret.enforce is true or false, not ${shownOption(option.enforce)}.`);
  const enforce = option.enforce !== false;

  const shownHeader = header === undefined ? '' : ` for ${header}`;
  let given: () => Resolved;
  let how: string;
  let count: number | undefined;
  const names = envNames(option.value);
  if (names !== undefined) {
    const bad = names.filter((name) => !isVariableName(name));
    if (bad.length > 0) problems.push(`fromEnv() takes the names of environment variables, not ${bad.map(shownOption).join(', ')}.`);
    const variables = names as readonly string[];
    given = () => resolveEnv(variables);
    how = `from ${listed(variables)}`;
    count = variables.length;
  } else if (typeof option.value === 'function') {
    const fn = option.value as () => unknown;
    given = () => {
      let result: unknown;
      try {
        result = fn();
      } catch {
        return { problem: `the function given as originSecret.value${shownHeader} threw, so the origin secret is unset` };
      }
      return resolveGiven(result, `the value the function given as originSecret.value${shownHeader} returned`);
    };
    how = 'from a function';
  } else {
    const resolved = resolveGiven(option.value, `originSecret.value${shownHeader}`);
    // a string, or an array of strings, is checked now; a missing value is 'secret-unset' at first use, so that a build
    // without the variable still runs
    if ('problem' in resolved && resolved.missing !== true) problems.push(`${resolved.problem}.`);
    given = () => resolved;
    how = 'given in code';
    count = 'values' in resolved ? resolved.values.length : undefined;
  }

  if (problems.length > 0 || header === undefined) return { problems: Object.freeze(problems) };
  return { check: makeCheck(header, enforce, given, how, count) };
}

/** Whether a value, or an array entry, is missing: undefined, null or ''. */
function isMissing(value: unknown): boolean {
  return value === undefined || value === null || value === '';
}

function makeCheck(header: string, enforce: boolean, given: () => Resolved, how: string, count: number | undefined): SecretCheck {
  let resolved: Resolved | undefined;
  let values: readonly string[] = [];
  /** Set by problems(), which createClientIp() runs before any request, for the wording of the warnings. */
  let cloudflare = false;
  const resolve = (): Resolved => {
    if (resolved === undefined) {
      resolved = given();
      if ('values' in resolved) values = resolved.values;
    }
    return resolved;
  };

  const check: SecretCheck = {
    header,
    enforce,
    problems(context) {
      cloudflare = context.cloudflare;
      const problem = secretHeaderProblem(header, context);
      return problem === undefined ? [] : [problem];
    },
    ready() {
      const outcome = resolve();
      return 'problem' in outcome ? outcome.problem : undefined;
    },
    matches(value) {
      resolve();
      if (value === undefined || values.length === 0 || value.indexOf(',') >= 0) return false;
      return equalsAny(trimOws(value), values);
    },
    failed(context) {
      reportFailure(context, header, cloudflare);
    },
    simulated() {
      // simulate() refuses in production; so does this, which nothing else reads
      if (readEnv('NODE_ENV') === 'production') return undefined;
      resolve();
      return values[0];
    },
    get source() {
      const n = resolved !== undefined && 'values' in resolved ? resolved.values.length : count;
      return n === undefined ? how : `${how}, ${n} ${n === 1 ? 'value' : 'values'}`;
    },
  };
  return Object.freeze(check);
}

// ---- secret-rule-missing ----

function reportFailure(context: SecretFailure, header: string, cloudflare: boolean): void {
  const { where, enforce } = context;
  const outcome = enforce ? 'enforced, so answered as unknown' : "report-only, so any known answer is declared and its bucket starts with 'unverified'";
  const zone = context.cfWorker !== undefined && context.cfWorker !== '';
  const signs = cloudflare ? ' with cf-ray or cf-connecting-ip' : '';
  const failed = `${signs} failed the ${header} check for ${where}`;
  const why = cloudflare
    ? 'Host and CF-Worker are clues only. ' + (zone
      ? `If your Worker builds a new request, forward the incoming ${header} only to your verified origin. A Worker from another zone could also have called the origin directly.`
      : `Check that the Transform Rule that sets ${header} covers that hostname.`)
    : `If it came through ${where}, check the line that sets ${header} and any key rotation. It may also have bypassed ${where}.`;
  context.warn({
    code: 'secret-rule-missing',
    scope: context.scope,
    rule: `${where}\n${header}\n${enforce}\n${cloudflare}`,
    signed: context.signed,
    host: context.host,
    cfWorker: context.cfWorker,
    message: (pair) => `a request${failed} (Host / CF-Worker zone: ${pair}); ${outcome}. ${why}`,
    summary: (listing, unsigned) =>
      `requests${failed}; ${outcome}. This hour, by Host / CF-Worker zone: ${listing}. ` +
      (cloudflare
        ? `Host and CF-Worker are clues only. Check the Transform Rule and any Workers on your routes that might drop ${header}.`
        : why) +
      (unsigned > 0 ? ` +${unsigned} without ${cloudflare ? 'Cloudflare signs' : 'signs'}.` : ''),
  });
}
