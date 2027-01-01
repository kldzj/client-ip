// The origin secret: a header a hop sets to a value only it knows, so a request that carries the value passed that hop.
// A missing or malformed value makes the whole secret 'secret-unset', which never falls back to the other values. A
// duplicate header line arrives comma-joined, so a value with a comma is invalid. The comparison is written by hand,
// since Workers and the Edge runtime have no node:crypto.

import {
  type EnvOriginSecret,
  isHeaderName,
  type OriginSecret,
  quote,
  type Secret,
  type SecretCheck,
  type SecretFailure,
  type SecretMode,
  type SecretVariables,
  shownOption,
  unknownKeys,
} from './hop.js';
import { lookupEnv, onWorkers, readEnv } from './internal/env.js';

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

// ---- originSecretFromEnv ----

/** Where originSecretFromEnv() keeps its options on the object it returns, readable by every copy of the library. */
const ORIGIN_SECRET_FROM_ENV = Symbol.for('@kldzj/client-ip originSecretFromEnv');

/**
 * An origin secret that the environment switches on, for a hop's `originSecret`. All variables are read once, at first
 * use. An empty variable counts as unset.
 *
 * - Every secret unset, and the switch unset or `false`: off, as without `originSecret`. On Cloudflare Workers only
 *   `false` means off, since `process.env` can lack the Worker's variables there.
 * - Every secret set, and the switch unset or `false`: report-only, as with `enforce: false`.
 * - Every secret set, and the switch `true`: enforced.
 *
 * Anything else is an error: only some of the secrets, a malformed one, another word in the switch, or a variable that
 * can't be read, such as on Deno without --allow-env. Then describe() throws, every request is 'secret-unset' and
 * clientIp.refuses() is true. Messages name the variables, never their values.
 */
export function originSecretFromEnv(options: {
  /** The header the hop sets, as in OriginSecret. */
  header: string;
  /** The name of the secret's variable, or a list of names, each of whose values is accepted. */
  value: string | readonly string[];
  /** The name of the variable that switches enforcement on. */
  enforce: string;
}): EnvOriginSecret {
  const given: unknown = options;
  const copy = typeof given === 'object' && given !== null && !Array.isArray(given) ? { ...given } as Record<string, unknown> : given;
  if (copy !== given && Array.isArray((copy as Record<string, unknown>).value)) {
    (copy as Record<string, unknown>).value = Object.freeze([...((copy as Record<string, unknown>).value as unknown[])]);
  }
  const made = {};
  // boxed, so that options of the wrong type are still recognised and reported with the chain's other problems
  Object.defineProperty(made, ORIGIN_SECRET_FROM_ENV, { value: Object.freeze({ options: Object.freeze(copy) }), enumerable: false, writable: false, configurable: false });
  return Object.freeze(made) as EnvOriginSecret;
}

/** The options of an object originSecretFromEnv() made, by any copy of the library, in a box, or undefined. */
function envOptions(value: unknown): { readonly options: unknown } | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  try {
    const box = (value as Record<symbol, unknown>)[ORIGIN_SECRET_FROM_ENV];
    return typeof box === 'object' && box !== null ? (box as { readonly options: unknown }) : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Whether `name` is a name originSecretFromEnv() takes: [A-Za-z_][A-Za-z0-9_]*, and no word a switch holds, which is
 * what `enforce: process.env.NAME` gives.
 */
function isPlainName(name: unknown): name is string {
  if (typeof name !== 'string' || name.length === 0 || name.length > 256 || isSwitchWord(name)) return false;
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    if (!isLetter(c) && c !== 0x5f && (i === 0 || !isDigit(c))) return false;
  }
  return true;
}

function isSwitchWord(text: string): boolean {
  return ['true', 'false', 'yes', 'no', 'on', 'off', 'enabled', 'disabled'].includes(text.toLowerCase());
}

const isDigit = (c: number): boolean => c >= 0x30 && c <= 0x39;
const isUpper = (c: number): boolean => c >= 0x41 && c <= 0x5a;
const isLower = (c: number): boolean => c >= 0x61 && c <= 0x7a;
const isLetter = (c: number): boolean => isUpper(c) || isLower(c);

/**
 * Whether text has the shape of a generated value: letters and digits mixed, or a run longer than any word. Text with
 * hardly any digits is words if it has no five consonants in a row and its case changes rarely.
 */
function looksGenerated(text: string): boolean {
  let run = 0;
  let longest = 0;
  let consonants = 0;
  let mostConsonants = 0;
  let digitChanges = 0;
  let caseChanges = 0;
  let humps = 0;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    const before = i === 0 ? 0 : text.charCodeAt(i - 1);
    run = isLetter(c) || isDigit(c) ? run + 1 : 0;
    longest = Math.max(longest, run);
    consonants = isLetter(c) && !'aeiouy'.includes(text.charAt(i).toLowerCase()) ? consonants + 1 : 0;
    mostConsonants = Math.max(mostConsonants, consonants);
    if ((isDigit(c) && isLetter(before)) || (isLetter(c) && isDigit(before))) digitChanges++;
    if (isUpper(c) && isLower(before)) humps++;
    if ((isUpper(c) && isLower(before)) || (isLower(c) && isUpper(before))) caseChanges++;
  }
  const mixed = text !== text.toLowerCase() && text !== text.toUpperCase();
  const long = longest >= 24 || (text.length >= 16 && digitChanges + humps >= 6) || (text.length >= MIN_LENGTH && mixed);
  const words = digitChanges <= (longest < 24 ? 3 : 1) && mostConsonants < 5 && caseChanges < text.length * 0.45;
  return long && !words;
}

/** Whether text is more likely a secret than a variable's name, as in `value: process.env.ORIGIN_SECRET`. */
function looksSecret(text: string): boolean {
  if (looksGenerated(text)) return true;
  return text.length >= MIN_LENGTH && !isVariableName(text);
}

/** A refused value as a message shows it. Text could be the secret itself, so only its length is shown. */
function shownRefused(given: unknown): string {
  if (typeof given !== 'string' || given === '' || isSwitchWord(given)) return shownOption(given);
  return `text of ${given.length} characters${looksSecret(given) || given.length >= MIN_LENGTH ? ', which may be the secret itself' : ''}`;
}

/** Why text was refused that could still be a name, and what to use instead, as sentences to append. */
function generatedAdvice(refused: readonly unknown[], separator: string): string {
  if (!refused.some((given) => typeof given === 'string' && looksGenerated(given))) return '';
  return ` Text looks generated with a long run without a separator or many changes between letters, digits and cases. For a name, use short words separated by ${separator}.`;
}

/** An option of a literal originSecret or fromEnv() as a message shows it: hidden only if it looks like a secret. */
function shownGiven(given: unknown): string {
  return typeof given === 'string' && looksSecret(given) ? shownRefused(given) : shownOption(given);
}

/** Whether a name can be shown before a variable of that name was found: names are upper-case by convention. */
function isConventional(name: string): boolean {
  return name === name.toUpperCase();
}

interface EnvNames {
  readonly header: string;
  readonly value: readonly string[];
  readonly enforce: string;
}

/** The names originSecretFromEnv() was given, or the problems with them. */
function envOriginSecret(given: unknown): EnvNames | { readonly problems: readonly string[] } {
  const called = 'originSecretFromEnv()';
  if (typeof given !== 'object' || given === null || Array.isArray(given)) {
    return { problems: [`${called} takes { header, value, enforce }, such as { header: 'x-origin-auth', value: 'ORIGIN_SECRET', enforce: 'ORIGIN_SECRET_ENFORCE' }, not ${kindOf(given)}.`] };
  }
  const { header, value, enforce } = given as Record<string, unknown>;
  const problems = unknownKeys(given, OPTIONS, called);
  if (!isHeaderName(header) || looksGenerated(header)) problems.push(`${called}: header must be a header name, such as 'x-origin-auth', not ${shownRefused(header)}.${generatedAdvice([header], '-')}`);

  const names: readonly unknown[] = Array.isArray(value) ? value : [value];
  const refused = names.filter((name) => !isPlainName(name) || looksSecret(name));
  const bad = names.length === 0 ? ['an empty array'] : refused.map(shownRefused);
  if (bad.length > 0) problems.push(`${called}: value is the name of a variable, or a list of names, such as 'ORIGIN_SECRET', not ${bad.join(', ')}.${generatedAdvice(refused, '_')}`);
  if (!isPlainName(enforce) || looksSecret(enforce)) {
    problems.push(`${called}: enforce is the name of the variable that switches enforcement on, such as 'ORIGIN_SECRET_ENFORCE', not ${shownRefused(enforce)}.${generatedAdvice([enforce], '_')}`);
  }
  if (problems.length > 0) return { problems };

  const all = [...names, enforce] as string[];
  const twice = all.find((name, i) => all.indexOf(name) !== i);
  if (twice !== undefined) return { problems: [`${called} names ${isConventional(twice) ? twice : 'one variable'} twice: each secret and the switch has a variable of its own.`] };
  return { header: (header as string).toLowerCase(), value: names as readonly string[], enforce: enforce as string };
}

interface Switched {
  readonly outcome: Resolved;
  /** The variables as messages name them. */
  readonly value: string;
  readonly enforce: string;
  /** Why a name isn't shown, as a sentence without its full stop, when one isn't. */
  readonly hidden: string | undefined;
}

const HIDDEN_NAME = 'A name with lower-case letters is shown only if its variable is set, since it could be the secret itself';

/** Reads the variables and decides the mode. Every problem is reported at once. */
function resolveSwitched({ value: names, enforce }: EnvNames): Switched {
  let hidden = false;
  const read = (name: string, option: string) => {
    const found = lookupEnv(name);
    const value = found?.value ?? '';
    const show = value !== '' || isConventional(name);
    if (!show) hidden = true;
    return { shown: show ? name : `${option} (name not shown, ${name.length} characters)`, value, readable: found !== undefined };
  };
  const given = names.map((name, i) => read(name, names.length === 1 ? 'value' : `value[${i}]`));
  const switching = read(enforce, 'enforce');
  const list = (variables: readonly { readonly shown: string }[]): string => listed(variables.map(({ shown }) => shown));
  const are = (variables: readonly unknown[]): string => (variables.length === 1 ? 'is' : 'are');
  const noun = (variables: readonly unknown[]): string => `the origin secret's ${variables.length === 1 ? 'variable' : 'variables'}`;
  const word = switching.value;
  const all = [...given, switching];
  const unreadable = all.filter(({ readable }) => !readable);
  const set = given.filter(({ value }) => value !== '');
  const unset = given.filter(({ value, readable }) => value === '' && readable);

  const problems: string[] = [];
  const workersAdvice = `A Worker needs nodejs_compat and a compatibility date from 2025-04-01 for its variables in process.env. To leave the check off, set ${switching.shown} to false`;
  if (unreadable.length > 0) {
    const why =
      typeof (globalThis as { Deno?: unknown }).Deno !== 'undefined'
        ? 'Deno reads variables only with --allow-env'
        : onWorkers()
          ? workersAdvice
          : 'This runtime has no process.env with text values';
    problems.push(`${noun(unreadable)} ${list(unreadable)} can't be read in this process. ${why}`);
  }
  if (word !== '' && word !== 'true' && word !== 'false') problems.push(`${switching.shown} must be exactly true or false, or unset`);
  for (const { shown, value } of set) {
    const problem = valueProblem(value);
    if (problem !== undefined) problems.push(`the origin secret's variable ${shown} ${problem}`);
  }
  if (set.length > 0 && unset.length > 0) {
    problems.push(`${noun(unset)} ${list(unset)} ${are(unset)} not set, but ${list(set)} ${are(set)}. Set all of them or none`);
  }
  if (unset.length === given.length) {
    if (word === 'true') problems.push(`${switching.shown} is true, but ${list(unset)} ${are(unset)} not set. Set the origin secret, or set ${switching.shown} to false`);
    // unset looks the same as a binding missing from process.env, whatever else that holds
    else if (word === '' && switching.readable && onWorkers()) problems.push(`${noun(all)} ${list(all)} can't be read in this process or are not set. ${workersAdvice}`);
  }
  const outcome: Resolved =
    problems.length > 0
      ? { problem: `${problems.join('. Also, ')}${hidden ? `. ${HIDDEN_NAME}` : ''}` }
      : set.length === 0
        ? { values: [], mode: 'off' }
        : { values: Object.freeze(set.map(({ value }) => value)), mode: word === 'true' ? 'enforced' : 'report-only' };
  return { outcome, value: list(given), enforce: switching.shown, hidden: hidden ? HIDDEN_NAME : undefined };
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

/**
 * A value as code, a function or the environment gave it: its values, or why the secret is unset; `missing` when no
 * value was given. `mode` comes from originSecretFromEnv() only.
 */
type Resolved = { readonly values: readonly string[]; readonly mode?: SecretMode } | { readonly problem: string; readonly missing?: true };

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
    const shown = unset.map((name) => (looksSecret(name) ? `(name not shown, since its ${name.length} characters may be the secret itself)` : name));
    const which = unset.length === 1 ? `variable ${shown[0]} is` : `variables ${listed(shown)} are`;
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
  const box = envOptions(value);
  if (box !== undefined) {
    const names = envOriginSecret(box.options);
    if ('problems' in names) return names;
    let switched: Switched | undefined;
    const resolve = (): Switched => (switched ??= resolveSwitched(names));
    const variables: SecretVariables = Object.freeze({
      get value() {
        return resolve().value;
      },
      get enforce() {
        return resolve().enforce;
      },
      get hidden() {
        return resolve().hidden;
      },
    });
    return { check: makeCheck(names.header, variables, () => resolve().outcome, () => `from ${variables.value}`, names.value.length) };
  }
  if (typeof value !== 'object' || value === null || Array.isArray(value)) {
    return { problems: [`${called} takes originSecret as { header, value, enforce }, such as { header: 'x-origin-auth', value: fromEnv('ORIGIN_SECRET') }, not ${kindOf(value)}.`] };
  }
  const option = value as Partial<Record<keyof OriginSecret, unknown>> & Record<string, unknown>;
  const problems: string[] = [];
  for (const key of Object.keys(option)) {
    if (!OPTIONS.includes(key)) problems.push(`originSecret has no option ${quote(key)}; it takes 'header', 'value' and 'enforce'.`);
  }

  let header: string | undefined;
  if (!isHeaderName(option.header)) problems.push(`originSecret.header must be a header name, such as 'x-origin-auth', not ${shownGiven(option.header)}.`);
  else header = option.header.toLowerCase();

  if (option.enforce !== undefined && typeof option.enforce !== 'boolean') problems.push(`originSecret.enforce is true or false, not ${shownOption(option.enforce)}.`);
  const enforce = option.enforce !== false;

  const shownHeader = header === undefined ? '' : ` for ${header}`;
  let given: () => Resolved;
  let how: () => string;
  let count: number | undefined;
  const names = envNames(option.value);
  if (names !== undefined) {
    const bad = names.filter((name) => !isVariableName(name));
    if (bad.length > 0) problems.push(`fromEnv() takes the names of environment variables, not ${bad.map(shownGiven).join(', ')}.`);
    const variables = names as readonly string[];
    given = () => resolveEnv(variables);
    how = () => `from ${listed(variables)}`;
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
    how = () => 'from a function';
  } else {
    const resolved = resolveGiven(option.value, `originSecret.value${shownHeader}`);
    // a string, or an array of strings, is checked now; a missing value is 'secret-unset' at first use, so that a build
    // without the variable still runs
    if ('problem' in resolved && resolved.missing !== true) problems.push(`${resolved.problem}.`);
    given = () => resolved;
    how = () => 'given in code';
    count = 'values' in resolved ? resolved.values.length : undefined;
  }

  if (problems.length > 0 || header === undefined) return { problems: Object.freeze(problems) };
  return { check: makeCheck(header, enforce ? 'enforced' : 'report-only', given, how, count) };
}

/** Whether a value, or an array entry, is missing: undefined, null or ''. */
function isMissing(value: unknown): boolean {
  return value === undefined || value === null || value === '';
}

/** `policy` is the mode, or the variables that decide it. */
function makeCheck(header: string, policy: 'report-only' | 'enforced' | SecretVariables, given: () => Resolved, how: () => string, count: number | undefined): SecretCheck {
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
    mode() {
      if (typeof policy === 'string') return policy;
      const outcome = resolve();
      return ('values' in outcome ? outcome.mode : undefined) ?? 'enforced';
    },
    get enforce() {
      return check.mode() === 'enforced';
    },
    ...(typeof policy === 'string' ? {} : { variables: policy }),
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
      // 0 values: switched off
      return n === undefined || n === 0 ? how() : `${how()}, ${n} ${n === 1 ? 'value' : 'values'}`;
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
