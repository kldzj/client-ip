// The hop contract. Every hop is a HopSpec that defineHop() makes from a HopDefinition. createClientIp() compiles the
// chain from the definitions and checks it as a whole (src/startup.ts), and the walk (src/walk.ts) reads each request
// through them. proxy() and proxies() in src/hops/proxy.ts are the reference implementations.

import type { UnknownReason } from './errors.js';
import { CLASS_CIDRS, classify } from './address-classes.js';
import { quote } from './internal/text.js';
import type { ParsedIp } from './ip.js';
import { type IpRanges, ipRanges, isEnvRanges, matcherOf, type RangeInput } from './ranges.js';
import type { ReadRequest } from './request.js';
import { maskVisitor, type WarningEvent } from './warnings.js';

// ---- Public types ----

/** The hops named by a string, each carrying its product's verified behaviour. */
export type HopName = 'cloudflare' | 'cloudflare-tunnel' | 'cloudflare-worker' | 'traefik' | 'caddy' | 'vercel' | 'next-dev';

export const HOP_NAMES: readonly HopName[] = Object.freeze(['cloudflare', 'cloudflare-tunnel', 'cloudflare-worker', 'traefik', 'caddy', 'vercel', 'next-dev']);

/** List headers: each hop appends its record, and they are read from the right. */
export type ListHeader = 'x-forwarded-for' | 'forwarded';
/** A header that holds one address, which the hop replaces. */
export type SingleHeader = 'x-real-ip' | 'true-client-ip' | 'x-client-ip' | (string & {});
/**
 * The header the hop's config line writes. List headers are read from the right; others hold one address. A pair
 * [single, list] names two different headers whose records must agree.
 */
export type Writes = ListHeader | SingleHeader | readonly [SingleHeader, ListHeader];
/**
 * The hop's own addresses: ranges as ipRanges() takes them, 'unix' for an innermost hop on a Unix socket, or
 * 'unchecked'. Only single addresses, 'loopback' and 'unix' anchor a peer; wider ranges check consistency. With
 * 'unchecked', or no `at` on the innermost hop, a request that bypasses the hop can choose the declared address unless
 * something else anchors.
 */
export type At = RangeInput | 'unix' | 'unchecked';

/**
 * One value, or several during a rotation. Each is base64url (A–Z a–z 0–9 - _) and at least 32 characters long. An
 * undefined or empty value anywhere makes the whole secret 'secret-unset'. A request's header must be exactly one of
 * the values, so a duplicate line or a comma list is invalid.
 */
export type Secret = string | readonly string[];

/** A header the hop sets to a secret value, which only a request that passed the hop carries. */
export interface OriginSecret {
  /**
   * The header name, such as 'x-origin-auth'. createClientIp() refuses some names, such as headers the chain reads and
   * names a visitor could hide a second line in.
   */
  header: string;
  /** A function runs once, at first use. fromEnv() makes one that reads environment variables. */
  value: Secret | (() => Secret | undefined);
  /** Default true. With false, a failed check makes a known answer 'declared' and its bucket starts with 'unverified'. */
  enforce?: boolean;
}

/**
 * An origin secret and its switch in environment variables, made by originSecretFromEnv(). Opaque. It is a type alone:
 * the private member makes TypeScript refuse a spread, which would lose the variables.
 */
export declare class EnvOriginSecret {
  private constructor();
  private readonly opaque: true;
}

declare const HOP_SPEC: unique symbol;
/** A hop made by cloudflare(), traefik(), proxy() and the other hop functions. Opaque. */
export interface HopSpec {
  readonly [HOP_SPEC]: true;
}

/** One hop of a chain: a HopName or what a hop function made. */
export type Hop = HopName | HopSpec;

// ---- What a hop declares ----

/** What a hop writes, normalised (see normaliseWrites()). A pair has both. */
export interface WritesSpec {
  readonly single?: string;
  readonly list?: ListHeader;
}

/** A hop's own addresses, compiled (see compileAt()). */
export type AtSpec =
  | { readonly kind: 'none' }
  | { readonly kind: 'unchecked' }
  | { readonly kind: 'unix' }
  | {
      readonly kind: 'ranges';
      readonly ranges: IpRanges;
      /** For messages, such as '10.42.0.0/16'. */
      readonly label: string;
      /** Canonical CIDRs, for the overlap and duplicate checks. */
      readonly cidrs: readonly string[];
      /** Every entry is a single address or inside loopback, so a peer inside it anchors. */
      readonly anchors: boolean;
      /** A list every customer of an edge shares. It never anchors, and other hops may not overlap it. */
      readonly multiTenant: boolean;
      has(ip: ParsedIp): boolean;
    };

/**
 * What a failed check does. 'report-only' makes a known answer 'declared' and uses the 'unverified' buckets, and
 * 'enforced' makes the answer 'secret-failed'. 'off', only from originSecretFromEnv(), treats the hop as one without a
 * secret.
 */
export type SecretMode = 'off' | 'report-only' | 'enforced';

/** What src/secret.ts makes of an originSecret option: the per-request check and the startup check of its header. */
export interface SecretCheck {
  /** The header, lower-cased. */
  readonly header: string;
  /**
   * The mode. For originSecretFromEnv() it reads the variables at first use and keeps the result, and variables that
   * don't fit together count as 'enforced', so that they fail closed. Runs on every request, and not before the first.
   */
  mode(): SecretMode;
  /** mode() === 'enforced', which is all that createClientIp() of 1.0.0-rc.0 reads. */
  readonly enforce: boolean;
  /**
   * The variables of originSecretFromEnv(), for messages, or undefined for a secret given another way. Its members read
   * the environment, so not before the first use.
   */
  readonly variables?: SecretVariables;
  /**
   * The header's problems in this chain, as sentences. `reads` holds every header the chain reads, and `cloudflare`
   * marks a Cloudflare hop, whose secret a Transform Rule sets. A value given as a string is checked here too.
   */
  problems(context: { readonly reads: ReadonlySet<string>; readonly cloudflare: boolean }): readonly string[];
  /**
   * Resolves the value at first use and keeps it. undefined when the secret is usable, otherwise the 'secret-unset'
   * message, which names the variables or the header and never a value. Runs on every request, so keep it cheap.
   */
  ready(): string | undefined;
  /** Whether a request's header (undefined when absent; duplicate lines arrive comma-joined) is one valid value. */
  matches(value: string | undefined): boolean;
  /**
   * Reports a failed secret as 'secret-rule-missing' through `context.warn`. `context.signed` comes from the hop's
   * `signed` hook.
   */
  failed(context: SecretFailure): void;
  /** For describe(): how the value is given ('from CF_ORIGIN_SECRET', 'given in code'), and how many values. */
  readonly source?: string;
  /** The value the hop sets, the first during a rotation, once ready() passed. Only simulate() calls it. */
  simulated?(): string | undefined;
}

/** A name that could be the secret itself is left out: 'value (name not shown, 43 characters)'. */
export interface SecretVariables {
  /** The secrets' names in a sentence, such as 'ORIGIN_SECRET and ORIGIN_SECRET_NEXT'. */
  readonly value: string;
  readonly enforce: string;
  /** Why a name is left out, as a sentence without its full stop, when one is. */
  readonly hidden: string | undefined;
}

export interface SecretFailure {
  readonly signed: boolean;
  readonly host: string | undefined;
  readonly cfWorker: string | undefined;
  readonly where: string;
  readonly scope: string;
  readonly enforce: boolean;
  warn(event: WarningEvent): void;
}

/** A header carried but never read, for the trace. `why` may depend on its value, already shown safely. */
export interface NotRead {
  readonly header: string;
  readonly why: string | ((shownValue: string) => string);
}

export interface HopDefinition {
  /** What messages, the trace and describe() call the hop. */
  readonly name: string;
  /** Which named hop this is. describe() and simulate() go by it. */
  readonly named?: HopName;
  /**
   * 'hop' writes a record of the address that connected to it. 'group' is proxies(): zero or more of your proxies in
   * one range, read by range, always innermost. 'platform' is the whole chain and reads the request itself.
   */
  readonly kind: 'hop' | 'group' | 'platform';
  /** A Cloudflare hop. Its secret header must be one a Transform Rule can set, and the edge guard stands down. */
  readonly cloudflare?: boolean;
  /** 'first' must be hop 1; 'alone' must be the whole chain. */
  readonly position?: 'first' | 'alone';
  /** Each hop that writes a list header takes the next entry from the right; a single header holds one address. */
  readonly writes?: WritesSpec;
  /** Other headers the hop reads, which no secret may use. Its writes, witnesses and notRead headers count too. */
  readonly reads?: readonly string[];
  readonly at: AtSpec;
  /**
   * With no peer, just before a group, the group takes an entry inside this hop's `at` as its address and any other
   * entry as its record. Only for a hop whose answer doesn't depend on that (Cloudflare cross-checks cf-connecting-ip).
   * Other hops answer 'no-peer' there.
   */
  readonly readByRange?: boolean;
  /** A valid secret alone vouches for the hop. */
  readonly secret?: SecretCheck;
  /**
   * Headers that show a request passed this hop as hop 1. When the records end inside a group, a witness makes the
   * request 'missing' instead of internal. Hop 1's secret header counts as one too.
   */
  readonly witnesses?: readonly string[];
  /** Headers the hop carries but never reads, with why, for the trace. */
  readonly notRead?: readonly NotRead[];
  /** Problems with the factory's options, as sentences. A factory reports bad options here instead of throwing. */
  readonly issues?: readonly string[];
  /** Lines describe() prints for the hop. */
  readonly notes?: readonly string[];
  // Hooks. A hook that throws makes the request 'missing'. Keep secrets out of everything a hook writes.
  /** More startup problems that only the hop knows, with the whole chain in view. */
  readonly startup?: (context: StartupContext) => readonly string[];
  /** Runs once per instance, at its first request. */
  readonly firstUse?: (context: HopContext) => void;
  /**
   * Required on a platform hop. Returns undefined on the platform, otherwise the 'not-on-platform' message. Asked on
   * every request but simulate()'s, so run the check once and keep the result.
   */
  readonly platformCheck?: () => string | undefined;
  /**
   * Checks the hop's own address; by default it must be inside `at`. `{ ok: true, kept: true }` keeps an answer whose
   * address is outside, and a kept check never anchors. `memo` reaches `read` as `own.memo`.
   */
  readonly checkOwn?: (context: OwnContext) => OwnVerdict;
  /**
   * Reads the hop's record: the address of the hop before it, or for hop 1 the visitor. By default readWrites(). It
   * runs for a hop a group covers too. Required on a platform hop.
   */
  readonly read?: (context: ReadContext) => ReadResult;
  /** Whether a failed secret counts as signed for the secret-rule-missing warning. Default true. */
  readonly signed?: (context: SignedContext) => boolean;
}

// ---- The compiled chain ----

/** A hop in its place in the chain. */
export interface CompiledHop {
  /** 1 for the outermost hop. */
  readonly index: number;
  /** 'hop 2 (traefik)', for messages. */
  readonly where: string;
  readonly definition: HopDefinition;
  /** The group that covers this hop (it is just before the group and has no `at`), or undefined. */
  readonly coveredBy: CompiledHop | undefined;
}

/** A chain as createClientIp() compiled it, for the walk, describe(), the edge guard and simulate(). */
export interface CompiledChain {
  /** Outermost first. Empty for chain []. */
  readonly hops: readonly CompiledHop[];
  /** The chain's name in messages and the warnings' scope, such as '[cloudflare, traefik]'. */
  readonly label: string;
  /** The group, always the innermost hop, if there is one. */
  readonly group: CompiledHop | undefined;
  /** The platform hop, when the chain is one. */
  readonly platform: CompiledHop | undefined;
  readonly cloudflare: boolean;
  /** Every header the chain reads. */
  readonly reads: ReadonlySet<string>;
  readonly ipv6Prefix: number;
  /** As configured. declaredBuckets() gives what applies now. */
  readonly declaredBuckets: 'peer' | 'address';
  /** untilEnforced: 'accept-declared'. The chain then has exactly one secret, from originSecretFromEnv(). */
  readonly untilEnforced: boolean;
  readonly privateVisitors: boolean;
}

/** The hop's secret, or undefined where it has none or the secret is off. Not before the first use, see mode(). */
export function activeSecret(hop: CompiledHop): SecretCheck | undefined {
  const { secret } = hop.definition;
  return secret === undefined || secret.mode() === 'off' ? undefined : secret;
}

/** Why this version can't read a hop's secret that another version of the library made, for `called`, or undefined. */
export function otherVersion(secret: SecretCheck | undefined, called: string): string | undefined {
  if (secret === undefined || typeof secret.mode === 'function') return undefined;
  return `was made by another version of @kldzj/client-ip than this ${called}, which can't read its origin secret. Install one version and import both from it.`;
}

/** The variable whose 'true' ends untilEnforced, while the option is in effect, or undefined. */
export function untilEnforced(chain: CompiledChain): string | undefined {
  if (!chain.untilEnforced) return undefined;
  const secret = chain.hops.find((hop) => hop.definition.secret !== undefined)?.definition.secret;
  return secret === undefined || secret.mode() === 'enforced' ? undefined : secret.variables?.enforce;
}

/** How declared answers are counted now. */
export function declaredBuckets(chain: CompiledChain): 'peer' | 'address' {
  return untilEnforced(chain) === undefined ? chain.declaredBuckets : 'address';
}

// ---- Contexts the hooks get ----

export interface StartupContext {
  readonly chain: CompiledChain;
  readonly hop: CompiledHop;
}

/** What every request-time hook gets. */
export interface HopContext {
  readonly chain: CompiledChain;
  readonly hop: CompiledHop;
  /** The request, read. */
  readonly request: ReadRequest;
  /** The request object as the caller passed it (simulate() marks its Requests). */
  readonly raw: unknown;
  /** True while explain() builds a trace. Notes are kept only then, so build them lazily. */
  readonly tracing: boolean;
  /** A line in this hop's trace. Log-safe: quote() what a request sent, and never show a secret. */
  note(text: string | (() => string)): void;
  /** Gives a warning through the instance; `scope` is set to the chain's label where the code takes one. */
  warn(event: WarningEvent): void;
}

/** The hop's own address, as the next hop in recorded it, or the peer. */
export interface OwnAddress {
  readonly address: ParsedIp;
  /** Where it was read, such as 'the peer' or 'x-forwarded-for[-1]'. */
  readonly source: string;
  readonly peer: boolean;
}

export interface OwnContext extends HopContext {
  readonly own: OwnAddress;
  /** Whether the address is inside this hop's `at` ranges. */
  readonly inside: boolean;
  /** This hop's secret on this request, or undefined when it has none. */
  readonly secret: 'valid' | 'invalid' | undefined;
}

/** The outcome of a hop's own check. A kept check lets the walk go on but never anchors. */
export type OwnVerdict = { readonly ok: true; readonly kept?: boolean; readonly memo?: unknown } | { readonly ok: false };

export interface ReadContext extends HopContext {
  /** This hop's own address and its check, or undefined when it wasn't recorded (or wasn't read). */
  readonly own: (OwnAddress & { readonly inside: boolean; readonly kept: boolean; readonly memo: unknown }) | undefined;
  readonly secret: 'valid' | 'invalid' | undefined;
  /** True when the group read this hop's address by range. See `readByRange`. */
  readonly byRange: boolean;
  /** The shared right-to-left cursor of a list header. */
  cursor(header: ListHeader): Cursor;
  /** A single-address header, read strictly: exactly one address. */
  single(header: string): ReadResult;
  /**
   * This hop's `writes`, read as for a hop without `read`. For a hop a group covers, it gives the x-forwarded-for entry
   * the group read, and a pair's single header must agree with it.
   */
  readWrites(): ReadResult;
}

export interface SignedContext extends HopContext {
  /** This hop's own address and whether it was inside `at`; undefined when the walk stopped before reaching it. */
  readonly own: (OwnAddress & { readonly inside: boolean }) | undefined;
}

/** A right-to-left reader over one list header, shared by every hop that writes it. */
export interface Cursor {
  readonly header: ListHeader;
  /** The next entry from the right, parsed, which it takes; undefined when none is left. */
  next(): CursorEntry | undefined;
  /** The next entry, without taking it. */
  peek(): CursorEntry | undefined;
  /** How many entries are left, counted without parsing them. */
  remaining(): number;
}

/**
 * A list entry: an address, or why it isn't one. `source` is 'x-forwarded-for[-2]'. A failed entry's `raw` is its text
 * (at most 64 characters), and `shown` that text as messages show it: quoted, escaped, with … when it was cut.
 */
export type CursorEntry =
  | { readonly ok: true; readonly ip: ParsedIp; readonly source: string; readonly notes: readonly string[] }
  | { readonly ok: false; readonly source: string; readonly raw: string; readonly shown: string; readonly obfuscated: boolean };

/** Why a request has no answer: the reason, a sentence for explain() and warnings, and a hint. */
export interface Failure {
  readonly ok: false;
  readonly reason: UnknownReason;
  /**
   * What is wrong and where, as one sentence. `mask` is true for warnings: show addresses with shownAddress(ip, mask),
   * so that a visitor's global address is masked there and shown in full in explain().
   */
  readonly message: (mask: boolean) => string;
  readonly hint?: string;
}

/** A record read: an address, where it came from, and what hop 1's reading says about the answer. */
export interface Reading {
  readonly ok: true;
  readonly ip: ParsedIp;
  /** Where it was read, such as 'cf-connecting-ip'. */
  readonly source: string;
  /** The header read, for explain()'s `header`; undefined for an answer from the peer. */
  readonly header: string | undefined;
  /** Hop 1 only. The answer is never 'checked', whatever vouches (Cloudflare's Worker address). */
  readonly declared?: boolean;
  /** Platform hops: whether the platform (or development loopback) vouches for this answer, and as what. */
  readonly vouched?: boolean;
  readonly anchor?: 'platform' | 'dev-loopback';
  /** Usable even when private, and no private-answer warning ('next-dev' loopback). */
  readonly privateExempt?: boolean;
  /** internal() is true for this answer ('next-dev' loopback). */
  readonly internal?: boolean;
}

export type ReadResult = Reading | Failure;

// ---- Making hops ----

const SPEC_KEY = Symbol.for('@kldzj/client-ip HopSpec');

/** A HopSpec for a definition. Frozen; the definition is kept as given, so define it frozen. */
export function defineHop(definition: HopDefinition): HopSpec {
  const spec = {};
  Object.defineProperty(spec, SPEC_KEY, { value: definition, enumerable: false, writable: false, configurable: false });
  return Object.freeze(spec) as HopSpec;
}

/** The definition of a HopSpec made by any copy of the library, or undefined for anything else. */
export function hopDefinition(value: unknown): HopDefinition | undefined {
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null) return undefined;
  try {
    const definition = (value as Record<symbol, unknown>)[SPEC_KEY];
    return typeof definition === 'object' && definition !== null ? (definition as HopDefinition) : undefined;
  } catch {
    // a Proxy whose traps throw
    return undefined;
  }
}

// ---- Helpers for factories ----

/** RFC 9110's tchar, the characters of a header name. */
function isTchar(code: number): boolean {
  return (
    (code >= 0x61 && code <= 0x7a) ||
    (code >= 0x41 && code <= 0x5a) ||
    (code >= 0x30 && code <= 0x39) ||
    code === 0x21 ||
    (code >= 0x23 && code <= 0x27) ||
    code === 0x2a ||
    code === 0x2b ||
    code === 0x2d ||
    code === 0x2e ||
    code === 0x5e ||
    code === 0x5f ||
    code === 0x60 ||
    code === 0x7c ||
    code === 0x7e
  );
}

/** Whether `name` is a header name (RFC 9110 token). */
export function isHeaderName(name: unknown): name is string {
  if (typeof name !== 'string' || name.length === 0 || name.length > 64) return false;
  for (let i = 0; i < name.length; i++) if (!isTchar(name.charCodeAt(i))) return false;
  return true;
}

/** A value an option was given, as a message shows it. */
export function shownOption(value: unknown): string {
  if (typeof value === 'string') return quote(value);
  if (value === null || value === undefined || typeof value === 'number' || typeof value === 'boolean') return String(value);
  if (Array.isArray(value)) return 'an array';
  return typeof value === 'object' ? 'an object' : `a ${typeof value}`;
}

const LIST_HEADERS: readonly string[] = ['x-forwarded-for', 'forwarded'];

/** Problems with one header name of `writes`, after lower-casing. */
function headerProblems(name: unknown, what: string): string[] {
  if (!isHeaderName(name)) return [`${what} must be a header name, not ${shownOption(name)}.`];
  const lower = name.toLowerCase();
  if (lower.startsWith('cf-')) return [`${what} ${quote(lower)} is a Cloudflare header: only Cloudflare writes cf-* headers. Use cloudflare().`];
  return [];
}

/** `writes` lower-cased and checked: a list header, a single header, or a [single, list] pair. cf-* is refused. */
export function normaliseWrites(value: unknown): { readonly writes: WritesSpec } | { readonly problems: readonly string[] } {
  if (Array.isArray(value)) {
    if (value.length !== 2) return { problems: [`writes is a pair [single, list], such as ['x-real-ip', 'x-forwarded-for'], not ${value.length} headers.`] };
    const problems = [...headerProblems(value[0], 'writes[0]'), ...headerProblems(value[1], 'writes[1]')];
    if (problems.length > 0) return { problems };
    const single = (value[0] as string).toLowerCase();
    const list = (value[1] as string).toLowerCase();
    if (LIST_HEADERS.includes(single) || !LIST_HEADERS.includes(list)) {
      return { problems: [`writes as a pair is [single, list]: a single-address header, then 'x-forwarded-for' or 'forwarded', not [${quote(single)}, ${quote(list)}].`] };
    }
    return { writes: Object.freeze({ single, list: list as ListHeader }) };
  }
  const problems = headerProblems(value, 'writes');
  if (problems.length > 0) return { problems };
  const lower = (value as string).toLowerCase();
  return { writes: Object.freeze(LIST_HEADERS.includes(lower) ? { list: lower as ListHeader } : { single: lower }) };
}

/** The canonical CIDRs of loopback, for whether a range anchors. */
const LOOPBACK = ipRanges(CLASS_CIDRS.loopback as string[]);

/** Whether a canonical CIDR is a single address or inside loopback. */
function anchoring(cidr: string): boolean {
  const slash = cidr.lastIndexOf('/');
  const length = cidr.slice(slash + 1);
  const ipv4 = cidr.indexOf(':') < 0;
  if ((ipv4 && length === '32') || (!ipv4 && length === '128')) return true;
  // a prefix lies inside loopback when its network does and it is no wider than 127.0.0.0/8
  const network = cidr.slice(0, slash);
  return LOOPBACK.has(network) && (ipv4 ? Number(length) >= 8 : false);
}

/**
 * Compiles `at`: undefined is 'none', 'unchecked' and 'unix' stand alone, and anything else goes through ipRanges().
 * An EnvRanges, /0 and an empty range are refused. `multiTenant` marks an edge's shared list, which never anchors.
 */
export function compileAt(value: unknown, options: { readonly multiTenant?: boolean; readonly what?: string } = {}): { readonly at: AtSpec } | { readonly problems: readonly string[] } {
  const what = options.what ?? 'at';
  if (value === undefined) return { at: NONE };
  if (value === 'unchecked') return { at: UNCHECKED };
  if (value === 'unix') return { at: UNIX };
  const items = Array.isArray(value) ? (value as unknown[]) : [value];
  const problems: string[] = [];
  for (const item of items) {
    if (item === 'unix' || item === 'unchecked') problems.push(`${what} '${item}' stands alone: it can't be part of a list.`);
    else if (isEnvRanges(item)) problems.push(`${what} can't be a rangesFromEnv(): a hop's addresses are needed when the chain is created. Pass the addresses, or ipRanges().`);
    else if (typeof item === 'string' && splits(item, 'unix')) problems.push(`${what} 'unix' stands alone: it can't be part of a list.`);
    else if (typeof item === 'string' && splits(item, 'unchecked')) problems.push(`${what} 'unchecked' stands alone: it can't be part of a list.`);
  }
  if (problems.length > 0) return { problems };
  let ranges: IpRanges;
  try {
    ranges = Array.isArray(value) ? ipRanges(value as RangeInput) : ipRanges(value as RangeInput);
  } catch (error) {
    const issues = (error as { issues?: readonly { where: string; message: string }[] }).issues;
    if (!Array.isArray(issues)) throw error;
    return { problems: issues.map((issue) => `${what} ${issue.where} ${issue.message}`) };
  }
  if (ranges.cidrs.length === 0) return { problems: [`${what} is empty: name the hop's own addresses, or use 'unchecked'.`] };
  const everything = ranges.cidrs.filter((cidr) => cidr.endsWith('/0'));
  if (everything.length > 0) return { problems: [`${what} ${quote(everything[0]!)} is every address, so it checks nothing: name the hop's own addresses, or use 'unchecked'.`] };
  const multiTenant = options.multiTenant === true;
  const matcher = matcherOf(ranges);
  return {
    at: Object.freeze({
      kind: 'ranges',
      ranges,
      label: ranges.label,
      cidrs: ranges.cidrs,
      anchors: !multiTenant && ranges.cidrs.every(anchoring),
      multiTenant,
      has: matcher,
    }),
  };
}

/** Whether a comma-separated string has `word` as one of its entries. */
function splits(text: string, word: string): boolean {
  if (text.indexOf(',') < 0) return false;
  let start = 0;
  for (;;) {
    const comma = text.indexOf(',', start);
    const end = comma < 0 ? text.length : comma;
    if (text.slice(start, end).trim() === word) return true;
    if (comma < 0) return false;
    start = comma + 1;
  }
}

const NONE: AtSpec = Object.freeze({ kind: 'none' });
const UNCHECKED: AtSpec = Object.freeze({ kind: 'unchecked' });
const UNIX: AtSpec = Object.freeze({ kind: 'unix' });

/** A hop's name as factories accept it: 1 to 40 visible ASCII characters or spaces, not starting or ending with one. */
export function nameProblem(name: unknown): string | undefined {
  if (typeof name !== 'string' || name.length === 0 || name.length > 40) return `name must be a short label (1 to 40 characters), not ${shownOption(name)}.`;
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) return `name ${quote(name)} has a character that isn't visible ASCII.`;
  }
  if (name.trim() !== name) return `name ${quote(name)} starts or ends with a space.`;
  return undefined;
}

/** Problems with option keys a factory doesn't know. */
export function unknownKeys(options: object, known: readonly string[], called: string): string[] {
  return Object.keys(options)
    .filter((key) => !known.includes(key))
    .map((key) => `${called} has no option ${quote(key)}; it takes ${known.map((name) => `'${name}'`).join(', ')}.`);
}

// ---- Helpers for messages ----

/**
 * An address as a message shows it: in full in explain(); in a warning (`mask`), a global address is masked as a
 * visitor's (198.51.100.x), while a reserved one (a private proxy, loopback) is shown in full.
 */
export function shownAddress(ip: ParsedIp, mask: boolean): string {
  return mask && !classify(ip).reserved ? maskVisitor(ip.text) : ip.text;
}

export { quote };

export function failure(reason: UnknownReason, message: string | ((mask: boolean) => string), hint?: string): Failure {
  const build = typeof message === 'string' ? () => message : message;
  return hint === undefined ? { ok: false, reason, message: build } : { ok: false, reason, message: build, hint };
}
