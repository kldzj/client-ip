// Address ranges: ipRanges() for ranges known at startup, rangesFromEnv() for an allowlist in an environment variable.
//
// Entries are parsed strictly, so one that could be read two ways is an error at creation. Each becomes a prefix of
// the 128-bit form, where IPv4 a.b.c.d/n is ::ffff:a.b.c.d/(96+n), so ::ffff:10.0.0.0/104 and 10.0.0.0/8 are one
// range. The prefixes compile into sorted, merged intervals, which has() binary-searches.

import { CLASS_CIDRS } from './address-classes.js';
import { CLOUDFLARE_DATE, CLOUDFLARE_IPV4, CLOUDFLARE_IPV6 } from './data/cloudflare.js';
import { ClientIpConfigError, ClientIpWarning } from './errors.js';
import { readEnv } from './internal/env.js';
import { addEnvRanges } from './internal/registry.js';
import { formatIpv4, formatIpv6, MAX_ADDRESS_LENGTH, maskWords, type ParsedIp, type ParseProblem, parseIp, wordMask, type Words } from './ip.js';
import { createWarnings } from './warnings.js';

/** Addresses, CIDRs and named sets: a string (which may hold several, comma-separated), an IpRanges, or a list of them. */
export type RangeInput = string | IpRanges | readonly (string | IpRanges)[];

/** Ranges made by ipRanges(), compiled when they are made. */
export interface IpRanges {
  /**
   * Whether `ip` is inside the ranges. False for anything that isn't an address, such as one with a port or brackets.
   * ::ffff:a.b.c.d matches as a.b.c.d, and a zone is ignored as on a socket's peer, so fe80::1%eth0 matches as fe80::1.
   */
  has(ip: string): boolean;
  /** What the ranges are, for messages, such as '10.42.0.0/16' or 'Cloudflare (list of 2026-12-13)'. */
  readonly label: string;
  /** Every range once, canonical. ::ffff:10.0.0.0/104 is 10.0.0.0/8, and an address is a /32 or /128. */
  readonly cidrs: readonly string[];
}

/** An allowlist that rangesFromEnv() reads from an environment variable at first use. */
export interface EnvRanges {
  /** The variable's name, such as 'ADMIN_IPS'. */
  readonly label: string;
  /** As IpRanges.has(). False for every address, with a warning, while the variable is unset, empty or bad. */
  has(ip: string): boolean;
  /** Throws a ClientIpConfigError when the variable is unset, empty or bad. */
  check(): void;
}

/** A prefix of the numeric form: its network and its length, 0-128. */
interface Prefix {
  readonly words: Words;
  readonly length: number;
}

/** Compiled intervals: four words per interval, `first` ascending, none overlapping or touching. */
interface Intervals {
  readonly first: Uint32Array;
  readonly last: Uint32Array;
  readonly count: number;
}

type MutableWords = [number, number, number, number];

/** -1, 0 or 1 as a is below, equal to or above b. */
function compare(a: Words, b: Words): number {
  for (let i = 0; i < 4; i++) {
    if (a[i]! !== b[i]!) return a[i]! < b[i]! ? -1 : 1;
  }
  return 0;
}

/** The last address of a prefix: its network with every host bit set. */
function lastOf(prefix: Prefix): Words {
  return [0, 1, 2, 3].map((i) => (prefix.words[i]! | ~wordMask(prefix.length, i)) >>> 0) as MutableWords;
}

/** Whether `b` starts right after `a` ends, so the two can be one interval. */
function touches(aLast: Words, bFirst: Words): boolean {
  const out = [...aLast] as MutableWords;
  for (let i = 3; i >= 0; i--) {
    out[i] = (out[i]! + 1) >>> 0;
    if (out[i] !== 0) return compare(out, bFirst) === 0;
  }
  return false; // aLast is the last address of all
}

function compile(prefixes: readonly Prefix[]): Intervals {
  const sorted = prefixes.map((prefix) => ({ first: prefix.words, last: lastOf(prefix) })).sort((a, b) => compare(a.first, b.first));
  const merged: { first: Words; last: Words }[] = [];
  for (const interval of sorted) {
    const top = merged[merged.length - 1];
    if (top !== undefined && (compare(interval.first, top.last) <= 0 || touches(top.last, interval.first))) {
      if (compare(interval.last, top.last) > 0) top.last = interval.last;
    } else {
      merged.push({ first: interval.first, last: interval.last });
    }
  }
  const first = new Uint32Array(merged.length * 4);
  const last = new Uint32Array(merged.length * 4);
  merged.forEach((interval, i) => {
    first.set(interval.first, i * 4);
    last.set(interval.last, i * 4);
  });
  return { first, last, count: merged.length };
}

/** Whether `words` is above the four words of `table` at interval `i`; equal is not above. */
function above(table: Uint32Array, i: number, words: Words): boolean {
  const at = i * 4;
  for (let w = 0; w < 4; w++) {
    const value = table[at + w]!;
    if (value !== words[w]) return words[w]! > value;
  }
  return false;
}

/** Whether `words` is below the four words of `table` at interval `i`. */
function below(table: Uint32Array, i: number, words: Words): boolean {
  const at = i * 4;
  for (let w = 0; w < 4; w++) {
    const value = table[at + w]!;
    if (value !== words[w]) return words[w]! < value;
  }
  return false;
}

/** Whether a parsed address is inside the intervals. */
function contains(intervals: Intervals, ip: ParsedIp): boolean {
  // the number of intervals that start at or before the address
  let low = 0;
  let high = intervals.count;
  while (low < high) {
    const middle = (low + high) >>> 1;
    if (below(intervals.first, middle, ip.words)) high = middle;
    else low = middle + 1;
  }
  return low > 0 && !above(intervals.last, low - 1, ip.words);
}

// ---- Parsing entries ----

/** The named sets, by the name an entry uses. */
const SET_NAMES = ['cloudflare', 'private', 'loopback', 'link-local', 'cgnat'] as const;
type SetName = (typeof SET_NAMES)[number];

function setCidrs(name: SetName): readonly string[] {
  return name === 'cloudflare' ? [...CLOUDFLARE_IPV4, ...CLOUDFLARE_IPV6] : CLASS_CIDRS[name];
}

function setLabel(name: SetName): string {
  return name === 'cloudflare' ? `Cloudflare (list of ${CLOUDFLARE_DATE})` : name;
}

/** The longest entry worth reading: the longest address, a slash and three digits. */
const MAX_ENTRY_LENGTH = MAX_ADDRESS_LENGTH + 4;

/** Characters trimmed around an entry: blanks, and the line breaks an environment variable may hold. */
function isTrimmed(c: number): boolean {
  return c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d;
}

/** A value as a message may quote it: in single quotes, cut at 64 characters, anything but visible ASCII escaped. */
function quoted(text: string): string {
  let out = '';
  const cut = text.length > 64;
  const end = cut ? 64 : text.length;
  for (let i = 0; i < end; i++) {
    const c = text.charCodeAt(i);
    out += c < 0x20 || c > 0x7e || c === 0x27 || c === 0x5c ? `\\u${c.toString(16).padStart(4, '0')}` : text[i];
  }
  return `'${out}${cut ? '…' : ''}'`;
}

/** The canonical CIDR of a prefix: IPv4 for prefixes inside the IPv4-mapped space, RFC 5952 IPv6 otherwise. */
function cidrOf(prefix: Prefix): string {
  const { words, length } = prefix;
  if (length >= 96 && words[0] === 0 && words[1] === 0 && words[2] === 0xffff) return `${formatIpv4(words[3])}/${length - 96}`;
  return `${formatIpv6(words)}/${length}`;
}

/** How many edits (insert, delete, replace) turn a into b; for "did you mean". */
function distance(a: string, b: string): number {
  let previous = Array.from({ length: b.length + 1 }, (_, j) => j);
  for (let i = 1; i <= a.length; i++) {
    const current = [i];
    for (let j = 1; j <= b.length; j++) current[j] = Math.min(previous[j]! + 1, current[j - 1]! + 1, previous[j - 1]! + (a[i - 1] === b[j - 1] ? 0 : 1));
    previous = current;
  }
  return previous[b.length]!;
}

/** A named set that `text` looks like a misspelling of. */
function lookalike(text: string): SetName | undefined {
  if (text.length > 16) return undefined;
  const lower = text.toLowerCase().replaceAll('_', '-');
  return SET_NAMES.find((name) => lower === name || distance(lower, name) <= 2);
}

/** Whether `text` looks like an IPv4 address in a form other than a dotted quad: 127.1, 0x7f.0.0.1, 2130706433. */
function numericIpv4(text: string): boolean {
  const first = text.charCodeAt(0);
  if (first < 0x30 || first > 0x39) return false;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i) | 0x20;
    if (!((c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x66) || c === 0x78 || c === 0x2e)) return false;
  }
  return true;
}

const ADDRESS_PROBLEMS: Readonly<Record<Exclude<ParseProblem, 'syntax'>, string>> = {
  empty: 'is empty',
  'too-long': 'is longer than any address or CIDR',
  characters: "has a character that isn't visible ASCII",
  'leading-zero': 'has an octet with a leading zero, which some parsers read as octal. Write each octet without one',
  zone: 'has a zone id, which means nothing off the host that wrote it. Leave it out',
  port: 'has a port. A range holds addresses only: leave it out',
  brackets: 'has brackets. Write the address without them',
  unspecified: 'is an unspecified address',
};

/** One entry: a prefix, a named set, or what is wrong with it (a sentence that follows the quoted entry). */
type Entry = { readonly prefix: Prefix; readonly address: boolean } | { readonly set: SetName } | { readonly problem: string };

/** Parses one trimmed, non-empty entry. */
function parseEntry(text: string): Entry {
  if (text.length > MAX_ENTRY_LENGTH) return { problem: ADDRESS_PROBLEMS['too-long'] };
  let slash = -1;
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 0x20 || c === 0x09) return { problem: 'has a blank inside it' };
    if (c < 0x21 || c > 0x7e) return { problem: ADDRESS_PROBLEMS.characters };
    if (c === 0x2f) {
      if (slash >= 0) return { problem: 'has more than one slash' };
      slash = i;
    }
  }
  for (const name of SET_NAMES) if (text === name) return { set: name };

  // an entry reaches here trimmed and non-empty, so only a leading slash leaves no address
  if (slash === 0) return { problem: 'has no address before its slash' };
  const addressText = slash < 0 ? text : text.slice(0, slash);
  const address = parseIp(addressText, 'address');
  if (!address.ok) {
    if (address.problem !== 'syntax') return { problem: ADDRESS_PROBLEMS[address.problem] };
    if (slash < 0) {
      const set = lookalike(text);
      if (set !== undefined) return { problem: `isn't an address, a CIDR or a set. Did you mean '${set}'?` };
    }
    if (numericIpv4(addressText)) return { problem: "isn't a dotted quad of four decimal octets. Parsers disagree on short, hex and numeric IPv4 forms" };
    return { problem: `isn't an address, a CIDR or a set (${SET_NAMES.map((name) => `'${name}'`).join(', ')})` };
  }
  if (slash < 0) return { prefix: { words: address.words, length: 128 }, address: true };

  const ipv4 = addressText.indexOf(':') < 0;
  const max = ipv4 ? 32 : 128;
  const digits = text.slice(slash + 1);
  if (digits === '') return { problem: 'has no prefix length after its slash' };
  let value = 0;
  for (let i = 0; i < digits.length; i++) {
    const c = digits.charCodeAt(i);
    if (c < 0x30 || c > 0x39) return { problem: "has a prefix length that isn't a whole number" };
    value = value * 10 + (c - 0x30);
  }
  if (digits.length > 1 && digits.charCodeAt(0) === 0x30) return { problem: 'has a prefix length with a leading zero. Write it without one' };
  if (value > max) return { problem: `has a prefix length over ${max}, the most an ${ipv4 ? 'IPv4' : 'IPv6'} address has` };
  const length = ipv4 ? value + 96 : value;
  const network = maskWords(address.words, length);
  const prefix = { words: network, length };
  if (compare(network, address.words) !== 0) {
    return { problem: `has host bits set. Write ${cidrOf(prefix)} for the network, or ${address.text} for the one address` };
  }
  return { prefix, address: false };
}

// ---- Collecting inputs ----

interface Issue {
  readonly where: string;
  readonly message: string;
}

/** What a list of inputs comes to, entry by entry. */
class Collector {
  readonly prefixes: Prefix[] = [];
  readonly cidrs: string[] = [];
  readonly labels: string[] = [];
  readonly issues: Issue[] = [];
  // sets beside the lists, so that a long list is collected in linear time
  private readonly seenCidrs = new Set<string>();
  private readonly seenLabels = new Set<string>();
  private entry = 0;

  constructor(private readonly where: (entry: number) => string) {}

  private fail(message: string): void {
    this.issues.push({ where: this.where(this.entry), message: message.endsWith('?') ? message : `${message}.` });
  }

  private add(prefix: Prefix): string {
    const cidr = cidrOf(prefix);
    if (!this.seenCidrs.has(cidr)) {
      this.seenCidrs.add(cidr);
      this.cidrs.push(cidr);
      this.prefixes.push(prefix);
    }
    return cidr;
  }

  private label(label: string): void {
    if (this.seenLabels.has(label)) return;
    this.seenLabels.add(label);
    this.labels.push(label);
  }

  /** A string of comma-separated entries. */
  text(text: string): void {
    let start = 0;
    for (;;) {
      let comma = text.indexOf(',', start);
      if (comma < 0) comma = text.length;
      let first = start;
      let end = comma;
      while (first < end && isTrimmed(text.charCodeAt(first))) first++;
      while (end > first && isTrimmed(text.charCodeAt(end - 1))) end--;
      this.entry++;
      if (first === end) {
        this.fail('is empty. A trailing or doubled comma is an error, not "nothing": remove it');
      } else {
        const raw = text.slice(first, end);
        const entry = parseEntry(raw);
        if ('problem' in entry) this.fail(`${quoted(raw)} ${entry.problem}`);
        else if ('set' in entry) this.set(entry.set);
        else {
          const cidr = this.add(entry.prefix);
          this.label(entry.address ? cidr.slice(0, cidr.lastIndexOf('/')) : cidr);
        }
      }
      if (comma === text.length) return;
      start = comma + 1;
    }
  }

  private set(name: SetName): void {
    for (const cidr of setCidrs(name)) {
      const entry = parseEntry(cidr);
      if (!('prefix' in entry)) throw new Error(`The set '${name}' holds a bad range, ${cidr}`);
      this.add(entry.prefix);
    }
    this.label(setLabel(name));
  }

  /** An IpRanges, from this copy of the library or another: its CIDRs, read and parsed again. */
  private ranges(value: object): void {
    let cidrs: unknown;
    let label: unknown;
    try {
      ({ cidrs, label } = value as { cidrs: unknown; label: unknown });
    } catch {
      // a Proxy whose traps throw
    }
    if (!Array.isArray(cidrs) || typeof label !== 'string' || !cidrs.every((cidr) => typeof cidr === 'string')) {
      this.fail("is marked as an IpRanges, but its cidrs aren't a list of strings. Make it with ipRanges()");
      return;
    }
    const prefixes: Prefix[] = [];
    for (const cidr of cidrs as string[]) {
      const entry = parseEntry(cidr);
      if (!('prefix' in entry)) {
        this.fail(`is marked as an IpRanges, but holds ${quoted(cidr)}. Make it with ipRanges()`);
        return;
      }
      prefixes.push(entry.prefix);
    }
    for (const prefix of prefixes) this.add(prefix);
    this.label(label);
  }

  /** One argument, or an item of an array argument. */
  input(input: unknown, nested: boolean): void {
    if (typeof input === 'string') return this.text(input);
    if (Array.isArray(input) && !nested) {
      for (const item of input as unknown[]) this.input(item, true);
      return;
    }
    this.entry++;
    if (Array.isArray(input)) return this.fail('is an array inside an array. Spread it, or join its entries');
    if (isBranded(input, ENV_RANGES_BRAND)) {
      let name = '';
      try {
        name = String((input as EnvRanges).label);
      } catch {
        // a Proxy whose traps throw
      }
      return this.fail(
        `is rangesFromEnv(${quoted(name)}), which reads its variable at first use, but these ranges are needed now. Use it with has() or within(), or pass ipRanges() the addresses`,
      );
    }
    if (isBranded(input, IP_RANGES_BRAND)) return this.ranges(input as object);
    this.fail(`is ${typeName(input)}, not a string or an IpRanges`);
  }
}

function typeName(value: unknown): string {
  if (value === null) return 'null';
  if (value === undefined) return 'undefined';
  const type = typeof value;
  return type === 'object' ? 'an object' : `a ${type}`;
}

// ---- Brands ----

// Every copy of the library (the ES module and the CommonJS build, or two versions) uses the same brands, so ipRanges()
// of one copy takes an IpRanges of another and refuses an EnvRanges of any.
const IP_RANGES_BRAND = Symbol.for('@kldzj/client-ip IpRanges');
const ENV_RANGES_BRAND = Symbol.for('@kldzj/client-ip EnvRanges');

function isBranded(value: unknown, brand: symbol): boolean {
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null) return false;
  try {
    return (value as Record<symbol, unknown>)[brand] === true;
  } catch {
    // a Proxy whose traps throw
    return false;
  }
}

function brand(target: object, key: symbol): void {
  Object.defineProperty(target, key, { value: true, enumerable: false, writable: false, configurable: false });
}

/** Whether `value` is an IpRanges made by ipRanges(), in any copy of the library. */
export function isIpRanges(value: unknown): value is IpRanges {
  return isBranded(value, IP_RANGES_BRAND);
}

/** Whether `value` is an EnvRanges made by rangesFromEnv(), in any copy of the library. */
export function isEnvRanges(value: unknown): value is EnvRanges {
  return isBranded(value, ENV_RANGES_BRAND);
}

// ---- ipRanges() ----

/** The most labels a label lists before it counts the rest. */
const LABELS_SHOWN = 4;

function labelOf(labels: readonly string[]): string {
  if (labels.length === 0) return 'no addresses';
  if (labels.length <= LABELS_SHOWN) return labels.join(', ');
  return `${labels.slice(0, LABELS_SHOWN - 1).join(', ')} and ${labels.length - LABELS_SHOWN + 1} more`;
}

/** The intervals of each IpRanges this copy made. An IpRanges of another copy is compiled again from its cidrs. */
const compiled = new WeakMap<object, Intervals>();

/** An IpRanges for collected inputs that had no issues. */
function makeRanges(collected: Collector): IpRanges {
  const intervals = compile(collected.prefixes);
  const has = (ip: string): boolean => {
    const parsed = parseIp(ip, 'peer');
    return parsed.ok && contains(intervals, parsed);
  };
  const ranges = { has, label: labelOf(collected.labels), cidrs: Object.freeze([...collected.cidrs]) };
  brand(ranges, IP_RANGES_BRAND);
  compiled.set(ranges, intervals);
  return Object.freeze(ranges);
}

/**
 * has() for an address the walk already parsed. Takes an IpRanges of any copy of the library, compiling one of another
 * copy again on each call. Throws a ClientIpConfigError for anything else.
 */
export function matcherOf(ranges: IpRanges): (ip: ParsedIp) => boolean {
  let intervals = compiled.get(ranges);
  if (intervals === undefined) intervals = compiled.get(ipRanges(ranges))!;
  const found = intervals;
  return (ip) => contains(found, ip);
}

/**
 * Address ranges, for has() and the options that take a RangeInput. A string may hold several entries, separated by
 * commas. An entry is an address, a CIDR, or one of the sets 'cloudflare', 'private', 'loopback', 'link-local' and
 * 'cgnat'. Throws one ClientIpConfigError listing every bad entry: host bits set ('10.0.0.1/8'), a zone, a leading
 * zero, a short or hex IPv4 form, a port, brackets, or an empty entry such as a trailing comma.
 */
export function ipRanges(first: RangeInput, ...rest: RangeInput[]): IpRanges {
  const collected = new Collector((entry) => `entry ${entry}`);
  collected.input(first, false);
  for (const input of rest) collected.input(input, false);
  if (collected.issues.length > 0) throw new ClientIpConfigError(collected.issues, 'ipRanges()');
  return makeRanges(collected);
}

// ---- rangesFromEnv() ----

/** The method every copy of the library gives an EnvRanges, for within() of any copy to answer without warning. */
const ENV_LOOKUP = Symbol.for('@kldzj/client-ip EnvRanges lookup');

/** A variable's ranges, or what is wrong with them: the issues for check(), the sentence for a warning. */
type EnvState = { readonly ok: true; readonly intervals: Intervals } | { readonly ok: false; readonly issues: readonly Issue[]; readonly message: string };

/**
 * Where a direct has() warns, through console.warn. Its counts are per variable and live in the registry, shared with
 * within() of every instance and copy.
 */
const directWarnings = createWarnings(undefined);

/** The most bad entries a warning lists; check() lists them all. */
const ISSUES_WARNED = 5;

const SET_IT = 'Set it to the addresses, CIDRs or sets to allow, comma-separated';

function readRanges(name: string): EnvState {
  const value = readEnv(name);
  const called = `rangesFromEnv(${quoted(name)})`;
  const blank = value === undefined ? 'is not set' : 'is empty';
  if (value === undefined || isBlank(value)) {
    return {
      ok: false,
      issues: [{ where: name, message: `${blank}. ${SET_IT}.` }],
      message: `${called}: ${name} ${blank}, so has() is false for every address. ${SET_IT}.`,
    };
  }
  const collected = new Collector((entry) => `${name} entry ${entry}`);
  collected.text(value);
  if (collected.issues.length === 0) return { ok: true, intervals: compile(collected.prefixes) };
  const count = collected.issues.length;
  const shown = collected.issues.slice(0, ISSUES_WARNED).map((issue) => `${issue.where} ${issue.message}`);
  if (count > ISSUES_WARNED) shown.push(`And ${count - ISSUES_WARNED} more: check() lists them all.`);
  const listed = shown.join(' ');
  return {
    ok: false,
    issues: collected.issues,
    message: `${called} has ${count} bad ${count === 1 ? 'entry' : 'entries'}, so has() is false for every address: ${listed}`,
  };
}

function isBlank(text: string): boolean {
  for (let i = 0; i < text.length; i++) if (!isTrimmed(text.charCodeAt(i))) return false;
  return true;
}

/** A name a variable can have: visible ASCII but `=`. */
function isVariableName(name: unknown): name is string {
  if (typeof name !== 'string' || name === '') return false;
  for (let i = 0; i < name.length; i++) {
    const c = name.charCodeAt(i);
    if (c < 0x21 || c > 0x7e || c === 0x3d) return false;
  }
  return true;
}

/**
 * An allowlist from the environment variable `name`, in the form ipRanges() takes as one string. The variable is read
 * at first use, so `next build` and tests that set it later see the value at run time. While it is unset, empty or
 * bad, has() is false and warns 'misconfigured' through console.warn, at once and then at most hourly, and never
 * throws. check() throws a ClientIpConfigError instead, and describe() runs it on every EnvRanges made so far.
 */
export function rangesFromEnv(name: string): EnvRanges {
  if (!isVariableName(name)) {
    const shown = typeof name === 'string' ? quoted(name) : typeName(name);
    throw new ClientIpConfigError([{ where: 'name', message: `must be the name of an environment variable (visible ASCII, no '='), not ${shown}` }], 'rangesFromEnv()');
  }
  let state: EnvState | undefined;
  const read = (): EnvState => (state ??= readRanges(name));

  const lookup = (ip: string): boolean | ClientIpWarning => {
    const current = read();
    if (!current.ok) return new ClientIpWarning({ code: 'misconfigured', variable: name, count: 1, message: current.message });
    const parsed = parseIp(ip, 'peer');
    return parsed.ok && contains(current.intervals, parsed);
  };
  const has = (ip: string): boolean => {
    const current = read();
    if (current.ok) {
      const parsed = parseIp(ip, 'peer');
      return parsed.ok && contains(current.intervals, parsed);
    }
    // never throws, even when console.warn does
    directWarnings.warn({ code: 'misconfigured', variable: name, message: current.message, unit: 'calls' });
    return false;
  };
  const check = (): void => {
    const current = read();
    if (!current.ok) throw new ClientIpConfigError(current.issues, `rangesFromEnv(${quoted(name)})`);
  };

  const ranges = { label: name, has, check };
  brand(ranges, ENV_RANGES_BRAND);
  Object.defineProperty(ranges, ENV_LOOKUP, { value: lookup, enumerable: false, writable: false, configurable: false });
  Object.freeze(ranges);
  addEnvRanges(ranges);
  return ranges;
}

/**
 * For within(): whether an EnvRanges of any copy of the library holds `ip`. When its variable is unset, empty or bad,
 * it returns the 'misconfigured' warning without giving it, for within() to give through its own instance, where it
 * counts together with a direct has() on the same variable.
 */
export function lookupEnvRanges(ranges: EnvRanges, ip: string): boolean | ClientIpWarning {
  const lookup = (ranges as unknown as Record<symbol, unknown>)[ENV_LOOKUP];
  if (typeof lookup !== 'function') throw new TypeError('lookupEnvRanges() takes an EnvRanges made by rangesFromEnv()');
  return lookup(ip) as boolean | ClientIpWarning;
}
