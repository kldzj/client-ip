// The strict parser for one address token. Everything the library reads as an address goes through parseIp(). It runs
// in linear time, reads at most MAX_ADDRESS_LENGTH characters past the trimmed blanks, allocates nothing on failure
// and never throws.
//
// IPv4 must be a dotted quad of decimal octets without leading zeros. Short (127.1), hex (0x7f.0.0.1), octal
// (010.1.1.1) and plain numeric (2130706433) forms are refused because parsers disagree on what they mean. IPv6 may be
// any text form of RFC 4291 section 2.2, with an equally strict dotted quad in the last 32 bits.

/** 4 for IPv4 and IPv4-mapped IPv6, 6 for every other IPv6 address, IPv4-compatible and NAT64 included. */
export type IpVersion = 4 | 6;

/**
 * 128 bits as four unsigned 32-bit words, most significant first. IPv4 a.b.c.d is held as ::ffff:a.b.c.d, so an IPv4
 * CIDR a.b.c.d/n is the prefix ::ffff:a.b.c.d/(96+n).
 */
export type Words = readonly [number, number, number, number];

export interface ParsedIp {
  readonly ok: true;
  readonly version: IpVersion;
  /**
   * A dotted quad for version 4. RFC 5952 section 4 for version 6, all in hex, so `::1.2.3.4` is `::102:304` and an
   * address has one text.
   */
  readonly text: string;
  readonly words: Words;
}

/**
 * Why a token isn't an address, for messages. Every failure is `'not-an-ip'` to the rest of the library.
 * - `empty`: nothing, or only blanks;
 * - `too-long`: more than MAX_ADDRESS_LENGTH characters once trimmed;
 * - `characters`: a character outside visible ASCII (a control character, a blank inside, non-ASCII);
 * - `leading-zero`: an IPv4 octet such as `010`;
 * - `zone`: a zone id where none is allowed, or an empty one;
 * - `port`: a port where none is allowed, or one that isn't 1-5 digits up to 65535;
 * - `brackets`: brackets around IPv4, around anything outside a header, or unbalanced;
 * - `unspecified`: 0.0.0.0 or :: in a header;
 * - `syntax`: anything else.
 */
export type ParseProblem = 'empty' | 'too-long' | 'characters' | 'leading-zero' | 'zone' | 'port' | 'brackets' | 'unspecified' | 'syntax';

export interface ParseFailure {
  readonly ok: false;
  readonly reason: 'not-an-ip';
  readonly problem: ParseProblem;
}

/**
 * Where the token comes from. 'header' trims blanks, strips a port from `a.b.c.d:port` and `[v6]:port` (never from bare
 * IPv6, where `2001:db8::1:443` is an address), accepts `[v6]` as RFC 7239 writes it, and refuses zones and the
 * unspecified addresses, which mean nothing off the host that wrote them. 'peer' drops a zone (`fe80::1%eth0`), trims
 * nothing and takes no brackets or ports. 'address' takes the bare address only.
 */
export type ParseMode = 'header' | 'peer' | 'address';

/**
 * The most characters a token may have once trimmed. The longest legitimate header form, `[v6-with-embedded-v4]:65535`
 * such as `[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]:65535`, has 53.
 */
export const MAX_ADDRESS_LENGTH = 64;

const PROBLEMS: readonly ParseProblem[] = ['empty', 'too-long', 'characters', 'leading-zero', 'zone', 'port', 'brackets', 'unspecified', 'syntax'];
/** One frozen failure per problem, so that a failure allocates nothing. */
const FAILURES = Object.freeze(
  Object.fromEntries(PROBLEMS.map((problem) => [problem, Object.freeze({ ok: false, reason: 'not-an-ip', problem } as const)])),
) as Readonly<Record<ParseProblem, ParseFailure>>;

const TAB = 0x09;
const SPACE = 0x20;
const PERCENT = 0x25;
const DOT = 0x2e;
const DIGIT_0 = 0x30;
const DIGIT_9 = 0x39;
const COLON = 0x3a;
const OPEN_BRACKET = 0x5b;
const CLOSE_BRACKET = 0x5d;
const TILDE = 0x7e;
const EXCLAMATION = 0x21;

// the failures of parseIpv4 and parseIpv6, whose successes are never negative
const SYNTAX = -1;
const LEADING_ZERO = -2;

/**
 * Parses one address token. Returns the address, or a failure naming the problem; never throws, whatever it is given.
 */
export function parseIp(text: string, mode: ParseMode): ParsedIp | ParseFailure {
  if (typeof text !== 'string') return FAILURES.syntax;
  let start = 0;
  let end = text.length;
  if (mode === 'header') {
    while (start < end && isBlank(text.charCodeAt(start))) start++;
    while (end > start && isBlank(text.charCodeAt(end - 1))) end--;
  }
  if (start === end) return FAILURES.empty;
  if (end - start > MAX_ADDRESS_LENGTH) return FAILURES['too-long'];

  // one pass for what decides the form: how many colons, a dot before the first, the first `%`, any bracket
  let colons = 0;
  let dotBeforeColon = false;
  let percent = -1;
  let brackets = false;
  for (let i = start; i < end; i++) {
    const c = text.charCodeAt(i);
    if (c < EXCLAMATION || c > TILDE) return FAILURES.characters;
    if (percent >= 0) continue; // a zone id may hold any visible character
    if (c === COLON) colons++;
    else if (c === DOT && colons === 0) dotBeforeColon = true;
    else if (c === PERCENT) percent = i;
    else if (c === OPEN_BRACKET || c === CLOSE_BRACKET) brackets = true;
  }

  if (brackets) {
    if (mode !== 'header' || text.charCodeAt(start) !== OPEN_BRACKET) return FAILURES.brackets;
    return parseBracketed(text, start, end);
  }
  if (percent >= 0) {
    if (mode !== 'peer' || colons === 0) return FAILURES.zone;
    if (percent === end - 1) return FAILURES.zone;
    return finishIpv6(text, start, percent, mode);
  }
  if (colons === 0) return finishIpv4(parseIpv4(text, start, end), mode);
  if (colons === 1 && dotBeforeColon) {
    // a.b.c.d:port
    if (mode !== 'header') return FAILURES.port;
    const colon = text.indexOf(':', start);
    if (!isPort(text, colon + 1, end)) return FAILURES.port;
    return finishIpv4(parseIpv4(text, start, colon), mode);
  }
  return finishIpv6(text, start, end, mode);
}

function isBlank(c: number): boolean {
  return c === SPACE || c === TAB;
}

/** `[v6]` or `[v6]:port`, in a header. */
function parseBracketed(text: string, start: number, end: number): ParsedIp | ParseFailure {
  const close = text.indexOf(']', start + 1);
  if (close < 0 || close >= end) return FAILURES.brackets;
  if (close + 1 < end) {
    const next = text.charCodeAt(close + 1);
    if (next === OPEN_BRACKET || next === CLOSE_BRACKET) return FAILURES.brackets;
    if (next !== COLON) return FAILURES.syntax;
    if (!isPort(text, close + 2, end)) return FAILURES.port;
  }
  let colon = false;
  for (let i = start + 1; i < close; i++) {
    const c = text.charCodeAt(i);
    if (c === OPEN_BRACKET || c === CLOSE_BRACKET) return FAILURES.brackets;
    if (c === PERCENT) return FAILURES.zone;
    if (c === COLON) colon = true;
  }
  // brackets are for IPv6: [1.2.3.4] is refused
  if (!colon) return FAILURES.brackets;
  return finishIpv6(text, start + 1, close, 'header');
}

/** 1-5 decimal digits, at most 65535. */
function isPort(text: string, start: number, end: number): boolean {
  const length = end - start;
  if (length < 1 || length > 5) return false;
  let value = 0;
  for (let i = start; i < end; i++) {
    const c = text.charCodeAt(i);
    if (c < DIGIT_0 || c > DIGIT_9) return false;
    value = value * 10 + (c - DIGIT_0);
  }
  return value <= 65535;
}

/** A strict dotted quad in text[start, end): the value as an unsigned 32-bit integer, or SYNTAX or LEADING_ZERO. */
function parseIpv4(text: string, start: number, end: number): number {
  let value = 0;
  let octets = 0;
  let i = start;
  for (;;) {
    const first = i;
    let octet = 0;
    while (i < end) {
      const c = text.charCodeAt(i);
      if (c < DIGIT_0 || c > DIGIT_9) break;
      if (i - first === 3) return SYNTAX;
      octet = octet * 10 + (c - DIGIT_0);
      i++;
    }
    if (i === first || octet > 255) return SYNTAX;
    if (i - first > 1 && text.charCodeAt(first) === DIGIT_0) return LEADING_ZERO;
    value = value * 256 + octet;
    if (++octets === 4) return i === end ? value : SYNTAX;
    if (i === end || text.charCodeAt(i) !== DOT) return SYNTAX;
    i++;
  }
}

function finishIpv4(value: number, mode: ParseMode): ParsedIp | ParseFailure {
  if (value === SYNTAX) return FAILURES.syntax;
  if (value === LEADING_ZERO) return FAILURES['leading-zero'];
  if (value === 0 && mode === 'header') return FAILURES.unspecified;
  return { ok: true, version: 4, text: formatIpv4(value), words: [0, 0, 0xffff, value] };
}

/**
 * The groups parseIpv6 read, before the `::` is expanded. Parsing is synchronous and never re-entered, so one array
 * serves every call. It holds nothing between calls, so copies of the library need not share it.
 */
const groups = new Uint16Array(8);

/**
 * Reads the IPv6 text in text[start, end) into `groups`. Returns how many groups were written (the `::`, if any, is
 * left out) and where the `::` stands as `count | gap << 4` (gap 15 when there is none), or a negative failure.
 */
function parseIpv6(text: string, start: number, end: number): number {
  let count = 0;
  let gap = -1;
  let i = start;
  if (text.charCodeAt(i) === COLON) {
    if (text.charCodeAt(i + 1) !== COLON || i + 1 >= end) return SYNTAX;
    gap = 0;
    i += 2;
  }
  while (i < end) {
    const first = i;
    let group = 0;
    while (i < end) {
      const digit = hexValue(text.charCodeAt(i));
      if (digit < 0 || i - first === 4) break;
      group = group * 16 + digit;
      i++;
    }
    if (i < end && text.charCodeAt(i) === DOT) {
      // the IPv4 dotted quad in the last 32 bits, which ends the address
      if (count > 6) return SYNTAX;
      const value = parseIpv4(text, first, end);
      if (value < 0) return value;
      groups[count++] = value >>> 16;
      groups[count++] = value & 0xffff;
      break;
    }
    if (i === first || count === 8) return SYNTAX;
    groups[count++] = group;
    if (i === end) break;
    if (text.charCodeAt(i) !== COLON) return SYNTAX;
    i++;
    if (i < end && text.charCodeAt(i) === COLON) {
      if (gap >= 0) return SYNTAX;
      gap = count;
      i++;
    } else if (i === end) {
      return SYNTAX; // a single trailing colon
    }
  }
  // without `::`, all eight groups; with it, at most seven, as it stands for at least one
  if (gap < 0 ? count !== 8 : count > 7) return SYNTAX;
  return count | ((gap < 0 ? 15 : gap) << 4);
}

/** 0-15 for a hex digit of either case, -1 for anything else. */
function hexValue(c: number): number {
  if (c >= DIGIT_0 && c <= DIGIT_9) return c - DIGIT_0;
  const lower = c | 0x20;
  if (lower >= 0x61 && lower <= 0x66) return lower - 0x61 + 10;
  return -1;
}

function finishIpv6(text: string, start: number, end: number, mode: ParseMode): ParsedIp | ParseFailure {
  const shape = parseIpv6(text, start, end);
  if (shape === SYNTAX) return FAILURES.syntax;
  if (shape === LEADING_ZERO) return FAILURES['leading-zero'];
  const count = shape & 15;
  const gap = shape >>> 4;
  if (gap !== 15 && count < 8) {
    // expand the `::`: move the groups after it to the end, and zero the groups it stands for
    const missing = 8 - count;
    for (let j = count - 1; j >= gap; j--) groups[j + missing] = groups[j]!;
    for (let j = gap; j < gap + missing; j++) groups[j] = 0;
  }
  const words: Words = [
    ((groups[0]! << 16) | groups[1]!) >>> 0,
    ((groups[2]! << 16) | groups[3]!) >>> 0,
    ((groups[4]! << 16) | groups[5]!) >>> 0,
    ((groups[6]! << 16) | groups[7]!) >>> 0,
  ];
  if (words[0] === 0 && words[1] === 0 && words[2] === 0xffff) {
    // IPv4-mapped: IPv4 on the wire
    if (words[3] === 0 && mode === 'header') return FAILURES.unspecified;
    return { ok: true, version: 4, text: formatIpv4(words[3]), words };
  }
  if (mode === 'header' && words[0] === 0 && words[1] === 0 && words[2] === 0 && words[3] === 0) return FAILURES.unspecified;
  return { ok: true, version: 6, text: formatIpv6(words), words };
}

/**
 * The RFC 5952 text of a numeric form, always as IPv6 and all in hex: lower case, no leading zeros, and the first
 * longest run of two or more zero groups as `::`. A ParsedIp's `text` writes IPv4-mapped addresses as IPv4 instead.
 */
export function formatIpv6(words: Words): string {
  let best = -1;
  let bestLength = 1;
  let run = 0;
  for (let j = 0; j < 8; j++) {
    if (group(words, j) === 0) {
      run++;
      if (run > bestLength) {
        best = j - run + 1;
        bestLength = run;
      }
    } else {
      run = 0;
    }
  }
  let out = '';
  let j = 0;
  while (j < 8) {
    if (j === best) {
      out += '::';
      j += bestLength;
      continue;
    }
    if (j > 0 && j !== best + bestLength) out += ':';
    out += group(words, j).toString(16);
    j++;
  }
  return out;
}

/** Group j (0-7) of the numeric form, as the IPv6 text numbers them from the left. */
function group(words: Words, j: number): number {
  const word = words[j >>> 1]!;
  return j & 1 ? word & 0xffff : word >>> 16;
}

/** The dotted quad of an unsigned 32-bit value. */
export function formatIpv4(value: number): string {
  return `${value >>> 24}.${(value >>> 16) & 0xff}.${(value >>> 8) & 0xff}.${value & 0xff}`;
}

/**
 * The mask of word `index` (0-3) for a prefix of `prefix` bits (0-128) of the numeric form: all ones for words the
 * prefix covers, the prefix's leading bits for the word it ends in, zero after it.
 */
export function wordMask(prefix: number, index: number): number {
  const bits = Math.min(32, Math.max(0, prefix - 32 * index));
  return bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0;
}

/** The first `prefix` bits (0-128) of a numeric form, the rest zero: the network of the address under that prefix. */
export function maskWords(words: Words, prefix: number): Words {
  return [
    (words[0] & wordMask(prefix, 0)) >>> 0,
    (words[1] & wordMask(prefix, 1)) >>> 0,
    (words[2] & wordMask(prefix, 2)) >>> 0,
    (words[3] & wordMask(prefix, 3)) >>> 0,
  ];
}
