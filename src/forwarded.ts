// RFC 7239's Forwarded header, read like x-forwarded-for: element by element from the right, and only the `for` of an
// element that is consumed. Quoted strings are found from the right too, so a forged prefix with an unterminated quote
// can't swallow the elements a hop appended after it.

import { ADDRESS_CAP, type Entry, garbage, isOws, type Note, type Problem, record } from './list.js';

/** A right-to-left reader over a Forwarded header. */
export interface ForwardedCursor {
  /** The next element's `for` from the right, or why it holds no address; undefined when none is left. */
  next(): Entry | undefined;
  /** How many elements are left of the cursor: counted in one pass, never parsed. */
  remaining(): number;
}

const COMMA = 0x2c;
const SEMICOLON = 0x3b;
const EQUALS = 0x3d;
const QUOTE = 0x22;
const BACKSLASH = 0x5c;
const COLON = 0x3a;
const OPEN = 0x5b;
const CLOSE = 0x5d;

/** RFC 9110's tchar: ALPHA, DIGIT and ! # $ % & ' * + - . ^ _ ` | ~. */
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

/** qdtext: HTAB, SP, VCHAR but `"` and `\`, and obs-text. */
function isQdtext(code: number): boolean {
  return code === 0x09 || code === 0x20 || code === 0x21 || (code >= 0x23 && code <= 0x5b) || (code >= 0x5d && code <= 0x7e) || (code >= 0x80 && code <= 0xff);
}

/** What a quoted-pair may escape: HTAB, SP, VCHAR and obs-text. */
function isEscapable(code: number): boolean {
  return code === 0x09 || (code >= 0x20 && code <= 0x7e) || (code >= 0x80 && code <= 0xff);
}

/** obfport's characters after the underscore: ALPHA, DIGIT, ".", "_" and "-". */
function isObfChar(code: number): boolean {
  return (code >= 0x61 && code <= 0x7a) || (code >= 0x41 && code <= 0x5a) || (code >= 0x30 && code <= 0x39) || code === 0x2e || code === 0x5f || code === 0x2d;
}

/**
 * Where the element that ends before `end` starts: after the nearest comma left of it that isn't inside a quoted
 * string, or at 0. Scanning leftwards, a `"` opens a quoted string, whose other end is the nearest `"` to the left
 * preceded by an even run of backslashes. `unterminated` says the string ran off the start of the header. Each
 * character is looked at no more than twice.
 */
function elementStart(text: string, end: number): { start: number; unterminated: boolean } {
  let i = end - 1;
  while (i >= 0) {
    const code = text.charCodeAt(i);
    if (code === COMMA) return { start: i + 1, unterminated: false };
    if (code !== QUOTE) {
      i--;
      continue;
    }
    let from = i - 1;
    for (;;) {
      const quote = from < 0 ? -1 : text.lastIndexOf('"', from);
      if (quote < 0) return { start: 0, unterminated: true };
      let run = 0;
      while (quote - 1 - run >= 0 && text.charCodeAt(quote - 1 - run) === BACKSLASH) run++;
      if (run % 2 === 0) {
        i = quote - 1;
        break;
      }
      from = quote - 1 - run;
    }
  }
  return { start: 0, unterminated: false };
}

function isBlank(text: string, start: number, end: number): boolean {
  for (let i = start; i < end; i++) if (!isOws(text.charCodeAt(i))) return false;
  return true;
}

/** A port: 1–5 digits up to 65535, or RFC 7239's obfuscated `_identifier`. */
function isPort(port: string): boolean {
  if (port.length === 0) return false;
  if (port.charCodeAt(0) === 0x5f) {
    if (port.length === 1) return false;
    for (let i = 1; i < port.length; i++) if (!isObfChar(port.charCodeAt(i))) return false;
    return true;
  }
  if (port.length > 5) return false;
  for (let i = 0; i < port.length; i++) {
    const code = port.charCodeAt(i);
    if (code < 0x30 || code > 0x39) return false;
  }
  return Number(port) <= 65535;
}

function countColons(text: string): number {
  let count = 0;
  for (let i = 0; i < text.length; i++) if (text.charCodeAt(i) === COLON) count++;
  return count;
}

/**
 * A `for` value (unquoted, unescaped, at most ADDRESS_CAP long) as a node: `[IPv6]`, `IPv4` or a name, each with an
 * optional port, which is dropped. Unbracketed IPv6 (two colons or more) is taken whole, as no port is ever split off
 * it; brackets around anything with fewer than two colons are malformed, as brackets are for IPv6, and so is a blank
 * anywhere. `unknown` and an `_` identifier are obfuscated.
 */
function node(value: string, quoted: boolean): Entry {
  // a node has no blank in it anywhere; only a quoted value can hold one, and the parser would trim it at the ends
  for (let i = 0; i < value.length; i++) if (isOws(value.charCodeAt(i))) return garbage('malformed', value);
  const notes: Note[] = [];
  if (!quoted && (value.includes(':') || value.includes('[') || value.includes(']'))) notes.push('not-quoted');
  let name: string;
  if (value.charCodeAt(0) === OPEN) {
    const close = value.indexOf(']');
    if (close < 0) return garbage('malformed', value);
    name = value.slice(1, close);
    const rest = value.slice(close + 1);
    if (rest !== '' && (rest.charCodeAt(0) !== COLON || !isPort(rest.slice(1)))) return garbage('malformed', value);
    // IPv6 text has two colons at least; one is an IPv4 address with a port, [1.2.3.4:80], which isn't IPv6 either
    if (countColons(name) < 2) return garbage(obfuscated(name) ? 'obfuscated' : 'malformed', value);
  } else {
    const colons = countColons(value);
    if (colons === 1) {
      const colon = value.indexOf(':');
      name = value.slice(0, colon);
      if (!isPort(value.slice(colon + 1))) return garbage(obfuscated(name) ? 'obfuscated' : 'malformed', value);
    } else {
      name = value;
      if (colons > 1) notes.push('ipv6-not-bracketed');
    }
  }
  if (name.includes('[') || name.includes(']')) return garbage('malformed', value);
  if (obfuscated(name)) return garbage('obfuscated', value);
  if (name === '') return garbage('malformed', value);
  return record(name, 0, name.length, Object.freeze(notes));
}

/** RFC 7239's `unknown` (case-insensitive) or an obfuscated `_identifier`. */
function obfuscated(name: string): boolean {
  return name.charCodeAt(0) === 0x5f || name.toLowerCase() === 'unknown';
}

/**
 * The `for` of the element `text.slice(start, end)`. Pairs are `token=value`, with OWS allowed around `;`, empty pairs
 * skipped and names case-insensitive; a value is a token or a quoted-string. Unquoted values may hold `:`, `[` and `]`,
 * which RFC 7239 requires quoting (nginx's `for=2001:db8::1`), with the note `'not-quoted'`. A parameter may appear
 * once: a second `for` is `'duplicate-for'`, any other repeat `'malformed'`; none is `'no-for'`.
 */
function element(text: string, start: number, end: number, unterminated: boolean): Entry {
  const raw = (): string => {
    let from = start;
    let to = end;
    while (from < to && isOws(text.charCodeAt(from))) from++;
    while (to > from && isOws(text.charCodeAt(to - 1))) to--;
    return text.slice(from, Math.min(to, from + ADDRESS_CAP));
  };
  const malformed = (): Entry => garbage('malformed', raw());
  if (unterminated) return malformed();
  const seen = new Set<string>();
  let forValue: string | undefined;
  let forQuoted = false;
  let fors = 0;
  let i = start;
  const skipOws = (): void => {
    while (i < end && isOws(text.charCodeAt(i))) i++;
  };
  skipOws();
  while (i < end) {
    if (text.charCodeAt(i) === SEMICOLON) {
      i++;
      skipOws();
      continue;
    }
    const nameStart = i;
    while (i < end && isTchar(text.charCodeAt(i))) i++;
    if (i === nameStart || i >= end || text.charCodeAt(i) !== EQUALS) return malformed();
    const name = text.slice(nameStart, i).toLowerCase();
    const isFor = name === 'for';
    if (isFor) fors++;
    else if (seen.has(name)) return malformed();
    seen.add(name);
    i++;
    let value = '';
    let quoted = false;
    if (i < end && text.charCodeAt(i) === QUOTE) {
      quoted = true;
      i++;
      for (;;) {
        if (i >= end) return malformed();
        let code = text.charCodeAt(i);
        if (code === QUOTE) {
          i++;
          break;
        }
        if (code === BACKSLASH) {
          i++;
          if (i >= end) return malformed();
          code = text.charCodeAt(i);
          if (!isEscapable(code)) return malformed();
        } else if (!isQdtext(code)) {
          return malformed();
        }
        // one past the cap is enough to tell that the value is too long
        if (isFor && value.length <= ADDRESS_CAP) value += String.fromCharCode(code);
        i++;
      }
    } else {
      const valueStart = i;
      for (; i < end; i++) {
        const code = text.charCodeAt(i);
        if (!isTchar(code) && code !== COLON && code !== OPEN && code !== CLOSE) break;
      }
      if (i === valueStart) return malformed();
      if (isFor) value = text.slice(valueStart, Math.min(i, valueStart + ADDRESS_CAP + 1));
    }
    if (isFor) {
      forValue = value;
      forQuoted = quoted;
    }
    skipOws();
    if (i < end) {
      if (text.charCodeAt(i) !== SEMICOLON) return malformed();
      i++;
      skipOws();
    }
  }
  if (fors > 1) return garbage('duplicate-for', raw());
  if (forValue === undefined) return garbage('no-for', raw());
  if (forValue.length > ADDRESS_CAP) return garbage('too-long', forValue);
  return node(forValue, forQuoted);
}

/**
 * A cursor over a Forwarded header, from the right. Empty elements are skipped. Each step finds one element's bounds
 * and parses that element only, so a long forged prefix costs nothing until remaining() counts it, once. A consumed
 * element yields its `for` without the port (and without brackets), or `'not-an-ip'` with the problem: `'malformed'`
 * (any syntax RFC 7239 doesn't allow, an unterminated quoted string included), `'obfuscated'`, `'no-for'`,
 * `'duplicate-for'` or `'too-long'` (a `for` value over 64 characters).
 */
export function forwardedCursor(value: string | undefined): ForwardedCursor {
  const text = typeof value === 'string' ? value : '';
  // everything at and right of `end` has been read
  let end = text.length;
  return {
    next() {
      while (end > 0) {
        const { start, unterminated } = elementStart(text, end);
        const stop = end;
        end = start - 1;
        if (!isBlank(text, start, stop)) return element(text, start, stop, unterminated);
      }
      end = 0;
      return undefined;
    },
    remaining() {
      let count = 0;
      let at = end;
      while (at > 0) {
        const { start } = elementStart(text, at);
        if (!isBlank(text, start, at)) count++;
        at = start - 1;
      }
      return count;
    },
  };
}

export type { Entry, Note, Problem };
