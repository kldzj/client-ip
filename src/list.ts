// Reading the records a hop wrote into a header: list headers (x-forwarded-for) from the right, one entry at a time,
// and single-address headers, which must hold exactly one value. Nothing here parses an address: an entry is handed
// on as text, for the strict parser.

/**
 * The longest record that is read: a consumed entry, a single-address header's value or a Forwarded element's `for`
 * value. The longest legitimate form, `[v6-with-embedded-v4]:65535`, is 53 characters.
 */
export const ADDRESS_CAP = 64;

/** Something a reader noticed about a record that is still read: Forwarded's lenient forms. */
export type Note = 'not-quoted' | 'ipv6-not-bracketed';

/** Why a consumed record can't be an address before it reaches the parser. */
export type Problem =
  | 'too-long' // longer than ADDRESS_CAP
  | 'malformed' // Forwarded syntax that RFC 7239 doesn't allow
  | 'obfuscated' // Forwarded's `unknown` or an `_identifier`
  | 'no-for' // a Forwarded element without `for`
  | 'duplicate-for'; // a Forwarded element with two

/** A record's text, ready for the address parser. */
export interface Address {
  readonly ok: true;
  readonly text: string;
  readonly notes: readonly Note[];
}

/** A record that is garbage before parsing: `'not-an-ip'`, with what was wrong and its start (cut at ADDRESS_CAP). */
export interface Garbage {
  readonly ok: false;
  readonly reason: 'not-an-ip';
  readonly problem: Problem;
  readonly raw: string;
}

export type Entry = Address | Garbage;

/** A right-to-left reader over a list header. */
export interface ListCursor {
  /** The next entry from the right, or undefined when none is left. */
  next(): Entry | undefined;
  /** How many entries are left of the cursor: counted in one pass, never parsed. */
  remaining(): number;
}

const NO_NOTES: readonly Note[] = Object.freeze([]);

/** RFC 9110's OWS: spaces and horizontal tabs. */
export function isOws(code: number): boolean {
  return code === 0x20 || code === 0x09;
}

/** The record `text.slice(start, end)`, or why it is garbage, without copying more than ADDRESS_CAP characters. */
export function record(text: string, start: number, end: number, notes: readonly Note[] = NO_NOTES): Entry {
  if (end - start > ADDRESS_CAP) return garbage('too-long', text.slice(start, start + ADDRESS_CAP));
  return Object.freeze({ ok: true, text: text.slice(start, end), notes });
}

export function garbage(problem: Problem, raw: string): Garbage {
  return Object.freeze({ ok: false, reason: 'not-an-ip', problem, raw: raw.length > ADDRESS_CAP ? raw.slice(0, ADDRESS_CAP) : raw });
}

/**
 * A cursor over a comma-separated list header (`x-forwarded-for`), from the right. Empty elements (`a,,b`, `, a`, a
 * trailing comma) are skipped, as RFC 9110 §5.6.1 says, and OWS around an entry is trimmed. Each step scans only the
 * entry it yields, so a long forged prefix costs nothing until remaining() counts it, once.
 */
export function listCursor(value: string | undefined): ListCursor {
  const text = typeof value === 'string' ? value : '';
  // everything at and right of `end` has been read
  let end = text.length;

  /** The bounds of the next non-empty element left of `end`, trimmed, and where the cursor stands after it. */
  const step = (): { start: number; end: number; next: number } | undefined => {
    let right = end;
    while (right > 0) {
      const comma = text.lastIndexOf(',', right - 1);
      let start = comma + 1;
      let stop = right;
      while (start < stop && isOws(text.charCodeAt(start))) start++;
      while (stop > start && isOws(text.charCodeAt(stop - 1))) stop--;
      if (stop > start) return { start, end: stop, next: comma < 0 ? 0 : comma };
      right = comma < 0 ? 0 : comma;
    }
    return undefined;
  };

  return {
    next() {
      const found = step();
      if (found === undefined) {
        end = 0;
        return undefined;
      }
      end = found.next;
      return record(text, found.start, found.end);
    },
    remaining() {
      let count = 0;
      let empty = true;
      for (let i = 0; i < end; i++) {
        const code = text.charCodeAt(i);
        if (code === 0x2c) {
          if (!empty) count++;
          empty = true;
        } else if (!isOws(code)) {
          empty = false;
        }
      }
      return empty ? count : count + 1;
    },
  };
}

/** What a single-address header holds: one record, or why it doesn't. */
export type Single = Entry | { readonly ok: false; readonly reason: 'missing' } | { readonly ok: false; readonly reason: 'not-single' };

const MISSING: Single = Object.freeze({ ok: false, reason: 'missing' });
const NOT_SINGLE: Single = Object.freeze({ ok: false, reason: 'not-single' });

/**
 * A single-address header (`x-real-ip`, `cf-connecting-ip`, …), as the request reader returns it, OWS trimmed. A comma
 * means the header arrived as a list or as several lines, which Node.js and `Headers.get()` both join with `', '`, so
 * the hop appended where the chain says it replaces. That is `'not-single'` even when the other line is empty. An
 * absent or blank header is `'missing'`.
 */
export function readSingle(value: string | undefined): Single {
  if (typeof value !== 'string') return MISSING;
  if (value.includes(',')) return NOT_SINGLE;
  let start = 0;
  let end = value.length;
  while (start < end && isOws(value.charCodeAt(start))) start++;
  while (end > start && isOws(value.charCodeAt(end - 1))) end--;
  return end > start ? record(value, start, end) : MISSING;
}
