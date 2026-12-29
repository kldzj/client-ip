// The warnings engine decides whether a warning goes out, how often, and what it may show. Callers decide that
// something is worth one.
//
// Most codes warn at the first occurrence and then at most hourly per key, with the count since the last line; a few
// warn once. 'secret-rule-missing' and the Worker variant of 'edge-address' warn at once for up to 10 new Host /
// CF-Worker pairs or zones an hour, and list the rest in the hourly line. A failed secret without signs that the
// request passed the hop is only counted.
//
// There are no timers, since Workers and serverless functions freeze between requests. A due line goes out with the
// next occurrence. A code stores at most 1,000 keys in a process and counts later ones under 'other', which bounds what
// the Host and CF-Worker values a visitor chooses can cost.
//
// Every message is put on one line, and Host and CF-Worker are shown safely. Callers mask a visitor's address with
// maskVisitor(), quote other values a request sent, and never show a secret or any part of a secret header's value.
//
// The state lives in the registry under `v1 <code>`, so every copy of the library in a global scope counts together. A
// later version that changes its shape uses another prefix.

import { ClientIpWarning, type UnknownReason } from './errors.js';
import { deleteWarningState, setWarningState, warningState } from './internal/registry.js';
import { parseIp } from './ip.js';

const HOUR = 60 * 60 * 1000;
/** The most keys a code stores in a process; later keys are counted under OTHER. */
const MAX_KEYS = 1000;
const OTHER = 'other';
/** The most new Host / CF-Worker pairs or zones that warn at once in an hour; later ones wait for the hourly line. */
const NEW_KEYS_AN_HOUR = 10;
/** The most pairs or zones an hourly line names; the rest are counted together. */
const LISTED = 10;
/** The longest a Host or CF-Worker value is shown, and stored as a key. */
const MAX_SHOWN = 64;

type Code = ClientIpWarning['code'];
const CODES: readonly Code[] = [
  'misconfigured',
  'secret-rule-missing',
  'cloudflare-range-miss',
  'private-answer',
  'proxy-suspected',
  'edge-address',
  'header-pitfall',
  'never-checked',
  'dev-loopback',
];

/** A line's text, or a function that builds it only when a line goes out. */
type Message = string | (() => string);

interface Common {
  /**
   * Part of the key, the chain's label, so different chains keep their own lines and copies of one app with the same
   * chain count together. Default ''.
   */
  readonly scope?: string;
  readonly message: Message;
  /** What the count counts in the console line, such as 'calls'. Default 'times'. */
  readonly unit?: string;
}

/** A header value as a request carries it: absent is null or undefined. */
type HeaderValue = string | null | undefined;

/** Something worth a warning, by code. */
export type WarningEvent =
  | (Common & { readonly code: 'misconfigured'; readonly reason: UnknownReason })
  | { readonly code: 'misconfigured'; readonly variable: string; readonly message: Message; readonly unit?: string }
  | (Common & { readonly code: 'cloudflare-range-miss' | 'private-answer' | 'proxy-suspected' })
  | (Common & { readonly code: 'edge-address'; readonly variant: 'headers' | 'address' })
  | {
      readonly code: 'edge-address';
      readonly variant: 'worker';
      readonly scope?: string;
      readonly cfWorker: HeaderValue;
      readonly message: (zone: string) => string;
      readonly summary: (listing: string) => string;
    }
  | {
      readonly code: 'secret-rule-missing';
      readonly scope?: string;
      /** The hop, header and policy the hourly line describes. */
      readonly rule?: string;
      readonly signed: boolean;
      readonly host: HeaderValue;
      readonly cfWorker: HeaderValue;
      readonly message: (pair: string) => string;
      readonly summary: (listing: string, unsigned: number) => string;
    }
  | (Common & { readonly code: 'dev-loopback' })
  | (Common & { readonly code: 'header-pitfall'; readonly key: string })
  | { readonly code: 'never-checked'; readonly key: string; readonly message: Message };

/** The console line's tag for each edge-address variant. */
const VARIANTS = { headers: 'Cloudflare headers', address: 'Cloudflare address', worker: 'Worker' } as const;
type Variant = keyof typeof VARIANTS;

/** One instance's warnings. */
export interface Warnings {
  /** True for onWarning: false, where warn() does nothing. */
  readonly silent: boolean;
  /** Counts an occurrence, and sends a line when one is due. Never throws. */
  warn(event: WarningEvent): void;
}

export interface WarningsOptions {
  /** The clock, in milliseconds: Date.now, read at each call, by default. */
  readonly now?: () => number;
}

// ---- What the registry remembers ----

/** One key of an hourly or once-only warning: when its last line went out, and the occurrences counted since. */
interface KeyState {
  since: number;
  count: number;
}

/** One Host / CF-Worker pair, or one zone: the occurrences the next hourly line reports, and whether it was said. */
interface PairState {
  count: number;
  said: boolean;
  readonly label: string;
  readonly host: string | undefined;
  readonly zone: string | undefined;
}

/** The pairs or zones of one scope, with the hour of new keys and the hour of the line that counts them. */
interface GroupState {
  /** When the last hourly line went out, or the group began. */
  since: number;
  /** When the hour of new keys began, and how many have warned at once in it. */
  newSince: number;
  newCount: number;
  /** Occurrences of keys past the cap, and (secret-rule-missing) of failures without signs, since the last line. */
  other: number;
  unsigned: number;
  readonly pairs: Map<string, PairState>;
}

/** What one code remembers, in the registry under `v1 <code>`. */
interface CodeState {
  readonly keys: Map<string, KeyState>;
  readonly groups: Map<string, GroupState>;
  /** The pairs stored across groups, which count towards the cap with `keys`. */
  pairs: number;
}

const stateKey = (code: Code): string => `v1 ${code}`;

function isCodeState(value: unknown): value is CodeState {
  if (typeof value !== 'object' || value === null) return false;
  const state = value as CodeState;
  return state.keys instanceof Map && state.groups instanceof Map && typeof state.pairs === 'number';
}

function codeState(code: Code): CodeState {
  const key = stateKey(code);
  const found = warningState(key);
  if (isCodeState(found)) return found;
  const made: CodeState = { keys: new Map(), groups: new Map(), pairs: 0 };
  setWarningState(key, made);
  return made;
}

/** Forgets what every warning remembered in this global scope, for tests. */
export function forgetWarnings(): void {
  for (const code of CODES) deleteWarningState(stateKey(code));
}

const full = (state: CodeState): boolean => state.keys.size + state.pairs >= MAX_KEYS;

/** `key`, or OTHER when the code stores as many keys as it may and `key` isn't one of them. */
function slot(state: CodeState, key: string): string {
  return state.keys.has(key) || !full(state) ? key : OTHER;
}

/** Counts an occurrence under `key`; returns the count the line that goes out now reports, or undefined. */
function hourly(state: CodeState, wanted: string, now: number): number | undefined {
  const key = slot(state, wanted);
  const found = state.keys.get(key);
  if (found === undefined) {
    state.keys.set(key, { since: now, count: 0 });
    return 1;
  }
  // a clock that went back starts the hour again, rather than holding the next line for longer
  if (now < found.since) found.since = now;
  if (now - found.since < HOUR) {
    found.count++;
    return undefined;
  }
  const count = found.count + 1;
  found.since = now;
  found.count = 0;
  return count;
}

/** Remembers `key`; returns 1 the first time, and undefined after. */
function once(state: CodeState, wanted: string): number | undefined {
  const key = slot(state, wanted);
  if (state.keys.has(key)) return undefined;
  state.keys.set(key, { since: 0, count: 0 });
  return 1;
}

/** A line a group sends: one pair said at once, or the hourly line. */
type GroupLine =
  | { readonly first: PairState }
  | { readonly listed: readonly PairState[]; readonly rest: number; readonly restCount: number; readonly other: number; readonly unsigned: number };

/**
 * Counts an occurrence of `pair` (undefined: a failure without signs) in the group `scope`. A new pair is said at once
 * while fewer than NEW_KEYS_AN_HOUR have been this hour. With `repeat`, a pair said before is counted for the hourly
 * line; without, it is never counted again. The hourly line goes out with the first occurrence an hour after the last.
 */
function grouped(state: CodeState, scope: string, pair: Omit<PairState, 'count' | 'said'> | undefined, repeat: boolean, now: number): GroupLine[] {
  let group = state.groups.get(scope);
  if (group === undefined) {
    group = { since: now, newSince: now, newCount: 0, other: 0, unsigned: 0, pairs: new Map() };
    state.groups.set(scope, group);
  }
  if (now < group.since) group.since = now;
  if (now < group.newSince) group.newSince = now;
  const lines: GroupLine[] = [];
  if (pair === undefined) {
    group.unsigned++;
  } else {
    const found = group.pairs.get(pair.label);
    if (found !== undefined) {
      if (repeat || !found.said) found.count++;
    } else if (full(state)) {
      group.other++;
    } else {
      if (now - group.newSince >= HOUR) {
        group.newSince = now;
        group.newCount = 0;
      }
      const said = group.newCount < NEW_KEYS_AN_HOUR;
      const made: PairState = { ...pair, count: said ? 0 : 1, said };
      group.pairs.set(pair.label, made);
      state.pairs++;
      if (said) {
        group.newCount++;
        lines.push({ first: made });
      }
    }
  }
  if (now - group.since >= HOUR) {
    const pending: PairState[] = [];
    for (const found of group.pairs.values()) if (found.count > 0) pending.push(found);
    if (pending.length > 0 || group.other > 0) {
      // most frequent first; sort() is stable, so ties keep the order they were first seen in
      pending.sort((a, b) => b.count - a.count);
      const rest = pending.slice(LISTED);
      lines.push({
        listed: pending.slice(0, LISTED).map((found) => ({ ...found })),
        rest: rest.length,
        restCount: rest.reduce((sum, found) => sum + found.count, 0),
        other: group.other,
        unsigned: group.unsigned,
      });
      for (const found of pending) {
        found.count = 0;
        found.said = true;
      }
      group.other = 0;
      group.unsigned = 0;
      group.since = now;
    }
  }
  return lines;
}

function listing(line: Extract<GroupLine, { listed: unknown }>): string {
  const parts = line.listed.map((found) => `${found.label} ×${found.count}`);
  if (line.rest > 0) parts.push(`${line.rest} more ×${line.restCount}`);
  if (line.other > 0) parts.push(`${OTHER} ×${line.other}`);
  return parts.join(', ');
}

// ---- Showing what a request sent ----

/** `\u001b` for ESC: 4 lowercase hex digits, as JSON.stringify writes them. */
const escapeCode = (code: number): string => `\\u${code.toString(16).padStart(4, '0')}`;

/**
 * A Host or CF-Worker value as a warning shows it and a key stores it: ASCII lower-cased, a Host without its port, cut
 * at MAX_SHOWN characters, and every character outside visible ASCII (and the backslash) escaped, so that it can't forge
 * a line or pass for an escape. Undefined when absent.
 */
function shown(value: HeaderValue, host: boolean): string | undefined {
  if (typeof value !== 'string') return undefined;
  let text = value;
  if (host) {
    const end = text.startsWith('[') ? text.indexOf(']') + 1 : text.indexOf(':');
    if (end > 0) text = text.slice(0, end);
  }
  if (text === '') return '(empty)';
  const cut = text.length > MAX_SHOWN;
  let out = '';
  for (let i = 0; i < (cut ? MAX_SHOWN : text.length); i++) {
    let c = text.charCodeAt(i);
    if (c >= 0x41 && c <= 0x5a) c |= 0x20;
    out += c < 0x20 || c > 0x7e || c === 0x5c ? escapeCode(c) : String.fromCharCode(c);
  }
  return cut ? `${out}…` : out;
}

/**
 * A visitor's address as a warning shows it: IPv4 without its last octet (`198.51.100.x`), IPv6 with only its /48, each
 * of the other five groups an x (`2001:db8:1:x:x:x:x:x`). Both keep the network an operator can act on and drop what
 * names one household. Something that isn't an address is never echoed.
 */
export function maskVisitor(ip: string): string {
  const parsed = parseIp(ip, 'peer');
  if (!parsed.ok) return 'an unreadable address';
  if (parsed.version === 4) return `${parsed.text.slice(0, parsed.text.lastIndexOf('.'))}.x`;
  const [high, low] = parsed.words;
  const groups = [high >>> 16, high & 0xffff, low >>> 16].map((group) => group.toString(16));
  return `${groups.join(':')}:x:x:x:x:x`;
}

// ---- Instances ----

/** What onWarning is: a function, false or undefined. */
export type OnWarning = ((warning: ClientIpWarning) => void) | false | undefined;

/** What is wrong with an onWarning option, for createClientIp()'s ClientIpConfigError; undefined when nothing is. */
export function onWarningProblem(value: unknown): string | undefined {
  if (value === undefined || value === false || typeof value === 'function') return undefined;
  const shownValue = value === null || value === true ? String(value) : typeof value === 'object' ? 'an object' : `a ${typeof value}`;
  return `must be a function, false (silent) or left out (console.warn), not ${shownValue}`;
}

/**
 * A message on one line, whoever wrote what it quotes: C0 and C1 control characters (tab and line breaks included) and
 * the Unicode line and paragraph separators are escaped, so that no value can start a log line of its own.
 */
function oneLine(message: string): string {
  let out = '';
  let from = 0;
  for (let i = 0; i < message.length; i++) {
    const c = message.charCodeAt(i);
    if (c < 0x20 || (c >= 0x7f && c < 0xa0) || c === 0x2028 || c === 0x2029) {
      out += message.slice(from, i) + escapeCode(c);
      from = i + 1;
    }
  }
  return from === 0 ? message : out + message.slice(from);
}

const text = (message: Message): string => oneLine(typeof message === 'function' ? message() : message);

interface Line {
  readonly code: Code;
  readonly reason?: UnknownReason;
  readonly variable?: string;
  readonly host?: string;
  readonly cfWorker?: string;
  readonly count: number;
  readonly message: string;
}

/**
 * The warnings of one instance, delivered to `onWarning`. false is silent and touches no shared state, so it swallows
 * no other instance's lines. Throws a TypeError on a bad onWarning.
 */
export function createWarnings(onWarning: OnWarning, options: WarningsOptions = {}): Warnings {
  const problem = onWarningProblem(onWarning);
  if (problem !== undefined) throw new TypeError(`onWarning ${problem}`);
  const now = options.now ?? (() => Date.now());
  /** The keys this instance has said its once-per-instance warnings for. */
  const said = new Set<string>();

  /** Sends one line; a sink or console that throws loses that line only, never the next or the request. */
  const deliver = (line: Line, unit: string, variant: Variant | undefined): void => {
    try {
      const warning = new ClientIpWarning(line);
      if (typeof onWarning === 'function') {
        onWarning(warning);
        return;
      }
      const tag = warning.reason !== undefined ? `${warning.code}: ${warning.reason}` : variant !== undefined ? `${warning.code}, ${VARIANTS[variant]}` : warning.code;
      const since = warning.count > 1 && unit !== '' ? ` (${warning.count} ${unit} since the last warning)` : '';
      globalThis.console?.warn?.(`@kldzj/client-ip [${tag}]: ${warning.message}${since}`);
    } catch {
      // the sink's problem, not the request's
    }
  };

  const warnGrouped = (event: Extract<WarningEvent, { code: 'secret-rule-missing' } | { variant: 'worker' }>): void => {
    const secret = event.code === 'secret-rule-missing';
    let pair: Omit<PairState, 'count' | 'said'> | undefined;
    if (!secret) {
      const zone = shown(event.cfWorker, false);
      pair = { label: zone ?? 'none', host: undefined, zone };
    } else if (event.signed) {
      const host = shown(event.host, true);
      const zone = shown(event.cfWorker, false);
      pair = { label: `${host ?? '(no Host)'} / ${zone ?? 'none'}`, host, zone };
    }
    const scope = event.scope ?? '';
    const group = secret ? `${scope}\n${event.rule ?? ''}` : `worker\n${scope}`;
    for (const line of grouped(codeState(event.code), group, pair, secret, now())) {
      const variant = secret ? undefined : 'worker';
      if ('first' in line) {
        const { label, host, zone } = line.first;
        deliver({ code: event.code, host, cfWorker: zone, count: 1, message: oneLine(event.message(label)) }, '', variant);
      } else {
        const unsigned = secret ? line.unsigned : 0;
        const count = line.listed.reduce((sum, found) => sum + found.count, 0) + line.restCount + line.other + unsigned;
        const first = line.listed[0];
        const message = oneLine(secret ? event.summary(listing(line), unsigned) : event.summary(listing(line)));
        deliver({ code: event.code, host: first?.host, cfWorker: first?.zone, count, message }, '', variant);
      }
    }
  };

  return {
    silent: onWarning === false,
    warn(event) {
      if (onWarning === false) return;
      try {
        if (event.code === 'secret-rule-missing' || ('variant' in event && event.variant === 'worker')) {
          warnGrouped(event);
          return;
        }
        const reason = 'reason' in event ? event.reason : undefined;
        const variable = 'variable' in event ? event.variable : undefined;
        const variant = 'variant' in event ? event.variant : undefined;
        const unit = 'unit' in event ? event.unit : undefined;
        let count: number | undefined;
        if (event.code === 'never-checked') {
          if (said.has(event.key) || said.size >= MAX_KEYS) return;
          said.add(event.key);
          count = 1;
        } else {
          // a variable's warning is the same whichever instance or direct has() gives it
          const key =
            variable !== undefined
              ? `variable ${variable}`
              : `${variant ?? ''}\n${'scope' in event ? (event.scope ?? '') : ''}\n${reason ?? ''}\n${'key' in event ? event.key : ''}`;
          const state = codeState(event.code);
          count = event.code === 'dev-loopback' || event.code === 'header-pitfall' || variant === 'address' ? once(state, key) : hourly(state, key, now());
        }
        if (count === undefined) return;
        deliver({ code: event.code, reason, variable, count, message: text(event.message) }, unit ?? 'times', variant);
      } catch {
        // a message function that throws (a bug in the caller) never makes a request call throw
      }
    },
  };
}
