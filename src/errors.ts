/** Why a request has no answer. */
export type UnknownReason =
  | 'missing' // a record is absent, garbage, doubled, or disagrees
  | 'not-an-ip'
  | 'not-single'
  | 'conflict'
  | 'hop-check-failed' // a check failed
  | 'peer-check-failed'
  | 'secret-failed'
  | 'edge-address' // an edge, such as a Cloudflare address, connected where the chain has no hop for it
  | 'no-peer' // the chain reads the peer, and it is absent or lost
  | 'not-on-platform' // a first-use check failed
  | 'secret-unset';

const UNKNOWN_REASONS: readonly UnknownReason[] = [
  'missing',
  'not-an-ip',
  'not-single',
  'conflict',
  'hop-check-failed',
  'peer-check-failed',
  'secret-failed',
  'edge-address',
  'no-peer',
  'not-on-platform',
  'secret-unset',
];

const WARNING_CODES = [
  'misconfigured',
  'secret-rule-missing',
  'cloudflare-range-miss',
  'private-answer',
  'proxy-suspected',
  'edge-address',
  'header-pitfall',
  'never-checked',
  'dev-loopback',
] as const;

type WarningCode = (typeof WARNING_CODES)[number];

// as the module loads, so that code that replaces them later doesn't answer for instanceof
const { defineProperty, apply } = Reflect;
const { freeze } = Object;
const ordinaryHasInstance = Function.prototype[Symbol.hasInstance];
const includes = <T>(list: readonly T[], value: unknown): value is T => list.includes(value as T);

/**
 * Whether `value` was made by this class or the same class of another copy of the library, which an app that loads
 * both the ES module and the CommonJS entry has. The brand sits on each copy's prototype under a key every copy
 * shares. A subclass is matched as instanceof always matches.
 */
function branded(self: object, base: object, brand: symbol, value: unknown): boolean {
  if (self !== base) return apply(ordinaryHasInstance, self, [value]) as boolean;
  if ((typeof value !== 'object' && typeof value !== 'function') || value === null) return false;
  try {
    return (value as Record<symbol, unknown>)[brand] === true;
  } catch {
    // a Proxy whose traps throw
    return false;
  }
}

/** Line breaks, as JavaScript reads them, and the other whitespace a message's words may be separated by. */
const LINE_BREAKS = '\n\r  ';
const WHITESPACE = ' \t\v\f ﻿';

/** `\u001b` for ESC: 4 lowercase hex digits, as JSON.stringify writes them. */
function escapeControl(code: number): string {
  return `\\u${code.toString(16).padStart(4, '0')}`;
}

/**
 * `text` on one line: each run of whitespace that holds a line break becomes one space (none at either end), and every
 * other control character, tab included, is escaped, so a value the text quotes can't forge a line of its own.
 */
function oneLine(text: string): string {
  let out = '';
  let run = '';
  let breaks = false;
  const flush = (atEnd: boolean): void => {
    if (breaks) out += out === '' || atEnd ? '' : ' ';
    else for (const char of run) out += char.charCodeAt(0) < 0x20 ? escapeControl(char.charCodeAt(0)) : char;
    run = '';
    breaks = false;
  };
  for (const char of String(text)) {
    if (LINE_BREAKS.includes(char)) {
      run += char;
      breaks = true;
    } else if (WHITESPACE.includes(char)) {
      run += char;
    } else {
      if (run !== '') flush(false);
      const code = char.charCodeAt(0);
      out += code < 0x20 || (code >= 0x7f && code < 0xa0) ? escapeControl(code) : char;
    }
  }
  flush(true);
  return out;
}

/** The widest a line of a ClientIpConfigError's message gets, unless one word is wider. */
const WIDTH = 120;

/** `text` after `first`, wrapped at spaces, its later lines indented as far as `first` is long. */
function wrap(first: string, text: string): string {
  const room = Math.max(40, WIDTH - first.length);
  const lines: string[] = [];
  let line = '';
  for (const word of text.split(' ')) {
    if (line !== '' && line.length + 1 + word.length > room) {
      lines.push(line);
      line = word;
    } else {
      line = line === '' ? word : `${line} ${word}`;
    }
  }
  lines.push(line);
  return first + lines.join(`\n${' '.repeat(first.length)}`);
}

function describe(issues: readonly { readonly where: string; readonly message: string }[], subject: string): string {
  const wheres = issues.map((issue) => oneLine(issue.where));
  const width = Math.max(0, ...wheres.map((where) => where.length));
  const lines = issues.map((issue, i) => wrap(`  ${wheres[i]!.padEnd(width)}  `, oneLine(issue.message)));
  const count = issues.length === 1 ? '1 problem' : `${issues.length} problems`;
  return [`${count} in ${oneLine(subject)}:`, ...lines].join('\n');
}

const CONFIG_ERROR_BRAND = Symbol.for('@kldzj/client-ip ClientIpConfigError');

/**
 * Thrown with every problem found at once: by createClientIp() for the chain, by ipRanges() for its entries, and by
 * describe() and check() for what they check. `issues` lists each problem's place (`hop 2 (cloudflare)`) and what is
 * wrong. In `message`, a header counts the problems, and each issue is one aligned entry. No message shows a secret.
 */
export class ClientIpConfigError extends Error {
  readonly issues: readonly { readonly where: string; readonly message: string }[];

  /** `subject` names what was checked, for the header: `4 problems in the chain:`. */
  constructor(issues: readonly { readonly where: string; readonly message: string }[], subject = 'the chain') {
    if (!Array.isArray(issues) || issues.length === 0) throw new TypeError('A ClientIpConfigError needs at least one issue');
    const copied = issues.map((issue) => freeze({ where: String(issue.where), message: String(issue.message) }));
    super(describe(copied, String(subject)));
    this.name = 'ClientIpConfigError';
    this.issues = freeze(copied);
  }

  static [Symbol.hasInstance](value: unknown): value is ClientIpConfigError {
    return branded(this, ClientIpConfigError, CONFIG_ERROR_BRAND, value);
  }
}
defineProperty(ClientIpConfigError.prototype, CONFIG_ERROR_BRAND, { value: true });

const WARNING_BRAND = Symbol.for('@kldzj/client-ip ClientIpWarning');

/**
 * Something about the deployment worth a log line, which onWarning receives. Frozen, as every listener gets the same
 * one. `count` is how often it happened since the last warning with the same code (and reason, variable or Host).
 */
export class ClientIpWarning {
  // declared without initialisers, so the properties the constructor defines are the ones that apply, in this order
  declare readonly code: WarningCode;
  /** With 'misconfigured': why requests had no answer. */
  declare readonly reason?: UnknownReason;
  /** With 'misconfigured': the rangesFromEnv() variable that is unset or bad. */
  declare readonly variable?: string;
  /** With 'secret-rule-missing': the request's Host. */
  declare readonly host?: string;
  /** With 'secret-rule-missing' and 'edge-address': the Worker's zone, from CF-Worker. */
  declare readonly cfWorker?: string;
  declare readonly count: number;
  declare readonly message: string;

  constructor(warning: {
    readonly code: WarningCode;
    readonly reason?: UnknownReason;
    readonly variable?: string;
    readonly host?: string;
    readonly cfWorker?: string;
    readonly count: number;
    readonly message: string;
  }) {
    const { code, reason, variable, host, cfWorker, count, message } = warning;
    if (!includes(WARNING_CODES, code)) throw new TypeError(`Unknown ClientIpWarning code: ${oneLine(String(code))}`);
    if (reason !== undefined && !includes(UNKNOWN_REASONS, reason)) throw new TypeError(`Unknown ClientIpWarning reason: ${oneLine(String(reason))}`);
    if (!Number.isSafeInteger(count) || count < 1) throw new TypeError(`A ClientIpWarning's count is a whole number from 1, not ${oneLine(String(count))}`);
    if (typeof message !== 'string') throw new TypeError("A ClientIpWarning's message is a string");
    for (const [name, value] of [
      ['variable', variable],
      ['host', host],
      ['cfWorker', cfWorker],
    ] as const) {
      if (value !== undefined && typeof value !== 'string') throw new TypeError(`A ClientIpWarning's ${name} is a string`);
    }
    // only the fields that apply, so that a log line shows no empty ones
    const fields = { code, reason, variable, host, cfWorker, count, message };
    for (const [name, value] of Object.entries(fields)) {
      if (value !== undefined) defineProperty(this, name, { value, enumerable: true, writable: false, configurable: false });
    }
    freeze(this);
  }

  static [Symbol.hasInstance](value: unknown): value is ClientIpWarning {
    return branded(this, ClientIpWarning, WARNING_BRAND, value);
  }
}
defineProperty(ClientIpWarning.prototype, WARNING_BRAND, { value: true });
