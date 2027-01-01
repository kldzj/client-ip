// explain()'s answer: the outcome of the walk with its evidence, as a plain, frozen, JSON-serialisable object.
// It holds full IP addresses. What a request sent is quoted, cut at 64 characters and escaped (src/internal/text.ts),
// and no secret's value appears, only whether it was valid.

import type { UnknownReason } from './errors.js';
import { type CompiledChain, declaredBuckets, untilEnforced } from './hop.js';
import { quote } from './internal/text.js';
import { acceptedDeclared, type Evaluated, type Outcome } from './walk.js';

interface Base {
  /** The rate-limit bucket for this evaluation, including when there is no usable address. */
  readonly bucket: string;
  /** One line: the answer, its key and what vouched for it; or the internal origin; or the reason. */
  readonly summary: string;
  /** The summary, the hops, the bucket and the headers deliberately ignored. */
  readonly trace: string;
}

/** An answer, 'checked' or 'declared'. */
export interface Known extends Base {
  readonly kind: 'known';
  readonly ip: string;
  readonly version: 4 | 6;
  /** The visitor's address key. Use bucket for rate limits so declared answers stay separate. */
  readonly key: string;
  readonly trust: 'checked' | 'declared';
  /** What vouched, when trust is 'checked'. */
  readonly anchor?: 'peer' | 'secret' | 'platform' | 'dev-loopback';
  /** The header read, e.g. 'cf-connecting-ip'. Absent for an answer from the peer. */
  readonly header?: string;
  /**
   * Checked, and not private unless privateVisitors. within() goes by it, and so does the bare call, except that
   * untilEnforced lets the bare call return a declared address too.
   */
  readonly usable: boolean;
}

/** A request that started inside your network. Always declared. */
export interface Internal extends Base {
  readonly kind: 'internal';
  readonly ip: undefined;
  readonly key: undefined;
  /** The caller's address inside your network. */
  readonly origin: string;
}

/** No answer, and why. */
export interface Unknown extends Base {
  readonly kind: 'unknown';
  readonly ip: undefined;
  readonly key: undefined;
  readonly reason: UnknownReason;
  readonly message: string;
  readonly hint?: string;
}

/** Switch on `kind`. Built by explain(), never by bucket(). */
export type Explanation = Known | Internal | Unknown;

const ANCHORS = {
  peer: 'the peer',
  secret: 'a valid origin secret',
  platform: 'the platform',
  'dev-loopback': 'loopback in development',
} as const;

/** The summary line of an outcome. */
function summarise(outcome: Outcome, chain: CompiledChain, key: string | undefined, bucket: string): string {
  if (outcome.kind === 'unknown') return `unknown (${outcome.failure.reason}): ${outcome.failure.message(false)}`;
  if (outcome.kind === 'internal') {
    return `internal (declared): started at ${outcome.origin.text} inside ${outcome.group.where}; no witness present, so it never passed ${chain.hops[0]!.where}`;
  }
  const trust =
    outcome.trust === 'checked'
      ? `checked by ${ANCHORS[outcome.anchor!]}${outcome.anchor === 'secret' || outcome.anchor === 'platform' ? ` of ${outcome.anchoredBy}` : ''} ✓`
      : `declared: ${outcome.declaredBecause}`;
  const from = outcome.header === undefined ? 'from the peer' : `from ${outcome.source}`;
  const usable = outcome.usable ? '' : outcome.trust === 'checked' && outcome.private ? ` · not usable: a private address (privateVisitors is off)` : ' · not usable';
  const rollout = outcome.unverified === undefined ? '' : ` · bucket ${bucket}`;
  return `${outcome.ip.text} ${from} · key ${key} · ${trust}${usable}${rollout}`;
}

/** The trace in chain order, followed by the bucket and any headers deliberately ignored. */
function traced(summary: string, { outcome, trace, request }: Evaluated, chain: CompiledChain, bucket: string): string {
  const lines = [summary];
  const width = Math.max('bucket'.length, ...chain.hops.map((hop) => `hop ${hop.index} ${hop.definition.name}`.length));
  const pad = (label: string): string => `  ${label.padEnd(width)}  `;
  const chainLines = trace.lines.get(0);
  if (chainLines !== undefined) for (const line of chainLines) lines.push(`${pad('')}${line}`);
  for (const hop of chain.hops) {
    const hopLines = trace.lines.get(hop.index);
    const label = `hop ${hop.index} ${hop.definition.name}`;
    if (hopLines === undefined || hopLines.length === 0) {
      lines.push(`${pad(label)}not reached`.trimEnd());
      continue;
    }
    hopLines.forEach((line, i) => lines.push(`${pad(i === 0 ? label : '')}${line}`));
  }
  lines.push(`${pad('bucket')}${bucket}`);
  if (outcome.kind === 'known' && outcome.trust === 'declared') {
    const meaning = declaredBuckets(chain) === 'address'
      ? 'callers who control the declared address can choose this key'
      : bucket === 'declared' || bucket === 'unverified'
        ? 'visitors without a peer key share this limit'
        : 'visitors with the same peer key share this limit';
    lines.push(`${pad('')}${meaning}`);
    if (acceptedDeclared(outcome, chain)) lines.push(`${pad('')}clientIp() returns this address until ${untilEnforced(chain)} is true (untilEnforced)`);
  }
  if (request !== undefined && outcome.kind !== 'unknown') {
    // a header another hop writes, reads or witnesses is read after all, and a secret header is never shown; chain.reads
    // won't do, since it holds the notRead headers too
    const read = new Set<string>();
    for (const { definition } of chain.hops) {
      if (definition.secret !== undefined) read.add(definition.secret.header.toLowerCase());
      if (definition.writes?.single !== undefined) read.add(definition.writes.single);
      if (definition.writes?.list !== undefined) read.add(definition.writes.list);
      for (const name of [...(definition.reads ?? []), ...(definition.witnesses ?? [])]) read.add(name.toLowerCase());
    }
    for (const hop of chain.hops) {
      for (const notRead of hop.definition.notRead ?? []) {
        if (read.has(notRead.header.toLowerCase())) continue;
        const value = request.header(notRead.header);
        if (value === undefined) continue;
        const shown = quote(value);
        const why = typeof notRead.why === 'function' ? notRead.why(shown) : notRead.why;
        lines.push(`${pad('not read')}${notRead.header} ${shown}: ${why}`);
      }
    }
  }
  for (const line of trace.after) lines.push(`${pad('')}${line}`);
  return lines.join('\n');
}

/** explain()'s object for an outcome. */
export function explanation(result: Evaluated, chain: CompiledChain, key: string | undefined, bucket: string): Explanation {
  const { outcome } = result;
  const summary = summarise(outcome, chain, key, bucket);
  const base = { bucket, summary, trace: traced(summary, result, chain, bucket) };
  if (outcome.kind === 'known') {
    const known: Known = {
      kind: 'known',
      ip: outcome.ip.text,
      version: outcome.ip.version,
      key: key!,
      trust: outcome.trust,
      ...(outcome.anchor === undefined ? {} : { anchor: outcome.anchor }),
      ...(outcome.header === undefined ? {} : { header: outcome.header }),
      usable: outcome.usable,
      ...base,
    };
    return Object.freeze(known);
  }
  if (outcome.kind === 'internal') {
    return Object.freeze({ kind: 'internal', ip: undefined, key: undefined, origin: outcome.origin.text, ...base });
  }
  const { failure } = outcome;
  const unknown: Unknown = {
    kind: 'unknown',
    ip: undefined,
    key: undefined,
    reason: failure.reason,
    message: failure.message(false),
    ...(failure.hint === undefined ? {} : { hint: failure.hint }),
    ...base,
  };
  return Object.freeze(unknown);
}
