// The walk reads one request through a compiled chain into one outcome, the same for every helper. Its steps run in
// this order:
// 1. 'no-peer', 'not-on-platform' or 'secret-unset'.
// 2. The edge guard's Cloudflare signs ('edge-address').
// 3. The records, from the innermost hop outward. The peer or the group gives the innermost hop's address, each hop's
//    address is checked against its `at`, and each hop's record gives the address of the hop before it. Hop 1's
//    record is the answer. The first record that fails, from the inside out, is the request's failure. A hop with a
//    secret is vouched for by its secret alone. Any other hop is vouched for when its address came from the peer or
//    from a vouched-for hop inside it, and is inside an `at` that anchors. A group, 'unchecked', a wide range or a
//    range an edge's customers share stops that proof. Only a vouched-for hop 1 can make the answer 'checked'.
//    A secret that is off counts as none, here and in every other step.
// 4. Secrets, unless the request started inside a group. A failed enforced secret outranks a failing record. A failed
//    report-only one makes the answer 'declared'.
// 5. The edge guard's check of the answer ('edge-address').
//
// evaluate() catches what a hook throws, so nothing here throws for what a request holds.

import { classify } from './address-classes.js';
import { forwardedCursor } from './forwarded.js';
import {
  activeSecret,
  type CompiledChain,
  type CompiledHop,
  type Cursor,
  type CursorEntry,
  type Failure,
  failure,
  type HopContext,
  type ListHeader,
  type OwnAddress,
  type OwnVerdict,
  quote,
  type Reading,
  type ReadContext,
  shownAddress,
  untilEnforced,
} from './hop.js';
import type { EdgeGuard, GuardContext } from './edge-guard.js';
import { isSimulated } from './internal/registry.js';
import { type ParsedIp, parseIp } from './ip.js';
import { listCursor, readSingle } from './list.js';
import { neverChecked, type RequestShapeKey } from './never-checked.js';
import { type Peer, type ReadRequest, readRequest } from './request.js';
import type { WarningEvent, Warnings } from './warnings.js';

/** An instance's state for the walk: its chain, its warnings, and what it remembers between requests. */
export interface Instance {
  readonly chain: CompiledChain;
  readonly warnings: Warnings;
  readonly guard: EdgeGuard | undefined;
  /** Judged at the first request, since it depends on the secrets' modes. */
  neverChecked: ((shape: RequestShapeKey, warn: (event: WarningEvent) => void) => void) | undefined;
  /** Gives a warning with the chain's label as its scope, where the code takes one. */
  readonly warn: (event: WarningEvent) => void;
  /** Whether `neverChecked` is set and the hops' firstUse hooks have run. */
  used: boolean;
  /** The request shapes never-checked has been asked about: 1 'peer', 2 'no-peer'. */
  shapes: number;
}

export type Anchor = 'peer' | 'secret' | 'platform' | 'dev-loopback';

export interface KnownOutcome {
  readonly kind: 'known';
  readonly ip: ParsedIp;
  /** The header read, or undefined for an answer from the peer. */
  readonly header: string | undefined;
  /** Where it was read: 'cf-connecting-ip', 'x-forwarded-for[-2]', 'the peer'. */
  readonly source: string;
  readonly trust: 'checked' | 'declared';
  readonly anchor: Anchor | undefined;
  /** The hop that vouched, for the summary: 'hop 1 (cloudflare)'. */
  readonly anchoredBy: string | undefined;
  readonly usable: boolean;
  /** Private, loopback, link-local or CGNAT, and so not usable unless privateVisitors (or a 'next-dev' exemption). */
  readonly private: boolean;
  /** The hops whose report-only secrets failed. */
  readonly unverified: string | undefined;
  /** internal() is true for it ('next-dev' loopback). */
  readonly internal: boolean;
  /** Why it is declared, for the summary, when it is. */
  readonly declaredBecause: string | undefined;
}

export interface InternalOutcome {
  readonly kind: 'internal';
  readonly origin: ParsedIp;
  readonly group: CompiledHop;
}

export interface UnknownOutcome {
  readonly kind: 'unknown';
  readonly failure: Failure;
}

export type Outcome = KnownOutcome | InternalOutcome | UnknownOutcome;

/** The trace explain() builds: lines per hop (index 0 for the chain as a whole), and the headers not read. */
export class Trace {
  readonly on: boolean;
  readonly lines: Map<number, string[]> = new Map();
  readonly notRead: string[] = [];
  readonly after: string[] = [];

  constructor(on: boolean) {
    this.on = on;
  }

  add(index: number, text: string | (() => string)): void {
    if (!this.on) return;
    const line = typeof text === 'function' ? text() : text;
    const lines = this.lines.get(index);
    if (lines === undefined) this.lines.set(index, [line]);
    else lines.push(line);
  }
}

const OFF = new Trace(false);

export interface Evaluated {
  readonly outcome: Outcome;
  readonly trace: Trace;
  readonly request: ReadRequest | undefined;
  /** Whether reading the request threw. */
  readonly threw: boolean;
}

/** Reads `raw` (a request, with `options`' peer) through the instance's chain. Never throws. */
export function evaluate(instance: Instance, raw: unknown, options: unknown, tracing: boolean): Evaluated {
  const trace = tracing ? new Trace(true) : OFF;
  let outcome: Outcome;
  let request: ReadRequest | undefined;
  let threw = false;
  try {
    request = readRequest(raw, options);
    outcome = request === undefined ? NOT_A_REQUEST : run(instance, request, raw, trace);
  } catch (error) {
    threw = true;
    outcome = { kind: 'unknown', failure: failure('missing', `reading the request failed (${errorName(error)}), so it has no answer`) };
  }
  report(instance, outcome, request);
  return { outcome, trace, request, threw };
}

/** Whether the bare call returns a declared answer: untilEnforced is in effect, and a private address is accepted. */
export function acceptedDeclared(outcome: KnownOutcome, chain: CompiledChain): boolean {
  return outcome.trust === 'declared' && (!outcome.private || chain.privateVisitors) && untilEnforced(chain) !== undefined;
}

/**
 * Whether an enforced secret refuses the request. It goes by the secrets and not by the outcome: step 1's and the edge
 * guard's reasons outrank 'secret-failed', and a caller can claim an internal result. Fails closed.
 */
export function refused({ request, threw }: Evaluated, chain: CompiledChain): boolean {
  try {
    for (const hop of chain.hops) {
      const secret = hop.definition.secret;
      if (secret === undefined || secret.mode() !== 'enforced') continue;
      if (threw || request === undefined || secret.ready() !== undefined || !secret.matches(request.header(secret.header))) return true;
    }
    return false;
  } catch {
    return true;
  }
}

const NOT_A_REQUEST: UnknownOutcome = Object.freeze({
  kind: 'unknown',
  failure: failure('missing', "the value passed isn't a request: pass a Fetch Request, a Headers object or a Node.js request"),
});

function errorName(error: unknown): string {
  try {
    const name = (error as { name?: unknown } | null)?.name;
    return typeof name === 'string' ? quote(name) : 'an exception';
  } catch {
    return 'an exception';
  }
}

// ---- The run ----

/** What a hop's walk found about its own address, kept for the secret-rule-missing `signed` hook. */
interface Reached {
  readonly own: OwnAddress;
  readonly inside: boolean;
}

/** One request's walk. */
class Walk {
  readonly cursors = new Map<ListHeader, Cursor>();
  readonly reached = new Map<number, Reached>();
  readonly secrets: ('valid' | 'invalid' | 'absent' | undefined)[];

  constructor(
    readonly instance: Instance,
    readonly request: ReadRequest,
    readonly raw: unknown,
    readonly trace: Trace,
  ) {
    this.secrets = new Array(instance.chain.hops.length);
  }

  context(hop: CompiledHop): HopContext {
    const { instance, request, raw, trace } = this;
    return {
      chain: instance.chain,
      hop,
      request,
      raw,
      tracing: trace.on,
      note: (text) => trace.add(hop.index, text),
      warn: instance.warn,
    };
  }

  secret(hop: CompiledHop): ReadContext['secret'] {
    const state = this.secrets[hop.index - 1];
    return state === 'absent' ? 'invalid' : state;
  }

  cursor(header: ListHeader): Cursor {
    let found = this.cursors.get(header);
    if (found === undefined) {
      found = makeCursor(header, this.request.header(header));
      this.cursors.set(header, found);
    }
    return found;
  }
}

function run(instance: Instance, request: ReadRequest, raw: unknown, trace: Trace): Outcome {
  const { chain } = instance;
  const walk = new Walk(instance, request, raw, trace);
  if (!instance.used) {
    instance.used = true;
    instance.neverChecked = neverChecked(chain);
    for (const hop of chain.hops) hop.definition.firstUse?.(walk.context(hop));
  }

  const peer = readsPeer(chain) ? request.peer() : undefined;
  if (instance.neverChecked !== undefined) {
    const state = (peer ?? request.peer()).state;
    if (state !== 'lost') {
      const bit = state === 'none' ? 2 : 1;
      if ((instance.shapes & bit) === 0) {
        instance.shapes |= bit;
        instance.neverChecked(state === 'none' ? 'no-peer' : 'peer', instance.warn);
      }
    }
  }

  // 1. nothing to read with
  const first = stepOne(walk, peer);
  if (first !== undefined) return { kind: 'unknown', failure: first };

  // 2. the edge guard's Cloudflare signs
  const guard = instance.guard;
  const guardContext: GuardContext | undefined =
    guard === undefined ? undefined : { chain, request, raw, tracing: trace.on, note: (text) => trace.add(0, text), warn: instance.warn };
  if (guard !== undefined) {
    const signs = guard.signs(guardContext!);
    if (signs !== undefined) return { kind: 'unknown', failure: signs };
  }

  // the secrets, read once: a header read and a constant-time compare each
  for (const hop of chain.hops) {
    const secret = activeSecret(hop);
    if (secret === undefined) continue;
    const value = request.header(secret.header);
    walk.secrets[hop.index - 1] = secret.matches(value) ? 'valid' : value === undefined ? 'absent' : 'invalid';
  }

  // 3. the records
  const walked = walkRecords(walk, peer);

  // 4. the secrets, unless the request started inside the group
  let unverified: string | undefined;
  if (walked.kind !== 'internal') {
    let enforced: CompiledHop | undefined;
    for (const hop of chain.hops) {
      const secret = activeSecret(hop);
      const state = walk.secrets[hop.index - 1];
      if (secret === undefined || state === 'valid') continue;
      const enforce = secret.mode() === 'enforced';
      const reached = walk.reached.get(hop.index);
      const signedHook = hop.definition.signed;
      const signed = signedHook === undefined ? true : signedHook({ ...walk.context(hop), own: reached === undefined ? undefined : { ...reached.own, inside: reached.inside } });
      secret.failed({
        signed,
        host: request.header('host'),
        cfWorker: request.header('cf-worker'),
        where: hop.where,
        scope: chain.label,
        enforce,
        warn: instance.warn,
      });
      trace.add(hop.index, `origin secret ${secret.header} ${state} ✗${enforce ? '' : ' (report-only)'}`);
      if (enforce) enforced ??= hop;
      else unverified = unverified === undefined ? hop.where : `${unverified}, ${hop.where}`;
    }
    if (enforced !== undefined) return { kind: 'unknown', failure: secretFailed(enforced, walk.secrets[enforced.index - 1] === 'absent') };
  }
  if (walked.kind === 'failure') return { kind: 'unknown', failure: walked.failure };
  if (walked.kind === 'internal') return { kind: 'internal', origin: walked.origin, group: chain.group! };

  // 5. the edge guard's answer check
  const { reading } = walked;
  if (guard !== undefined) {
    const address = guard.answer(guardContext!, reading.ip);
    if (address !== undefined) return { kind: 'unknown', failure: address };
  }

  const isPrivate = classify(reading.ip).class !== undefined;
  let trust: 'checked' | 'declared' = walked.vouched && reading.declared !== true && unverified === undefined ? 'checked' : 'declared';
  let declaredBecause: string | undefined;
  if (trust === 'declared') {
    if (unverified !== undefined) declaredBecause = `the report-only origin secret of ${unverified} failed`;
    else if (reading.declared === true) declaredBecause = `${chain.hops[0]!.where} declares this address, whatever vouches`;
    else declaredBecause = `nothing vouches for ${chain.hops.length === 0 ? 'the peer' : chain.hops[0]!.where}`;
  }
  const exempt = reading.privateExempt === true;
  return {
    kind: 'known',
    ip: reading.ip,
    header: reading.header,
    source: reading.source,
    trust,
    anchor: trust === 'checked' ? walked.anchor : undefined,
    anchoredBy: trust === 'checked' ? walked.anchoredBy : undefined,
    usable: trust === 'checked' && (!isPrivate || chain.privateVisitors || exempt),
    private: isPrivate && !exempt,
    unverified,
    internal: reading.internal === true,
    declaredBecause,
  };
}

/** Whether the walk uses the peer to check the chain or supply the answer. */
function readsPeer(chain: CompiledChain): boolean {
  const { hops } = chain;
  if (hops.length === 0) return true;
  if (chain.platform !== undefined) return false;
  const kind = hops[hops.length - 1]!.definition.at.kind;
  return chain.group !== undefined || kind === 'ranges' || kind === 'unix';
}

// ---- Step 1 ----

const LOST_HINT = 'The client may have reset: read bucket() or explain() before the first await.';

function stepOne(walk: Walk, peer: Peer | undefined): Failure | undefined {
  const { chain } = walk.instance;
  const { hops } = chain;
  if (peer !== undefined) {
    const innermost = hops[hops.length - 1];
    if (innermost === undefined) {
      // chain []: the peer is the answer
      if (peer.state === 'none') {
        return failure(
          'no-peer',
          'chain [] reads the visitor from the peer, and this request has none',
          "Pass it: clientIp(request, { peer }), with Bun's server.requestIP(request), Deno's info.remoteAddr or Hono's getConnInfo(c).remote.",
        );
      }
      if (peer.state === 'unix') return failure('no-peer', 'chain [] reads the visitor from the peer, which is a Unix socket and has no address', UNIX_HINT);
      if (peer.state === 'lost') return failure('no-peer', "chain [] reads the visitor from the peer, and this request's peer is lost", lostHint());
    } else if (innermost.definition.kind === 'group') {
      if (peer.state === 'lost') return failure('no-peer', `${innermost.where} reads the peer, and this request's peer is lost`, lostHint());
      if (peer.state === 'none') {
        const outside = hops[hops.length - 2];
        if (outside !== undefined && outside.coveredBy === undefined && outside.definition.readByRange !== true) {
          return failure(
            'no-peer',
            `without a peer, ${outside.where}'s own address and its record look alike in front of ${innermost.where}, so neither can be told apart`,
            `Pass the peer where the runtime has one, or name the proxies inside with proxy() instead of a group.`,
          );
        }
      }
    } else if (innermost.definition.at.kind === 'ranges' && peer.state === 'lost') {
      return failure('no-peer', `${innermost.where} is checked against the peer, and this request's peer is lost`, lostHint());
    } else if (innermost.definition.at.kind === 'unix' && peer.state === 'lost' && peer.socket) {
      // a TCP client that reset looks like this too; only a peer that shows nothing (Bun's null) passes as the socket
      return failure('no-peer', `${innermost.where} connects over a Unix socket, and this request's socket has closed or isn't a Unix socket`, UNIX_LOST_HINT);
    }
  }
  const platform = chain.platform;
  if (platform !== undefined) {
    const check = platform.definition.platformCheck;
    if (check !== undefined && !isSimulated(walk.raw as object)) {
      const problem = check();
      if (problem !== undefined) return failure('not-on-platform', `${platform.where}: ${problem}`);
    }
  }
  for (const hop of hops) {
    const secret = activeSecret(hop);
    if (secret === undefined) continue;
    const problem = secret.ready();
    if (problem !== undefined) return failure('secret-unset', `${hop.where}: ${problem}`);
  }
  return undefined;
}

const UNIX_HINT = "If a proxy connects over a Unix socket, declare it, with at: 'unix'.";
const UNIX_LOST_HINT = `${LOST_HINT} If the app also listens on TCP, listen only on the Unix socket. If the server gets a stream through emit('connection'), pass the underlying socket as peer.`;

function lostHint(): string {
  // Bun's requestIP() is null both for a closed request and for a Unix socket
  const bun = typeof (globalThis as { Bun?: unknown }).Bun !== 'undefined';
  return bun ? `${LOST_HINT} Or it is a Unix socket: declare the proxy with at: 'unix'.` : LOST_HINT;
}

function secretFailed(hop: CompiledHop, absent: boolean): Failure {
  const secret = hop.definition.secret!;
  return failure(
    'secret-failed',
    `${hop.where}'s origin secret ${secret.header} is ${absent ? 'absent' : 'not valid'}, so client-ip couldn't verify the request came through ${hop.where}`,
    absent
      ? `A request that skipped ${hop.where} lacks it; if this one passed it, the rule or line that sets ${secret.header} doesn't cover it.`
      : `A visitor's guess, a second line, or a value from before a rotation.`,
  );
}

// ---- Step 3: the records ----

type Walked =
  | { readonly kind: 'answer'; readonly reading: Reading; readonly vouched: boolean; readonly anchor: Anchor | undefined; readonly anchoredBy: string | undefined }
  | { readonly kind: 'internal'; readonly origin: ParsedIp }
  | { readonly kind: 'failure'; readonly failure: Failure };

function failed(f: Failure): Walked {
  return { kind: 'failure', failure: f };
}

/** A failure at a hop, noted in its trace line too, where a reason that outranks it still shows it. */
function failedAt(trace: Trace, index: number, f: Failure): Walked {
  trace.add(index, () => `✗ ${f.reason}: ${f.message(false)}`);
  return failed(f);
}

function walkRecords(walk: Walk, peer: Peer | undefined): Walked {
  const { chain } = walk.instance;
  const { hops } = chain;
  const n = hops.length;
  const { trace } = walk;

  if (n === 0) {
    // chain []: step 1 made sure the peer has an address
    const address = (peer as { readonly address: string }).address;
    const parsed = parseIp(address, 'peer');
    if (!parsed.ok) return failed(failure('not-an-ip', `the peer ${quote(address)} isn't an address`));
    trace.add(0, `the peer ${parsed.text} is the visitor · no HTTP proxy hops ✓`);
    return { kind: 'answer', reading: { ok: true, ip: parsed, source: 'the peer', header: undefined }, vouched: true, anchor: 'peer', anchoredBy: 'the peer' };
  }

  const platform = chain.platform;
  if (platform !== undefined) {
    const read = platform.definition.read;
    if (read === undefined) return failed(failure('missing', `${platform.where} reads nothing`));
    const reading = read(readContext(walk, platform, undefined, false));
    if (!reading.ok) return failed(reading);
    return { kind: 'answer', reading, vouched: reading.vouched === true, anchor: reading.anchor ?? 'platform', anchoredBy: platform.where };
  }

  // Where the walk starts: the index (0-based) of the first hop to process, its own address, whether whoever recorded
  // that address is vouched for, and a record a group already read for a covered hop.
  let j: number;
  let own: OwnAddress | undefined;
  let inner = false;
  let innerAnchor: Anchor | undefined;
  let innerBy: string | undefined;
  let preRead: Reading | undefined;
  let byRange = false;
  let unixPeer = false;

  const innermost = hops[n - 1]!;
  if (innermost.definition.kind === 'group') {
    const group = readGroup(walk, innermost, peer!);
    if (group.kind === 'failure') return failedAt(trace, innermost.index, group.failure);
    if (group.kind !== 'found') return group;
    ({ j, own, preRead, byRange } = group);
  } else {
    j = n - 1;
    const at = innermost.definition.at;
    if (at.kind === 'ranges' || at.kind === 'unix') {
      const state = peer!;
      if (state.state === 'none') {
        trace.add(innermost.index, 'no peer on this runtime, so its address is not checked');
      } else if (state.state === 'unix' || state.state === 'lost') {
        // step 1 refused a lost peer under ranges, and a lost socket under 'unix': what is left there is the socket
        if (at.kind !== 'unix') {
          return failed(
            failure('peer-check-failed', `the peer is a Unix socket, where ${innermost.where} should connect from ${at.label}`, `If ${innermost.where} connects over a Unix socket, use at: 'unix'.`),
          );
        }
        unixPeer = true;
        inner = true;
        innerAnchor = 'peer';
        innerBy = 'the peer';
        trace.add(innermost.index, 'connected over the Unix socket (at: unix) ✓');
      } else {
        const parsed = parseIp(state.address, 'peer');
        if (!parsed.ok) return failed(failure('not-an-ip', `the peer ${quote(state.address)} isn't an address`));
        if (at.kind === 'unix') {
          return failed(
            failure('peer-check-failed', (mask) => `the peer ${shownAddress(parsed, mask)} connected over TCP, where ${innermost.where} connects over a Unix socket`, PEER_HINT(innermost)),
          );
        }
        own = { address: parsed, source: 'the peer', peer: true };
        inner = true;
        innerAnchor = 'peer';
        innerBy = 'the peer';
      }
    } else {
      const rule = at.kind === 'unchecked' ? "at: 'unchecked'" : 'no `at`';
      trace.add(innermost.index, `${rule}, so the peer isn't checked against ${innermost.where}`);
    }
  }

  for (; j >= 0; j--) {
    const hop = hops[j]!;
    const definition = hop.definition;
    const secret = activeSecret(hop);
    let passed = false;
    let kept = false;
    let memo: unknown;
    let inside = false;
    const at = definition.at;
    if (unixPeer && j === n - 1) {
      passed = true;
    } else if (own !== undefined && at.kind === 'ranges') {
      inside = at.has(own.address);
      walk.reached.set(hop.index, { own, inside });
      const verdict: OwnVerdict = definition.checkOwn !== undefined ? definition.checkOwn({ ...walk.context(hop), own, inside, secret: walk.secret(hop) }) : { ok: inside };
      if (!verdict.ok) return failedAt(trace, hop.index, ownFailure(hop, own, at.label, j === n - 1 && chain.group === undefined));
      kept = verdict.ok && verdict.kept === true;
      memo = verdict.ok ? verdict.memo : undefined;
      passed = inside && !kept;
      const address = own.address.text;
      trace.add(hop.index, () =>
        inside
          ? `its address ${address} (${own!.source}) ∈ ${at.label} ✓ ${secret === undefined && at.anchors && inner && passed ? 'anchors' : 'consistent'}`
          : `its address ${address} (${own!.source}) ∉ ${at.label}, kept`,
      );
    } else if (own !== undefined) {
      walk.reached.set(hop.index, { own, inside: false });
      if (at.kind === 'unchecked') trace.add(hop.index, `its address ${own.address.text} (${own.source}) · at: 'unchecked', not checked`);
    }

    let vouched: boolean;
    let anchor: Anchor | undefined;
    let by: string | undefined;
    if (secret !== undefined) {
      vouched = walk.secrets[j] === 'valid';
      anchor = 'secret';
      by = hop.where;
      if (vouched) trace.add(hop.index, `origin secret ${secret.header} valid ✓`);
    } else {
      vouched = inner && passed && (at.kind === 'unix' || (at.kind === 'ranges' && at.anchors));
      anchor = innerAnchor;
      by = innerBy;
    }

    let reading: Reading | Failure;
    if (preRead !== undefined) {
      // the group already read this hop's entry: its read hook still runs, with readWrites() giving that entry
      const entry = preRead;
      preRead = undefined;
      trace.add(hop.index, `wrote ${entry.source} · covered by ${hop.coveredBy!.where}`);
      const context: ReadContext = { ...readContext(walk, hop, undefined, false), readWrites: () => readWrites(walk, hop, entry) };
      reading = definition.read !== undefined ? definition.read(context) : context.readWrites();
    } else {
      const context = readContext(walk, hop, own === undefined ? undefined : { ...own, inside, kept, memo }, byRange);
      reading = definition.read !== undefined ? definition.read(context) : context.readWrites();
    }
    if (!reading.ok) return failedAt(trace, hop.index, reading);
    if (j === 0) return { kind: 'answer', reading, vouched, anchor: vouched ? anchor : undefined, anchoredBy: vouched ? by : undefined };

    own = { address: reading.ip, source: reading.source, peer: false };
    inner = vouched;
    innerAnchor = anchor;
    innerBy = by;
    byRange = false;
  }
  // a chain always has hop 1
  return failed(failure('missing', 'the chain has no hops to read'));
}

function PEER_HINT(hop: CompiledHop): string {
  return `Something reaches the app without passing ${hop.where}: is the app's port reachable from outside?`;
}

/** The failure of a hop's own address check. */
function ownFailure(hop: CompiledHop, own: OwnAddress, label: string, innermost: boolean): Failure {
  const { address, source } = own;
  if (own.peer) {
    return failure(
      'peer-check-failed',
      (mask) => `the peer ${shownAddress(address, mask)} is outside ${hop.where}'s at ${label}`,
      innermost ? PEER_HINT(hop) : `The hop just outside the group connected directly, from outside its range, or something bypassed it.`,
    );
  }
  const kind = classify(address);
  const what = kind.class !== undefined ? `a ${kind.class} address` : kind.reserved ? 'a reserved address' : 'a global address';
  return failure(
    'hop-check-failed',
    (mask) => `${source} is ${shownAddress(address, mask)}, ${what} outside ${label}, where ${hop.where}'s address should be`,
    `An undeclared hop between ${hop.where} and the app, a hop missing from the path, or a request that bypassed ${hop.where}?`,
  );
}

// ---- Groups ----

type GroupRead =
  | {
      readonly kind: 'found';
      /** The first hop to process after the group. */
      readonly j: number;
      readonly own: OwnAddress | undefined;
      readonly preRead: Reading | undefined;
      readonly byRange: boolean;
    }
  | { readonly kind: 'internal'; readonly origin: ParsedIp }
  | { readonly kind: 'failure'; readonly failure: Failure };

function readGroup(walk: Walk, group: CompiledHop, peer: Peer): GroupRead {
  const { chain } = walk.instance;
  const { hops } = chain;
  const n = hops.length;
  const at = group.definition.at;
  if (at.kind !== 'ranges') return { kind: 'failure', failure: failure('missing', `${group.where} has no range`) };
  const outside = hops[n - 2]!;
  const covered = outside.coveredBy !== undefined;
  const cursor = walk.cursor('x-forwarded-for');
  const taken: { ip: ParsedIp; source: string }[] = [];
  let found: OwnAddress | undefined;

  if (peer.state === 'unix') {
    return {
      kind: 'failure',
      failure: failure('peer-check-failed', `the peer is a Unix socket, where ${group.where} reads an address in ${at.label}`, "A Unix peer satisfies only at: 'unix', which a group can't have."),
    };
  }
  if (peer.state === 'address') {
    const parsed = parseIp(peer.address, 'peer');
    if (!parsed.ok) return { kind: 'failure', failure: failure('not-an-ip', `the peer ${quote(peer.address)} isn't an address`) };
    if (at.has(parsed)) taken.push({ ip: parsed, source: 'the peer' });
    else found = { address: parsed, source: 'the peer', peer: true };
  }

  let byRange = false;
  let ownEntry = false;
  while (found === undefined) {
    const entry = cursor.peek();
    if (entry === undefined) break;
    if (!entry.ok) return { kind: 'failure', failure: garbageFailure(entry, `${group.where}'s range`) };
    if (at.has(entry.ip)) {
      cursor.next();
      taken.push({ ip: entry.ip, source: entry.source });
      continue;
    }
    if (peer.state === 'none' && !covered && outside.definition.readByRange === true) {
      // without a peer, an entry inside the hop's own range is its address; any other is its own record, left for it
      // to read, as no member of the group was on the path
      const outsideAt = outside.definition.at;
      if (outsideAt.kind === 'ranges' && outsideAt.has(entry.ip)) byRange = true;
      else {
        ownEntry = true;
        break;
      }
    }
    cursor.next();
    found = { address: entry.ip, source: entry.source, peer: false };
  }

  const shownTaken = (): string =>
    taken.length === 0 ? 'no proxies on this request' : `proxies at ${taken.map((t) => `${t.ip.text} (${t.source})`).join(', ')} ∈ ${at.label}`;

  if (found === undefined && !ownEntry) {
    walk.trace.add(group.index, () => `${shownTaken()}; the records end inside its range`);
    return ranOut(walk, group, taken);
  }
  walk.trace.add(group.index, shownTaken);

  if (ownEntry) {
    walk.trace.add(outside.index, () => `no peer, and ${cursor.peek()!.source} is outside ${outside.definition.at.kind === 'ranges' ? outside.definition.at.label : 'its range'}: read as its own record, with no proxies in between`);
    return { kind: 'found', j: n - 2, own: undefined, preRead: undefined, byRange: false };
  }
  if (!covered) return { kind: 'found', j: n - 2, own: found, preRead: undefined, byRange };
  // the covered hop wrote that record, unless the peer is outside: then it wasn't on the path
  if (found!.peer) {
    walk.trace.add(outside.index, `not on this request's path: the peer is outside ${at.label}`);
    return { kind: 'found', j: n - 3, own: found, preRead: undefined, byRange: false };
  }
  const preRead: Reading = { ok: true, ip: found!.address, source: found!.source, header: 'x-forwarded-for' };
  return { kind: 'found', j: n - 2, own: undefined, preRead, byRange: false };
}

/** The records end while the walk is still inside the group. */
function ranOut(walk: Walk, group: CompiledHop, taken: readonly { ip: ParsedIp; source: string }[]): GroupRead {
  const { chain } = walk.instance;
  const label = group.definition.at.kind === 'ranges' ? group.definition.at.label : '';
  if (taken.length === 0) {
    return {
      kind: 'failure',
      failure: failure('missing', `the request has no peer and no x-forwarded-for entry, so nothing records where it came from`, 'An empty X-Forwarded-For header suppresses the fill Next.js makes from the socket.'),
    };
  }
  const outermost = chain.hops[0]!;
  const present = (outermost.definition.witnesses ?? []).filter((name) => walk.request.header(name) !== undefined);
  const secret = activeSecret(outermost);
  if (secret !== undefined && walk.secrets[0] !== 'absent') present.push(secret.header);
  if (present.length > 0) {
    return {
      kind: 'failure',
      failure: failure(
        'missing',
        (mask) =>
          `x-forwarded-for ends inside ${group.where}'s ${label} (at ${shownAddress(taken[taken.length - 1]!.ip, mask)}), but ${present.join(' and ')} show${present.length === 1 ? 's' : ''} the request passed ${outermost.where}`,
        'A proxy inside replaced x-forwarded-for, or the load balancer’s PROXY protocol is off and SNAT put the edge inside the range.',
      ),
    };
  }
  return { kind: 'internal', origin: taken[taken.length - 1]!.ip };
}

// ---- Reading records ----

function readContext(walk: Walk, hop: CompiledHop, own: ReadContext['own'], byRange: boolean): ReadContext {
  const base = walk.context(hop);
  const context: ReadContext = {
    ...base,
    own,
    secret: walk.secret(hop),
    byRange,
    cursor: (header) => walk.cursor(header),
    single: (header) => readSingleHeader(walk, hop, header),
    readWrites: () => readWrites(walk, hop),
  };
  return context;
}

/** What hop `hop` records: the address of the hop before it, or for hop 1 the visitor. */
function recordOf(hop: CompiledHop, chain: CompiledChain): string {
  return hop.index === 1 ? 'the visitor' : `${chain.hops[hop.index - 2]!.where}'s address`;
}

function readSingleHeader(walk: Walk, hop: CompiledHop, header: string): Reading | Failure {
  const value = walk.request.header(header);
  const single = readSingle(value);
  const { chain } = walk.instance;
  if (!single.ok) {
    if (single.reason === 'missing') {
      return failure('missing', `${header} is ${value === undefined ? 'absent' : 'empty'}, where ${hop.where} records ${recordOf(hop, chain)}`, `Fewer hops than declared, or a request that skipped ${hop.where}?`);
    }
    if (single.reason === 'not-single') {
      return failure(
        'not-single',
        `${header} holds more than one value, where ${hop.where} replaces it with ${recordOf(hop, chain)}`,
        `${hop.where} adds ${header} where the chain says it replaces it, or the request skipped ${hop.where}.`,
      );
    }
    return failure('not-an-ip', `${header} is ${quote(single.raw, single.problem === 'too-long')}, not an address, where ${hop.where} records ${recordOf(hop, chain)}`);
  }
  const parsed = parseIp(single.text, 'header');
  if (!parsed.ok) return failure('not-an-ip', `${header} is ${quote(single.text)}, not an address, where ${hop.where} records ${recordOf(hop, chain)}`);
  walk.trace.add(hop.index, `${header} ${parsed.text}`);
  return { ok: true, ip: parsed, source: header, header };
}

function garbageFailure(entry: Extract<CursorEntry, { ok: false }>, where: string): Failure {
  return failure(
    'not-an-ip',
    `${entry.source} is ${entry.shown}, not an address, where ${where} is read`,
    entry.obfuscated ? 'The hop writes an obfuscated identifier (for=unknown or for=_hidden): configure it to write the address.' : undefined,
  );
}

/** A hop's `writes`, read generically; for a hop a group covers, `covered` is the x-forwarded-for entry the group read. */
function readWrites(walk: Walk, hop: CompiledHop, covered?: Reading): Reading | Failure {
  const writes = hop.definition.writes;
  const { chain } = walk.instance;
  if (writes === undefined) return failure('missing', `${hop.where} writes no record`);
  if (writes.single !== undefined) {
    const single = readSingleHeader(walk, hop, writes.single);
    if (!single.ok || writes.list === undefined) return single;
    // a pair: the list entry must agree, whether this hop reads it or the group already did
    const entry = covered !== undefined ? { ok: true as const, ip: covered.ip, source: covered.source } : walk.cursor(writes.list).next();
    if (entry === undefined) {
      return failure('missing', `${writes.list} has no entry to cross-check ${writes.single} with, where ${hop.where} records ${recordOf(hop, chain)} in both`);
    }
    if (!entry.ok || entry.ip.text !== single.ip.text) {
      const shown = entry.ok ? (mask: boolean) => shownAddress(entry.ip, mask) : () => entry.shown;
      return failure(
        'conflict',
        (mask) => `${writes.single} ${shownAddress(single.ip, mask)} and ${entry.source} ${shown(mask)} disagree, where ${hop.where} records ${recordOf(hop, chain)} in both`,
        `${hop.where} writes both headers from one address; a request where they differ didn't come from it.`,
      );
    }
    walk.trace.add(hop.index, `its ${entry.source} agrees ✓`);
    return single;
  }
  if (covered !== undefined) return covered;
  const list = writes.list!;
  const entry = walk.cursor(list).next();
  if (entry === undefined) {
    return failure('missing', `${list} has no entry left for ${hop.where}'s record of ${recordOf(hop, chain)}`, `Fewer hops than declared, or a request that skipped ${hop.where}?`);
  }
  if (!entry.ok) return garbageFailure(entry, `${hop.where}'s record`);
  walk.trace.add(hop.index, () => `${entry.source} ${entry.ip.text}${entry.notes.length > 0 ? ` (${entry.notes.join(', ')})` : ''}`);
  return { ok: true, ip: entry.ip, source: entry.source, header: list };
}

// ---- Cursors ----

/** The shared cursor of one list header, with positions from the right and a one-entry look-ahead. */
function makeCursor(header: ListHeader, value: string | undefined): Cursor {
  const inner = header === 'forwarded' ? forwardedCursor(value) : listCursor(value);
  let count = 0;
  let ahead: CursorEntry | undefined;
  let peeked = false;
  const read = (): CursorEntry | undefined => {
    const entry = inner.next();
    if (entry === undefined) return undefined;
    count++;
    const source = `${header}[-${count}]`;
    if (!entry.ok) return { ok: false, source, raw: entry.raw, shown: quote(entry.raw, entry.problem === 'too-long'), obfuscated: entry.problem === 'obfuscated' };
    const parsed = parseIp(entry.text, 'header');
    if (!parsed.ok) return { ok: false, source, raw: entry.text, shown: quote(entry.text), obfuscated: false };
    return { ok: true, ip: parsed, source, notes: entry.notes.map((note) => (note === 'not-quoted' ? 'unquoted' : 'IPv6 without brackets, accepted')) };
  };
  return {
    header,
    next() {
      if (peeked) {
        peeked = false;
        return ahead;
      }
      return read();
    },
    peek() {
      if (!peeked) {
        ahead = read();
        peeked = true;
      }
      return ahead;
    },
    remaining() {
      return inner.remaining() + (peeked && ahead !== undefined ? 1 : 0);
    },
  };
}

// ---- Warnings the walk gives ----

/** The reasons 'misconfigured' covers: step 1's and the failing records'. */
const MISCONFIGURED = new Set(['no-peer', 'not-on-platform', 'secret-unset', 'missing', 'not-an-ip', 'not-single', 'conflict', 'hop-check-failed', 'peer-check-failed']);

/** Forwarding headers can also come from a framework or a direct caller. */
const FORWARDING = ['x-forwarded-for', 'forwarded', 'x-real-ip', 'cf-connecting-ip', 'true-client-ip', 'x-client-ip'];

/**
 * Whether the only forwarding header is one x-forwarded-for value naming the peer itself, as Next.js fills it on a
 * direct connection. An undeclared proxy writes the same value when its client connects from the peer's address, such
 * as curl on loopback through nginx on one host. A request it forwards from another address warns.
 */
function filledFromPeer(forwarded: readonly string[], request: ReadRequest, peer: ParsedIp): boolean {
  if (forwarded.length !== 1 || forwarded[0] !== 'x-forwarded-for') return false;
  const single = readSingle(request.header('x-forwarded-for'));
  if (!single.ok) return false;
  const parsed = parseIp(single.text, 'peer');
  return parsed.ok && parsed.text === peer.text;
}

function report(instance: Instance, outcome: Outcome, request: ReadRequest | undefined): void {
  if (instance.warnings.silent) return;
  const { chain } = instance;
  try {
    if (outcome.kind === 'unknown') {
      const { reason, hint } = outcome.failure;
      if (!MISCONFIGURED.has(reason)) return;
      instance.warn({
        code: 'misconfigured',
        reason,
        message: () => `in chain ${chain.label}, ${outcome.failure.message(true)}.${hint === undefined ? '' : ` ${hint}`}`,
        unit: 'calls',
      });
      return;
    }
    if (outcome.kind !== 'known' || !outcome.private || chain.privateVisitors) return;
    const ip = outcome.ip;
    const kind = classify(ip).class!;
    if (chain.hops.length === 0 && request !== undefined && (kind === 'loopback' || kind === 'private')) {
      const forwarded = FORWARDING.filter((name) => request.header(name) !== undefined);
      if (forwarded.length > 0 && !filledFromPeer(forwarded, request, ip)) {
        const tunnel = forwarded.includes('cf-connecting-ip');
        const at = kind === 'loopback' ? `'loopback'` : `'${ip.text}'`;
        instance.warn({
          code: 'proxy-suspected',
          message: () =>
            `chain [] received a request from ${ip.text} with ${forwarded.join(', ')}. A client or framework can add forwarding headers to a direct request. ` +
            (tunnel
              ? `If cloudflared forwards to the app, use cloudflareTunnel({ at: ${at}, originSecret }).`
              : `If nginx forwards to the app, configure proxy() with at: ${at} and the header nginx writes.`),
          unit: 'calls',
        });
        return;
      }
    }
    const who = chain.hops.length === 0 ? 'the peer is' : `${chain.hops[0]!.where} recorded`;
    instance.warn({
      code: 'private-answer',
      message: () =>
        `${who} ${ip.text}, a ${kind} address. If your visitors come from the internet, something relays them from a gateway: docker-proxy for IPv6 clients (enable_ipv6 on the network, or publish IPv4 only), or externalTrafficPolicy: Cluster. within() and the bare call refuse such answers. If your visitors really are on a private network, set privateVisitors: true.`,
      unit: 'calls',
    });
  } catch {
    // a warning never costs a request its answer
  }
}
