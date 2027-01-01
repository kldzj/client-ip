// What can vouch for a chain's answers, worked out from the chain and its secrets' modes, and the 'never-checked'
// warning built on it. The modes can come from the environment, so nothing here runs before the first use.
//
// proof(chain, peer) applies the trust rule of the walk's step 3 (src/walk.ts) to the chain alone, without a request.
//
// The warning is judged once per instance and request shape. A Fetch request or Headers without a `peer` key is the
// 'no-peer' shape, and every other request whose peer isn't lost is 'peer'. Where every request of a shape already
// fails 'no-peer', that reason's own warning says it and this one stays quiet.

import { activeSecret, type CompiledChain, type CompiledHop, declaredBuckets, untilEnforced } from './hop.js';
import type { WarningEvent } from './warnings.js';

export type RequestShapeKey = 'peer' | 'no-peer';

/** What vouches for hop 1, when something can. */
export type Vouch =
  | { readonly by: 'socket' }
  | { readonly by: 'platform'; readonly hop: CompiledHop }
  | { readonly by: 'secret'; readonly hop: CompiledHop }
  /** The peer, through `hop`, the innermost hop. */
  | { readonly by: 'peer'; readonly hop: CompiledHop };

/** Where the proof stopped short of hop 1, and why, as a clause: 'hop 2 (proxies) is a group, …'. */
export interface Stop {
  readonly hop: CompiledHop | undefined;
  readonly why: string;
}

export type Proof = { readonly vouch: Vouch } | { readonly stop: Stop };

/** Why `hop` vouches for nothing on its own, as a clause, when its `at` doesn't anchor. */
function stopAt(hop: CompiledHop, innermost: boolean, peer: boolean): string | undefined {
  const { definition, where } = hop;
  const at = definition.at;
  if (definition.kind === 'group') {
    return `${where} is a group, any number of proxies inside ${at.kind === 'ranges' ? at.label : 'its range'}, which proves nothing about who wrote what`;
  }
  if (hop.coveredBy !== undefined) return `${where} is covered by ${hop.coveredBy.where}, a group, which proves nothing about who wrote what`;
  switch (at.kind) {
    case 'none':
      return innermost ? `${where} has no at, so its peer isn't checked` : `${where} has no at`;
    case 'unchecked':
      return `${where} is at: 'unchecked'`;
    case 'unix':
      return innermost && !peer ? `${where} is vouched for only by its Unix socket peer, and these requests have no peer` : undefined;
    case 'ranges':
      if (at.multiTenant) return `${where} connects from ${at.label}, which every customer of that edge shares`;
      if (!at.anchors) return `${where}'s at ${at.label} is a range, and only single addresses, 'loopback' or 'unix' anchor`;
      return innermost && !peer ? `${where} is vouched for only by its peer at ${at.label}, and these requests have no peer` : undefined;
  }
}

/**
 * What vouches for hop 1 on requests with (`peer`) or without a peer, or where the proof stops. `on` is a hop whose
 * secret counts although it is off.
 */
export function proof(chain: CompiledChain, peer: boolean, on?: CompiledHop): Proof {
  const { hops } = chain;
  if (hops.length === 0) return peer ? { vouch: { by: 'socket' } } : { stop: { hop: undefined, why: 'chain [] reads the visitor from the peer, and these requests have none' } };
  if (chain.platform !== undefined) return { vouch: { by: 'platform', hop: chain.platform } };
  let inner: Proof | undefined;
  for (let j = hops.length - 1; j >= 0; j--) {
    const hop = hops[j]!;
    if (hop === on || activeSecret(hop) !== undefined) {
      inner = { vouch: { by: 'secret', hop } };
      continue;
    }
    const innermost = j === hops.length - 1;
    const stop = stopAt(hop, innermost, peer);
    if (stop !== undefined) inner = { stop: { hop, why: stop } };
    else if (innermost) inner = { vouch: { by: 'peer', hop } };
    // an anchoring `at` passes on whatever the hop inside it had
  }
  return inner!;
}

/** Whether every request of this shape fails 'no-peer' at step 1 of the walk, whose own warning then speaks. */
function failsNoPeer(chain: CompiledChain, shape: RequestShapeKey): boolean {
  if (shape !== 'no-peer') return false;
  const { hops, group } = chain;
  if (hops.length === 0) return true;
  if (group === undefined || hops.length < 2) return false;
  const outside = hops[hops.length - 2]!;
  return outside.coveredBy === undefined && outside.definition.readByRange !== true;
}

const SHAPES: Readonly<Record<RequestShapeKey, string>> = {
  'no-peer': 'requests without a peer (Fetch requests, as in Next.js route handlers, Server Actions and middleware)',
  peer: 'requests with a peer',
};

/** What a declared address means for rate limits, including a Unix peer with no address. */
function declaredPolicy(chain: CompiledChain, shape?: RequestShapeKey): string {
  if (declaredBuckets(chain) === 'address') {
    return "For declared answers, bucket() uses 'declared:<key>' per visitor address key. Callers who control the declared address can choose that key.";
  }
  if (shape === 'no-peer') return "Declared visitors here share the 'declared' bucket.";
  return "Declared visitors share a 'peer:<key>' bucket per peer key, or one 'declared' bucket without a peer key.";
}

/** Policy for a chain, or for one of the request shapes that can only give declared answers. */
export function bucketLines(chain: CompiledChain, shape?: RequestShapeKey): string[] {
  if (chain.hops.length === 0) return ["The checked visitor's address key, or 'unknown:<reason>'."];
  const lines = [declaredPolicy(chain, shape)];
  if (chain.hops.some((hop) => hop.definition.secret?.mode() === 'report-only')) {
    const failed = declaredBuckets(chain) === 'address'
      ? "'unverified:<key>'"
      : shape === 'no-peer' ? "'unverified'" : "'unverified:peer:<key>' or 'unverified' without a peer key";
    lines.push(`On a report-only failure, known answers use ${failed} instead.`);
  }
  return lines;
}

/** What the bare call and within() give where every answer is declared. `there` narrows it to some requests. */
export function declaredLine(chain: CompiledChain, there = ''): string {
  const ends = untilEnforced(chain);
  const every = `Every visitor address${there} is 'declared'`;
  return ends === undefined
    ? `${every}, so clientIp() returns undefined and within() returns false.`
    : `${every}. clientIp() returns it until ${ends} is true (untilEnforced), and within() returns false.`;
}

/** The never-checked warning for `chain`, or undefined where an anchor is possible on both shapes. */
export function neverChecked(chain: CompiledChain): ((shape: RequestShapeKey, warn: (event: WarningEvent) => void) => void) | undefined {
  const stops: Partial<Record<RequestShapeKey, Stop>> = {};
  for (const shape of ['peer', 'no-peer'] as const) {
    const found = proof(chain, shape === 'peer');
    if ('stop' in found && !failsNoPeer(chain, shape)) stops[shape] = found.stop;
  }
  if (stops.peer === undefined && stops['no-peer'] === undefined) return undefined;
  // without a peer, a chain the peer would vouch for has a second way out
  const peerWould = 'vouch' in proof(chain, true);
  return (shape, warn) => {
    const stop = stops[shape];
    if (stop === undefined) return;
    const off = chain.hops.find((hop) => hop.definition.secret?.mode() === 'off' && 'vouch' in proof(chain, shape === 'peer', hop));
    const secret =
      off === undefined ? `Give ${chain.hops[0]!.where} an origin secret` : `Set ${off.definition.secret!.variables!.value}, the origin secret of ${off.where}`;
    const fix = ` ${secret}${shape === 'no-peer' && peerWould ? ', or read the address where the runtime hands over the peer' : ''}.`;
    const hidden = off?.definition.secret!.variables!.hidden;
    warn({
      code: 'never-checked',
      key: shape,
      message: () =>
        `chain ${chain.label} can never answer 'checked' on ${SHAPES[shape]}: ${stop.why}. ${declaredLine(chain, ' there')} ${bucketLines(chain, shape).join(' ')}${fix}${hidden === undefined ? '' : ` ${hidden}.`}`,
    });
  };
}
