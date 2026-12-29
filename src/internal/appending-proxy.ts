// What 'traefik' and 'caddy' share: a reverse proxy that writes its peer into x-forwarded-for, appending to a trusted
// peer's list and replacing an untrusted peer's, so the hop's record is the one entry it appended. Each product
// supplies its words (what it calls its trusted list, what removes its entry) and anything only it does.
//
// The record is read generically (`writes: 'x-forwarded-for'`, one entry from the shared cursor); the read hook only adds
// the product's hint to a missing entry, and a trace note when the list ends at this hop's entry although the hop in
// front writes x-forwarded-for too: the product replaced the list, because its trusted list doesn't cover that hop.

import { compileAt, defineHop, failure, type HopDefinition, type HopName, type HopSpec, type NotRead, type ReadContext, type Reading, type ReadResult, type SecretCheck, shownOption, unknownKeys } from '../hop.js';
import { originSecretCheck } from '../secret.js';

const OPTIONS = ['at', 'originSecret'];

export interface Product {
  readonly named: HopName & ('traefik' | 'caddy');
  /** 'traefik()', for messages about its options. */
  readonly called: string;
  /** Its trusted list, as its config names it: 'forwardedHeaders.trustedIPs'. */
  readonly trusted: string;
  /** The hint for a request without the hop's entry. `where` is 'hop 2 (traefik)'. */
  readonly missing: (where: string) => string;
  /** The config line that sets a secret header, for describe(): `header` is lower-cased. */
  readonly secretLine: (header: string) => string;
  /** describe()'s lines for the hop, beyond what its fields say. */
  readonly notes: readonly string[];
  readonly notRead?: readonly NotRead[];
  /** A check of its reading only the product needs, given the hop in front; undefined keeps the reading. */
  readonly check?: (context: ReadContext, reading: Reading) => ReadResult | undefined;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** The hop for `product` with the options its function was given: { at, originSecret }, both optional. */
export function appendingProxy(product: Product, options: unknown): HopSpec {
  const issues: string[] = [];
  let at: HopDefinition['at'] = { kind: 'none' };
  let secret: SecretCheck | undefined;
  if (options !== undefined && !isObject(options)) {
    issues.push(`${product.called} takes { at, originSecret }, or nothing, not ${shownOption(options)}.`);
  } else if (options !== undefined) {
    issues.push(...unknownKeys(options, OPTIONS, product.called));
    const compiled = compileAt(options.at);
    if ('problems' in compiled) issues.push(...compiled.problems);
    else at = compiled.at;
    if (options.originSecret !== undefined) {
      const check = originSecretCheck(options.originSecret, product.called);
      if ('problems' in check) issues.push(...check.problems);
      else secret = check.check;
    }
  }

  const notes = secret === undefined ? product.notes : [...product.notes, product.secretLine(secret.header)];
  const definition: HopDefinition = {
    name: product.named,
    named: product.named,
    kind: 'hop',
    writes: Object.freeze({ list: 'x-forwarded-for' }),
    at,
    ...(secret === undefined ? {} : { secret }),
    ...(product.notRead === undefined ? {} : { notRead: product.notRead }),
    ...(issues.length === 0 ? {} : { issues: Object.freeze(issues) }),
    notes: Object.freeze(notes),
    read: (context) => read(product, context),
  };
  return defineHop(Object.freeze(definition));
}

function read(product: Product, context: ReadContext): ReadResult {
  const reading = context.readWrites();
  if (!reading.ok) return reading.reason === 'missing' ? failure('missing', reading.message, product.missing(context.hop.where)) : reading;
  const outer = context.chain.hops[context.hop.index - 2];
  if (outer !== undefined && context.tracing && outer.definition.writes?.list === 'x-forwarded-for' && context.cursor('x-forwarded-for').remaining() === 0) {
    const name = product.named === 'traefik' ? 'Traefik' : 'Caddy';
    context.note(
      `x-forwarded-for has no entry left of this one for ${outer.where}: ${name} replaces the list from a peer outside ${product.trusted}. Does it cover ${outer.where}'s addresses?`,
    );
  }
  return product.check?.(context, reading) ?? reading;
}
