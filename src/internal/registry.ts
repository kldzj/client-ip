// The state that every copy of the library in one global scope shares. An app can load the library more than once: the
// ES module entry and the CommonJS testing entry side by side, two versions in node_modules, or Next.js's separate
// server bundles. Each copy finds the one registry at globalThis[Symbol.for('@kldzj/client-ip')], or makes it.
//
// Edge middleware runs in a global scope of its own, so it has a registry of its own.

/**
 * Each member keeps its meaning in every version. A later version may add members, which is why the registry is not
 * frozen, and a copy adds the members it knows to a registry an earlier version made (see MEMBERS).
 */
interface Registry {
  /** The Requests the testing entry's simulate() made, so that only those skip the platform checks. */
  readonly simulated: WeakSet<object>;
  /** What the warnings remember between calls, by key: when each was last given, and what was counted since. */
  readonly warnings: Map<string, unknown>;
  /** Every rangesFromEnv() made in this global scope, for describe() to check. */
  readonly envRanges: Set<object>;
  /** The peer each Node.js request's own socket gave when the request was first read; later reads give it again. */
  readonly requestPeers: WeakMap<object, object>;
}

/**
 * How this copy holds the registry: `shared` with every copy in the global scope; `alone` where the global scope takes
 * no new properties (as under SES lockdown), so each copy keeps its own; `refused` when the key holds something other
 * than a registry, which this copy then leaves alone and keeps its own.
 */
export type RegistryStatus = 'shared' | 'alone' | 'refused';

// as the copy loads, so that code that replaces them later doesn't answer for the registry
const { apply, defineProperty, getOwnPropertyDescriptor } = Reflect;
const call =
  <T>(method: (...args: any[]) => T) =>
  (self: object, ...args: unknown[]): T =>
    apply(method, self, args);
const weakSetHas = call(WeakSet.prototype.has);
const weakSetAdd = call(WeakSet.prototype.add);
const weakMapHas = call(WeakMap.prototype.has);
const weakMapGet = call(WeakMap.prototype.get);
const weakMapSet = call(WeakMap.prototype.set);
const mapHas = call(Map.prototype.has);
const mapGet = call(Map.prototype.get);
const mapSet = call(Map.prototype.set);
const mapDelete = call(Map.prototype.delete);
const setHas = call(Set.prototype.has);
const setAdd = call(Set.prototype.add);
const setValues = call(Set.prototype.values) as (self: object) => IterableIterator<object>;
const arrayFrom = Array.from;

const PROBE = {};

/**
 * Whether `value` is a real collection of the type `method` belongs to: the method's brand check throws for anything
 * else, a Proxy included, whose traps could answer differently each time.
 */
function branded(method: (self: object, ...args: unknown[]) => unknown, value: unknown): boolean {
  if (typeof value !== 'object' || value === null) return false;
  try {
    method(value, PROBE);
    return true;
  } catch {
    return false;
  }
}

const KEY = Symbol.for('@kldzj/client-ip');

// Members in the first release are original. A member added later is marked `added: true`, and a copy adds it to a
// registry an older version made.
const MEMBERS: { [name in keyof Registry]: { is: (value: unknown) => boolean; make: () => Registry[name]; added: boolean } } = {
  simulated: { is: (value) => branded(weakSetHas, value), make: () => new WeakSet(), added: false },
  warnings: { is: (value) => branded(mapHas, value), make: () => new Map(), added: false },
  envRanges: { is: (value) => branded(setHas, value), make: () => new Set(), added: false },
  requestPeers: { is: (value) => branded(weakMapHas, value), make: () => new WeakMap(), added: false },
};
const NAMES = Object.keys(MEMBERS) as (keyof Registry)[];
const fixed = (value: unknown): PropertyDescriptor => ({ value, enumerable: false, writable: false, configurable: false });

function create(): Registry {
  const made = {};
  for (const name of NAMES) defineProperty(made, name, fixed(MEMBERS[name].make()));
  return made as Registry;
}

/**
 * What a property holds for good: the value of a data property that is neither writable nor configurable. Undefined
 * for anything else, a getter included, which could answer differently each time. A Proxy can't misreport such a
 * property, as the language holds its traps to the target's.
 */
function kept(target: object, key: PropertyKey): { value: unknown } | undefined {
  const descriptor = getOwnPropertyDescriptor(target, key);
  if (descriptor === undefined || !('value' in descriptor) || descriptor.writable !== false || descriptor.configurable !== false) return undefined;
  return { value: descriptor.value };
}

function find(): { registry: Registry; status: RegistryStatus } {
  try {
    if (getOwnPropertyDescriptor(globalThis, KEY) === undefined) {
      const made = create();
      // false where the global scope takes no new properties
      return { registry: made, status: defineProperty(globalThis, KEY, fixed(made)) ? 'shared' : 'alone' };
    }
    const found = kept(globalThis, KEY)?.value;
    if (typeof found !== 'object' || found === null) return { registry: create(), status: 'refused' };
    const members: Partial<Record<keyof Registry, unknown>> = {};
    for (const name of NAMES) {
      const { is, make, added } = MEMBERS[name];
      if (added && getOwnPropertyDescriptor(found, name) === undefined) defineProperty(found, name, fixed(make()));
      const member = kept(found, name);
      if (member === undefined || !is(member.value)) return { registry: create(), status: 'refused' };
      members[name] = member.value;
    }
    return { registry: members as Registry, status: 'shared' };
  } catch {
    // a Proxy whose traps throw
    return { registry: create(), status: 'refused' };
  }
}

const found = find();
// read once, so nothing that changes the global scope later reaches them
const { simulated, warnings, envRanges, requestPeers } = found.registry;

/** How this copy holds its registry; see RegistryStatus. */
export const registryStatus: RegistryStatus = found.status;

/**
 * Why `called` (such as `createClientIp()`) can't rely on other copies of the library: something other than a
 * registry is at the key. Undefined when the registry is shared, or alone, where there is nothing to share it with.
 */
export function registryRefusal(called: string): string | undefined {
  if (registryStatus !== 'refused') return undefined;
  return `${called} found something other than its registry at globalThis[Symbol.for('@kldzj/client-ip')], so it can't share warnings, environment ranges, simulated requests and request peers with other copies of the library. Leave that key to the library`;
}

/** Whether simulate() made `request`, in any copy. */
export function isSimulated(request: object): boolean {
  return weakSetHas(simulated, request) as boolean;
}

export function markSimulated(request: object): void {
  weakSetAdd(simulated, request);
}

/** What a warning remembered under `key`, in any copy; undefined if nothing was. */
export function warningState(key: string): unknown {
  return mapGet(warnings, key);
}

export function setWarningState(key: string, state: unknown): void {
  mapSet(warnings, key, state);
}

export function deleteWarningState(key: string): void {
  mapDelete(warnings, key);
}

/** Records a rangesFromEnv() result, made by any copy, for describe(). */
export function addEnvRanges(ranges: object): void {
  setAdd(envRanges, ranges);
}

/** Every rangesFromEnv() result recorded in this global scope, oldest first. */
export function allEnvRanges(): object[] {
  return arrayFrom(setValues(envRanges));
}

/** The peer any copy first read for `request` from its own socket; undefined if none did. */
export function firstPeer(request: object): unknown {
  return weakMapGet(requestPeers, request);
}

export function rememberPeer(request: object, peer: object): void {
  weakMapSet(requestPeers, request, peer);
}
