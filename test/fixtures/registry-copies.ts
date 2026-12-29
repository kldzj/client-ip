// Sets up the global scope as a case says, then loads the registry of both builds in dist/, the CommonJS one and the ES
// module one, and prints what each found and whether they share state, as JSON. Run by registry.test.ts, one process
// per case, as each changes the global scope. Arguments: the case, then the dist/ folder.
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

type RegistryModule = typeof import('../../src/internal/registry');

const KEY = Symbol.for('@kldzj/client-ip');
const [scenario, dist] = process.argv.slice(2) as [string, string];
const fixed = (value: unknown): PropertyDescriptor => ({ value, enumerable: false, writable: false, configurable: false });

function registry(values: Record<string, unknown>): object {
  const made = {};
  for (const [name, value] of Object.entries(values)) Object.defineProperty(made, name, fixed(value));
  return made;
}
const members = (): Record<string, unknown> => ({ simulated: new WeakSet(), warnings: new Map(), envRanges: new Set(), requestPeers: new WeakMap() });

const SETUPS: Record<string, () => void> = {
  // nothing there: the first copy makes the registry and the second finds it
  empty: () => {},
  // a registry another copy made first
  existing: () => Object.defineProperty(globalThis, KEY, fixed(registry(members()))),
  // a registry seen through a Proxy that passes everything on, which can't misreport fixed properties
  'proxy registry': () => Object.defineProperty(globalThis, KEY, fixed(new Proxy(registry(members()), {}))),
  // the global scope takes no new properties, as under SES lockdown
  frozen: () => Object.preventExtensions(globalThis),
  // what isn't a registry
  'a number': () => Object.defineProperty(globalThis, KEY, fixed(42)),
  'a writable key': () => Object.defineProperty(globalThis, KEY, { value: registry(members()), writable: true, configurable: false }),
  'a configurable key': () => Object.defineProperty(globalThis, KEY, { value: registry(members()), writable: false, configurable: true }),
  'a getter': () => Object.defineProperty(globalThis, KEY, { get: () => registry(members()), configurable: false }),
  'a member missing': () => {
    const { simulated, warnings } = members();
    Object.defineProperty(globalThis, KEY, fixed(registry({ simulated, warnings })));
  },
  'a member of the wrong type': () => Object.defineProperty(globalThis, KEY, fixed(registry({ ...members(), warnings: new WeakMap() }))),
  'a plain object as a member': () => Object.defineProperty(globalThis, KEY, fixed(registry({ ...members(), envRanges: {} }))),
  'a Proxy member': () => Object.defineProperty(globalThis, KEY, fixed(registry({ ...members(), simulated: new Proxy(new WeakSet(), {}) }))),
  'a writable member': () => {
    const loose = {};
    for (const [name, value] of Object.entries(members())) Object.defineProperty(loose, name, { value, writable: true, configurable: false });
    Object.defineProperty(globalThis, KEY, fixed(loose));
  },
  'a Proxy that throws': () =>
    Object.defineProperty(
      globalThis,
      KEY,
      fixed(
        new Proxy(registry(members()), {
          getOwnPropertyDescriptor() {
            throw new Error('trap');
          },
        }),
      ),
    ),
};

async function main(): Promise<void> {
  const setup = SETUPS[scenario];
  if (setup === undefined) throw new Error(`unknown case ${scenario}`);
  setup();
  const before = Object.getOwnPropertyDescriptor(globalThis, KEY);
  const cjs = require(join(dist, 'cjs', 'internal', 'registry.js')) as RegistryModule;
  const esm = (await import(pathToFileURL(join(dist, 'esm', 'internal', 'registry.js')).href)) as RegistryModule;

  // what one copy records, the other sees, if they share
  const request = {};
  cjs.markSimulated(request);
  esm.setWarningState('w', 'from esm');
  const ranges = [{ label: 'A' }, { label: 'B' }];
  cjs.addEnvRanges(ranges[0]!);
  esm.addEnvRanges(ranges[1]!);
  const read = {};
  esm.rememberPeer(read, { state: 'unix' });
  const after = Object.getOwnPropertyDescriptor(globalThis, KEY);
  const found = after && 'value' in after ? (after.value as object) : undefined;
  console.log(
    JSON.stringify({
      status: [cjs.registryStatus, esm.registryStatus],
      refusal: [cjs.registryRefusal('test()') ?? null, esm.registryRefusal('test()') ?? null],
      shared: {
        simulated: esm.isSimulated(request),
        warnings: cjs.warningState('w') ?? null,
        envRanges: [cjs.allEnvRanges().length, esm.allEnvRanges().length],
        requestPeers: cjs.firstPeer(read) !== undefined,
      },
      // the key, untouched unless the first copy made the registry there
      keyUntouched: before === undefined || (after?.value === before.value && after?.get === before.get),
      key: after === undefined ? null : { writable: after.writable ?? null, configurable: after.configurable, enumerable: after.enumerable },
      members:
        found !== undefined && typeof found === 'object' && found !== null && scenario !== 'a Proxy that throws'
          ? Reflect.ownKeys(found).map((name) => {
              const d = Object.getOwnPropertyDescriptor(found, name)!;
              return [String(name), d.writable, d.configurable, d.enumerable];
            })
          : null,
      extensible: found !== undefined && typeof found === 'object' && found !== null && scenario !== 'a Proxy that throws' ? Object.isExtensible(found) : null,
    }),
  );
}

main().catch((error: unknown) => {
  console.error(error);
  process.exit(1);
});
