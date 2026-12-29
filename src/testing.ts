// The @kldzj/client-ip/testing entry, for tests and never for app code. simulate() records the Requests it makes in the
// shared registry, so that a check in the main entry, ES module or CommonJS, can recognise them.
export { simulate } from './simulate.js';
export type { SimulateOptions, Simulated } from './simulate.js';
