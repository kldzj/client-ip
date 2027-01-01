// The only module in src/ that touches `process` (test/source-rules.test.ts checks this). The library runs on Node.js,
// Bun, Deno, Cloudflare Workers and the Edge runtime, and not all of them have a `process`.

interface ProcessLike {
  readonly env?: Readonly<Record<string, unknown>> | null;
}

interface Globals {
  readonly navigator?: { readonly userAgent?: unknown };
  readonly Cloudflare?: { readonly compatibilityFlags?: unknown };
  readonly WebSocketPair?: unknown;
  readonly Deno?: { readonly permissions?: { querySync?(descriptor: { name: 'env'; variable: string }): { readonly state: string } } };
}

/** Whether this is a Cloudflare Worker. `navigator` is missing with no_global_navigator and before 2022-03-21. */
export function onWorkers(): boolean {
  try {
    const { navigator, Cloudflare, WebSocketPair } = globalThis as Globals;
    return navigator?.userAgent === 'Cloudflare-Workers' || typeof Cloudflare?.compatibilityFlags === 'object' || typeof WebSocketPair === 'function';
  } catch {
    return false;
  }
}

/** Whether Deno hides the variable: with --ignore-env, reading it gives undefined instead of throwing. */
function denoHides(variable: string): boolean {
  try {
    return (globalThis as Globals).Deno?.permissions?.querySync?.({ name: 'env', variable }).state === 'denied';
  } catch {
    return false;
  }
}

/**
 * The environment variable `name`, read when called, with an undefined `value` when it is unset. undefined where it
 * can't be read: where there is no `process.env`, where Deno has no permission for it, and where the value isn't a
 * string. On Workers an undefined `value` can also mean that `process.env` lacks the bindings, as with nodejs_compat
 * before compatibility date 2025-04-01. Never throws.
 */
export function lookupEnv(name: string): { readonly value: string | undefined } | undefined {
  try {
    const env = (globalThis as { readonly process?: ProcessLike }).process?.env;
    if (typeof env !== 'object' || env === null) return undefined;
    const value = env[name];
    if (value === undefined) return denoHides(name) ? undefined : { value };
    return typeof value === 'string' ? { value } : undefined;
  } catch {
    return undefined;
  }
}

/** The environment variable `name`, read when called, or undefined where it is unset or can't be read. Never throws. */
export function readEnv(name: string): string | undefined {
  return lookupEnv(name)?.value;
}
