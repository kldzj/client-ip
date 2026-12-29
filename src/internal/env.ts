// The only module in src/ that touches `process` (test/source-rules.test.ts checks this). The library runs on Node.js,
// Bun, Deno, Cloudflare Workers and the Edge runtime, and not all of them have a `process`.

interface ProcessLike {
  readonly env?: Readonly<Record<string, unknown>>;
}

/**
 * The environment variable `name`, read when called, or undefined where it can't be read: where there is no `process`
 * (Workers without nodejs_compat), where reading throws (Deno without `--allow-env`), and where the value isn't a
 * string. Never throws.
 */
export function readEnv(name: string): string | undefined {
  try {
    const value = (globalThis as { readonly process?: ProcessLike }).process?.env?.[name];
    return typeof value === 'string' ? value : undefined;
  } catch {
    return undefined;
  }
}
