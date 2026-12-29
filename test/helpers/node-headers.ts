// What node:http makes of a request's header lines, for tests that build Node.js-shaped requests by hand.
// test/request-node.test.ts checks this against a real server.

/** The names whose duplicate lines Node.js discards, keeping the first (its `message.headers` docs). */
export const NODE_DISCARDS_DUPLICATES: readonly string[] = [
  'age',
  'authorization',
  'content-length',
  'content-type',
  'etag',
  'expires',
  'from',
  'host',
  'if-modified-since',
  'if-unmodified-since',
  'last-modified',
  'location',
  'max-forwards',
  'proxy-authorization',
  'referer',
  'retry-after',
  'server',
  'user-agent',
];

/**
 * `message.headers` for `lines` (name, value) in arrival order: names lower-cased; duplicates of the names above
 * dropped; `set-cookie` kept as an array; `cookie` joined with '; '; every other duplicate joined with ', '.
 */
export function nodeHeaders(lines: readonly (readonly [string, string])[]): Record<string, string | string[]> {
  const headers: Record<string, string | string[]> = Object.create(null);
  for (const [rawName, value] of lines) {
    const name = rawName.toLowerCase();
    const existing = headers[name];
    if (name === 'set-cookie') headers[name] = [...((existing as string[] | undefined) ?? []), value];
    else if (existing === undefined) headers[name] = value;
    else if (NODE_DISCARDS_DUPLICATES.includes(name)) continue;
    else headers[name] = `${existing as string}${name === 'cookie' ? '; ' : ', '}${value}`;
  }
  return headers;
}
