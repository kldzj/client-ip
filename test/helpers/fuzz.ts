// Seeded randomness for fuzz tests, so that a failure can be replayed. Every fuzz test names its seed in its failure
// messages; rerun with FUZZ_SEED=<seed> (decimal, or hex as 0x…) to get the same inputs.

/** The run's seed: FUZZ_SEED when set, a fixed default otherwise, so that CI runs are repeatable. */
export const SEED = seedFrom(process.env.FUZZ_SEED);

export function seedFrom(text: string | undefined): number {
  if (text === undefined || text.trim() === '') return 0x5eed1234;
  const seed = Number(text);
  if (!Number.isSafeInteger(seed)) throw new Error(`FUZZ_SEED must be a whole number, not ${JSON.stringify(text)}`);
  return seed >>> 0;
}

/** mulberry32: a fast 32-bit generator. Each call of the returned function gives the next number in [0, 1). */
export function rng(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Helpers over one generator: whole numbers, picks and strings. */
export function random(seed: number) {
  const next = rng(seed);
  const int = (n: number): number => Math.floor(next() * n);
  return {
    next,
    /** A whole number in [0, n). */
    int,
    /** One of `items`. */
    pick: <T>(items: readonly T[]): T => items[int(items.length)]!,
    /** `length` characters, each one of `alphabet`. */
    string: (length: number, alphabet: string): string => {
      let out = '';
      for (let i = 0; i < length; i++) out += alphabet[int(alphabet.length)];
      return out;
    },
  };
}
