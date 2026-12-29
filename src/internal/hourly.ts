// "Warn at the first occurrence, then at most once an hour with a count", without timers: Workers and serverless
// functions freeze between requests, so a line goes out with the first occurrence after the hour, never from a timer.
// The state lives in the shared registry, so every copy of the library counts one key together.

import { setWarningState, warningState } from './registry.js';

const HOUR = 60 * 60 * 1000;

/** What one key remembers: when its last line went out, and how many occurrences were counted since. */
interface State {
  since: number;
  count: number;
}

function isState(value: unknown): value is State {
  return typeof value === 'object' && value !== null && typeof (value as State).since === 'number' && typeof (value as State).count === 'number';
}

/**
 * Counts an occurrence under `key`. Returns how many occurrences the line that should go out now reports, the current
 * one included (1 the first time), or undefined when the line for this hour has gone out already.
 */
export function hourly(key: string, now: number = Date.now()): number | undefined {
  const found = warningState(key);
  if (!isState(found)) {
    setWarningState(key, { since: now, count: 0 });
    return 1;
  }
  // a clock that went back starts the hour again, rather than holding the next line for longer
  if (now < found.since) found.since = now;
  if (now - found.since < HOUR) {
    found.count++;
    return undefined;
  }
  const count = found.count + 1;
  found.since = now;
  found.count = 0;
  return count;
}
