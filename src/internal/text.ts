// How values a request sent appear in explain(), in warnings and in errors: on one line, cut, and quoted, so that no
// value can forge a line of its own or flood a log.

/** The most characters of a value that are shown. */
export const SHOWN_LENGTH = 64;

/** `\u001b` for ESC: 4 lowercase hex digits, as JSON.stringify writes them. */
function escapeCode(code: number): string {
  return `\\u${code.toString(16).padStart(4, '0')}`;
}

/**
 * A value as a message shows it: in single quotes, cut at 64 characters (with … after a cut), and every character
 * outside visible ASCII escaped, the quote and the backslash included. `cut` says the value was cut before it got here,
 * as the list readers cut a record at 64 characters.
 */
export function quote(value: string, cut = false): string {
  const text = typeof value === 'string' ? value : String(value);
  cut ||= text.length > SHOWN_LENGTH;
  const end = cut ? SHOWN_LENGTH : text.length;
  let out = '';
  for (let i = 0; i < end; i++) {
    const c = text.charCodeAt(i);
    out += c < 0x20 || c > 0x7e || c === 0x27 || c === 0x5c ? escapeCode(c) : text[i];
  }
  return `'${out}${cut ? '…' : ''}'`;
}
