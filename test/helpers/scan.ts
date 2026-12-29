// A small TypeScript tokenizer for test/source-rules.test.ts: enough to tell code from comments, strings and template
// text, and a regex literal from a division. It reads src/, which is plain TypeScript without JSX.

export interface Token {
  kind: 'identifier' | 'string' | 'template' | 'regex' | 'number' | 'punctuator';
  /** An identifier's name, a string's or template part's text without quotes and unescaped, or the source text. */
  value: string;
  line: number;
}

// after these, a `/` starts a regex literal; after any other identifier, it divides
const KEYWORDS_BEFORE_EXPRESSION = new Set(['return', 'typeof', 'instanceof', 'in', 'of', 'new', 'delete', 'void', 'throw', 'case', 'do', 'else', 'yield', 'await']);

const isIdentifierStart = (char: string): boolean =>
  (char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || char === '_' || char === '$' || char === '\\' || char > '\u007f';
const isIdentifierPart = (char: string): boolean => isIdentifierStart(char) || (char >= '0' && char <= '9');
const isDigit = (char: string | undefined): boolean => char !== undefined && char >= '0' && char <= '9';

/** Whether a `/` after `previous` begins a regex literal rather than dividing. */
function regexAllowed(previous: Token | undefined): boolean {
  if (previous === undefined) return true;
  if (previous.kind === 'identifier') return KEYWORDS_BEFORE_EXPRESSION.has(previous.value);
  if (previous.kind === 'punctuator') return ![')', ']', '}', '++', '--'].includes(previous.value);
  // after a number, string, template or regex
  return false;
}

const ESCAPES: Record<string, string> = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v', 0: '\0' };

export function tokenize(source: string): Token[] {
  const tokens: Token[] = [];
  let i = 0;
  let line = 1;
  // brace depths at which an open template literal resumes after its `${ … }`
  const templates: number[] = [];
  let depth = 0;
  const push = (kind: Token['kind'], value: string, at: number): void => {
    tokens.push({ kind, value, line: at });
  };

  /** Reads template text from i (after ` or }) up to and including its closing ` or `${`. */
  function templateText(): void {
    const start = line;
    let text = '';
    while (i < source.length) {
      const char = source[i]!;
      if (char === '\\') {
        text += ESCAPES[source[i + 1]!] ?? source[i + 1] ?? '';
        if (source[i + 1] === '\n') line++;
        i += 2;
      } else if (char === '`') {
        i++;
        push('template', text, start);
        return;
      } else if (char === '$' && source[i + 1] === '{') {
        i += 2;
        push('template', text, start);
        // an expression starts here, so a `/` next is a regex literal
        push('punctuator', '${', line);
        depth++;
        templates.push(depth);
        return;
      } else {
        if (char === '\n') line++;
        text += char;
        i++;
      }
    }
    throw new Error(`unterminated template literal from line ${start}`);
  }

  while (i < source.length) {
    const char = source[i]!;
    const next = source[i + 1];
    if (char === '\n') {
      line++;
      i++;
    } else if (char === ' ' || char === '\t' || char === '\r' || char === '\f' || char === '\v' || char === '﻿' || char === ' ') {
      i++;
    } else if (char === '/' && next === '/') {
      while (i < source.length && source[i] !== '\n') i++;
    } else if (char === '/' && next === '*') {
      const end = source.indexOf('*/', i + 2);
      if (end < 0) throw new Error(`unterminated comment on line ${line}`);
      for (let k = i; k < end; k++) if (source[k] === '\n') line++;
      i = end + 2;
    } else if (char === '"' || char === "'") {
      const start = line;
      let text = '';
      i++;
      while (source[i] !== char) {
        if (i >= source.length || source[i] === '\n') throw new Error(`unterminated string on line ${start}`);
        if (source[i] === '\\') {
          text += ESCAPES[source[i + 1]!] ?? source[i + 1] ?? '';
          if (source[i + 1] === '\n') line++;
          i += 2;
        } else {
          text += source[i];
          i++;
        }
      }
      i++;
      push('string', text, start);
    } else if (char === '`') {
      i++;
      templateText();
    } else if (char === '/' && regexAllowed(tokens.at(-1))) {
      const start = i;
      let inClass = false;
      i++;
      for (;;) {
        const c = source[i];
        if (c === undefined || c === '\n') throw new Error(`unterminated regex literal on line ${line}`);
        if (c === '\\') i += 2;
        else {
          if (c === '[') inClass = true;
          else if (c === ']') inClass = false;
          else if (c === '/' && !inClass) break;
          i++;
        }
      }
      i++;
      while (i < source.length && isIdentifierPart(source[i]!)) i++;
      push('regex', source.slice(start, i), line);
    } else if (isIdentifierStart(char)) {
      const start = i;
      while (i < source.length && isIdentifierPart(source[i]!)) i++;
      push('identifier', source.slice(start, i), line);
    } else if (isDigit(char) || (char === '.' && isDigit(next))) {
      const start = i;
      while (i < source.length) {
        const c = source[i]!;
        if (isIdentifierPart(c) || c === '.') i++;
        else if ((c === '+' || c === '-') && (source[i - 1] === 'e' || source[i - 1] === 'E') && !source.slice(start, i).startsWith('0x')) i++;
        else break;
      }
      push('number', source.slice(start, i), line);
    } else if (char === '{') {
      depth++;
      i++;
      push('punctuator', '{', line);
    } else if (char === '}') {
      if (templates.at(-1) === depth) {
        templates.pop();
        depth--;
        i++;
        templateText();
      } else {
        depth--;
        i++;
        push('punctuator', '}', line);
      }
    } else if ((char === '+' || char === '-') && next === char) {
      i += 2;
      push('punctuator', char + char, line);
    } else {
      i++;
      push('punctuator', char, line);
    }
  }
  if (templates.length > 0) throw new Error('unterminated template literal');
  return tokens;
}
