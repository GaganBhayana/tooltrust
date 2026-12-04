/** A quoted string or a template literal without `${}` expressions. */
export interface JsLiteral {
  /** The value with simple escapes (`\x41`, `A`, `\u{41}`, `\n`) decoded. */
  readonly value: string;
  /** Offset of the closing delimiter, or -1 when the literal is not closed on its line. */
  readonly end: number;
}

/** Source text with comments and literal contents blanked out. */
export interface MaskedJs {
  /**
   * Same length as the input. Comment, string, template-text and regex-literal characters
   * are spaces; line breaks, quotes, backticks and the `${` `}` of template expressions are
   * kept, so offsets and line numbers match the original.
   */
  readonly code: string;
  /** Literals by the offset of their opening quote or backtick. */
  readonly literals: ReadonlyMap<number, JsLiteral>;
}

/** Words after which a `/` starts a regex literal rather than a division. */
const REGEX_KEYWORDS = new Set(['return', 'typeof', 'case', 'do', 'else', 'in', 'of', 'new', 'delete', 'void', 'throw', 'instanceof', 'yield', 'await']);

/**
 * Blanks out comments, string contents, template text and regex literals in JavaScript or
 * TypeScript source, without parsing or running it. Code inside `${}` stays visible. The
 * regex-or-division choice uses the previous token, which is right for ordinary code; a
 * wrong guess only affects the rest of that line.
 */
export function maskJs(text: string): MaskedJs {
  const out = text.split('');
  const literals = new Map<number, JsLiteral>();
  const templates: number[] = [];
  let depth = 0;
  let lastCode = -1;
  const blank = (from: number, to: number): void => {
    for (let k = from; k < to; k++) if (out[k] !== '\n' && out[k] !== '\r') out[k] = ' ';
  };
  // Scans template text from `start`; returns the index after the closing backtick or `${`.
  const template = (open: number, start: number): number => {
    let k = start;
    while (k < text.length && text[k] !== '`' && !(text[k] === '$' && text[k + 1] === '{')) k += text[k] === '\\' ? 2 : 1;
    k = Math.min(k, text.length);
    blank(start, k);
    if (text[k] === '`') {
      if (open >= 0) literals.set(open, { value: decode(text.slice(start, k)), end: k });
      lastCode = k;
      return k + 1;
    }
    if (k < text.length) {
      templates.push(depth++);
      lastCode = k + 1;
      return k + 2;
    }
    return k;
  };
  let i = text.startsWith('#!') ? lineEnd(text, 0) : 0;
  blank(0, i);
  while (i < text.length) {
    const c = text[i];
    if (c === '/' && text[i + 1] === '/') {
      const end = lineEnd(text, i);
      blank(i, end);
      i = end;
    } else if (c === '/' && text[i + 1] === '*') {
      const close = text.indexOf('*/', i + 2);
      const end = close < 0 ? text.length : close + 2;
      blank(i, end);
      i = end;
    } else if (c === '"' || c === "'") {
      let k = i + 1;
      while (k < text.length && text[k] !== c && text[k] !== '\n' && text[k] !== '\r') {
        // A backslash before CRLF continues the string onto the next line.
        k += text[k] !== '\\' ? 1 : text.startsWith('\r\n', k + 1) ? 3 : 2;
      }
      const closed = text[k] === c;
      literals.set(i, { value: decode(text.slice(i + 1, Math.min(k, text.length))), end: closed ? k : -1 });
      blank(i + 1, Math.min(k, text.length));
      lastCode = closed ? k : i;
      i = closed ? k + 1 : k;
    } else if (c === '`') {
      i = template(i, i + 1);
    } else if (c === '/' && regexAllowed(text, lastCode)) {
      const end = regexEnd(text, i);
      if (end < 0) {
        lastCode = i++;
      } else {
        blank(i + 1, end);
        lastCode = end;
        i = end + 1;
      }
    } else {
      if (c === '{') depth++;
      if (c === '}') {
        depth--;
        if (templates.length > 0 && templates.at(-1) === depth) {
          templates.pop();
          i = template(-1, i + 1);
          continue;
        }
      }
      if (c !== undefined && !/\s/.test(c)) lastCode = i;
      i++;
    }
  }
  return { code: out.join(''), literals };
}

function lineEnd(text: string, from: number): number {
  for (let k = from; k < text.length; k++) if (text[k] === '\n' || text[k] === '\r') return k;
  return text.length;
}

function regexAllowed(text: string, last: number): boolean {
  if (last < 0) return true;
  const c = text[last] ?? '';
  if (/[\w$]/.test(c)) {
    let start = last;
    while (start > 0 && /[\w$]/.test(text[start - 1] ?? '')) start--;
    return REGEX_KEYWORDS.has(text.slice(start, last + 1));
  }
  return !/[)\]}'"`]/.test(c);
}

/** Index of the closing `/` of a regex literal starting at `start`, or -1 if the line ends first. */
function regexEnd(text: string, start: number): number {
  let inClass = false;
  for (let k = start + 1; k < text.length; k++) {
    const c = text[k];
    if (c === '\n' || c === '\r') return -1;
    if (c === '\\') k++;
    else if (c === '[') inClass = true;
    else if (c === ']') inClass = false;
    else if (c === '/' && !inClass) return k;
  }
  return -1;
}

/** Decodes the escapes that can spell a module name, such as `'child\x5fprocess'`. */
function decode(raw: string): string {
  return raw.replace(/\\(?:x([0-9a-fA-F]{2})|u\{([0-9a-fA-F]{1,6})\}|u([0-9a-fA-F]{4})|(\r\n|[\s\S]))/g, (_m, x?: string, braced?: string, u?: string, other?: string) => {
    const hex = x ?? braced ?? u;
    if (hex !== undefined) {
      const cp = Number.parseInt(hex, 16);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    }
    const simple: Record<string, string> = { n: '\n', r: '\r', t: '\t', b: '\b', f: '\f', v: '\v', '0': '\0' };
    return other === undefined || other === '\n' || other === '\r' || other === '\r\n' ? '' : (simple[other] ?? other);
  });
}
