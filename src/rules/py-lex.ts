/**
 * One Python token. Comments and string contents never become name tokens, so text such as
 * `"subprocess.run"` in a docstring is not code. Code inside f-string and t-string replacement
 * fields (`f"{expr}"`) is code at runtime, so its tokens are emitted after the string token.
 */
export type PyToken =
  /** An identifier or keyword, NFKC-normalised the way Python normalises identifiers. */
  | { readonly kind: 'name'; readonly text: string; readonly offset: number }
  | { readonly kind: 'op'; readonly text: string; readonly offset: number }
  | { readonly kind: 'number'; readonly offset: number }
  /**
   * A string literal; `offset` is where its prefix starts. `value` has the escapes decoded and is
   * undefined when it is not a constant (an f-string with fields, or a `\N{…}` escape). `end` is
   * the offset of the closing quote, or -1 when the string is not closed.
   */
  | { readonly kind: 'string'; readonly offset: number; readonly end: number; readonly value: string | undefined }
  /** The end of a logical line (not emitted inside brackets or after a `\` continuation). */
  | { readonly kind: 'newline'; readonly offset: number };

interface CodeFrame {
  readonly kind: 'code';
  /** Open brackets in this frame. */
  depth: number;
  /** True for the code of an f-string replacement field. */
  readonly field: boolean;
}

interface StringFrame {
  readonly kind: 'string';
  readonly quote: string;
  readonly raw: boolean;
  readonly bytes: boolean;
  readonly fmt: boolean;
  readonly start: number;
  readonly bodyStart: number;
  /** Index of the placeholder token that becomes this string's token. */
  readonly token: number;
  hasField: boolean;
}

/** The format spec after `:` in a replacement field: text, with nested `{fields}`. */
interface SpecFrame {
  readonly kind: 'spec';
  readonly str: StringFrame;
  /** True once a nested field has closed; from then on `{{` is a literal brace, as in CPython. */
  afterField: boolean;
}

type Frame = CodeFrame | StringFrame | SpecFrame;

const IDENT = /[\p{XID_Start}_]\p{XID_Continue}*/uy;
const NUMBER = /(?:\d|\.\d)[\w.]*/y;
const PREFIXES = new Set(['r', 'u', 'f', 'b', 't', 'br', 'rb', 'fr', 'rf', 'tr', 'rt']);
const OPS3 = new Set(['**=', '//=', '>>=', '<<=', '...']);
const OPS2 = new Set(['==', '!=', '<=', '>=', ':=', '+=', '-=', '*=', '/=', '%=', '&=', '|=', '^=', '@=', '->', '**', '//', '<<', '>>']);
const PLACEHOLDER: PyToken = { kind: 'newline', offset: -1 };

/**
 * Splits Python source into tokens without running it: comments are dropped, strings (with any
 * `r`/`b`/`u`/`f`/`t` prefix, single or triple quoted) become one token, and f-string replacement
 * fields are tokenised as code with Python 3.12 rules (quotes may nest; a top-level `:` starts the
 * format spec). Works in one pass with an explicit stack, so time is linear and deep nesting
 * cannot overflow the call stack. Unclosed strings end at the line end (or file end when triple
 * quoted), as far as Python would have read them.
 */
export function lexPy(text: string): PyToken[] {
  return new PyLexer(text).run();
}

class PyLexer {
  readonly text: string;
  readonly tokens: PyToken[] = [];
  readonly stack: Frame[] = [{ kind: 'code', depth: 0, field: false }];
  i = 0;

  constructor(text: string) {
    this.text = text;
  }

  run(): PyToken[] {
    while (this.i < this.text.length) {
      const top = this.stack.at(-1);
      if (top === undefined) break;
      if (top.kind === 'code') this.code(top);
      else if (top.kind === 'string') this.string(top);
      else this.spec(top);
    }
    // Strings still open at the end of the file are unclosed.
    for (let top = this.stack.at(-1); top !== undefined && this.stack.length > 1; top = this.stack.at(-1)) {
      if (top.kind === 'string') this.finish(top, -1, this.text.length);
      else this.stack.pop();
    }
    return this.tokens;
  }

  /** Reads one code token, or skips blanks, a comment or a line continuation. */
  code(frame: CodeFrame): void {
    const { text, i } = this;
    const c = text[i] ?? '';
    if (c === ' ' || c === '\t' || c === '\f' || c === '\v') this.i++;
    else if (c === '\n' || c === '\r') this.lineBreak(frame);
    else if (c === '\\' && (text[i + 1] === '\n' || text[i + 1] === '\r')) this.i += text.startsWith('\r\n', i + 1) ? 3 : 2;
    else if (c === '#') this.i = lineEnd(text, i);
    else if (c === '"' || c === "'") this.openString('', i);
    else if (!this.word(i) && !this.number(i)) this.op(frame, c);
  }

  lineBreak(frame: CodeFrame): void {
    const last = this.tokens.at(-1);
    if (this.stack.length === 1 && frame.depth === 0 && last !== undefined && last.kind !== 'newline') {
      this.tokens.push({ kind: 'newline', offset: this.i });
    }
    this.i += this.text.startsWith('\r\n', this.i) ? 2 : 1;
  }

  /** A name, or a string prefix followed by its string. */
  word(i: number): boolean {
    IDENT.lastIndex = i;
    const m = IDENT.exec(this.text);
    if (m === null) return false;
    const word = m[0];
    const after = i + word.length;
    const next = this.text[after];
    if ((next === '"' || next === "'") && PREFIXES.has(word.toLowerCase())) {
      this.openString(word.toLowerCase(), i, after);
    } else {
      this.tokens.push({ kind: 'name', text: /^[\x00-\x7f]*$/.test(word) ? word : word.normalize('NFKC'), offset: i });
      this.i = after;
    }
    return true;
  }

  number(i: number): boolean {
    NUMBER.lastIndex = i;
    const m = NUMBER.exec(this.text);
    if (m === null) return false;
    this.tokens.push({ kind: 'number', offset: i });
    this.i = i + m[0].length;
    return true;
  }

  op(frame: CodeFrame, c: string): void {
    const { text, i } = this;
    if (frame.field && frame.depth === 0 && (c === '}' || c === ':')) {
      this.stack.pop();
      const str = this.enclosingString();
      if (c === ':' && str !== undefined) this.stack.push({ kind: 'spec', str, afterField: false });
      this.i++;
      return;
    }
    if (c === '(' || c === '[' || c === '{') frame.depth++;
    if (c === ')' || c === ']' || c === '}') frame.depth = Math.max(0, frame.depth - 1);
    const three = text.slice(i, i + 3);
    const two = text.slice(i, i + 2);
    const op = OPS3.has(three) ? three : OPS2.has(two) ? two : c;
    const code = text.codePointAt(i) ?? 0;
    // Other non-ASCII characters are not Python tokens; skip them whole.
    if (code < 0x80) this.tokens.push({ kind: 'op', text: op, offset: i });
    this.i += code > 0xffff ? 2 : op.length;
  }

  /** The string a replacement field belongs to, from the frame now on top. */
  enclosingString(): StringFrame | undefined {
    const top = this.stack.at(-1);
    return top?.kind === 'string' ? top : top?.kind === 'spec' ? top.str : undefined;
  }

  openString(prefix: string, start: number, quoteAt = start): void {
    const q = this.text[quoteAt] ?? '"';
    const quote = this.text.startsWith(q.repeat(3), quoteAt) ? q.repeat(3) : q;
    const fmt = prefix.includes('f') || prefix.includes('t');
    const bodyStart = quoteAt + quote.length;
    this.stack.push({ kind: 'string', quote, raw: prefix.includes('r'), bytes: prefix.includes('b'), fmt, start, bodyStart, token: this.tokens.length, hasField: false });
    this.tokens.push(PLACEHOLDER);
    this.i = bodyStart;
  }

  /** Reads string text up to the closing quote, a line end, or the `{` of a replacement field. */
  string(frame: StringFrame): void {
    const { text } = this;
    let k = this.i;
    while (k < text.length) {
      const c = text[k];
      if (c === '\\') {
        k = this.escapeEnd(frame, k);
      } else if (c === frame.quote[0] && text.startsWith(frame.quote, k)) {
        this.finish(frame, k, k);
        this.i = k + frame.quote.length;
        return;
      } else if ((c === '\n' || c === '\r') && frame.quote.length === 1) {
        this.finish(frame, -1, k);
        this.i = k;
        return;
      } else if (frame.fmt && c === '{' && text[k + 1] !== '{') {
        frame.hasField = true;
        this.stack.push({ kind: 'code', depth: 0, field: true });
        this.i = k + 1;
        return;
      } else {
        k += frame.fmt && (c === '{' || c === '}') && text[k + 1] === c ? 2 : 1;
      }
    }
    this.finish(frame, -1, text.length);
    this.i = text.length;
  }

  /**
   * Where the escape at `k` ends. A backslash keeps the next character from closing the string,
   * but in an f-string it does not hide a `{` (Python still opens the field), and a non-raw
   * f-string's `\N{name}` is an escape, not a field.
   */
  escapeEnd(frame: StringFrame, k: number): number {
    const { text } = this;
    const next = text[k + 1];
    if (frame.fmt && (next === '{' || next === '}')) return k + 1;
    if (frame.fmt && !frame.raw && next === 'N' && text[k + 2] === '{') {
      for (let e = k + 3; e < Math.min(text.length, k + 104); e++) {
        if (text[e] === '}') return e + 1;
        if (text[e] === '\n' || text[e] === '\r' || text[e] === frame.quote[0]) break;
      }
      return k + 2;
    }
    return k + (text.startsWith('\r\n', k + 1) ? 3 : 2);
  }

  /**
   * Reads a format spec up to a nested field, the end of its field, or the end of the string.
   * Escapes are skipped as in string text, so the quote in `f'{x:\'}'` does not close the string.
   */
  spec(frame: SpecFrame): void {
    const { text } = this;
    const str = frame.str;
    for (let k = this.i; k < text.length; k++) {
      const c = text[k];
      if (c === '\\') {
        k = this.escapeEnd(str, k) - 1;
        continue;
      }
      if (c === '{' && frame.afterField && text[k + 1] === '{') {
        k++;
        continue;
      }
      if (c === '{') {
        frame.afterField = true;
        this.stack.push({ kind: 'code', depth: 0, field: true });
        this.i = k + 1;
        return;
      }
      if (c === '}') {
        this.stack.pop();
        this.i = k + 1;
        return;
      }
      const closes = c === str.quote[0] && text.startsWith(str.quote, k);
      if (closes || ((c === '\n' || c === '\r') && str.quote.length === 1)) {
        this.stack.pop();
        this.finish(str, closes ? k : -1, k);
        this.i = closes ? k + str.quote.length : k;
        return;
      }
    }
    this.stack.pop();
    this.finish(str, -1, text.length);
    this.i = text.length;
  }

  /** Pops `frame` (the top of the stack) and writes its token. */
  finish(frame: StringFrame, close: number, bodyEnd: number): void {
    this.stack.pop();
    let value: string | undefined;
    if (!frame.hasField) {
      const body = this.text.slice(frame.bodyStart, bodyEnd);
      value = decodePy(frame.fmt ? body.replace(/\{\{/g, '{').replace(/\}\}/g, '}') : body, frame.raw, frame.bytes);
    }
    this.tokens[frame.token] = { kind: 'string', offset: frame.start, end: close, value };
  }
}

function lineEnd(text: string, from: number): number {
  for (let k = from; k < text.length; k++) if (text[k] === '\n' || text[k] === '\r') return k;
  return text.length;
}

const SIMPLE_ESCAPES: Readonly<Record<string, string>> = { '\\': '\\', "'": "'", '"': '"', a: '\x07', b: '\b', f: '\f', n: '\n', r: '\r', t: '\t', v: '\v' };
const ESCAPE = /\\(?:x([0-9a-fA-F]{2})|u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|([0-7]{1,3})|(N\{[^}\r\n]{0,100}\})|(\r\n|[\s\S]))/g;

/**
 * Decodes Python escapes in a string body, so `'subpro\x63ess'` reads as `subprocess`. Raw
 * strings are returned as written. Returns undefined for a `\N{name}` escape, which needs the
 * Unicode name table, so the caller treats the string as not constant.
 */
export function decodePy(body: string, raw = false, bytes = false): string | undefined {
  if (raw || !body.includes('\\')) return body;
  let named = false;
  const value = body.replace(ESCAPE, (m, x?: string, u?: string, wide?: string, octal?: string, name?: string, other?: string) => {
    if (bytes && (u !== undefined || wide !== undefined || name !== undefined)) return m;
    if (name !== undefined) named = true;
    const hex = x ?? u ?? wide;
    if (hex !== undefined || octal !== undefined) {
      const cp = hex !== undefined ? Number.parseInt(hex, 16) : Number.parseInt(octal ?? '0', 8);
      return cp <= 0x10ffff ? String.fromCodePoint(cp) : '';
    }
    if (other === undefined) return '';
    if (other === '\n' || other === '\r' || other === '\r\n') return '';
    return SIMPLE_ESCAPES[other] ?? m;
  });
  return named ? undefined : value;
}
