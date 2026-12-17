/** How the frontmatter block of a SKILL.md was found. */
export type FrontmatterStatus = 'ok' | 'missing' | 'unterminated';

/** One top-level `key: value` entry of SKILL.md frontmatter. */
export interface FrontmatterField {
  readonly key: string;
  /** Offset of the key's line in the text. */
  readonly offset: number;
  /**
   * The value as YAML reads it, for plain, quoted and block scalars: escapes decoded, quotes
   * removed and line breaks folded. A nested mapping or list is kept as its lines, trimmed.
   */
  readonly value: string;
  /** Offset in the text of each UTF-16 unit of `value`; an escape, or a folded line break, maps to where it starts. */
  readonly sourceOffsets: readonly number[];
  /** True when the value is a double-quoted scalar that uses backslash escapes. */
  readonly escaped: boolean;
}

/** The frontmatter of a SKILL.md and where its body starts. */
export interface Frontmatter {
  readonly status: FrontmatterStatus;
  /** Offset of the opening `---` line, or of the start of the text (after a byte-order mark) when there is none. */
  readonly offset: number;
  /** Top-level fields in order, repeated keys included. Empty unless `status` is `ok`. */
  readonly fields: readonly FrontmatterField[];
  /** Where the body starts: after the closing `---` line, or at `offset` when the frontmatter is missing or never closed. */
  readonly bodyOffset: number;
}

interface Line {
  readonly start: number;
  /** End of the line's text, before its line break. */
  readonly end: number;
  /** Start of the next line. */
  readonly next: number;
}

const SPACE = 0x20;
const TAB = 0x09;

/**
 * Splits SKILL.md frontmatter from the body and reads its top-level fields. The text must start
 * (after an optional byte-order mark) with a `---` line and the frontmatter ends at the next
 * `---` line; trailing spaces and tabs are allowed on both. Lines end at `\n`, `\r\n` or `\r`.
 *
 * Fields are read with a small YAML subset, enough for skill metadata: plain, single- and
 * double-quoted scalars (all YAML escapes), `|` and `>` block scalars, and nested values kept as
 * text. It never throws and runs in linear time; lines it cannot read are skipped.
 */
export function parseFrontmatter(text: string): Frontmatter {
  const start = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  const first = lineAt(text, start);
  if (!isDelimiter(text, first)) return { status: 'missing', offset: start, fields: [], bodyOffset: start };
  const lines: Line[] = [];
  for (let pos = first.next; pos < text.length; ) {
    const line = lineAt(text, pos);
    if (isDelimiter(text, line)) return { status: 'ok', offset: start, fields: parseFields(text, lines), bodyOffset: line.next };
    lines.push(line);
    pos = line.next;
  }
  return { status: 'unterminated', offset: start, fields: [], bodyOffset: start };
}

function lineAt(text: string, start: number): Line {
  let end = start;
  while (end < text.length && text.charCodeAt(end) !== 0x0a && text.charCodeAt(end) !== 0x0d) end++;
  const crlf = text.charCodeAt(end) === 0x0d && text.charCodeAt(end + 1) === 0x0a;
  return { start, end, next: end >= text.length ? end : end + (crlf ? 2 : 1) };
}

function isDelimiter(text: string, line: Line): boolean {
  if (!text.startsWith('---', line.start) || line.end - line.start < 3) return false;
  return skipBlanks(text, line.start + 3, line.end) === line.end;
}

function skipBlanks(text: string, from: number, to: number): number {
  let i = from;
  while (i < to && (text.charCodeAt(i) === SPACE || text.charCodeAt(i) === TAB)) i++;
  return i;
}

const isBlank = (text: string, line: Line): boolean => skipBlanks(text, line.start, line.end) === line.end;
const isIndented = (text: string, line: Line): boolean => text.charCodeAt(line.start) === SPACE || text.charCodeAt(line.start) === TAB;
/** Blank or indented: a line that continues the value above it. */
const continues = (text: string, line: Line): boolean => isBlank(text, line) || isIndented(text, line);

function parseFields(text: string, lines: readonly Line[]): FrontmatterField[] {
  const fields: FrontmatterField[] = [];
  let i = 0;
  while (i < lines.length) {
    const line = lines[i] as Line;
    const key = keyOf(text, line);
    if (key === undefined) {
      i++;
      continue;
    }
    const value = new Value(text);
    i = readValue(text, lines, i, key.valueStart, value);
    fields.push({ key: key.name, offset: line.start, value: value.text, sourceOffsets: value.offsets, escaped: value.escaped });
  }
  return fields;
}

/** A top-level key: not indented, not a comment or list item, ended by `:` and a blank or the line end. */
function keyOf(text: string, line: Line): { name: string; valueStart: number } | undefined {
  const raw = text.slice(line.start, line.end);
  if (raw === '' || continues(text, line) || raw.startsWith('#') || raw === '-' || raw.startsWith('- ')) return undefined;
  const colon = /:(?=[ \t]|$)/.exec(raw);
  if (colon === null) return undefined;
  let end = colon.index;
  while (end > 0 && (raw.charCodeAt(end - 1) === SPACE || raw.charCodeAt(end - 1) === TAB)) end--;
  let name = raw.slice(0, end);
  if (name.length >= 2 && (name[0] === '"' || name[0] === "'") && name.at(-1) === name[0]) name = name.slice(1, -1);
  return { name, valueStart: line.start + colon.index + 1 };
}

/** The decoded value with the text offset of each UTF-16 unit. */
class Value {
  readonly #source: string;
  text = '';
  readonly offsets: number[] = [];
  escaped = false;

  constructor(source: string) {
    this.#source = source;
  }

  /** Appends `source[from, to)` as is. */
  verbatim(from: number, to: number): void {
    for (let i = from; i < to; i++) this.offsets.push(i);
    this.text += this.#source.slice(from, to);
  }

  /** Appends text that is not in the source as written (an escape, a folded break), mapped to `at`. */
  made(text: string, at: number): void {
    for (let i = 0; i < text.length; i++) this.offsets.push(at);
    this.text += text;
  }

  /** Drops trailing spaces and tabs copied from the source (not ones made by escapes). */
  trimCopiedBlanks(): void {
    let n = this.text.length;
    while (n > 0) {
      const at = this.offsets[n - 1] as number;
      const code = this.#source.charCodeAt(at);
      if ((code !== SPACE && code !== TAB) || this.text.charCodeAt(n - 1) !== code) break;
      n--;
    }
    this.#cut(n);
  }

  /** Drops trailing line breaks. */
  trimBreaks(): void {
    let n = this.text.length;
    while (n > 0 && this.text.charCodeAt(n - 1) === 0x0a) n--;
    this.#cut(n);
  }

  #cut(n: number): void {
    this.text = this.text.slice(0, n);
    this.offsets.length = n;
  }
}

/** Reads the value that starts at `from` on line `i`; returns the index of the first line after it. */
function readValue(text: string, lines: readonly Line[], i: number, from: number, value: Value): number {
  const line = lines[i] as Line;
  const start = skipBlanks(text, from, line.end);
  const first = text[start];
  if (start === line.end || first === '#') return readNested(text, lines, i, value);
  if (first === '"' || first === "'") return readQuoted(text, lines, i, start, value);
  if ((first === '|' || first === '>') && /^[|>](?:[1-9][+-]?|[+-][1-9]?)?[ \t]*(?:#.*)?$/.test(text.slice(start, line.end))) {
    return readBlock(text, lines, i, first === '|', value);
  }
  return readPlain(text, lines, i, start, value);
}

/** A plain scalar: the rest of the line without a comment, folded with more-indented lines below. */
function readPlain(text: string, lines: readonly Line[], i: number, start: number, value: Value): number {
  value.verbatim(start, plainEnd(text, start, (lines[i] as Line).end));
  let j = i + 1;
  let breaks = 0;
  for (; j < lines.length && continues(text, lines[j] as Line); j++) {
    const line = lines[j] as Line;
    const content = skipBlanks(text, line.start, line.end);
    if (content === line.end) {
      breaks++;
      continue;
    }
    if (text[content] === '#') break;
    value.made(breaks > 0 ? '\n'.repeat(breaks) : ' ', line.start);
    value.verbatim(content, plainEnd(text, content, line.end));
    breaks = 0;
  }
  return j;
}

/** End of plain text on a line: before a ` #` comment and trailing blanks. */
function plainEnd(text: string, start: number, end: number): number {
  let stop = end;
  for (let k = start + 1; k < end; k++) {
    const before = text.charCodeAt(k - 1);
    if (text[k] === '#' && (before === SPACE || before === TAB)) {
      stop = k;
      break;
    }
  }
  while (stop > start && (text.charCodeAt(stop - 1) === SPACE || text.charCodeAt(stop - 1) === TAB)) stop--;
  return stop;
}

/** A single- or double-quoted scalar, which may run over several lines. */
function readQuoted(text: string, lines: readonly Line[], i: number, start: number, value: Value): number {
  const quote = text[start] as string;
  let j = i;
  let k = start + 1;
  for (;;) {
    const line = lines[j] as Line;
    if (k >= line.end) {
      // A line break inside quotes folds to a space, or to one newline per empty line that follows.
      value.trimCopiedBlanks();
      let breaks = 0;
      j++;
      while (j < lines.length && isBlank(text, lines[j] as Line)) {
        breaks++;
        j++;
      }
      if (j >= lines.length) return j; // never closed
      const next = lines[j] as Line;
      value.made(breaks > 0 ? '\n'.repeat(breaks) : ' ', next.start);
      k = skipBlanks(text, next.start, next.end);
      continue;
    }
    const ch = text[k];
    if (ch === quote) {
      if (quote === "'" && text[k + 1] === "'") {
        value.made("'", k);
        k += 2;
        continue;
      }
      return j + 1;
    }
    if (quote === '"' && ch === '\\') {
      if (k + 1 >= line.end) {
        // An escaped line break joins the lines without a space.
        j++;
        if (j >= lines.length) return j;
        k = skipBlanks(text, (lines[j] as Line).start, (lines[j] as Line).end);
        continue;
      }
      const escape = escapeAt(text, k, line.end);
      if (escape === undefined) value.verbatim(k, k + 1);
      else {
        value.made(escape.text, k);
        value.escaped = true;
      }
      k += escape?.length ?? 1;
      continue;
    }
    let run = k + 1;
    while (run < line.end && text[run] !== quote && !(quote === '"' && text[run] === '\\')) run++;
    value.verbatim(k, run);
    k = run;
  }
}

const SIMPLE_ESCAPES = new Map([
  ['0', '\0'], ['a', '\x07'], ['b', '\b'], ['t', '\t'], ['\t', '\t'], ['n', '\n'], ['v', '\v'], ['f', '\f'], ['r', '\r'],
  ['e', '\x1b'], [' ', ' '], ['"', '"'], ['/', '/'], ['\\', '\\'], ['N', '\x85'], ['_', '\xa0'], ['L', '\u2028'], ['P', '\u2029'],
]);
const HEX_DIGITS = new Map([['x', 2], ['u', 4], ['U', 8]]);

/** The YAML double-quoted escape at `k` (a backslash), or undefined when it is not valid. */
function escapeAt(text: string, k: number, end: number): { text: string; length: number } | undefined {
  const c = text[k + 1] ?? '';
  const simple = SIMPLE_ESCAPES.get(c);
  if (simple !== undefined) return { text: simple, length: 2 };
  const digits = HEX_DIGITS.get(c);
  if (digits === undefined || k + 2 + digits > end) return undefined;
  const hex = text.slice(k + 2, k + 2 + digits);
  if (!/^[0-9a-fA-F]+$/.test(hex)) return undefined;
  const cp = Number.parseInt(hex, 16);
  if (cp > 0x10ffff) return undefined;
  // `\u` escapes are UTF-16 units, so `\uD83D\uDE00` pairs up; `\x` and `\U` are code points.
  return { text: c === 'u' ? String.fromCharCode(cp) : String.fromCodePoint(cp), length: 2 + digits };
}

/** A `|` (literal) or `>` (folded) block scalar: the indented lines below the key. */
function readBlock(text: string, lines: readonly Line[], i: number, literal: boolean, value: Value): number {
  let j = i + 1;
  let indent = -1;
  let breaks = 0;
  for (; j < lines.length && continues(text, lines[j] as Line); j++) {
    const line = lines[j] as Line;
    const content = skipBlanks(text, line.start, line.end);
    if (content === line.end) {
      breaks++;
      continue;
    }
    if (indent < 0) indent = content - line.start;
    if (value.text !== '') value.made(literal ? '\n'.repeat(breaks + 1) : breaks > 0 ? '\n'.repeat(breaks) : ' ', line.start);
    value.verbatim(Math.min(line.start + indent, content), line.end);
    breaks = 0;
  }
  value.trimBreaks();
  return j;
}

/** A nested mapping or list: the indented lines (and `- ` items) below the key, each trimmed, one per line. */
function readNested(text: string, lines: readonly Line[], i: number, value: Value): number {
  let j = i + 1;
  for (; j < lines.length; j++) {
    const line = lines[j] as Line;
    const item = text.startsWith('- ', line.start) || line.end - line.start === 1 && text[line.start] === '-';
    if (!continues(text, line) && !item) break;
    const content = skipBlanks(text, line.start, line.end);
    if (content === line.end) continue;
    if (value.text !== '') value.made('\n', line.start);
    value.verbatim(content, line.end);
  }
  return j;
}
