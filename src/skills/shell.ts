/**
 * Reads the shell code in a SKILL.md body (fenced blocks and inline code) and splits it into
 * commands, without running anything. A small Bash subset: enough to see what a skill would have
 * an agent run, not a full shell grammar. All values are untrusted text.
 */

/** Where a command was read from in a SKILL.md. */
export type ShellSource = 'code-block' | 'inline';

/** A word after quote removal, with the commands run in its `$(…)`, backtick, `<(…)` or `>(…)` substitutions. */
export interface ShellWord {
  readonly value: string;
  /** Offset of the word in the SKILL.md (for an `sh -c` or `eval` payload, the payload's offset). */
  readonly offset: number;
  readonly inner: readonly ShellPipeline[];
}

/** A redirection such as `> out.txt`, `2>&1` or `<<EOF`; the target is the file, descriptor or heredoc delimiter. */
export interface ShellRedirect {
  readonly op: string;
  readonly target: ShellWord;
}

/** One simple command, after leading assignments, keywords and prefixes such as `sudo`, `env` or `nohup`. */
export interface ShellCommand {
  /** The command word with quotes removed; empty for a subshell or a bare redirection. */
  readonly name: string;
  readonly args: readonly ShellWord[];
  readonly offset: number;
  /** Run through `sudo` or `doas`. */
  readonly sudo: boolean;
  /** Variables set for this command only: `NAME=value` words before it or after `env`. */
  readonly env: readonly ShellWord[];
  readonly source: ShellSource;
  readonly redirects: readonly ShellRedirect[];
  /** Commands this one runs: a subshell body, an `sh -c` or `eval` payload, a heredoc fed to a shell. */
  readonly inner: readonly ShellPipeline[];
}

/** Commands joined by `|`. */
export type ShellPipeline = readonly ShellCommand[];

/** Fence languages read as shell code. */
const SHELL_LANGS = new Set(['bash', 'sh', 'shell', 'zsh', 'ksh', 'dash', 'fish', 'shellscript', 'shell-script', 'bash-script']);
/** Fence languages where only lines after a `$ ` or `% ` prompt are commands. */
const PROMPT_LANGS = new Set(['console', 'shell-session', 'shellsession', 'sh-session', 'terminal']);
/** Commands that inline code and untagged blocks must start with to be read as commands. */
const KNOWN_COMMANDS = new Set(
  `curl wget http https xh aria2c git npm npx pnpm pnpx yarn bun bunx pip pip3 pipx uv uvx gem cargo go brew apt apt-get dnf yum apk snap conda
  docker podman kubectl helm ssh scp sftp rsync nc ncat netcat telnet ftp sh bash zsh dash ksh fish python python3 node perl ruby php eval source
  exec cp mv rm mkdir rmdir touch chmod chown ln tee cat echo printf sed awk find xargs tar unzip make export cd su`.split(/\s+/),
);
const SHELLS = new Set(['sh', 'bash', 'zsh', 'dash', 'ksh', 'ash', 'mksh', 'fish']);
const KEYWORDS = new Set(['!', 'if', 'then', 'else', 'elif', 'do', 'while', 'until', '{', 'time']);
const NOT_COMMANDS = new Set(['fi', 'done', 'esac', '}', 'for', 'case', 'select', 'function', 'in', '[[', ']]']);
const ASSIGNMENT = /^[A-Za-z_][A-Za-z0-9_]*\+?=/;
const REDIRECT = /(?:\d+|\{[A-Za-z_]\w*\})?(&>>|&>|>>|>&|>\||<<<|<<-|<<|<&|<>|>|<)(?!\()/y;
/** Nesting deeper than this (substitutions, subshells, payloads) stops the read of that snippet. */
export const MAX_SHELL_DEPTH = 12;
const MAX_DEPTH = MAX_SHELL_DEPTH;
/** A bare word that is a copied prompt (`$ curl …`), not a command: no command is named `$` or `%`. */
const PROMPTS = new Set(['$', '%']);
/** Prefixes that are programs, so they may be written as a path (`/usr/bin/env`); `exec`, `command` and `builtin` are shell builtins. */
const PATH_PREFIXES = new Set(['sudo', 'doas', 'env', 'nohup', 'nice', 'stdbuf', 'timeout']);

/** What a read left out. `tooDeep` is the offset of the first place nesting passed {@link MAX_SHELL_DEPTH}. */
export interface ShellReadReport {
  tooDeep: number | undefined;
}

/** How an interpreter takes code: options that give it inline, options that make it read stdin, options with a value. */
interface Interpreter {
  readonly inline: RegExp;
  readonly stdin?: RegExp;
  readonly valued: ReadonlySet<string>;
}

const SHELL_SPEC: Interpreter = { inline: /^-[a-zA-Z]*c[a-zA-Z]*$/, stdin: /^-[a-zA-Z]*s[a-zA-Z]*$/, valued: new Set(['-o', '-O', '+o', '+O']) };
const INTERPRETERS: ReadonlyMap<string, Interpreter> = new Map([
  ['python', { inline: /^-[a-zA-Z]*[cm][a-zA-Z]*$/, valued: new Set(['-W', '-X']) }],
  ['node', { inline: /^(?:-[a-zA-Z]*[ep][a-zA-Z]*|--eval(?:=.*)?|--print(?:=.*)?)$/s, valued: new Set(['-r', '--require', '--import', '--loader', '-C']) }],
  ['perl', { inline: /^-[a-zA-Z]*[eE][a-zA-Z]*$/, valued: new Set<string>() }],
  ['ruby', { inline: /^-[a-zA-Z]*e[a-zA-Z]*$/, valued: new Set(['-r', '-I']) }],
  ['php', { inline: /^-[a-zA-Z]*r[a-zA-Z]*$/, valued: new Set(['-c', '-d']) }],
]);

/** The last path segment of a command name: `/usr/bin/curl` → `curl`. */
export function commandBase(name: string): string {
  return name.slice(name.lastIndexOf('/') + 1);
}

function interpreterOf(name: string): Interpreter | undefined {
  const base = commandBase(name);
  if (SHELLS.has(base)) return SHELL_SPEC;
  if (/^python\d*(?:\.\d+)?$/.test(base) || base === 'pypy3') return INTERPRETERS.get('python');
  return INTERPRETERS.get(base === 'nodejs' ? 'node' : base);
}

/** True for commands that run code given to them: shells, interpreters, `eval`, `source`, `.` and `su`. */
export function runsCode(command: ShellCommand): boolean {
  const base = commandBase(command.name);
  return interpreterOf(command.name) !== undefined || ['eval', 'source', '.', 'su'].includes(base);
}

/** True when the command runs its standard input as code: `sh`, `bash -s`, `python3 -`, `source /dev/stdin` … */
export function readsCodeFromStdin(command: ShellCommand): boolean {
  const args = command.args.map((w) => w.value);
  const base = commandBase(command.name);
  if (base === 'source' || base === '.') return args.length === 0 || ['/dev/stdin', '-', '/proc/self/fd/0'].includes(args[0] ?? '');
  const spec = interpreterOf(command.name);
  if (spec === undefined) return false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] ?? '';
    if (arg === '-' || arg === '/dev/stdin') return true;
    if (arg === '--') return i + 1 >= args.length || args[i + 1] === '-';
    if (!isOption(arg, spec)) return false;
    if (spec.inline.test(arg)) return false;
    if (spec.stdin?.test(arg)) return true;
    if (spec.valued.has(arg)) i++;
  }
  return true;
}

/**
 * The words of a code-running command that become code: for `eval` all of them, for `source`
 * the file, for a shell or interpreter its options and their values up to the first operand
 * (the `-c` string or the script, such as `<(curl …)`), and stdin redirects when it reads stdin.
 */
export function codeWords(command: ShellCommand): ShellWord[] {
  const base = commandBase(command.name);
  if (base === 'eval') return [...command.args];
  const words: ShellWord[] = [];
  if (base === 'source' || base === '.') {
    if (command.args[0] !== undefined) words.push(command.args[0]);
  } else if (runsCode(command)) {
    const spec = interpreterOf(command.name) ?? SHELL_SPEC;
    for (const word of command.args) {
      words.push(word);
      if (!isOption(word.value, spec)) break;
    }
  }
  if (readsCodeFromStdin(command)) for (const r of command.redirects) if (r.op === '<' || r.op === '<<<') words.push(r.target);
  return words;
}

/**
 * The script file a shell or interpreter is given (`bash -e setup.sh`, `python3 -u tool.py`,
 * `node --require x run.js`), or the file `source` or `.` reads. Undefined when the command runs
 * inline code (`-c`, `-e`, `-m`), reads its standard input, or is not a shell or interpreter.
 */
export function scriptOperand(command: ShellCommand): ShellWord | undefined {
  const base = commandBase(command.name);
  if (base === 'source' || base === '.') return command.args[0];
  const spec = interpreterOf(command.name);
  if (spec === undefined) return undefined;
  for (let i = 0; i < command.args.length; i++) {
    const word = command.args[i] as ShellWord;
    if (word.value === '--') return command.args[i + 1];
    if (!isOption(word.value, spec)) return word;
    if (spec.inline.test(word.value) || spec.stdin?.test(word.value) === true) return undefined;
    if (spec.valued.has(word.value)) i++;
  }
  return undefined;
}

function isOption(arg: string, spec: Interpreter): boolean {
  return arg.length > 1 && (arg.startsWith('-') || (spec === SHELL_SPEC && arg.startsWith('+')));
}

/** A range of shell code in the SKILL.md. Untagged blocks and inline code are `loose`: only lines that look like commands count. */
interface Snippet {
  readonly start: number;
  readonly end: number;
  readonly source: ShellSource;
  readonly loose: boolean;
}

/**
 * Reads the commands in `text[start, end)`, a SKILL.md body: shell-tagged fenced blocks, prompt
 * lines of `console` blocks, and (keeping only pipelines that look like commands, such as
 * `curl …` or `./install.sh`) untagged blocks and inline code spans. Other languages and prose
 * are skipped. Offsets are into `text`. Code nested deeper than {@link MAX_SHELL_DEPTH} is not
 * read; the first place that happens is put in `report.tooDeep` so callers can report it.
 */
export function readShell(text: string, start: number, end: number, report: ShellReadReport = { tooDeep: undefined }): ShellPipeline[] {
  const out: ShellPipeline[] = [];
  for (const snippet of snippets(text, start, end)) {
    const parser = new Parser(text, snippet.start, snippet.end, snippet.source, snippet.source === 'inline', 0, undefined, report);
    const pipelines = parser.list(undefined);
    out.push(...(snippet.loose ? pipelines.filter(looksRun) : pipelines));
  }
  return out;
}

function looksRun(pipeline: ShellPipeline): boolean {
  return pipeline.some((c) => {
    const base = commandBase(c.name);
    return c.sudo || /^(?:\.\.?\/|~\/)\S/.test(c.name) || (KNOWN_COMMANDS.has(base) && (c.args.length > 0 || pipeline.length > 1));
  });
}

function snippets(text: string, start: number, end: number): Snippet[] {
  const out: Snippet[] = [];
  let fence: { char: string; length: number; lang: string; contentStart: number } | undefined;
  let proseStart = start;
  for (let pos = start; pos < end; ) {
    const lineEnd = eolIndex(text, pos, end);
    const next = afterEol(text, lineEnd, end);
    const line = text.slice(pos, lineEnd);
    if (fence === undefined) {
      const open = /^[ \t]*(`{3,}|~{3,})(.*)$/s.exec(line);
      if (open !== null && !(open[1]?.startsWith('`') && open[2]?.includes('`'))) {
        out.push(...inlineSnippets(text, proseStart, pos));
        fence = { char: open[1]?.[0] ?? '`', length: open[1]?.length ?? 3, lang: fenceLang(open[2] ?? ''), contentStart: next };
      }
    } else {
      const close = /^[ \t]*(`{3,}|~{3,})[ \t]*$/.exec(line);
      if (close !== null && close[1]?.[0] === fence.char && (close[1]?.length ?? 0) >= fence.length) {
        out.push(...blockSnippets(text, fence.lang, fence.contentStart, pos));
        fence = undefined;
        proseStart = next;
      }
    }
    pos = next;
  }
  out.push(...(fence === undefined ? inlineSnippets(text, proseStart, end) : blockSnippets(text, fence.lang, fence.contentStart, end)));
  return out;
}

function fenceLang(info: string): string {
  return (/^[\w+-]*/.exec(info.trim().replace(/^\{?\.?/, ''))?.[0] ?? '').toLowerCase();
}

function blockSnippets(text: string, lang: string, start: number, end: number): Snippet[] {
  if (SHELL_LANGS.has(lang)) return [{ start, end, source: 'code-block', loose: false }];
  if (lang === '') return [{ start, end, source: 'code-block', loose: true }];
  if (!PROMPT_LANGS.has(lang)) return [];
  const out: Snippet[] = [];
  for (let pos = start; pos < end; ) {
    let lineEnd = eolIndex(text, pos, end);
    const prompt = /^[ \t]*[$%][ \t]/.exec(text.slice(pos, lineEnd));
    if (prompt !== null) {
      while (text[lineEnd - 1] === '\\' && lineEnd < end) lineEnd = eolIndex(text, afterEol(text, lineEnd, end), end);
      out.push({ start: pos + prompt[0].length, end: lineEnd, source: 'code-block', loose: false });
    }
    pos = afterEol(text, lineEnd, end);
  }
  return out;
}

/** Code spans: a run of backticks closed by the next run of the same length in the same paragraph. */
function inlineSnippets(text: string, start: number, end: number): Snippet[] {
  const runs: { start: number; length: number; paragraph: number }[] = [];
  let paragraph = 0;
  for (let pos = start; pos < end; ) {
    const lineEnd = eolIndex(text, pos, end);
    const line = text.slice(pos, lineEnd);
    if (line.trim() === '') paragraph++;
    for (const run of line.matchAll(/`+/g)) {
      const escaped = run.index > 0 && line[run.index - 1] === '\\' ? 1 : 0;
      if (run[0].length > escaped) runs.push({ start: pos + run.index + escaped, length: run[0].length - escaped, paragraph });
    }
    pos = afterEol(text, lineEnd, end);
  }
  const byLength = new Map<number, number[]>();
  runs.forEach((run, index) => {
    const list = byLength.get(run.length);
    if (list === undefined) byLength.set(run.length, [index]);
    else list.push(index);
  });
  const pointer = new Map<number, number>();
  const out: Snippet[] = [];
  for (let i = 0; i < runs.length; ) {
    const run = runs[i] as (typeof runs)[number];
    const list = byLength.get(run.length) ?? [];
    let p = pointer.get(run.length) ?? 0;
    while (p < list.length && (list[p] ?? 0) <= i) p++;
    pointer.set(run.length, p);
    const j = list[p];
    const close = j === undefined ? undefined : runs[j];
    if (j !== undefined && close !== undefined && close.paragraph === run.paragraph) {
      out.push({ start: run.start + run.length, end: close.start, source: 'inline', loose: true });
      i = j + 1;
    } else i++;
  }
  return out;
}

function eolIndex(text: string, from: number, end: number): number {
  for (let i = from; i < end; i++) {
    const code = text.charCodeAt(i);
    if (code === 0x0a || code === 0x0d) return i;
  }
  return end;
}

function afterEol(text: string, index: number, end: number): number {
  if (index >= end) return end;
  return text[index] === '\r' && text[index + 1] === '\n' && index + 1 < end ? index + 2 : index + 1;
}

interface Builder {
  words: ShellWord[];
  redirects: ShellRedirect[];
  inner: ShellPipeline[];
  command?: ShellCommand & { inner: ShellPipeline[] };
}

/** A recursive-descent reader over `src[pos, end)`. `fixed` maps every position to one offset (payloads). */
class Parser {
  pos: number;
  readonly src: string;
  readonly end: number;
  readonly source: ShellSource;
  /** Inline code: line breaks are spaces, as Markdown joins the lines of a code span. */
  readonly inline: boolean;
  readonly depth: number;
  readonly fixed: number | undefined;
  /** Shared by every parser of one read: where nesting first went too deep. */
  readonly report: ShellReadReport;
  /** Code run by a `sudo` command (its `sh -c` payload or heredoc): every command here runs as root. */
  root = false;

  constructor(src: string, start: number, end: number, source: ShellSource, inline: boolean, depth: number, fixed: number | undefined, report: ShellReadReport) {
    this.src = src;
    this.report = report;
    this.pos = start;
    this.end = end;
    this.source = source;
    this.inline = inline;
    this.depth = depth;
    this.fixed = fixed;
  }

  offset(index: number): number {
    return this.fixed ?? index;
  }

  /** Records that code at `index` was left unread because it is nested too deeply. */
  tooDeep(index: number): void {
    this.report.tooDeep ??= this.offset(index);
  }

  child(start: number, end: number, inline: boolean): Parser {
    return new Parser(this.src, start, end, this.source, inline, this.depth + 1, this.fixed, this.report);
  }

  /** Reads commands until `stop` (`)`) or the end, joining `|` stages into pipelines. */
  list(stop: ')' | undefined): ShellPipeline[] {
    const out: ShellPipeline[] = [];
    const pending: { delimiter: string; strip: boolean; builder: Builder }[] = [];
    let pipeline: ShellCommand[] = [];
    let builder: Builder = { words: [], redirects: [], inner: [] };
    let continued = false;
    const endCommand = (): void => {
      const command = this.finish(builder);
      if (command !== undefined) pipeline.push(command);
      builder = { words: [], redirects: [], inner: [] };
    };
    const endPipeline = (): void => {
      endCommand();
      if (pipeline.length > 0) out.push(pipeline);
      pipeline = [];
    };
    const { src } = this;
    while (this.pos < this.end) {
      const c = src[this.pos];
      if (c === ' ' || c === '\t') this.pos++;
      else if (c === '\\' && (src[this.pos + 1] === '\n' || src[this.pos + 1] === '\r')) this.pos = afterEol(src, this.pos + 1, this.end);
      else if (c === '\n' || c === '\r') {
        this.pos = afterEol(src, this.pos, this.end);
        if (this.inline) continue;
        if (!continued) endPipeline();
        for (const heredoc of pending.splice(0)) this.heredoc(heredoc.delimiter, heredoc.strip, heredoc.builder);
      } else if (c === '#') this.pos = eolIndex(src, this.pos, this.end);
      else if (c === ')') {
        this.pos++;
        if (stop === ')') break;
      } else if (c === '(') {
        this.pos++;
        builder.inner.push(...this.nested());
      } else if (this.redirect(builder, pending)) continued = false;
      else {
        const op = /\|\||\|&|\||&&|;;&|;;|;&|;|&/y;
        op.lastIndex = this.pos;
        const match = op.exec(src);
        if (match !== null) {
          this.pos += match[0].length;
          if (match[0] === '|' || match[0] === '|&') endCommand();
          else endPipeline();
          continued = match[0] === '|' || match[0] === '|&' || match[0] === '&&' || match[0] === '||';
        } else {
          builder.words.push(this.word());
          continued = false;
        }
      }
    }
    endPipeline();
    return out;
  }

  /** A redirection at `pos`, if any; a heredoc's body is read at the next line break. */
  redirect(builder: Builder, pending: { delimiter: string; strip: boolean; builder: Builder }[]): boolean {
    REDIRECT.lastIndex = this.pos;
    const match = REDIRECT.exec(this.src);
    if (match === null) return false;
    this.pos += match[0].length;
    while (this.src[this.pos] === ' ' || this.src[this.pos] === '\t') this.pos++;
    const op = match[1] ?? '>';
    const target = this.word();
    builder.redirects.push({ op, target });
    if (op === '<<' || op === '<<-') pending.push({ delimiter: target.value, strip: op === '<<-', builder });
    return true;
  }

  /** Reads heredoc lines up to the delimiter; a heredoc fed to a shell is read as commands. */
  heredoc(delimiter: string, strip: boolean, builder: Builder): void {
    const bodyStart = this.pos;
    let bodyEnd = this.end;
    while (this.pos < this.end) {
      const lineStart = this.pos;
      const lineEnd = eolIndex(this.src, this.pos, this.end);
      this.pos = afterEol(this.src, lineEnd, this.end);
      const line = this.src.slice(lineStart, lineEnd);
      if ((strip ? line.replace(/^\t+/, '') : line).trim() === delimiter) {
        bodyEnd = lineStart;
        break;
      }
    }
    const command = builder.command;
    if (command === undefined || !readsCodeFromStdin(command)) return;
    if (interpreterOf(command.name) !== SHELL_SPEC && !['source', '.'].includes(commandBase(command.name))) return;
    if (this.depth >= MAX_DEPTH) return this.tooDeep(bodyStart);
    const child = this.child(bodyStart, bodyEnd, false);
    child.root = command.sudo;
    command.inner.push(...child.list(undefined));
  }

  /** The commands of a `$(…)`, `<(…)` or `(…)` starting at `pos`, up to the matching `)`. */
  nested(): ShellPipeline[] {
    if (this.depth >= MAX_DEPTH) {
      this.tooDeep(this.pos);
      this.pos = this.end;
      return [];
    }
    const child = this.child(this.pos, this.end, this.inline);
    child.root = this.root;
    const pipelines = child.list(')');
    this.pos = child.pos;
    return pipelines;
  }

  /** A word with quotes removed; substitutions are kept as written in the value and read as commands. */
  word(): ShellWord {
    const { src } = this;
    const start = this.pos;
    const inner: ShellPipeline[] = [];
    let value = '';
    while (this.pos < this.end) {
      const c = src[this.pos] ?? '';
      const next = src[this.pos + 1];
      if ((c === '<' || c === '>') && next === '(' && this.pos === start) {
        this.pos += 2;
        inner.push(...this.nested());
        value += src.slice(start, this.pos);
      } else if (' \t\n\r;&|()<>'.includes(c)) break;
      else if (c === '\\') {
        if (next === '\n' || next === '\r') this.pos = afterEol(src, this.pos + 1, this.end);
        else {
          value += next ?? '';
          this.pos += 2;
        }
      } else if (c === "'") {
        const close = src.indexOf("'", this.pos + 1);
        const stop = close < 0 || close >= this.end ? this.end : close;
        value += src.slice(this.pos + 1, stop);
        this.pos = stop + 1;
      } else if (c === '$' && next === "'") value += this.ansiC();
      else if (c === '"' || (c === '$' && next === '"')) value += this.doubleQuoted(inner);
      else {
        const expanded = this.expansion(inner);
        if (expanded !== undefined) value += expanded;
        else {
          value += c;
          this.pos++;
        }
      }
    }
    this.pos = Math.min(this.pos, this.end);
    return { value, offset: this.offset(start), inner };
  }

  doubleQuoted(inner: ShellPipeline[]): string {
    const { src } = this;
    this.pos += src[this.pos] === '$' ? 2 : 1;
    let value = '';
    while (this.pos < this.end && src[this.pos] !== '"') {
      const c = src[this.pos] ?? '';
      const next = src[this.pos + 1] ?? '';
      if (c === '\\' && (next === '\n' || next === '\r')) this.pos = afterEol(src, this.pos + 1, this.end);
      else if (c === '\\' && '$`"\\'.includes(next) && next !== '') {
        value += next;
        this.pos += 2;
      } else {
        const expanded = this.expansion(inner);
        if (expanded !== undefined) value += expanded;
        else {
          value += c;
          this.pos++;
        }
      }
    }
    this.pos++;
    return value;
  }

  /** `$(…)`, `$((…))`, `${…}` or a backtick substitution at `pos`, as written; undefined if none starts here. */
  expansion(inner: ShellPipeline[]): string | undefined {
    const { src } = this;
    const start = this.pos;
    const c = src[start];
    const next = src[start + 1];
    if (c === '$' && next === '(' && src[start + 2] === '(') this.pos = this.balanced(start + 1, '(', ')');
    else if (c === '$' && next === '{') this.pos = this.balanced(start + 1, '{', '}');
    else if (c === '$' && next === '(') {
      this.pos += 2;
      inner.push(...this.nested());
    } else if (c === '`') {
      let close = start + 1;
      while (close < this.end && src[close] !== '`') close += src[close] === '\\' ? 2 : 1;
      close = Math.min(close, this.end);
      if (this.depth < MAX_DEPTH) {
        const child = this.child(start + 1, close, this.inline);
        child.root = this.root;
        inner.push(...child.list(undefined));
      } else this.tooDeep(start);
      this.pos = close + 1;
    } else return undefined;
    return src.slice(start, Math.min(this.pos, this.end));
  }

  /** The index after the bracket that closes the one at `from`, or the end. */
  balanced(from: number, open: string, close: string): number {
    let depth = 0;
    for (let i = from; i < this.end; i++) {
      if (this.src[i] === open) depth++;
      else if (this.src[i] === close && --depth === 0) return i + 1;
    }
    return this.end;
  }

  /** `$'…'` with C escapes decoded. */
  ansiC(): string {
    const { src } = this;
    const simple: Record<string, string> = { n: '\n', t: '\t', r: '\r', a: '\x07', b: '\b', e: '\x1b', E: '\x1b', f: '\f', v: '\v', '\\': '\\', "'": "'", '"': '"', '?': '?' };
    this.pos += 2;
    let value = '';
    while (this.pos < this.end && src[this.pos] !== "'") {
      if (src[this.pos] !== '\\') {
        value += src[this.pos];
        this.pos++;
        continue;
      }
      const rest = src.slice(this.pos + 1, Math.min(this.pos + 11, this.end));
      const code = /^(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|U([0-9a-fA-F]{1,8})|([0-7]{1,3}))/.exec(rest);
      if (code !== null) {
        const hex = code[1] ?? code[2] ?? code[3];
        const point = hex === undefined ? parseInt(code[4] ?? '0', 8) : parseInt(hex, 16);
        value += point <= 0x10ffff ? String.fromCodePoint(point) : '\uFFFD';
        this.pos += 1 + code[0].length;
      } else {
        const ch = rest[0] ?? '';
        value += simple[ch] ?? `\\${ch}`;
        this.pos += 2;
      }
    }
    this.pos++;
    return value;
  }

  /** Builds the command: drops assignments, keywords and prefixes, then reads an `sh -c` or `eval` payload. */
  finish(builder: Builder): ShellCommand | undefined {
    const { words } = builder;
    let i = 0;
    let sudo = this.root;
    const env: ShellWord[] = [];
    while (i < words.length) {
      const written = words[i]?.value ?? '';
      // `/usr/bin/sudo` and `/usr/bin/env` are the same prefixes as `sudo` and `env`.
      const word = written.startsWith('/') && PATH_PREFIXES.has(commandBase(written)) ? commandBase(written) : written;
      if (ASSIGNMENT.test(word)) env.push(words[i] as ShellWord);
      if (ASSIGNMENT.test(word) || KEYWORDS.has(word) || word === 'nohup' || word === 'builtin' || (i === 0 && PROMPTS.has(word))) i++;
      else if (word === 'sudo' || word === 'doas') {
        sudo = true;
        i = skipOptions(words, i + 1, ['-u', '-g', '-U', '-C', '-D', '-h', '-p', '-r', '-t', '-T', '--user', '--group']);
      } else if (word === 'env') i = skipOptions(words, i + 1, ['-u', '--unset', '-C', '--chdir']);
      else if (word === 'exec') i = skipOptions(words, i + 1, ['-a']);
      else if (word === 'nice') i = skipOptions(words, i + 1, ['-n', '--adjustment']);
      else if (word === 'stdbuf') i = skipOptions(words, i + 1, ['-i', '-o', '-e']);
      else if (word === 'timeout') i = skipOptions(words, i + 1, ['-s', '--signal', '-k', '--kill-after']) + 1;
      else if (word === 'command' && !/^-[a-zA-Z]*[vV]/.test(words[i + 1]?.value ?? '')) i = skipOptions(words, i + 1, []);
      else break;
    }
    const first = words[i];
    const bare = { args: [], offset: words[0]?.offset ?? this.offset(this.pos), sudo, env, source: this.source, redirects: builder.redirects };
    if (first === undefined || NOT_COMMANDS.has(first.value)) {
      return builder.inner.length > 0 || builder.redirects.length > 0 ? { name: '', ...bare, inner: builder.inner } : undefined;
    }
    const command = { name: first.value, args: words.slice(i + 1), offset: first.offset, sudo, env, source: this.source, redirects: builder.redirects, inner: builder.inner };
    builder.command = command;
    const payload = payloadOf(command);
    if (payload !== undefined && this.depth >= MAX_DEPTH) this.tooDeep(payload.offset);
    else if (payload !== undefined) {
      const child = new Parser(payload.value, 0, payload.value.length, this.source, false, this.depth + 1, payload.offset, this.report);
      child.root = sudo || commandBase(command.name) === 'su';
      command.inner.push(...child.list(undefined));
    }
    return command;
  }
}

/** Index of the first word after the options (and their values) that start at `from`. */
function skipOptions(words: readonly ShellWord[], from: number, valued: readonly string[]): number {
  let i = from;
  while (i < words.length) {
    const word = words[i]?.value ?? '';
    if (word === '--') return i + 1;
    if (!word.startsWith('-') || word === '-') return i;
    i += valued.includes(word) ? 2 : 1;
  }
  return i;
}

/** The code string of `sh -c '…'`, `su -c '…'` or `eval …`. */
function payloadOf(command: ShellCommand): { value: string; offset: number } | undefined {
  const base = commandBase(command.name);
  const args = command.args;
  if (base === 'eval') return args.length === 0 ? undefined : { value: args.map((w) => w.value).join(' '), offset: args[0]?.offset ?? command.offset };
  if (!SHELLS.has(base) && base !== 'su') return undefined;
  let code = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i] as ShellWord;
    if (base === 'su' && arg.value.startsWith('--command=')) return { value: arg.value.slice(10), offset: arg.offset };
    if (code && !arg.value.startsWith('-')) return arg;
    if (SHELL_SPEC.inline.test(arg.value) || (base === 'su' && arg.value === '--command')) code = true;
    else if (SHELL_SPEC.valued.has(arg.value)) i++;
  }
  return undefined;
}
