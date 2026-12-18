/**
 * Files a SKILL.md's shell code touches: the scripts it runs and the files it writes, moves or
 * deletes outside the skill's own folder. Read from the commands of `shell.ts`; nothing is run
 * and nothing is read from disk. All values are untrusted text.
 */
import type { Severity } from '../model.ts';
import { cleanLabel } from '../rules/capability-report.ts';
import { walk } from './network.ts';
import { placePath, skillFilePath } from './paths.ts';
import type { PathPlace, PlacedPath } from './paths.ts';
import { commandBase, scriptOperand } from './shell.ts';
import type { ShellCommand, ShellPipeline, ShellWord } from './shell.ts';

/** What a command does to a file. */
export type WriteAction =
  | 'write'
  | 'append'
  | 'copy'
  | 'move'
  | 'link'
  | 'install'
  | 'delete'
  | 'create'
  | 'download'
  | 'edit'
  | 'unpack'
  | 'chmod'
  | 'chown'
  | 'clone'
  | 'crontab';

/** A file a command writes, moves, deletes or changes, with where it is. */
export interface FileWrite {
  readonly command: ShellCommand;
  readonly action: WriteAction;
  readonly target: ShellWord;
  readonly placed: PlacedPath;
}

/** A script a command runs: a path run as a command (`./install.sh`) or a file given to a shell or interpreter. */
export interface ScriptUse {
  readonly command: ShellCommand;
  readonly script: ShellWord;
  readonly placed: PlacedPath;
  /** Whether the script is among the skill's files; undefined when that cannot be told. */
  readonly ships?: boolean;
}

/** A risky file use, before it becomes a finding. */
export interface FileRisk {
  readonly rule: 'write-outside' | 'script-missing';
  readonly offset: number;
  readonly message: string;
  readonly severity: Severity;
}

/** Places a write is reported for: everything but the skill folder, streams and paths that cannot be placed. */
const OUTSIDE: ReadonlySet<PathPlace> = new Set(['temp', 'home', 'parent', 'absolute', 'system']);
const SCRIPT_EXT = /\.(?:sh|bash|zsh|ksh|fish|py|pyw|js|mjs|cjs|ts|mts|cts|rb|pl|php|ps1|lua)$/i;
const CRONTAB: PlacedPath = { place: 'system', path: '/var/spool/cron', sensitive: 'scheduled jobs' };

/** Every file write outside the skill folder in the pipelines, at any depth, each once. */
export function fileWrites(pipelines: readonly ShellPipeline[]): FileWrite[] {
  const out: FileWrite[] = [];
  const seen = new Set<string>();
  eachCommand(pipelines, (command) => {
    for (const { action, word } of writeTargets(command)) {
      const placed = action === 'crontab' ? CRONTAB : placePath(word.value);
      const key = `${action}\0${word.offset}\0${word.value}`;
      if (!OUTSIDE.has(placed.place) || seen.has(key)) continue;
      seen.add(key);
      out.push({ command, action, target: word, placed });
    }
  });
  return out;
}

/**
 * Every script the pipelines run, each once, with whether it ships: `files` holds the skill's
 * files relative to its folder; without it, scripts inside the folder have no `ships`. A script
 * outside the folder never ships.
 */
export function scriptUses(pipelines: readonly ShellPipeline[], files?: readonly string[]): ScriptUse[] {
  const shipped = files === undefined ? undefined : new Set(files.map(skillFilePath).filter((p) => p !== undefined));
  const out: ScriptUse[] = [];
  const seen = new Set<string>();
  eachCommand(pipelines, (command) => {
    const script = scriptWord(command);
    if (script === undefined || script.value === '-' || /^[<>]\(/.test(script.value)) return;
    const placed = placePath(script.value);
    const key = `${script.offset}\0${script.value}`;
    if (placed.place === 'device' || seen.has(key)) return;
    seen.add(key);
    const ships = placed.place === 'inside' ? shipped?.has(placed.path) : OUTSIDE.has(placed.place) ? false : undefined;
    out.push({ command, script, placed, ...(ships === undefined ? {} : { ships }) });
  });
  return out;
}

/**
 * Writes outside the skill folder (sensitive targets rated higher) and scripts that do not ship:
 * medium outside the folder or written from it (`{baseDir}/…`), low for a plain relative path.
 */
export function fileRisks(writes: readonly FileWrite[], scripts: readonly ScriptUse[]): FileRisk[] {
  const risks: FileRisk[] = writes.map((write) => ({
    rule: 'write-outside',
    offset: write.target.offset,
    message: writeMessage(write),
    severity: writeSeverity(write),
  }));
  for (const use of scripts) {
    if (use.ships !== false) continue;
    const inside = use.placed.place === 'inside';
    // A relative path is also how a skill runs the project it works in (`./gradlew`, `python manage.py`).
    const project = inside && use.placed.anchored !== true;
    const path = label(use.script.value);
    const why = project ? '; it may belong to the project the skill works in' : '';
    const message =
      use.command.name === use.script.value
        ? `\`${path}\` is run but is ${inside ? "not among the skill's files" : 'outside the skill folder'}${why}`
        : `\`${label(use.command.name)}\` runs ${path}, ${inside ? "which is not among the skill's files" : 'from outside the skill folder'}${why}`;
    risks.push({ rule: 'script-missing', offset: use.script.offset, message, severity: project ? 'low' : 'medium' });
  }
  return risks;
}

function eachCommand(pipelines: readonly ShellPipeline[], visit: (command: ShellCommand) => void): void {
  for (const pipeline of pipelines) for (const command of pipeline) walk(command, visit);
}

/** The script a command runs: its own name when that is a path, or the file a shell, interpreter or runner is given. */
function scriptWord(command: ShellCommand): ShellWord | undefined {
  const name = command.name;
  // A bare path in inline code (`~/.bashrc`) is usually a name in prose, so only script files count there.
  const bare = command.source === 'inline' && command.args.length === 0;
  if (name.includes('/') && ((!name.startsWith('/') && !bare) || SCRIPT_EXT.test(name))) {
    return { value: name, offset: command.offset, inner: [] };
  }
  return scriptOperand(command) ?? runnerScript(command);
}

/** A script file given to a runner: `uv run x.py`, `deno run x.ts`, `bun x.ts`, `npx tsx x.ts`. */
function runnerScript(command: ShellCommand): ShellWord | undefined {
  const base = commandBase(command.name);
  const ops = command.args.filter((w) => !w.value.startsWith('-'));
  let candidates: readonly ShellWord[] = [];
  if (['uv', 'deno', 'poetry', 'pdm', 'bun'].includes(base)) candidates = ops[0]?.value === 'run' ? ops.slice(1, 2) : base === 'bun' ? ops.slice(0, 1) : [];
  else if (['npx', 'pnpx', 'bunx'].includes(base) && ['tsx', 'ts-node', 'node'].includes(ops[0]?.value ?? '')) candidates = ops.slice(1, 2);
  return candidates.find((w) => SCRIPT_EXT.test(w.value));
}

interface Target {
  readonly action: WriteAction;
  readonly word: ShellWord;
}

const WRITE_REDIRECTS: ReadonlyMap<string, WriteAction> = new Map([
  ['>', 'write'],
  ['>|', 'write'],
  ['&>', 'write'],
  ['>&', 'write'],
  ['<>', 'write'],
  ['>>', 'append'],
  ['&>>', 'append'],
]);

/** The files a command writes: its output redirections and the targets of file commands. */
function writeTargets(command: ShellCommand): Target[] {
  const targets: Target[] = [];
  for (const redirect of command.redirects) {
    const action = WRITE_REDIRECTS.get(redirect.op);
    // `2>&1` and `>&-` name descriptors, not files.
    if (action !== undefined && !(redirect.op === '>&' && /^(?:\d+|-)$/.test(redirect.target.value))) targets.push({ action, word: redirect.target });
  }
  const base = commandBase(command.name);
  const each = (action: WriteAction, words: readonly ShellWord[]): void => {
    for (const word of words) targets.push({ action, word });
  };
  const handler = COMMAND_TARGETS.get(base);
  if (handler !== undefined) handler(command.args, each, command);
  return targets;
}

type Emit = (action: WriteAction, words: readonly ShellWord[]) => void;
type Handler = (args: readonly ShellWord[], emit: Emit, command: ShellCommand) => void;

/** File commands and how to find what they write; a Map, so names such as `__proto__` find nothing. Options are read only as far as needed. */
const COMMAND_TARGETS: ReadonlyMap<string, Handler> = new Map(Object.entries({
  tee: (args: readonly ShellWord[], emit: Emit) => {
    const append = args.some((w) => w.value === '--append' || /^-[a-zA-Z]*a/.test(w.value));
    emit(append ? 'append' : 'write', operands(args, new Set()));
  },
  cp: copier('copy', 'S'),
  mv: copier('move', 'S'),
  ln: copier('link', 'S', 2),
  install: (args: readonly ShellWord[], emit: Emit, command: ShellCommand) => {
    if (args.some((w) => w.value === '--directory' || /^-[a-zA-Z]*d/.test(w.value))) emit('create', operands(args, valuedSet('Smog', ['suffix', 'mode', 'owner', 'group'])));
    else copier('install', 'Smog')(args, emit, command);
  },
  rsync: (args: readonly ShellWord[], emit: Emit) => {
    const ops = operands(args, valuedSet('efBTM', ['rsh', 'filter', 'exclude', 'include', 'block-size', 'temp-dir']));
    const last = ops.at(-1);
    if (ops.length >= 2 && last !== undefined && !/^(?:[^/]*:|rsync:\/\/)/.test(last.value)) emit('copy', [last]);
  },
  rm: (args: readonly ShellWord[], emit: Emit) => emit('delete', operands(args, new Set())),
  rmdir: (args: readonly ShellWord[], emit: Emit) => emit('delete', operands(args, new Set())),
  unlink: (args: readonly ShellWord[], emit: Emit) => emit('delete', operands(args, new Set())),
  shred: (args: readonly ShellWord[], emit: Emit) => emit('delete', operands(args, valuedSet('ns', ['iterations', 'size', 'random-source']))),
  mkdir: (args: readonly ShellWord[], emit: Emit) => emit('create', operands(args, valuedSet('m', ['mode', 'context']))),
  touch: (args: readonly ShellWord[], emit: Emit) => emit('create', operands(args, valuedSet('dtr', ['date', 'reference']))),
  truncate: (args: readonly ShellWord[], emit: Emit) => emit('write', operands(args, valuedSet('sr', ['size', 'reference']))),
  chmod: changer('chmod'),
  chown: changer('chown'),
  chgrp: changer('chown'),
  curl: (args: readonly ShellWord[], emit: Emit) => {
    const valued = 'AbcCdDeEFHKmoPQrtTuUwxXyYz';
    emit('download', optionValues(args, 'o', valued, ['output', 'output-dir']));
    emit('write', optionValues(args, 'cD', valued, ['cookie-jar', 'dump-header', 'trace', 'trace-ascii', 'etag-save']));
  },
  wget: (args: readonly ShellWord[], emit: Emit) => {
    const valued = 'oaOPeiBtTwQUYlARDIX';
    emit('download', optionValues(args, 'OP', valued, ['output-document', 'directory-prefix']));
    emit('write', optionValues(args, 'oa', valued, ['output-file', 'append-output']));
  },
  sed: (args: readonly ShellWord[], emit: Emit) => {
    if (!args.some((w) => w.value === '--in-place' || w.value.startsWith('--in-place=') || sedInPlace(w.value))) return;
    const script = optionValues(args, 'ef', 'efl', ['expression', 'file']).length > 0;
    const ops = operands(args, valuedSet('efl', ['expression', 'file', 'line-length'])).filter((w) => w.value !== '');
    emit('edit', script ? ops : ops.slice(1));
  },
  perl: inPlaceEditor('eE', 'I', 'MmFCdDx'),
  ruby: inPlaceEditor('e', 'rICE', 'FKTWx'),
  dd: (args: readonly ShellWord[], emit: Emit) => {
    emit('write', args.filter((w) => w.value.startsWith('of=')).map((w) => ({ ...w, value: w.value.slice(3) })));
  },
  tar: tarTargets,
  unzip: (args: readonly ShellWord[], emit: Emit) => emit('unpack', optionValues(args, 'd', 'dP', [])),
  git: (args: readonly ShellWord[], emit: Emit) => {
    let i = 0;
    while (i < args.length && (args[i]?.value ?? '').startsWith('-')) i += args[i]?.value === '-C' || args[i]?.value === '-c' ? 2 : 1;
    if (args[i]?.value !== 'clone') return;
    const valued = valuedSet('bocju', ['branch', 'origin', 'depth', 'config', 'reference', 'separate-git-dir', 'template', 'jobs', 'upload-pack', 'filter', 'shallow-since', 'shallow-exclude']);
    const dest = operands(args.slice(i + 1), valued)[1];
    if (dest !== undefined) emit('clone', [dest]);
  },
  crontab: (args: readonly ShellWord[], emit: Emit, command: ShellCommand) => {
    if (args.some((w) => /^-[a-zA-Z]*l/.test(w.value))) return;
    emit('crontab', [{ value: 'crontab', offset: command.offset, inner: [] }]);
  },
} satisfies Record<string, Handler>));

/** `cp`/`mv`/`ln`/`install`: the `-t` directory, else the last of at least `min` operands. */
function copier(action: WriteAction, valuedShort: string, min = 2): Handler {
  return (args, emit) => {
    const target = optionValues(args, 't', `t${valuedShort}`, ['target-directory']);
    if (target.length > 0) return emit(action, target);
    const ops = operands(args, valuedSet(`t${valuedShort}`, ['target-directory', 'suffix', 'mode', 'owner', 'group']));
    const last = ops.at(-1);
    if (ops.length >= min && last !== undefined) emit(action, [last]);
  };
}

/**
 * `chmod`/`chown`/`chgrp`: every operand after the mode or owner (all of them with `--reference`).
 * A `chmod` mode may start with `-` (`chmod -x file`); none of its letters is a `chmod` option.
 */
function changer(action: WriteAction): Handler {
  return (args, emit) => {
    const mode = action === 'chmod' ? args.findIndex((w) => /^-[rwxXst]+$/.test(w.value)) : -1;
    const ops = mode === -1 ? operands(args, new Set()) : [args[mode] as ShellWord, ...operands(args.slice(mode + 1), new Set())];
    emit(action, args.some((w) => w.value.startsWith('--reference=')) ? ops : ops.slice(1));
  };
}

/** `-i`, `-i.bak` or `-Ei` (GNU's `-i` takes the rest of its cluster as a backup suffix). */
function sedInPlace(arg: string): boolean {
  if (!/^-[^-]/.test(arg)) return false;
  for (const ch of arg.slice(1)) {
    if (ch === 'i') return true;
    if ('efl'.includes(ch)) return false;
  }
  return false;
}

/**
 * `perl -pi -e '…' file` and `ruby -i.bak -pe '…' file`: with `-i` in a short cluster, the files
 * edited in place. `-i` takes the rest of its cluster as a backup suffix (`-pie` is `-i` with the
 * suffix `e`); `-e`/`-E` take the code, from the rest of the cluster or the next word; without
 * them the first operand is the program file. `separate` letters take the rest of the cluster or
 * the next word as a value, `attached` letters only the rest of the cluster.
 */
function inPlaceEditor(codeLetters: string, separate: string, attached: string): Handler {
  return (args, emit) => {
    let inPlace = false;
    let code = false;
    const ops: ShellWord[] = [];
    for (let i = 0; i < args.length; i++) {
      const value = (args[i] as ShellWord).value;
      if (value === '--') {
        ops.push(...args.slice(i + 1));
        break;
      }
      if (!/^-[^-]/.test(value)) {
        ops.push(args[i] as ShellWord);
        continue;
      }
      for (let j = 1; j < value.length; j++) {
        const ch = value[j] ?? '';
        if (ch === 'i') {
          inPlace = true;
          break;
        }
        if (attached.includes(ch)) break;
        if (codeLetters.includes(ch) || separate.includes(ch)) {
          if (codeLetters.includes(ch)) code = true;
          if (j === value.length - 1) i++;
          break;
        }
      }
    }
    if (inPlace) emit('edit', code ? ops : ops.slice(1));
  };
}

/** `tar`: the `-C` folder an extract unpacks into, and the archive a create writes. Old-style letters (`xzf a.tgz`) too. */
function tarTargets(args: readonly ShellWord[], emit: Emit): void {
  const valued = 'fCbTXKgNVH';
  // A string, not an array spread into `push`: an option word can be as long as the SKILL.md.
  let letters = '';
  const old = new Map<string, ShellWord>();
  const first = args[0]?.value ?? '';
  if (/^[A-Za-z]+$/.test(first)) {
    letters += first;
    let next = 1;
    for (const ch of first) {
      const word = valued.includes(ch) ? args[next++] : undefined;
      if (word !== undefined) old.set(ch, word);
    }
  }
  for (const w of args) if (/^-[A-Za-z]/.test(w.value)) letters += w.value.slice(1);
  const long = new Set(args.map((w) => w.value));
  const extract = letters.includes('x') || long.has('--extract') || long.has('--get');
  const create = /[cru]/.test(letters) || long.has('--create') || long.has('--append') || long.has('--update');
  const value = (ch: string, name: string): ShellWord[] => {
    const fromOld = old.get(ch);
    return [...(fromOld === undefined ? [] : [fromOld]), ...optionValues(args, ch, valued, [name])];
  };
  if (extract) emit('unpack', value('C', 'directory'));
  else if (create) emit('write', value('f', 'file'));
}

/** Option words that take a value as a separate word: `-x` for each short letter, `--name` for each long name. */
function valuedSet(short: string, long: readonly string[]): ReadonlySet<string> {
  return new Set([...Array.from(short, (ch) => `-${ch}`), ...long.map((name) => `--${name}`)]);
}

/** The operands: words that are not options or option values; every word after `--`. A lone `-` is an operand. */
function operands(args: readonly ShellWord[], valued: ReadonlySet<string>): ShellWord[] {
  const out: ShellWord[] = [];
  for (let i = 0; i < args.length; i++) {
    const word = args[i] as ShellWord;
    if (word.value === '--') return [...out, ...args.slice(i + 1)];
    if (word.value === '-' || !word.value.startsWith('-')) out.push(word);
    else if (valued.has(word.value)) i++;
  }
  return out;
}

/**
 * The values of the `wanted` short options and the `long` options: `-o file`, `-ofile`,
 * `-sSLo file` (a short cluster ends at the first letter in `valuedShort`), `--output file` and
 * `--output=file`. Stops at `--`.
 */
function optionValues(args: readonly ShellWord[], wanted: string, valuedShort: string, long: readonly string[]): ShellWord[] {
  const out: ShellWord[] = [];
  for (let i = 0; i < args.length; i++) {
    const word = args[i] as ShellWord;
    const value = word.value;
    if (value === '--') break;
    if (value.startsWith('--')) {
      const name = long.find((n) => value === `--${n}` || value.startsWith(`--${n}=`));
      if (name === undefined) continue;
      const given = value === `--${name}` ? args[++i] : { ...word, value: value.slice(name.length + 3) };
      if (given !== undefined) out.push(given);
      continue;
    }
    if (!value.startsWith('-') || value === '-') continue;
    for (let j = 1; j < value.length; j++) {
      const ch = value[j] ?? '';
      if (!valuedShort.includes(ch)) continue;
      const attached = value.slice(j + 1);
      const given = attached === '' ? args[++i] : { ...word, value: attached };
      if (wanted.includes(ch) && given !== undefined) out.push(given);
      break;
    }
  }
  return out;
}

const VERBS: Readonly<Record<WriteAction, string>> = {
  write: 'writes to',
  append: 'appends to',
  copy: 'copies into',
  move: 'moves files into',
  link: 'creates a link at',
  install: 'installs into',
  delete: 'deletes',
  create: 'creates',
  download: 'downloads into',
  edit: 'edits',
  unpack: 'unpacks into',
  chmod: 'changes the permissions of',
  chown: 'changes the owner of',
  clone: 'clones into',
  crontab: "replaces the user's",
};

const PLACES: Readonly<Record<PathPlace, string>> = {
  temp: 'a temporary folder outside the skill folder',
  home: 'in the home folder, outside the skill folder',
  parent: 'above the skill folder',
  absolute: 'outside the skill folder',
  system: 'a system location',
  inside: 'inside the skill folder',
  device: 'a device',
  unknown: 'an unknown place',
};

function writeMessage(write: FileWrite): string {
  const { command, action, placed } = write;
  const who = command.name === '' ? 'A redirection' : `\`${label(command.name)}\``;
  const root = command.sudo ? ', as root' : '';
  if (action === 'crontab') return `${who} ${VERBS.crontab} scheduled jobs${root}`;
  const where = placed.sensitive === undefined ? `, ${PLACES[placed.place]}` : ` (${placed.sensitive})`;
  return `${who} ${VERBS[action]} ${label(write.target.value)}${where}${root}`;
}

/**
 * Temporary folders are low; sensitive targets high (critical as root); deleting a whole tree, or
 * changing the permissions or owner of one, recursively is critical.
 */
function writeSeverity(write: FileWrite): Severity {
  const { placed, command } = write;
  if (placed.root === true && recursive(write)) return 'critical';
  if (placed.sensitive !== undefined) return command.sudo ? 'critical' : 'high';
  return placed.place === 'temp' ? 'low' : 'medium';
}

/** `rm -r`/`-R`, or `chmod`/`chown`/`chgrp -R` (`chmod -r` is a mode, not recursion). */
function recursive(write: FileWrite): boolean {
  const base = commandBase(write.command.name);
  const flag = write.action === 'delete' && base === 'rm' ? /^-[a-zA-Z]*[rR]/ : write.action === 'chmod' || write.action === 'chown' ? /^-[a-zA-Z]*R/ : undefined;
  if (flag === undefined) return false;
  return write.command.args.some((w) => w.value === '--recursive' || flag.test(w.value));
}

/** Untrusted text for a message, with invisible characters spelled out, backticks dropped and long text cut. */
function label(text: string): string {
  return cleanLabel(text.replace(/`/g, ''));
}
