import type { Finding } from '../model.ts';
import { CAPABILITY_TOO_LONG_RULE, MAX_CAPABILITY_SOURCE_LENGTH, capabilityFindings, capabilityLimit, capabilityText, cleanLabel } from './capability-report.ts';
import type { Capability, CapabilityHit, CapabilityRule, CapabilityScanOptions } from './capability-report.ts';
import { lexPy } from './py-lex.ts';
import type { PyToken } from './py-lex.ts';
import { buildPyScopes } from './py-scopes.ts';
import type { PyScope, PyScopes } from './py-scopes.ts';

/** A power that Python source can use; the same set as JavaScript, so one grader handles both. */
export type PyCapability = Capability;

/** The capability rules for Python, in the order findings are reported. Ids match the JavaScript rules. */
export const PY_CAPABILITY_RULES: readonly CapabilityRule[] = [
  { id: 'capability.shell', capability: 'shell', severity: 'high', title: 'Runs commands or child processes', rationale: '`subprocess`, `os.system` and the `os.exec*`/`os.spawn*` family give the package everything the user can do in a shell.' },
  { id: 'capability.eval', capability: 'eval', severity: 'high', title: 'Runs code built at runtime', rationale: '`eval`, `exec`, `compile` and `runpy` run code that a reviewer cannot read in the package, and so does loading `pickle` or `marshal` data or calling into `ctypes.pythonapi`.' },
  { id: 'capability.dynamic-load', capability: 'dynamic-load', severity: 'medium', title: 'Loads a module from a computed name', rationale: 'A computed `__import__`, `importlib.import_module`, `sys.modules[…]` or `getattr` on a module, loading a module from a file path, or loading a native library or calling a raw function pointer through `ctypes`, hides which code runs.' },
  { id: 'capability.fs-write', capability: 'fs-write', severity: 'medium', title: 'Writes, moves or deletes files', rationale: 'File writes can plant code, change configs or destroy data outside the tool’s purpose.' },
  { id: 'capability.network', capability: 'network', severity: 'medium', title: 'Makes network connections', rationale: 'Network access is how data leaves the machine; it should match what the tool says it does.' },
  { id: 'capability.env-read', capability: 'env-read', severity: 'low', title: 'Reads environment variables', rationale: 'Environment variables often hold API keys and tokens.' },
];

/** Rule for source longer than {@link MAX_PY_SOURCE_LENGTH}: the rest was not scanned. */
export const PY_TOO_LONG_RULE = CAPABILITY_TOO_LONG_RULE;

/** Only this much of a file is scanned; longer text gets a {@link PY_TOO_LONG_RULE} finding. */
export const MAX_PY_SOURCE_LENGTH = MAX_CAPABILITY_SOURCE_LENGTH;

/** Options for {@link scanPyCapabilities}. */
export type ScanPyOptions = CapabilityScanOptions;

const OS_LIKE = ['os', 'posix', 'nt'];
const each = (roots: readonly string[], names: readonly string[], capability: Capability): [string, Capability][] =>
  roots.flatMap((root) => names.map((name): [string, Capability] => [`${root}.${name}`, capability]));

/** Modules whose use is the capability: importing one is a finding, and so is each call into it. */
const MODULES = new Map<string, Capability>([
  ...['subprocess', 'pty', 'commands', 'popen2', 'pexpect', 'sh', 'plumbum'].map((m): [string, Capability] => [m, 'shell']),
  ['runpy', 'eval'],
  ...['socket', 'ssl', 'requests', 'httpx', 'urllib.request', 'urllib2', 'urllib3', 'http.client', 'http.server', 'httplib', 'httplib2', 'socketserver', 'aiohttp', 'ftplib', 'smtplib', 'poplib', 'imaplib', 'telnetlib', 'xmlrpc.client', 'websocket', 'websockets', 'pycurl', 'paramiko'].map(
    (m): [string, Capability] => [m, 'network'],
  ),
]);

const EXEC = ['execl', 'execle', 'execlp', 'execlpe', 'execv', 'execve', 'execvp', 'execvpe'];
const SPAWN = ['spawnl', 'spawnle', 'spawnlp', 'spawnlpe', 'spawnv', 'spawnve', 'spawnvp', 'spawnvpe'];
const OS_WRITES = ['remove', 'unlink', 'rmdir', 'removedirs', 'rename', 'renames', 'replace', 'mkdir', 'makedirs', 'chmod', 'lchmod', 'chown', 'lchown', 'symlink', 'link', 'truncate', 'utime', 'mkfifo', 'mknod'];
const OS_WRITE_FLAGS = ['O_WRONLY', 'O_RDWR', 'O_APPEND', 'O_CREAT', 'O_TRUNC'];

/** Functions and objects whose use is the capability, whether called, aliased or passed around. */
const NAMES = new Map<string, Capability>([
  ...each(OS_LIKE, ['system', 'popen', 'popen2', 'popen3', 'popen4', 'fork', 'forkpty', 'startfile', 'posix_spawn', 'posix_spawnp', ...EXEC, ...SPAWN], 'shell'),
  ...each(['asyncio'], ['create_subprocess_exec', 'create_subprocess_shell'], 'shell'),
  ...each(['builtins'], ['eval', 'exec', 'compile'], 'eval'),
  ...each(OS_LIKE, ['environ', 'environb', 'getenv', 'getenvb', 'putenv', 'unsetenv'], 'env-read'),
  ...each(OS_LIKE, [...OS_WRITES, ...OS_WRITE_FLAGS], 'fs-write'),
  ...each(['shutil'], ['rmtree', 'copy', 'copy2', 'copyfile', 'copytree', 'copymode', 'copystat', 'move', 'chown', 'make_archive', 'unpack_archive'], 'fs-write'),
  ...each(['tempfile'], ['mkstemp', 'mkdtemp'], 'fs-write'),
  ...each(['urllib'], ['urlopen', 'urlretrieve'], 'network'),
  ...each(['asyncio'], ['open_connection', 'start_server', 'open_unix_connection', 'start_unix_server'], 'network'),
  // Unpickling calls whatever the data names, and `marshal` data is code objects.
  ...each(['pickle', '_pickle', 'cPickle', 'dill', 'cloudpickle'], ['load', 'loads', 'Unpickler'], 'eval'),
  ...each(['marshal'], ['load', 'loads'], 'eval'),
  ['shelve.open', 'eval'],
  ['joblib.load', 'eval'],
  ['pandas.read_pickle', 'eval'],
  ['ctypes.pythonapi', 'eval'],
  ...each(['ctypes'], ['CDLL', 'PyDLL', 'WinDLL', 'OleDLL', 'cdll', 'pydll', 'windll', 'oledll', 'LibraryLoader', 'CFUNCTYPE', 'WINFUNCTYPE', 'PYFUNCTYPE'], 'dynamic-load'),
  ...each(['_ctypes'], ['dlopen', 'LoadLibrary'], 'dynamic-load'),
]);

/** Functions that import a module by name. */
const LOADERS = new Set(['builtins.__import__', 'importlib.__import__', 'importlib.import_module']);
/** Functions that load code from a file path, which a scan of this file cannot follow. */
const FILE_LOADERS = new Set([
  'importlib.util.spec_from_file_location',
  'importlib.machinery.SourceFileLoader',
  'importlib.machinery.SourcelessFileLoader',
  'importlib.machinery.ExtensionFileLoader',
  ...['load_source', 'load_module', 'load_compiled', 'load_dynamic', 'load_package'].map((n) => `imp.${n}`),
  'zipimport.zipimporter',
]);
/** Functions that open a file and take `mode` as their second argument. */
const OPENERS = new Set(['builtins.open', 'io.open', 'codecs.open', 'gzip.open', 'bz2.open', 'lzma.open', 'tarfile.open']);
/** Builtins that matter here; a bare name resolves to them unless an import binds it. */
const BUILTINS = new Set(['eval', 'exec', 'compile', 'open', '__import__', 'getattr', 'vars', 'globals']);
/** Modules on which `getattr` with a computed attribute name can reach a capability. */
const GETATTR_ROOTS = new Set(['builtins', 'os', 'posix', 'nt', 'subprocess', 'importlib', 'shutil', 'pty', 'socket', 'io', 'codecs', 'sys']);
/** Known names by module, so `from m import *` binds them in one step. */
const BY_MODULE = new Map<string, string[]>();
for (const full of [...NAMES.keys(), ...OPENERS, ...LOADERS, ...FILE_LOADERS]) {
  const module = full.slice(0, full.lastIndexOf('.'));
  BY_MODULE.set(module, [...(BY_MODULE.get(module) ?? []), full]);
}
/** Every table name and its dotted prefixes (`os`, `importlib.util`), the builtins and the `getattr` roots: names that can reach a capability. */
const RISKY = new Set([...NAMES.keys(), ...MODULES.keys(), ...OPENERS, ...LOADERS, ...FILE_LOADERS, ...GETATTR_ROOTS, ...[...BUILTINS].map((n) => `builtins.${n}`), 'sys.modules'].flatMap((n) => n.split('.').map((_, k, parts) => parts.slice(0, k + 1).join('.'))));
/** Parts in the longest table name; only this many leading parts of a reference are looked up. */
const MAX_PARTS = Math.max(...[...NAMES.keys(), ...MODULES.keys()].map((n) => n.split('.').length));
/** Keywords after which `(` groups an expression instead of calling something. */
const KEYWORDS = new Set(['and', 'as', 'assert', 'async', 'await', 'case', 'del', 'elif', 'else', 'except', 'for', 'from', 'if', 'in', 'is', 'lambda', 'match', 'not', 'or', 'raise', 'return', 'while', 'with', 'yield']);
const ATTRIBUTE = /^[\p{L}\p{N}_]+$/u;
const MODULE_NAME = /^[\p{L}\p{N}_]+(?:\.[\p{L}\p{N}_]+)*$/u;
/** `pathlib.Path` methods that write; counted only in files that import `pathlib`. */
const PATH_WRITES = new Set(['write_text', 'write_bytes', 'touch', 'unlink', 'rmdir', 'mkdir', 'symlink_to', 'hardlink_to', 'chmod', 'lchmod']);
const MODE_LIKE = /^[rwxabtU+]{1,4}$/;

/**
 * Finds the capabilities a Python file uses, without running it: imports of process, network
 * and `runpy` modules and calls into them; `os.system`, `os.exec*`/`os.spawn*`, `pty`;
 * `eval`/`exec`/`compile`; `open()` with a writing mode (`w`, `a`, `x` or `+`, positional or
 * `mode=`; a computed mode counts), `os`/`shutil` file changes and `pathlib` writes; environment
 * access through `os.environ`, `os.getenv` and `os.putenv`; `pickle`/`marshal` loads and `ctypes`
 * library loads; and `__import__`, `importlib.import_module`, `sys.modules[…]`, `getattr`, `vars`
 * or a `__dict__`/`__builtins__` lookup on a module with a computed name. A
 * literal module name is followed like an import, as are a relative name with a literal `package`
 * and a literal `fromlist`. Import aliases (`import subprocess as sp`, `from os import system as
 * s`), names assigned a module or loader (`o = os`), `__builtins__`, `getattr(mod, "name")`,
 * `mod.__dict__["name"]`, `vars(mod)["name"]`, `globals()["name"]`, `sys.modules["name"]`, the
 * same lookups through `.get("name")`, grouping brackets such as `(os).system` and
 * NFKC-equivalent identifiers resolve to the real name; a starred key in a lookup is a computed
 * name. A name assigned a capability (`run = subprocess.run`, `sh = os.system`, or the same through
 * a lookup) is reported where it is called, and an alias of a process or network function also
 * where it is assigned when its scope calls it. Names follow Python's scopes ({@link buildPyScopes}):
 * an import, assignment, `def` or other binding in a function or comprehension makes the name local
 * there, so it hides a builtin or module only in that scope (`from py_compile import compile`, or a
 * target bound to something unknown); `global` and `nonlocal` declarations are honoured; class
 * bodies are invisible to the functions and comprehensions inside them. Module and class bodies run
 * top to bottom, so there a binding hides a builtin or module only from the start of an unindented
 * body line before any use of that name in the body. Parameters keep the meaning the name has
 * around the function. Comments and strings are ignored; code inside f-string fields is scanned. Findings match
 * {@link scanJsCapabilities}: ordered by rule, then offset, one per rule per line, with the path,
 * 1-based line and the source line as the excerpt.
 */
export function scanPyCapabilities(source: string, options: ScanPyOptions = {}): Finding[] {
  capabilityLimit(options);
  const text = capabilityText(source);
  const hits = new PyScan(lexPy(text), text).run();
  return capabilityFindings(source, text, hits, PY_CAPABILITY_RULES, options);
}

/** A call argument: tokens `[from, to)`, after any `name=` or `*`/`**`. */
interface Arg {
  readonly keyword: string | undefined;
  readonly star: boolean;
  readonly from: number;
  readonly to: number;
}

/** A dotted reference, such as `sp.run` resolved to `subprocess.run`. */
interface Ref {
  qualified: string;
  written: string;
  /** Index of the first token after the reference. */
  next: number;
  /** True when the value is a dict of names (`sys.modules`, `__builtins__`, `vars(m)`, `m.__dict__`), so `.get("name")` looks one up. */
  mapping?: boolean;
}

/** What follows a mapping: `["key"]` or `.get("key", …)`; `key` is undefined when it is computed. */
interface Lookup {
  readonly key: string | undefined;
  /** The key's token range, for `__name__` checks. */
  readonly from: number;
  readonly to: number;
  readonly written: string;
  readonly next: number;
}

class PyScan {
  readonly t: readonly PyToken[];
  readonly match: Int32Array;
  readonly s: PyScopes;
  /**
   * What each scope binds names to, by scope id. In a class body an empty string is a name that
   * the class rebinds to something unknown; a function or comprehension local with no entry is
   * unknown too, so it resolves to nothing.
   */
  readonly bindings: (Map<string, string> | undefined)[] = [];
  /** Names bound by `from m import *`, to their qualified name. */
  readonly starNames = new Map<string, string>();
  readonly loaded = new Set<string>();
  readonly hits: CapabilityHit[] = [];
  /** Tokens inside import statements, which are not references. */
  readonly inImport: Uint8Array;
  readonly text: string;
  /** Names seen so far in the first pass, outside imports, for the module rule in {@link bind}. */
  readonly referenced = new Set<string>();
  /** Names in `del` statements, which can bring back a shadowed builtin. */
  readonly deleted = new Set<string>();
  /** The same two sets for each class body, by scope id. */
  readonly classReferenced = new Map<number, Set<string>>();
  readonly classDeleted = new Map<number, Set<string>>();
  /** Binding slots (see {@link slots}) of bare names called somewhere, such as `run` in `run(x)`. */
  readonly called = new Set<string>();
  /** Aliases waiting for a binding slot, while {@link bindAliases} runs. */
  waiting: Map<string, number[]> | undefined;
  readonly ready: number[] = [];
  /** True while the alias pass follows a reference, so it records no findings and skips loaders. */
  quiet = false;

  constructor(tokens: readonly PyToken[], text: string) {
    this.t = tokens;
    this.text = text;
    this.match = matchBrackets(tokens);
    this.inImport = new Uint8Array(tokens.length);
    this.s = buildPyScopes(tokens, this.match, text);
  }

  run(): CapabilityHit[] {
    this.collectDeleted();
    const aliases: number[] = [];
    for (let i = 0; i < this.t.length; ) {
      const tok = this.t[i];
      const end = tok?.kind !== 'name' ? i + 1 : tok.text === 'import' ? this.importStatement(i) : tok.text === 'from' ? this.fromStatement(i) : i + 1;
      if (end > i + 1 || isName(tok, 'import')) this.inImport.fill(1, i, end);
      else if (tok?.kind === 'name') this.firstPassName(i, tok.text);
      if (tok?.kind === 'name' && this.isAlias(i)) aliases.push(i);
      i = Math.max(end, i + 1);
    }
    this.bindAliases(aliases);
    const pathlib = [...this.loaded].some((m) => m === 'pathlib' || m.startsWith('pathlib.'));
    for (let i = 0; i < this.t.length; ) {
      const tok = this.t[i];
      if (this.inImport[i] === 1 || tok === undefined) i++;
      else if (tok.kind === 'op' && tok.text === '.') i = this.method(i, pathlib);
      else if (tok.kind === 'name' && this.isHead(i)) i = this.reference(i);
      else i++;
    }
    return this.hits;
  }

  /**
   * A name outside imports in the first pass: a class-body target rebinds the name in the class
   * (see {@link bind}), then the name counts as referenced and, when called, its slot as called.
   */
  firstPassName(i: number, name: string): void {
    const scope = this.scopeAt(i);
    const statement = this.s.classTarget[i] ?? -1;
    if (statement >= 0) this.bind(i, '', statement);
    this.referenced.add(name);
    if (scope.kind === 'class') setIn(this.classReferenced, scope.id).add(name);
    if (isOp(this.t[i + 1], '(') && this.isHead(i)) for (const slot of this.slots(i)) this.called.add(slot);
  }

  /** Records the names in `del a, b` statements, for the whole file and for each class body. */
  collectDeleted(): void {
    for (let k = 0; k < this.t.length; k++) {
      if (!isName(this.t[k], 'del')) continue;
      for (let n = k + 1; ; n += 2) {
        const name = this.t[n];
        if (name?.kind !== 'name') break;
        this.deleted.add(name.text);
        const scope = this.scopeAt(n);
        if (scope.kind === 'class') setIn(this.classDeleted, scope.id).add(name.text);
        if (!isOp(this.t[n + 1], ',')) break;
      }
    }
  }

  scopeAt(k: number): PyScope {
    return this.s.scopes[this.s.scopeOf[k] ?? 0] as PyScope;
  }

  /** The scope a binding of the name at token `k` goes into: its own class body, else the scope that owns the name there. */
  bindingScope(k: number): number {
    const scope = this.scopeAt(k);
    return scope.kind === 'class' ? scope.id : (this.s.ownerOf[k] ?? 0);
  }

  /** Keys of the bindings that the name at token `k` can resolve through: its owner's and, in a class body, the class's. */
  slots(k: number): string[] {
    const name = (this.t[k] as { text: string }).text;
    const scope = this.scopeAt(k);
    const owner = `${this.s.ownerOf[k] ?? 0} ${name}`;
    return scope.kind === 'class' ? [`${scope.id} ${name}`, owner] : [owner];
  }

  /** `name = other…` at token `i`: a statement that may assign a bare reference; {@link bindAliases} checks the rest. */
  isAlias(i: number): boolean {
    return isOp(this.t[i + 1], '=') && this.t[i + 2]?.kind === 'name' && isStatementStart(this.t, i);
  }

  /** `import a.b as c, d`; returns the index after the statement. */
  importStatement(i: number): number {
    let k = i + 1;
    for (;;) {
      const name = dotted(this.t, k);
      if (name === undefined) return k;
      const offset = this.t[k]?.offset ?? 0;
      let local = k;
      k = name.next;
      let target = name.qualified.split('.')[0] ?? '';
      const alias = this.t[k + 1];
      if (isName(this.t[k], 'as') && alias?.kind === 'name') {
        local = k + 1;
        target = name.qualified;
        k += 2;
      }
      this.bind(local, target, i);
      this.load(name.qualified, offset);
      if (!isOp(this.t[k], ',')) return k;
      k++;
    }
  }

  /** `from m import a as b, c`, `from m import (a, b)`, `from m import *` and relative imports. */
  fromStatement(i: number): number {
    let k = i + 1;
    let prefix = '';
    for (let tok = this.t[k]; tok?.kind === 'op' && (tok.text === '.' || tok.text === '...'); tok = this.t[++k]) prefix += tok.text;
    const name = isName(this.t[k], 'import') ? undefined : dotted(this.t, k);
    const module = prefix + (name?.qualified ?? '');
    k = name?.next ?? k;
    // `yield from x` and `raise E from x` are not imports.
    if (!isName(this.t[k], 'import') || module === '') return i + 1;
    k++;
    const paren = isOp(this.t[k], '(');
    if (paren) k++;
    if (isOp(this.t[k], '*')) {
      if (prefix === '') {
        for (const full of BY_MODULE.get(module) ?? []) this.starNames.set(full.slice(module.length + 1), full);
        this.load(module, this.t[k]?.offset ?? 0);
      }
      return k + 1;
    }
    k = this.importedNames(module, prefix !== '', k, i);
    return paren && isOp(this.t[k], ')') ? k + 1 : k;
  }

  importedNames(module: string, relative: boolean, from: number, statement: number): number {
    let k = from;
    for (let tok = this.t[k]; tok?.kind === 'name'; tok = this.t[k]) {
      let local = k;
      const alias = this.t[k + 2];
      k++;
      if (isName(this.t[k], 'as') && alias?.kind === 'name') {
        local = k + 1;
        k += 2;
      }
      this.bind(local, `${module}.${tok.text}`, statement);
      if (!relative) {
        this.loaded.add(module);
        this.load(`${module}.${tok.text}`, tok.offset);
      }
      if (!isOp(this.t[k], ',')) break;
      k++;
    }
    return k;
  }

  /**
   * Binds the name at token `k` to `target` in the scope that owns it there (see
   * {@link bindingScope}), unless that would hide a name that can reach a capability where Python
   * would not hide it for sure. In a function or comprehension every binding of a name makes it
   * local, so one that reaches a capability wins over a harmless one. A module or class body runs
   * top to bottom, so there only a binding at the start of an unindented body line (the class
   * body's own indent), before any use of the name in that body and with no `del` of it, may hide
   * one (`from re import compile`); a conditional or late import keeps the capability.
   */
  bind(k: number, target: string, statement = -1): void {
    const name = (this.t[k] as { text: string }).text;
    const id = this.bindingScope(k);
    const scope = this.s.scopes[id] as PyScope;
    const current = scope.kind === 'class' ? this.resolveAt(k) : id === 0 ? this.resolveGlobal(name) : this.bindings[id]?.get(name);
    const hides = current !== undefined && RISKY.has(current) && !RISKY.has(target) && capabilityOf(target) === undefined;
    if (hides && !this.mayHide(scope, name, statement)) return;
    (this.bindings[id] ??= new Map()).set(name, target);
    const list = this.waiting?.get(`${id} ${name}`);
    if (list === undefined) return;
    this.waiting?.delete(`${id} ${name}`);
    for (const alias of list) this.ready.push(alias);
  }

  /** True when a binding at token `statement` may hide what `name` meant before, in a module or class body. */
  mayHide(scope: PyScope, name: string, statement: number): boolean {
    if (scope.kind === 'module') return this.atLineStart(statement) && !this.referenced.has(name) && !this.deleted.has(name);
    if (scope.kind !== 'class') return false;
    return this.atBodyLevel(statement, scope) && this.classReferenced.get(scope.id)?.has(name) !== true && this.classDeleted.get(scope.id)?.has(name) !== true;
  }

  /** True when token `k` starts a line with no indentation. */
  atLineStart(k: number): boolean {
    const offset = this.t[k]?.offset ?? -1;
    const before = this.text[offset - 1];
    return offset === 0 || before === '\n' || before === '\r' || (offset === 1 && before === '\ufeff');
  }

  /** True when token `k` starts a line of the class body at the body's own indent, or the statement after `class C:` on its line. */
  atBodyLevel(k: number, scope: PyScope): boolean {
    if (k < 0) return false;
    const prev = this.t[k - 1];
    if (prev === undefined || prev.kind === 'newline') return this.s.indent[k] === scope.bodyIndent;
    return k - 1 === scope.headerColon;
  }

  /**
   * `o = os`: a name assigned a bare reference to a module, loader or capability becomes an alias
   * in its scope, in any order (an alias can be used in a function above it). The reference is
   * followed through lookups such as `sys.modules.get("os")` and `vars(m)["name"]` but not through
   * loader calls, which bind where they are called. An alias waits for the binding slots its
   * right-hand name resolves through, so each assignment is bound at most once and the pass stays
   * linear. `aliases` holds the token index of each assigned name.
   */
  bindAliases(aliases: readonly number[]): void {
    const waiting = new Map<string, number[]>();
    this.waiting = waiting;
    for (const alias of aliases) {
      if (this.resolveAt(alias + 2) !== undefined) {
        this.ready.push(alias);
        continue;
      }
      for (const slot of this.slots(alias + 2)) {
        const list = waiting.get(slot);
        if (list === undefined) waiting.set(slot, [alias]);
        else list.push(alias);
      }
    }
    const done = new Set<number>();
    for (let alias = this.ready.pop(); alias !== undefined; alias = this.ready.pop()) {
      if (done.has(alias) || this.resolveAt(alias + 2) === undefined) continue;
      done.add(alias);
      this.quiet = true;
      const ref = this.follow(alias + 2);
      this.quiet = false;
      // `path = os.environ["PATH"]` is just a value: only a whole reference becomes an alias.
      if (typeof ref === 'object' && endsStatement(this.t, ref.next)) this.alias(alias, ref);
    }
    this.waiting = undefined;
  }

  /**
   * Binds the name at token `k` to `ref` when `ref` is a namespace, a loader or a capability, such
   * as `run = subprocess.run` or `sh = os.system`, so each use in its scope is reported where it is
   * made. An alias of a function of a process or network module is also reported where it is
   * assigned when the scope calls it, since a bare `run` reads like any other name.
   */
  alias(k: number, ref: Ref): void {
    const { qualified: target, written } = ref;
    const local = (this.t[k] as { text: string }).text;
    const capability = capabilityOf(target);
    const namespace = (RISKY.has(target) && capability === undefined) || MODULES.has(target);
    if (!namespace && (capability === undefined || !(capability.module || NAMES.has(target)))) return;
    this.bind(k, target, k);
    if (namespace || capability?.module !== true || !this.called.has(`${this.bindingScope(k)} ${local}`)) return;
    const shown = root(written) === root(target) ? written : `${written} (${target})`;
    this.hit(capability.capability, this.t[k + 2]?.offset ?? 0, `${local} = ${cleanLabel(shown)}, called as ${local}(…)`);
  }

  /** Records a module or name loaded by name, and the capability it gives. */
  load(name: string, offset: number): void {
    this.loaded.add(name);
    const capability = capabilityOf(name);
    if (capability !== undefined) this.hit(capability.capability, offset, `loads "${cleanLabel(name)}"`);
  }

  /** A name that starts a reference: not an attribute, a definition, or the target of `=`. */
  isHead(i: number): boolean {
    const prev = this.t[i - 1];
    if (isOp(prev, '.') || isName(prev, 'def') || isName(prev, 'class')) return false;
    return !isOp(this.t[i + 1], '=');
  }

  /** What the name at token `k` refers to there: its class body's binding, then its owner's; undefined when unknown or local. */
  resolveAt(k: number): string | undefined {
    const tok = this.t[k];
    if (tok?.kind !== 'name') return undefined;
    const scope = this.scopeAt(k);
    if (scope.kind === 'class') {
      const bound = this.bindings[scope.id]?.get(tok.text);
      if (bound !== undefined) return bound === '' ? undefined : bound;
    }
    const owner = this.s.ownerOf[k] ?? 0;
    if (owner !== 0) return this.bindings[owner]?.get(tok.text) || undefined;
    return this.resolveGlobal(tok.text);
  }

  /** What a module global (or builtin) refers to. */
  resolveGlobal(name: string): string | undefined {
    const bound = this.bindings[0]?.get(name) ?? this.starNames.get(name);
    if (bound !== undefined) return bound;
    if (BUILTINS.has(name)) return `builtins.${name}`;
    return name === '__builtins__' ? 'builtins' : undefined;
  }

  /** Follows the reference starting at name `i` and records what it uses; returns where to continue. */
  reference(i: number): number {
    const ref = this.follow(i);
    if (ref === undefined) return i + 1;
    if (ref === 'done') return this.doneAt;
    this.classify(this.t[i]?.offset ?? 0, ref);
    return ref.next;
  }

  /** Where the last {@link follow} that returned `'done'` stopped. */
  doneAt = 0;

  /**
   * Resolves the reference starting at name `i` through attributes, calls such as `getattr` and
   * lookups such as `.get("name")`; undefined when the name is not one this scan follows, and
   * `'done'` when a step was already reported (see {@link doneAt}).
   */
  follow(i: number): Ref | 'done' | undefined {
    const head = this.t[i];
    const base = this.resolveAt(i);
    if (head?.kind !== 'name' || base === undefined) return undefined;
    let open = i - 1;
    // `(os).system`: a reference alone in grouping brackets goes on after them.
    const ungroup = (r: Ref): Ref => {
      for (; isOp(this.t[open], '(') && this.match[open] === r.next && isGrouping(this.t[open - 1]); open--) {
        r = extend(this.t, { qualified: r.qualified, written: `(${r.written})`, next: r.next + 1 });
      }
      return r;
    };
    let ref = ungroup(extend(this.t, { qualified: base, written: head.text, next: i + 1 }));
    for (;;) {
      const call = isOp(this.t[ref.next], '(') ? this.call(i, ref) : ref.mapping === true ? this.mappingGet(head.offset, ref) : undefined;
      if (call === undefined) break;
      if (call === 'done') {
        this.doneAt = ref.next;
        return 'done';
      }
      ref = ungroup(extend(this.t, call));
    }
    return ref;
  }

  /** A call that continues the reference: loaders, `getattr`, `vars` and `globals`. */
  call(head: number, ref: Ref): Ref | 'done' | undefined {
    const offset = this.t[head]?.offset ?? 0;
    if (LOADERS.has(ref.qualified)) return this.quiet ? undefined : this.loaderCall(head, ref);
    if (ref.qualified === 'builtins.getattr') return this.getattrCall(offset, ref);
    if (ref.qualified === 'builtins.vars') return this.varsCall(offset, ref);
    if (ref.qualified === 'builtins.globals') return this.globalsCall(ref);
    return undefined;
  }

  /**
   * `vars(mod)["name"]` and `vars(mod).get("name")` continue as `mod.name`; a computed name on a
   * module that can reach a capability is a finding, like `getattr`.
   */
  varsCall(offset: number, ref: Ref): Ref | 'done' | undefined {
    const args = callArgs(this.t, this.match, ref.next);
    const [object] = args ?? [];
    if (args?.length !== 1 || object === undefined || object.keyword !== undefined || object.star) return undefined;
    const target = this.simpleRef(object);
    const lookup = this.lookup((this.match[ref.next] ?? -1) + 1);
    if (target === undefined || lookup === undefined) return undefined;
    const written = `vars(${target.written})${lookup.written}`;
    return this.namespaceStep(offset, { ...target, written }, lookup);
  }

  /** `globals()["name"]` and `globals().get("name")` resolve `name` as a bare name would; a computed name is left alone. */
  globalsCall(ref: Ref): Ref | undefined {
    const close = this.match[ref.next] ?? -1;
    const lookup = close === ref.next + 1 ? this.lookup(close + 1) : undefined;
    const qualified = lookup?.key === undefined ? undefined : this.resolveGlobal(lookup.key);
    if (lookup === undefined || qualified === undefined) return undefined;
    return { qualified, written: `${ref.written}()${lookup.written}`, next: lookup.next, mapping: qualified === 'builtins' || qualified === 'sys.modules' };
  }

  /** `.get("name")` on a mapping reference, such as `sys.modules.get("os")` or `__builtins__.get("eval")`. */
  mappingGet(offset: number, ref: Ref): Ref | 'done' | undefined {
    const lookup = isOp(this.t[ref.next], '.') ? this.lookup(ref.next) : undefined;
    if (lookup === undefined) return undefined;
    const written = ref.written + lookup.written;
    if (ref.qualified !== 'sys.modules') return this.namespaceStep(offset, { ...ref, written }, lookup);
    if (lookup.key !== undefined && MODULE_NAME.test(lookup.key)) return { qualified: lookup.key, written, next: lookup.next };
    if (lookup.key === undefined && !isModuleItself(this.t, lookup.from, lookup.to)) {
      this.hit('dynamic-load', offset, `${ref.written}.get(…) with a computed name`);
      return 'done';
    }
    return undefined;
  }

  /** Looks `lookup.key` up in the namespace of `ref`; a computed key on a risky module is a finding. */
  namespaceStep(offset: number, ref: Ref, lookup: Lookup): Ref | 'done' | undefined {
    const { key } = lookup;
    if (key === '__dict__') return { qualified: ref.qualified, written: ref.written, next: lookup.next, mapping: true };
    if (key !== undefined) return ATTRIBUTE.test(key) ? { qualified: `${ref.qualified}.${key}`, written: ref.written, next: lookup.next } : undefined;
    if (!GETATTR_ROOTS.has(ref.qualified.split('.')[0] ?? '')) return undefined;
    this.hit('dynamic-load', offset, `${ref.written} with a computed name`);
    return 'done';
  }

  /** `["key"]` or `.get("key", …)` at token `k`; undefined when neither follows. */
  lookup(k: number): Lookup | undefined {
    if (isOp(this.t[k], '[')) {
      const close = this.match[k] ?? -1;
      if (close < 0) return undefined;
      const key = literal(this.t, { keyword: undefined, star: false, from: k + 1, to: close });
      return { key, from: k + 1, to: close, written: key === undefined ? '[…]' : `["${cleanLabel(key)}"]`, next: close + 1 };
    }
    if (!isOp(this.t[k], '.') || !isName(this.t[k + 1], 'get') || !isOp(this.t[k + 2], '(')) return undefined;
    const close = this.match[k + 2] ?? -1;
    const first = callArgs(this.t, this.match, k + 2)?.[0];
    // `dict.get` takes no keywords; a starred argument is a computed key.
    if (close < 0 || first === undefined || first.keyword !== undefined) return undefined;
    const key = first.star ? undefined : literal(this.t, first);
    return { key, from: first.from, to: first.to, written: key === undefined ? '.get(…)' : `.get("${cleanLabel(key)}")`, next: close + 1 };
  }

  /** Records the capability a resolved reference uses. */
  classify(offset: number, ref: Ref): void {
    const { qualified, written } = ref;
    const called = isOp(this.t[ref.next], '(');
    if (OPENERS.has(qualified) && called) this.openCall(offset, ref);
    else if (LOADERS.has(qualified)) this.hit('dynamic-load', offset, `${written} used as a value, so what it loads cannot be followed`);
    else if (FILE_LOADERS.has(qualified)) this.hit('dynamic-load', offset, `${written} loads code from a file path`);
    else if (ref.mapping === true && isOp(this.t[ref.next], '[') && this.computedKey(ref)) {
      this.hit('dynamic-load', offset, `${written}[…] with a computed name`);
    }
    const capability = capabilityOf(qualified);
    if (capability === undefined || (capability.module && !called)) return;
    // Name the real target only when an alias or a lookup hides it.
    const shown = root(written) === root(qualified) || qualified === `builtins.${written}` ? written : `${written} (${qualified})`;
    this.hit(capability.capability, offset, cleanLabel(shown));
  }

  /**
   * `__import__("x")` and `importlib.import_module("x")`. A literal name loads that module and
   * the reference continues on it (`__import__("os").system`), as does a relative name with a
   * literal `package`; the submodules in a literal `fromlist` are loaded too. A computed name,
   * package or fromlist is a finding. Returns the continued reference, or 'done' after a finding
   * (its arguments are scanned next).
   */
  loaderCall(head: number, ref: Ref): Ref | 'done' {
    const offset = this.t[head]?.offset ?? 0;
    const args = callArgs(this.t, this.match, ref.next) ?? [];
    const first = args.find((a) => !a.star && a.keyword === undefined);
    const given = first === undefined || args[0] !== first ? undefined : literal(this.t, first);
    const importModule = ref.qualified === 'importlib.import_module';
    const name = given === undefined ? undefined : importModule ? this.absolute(given, args) : given;
    const submodules = importModule ? [] : this.fromlist(args);
    if (name === undefined || submodules === undefined) {
      this.hit('dynamic-load', offset, `${ref.written}(…) with a computed name`);
      return 'done';
    }
    this.load(name, offset);
    for (const submodule of submodules) this.load(`${name}.${submodule}`, offset);
    // `__import__("a.b")` returns the top package `a`; `import_module("a.b")` returns `a.b`.
    const top = importModule || name.startsWith('.') ? name : (name.split('.')[0] ?? name);
    const next = (this.match[ref.next] ?? -1) + 1;
    const target = this.t[head - 2];
    // `os = __import__("os")` binds the name like an import.
    if (endsStatement(this.t, next) && isOp(this.t[head - 1], '=') && target?.kind === 'name' && isStatementStart(this.t, head - 2)) this.bind(head - 2, top, head - 2);
    return { qualified: top, written: `${ref.written}("${cleanLabel(name)}")`, next };
  }

  /** `import_module(".b", package="a")` as `a.b`; undefined when the package is not a literal. */
  absolute(name: string, args: readonly Arg[]): string | undefined {
    const level = name.length - name.replace(/^\.+/, '').length;
    if (level === 0) return name;
    const arg = argument(args, 'package', 1);
    const pkg = arg === 'none' || arg === 'computed' ? undefined : literal(this.t, arg);
    if (pkg === undefined || !MODULE_NAME.test(pkg)) return undefined;
    const parts = pkg.split('.');
    const base = parts.slice(0, Math.max(0, parts.length - level + 1)).join('.');
    const rest = name.slice(level);
    return base === '' ? undefined : rest === '' ? base : `${base}.${rest}`;
  }

  /** The literal names in `__import__`'s `fromlist`; undefined when it is computed. */
  fromlist(args: readonly Arg[]): string[] | undefined {
    const arg = argument(args, 'fromlist', 3);
    if (arg === 'none') return [];
    if (arg === 'computed') return undefined;
    if (arg.to === arg.from + 1 && isName(this.t[arg.from], 'None')) return [];
    const open = this.t[arg.from];
    if (!(isOp(open, '[') || isOp(open, '(')) || this.match[arg.from] !== arg.to - 1) return undefined;
    const names: string[] = [];
    for (const item of callArgs(this.t, this.match, arg.from) ?? []) {
      const value = item.keyword === undefined ? literal(this.t, item) : undefined;
      if (value === undefined) return undefined;
      if (value !== '*') names.push(value);
    }
    return names;
  }

  /**
   * `getattr(mod, "name")` continues the reference as `mod.name`. A computed name on a module
   * that can reach a capability is a finding; anything else is left to the normal scan.
   */
  getattrCall(offset: number, ref: Ref): Ref | 'done' | undefined {
    const args = callArgs(this.t, this.match, ref.next);
    const [object, attr] = args ?? [];
    if (object === undefined || attr === undefined || object.keyword !== undefined || object.star || attr.keyword !== undefined) return undefined;
    const target = this.simpleRef(object);
    if (target === undefined) return undefined;
    // A starred attribute (`getattr(os, *names)`) is a computed name.
    const name = attr.star ? undefined : literal(this.t, attr);
    if (name !== undefined && ATTRIBUTE.test(name)) {
      return { qualified: `${target.qualified}.${name}`, written: `getattr(${target.written}, "${name}")`, next: (this.match[ref.next] ?? -1) + 1 };
    }
    if (name !== undefined || !GETATTR_ROOTS.has(target.qualified.split('.')[0] ?? '')) return undefined;
    this.hit('dynamic-load', offset, `getattr(${target.written}, …) with a computed name`);
    return 'done';
  }

  /** A whole argument that is just a resolvable reference, such as `os` or `__builtins__`. */
  simpleRef(arg: Arg): Ref | undefined {
    const head = this.t[arg.from];
    if (head?.kind !== 'name') return undefined;
    const qualified = this.resolveAt(arg.from);
    if (qualified === undefined) return undefined;
    const ref = extend(this.t, { qualified, written: head.text, next: arg.from + 1 });
    return ref.next === arg.to ? ref : undefined;
  }

  /** True when the `[…]` after a mapping reference is a computed name that can reach a capability. */
  computedKey(ref: Ref): boolean {
    const close = this.match[ref.next] ?? -1;
    if (ref.qualified === 'sys.modules') return !isModuleItself(this.t, ref.next + 1, close);
    return GETATTR_ROOTS.has(ref.qualified.split('.')[0] ?? '');
  }

  /** `open(path, "w")`: a writing or computed mode is a file write. */
  openCall(offset: number, ref: Ref): void {
    const args = callArgs(this.t, this.match, ref.next);
    if (args === undefined) return;
    const mode = argument(args, 'mode', 1);
    if (mode === 'none') return;
    const value = mode === 'computed' ? undefined : literal(this.t, mode);
    if (value === undefined) this.hit('fs-write', offset, `${ref.written}(…) with a computed mode`);
    else if (/[wax+]/.test(value.split(':')[0] ?? '')) this.hit('fs-write', offset, `${ref.written}(…, "${cleanLabel(value)}")`);
  }

  /**
   * `.open("w")` on any object (such as a `pathlib.Path`) with a literal writing mode, and
   * `pathlib` write methods in files that import `pathlib`. Returns where to continue.
   */
  method(dot: number, pathlib: boolean): number {
    const name = this.t[dot + 1];
    if (name?.kind !== 'name' || !isOp(this.t[dot + 2], '(')) return dot + 1;
    if (pathlib && PATH_WRITES.has(name.text)) this.hit('fs-write', name.offset, `.${name.text}(…)`);
    if (name.text !== 'open') return dot + 2;
    const args = callArgs(this.t, this.match, dot + 2);
    const mode = args === undefined ? 'none' : argument(args, 'mode', 0);
    const value = mode === 'none' || mode === 'computed' ? undefined : literal(this.t, mode);
    if (value !== undefined && MODE_LIKE.test(value) && /[wax+]/.test(value)) this.hit('fs-write', name.offset, `.open("${value}")`);
    return dot + 2;
  }

  hit(capability: Capability, offset: number, label: string): void {
    if (!this.quiet) this.hits.push({ capability, offset, label });
  }
}

/** The capability of a dotted name: the longest prefix found in {@link NAMES} or {@link MODULES}. */
function capabilityOf(qualified: string): { capability: Capability; module: boolean } | undefined {
  // Only the first parts can match, which keeps a very long `a.b.c…` chain linear.
  const parts = qualified.split('.', MAX_PARTS);
  for (let n = parts.length; n > 0; n--) {
    const prefix = parts.slice(0, n).join('.');
    const name = NAMES.get(prefix);
    if (name !== undefined) return { capability: name, module: false };
    const module = MODULES.get(prefix);
    if (module !== undefined) return { capability: module, module: true };
  }
  return undefined;
}

function setIn(map: Map<number, Set<string>>, key: number): Set<string> {
  let set = map.get(key);
  if (set === undefined) map.set(key, (set = new Set()));
  return set;
}

function root(name: string): string {
  return name.replace(/^\(+/, '').split(/[.[()]/)[0] ?? name;
}

/**
 * Extends a reference over `.name` and `["name"]`; `__dict__` steps are skipped, and
 * `sys.modules["a.b"]` becomes the module `a.b`.
 */
function extend(t: readonly PyToken[], ref: Ref): Ref {
  let { qualified, written, next: k } = ref;
  let mapping = ref.mapping === true || qualified === 'sys.modules' || qualified === 'builtins';
  for (;;) {
    const next = t[k + 1];
    const key = isOp(t[k], '[') && next?.kind === 'string' && next.end >= 0 && isOp(t[k + 2], ']') ? next.value : undefined;
    const modules = qualified === 'sys.modules';
    let step: string;
    if (isOp(t[k], '.') && next?.kind === 'name') {
      // `.get(` on a mapping is a lookup, which the caller follows.
      if (mapping && next.text === 'get' && isOp(t[k + 2], '(')) break;
      step = next.text;
      if (step !== '__dict__') qualified += `.${step}`;
      written += `.${step}`;
      k += 2;
    } else if (key !== undefined && (modules ? MODULE_NAME : ATTRIBUTE).test(key)) {
      // String keys are not NFKC-normalised by Python, unlike identifiers.
      step = key;
      if (modules) qualified = key;
      else if (key !== '__dict__') qualified += `.${key}`;
      written += `["${key}"]`;
      k += 3;
    } else {
      break;
    }
    mapping = step === '__dict__' || qualified === 'sys.modules' || qualified === 'builtins';
  }
  return { qualified, written, next: k, mapping };
}

/** A dotted module name such as `os.path`, starting at token `k`. */
function dotted(t: readonly PyToken[], k: number): Ref | undefined {
  const head = t[k];
  if (head?.kind !== 'name') return undefined;
  let qualified = head.text;
  let next = k + 1;
  for (let name = t[next + 1]; isOp(t[next], '.') && name?.kind === 'name'; name = t[next + 1]) {
    qualified += `.${name.text}`;
    next += 2;
  }
  return { qualified, written: qualified, next };
}

/** Index of each bracket's partner, or -1; one pass with a stack, so argument scans can skip nested calls. */
function matchBrackets(t: readonly PyToken[]): Int32Array {
  const match = new Int32Array(t.length).fill(-1);
  const open: number[] = [];
  t.forEach((tok, k) => {
    if (tok.kind !== 'op') return;
    if (tok.text === '(' || tok.text === '[' || tok.text === '{') open.push(k);
    else if (tok.text === ')' || tok.text === ']' || tok.text === '}') {
      const from = open.pop();
      if (from !== undefined) {
        match[from] = k;
        match[k] = from;
      }
    }
  });
  return match;
}

/** The arguments of the call whose `(` is at `open`, or undefined when the call is not closed. */
function callArgs(t: readonly PyToken[], match: Int32Array, open: number): Arg[] | undefined {
  const close = match[open] ?? -1;
  if (close < 0) return undefined;
  const args: Arg[] = [];
  let start = open + 1;
  for (let k = start; k <= close; k++) {
    if (k === close || isOp(t[k], ',')) {
      if (k > start) args.push(arg(t, start, k));
      start = k + 1;
    } else if (isOp(t[k], '(') || isOp(t[k], '[') || isOp(t[k], '{')) {
      k = Math.max(k, match[k] ?? k);
    }
  }
  return args;
}

function arg(t: readonly PyToken[], from: number, to: number): Arg {
  const first = t[from];
  if (first?.kind === 'name' && isOp(t[from + 1], '=')) return { keyword: first.text, star: false, from: from + 2, to };
  const star = isOp(first, '*') || isOp(first, '**');
  return { keyword: undefined, star, from: star ? from + 1 : from, to };
}

/** The argument named `keyword` or the positional one at `index`; 'computed' when `*args` may hold it. */
function argument(args: readonly Arg[], keyword: string, index: number): Arg | 'none' | 'computed' {
  const named = args.find((a) => a.keyword === keyword);
  if (named !== undefined) return named;
  const positional = args.filter((a) => a.keyword === undefined);
  for (let n = 0; n < positional.length; n++) {
    if (positional[n]?.star) return 'computed';
    if (n === index) return positional[n] ?? 'none';
  }
  return 'none';
}

/** The value of an argument made only of closed constant strings (adjacent ones join, as in Python). */
function literal(t: readonly PyToken[], a: Arg): string | undefined {
  if (a.star || a.from >= a.to) return undefined;
  let value = '';
  for (let k = a.from; k < a.to; k++) {
    const tok = t[k];
    if (tok?.kind !== 'string' || tok.value === undefined || tok.end < 0) return undefined;
    value += tok.value;
  }
  return value;
}

/** True when `(` after `prev` groups an expression rather than calling or subscripting. */
function isGrouping(prev: PyToken | undefined): boolean {
  if (prev === undefined || prev.kind === 'newline') return true;
  if (prev.kind === 'op') return prev.text !== ')' && prev.text !== ']' && prev.text !== '}';
  return prev.kind === 'name' && KEYWORDS.has(prev.text);
}

/** `sys.modules[__name__]` or `sys.modules.get(cls.__module__)`: a module the code already has, a common and harmless lookup. */
function isModuleItself(t: readonly PyToken[], from: number, to: number): boolean {
  const key = dotted(t, from);
  const last = key?.qualified.split('.').at(-1);
  return key !== undefined && key.next === to && (last === '__name__' || last === '__module__');
}

function endsStatement(t: readonly PyToken[], k: number): boolean {
  return k >= t.length || t[k]?.kind === 'newline' || isOp(t[k], ';');
}

function isStatementStart(t: readonly PyToken[], k: number): boolean {
  const prev = t[k - 1];
  return prev === undefined || prev.kind === 'newline' || isOp(prev, ';') || isOp(prev, ':');
}

function isOp(tok: PyToken | undefined, text: string): boolean {
  return tok?.kind === 'op' && tok.text === text;
}

function isName(tok: PyToken | undefined, text: string): boolean {
  return tok?.kind === 'name' && tok.text === text;
}
