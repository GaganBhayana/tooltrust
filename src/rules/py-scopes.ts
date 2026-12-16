import type { PyToken } from './py-lex.ts';

/** What kind of block a {@link PyScope} is. Lambdas get none: their parameters do not shadow (see {@link buildPyScopes}). */
export type PyScopeKind = 'module' | 'function' | 'class' | 'comprehension';

/** One Python scope. The sets are created on first use, since most scopes bind few names. */
export interface PyScope {
  readonly id: number;
  readonly kind: PyScopeKind;
  readonly parent: PyScope | undefined;
  /** Indent of the first body line: 0 for the module, -1 for an inline body (`def f(): …`) or a comprehension. */
  bodyIndent: number;
  /** Token index of the `:` that ends a `def` or `class` header, or -1. */
  readonly headerColon: number;
  /** Names bound anywhere in the scope: assignment, `for` and `as` targets, imports, `def`, `class`, `del` and `:=`. */
  locals: Set<string> | undefined;
  globals: Set<string> | undefined;
  nonlocals: Set<string> | undefined;
  readonly children: PyScope[];
}

/** The scopes of a token stream, from {@link buildPyScopes}. */
export interface PyScopes {
  /** Every scope; index 0 is the module and each scope's id is its index. */
  readonly scopes: readonly PyScope[];
  /**
   * The scope each token runs in. Header tokens (decorators, name, parameters and their defaults)
   * run in the enclosing scope, and so does a comprehension's first iterable.
   */
  readonly scopeOf: Int32Array;
  /**
   * For each name token, the id of the function or comprehension scope whose local it is, or 0 when
   * it is a module global (or a builtin). Class bodies are skipped, as Python skips them for nested
   * scopes; a token in a class body checks its own class first.
   */
  readonly ownerOf: Int32Array;
  /** The indent of each token that starts a logical line, or -1. */
  readonly indent: Int32Array;
  /** For an assignment, `def` or `class` target in a class body: the token that starts its statement; -1 elsewhere. */
  readonly classTarget: Int32Array;
}

const ASSIGN_OPS = new Set(['=', '+=', '-=', '*=', '/=', '//=', '%=', '**=', '@=', '&=', '|=', '^=', '>>=', '<<=']);
const KEYWORDS = new Set([
  'False', 'None', 'True', 'and', 'as', 'assert', 'async', 'await', 'break', 'class', 'continue', 'def', 'del', 'elif', 'else', 'except',
  'finally', 'for', 'from', 'global', 'if', 'import', 'in', 'is', 'lambda', 'nonlocal', 'not', 'or', 'pass', 'raise', 'return', 'try', 'while', 'with', 'yield',
]);
/** Statements whose header ends at a `:`, after which a simple statement may follow on the same line. */
const HEADERS = new Set(['if', 'elif', 'else', 'while', 'for', 'try', 'except', 'finally', 'with']);
/** Tokens after `match` or `case` that make it a plain name rather than a soft keyword. */
const NOT_SOFT = new Set(['=', ':', '.', ',', ')', ']', '}', ';', ...ASSIGN_OPS]);

/** A frame of the scope walk: an indented body, an inline body, a comprehension, or a comprehension's first iterable. */
interface Frame {
  readonly scope: PyScope;
  readonly kind: 'block' | 'inline' | 'comp' | 'iter';
  /** Header indent for a block; last token for a comprehension; end (exclusive) for an iterable. */
  readonly end: number;
  readonly iterStart: number;
  readonly iterEnd: number;
}

/**
 * Works out Python's scopes from tokens, without running anything: function bodies (`def`), class
 * bodies and comprehensions, by indentation and brackets, and which scope owns each name. A name
 * is local to a function or comprehension when the scope binds it anywhere (assignment, augmented
 * or annotated assignment, `for`/`with`/`except`/`import … as` targets, `import`, `def`, `class`,
 * `del`, or `:=`, which binds in the scope around a comprehension), unless the scope declares it
 * `global` or `nonlocal`; a `global` declaration also reaches nested scopes, as in Python.
 * Parameters are left out on purpose: a parameter keeps the meaning the name has around the
 * function, because a caller may pass the module or builtin itself (`def f(os=os)`); so lambdas,
 * whose only other bindings would be `:=`, are not scopes here, and a `:=` in a lambda body binds
 * nothing (it would bind in the lambda). Class bodies run top to bottom, so
 * the caller decides what a class binding hides ({@link PyScopes.classTarget}). Time is linear in
 * the number of tokens, and nothing recurses on the call stack.
 */
export function buildPyScopes(tokens: readonly PyToken[], match: Int32Array, text: string): PyScopes {
  return new ScopeBuilder(tokens, match, text).run();
}

class ScopeBuilder {
  readonly t: readonly PyToken[];
  readonly match: Int32Array;
  readonly text: string;
  readonly scopes: PyScope[] = [];
  readonly scopeOf: Int32Array;
  readonly ownerOf: Int32Array;
  readonly indent: Int32Array;
  readonly classTarget: Int32Array;
  /** The `:` tokens that end a compound statement header, after which a statement may start. */
  readonly headerColon: Uint8Array;
  /** Tokens inside a lambda body, where `:=` binds in the lambda (see {@link lambdaBodies}). */
  lambdaBody: Uint8Array = new Uint8Array(0);

  constructor(tokens: readonly PyToken[], match: Int32Array, text: string) {
    this.t = tokens;
    this.match = match;
    this.text = text;
    this.scopeOf = new Int32Array(tokens.length);
    this.ownerOf = new Int32Array(tokens.length);
    this.indent = new Int32Array(tokens.length).fill(-1);
    this.classTarget = new Int32Array(tokens.length).fill(-1);
    this.headerColon = new Uint8Array(tokens.length);
    this.scope('module', undefined, -1).bodyIndent = 0;
  }

  run(): PyScopes {
    this.assignScopes();
    this.lambdaBodies();
    this.collectBinders();
    this.resolveOwners();
    const { scopes, scopeOf, ownerOf, indent, classTarget } = this;
    return { scopes, scopeOf, ownerOf, indent, classTarget };
  }

  scope(kind: PyScopeKind, parent: PyScope | undefined, headerColon: number): PyScope {
    const scope: PyScope = { id: this.scopes.length, kind, parent, bodyIndent: -1, headerColon, locals: undefined, globals: undefined, nonlocals: undefined, children: [] };
    this.scopes.push(scope);
    parent?.children.push(scope);
    return scope;
  }

  /** Gives every token its scope in one pass, closing indented bodies when a line is not indented past their header. */
  assignScopes(): void {
    const { t } = this;
    const module = this.scopes[0] as PyScope;
    const compFor = this.comprehensionFors();
    const frames: Frame[] = [];
    let pending: { at: number; frame: Frame } | undefined;
    let lineIndent = 0;
    for (let k = 0; k < t.length; k++) {
      const tok = t[k] as PyToken;
      if (tok.kind !== 'newline' && (k === 0 || t[k - 1]?.kind === 'newline')) {
        lineIndent = this.indentOf(tok.offset);
        this.indent[k] = lineIndent;
        for (let top = frames.at(-1); top?.kind === 'block' && lineIndent <= top.end; top = frames.at(-1)) frames.pop();
        const top = frames.at(-1);
        if (top?.kind === 'block' && top.scope.bodyIndent < 0) top.scope.bodyIndent = lineIndent;
      }
      if (pending?.at === k) {
        frames.push(pending.frame);
        pending = undefined;
      }
      for (let top = frames.at(-1); top !== undefined && ((top.kind === 'comp' && k > top.end) || (top.kind === 'iter' && k >= top.end)); top = frames.at(-1)) frames.pop();
      const top = frames.at(-1);
      if (top?.kind === 'comp' && k === top.iterStart && top.iterStart < top.iterEnd) {
        frames.push({ scope: top.scope.parent ?? module, kind: 'iter', end: top.iterEnd, iterStart: -1, iterEnd: -1 });
      }
      if (tok.kind === 'newline') {
        for (let last = frames.at(-1); last?.kind === 'inline'; last = frames.at(-1)) frames.pop();
      }
      const current = frames.at(-1)?.scope ?? module;
      this.scopeOf[k] = current.id;
      if ((compFor[k] ?? -1) >= 0) frames.push(this.comprehension(k, compFor[k] ?? -1, current));
      else if (this.isDefinition(k)) pending = this.definition(k, current, lineIndent) ?? pending;
    }
  }

  /**
   * The indent of a line whose first token is at `offset`: the blanks before it, counted from the
   * last form feed, since CPython resets the column there (a leading BOM is not a blank, so it does
   * not count).
   */
  indentOf(offset: number): number {
    let start = offset;
    while (start > 0 && ' \t\v'.includes(this.text[start - 1] ?? '\n')) start--;
    return offset - start;
  }

  /** For each opening bracket, the first `for` directly inside it (which makes it a comprehension), or -1. */
  comprehensionFors(): Int32Array {
    const { t } = this;
    const first = new Int32Array(t.length).fill(-1);
    const open: number[] = [];
    t.forEach((tok, k) => {
      if (tok.kind === 'op' && (tok.text === '(' || tok.text === '[' || tok.text === '{')) open.push(k);
      else if (tok.kind === 'op' && (tok.text === ')' || tok.text === ']' || tok.text === '}')) open.pop();
      else if (tok.kind === 'name' && tok.text === 'for' && open.length > 0) {
        const top = open.at(-1) ?? -1;
        if (first[top] === -1) first[top] = k;
      }
    });
    return first;
  }

  /**
   * The comprehension opened by the bracket at `open`: its `for` targets are its locals, and its
   * first iterable (after the first `in`, up to the next `for`, `async` or `if`) runs outside it.
   */
  comprehension(open: number, firstFor: number, parent: PyScope): Frame {
    const { t } = this;
    const close = (this.match[open] ?? -1) >= 0 ? (this.match[open] ?? -1) : t.length;
    const scope = this.scope('comprehension', parent, -1);
    let iterStart = -1;
    let iterEnd = close;
    for (let j = firstFor; j < close; ) {
      const tok = t[j];
      if (iterStart >= 0 && iterEnd === close && j >= iterStart && tok?.kind === 'name' && (tok.text === 'for' || tok.text === 'async' || tok.text === 'if')) iterEnd = j;
      if (isName(tok, 'for')) {
        j = this.forTargets(j + 1, close, scope);
        if (iterStart < 0) iterStart = j + 1;
        j++;
      } else if (isOpener(tok)) {
        const end = this.match[j] ?? -1;
        j = end < 0 ? close : end + 1;
      } else {
        j++;
      }
    }
    return { scope, kind: 'comp', end: close, iterStart, iterEnd };
  }

  /** Adds the names between `for` and its `in` (at bracket depth 0) to `scope`; returns the index of the `in`, or `end`. */
  forTargets(from: number, end: number, scope: PyScope): number {
    let depth = 0;
    for (let j = from; j < end; j++) {
      const tok = this.t[j];
      if (isOpener(tok)) depth++;
      else if (isCloser(tok)) depth--;
      else if (depth <= 0 && isName(tok, 'in')) return j;
      else if (this.isTargetName(j)) addTo(scope, 'locals', (tok as { text: string }).text);
    }
    return end;
  }

  /** True when token `k` is `def` or `class` starting a statement and followed by a name. */
  isDefinition(k: number): boolean {
    const tok = this.t[k];
    if (!(isName(tok, 'def') || isName(tok, 'class')) || this.t[k + 1]?.kind !== 'name') return false;
    const prev = this.t[k - 1];
    return prev === undefined || prev.kind === 'newline' || (isName(prev, 'async') && isName(tok, 'def'));
  }

  /** Opens a function or class scope after the header colon of the definition at `k`, as an indented or inline body. */
  definition(k: number, parent: PyScope, lineIndent: number): { at: number; frame: Frame } | undefined {
    const colon = this.headerEnd(k + 2);
    if (colon < 0) return undefined;
    this.headerColon[colon] = 1;
    const scope = this.scope(isName(this.t[k], 'def') ? 'function' : 'class', parent, colon);
    const after = this.t[colon + 1];
    const kind = after === undefined || after.kind === 'newline' ? 'block' : 'inline';
    return { at: colon + 1, frame: { scope, kind, end: lineIndent, iterStart: -1, iterEnd: -1 } };
  }

  /** The `:` that ends a header starting at `from`, skipping brackets; -1 when the logical line ends first. */
  headerEnd(from: number): number {
    for (let j = from; j < this.t.length; j++) {
      const tok = this.t[j];
      if (tok === undefined || tok.kind === 'newline' || isOp(tok, ';')) return -1;
      if (isOpener(tok)) {
        j = this.match[j] ?? -1;
        if (j < 0) return -1;
      } else if (isOp(tok, ':')) {
        return j;
      }
    }
    return -1;
  }

  /**
   * Marks the tokens of every lambda body: from the lambda's own `:` up to a `,`, `:`, `for` or
   * `async` at the lambda's bracket depth, the bracket that closes around it, or the end of the
   * statement. Parameter defaults are outside the body, as they run around the lambda.
   */
  lambdaBodies(): void {
    const { t } = this;
    const body = new Uint8Array(t.length);
    const lambdas: { depth: number; open: boolean }[] = [];
    let depth = 0;
    let open = 0;
    const close = (atDepth: number): void => {
      for (let top = lambdas.at(-1); top !== undefined && top.depth >= atDepth && top.open; top = lambdas.at(-1)) {
        lambdas.pop();
        open--;
      }
    };
    for (let k = 0; k < t.length; k++) {
      const tok = t[k] as PyToken;
      if (tok.kind === 'newline' || (depth === 0 && isOp(tok, ';'))) {
        lambdas.length = 0;
        open = 0;
      } else if (isOpener(tok)) {
        depth++;
      } else if (isCloser(tok)) {
        while ((lambdas.at(-1)?.depth ?? -1) >= depth) if (lambdas.pop()?.open === true) open--;
        depth = Math.max(0, depth - 1);
      } else if (isOp(tok, ',') || isName(tok, 'for') || isName(tok, 'async')) {
        close(depth);
      } else if (isOp(tok, ':')) {
        close(depth);
        const top = lambdas.at(-1);
        if (top?.depth === depth && !top.open) {
          top.open = true;
          open++;
          continue;
        }
      } else if (isName(tok, 'lambda')) {
        lambdas.push({ depth, open: false });
      }
      if (open > 0) body[k] = 1;
    }
    this.lambdaBody = body;
  }

  /** Records the names each scope binds, statement by statement, plus `as`, `:=`, `def` and `class` targets anywhere. */
  collectBinders(): void {
    const { t } = this;
    for (let k = 0; k < t.length; k++) {
      const tok = t[k];
      if (this.isStatementStart(k) && (isOp(tok, '(') || isOp(tok, '[') || isOp(tok, '*'))) this.assignment(k);
      if (tok?.kind !== 'name') continue;
      const next = t[k + 1];
      if (isOp(next, ':=') && !isOp(t[k - 1], '.') && this.lambdaBody[k] !== 1) addTo(this.functionLike(this.scopeOf[k] ?? 0), 'locals', tok.text);
      if (tok.text === 'as' && next?.kind === 'name') this.local(k + 1, -1);
      if (this.isDefinition(k)) this.local(k + 1, isName(t[k - 1], 'async') ? k - 1 : k);
      if (this.isStatementStart(k)) this.statement(k);
    }
  }

  /** The scope `:=` binds in: the nearest one that is not a comprehension. */
  functionLike(id: number): PyScope {
    let scope = this.scopes[id] as PyScope;
    while (scope.kind === 'comprehension' && scope.parent !== undefined) scope = scope.parent;
    return scope;
  }

  /** Marks the name at `k` as bound in its scope; `statement` is set for assignment and definition targets, which class bodies track. */
  local(k: number, statement: number): void {
    const tok = this.t[k];
    if (tok?.kind !== 'name' || KEYWORDS.has(tok.text)) return;
    const scope = this.scopes[this.scopeOf[k] ?? 0] as PyScope;
    addTo(scope, 'locals', tok.text);
    if (statement >= 0 && scope.kind === 'class') this.classTarget[k] = statement;
  }

  isStatementStart(k: number): boolean {
    const prev = this.t[k - 1];
    return prev === undefined || prev.kind === 'newline' || isOp(prev, ';') || this.headerColon[k - 1] === 1;
  }

  /** Binders of the simple or compound statement starting at name token `k`. */
  statement(k: number): void {
    const tok = this.t[k] as { text: string };
    const word = tok.text;
    if (word === 'import' || word === 'from') this.importNames(k);
    else if (word === 'global' || word === 'nonlocal') this.declare(k, word === 'global' ? 'globals' : 'nonlocals');
    else if (word === 'del') this.deleted(k);
    else if (this.isHeader(k)) {
      const colon = this.headerEnd(k + 1);
      if (colon >= 0) this.headerColon[colon] = 1;
      const loop = word === 'for' ? k : word === 'async' && isName(this.t[k + 1], 'for') ? k + 1 : -1;
      if (loop >= 0) this.forTargets(loop + 1, colon < 0 ? this.t.length : colon, this.scopes[this.scopeOf[k] ?? 0] as PyScope);
    } else if (word !== 'def' && word !== 'class') {
      this.assignment(k);
    }
  }

  /** True for a compound statement header other than `def` and `class`, including the soft keywords `match` and `case`. */
  isHeader(k: number): boolean {
    const word = (this.t[k] as { text: string }).text;
    const next = this.t[k + 1];
    if (HEADERS.has(word)) return true;
    if (word === 'async') return isName(next, 'for') || isName(next, 'with');
    if (word !== 'match' && word !== 'case') return false;
    if (next === undefined || next.kind === 'newline' || (next.kind === 'op' && NOT_SOFT.has(next.text))) return false;
    return this.headerEnd(k + 1) >= 0;
  }

  /** `import a.b as c, d` binds `c` and `d`; `from m import (x as y, z)` binds `y` and `z`. */
  importNames(k: number): void {
    const { t } = this;
    let j = k + 1;
    if (isName(t[k], 'from')) {
      while (j < t.length && !isName(t[j], 'import') && t[j]?.kind !== 'newline' && !isOp(t[j], ';')) j++;
      if (!isName(t[j], 'import')) return;
      j++;
      if (isOp(t[j], '(')) j++;
      for (; t[j]?.kind === 'name'; j++) {
        const alias = isName(t[j + 1], 'as') ? j + 2 : j;
        this.local(alias, -1);
        j = alias + 1;
        if (!isOp(t[j], ',')) return;
      }
      return;
    }
    for (; t[j]?.kind === 'name'; j++) {
      const first = j;
      while (isOp(t[j + 1], '.') && t[j + 2]?.kind === 'name') j += 2;
      const alias = isName(t[j + 1], 'as') ? j + 2 : first;
      this.local(alias, -1);
      j = Math.max(j, alias) + 1;
      if (!isOp(t[j], ',')) return;
    }
  }

  /** `global a, b` and `nonlocal a, b`. */
  declare(k: number, set: 'globals' | 'nonlocals'): void {
    const scope = this.scopes[this.scopeOf[k] ?? 0] as PyScope;
    for (let j = k + 1; this.t[j]?.kind === 'name'; j += 2) {
      addTo(scope, set, (this.t[j] as { text: string }).text);
      if (!isOp(this.t[j + 1], ',')) return;
    }
  }

  /** `del a, b[0], c.d` binds `a` (deleting a local still makes it local). */
  deleted(k: number): void {
    for (let j = k + 1; j < this.t.length && this.t[j]?.kind !== 'newline' && !isOp(this.t[j], ';'); j++) {
      if (isOpener(this.t[j])) {
        j = this.match[j] ?? -1;
        if (j < 0) return;
      } else if (this.isTargetName(j)) {
        this.local(j, -1);
      }
    }
  }

  /**
   * Targets of an assignment statement starting at `k`: the names before each `=` (or augmented
   * `+=` …) at bracket depth 0, including inside tuple and list brackets but not subscripts, calls,
   * attributes or annotations; `x: int` alone binds `x`. A grouped name followed by an attribute,
   * call or subscript (`(os).y = 1`) is not a target, and neither is code in f-string fields
   * (`f"{x=}"`). A `lambda` ends the targets, since any `=` after it is a parameter default.
   */
  assignment(k: number): void {
    const { t } = this;
    if (this.isTargetName(k) && isOp(t[k + 1], ':')) this.local(k, k);
    const grouping: { group: boolean; segment: number }[] = [];
    let plain = 0;
    let annotated = false;
    let segment: number[] = [];
    for (let j = k; j < t.length; j++) {
      const tok = t[j] as PyToken;
      if (tok.kind === 'newline' || (grouping.length === 0 && isOp(tok, ';'))) return;
      if (tok.kind === 'string') {
        while ((t[j + 1]?.offset ?? Infinity) < tok.end) j++;
      } else if (isOpener(tok)) {
        const group = isOp(tok, '(') || isOp(tok, '[') ? isGroupingOpen(t[j - 1]) : false;
        grouping.push({ group, segment: segment.length });
        if (!group) plain++;
      } else if (isCloser(tok)) {
        const open = grouping.pop();
        if (open?.group === false) plain--;
        if (open?.group === true && isTrailer(t[j + 1])) segment.length = Math.min(segment.length, open.segment);
      } else if (grouping.length === 0 && isName(tok, 'lambda')) {
        return;
      } else if (grouping.length === 0 && isOp(tok, ':')) {
        annotated = true;
      } else if (grouping.length === 0 && tok.kind === 'op' && ASSIGN_OPS.has(tok.text)) {
        for (const target of segment) this.local(target, k);
        segment = [];
        annotated = false;
      } else if (!annotated && plain === 0 && this.isTargetName(j)) {
        segment.push(j);
      }
    }
  }

  /** A name that can be a binding target: not a keyword, an attribute, or the object of an attribute, call or subscript. */
  isTargetName(j: number): boolean {
    const tok = this.t[j];
    if (tok?.kind !== 'name' || KEYWORDS.has(tok.text) || isOp(this.t[j - 1], '.')) return false;
    const next = this.t[j + 1];
    return !(isOp(next, '.') || isOp(next, '(') || isOp(next, '['));
  }

  /**
   * Finds the owner of every name token with one depth-first walk over the scope tree, keeping a
   * stack of owning scopes per name, so each lookup is constant time however deep scopes nest.
   */
  resolveOwners(): void {
    const { t, scopes, scopeOf } = this;
    const start = new Int32Array(scopes.length + 1);
    for (let k = 0; k < t.length; k++) {
      const at = (scopeOf[k] ?? 0) + 1;
      if (t[k]?.kind === 'name') start[at] = (start[at] ?? 0) + 1;
    }
    for (let s = 0; s < scopes.length; s++) start[s + 1] = (start[s + 1] ?? 0) + (start[s] ?? 0);
    const fill = start.slice(0, scopes.length);
    const byScope = new Int32Array(start[scopes.length] ?? 0);
    for (let k = 0; k < t.length; k++) {
      const scope = scopeOf[k] ?? 0;
      const at = fill[scope] ?? 0;
      if (t[k]?.kind !== 'name') continue;
      byScope[at] = k;
      fill[scope] = at + 1;
    }

    const owners = new Map<string, number[]>();
    const walk: { scope: PyScope; child: number; pushed: string[] }[] = [];
    const enter = (scope: PyScope): void => {
      const pushed: string[] = [];
      const push = (name: string, owner: number): void => {
        const stack = owners.get(name);
        if (stack === undefined) owners.set(name, [owner]);
        else stack.push(owner);
        pushed.push(name);
      };
      if (scope.kind === 'function' || scope.kind === 'comprehension') {
        for (const name of scope.globals ?? []) push(name, 0);
        for (const name of scope.locals ?? []) if (!scope.globals?.has(name) && !scope.nonlocals?.has(name)) push(name, scope.id);
      }
      for (let n = start[scope.id] ?? 0; n < (start[scope.id + 1] ?? 0); n++) {
        const k = byScope[n] ?? 0;
        this.ownerOf[k] = owners.get((t[k] as { text: string }).text)?.at(-1) ?? 0;
      }
      walk.push({ scope, child: 0, pushed });
    };
    enter(scopes[0] as PyScope);
    for (let top = walk.at(-1); top !== undefined; top = walk.at(-1)) {
      const child = top.scope.children[top.child++];
      if (child !== undefined) {
        enter(child);
        continue;
      }
      for (const name of top.pushed) owners.get(name)?.pop();
      walk.pop();
    }
  }
}

function addTo(scope: PyScope, set: 'locals' | 'globals' | 'nonlocals', name: string): void {
  (scope[set] ??= new Set()).add(name);
}

/** True when an opening bracket after `prev` groups or builds a tuple or list rather than calling or subscripting. */
function isGroupingOpen(prev: PyToken | undefined): boolean {
  if (prev === undefined || prev.kind === 'newline') return true;
  if (prev.kind === 'op') return prev.text !== ')' && prev.text !== ']' && prev.text !== '}';
  return prev.kind === 'name' && KEYWORDS.has(prev.text);
}

/** True for a `.`, `(` or `[` that makes the expression before it an attribute, call or subscript. */
function isTrailer(tok: PyToken | undefined): boolean {
  return isOp(tok, '.') || isOp(tok, '(') || isOp(tok, '[');
}

function isOpener(tok: PyToken | undefined): boolean {
  return tok?.kind === 'op' && (tok.text === '(' || tok.text === '[' || tok.text === '{');
}

function isCloser(tok: PyToken | undefined): boolean {
  return tok?.kind === 'op' && (tok.text === ')' || tok.text === ']' || tok.text === '}');
}

function isOp(tok: PyToken | undefined, text: string): boolean {
  return tok?.kind === 'op' && tok.text === text;
}

function isName(tok: PyToken | undefined, text: string): boolean {
  return tok?.kind === 'name' && tok.text === text;
}
