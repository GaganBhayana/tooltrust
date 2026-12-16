import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { lexPy } from './py-lex.ts';
import type { PyToken } from './py-lex.ts';
import { buildPyScopes } from './py-scopes.ts';
import type { PyScopes } from './py-scopes.ts';

// Source snippets are inert test strings; nothing here is executed.

/** Pairs each bracket with its partner, -1 when unmatched. */
function brackets(tokens: readonly PyToken[]): Int32Array {
  const match = new Int32Array(tokens.length).fill(-1);
  const open: number[] = [];
  tokens.forEach((tok, k) => {
    if (tok.kind !== 'op') return;
    if (tok.text === '(' || tok.text === '[' || tok.text === '{') open.push(k);
    else if (tok.text === ')' || tok.text === ']' || tok.text === '}') {
      const at = open.pop();
      if (at !== undefined) {
        match[at] = k;
        match[k] = at;
      }
    }
  });
  return match;
}

function scopes(source: string): { tokens: PyToken[]; s: PyScopes } {
  const tokens = lexPy(source);
  return { tokens, s: buildPyScopes(tokens, brackets(tokens), source) };
}

/** `name:scopeKind/ownerKind` for each name token, where the owner is the scope whose local it is. */
function owners(source: string): string[] {
  const { tokens, s } = scopes(source);
  const out: string[] = [];
  tokens.forEach((tok, k) => {
    if (tok.kind !== 'name') return;
    const scope = s.scopes[s.scopeOf[k] ?? 0];
    const owner = s.scopes[s.ownerOf[k] ?? 0];
    out.push(`${tok.text}:${scope?.kind}/${owner?.kind}`);
  });
  return out;
}

/** The locals of each scope, as `kind:a,b`. */
function locals(source: string): string[] {
  return scopes(source).s.scopes.map((scope) => `${scope.kind}:${[...(scope.locals ?? [])].sort().join(',')}`);
}

describe('buildPyScopes', () => {
  it('builds the scope tree with parents and body indents', () => {
    const { s } = scopes('class A:\n  def m(self):\n      return [x for x in y]\ndef g(): pass');
    assert.deepEqual(
      s.scopes.map((scope) => [scope.kind, scope.parent?.kind, scope.bodyIndent]),
      [['module', undefined, 0], ['class', 'module', 2], ['function', 'class', 6], ['comprehension', 'function', -1], ['function', 'module', -1]],
    );
  });

  it('runs decorators, defaults and the first iterable in the enclosing scope', () => {
    assert.deepEqual(owners('@d\ndef f(a=b):\n    return [c for c in e]'), [
      'd:module/module', 'def:module/module', 'f:module/module', 'a:module/module', 'b:module/module',
      'return:function/module', 'c:comprehension/comprehension', 'for:comprehension/module', 'c:comprehension/comprehension', 'in:comprehension/module', 'e:function/module',
    ]);
  });

  it('honours global and nonlocal, and skips class bodies for nested scopes', () => {
    const source = 'def f():\n    x = 1\n    def g():\n        nonlocal x\n        global y\n        y = x\nclass C:\n    z = 1\n    def m(self):\n        return z';
    const names = owners(source).filter((n) => /^[xyz]:/.test(n));
    assert.deepEqual(names, ['x:function/function', 'x:function/function', 'y:function/module', 'y:function/module', 'x:function/function', 'z:class/module', 'z:function/module']);
  });

  it('ends a body at a line no deeper than its header, counting from the last form feed', () => {
    assert.deepEqual(owners('def f():\n    a = 1\n\fa\n'), ['def:module/module', 'f:module/module', 'a:function/function', 'a:module/module']);
    assert.deepEqual(owners('def f():\n    a = 1\n\f    a\n'), ['def:module/module', 'f:module/module', 'a:function/function', 'a:function/function']);
  });

  it('binds := around a comprehension but not out of a lambda body', () => {
    assert.deepEqual(locals('def f():\n    [(a := v) for v in w]'), ['module:f', 'function:a', 'comprehension:v']);
    assert.deepEqual(locals('def f():\n    g = lambda: (a := 0)\n    h = lambda: [(b := v) for v in w]'), ['module:f', 'function:g,h', 'comprehension:v']);
    assert.deepEqual(locals('def f():\n    g = lambda x=(a := 0): x\n    h = (lambda: 0, (b := 1))\n    k = {lambda: 0: (c := 2)}'), ['module:f', 'function:a,b,c,g,h,k']);
  });

  it('finds assignment targets, but not f-string fields or grouped attributes and subscripts', () => {
    assert.deepEqual(locals('def f():\n    (a, b) = [c, *d] = e\n    *g, = h\n    i: int\n    j += 1'), ['module:f', 'function:a,b,c,d,g,i,j']);
    assert.deepEqual(locals('def f():\n    s = f"{a=}" + f"{b = }"\n    x, (c).y, (d)[0], (e)(1).z = w'), ['module:f', 'function:s,x']);
    assert.deepEqual(locals('def f():\n    ((a)) = 1\n    (((b)).c) = 2'), ['module:f', 'function:a']);
  });

  it('returns only the module scope for empty input', () => {
    assert.deepEqual(locals(''), ['module:']);
  });
});
