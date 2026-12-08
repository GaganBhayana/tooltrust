import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { decodePy, lexPy } from './py-lex.ts';
import type { PyToken } from './py-lex.ts';

/** Tokens as short strings: names and ops as written, `S(value)` for strings, `N` for numbers, `NL` for line ends. */
const show = (source: string) =>
  lexPy(source).map((t: PyToken) => (t.kind === 'name' || t.kind === 'op' ? t.text : t.kind === 'string' ? `S(${t.value ?? '?'})` : t.kind === 'number' ? 'N' : 'NL'));

describe('lexPy', () => {
  it('drops comments and keeps strings as one token', () => {
    assert.deepEqual(show("a = 'x # y'  # eval(z)\nb(1)"), ['a', '=', 'S(x # y)', 'NL', 'b', '(', 'N', ')']);
  });

  it('reads string prefixes and triple quotes, and records where strings start and close', () => {
    assert.deepEqual(show("rb'\\x41' + b'\\x41' + '''a\n'b'\n''' + if\"z\""), ['S(\\x41)', '+', 'S(A)', '+', "S(a\n'b'\n)", '+', 'if', 'S(z)']);
    assert.deepEqual(lexPy("x = 'ab'")[2], { kind: 'string', offset: 4, end: 7, value: 'ab' });
    assert.deepEqual(lexPy("x = 'open\ny")[2], { kind: 'string', offset: 4, end: -1, value: 'open' });
  });

  it('tokenises f-string fields as code, but not their text or format spec', () => {
    assert.deepEqual(show('f"a {b(c)!r:>{w}} {{d}}" e'), ['S(?)', 'b', '(', 'c', ')', '!', 'r', 'w', 'e']);
    assert.deepEqual(show("f'{{d}}'"), ['S({d})']);
  });

  it('skips escapes in a format spec and reads `{{` after a nested field as text, as CPython does', () => {
    assert.deepEqual(show("f'{x:\\'}' + eval"), ['S(?)', 'x', '+', 'eval']);
    assert.deepEqual(show("f'{x:\\N{BULLET}}' + eval"), ['S(?)', 'x', '+', 'eval']);
    assert.deepEqual(show("f'{x:{y}{{z}}}' + w"), ['S(?)', 'x', 'y', '+', 'w']);
  });

  it('keeps line ends only outside brackets and continuations', () => {
    assert.deepEqual(show('a(\n1)\nb \\\n+ c\r\nd'), ['a', '(', 'N', ')', 'NL', 'b', '+', 'c', 'NL', 'd']);
  });

  it('normalises identifiers with NFKC, as Python does', () => {
    assert.deepEqual(show('ｅｖａｌ 𝐞𝐱𝐞𝐜'), ['eval', 'exec']);
  });
});

describe('decodePy', () => {
  it('decodes escapes, keeps raw strings and gives up on named escapes', () => {
    assert.equal(decodePy('sub\\x70ro\\143ess\\u0021\\U00000021\\q'), 'subprocess!!\\q');
    assert.equal(decodePy('a\\x41', true), 'a\\x41');
    assert.equal(decodePy('\\u0041', false, true), '\\u0041');
    assert.equal(decodePy('\\N{DASH}'), undefined);
  });
});
