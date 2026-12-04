import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { maskJs } from './js-mask.ts';

describe('maskJs', () => {
  it('keeps length, line breaks and delimiters', () => {
    const source = "a('x'); // c\r\n/* d\n*/ `t${b}u`; /r/g";
    const { code } = maskJs(source);
    assert.equal(code.length, source.length);
    assert.equal(code, "a(' ');     \r\n    \n   ` ${b} `; / /g");
  });

  it('records literals with decoded escapes and where they close', () => {
    const { literals } = maskJs("f('a\\u{62}c', \"open");
    assert.deepEqual(literals.get(2), { value: 'abc', end: 11 });
    assert.deepEqual(literals.get(14), { value: 'open', end: -1 });
  });

  it('treats a slash after a value as division', () => {
    assert.equal(maskJs('a = b / c / d;').code, 'a = b / c / d;');
    assert.equal(maskJs('x = (1) / 2 / eval;').code, 'x = (1) / 2 / eval;');
  });
});
