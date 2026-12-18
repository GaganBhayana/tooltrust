import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { parseFrontmatter } from './frontmatter.ts';
import type { FrontmatterField } from './frontmatter.ts';

const fields = (text: string): [string, string][] => parseFrontmatter(text).fields.map((f) => [f.key, f.value]);
const field = (text: string, key: string): FrontmatterField | undefined => parseFrontmatter(text).fields.find((f) => f.key === key);

describe('parseFrontmatter: finding the block', () => {
  it('splits frontmatter from the body', () => {
    const text = '---\nname: a\ndescription: b\n---\n# Body\n';
    const fm = parseFrontmatter(text);
    assert.equal(fm.status, 'ok');
    assert.equal(fm.offset, 0);
    assert.deepEqual(fields(text), [['name', 'a'], ['description', 'b']]);
    assert.equal(text.slice(fm.bodyOffset), '# Body\n');
  });

  it('handles CRLF, lone CR and trailing blanks on the delimiters', () => {
    for (const eol of ['\r\n', '\r']) {
      const text = `---  ${eol}name: a${eol}description: b${eol}---\t${eol}body`;
      const fm = parseFrontmatter(text);
      assert.equal(fm.status, 'ok', JSON.stringify(eol));
      assert.deepEqual(fields(text), [['name', 'a'], ['description', 'b']]);
      assert.equal(text.slice(fm.bodyOffset), 'body');
    }
  });

  it('skips a leading byte-order mark and keeps offsets in the original text', () => {
    const text = '\uFEFF---\nname: a\n---\nbody';
    const fm = parseFrontmatter(text);
    assert.equal(fm.status, 'ok');
    assert.equal(fm.offset, 1);
    assert.equal(fm.fields[0]?.offset, 5);
    assert.equal(text[fm.fields[0]?.sourceOffsets[0] ?? -1], 'a');
    assert.equal(text.slice(fm.bodyOffset), 'body');
  });

  it('reports missing frontmatter and starts the body at the text start', () => {
    for (const text of ['# Title\n---\nname: a\n---\n', '\n---\nname: a\n---\n', ' ---\nname: a\n---\n', '----\nname: a\n---\n', '--- x\n---\n', '\uFEFF\uFEFF---\nname: a\n---\n', '']) {
      const fm = parseFrontmatter(text);
      assert.equal(fm.status, 'missing', JSON.stringify(text));
      assert.deepEqual(fm.fields, []);
      assert.equal(fm.bodyOffset, text.startsWith('\uFEFF') ? 1 : 0);
    }
  });

  it('reports frontmatter that is never closed and treats everything as body', () => {
    for (const text of ['---', '---\n', '---\nname: a\ndescription: b\n', '\uFEFF---\r\nname: a\r\n--- x\r\n----\r\n']) {
      const fm = parseFrontmatter(text);
      assert.equal(fm.status, 'unterminated', JSON.stringify(text));
      assert.deepEqual(fm.fields, []);
      assert.equal(fm.bodyOffset, fm.offset);
    }
  });

  it('accepts empty frontmatter and a closing line at the end of the text', () => {
    assert.deepEqual(parseFrontmatter('---\n---'), { status: 'ok', offset: 0, fields: [], bodyOffset: 7 });
    assert.deepEqual(fields('---\nname: a\n---'), [['name', 'a']]);
  });
});

describe('parseFrontmatter: values', () => {
  it('reads plain scalars without comments and folds continuation lines', () => {
    const text = '---\nname: my-skill # the id\ndescription: Fills forms.\n  Use for PDFs.\n\n  Second paragraph.\nurl: https://x.test/#frag\n---\n';
    assert.deepEqual(fields(text), [
      ['name', 'my-skill'],
      ['description', 'Fills forms. Use for PDFs.\nSecond paragraph.'],
      ['url', 'https://x.test/#frag'],
    ]);
  });

  it('decodes double-quoted escapes and maps each one to where it starts', () => {
    const text = '---\ndescription: "a\\u200Bb \\x49 \\U0001F600 \\"q\\" \\\\ \\t\\N\\_\\L\\P \\uD83D\\uDE00"\n---\n';
    const f = field(text, 'description');
    assert.ok(f);
    assert.equal(f.escaped, true);
    assert.equal(f.value, 'a\u200Bb I \u{1F600} "q" \\ \t\x85\xa0\u2028\u2029 \u{1F600}');
    assert.equal(f.sourceOffsets.length, f.value.length);
    assert.equal(text.slice(f.sourceOffsets[1], (f.sourceOffsets[1] ?? 0) + 6), '\\u200B');
    assert.equal(text.slice(f.sourceOffsets[4], (f.sourceOffsets[4] ?? 0) + 4), '\\x49');
  });

  it('keeps invalid escapes as written and is not marked escaped', () => {
    const f = field('---\nd: "\\q \\u12 \\UFFFFFFFF \\x4"\n---\n', 'd');
    assert.equal(f?.value, '\\q \\u12 \\UFFFFFFFF \\x4');
    assert.equal(f?.escaped, false);
  });

  it('folds line breaks in quoted scalars and joins escaped line breaks', () => {
    const text = '---\nd: "one  \n   two\n\n   three\\\n   four"\ns: \'it\'\'s\n  here\'\n---\n';
    assert.deepEqual(fields(text), [
      ['d', 'one two\nthreefour'],
      ['s', "it's here"],
    ]);
    const s = field(text, 's');
    assert.equal(text[s?.sourceOffsets[2] ?? -1], "'", "the '' escape maps to its first quote");
  });

  it('keeps blanks made by escapes when folding', () => {
    assert.equal(field('---\nd: "a\\ \n  b"\n---\n', 'd')?.value, 'a  b');
  });

  it('takes an unclosed quote to the end of the frontmatter', () => {
    assert.deepEqual(fields('---\nd: "open\nname: x\n---\n'), [['d', 'open name: x']]);
  });

  it('reads literal and folded block scalars, with CRLF and indicators', () => {
    const text = '---\r\nl: |-\r\n  line one\r\n    indented\r\n\r\n  line three\r\n\r\nf: >2 # folded\r\n  a\r\n  b\r\n\r\n  c\r\nname: x\r\n---\r\n';
    assert.deepEqual(fields(text), [
      ['l', 'line one\n  indented\n\nline three'],
      ['f', 'a b\nc'],
      ['name', 'x'],
    ]);
    const l = field(text, 'l');
    assert.equal(text[l?.sourceOffsets[0] ?? -1], 'l');
    assert.equal(l?.sourceOffsets.length, l?.value.length);
  });

  it('keeps nested maps and lists as trimmed lines', () => {
    const text = '---\nmetadata:\n  author: A\n  tags: [x, y]\nallowed-tools:\n- Read\n- Bash\n-\nname: z\n---\n';
    assert.deepEqual(fields(text), [
      ['metadata', 'author: A\ntags: [x, y]'],
      ['allowed-tools', '- Read\n- Bash\n-'],
      ['name', 'z'],
    ]);
  });

  it('skips comments, stray lines and keys without a separator, and unquotes quoted keys', () => {
    const text = '---\n# comment\n  stray\nnot a key\na:b\n"name": x\n\'description\' : y\n---\n';
    assert.deepEqual(fields(text), [['name', 'x'], ['description', 'y']]);
  });

  it('decodes quoted keys as YAML does, so an escape cannot disguise a key', () => {
    const text = '---\n"descr\\x69ption": a\n\'it\'\'s\': b\n"a: b": c\n"x"y: d\n"open: e\n"k":f\n---\n';
    assert.deepEqual(fields(text), [['description', 'a'], ["it's", 'b'], ['a: b', 'c'], ['k', 'f']]);
  });

  it('keeps repeated keys in order and stores hostile keys as plain data', () => {
    const fm = parseFrontmatter('---\ndescription: first\n__proto__: p\nconstructor: c\ndescription: second\n---\n');
    assert.deepEqual(fm.fields.map((f) => [f.key, f.value]), [
      ['description', 'first'],
      ['__proto__', 'p'],
      ['constructor', 'c'],
      ['description', 'second'],
    ]);
    assert.equal(({} as Record<string, unknown>)['p'], undefined);
  });
});

describe('parseFrontmatter: hostile input', () => {
  it('stays linear on long lines and many lines', () => {
    const n = 200_000;
    const inputs = [
      `---\na${' '.repeat(n)}b\n---\n`,
      `---\nk: ${'a#'.repeat(n / 2)}\n---\n`,
      `---\n${'k: v\n'.repeat(n / 5)}---\n`,
      `---\nd: "${'\\u200B'.repeat(n / 6)}"\n---\n`,
      `---\nd: "${'a  \n\n'.repeat(n / 5)}"\n---\n`,
      `---\nd: |\n${'  x\n'.repeat(n / 4)}---\n`,
      `---\n${'a:'.repeat(n / 2)}\n---\n`,
      `---\n${'-'.repeat(n)}`,
    ];
    for (const text of inputs) {
      const started = performance.now();
      parseFrontmatter(text);
      assert.ok(performance.now() - started < 500, `took too long on ${JSON.stringify(text.slice(0, 20))}`);
    }
  });

  it('stays linear on quoted values with trailing blanks on every line', () => {
    // parseFrontmatter has no size limit of its own; trimming each line must not re-copy the value so far.
    for (const quote of ['"', "'"]) {
      const text = `---\nd: ${quote}${'a \n'.repeat(300_000)}${quote}\n---\n`;
      const started = performance.now();
      const fm = parseFrontmatter(text);
      assert.ok(performance.now() - started < 500, `took too long with ${quote}`);
      assert.equal(fm.fields[0]?.value, 'a '.repeat(300_000));
    }
  });
});
