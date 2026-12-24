import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { BADGE_COLORS, badgeTextWidth, DEFAULT_BADGE_LABEL, MAX_BADGE_LABEL_LENGTH, renderBadge } from './badge.ts';
import type { BadgeOptions } from './badge.ts';
import type { Grade } from './grade/grade.ts';

const FIXTURES = new URL('../test/fixtures/badge/', import.meta.url);

/** A parsed element: name, attributes and children (text is kept as strings). */
interface XmlElement {
  readonly name: string;
  readonly attributes: Readonly<Record<string, string>>;
  readonly children: readonly (XmlElement | string)[];
}

/**
 * A strict parser for the XML the badge writes: elements, quoted attributes, the five
 * predefined entities and numeric references, nothing else. Throws on anything not
 * well-formed (unbalanced or crossed tags, a raw `<` or `&`, a duplicate attribute, an
 * unquoted value, characters XML 1.0 forbids, text after the root).
 */
function parseXml(xml: string): XmlElement {
  if (/[^\t\n\r\u0020-\uD7FF\uE000-\uFFFD\u{10000}-\u{10FFFF}]/u.test(xml)) throw new Error('character not allowed in XML 1.0');
  let pos = 0;
  const name = /[A-Za-z_][\w.:-]*/y;
  const space = /\s*/y;
  const decode = (text: string): string => {
    if (/[<]/.test(text)) throw new Error(`raw < in ${JSON.stringify(text)}`);
    return text.replace(/&([^;]*);|&/g, (whole, entity: string | undefined) => {
      const named: Record<string, string> = { amp: '&', lt: '<', gt: '>', quot: '"', apos: "'" };
      if (entity === undefined) throw new Error('raw & in text');
      const value = named[entity] ?? (/^#(\d+|x[\da-fA-F]+)$/.test(entity) ? String.fromCodePoint(Number(entity.replace('#x', '0x').replace('#', ''))) : undefined);
      if (value === undefined) throw new Error(`unknown entity ${whole}`);
      return value;
    });
  };
  const match = (re: RegExp): string | undefined => {
    re.lastIndex = pos;
    const m = re.exec(xml);
    if (m === null) return undefined;
    pos = re.lastIndex;
    return m[0];
  };
  const element = (): XmlElement => {
    if (xml[pos] !== '<') throw new Error(`expected < at ${pos}`);
    pos++;
    const tag = match(name);
    if (tag === undefined) throw new Error(`expected a tag name at ${pos}`);
    const attributes: Record<string, string> = {};
    for (;;) {
      const gap = match(space) ?? '';
      if (xml.startsWith('/>', pos)) {
        pos += 2;
        return { name: tag, attributes, children: [] };
      }
      if (xml[pos] === '>') {
        pos++;
        break;
      }
      if (gap === '') throw new Error(`expected whitespace before an attribute at ${pos}`);
      const attribute = match(name);
      if (attribute === undefined || xml[pos] !== '=' || xml[pos + 1] !== '"') throw new Error(`bad attribute at ${pos}`);
      const end = xml.indexOf('"', pos + 2);
      if (end === -1) throw new Error('unterminated attribute');
      if (attribute in attributes) throw new Error(`duplicate attribute ${attribute}`);
      attributes[attribute] = decode(xml.slice(pos + 2, end));
      pos = end + 1;
    }
    const children: (XmlElement | string)[] = [];
    for (;;) {
      const next = xml.indexOf('<', pos);
      if (next === -1) throw new Error(`unclosed <${tag}>`);
      if (next > pos) children.push(decode(xml.slice(pos, next)));
      pos = next;
      if (xml.startsWith('</', pos)) {
        pos += 2;
        if (match(name) !== tag) throw new Error(`mismatched </…> for <${tag}>`);
        match(space);
        if (xml[pos] !== '>') throw new Error('bad closing tag');
        pos++;
        return { name: tag, attributes, children };
      }
      children.push(element());
    }
  };
  match(space);
  const root = element();
  match(space);
  if (pos !== xml.length) throw new Error('text after the root element');
  return root;
}

function find(node: XmlElement, name: string): XmlElement[] {
  const own = node.name === name ? [node] : [];
  return own.concat(...node.children.map((child) => (typeof child === 'string' ? [] : find(child, name))));
}

function textOf(node: XmlElement): string {
  return node.children.map((child) => (typeof child === 'string' ? child : textOf(child))).join('');
}

describe('parseXml (test helper)', () => {
  it('rejects XML that is not well-formed', () => {
    const bad = ['<a><b></a></b>', '<a x=1/>', '<a x="1" x="2"/>', '<a>1 < 2</a>', '<a>&nbsp;</a>', '<a>&</a>', '<a/><b/>', '<a>\u0001</a>', '<a', '<a x="1"y="2"/>'];
    for (const xml of bad) assert.throws(() => parseXml(xml), Error, xml);
    assert.deepEqual(parseXml('<a x="&lt;&#65;&#x42;"> t&amp;t </a>'), { name: 'a', attributes: { x: '<AB' }, children: [' t&t '] });
  });
});

describe('renderBadge', () => {
  const snapshots: [string, Pick<Grade, 'letter' | 'score'> | undefined, BadgeOptions][] = [
    ['grade-a.svg', { letter: 'A', score: 94 }, {}],
    ['grade-b-score.svg', { letter: 'B', score: 85 }, { showScore: true }],
    ['grade-f-label.svg', { letter: 'F', score: 12 }, { showScore: true, label: '@modelcontextprotocol/server-filesystem' }],
    ['not-graded.svg', undefined, {}],
    ['untrusted-label.svg', { letter: 'A', score: 100 }, { label: 'a<b>&"\u202Eexe.txt\u200b\ncafé' }],
  ];
  for (const [file, grade, options] of snapshots) {
    it(`matches the snapshot ${file} and parses as XML`, () => {
      const svg = renderBadge(grade, options);
      assert.equal(svg, readFileSync(new URL(file, FIXTURES), 'utf8'));
      const root = parseXml(svg);
      assert.equal(root.name, 'svg');
      assert.equal(root.attributes.xmlns, 'http://www.w3.org/2000/svg');
    });
  }

  it('spells the grade out for screen readers', () => {
    const root = parseXml(renderBadge({ letter: 'C', score: 70 }));
    assert.equal(root.attributes.role, 'img');
    assert.equal(root.attributes['aria-label'], 'tooltrust: grade C, score 70 of 100');
    const [title] = find(root, 'title');
    assert.ok(title);
    assert.equal(textOf(title), 'tooltrust: grade C, score 70 of 100');
    assert.equal(textOf(find(parseXml(renderBadge(undefined)), 'title')[0] ?? root), 'tooltrust: not graded yet');
  });

  it('colours the message by letter and sizes the boxes from the text width', () => {
    for (const letter of ['A', 'B', 'C', 'D', 'F'] as const) {
      const root = parseXml(renderBadge({ letter, score: 50 }, { label: 'npm' }));
      const rects = find(root, 'rect');
      assert.equal(rects[2]?.attributes.fill, BADGE_COLORS[letter]);
      const labelBox = Math.ceil(badgeTextWidth('npm')) + 10;
      const letterBox = Math.ceil(badgeTextWidth(letter)) + 10;
      assert.equal(rects[1]?.attributes.width, String(labelBox));
      assert.equal(rects[2]?.attributes.x, String(labelBox));
      assert.equal(root.attributes.width, String(labelBox + letterBox));
      const texts = find(root, 'text');
      assert.deepEqual(texts.map((text) => textOf(text)), ['npm', 'npm', letter, letter]);
      assert.equal(texts[3]?.attributes.textLength, String(Math.ceil(badgeTextWidth(letter)) * 10));
      assert.equal(texts[3]?.attributes.x, String((labelBox + letterBox / 2) * 10));
    }
  });

  it('gives different badges different ids, so badges inlined on one page do not share a clip path', () => {
    const ids = (svg: string): string[] => [...svg.matchAll(/ id="([^"]+)"/g)].map((m) => m[1] ?? '');
    const a = renderBadge({ letter: 'A', score: 94 });
    const b = renderBadge({ letter: 'B', score: 85 });
    assert.equal(ids(a).length, 3);
    assert.equal(ids(a).filter((id) => ids(b).includes(id)).length, 0);
    assert.deepEqual(ids(a), ids(renderBadge({ letter: 'A', score: 91 })));
    for (const id of ids(a)) assert.ok(a.includes(`url(#${id})`), id);
  });

  it('cleans an untrusted label before escaping it', () => {
    const label = (options: BadgeOptions): string => textOf(find(parseXml(renderBadge({ letter: 'A', score: 90 }, options)), 'text')[1] ?? { name: '', attributes: {}, children: [] });
    assert.equal(label({ label: '\u202Egnp.exe\u2066 \u200B\uFEFF' }), 'gnp.exe');
    assert.equal(label({ label: 'my\tserver\r\n\u2028name\0' }), 'my server name');
    assert.equal(label({ label: 'x\uD800y\uE000z\uFFFF\u{E0041}' }), 'xyz');
    assert.equal(label({ label: ' \u200B\n ' }), DEFAULT_BADGE_LABEL);
    assert.equal(label({ label: '' }), DEFAULT_BADGE_LABEL);
    assert.equal(label({ label: '</text><script>alert(1)</script>' }), '</text><script>alert(1)</script>');
    const long = label({ label: 'a'.repeat(200) });
    assert.equal([...long].length, MAX_BADGE_LABEL_LENGTH);
    assert.ok(long.endsWith('…'));
    assert.equal(label({ label: '😀'.repeat(60) }), `${'😀'.repeat(MAX_BADGE_LABEL_LENGTH - 1)}…`);
  });

  it('clips the label to its box, so a label wider than estimated cannot draw over the grade', () => {
    // Spacing marks after one base letter: a single cluster that textLength cannot squeeze.
    const root = parseXml(renderBadge({ letter: 'A', score: 95 }, { label: 'a' + '\u0BBE'.repeat(40) }));
    const labelBox = find(root, 'rect')[1]?.attributes.width;
    const clipped = find(root, 'g').filter((g) => g.attributes['clip-path'] !== undefined && find(g, 'text').length > 0);
    assert.equal(clipped.length, 1);
    const [group] = clipped;
    assert.ok(group);
    assert.deepEqual(find(group, 'text').map((text) => textOf(text)), ['a' + '\u0BBE'.repeat(40), 'a' + '\u0BBE'.repeat(40)]);
    const id = /^url\(#([^)]+)\)$/.exec(group.attributes['clip-path'] ?? '')?.[1];
    const clip = find(root, 'clipPath').find((node) => node.attributes.id === id);
    assert.ok(clip, 'the clip path is defined');
    assert.deepEqual(find(clip, 'rect').map((rect) => [rect.attributes.x ?? '0', rect.attributes.width]), [['0', labelBox]]);
  });

  it('throws for a letter or score a grade cannot have', () => {
    assert.throws(() => renderBadge({ letter: 'E' as 'A', score: 50 }), RangeError);
    assert.throws(() => renderBadge({ letter: 'A', score: 101 }), RangeError);
    assert.throws(() => renderBadge({ letter: 'A', score: -1 }), RangeError);
    assert.throws(() => renderBadge({ letter: 'a' as 'A', score: 90 }), RangeError);
    assert.throws(() => renderBadge({ letter: 'A', score: 90.5 }), RangeError);
    assert.throws(() => renderBadge({ letter: 'A', score: Number.NaN }), RangeError);
  });
});

describe('badgeTextWidth', () => {
  it('matches DejaVu Sans advance widths at 11px', () => {
    // Measured with canvas measureText in Chromium, 11px DejaVu Sans; kerning makes some longer strings a little narrower.
    const measured: [string, number][] = [
      ['tooltrust', 46.68],
      ['A', 7.52],
      ['B (85)', 33.62],
      ['not graded', 60.49],
      ['WWW iii 0123456789', 118.78],
      ['café', 23.43],
    ];
    for (const [text, width] of measured) assert.ok(Math.abs(badgeTextWidth(text) - width) < 0.01, `${text}: ${badgeTextWidth(text)}`);
    assert.ok(Math.abs(badgeTextWidth('mcp-server-fetch') - 93.77) < 1);
  });

  it('counts accented letters as their base, non-spacing marks as nothing and other characters as an em', () => {
    assert.equal(badgeTextWidth('é'), badgeTextWidth('e'));
    assert.equal(badgeTextWidth('e\u0301'), badgeTextWidth('e'));
    assert.equal(badgeTextWidth('漢'), 11);
    assert.equal(badgeTextWidth('😀'), 11);
    assert.equal(badgeTextWidth(''), 0);
  });

  it('counts spacing and enclosing marks as an em, and a mark that starts the text as an em', () => {
    // Tamil vowel sign AA (Mc) and the combining enclosing circle (Me) have their own advance width.
    assert.equal(badgeTextWidth('a\u0BBE'), badgeTextWidth('a') + 11);
    assert.equal(badgeTextWidth('a\u20DD'), badgeTextWidth('a') + 11);
    // With no base, renderers draw a non-spacing mark on a dotted circle.
    assert.equal(badgeTextWidth('\u0301'), 11);
    assert.equal(badgeTextWidth('\u0301\u0301'), 11);
  });

  it('counts a Hangul syllable as one em, not as the jamo it decomposes into', () => {
    // Measured with canvas measureText in Chromium: 33px for these three syllables at 11px.
    assert.equal(badgeTextWidth('한국어'), 33);
  });
});
