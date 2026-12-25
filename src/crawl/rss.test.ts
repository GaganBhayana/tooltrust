import { test } from 'node:test';
import assert from 'node:assert/strict';
import { decodeEntities, readRssItems } from './rss.ts';
import { updatesFeed } from '../../test/fixtures/pypi.ts';

test('reads title and link of each item', () => {
  const result = readRssItems(updatesFeed([{ name: 'weather-mcp', version: '1.0' }, { name: 'Other_Pkg', version: '2.0b1' }]));
  assert.ok(result.ok);
  assert.deepEqual(result.items, [
    { title: 'weather-mcp 1.0', link: 'https://pypi.org/project/weather-mcp/1.0/' },
    { title: 'Other_Pkg 2.0b1', link: 'https://pypi.org/project/Other_Pkg/2.0b1/' },
  ]);
  assert.equal(result.declarationSkipped, false);
});

test('skips a DOCTYPE with an internal subset and never expands its entities', () => {
  // Test data: a "billion laughs" style DTD.
  const feed =
    '<?xml version="1.0"?><!DOCTYPE rss [<!ENTITY a "aaaaaaaaaa"><!ENTITY b "&a;&a;&a;&a;&a;"><!ENTITY x SYSTEM "file:///etc/passwd">]>' +
    '<rss><channel><item><title>&b; &x; &amp; 1</title><link>https://pypi.org/project/p/1/</link></item></channel></rss>';
  const result = readRssItems(feed);
  assert.ok(result.ok);
  assert.equal(result.declarationSkipped, true);
  assert.deepEqual(result.items, [{ title: '&b; &x; & 1', link: 'https://pypi.org/project/p/1/' }]);
});

test('handles CDATA, comments and quoted ">" in attributes', () => {
  const feed = '<rss><channel><!-- <item><title>no</title></item> --><item a="x>y"><title><![CDATA[a <b> &amp;]]></title><link>l</link></item></channel></rss>';
  const result = readRssItems(feed);
  assert.ok(result.ok);
  assert.deepEqual(result.items, [{ title: 'a <b> &amp;', link: 'l' }]);
});

test('a truncated feed keeps the items closed before the cut', () => {
  const full = updatesFeed([{ name: 'a', version: '1' }, { name: 'b', version: '2' }]);
  const result = readRssItems(full.slice(0, full.indexOf('<item>', full.indexOf('</item>')) + 20));
  assert.ok(result.ok);
  assert.deepEqual(result.items.map((i) => i.title), ['a 1']);
});

test('refuses non-RSS text and a feed over the size limit; caps items and fields', () => {
  assert.deepEqual(readRssItems('{"not":"xml"}'), { ok: false, message: 'no rss, rdf or channel element' });
  assert.equal(readRssItems(updatesFeed([]), { maxChars: 10 }).ok, false);
  const many = updatesFeed(Array.from({ length: 5 }, (_, i) => ({ name: `p${i}`, version: '1' })));
  const capped = readRssItems(many, { maxItems: 2 });
  assert.ok(capped.ok);
  assert.equal(capped.items.length, 2);
  assert.equal(capped.itemCapped, true);
  const long = readRssItems(`<rss><item><title>${'x'.repeat(5000)}</title></item></rss>`, { maxFieldChars: 100 });
  assert.ok(long.ok);
  assert.equal(long.items[0]?.title.length, 100);
});

test('stays linear on pathological input', () => {
  const start = performance.now();
  for (const text of ['<rss>' + '<!'.repeat(200_000), '<rss>' + '<a "'.repeat(200_000), '<rss><item><title>' + '&amp;'.repeat(200_000)]) {
    assert.ok(readRssItems(text).ok);
  }
  assert.ok(performance.now() - start < 2_000);
});

test('decodes only predefined entities and valid numeric references', () => {
  assert.equal(decodeEntities('&lt;&gt;&amp;&quot;&apos;&#65;&#x42;&nbsp;&#0;&#xD800;&unknown;'), '<>&"\'AB&nbsp;&#0;&#xD800;&unknown;');
});
