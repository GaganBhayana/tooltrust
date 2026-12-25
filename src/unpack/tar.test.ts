import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { unpackNpmTarball, unpackTarGz } from './tar.ts';
import { fetchTarGz } from './fetch.ts';
import { normaliseEntryPath } from './files.ts';
import type { UnpackResult } from './files.ts';
import { makeTar, paxEntry, tarEntry } from '../../test/fixtures/unpack/make-tar.ts';

const text = (b: Uint8Array | undefined): string => new TextDecoder().decode(b);
const gz = (entries: Uint8Array[], end = true): Uint8Array => gzipSync(makeTar(entries, end));

function value(r: UnpackResult) {
  assert.ok(r.ok, r.ok ? '' : `${r.error.code}: ${r.error.message}`);
  return r.value;
}
function code(r: UnpackResult): string {
  assert.equal(r.ok, false);
  return r.ok ? '' : r.error.code;
}

describe('unpackTarGz', () => {
  it('unpacks a normal npm package and strips package/', () => {
    const archive = gz([
      tarEntry({ name: 'package/', type: '5' }),
      tarEntry({ name: 'package/package.json', data: '{"name":"x"}' }),
      tarEntry({ name: 'package/lib/index.js', data: 'module.exports = 1;\n' }),
    ]);
    const v = value(unpackNpmTarball(archive));
    assert.deepEqual([...v.files.keys()], ['package.json', 'lib/index.js']);
    assert.equal(text(v.files.get('lib/index.js')), 'module.exports = 1;\n');
    assert.equal(v.totalBytes, 12 + 20);
    assert.deepEqual(v.skipped, []);
  });

  it('keeps the prefix without stripPrefix and joins the ustar prefix field', () => {
    const v = value(unpackTarGz(gz([tarEntry({ name: 'b.js', prefix: 'package/deep/a', data: 'x' })])));
    assert.deepEqual([...v.files.keys()], ['package/deep/a/b.js']);
  });

  it('ignores the prefix field in GNU headers', () => {
    const v = value(unpackTarGz(gz([tarEntry({ name: 'a.js', prefix: 'junk', format: 'gnu', data: 'x' })])));
    assert.deepEqual([...v.files.keys()], ['a.js']);
  });

  it('reads a pax long name and a GNU long name', () => {
    const long = `package/${'d/'.repeat(80)}file.js`;
    const archive = gz([
      paxEntry({ path: long }),
      tarEntry({ name: 'package/short', data: 'pax' }),
      tarEntry({ name: '././@LongLink', type: 'L', data: `package/${'g/'.repeat(70)}gnu.js\u0000` }),
      tarEntry({ name: 'package/trunc', data: 'gnu' }),
      tarEntry({ name: 'package/after.js', data: 'plain' }),
    ]);
    const v = value(unpackNpmTarball(archive));
    assert.equal(text(v.files.get(long.slice('package/'.length))), 'pax');
    assert.equal(text(v.files.get(`${'g/'.repeat(70)}gnu.js`)), 'gnu');
    assert.equal(text(v.files.get('after.js')), 'plain', 'a pax name applies to one entry only');
  });

  it('skips and reports traversal, absolute paths, links, devices and bad names', () => {
    const archive = gz([
      tarEntry({ name: 'package/../../etc/passwd', data: 'x' }),
      tarEntry({ name: '/etc/cron.d/x', data: 'x' }),
      tarEntry({ name: 'C:/Windows/x', data: 'x' }),
      tarEntry({ name: 'package/a\\..\\b', data: 'x' }),
      tarEntry({ name: 'package/evil\u001b[2J', data: 'x' }),
      tarEntry({ name: 'package/link', type: '2', linkname: '/etc/passwd' }),
      tarEntry({ name: 'package/hard', type: '1', linkname: 'package/../../x' }),
      tarEntry({ name: 'package/dev', type: '3' }),
      tarEntry({ name: 'package/fifo', type: '6' }),
      tarEntry({ name: 'package/sparse', type: 'S' }),
      tarEntry({ name: 'package/ok.js', data: 'ok' }),
    ]);
    const v = value(unpackNpmTarball(archive));
    assert.deepEqual([...v.files.keys()], ['ok.js']);
    assert.deepEqual(v.skipped.map((s) => s.reason), ['traversal', 'absolute', 'absolute', 'bad-name', 'bad-name', 'symlink', 'hardlink', 'device', 'device', 'unsupported-type']);
    assert.equal(v.skipped[4]?.path, 'package/evil\\u001b[2J', 'control characters are escaped for display');
  });

  it('keeps the last copy of a duplicate path and reports the earlier one', () => {
    const v = value(unpackTarGz(gz([tarEntry({ name: 'a', data: 'first!' }), tarEntry({ name: './a', data: 'two' })])));
    assert.equal(text(v.files.get('a')), 'two');
    assert.equal(v.totalBytes, 3);
    assert.deepEqual(v.skipped, [{ path: 'a', reason: 'duplicate' }]);
  });

  it('enforces each limit', () => {
    const big = gz([tarEntry({ name: 'a', data: 'a'.repeat(5000) }), tarEntry({ name: 'b', data: 'b'.repeat(5000) })]);
    assert.equal(code(unpackTarGz(big, { limits: { maxCompressedBytes: 10 } })), 'compressed-size');
    assert.equal(code(unpackTarGz(big, { limits: { maxFileBytes: 4999 } })), 'file-size');
    assert.equal(code(unpackTarGz(big, { limits: { maxFiles: 1 } })), 'file-count');
    assert.equal(code(unpackTarGz(big, { limits: { maxUnpackedBytes: 9999 } })), 'unpacked-size');
    assert.ok(unpackTarGz(big, { limits: { maxFiles: 2, maxFileBytes: 5000, maxUnpackedBytes: 12288 } }).ok);
  });

  it('refuses a decompression bomb by ratio before inflating it all', () => {
    const bomb = gz([tarEntry({ name: 'zeros', data: new Uint8Array(8 * 1024 * 1024) })]);
    assert.ok(bomb.length < 20_000);
    assert.equal(code(unpackTarGz(bomb)), 'ratio');
    assert.ok(value(unpackTarGz(bomb, { limits: { maxRatio: 1_000_000 } })).files.has('zeros'));
  });

  it('returns results for truncated, corrupt and non-gzip input', () => {
    const tar = makeTar([tarEntry({ name: 'a', data: 'a'.repeat(2000) })]);
    const full = gzipSync(tar);
    assert.equal(code(unpackTarGz(full.subarray(0, full.length - 12))), 'truncated', 'gzip cut short');
    assert.equal(code(unpackTarGz(gzipSync(tar.subarray(0, 1024)))), 'truncated', 'tar cut inside an entry');
    assert.equal(code(unpackTarGz(gz([tarEntry({ name: 'a', data: 'x' })], false))), 'truncated', 'no end block');
    assert.equal(code(unpackTarGz(gz([tarEntry({ name: 'a', data: 'x', sizeOverride: 1 << 20 })]))), 'truncated', 'size lie');
    const bad = makeTar([tarEntry({ name: 'a', data: 'x' })]);
    bad[0] = 0x62;
    assert.equal(code(unpackTarGz(gzipSync(bad))), 'corrupt', 'checksum');
    assert.equal(code(unpackTarGz(gz([tarEntry({ name: 'PaxHeader', type: 'x', data: '99 path=x\n' }), tarEntry({ name: 'a' })]))), 'corrupt', 'bad pax');
    const noise = new Uint8Array([0x1f, 0x8b, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
    assert.equal(code(unpackTarGz(noise)), 'corrupt');
    assert.equal(code(unpackTarGz(new TextEncoder().encode('PK\u0003\u0004'))), 'not-gzip');
    assert.equal(code(unpackTarGz(new Uint8Array())), 'not-gzip');
  });

  it('throws for bad limits (programmer error)', () => {
    assert.throws(() => unpackTarGz(gz([]), { limits: { maxFiles: 0 } }), RangeError);
  });
});

describe('normaliseEntryPath', () => {
  it('drops empty and dot segments and refuses the rest', () => {
    assert.deepEqual(normaliseEntryPath('./a//b/./c/'), { ok: true, path: 'a/b/c' });
    assert.deepEqual(normaliseEntryPath('a/..'), { ok: false, reason: 'traversal' });
    assert.deepEqual(normaliseEntryPath('\\\\server\\x'), { ok: false, reason: 'bad-name' });
    assert.deepEqual(normaliseEntryPath('a\u0000b'), { ok: false, reason: 'bad-name' });
  });
});

describe('fetchTarGz', () => {
  const archive = gz([tarEntry({ name: 'package/index.js', data: 'x' })]);
  it('fetches over https, passes the size cap and unpacks', async () => {
    const calls: [string, number][] = [];
    const r = await fetchTarGz('https://registry.npmjs.org/x/-/x-1.0.0.tgz', async (url, max) => { calls.push([url, max]); return { ok: true, value: archive }; }, { stripPrefix: 'package', limits: { maxCompressedBytes: 1000 } });
    assert.deepEqual(calls, [['https://registry.npmjs.org/x/-/x-1.0.0.tgz', 1000]]);
    assert.ok(value(r).files.has('index.js'));
  });
  it('refuses non-https URLs without fetching, and reports fetch problems', async () => {
    let called = false;
    const fetcher = async () => { called = true; return { ok: true as const, value: archive }; };
    assert.equal(code(await fetchTarGz('http://example.com/x.tgz', fetcher)), 'fetch');
    assert.equal(code(await fetchTarGz('file:///etc/passwd', fetcher)), 'fetch');
    assert.equal(code(await fetchTarGz('not a url', fetcher)), 'fetch');
    assert.equal(called, false);
    const r = await fetchTarGz('https://x.test/a.tgz', async () => ({ ok: false, error: { status: 404, message: 'nope' } }));
    assert.equal(r.ok ? '' : r.error.message, 'archive download failed (HTTP 404)');
  });
  it('checks the size again when the fetcher ignores the cap', async () => {
    assert.equal(code(await fetchTarGz('https://x.test/a.tgz', async () => ({ ok: true, value: archive }), { limits: { maxCompressedBytes: 10 } })), 'compressed-size');
  });
});
