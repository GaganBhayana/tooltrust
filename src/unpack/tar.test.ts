import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { unpackNpmTarball, unpackTarGz } from './tar.ts';
import { fetchTarGz } from './fetch.ts';
import { displayPath, normaliseEntryPath } from './files.ts';
import type { UnpackResult } from './files.ts';
import { makeTar, paxEntry, paxRecords, rechecksum, tarEntry } from '../../test/fixtures/unpack/make-tar.ts';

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

  it('keeps every segment without strip and joins the ustar prefix field', () => {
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

  it('counts skipped entries against the file limit, but not directories', () => {
    const links = Array.from({ length: 3 }, (_, i) => tarEntry({ name: `l${i}`, type: '2', linkname: 'x' }));
    assert.equal(code(unpackTarGz(gz(links), { limits: { maxFiles: 2 } })), 'file-count');
    const dirs = Array.from({ length: 3 }, (_, i) => tarEntry({ name: `d${i}/`, type: '5' }));
    assert.ok(unpackTarGz(gz([...dirs, tarEntry({ name: 'a', data: 'x' })]), { limits: { maxFiles: 1 } }).ok);
  });

  it('throws for bad limits and a bad strip (programmer errors)', () => {
    assert.throws(() => unpackTarGz(gz([]), { limits: { maxFiles: 0 } }), RangeError);
    assert.throws(() => unpackTarGz(gz([]), { strip: -1 }), RangeError);
  });
});

describe('unpackNpmTarball strips the top folder as npm does', () => {
  it('strips any top folder, drops files outside one and keeps the last of a repeated path', () => {
    const v = value(unpackNpmTarball(gz([
      tarEntry({ name: 'node-x/package.json', data: '{}' }),
      tarEntry({ name: 'index.js', data: 'root' }),
      tarEntry({ name: 'package/lib.js', data: 'benign' }),
      tarEntry({ name: 'zzz/lib.js', data: 'evil' }),
      tarEntry({ name: './package/x.js', data: 'x' }),
    ])));
    assert.deepEqual([...v.files.keys()], ['package.json', 'lib.js', 'package/x.js'], 'raw segments are stripped, so ./ is one');
    assert.equal(text(v.files.get('lib.js')), 'evil');
    assert.deepEqual(v.skipped, [{ path: 'index.js', reason: 'top-level' }, { path: 'lib.js', reason: 'duplicate' }]);
  });
});

// Each case is a construction where node-tar (npm's extractor), Python's tarfile or GNU tar would
// read entries hidden from a naive reader. Checked against node-tar 7.5 with pacote's options.
describe('unpackTarGz never sees fewer files than npm', () => {
  const hidden = tarEntry({ name: 'package/index.js', data: 'EVIL()' });
  const ok = tarEntry({ name: 'package/ok.js', data: 'ok' });
  const npm = (entries: Uint8Array[]) => unpackNpmTarball(gz(entries));

  it('reads no body for a directory, as npm does', () => {
    const v = value(npm([tarEntry({ name: 'package/d', type: '5', data: hidden }), ok]));
    assert.equal(text(v.files.get('index.js')), 'EVIL()');
    const viaPax = value(npm([paxEntry({ size: String(hidden.length) }), tarEntry({ name: 'package/d', type: '5' }), hidden, ok]));
    assert.ok(viaPax.files.has('index.js'));
  });

  it('fails on ambiguous framing', () => {
    const signed = rechecksum(tarEntry({ name: 'package/\u00e9.js', data: hidden }), true);
    const cases: [string, Uint8Array][] = [
      ['a single zero block before more entries', makeTar([ok, new Uint8Array(512), hidden])],
      ['an old-style directory with a body', makeTar([tarEntry({ name: 'package/d/', data: hidden }), ok])],
      ['a signed checksum', makeTar([signed, ok])],
      ['a link name on a file', makeTar([tarEntry({ name: 'package/README.md', linkname: 'x', data: hidden }), ok])],
      ['a link without a target', makeTar([tarEntry({ name: 'package/l', type: '2' }), ok])],
      ['a symlink with a body', makeTar([tarEntry({ name: 'package/l', type: '2', linkname: 'x', data: hidden }), ok])],
      ['an empty name', makeTar([tarEntry({ name: '', data: hidden }), ok])],
      ['an empty pax path', makeTar([paxEntry({ path: '' }), tarEntry({ name: 'package/a', data: hidden }), ok])],
      ['a pax value with a newline', makeTar([tarEntry({ name: 'P', type: 'x', data: paxRecords({ comment: `x\n10 size=0` }) }), tarEntry({ name: 'package/a.js', data: hidden }), ok])],
      ['a pax value with a NUL', makeTar([paxEntry({ path: 'package/ok.js\u0000junk' }), tarEntry({ name: 'package/z', data: 'z' })])],
      ['a pax size before an unsupported type', makeTar([paxEntry({ size: '0' }), tarEntry({ name: 'package/s', type: 'S', data: hidden }), ok])],
      ['a global pax size', makeTar([paxEntry({ size: '512' }, 'g'), tarEntry({ name: 'package/a.js', data: hidden }), ok])],
      ['a global pax path', makeTar([paxEntry({ path: 'package/x' }, 'g'), ok])],
      ['two pax headers', makeTar([paxEntry({ path: 'package/one.js' }), paxEntry({ mtime: '1' }), tarEntry({ name: 'package/x', data: 'v' })])],
      ['two GNU long names', makeTar([tarEntry({ name: 'L', type: 'L', data: 'package/a' }), tarEntry({ name: 'L', type: 'L', data: 'package/b' }), ok])],
      ['a pax path and a GNU long name', makeTar([paxEntry({ path: 'package/a' }), tarEntry({ name: 'L', type: 'L', data: 'package/b' }), ok])],
      ['a long name over 1 MiB', makeTar([tarEntry({ name: 'L', type: 'L', data: `package/${'a'.repeat(1 << 20)}` }), ok])],
    ];
    for (const [label, tar] of cases) {
      assert.equal(code(unpackTarGz(gzipSync(tar), { strip: 1, limits: { maxRatio: 100_000 } })), 'corrupt', label);
    }
  });

  it('reads Solaris X pax headers and old GNU N long names', () => {
    const x = value(npm([paxEntry({ size: '0' }, 'X'), tarEntry({ name: 'package/a.js', data: hidden }), ok]));
    assert.deepEqual([...x.files.keys()], ['a.js', 'index.js', 'ok.js']);
    const n = value(npm([tarEntry({ name: '././@LongLink', type: 'N', data: 'package/index.js\u0000' }), tarEntry({ name: 'package/README.md', data: 'EVIL()' })]));
    assert.deepEqual([...n.files.keys()], ['index.js']);
  });

  it('accepts a global pax comment, as git archive writes', () => {
    assert.ok(value(npm([paxEntry({ comment: 'abc123' }, 'g'), ok])).files.has('ok.js'));
  });

  it('reads the ustar prefix only with the POSIX magic and version', () => {
    const e = tarEntry({ name: 'x.js', prefix: 'pre', data: 'p' });
    e[263] = 0x20;
    e[264] = 0x20;
    assert.deepEqual([...value(unpackTarGz(gzipSync(makeTar([rechecksum(e)])))).files.keys()], ['x.js']);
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

describe('displayPath', () => {
  it('escapes bidi controls', () => {
    assert.equal(displayPath('a\u202eb\u2066c'), 'a\\u202eb\\u2066c');
  });
});

describe('fetchTarGz', () => {
  const archive = gz([tarEntry({ name: 'package/index.js', data: 'x' })]);
  it('fetches over https, passes the size cap and unpacks', async () => {
    const calls: [string, number][] = [];
    const r = await fetchTarGz('https://registry.npmjs.org/x/-/x-1.0.0.tgz', async (url, max) => { calls.push([url, max]); return { ok: true, value: archive }; }, { strip: 1, limits: { maxCompressedBytes: 1000 } });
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
    const r = await fetchTarGz('https://registry.npmjs.org/a.tgz', async () => ({ ok: false, error: { status: 404, message: 'nope' } }));
    assert.equal(r.ok ? '' : r.error.message, 'archive download failed (HTTP 404)');
  });
  it('checks the size again when the fetcher ignores the cap', async () => {
    assert.equal(code(await fetchTarGz('https://registry.npmjs.org/a.tgz', async () => ({ ok: true, value: archive }), { limits: { maxCompressedBytes: 10 } })), 'compressed-size');
  });
  it('fetches only allowed hosts, without credentials or a port', async () => {
    let called = false;
    const fetcher = async () => { called = true; return { ok: true as const, value: archive }; };
    for (const url of ['https://localhost/a.tgz', 'https://10.0.0.1/a.tgz', 'https://registry.npmjs.org.evil.test/a.tgz', 'https://u:p@registry.npmjs.org/a.tgz', 'https://registry.npmjs.org:8443/a.tgz']) {
      assert.equal(code(await fetchTarGz(url, fetcher)), 'fetch', url);
    }
    assert.equal(called, false);
    assert.ok((await fetchTarGz('https://files.pythonhosted.org/a.tar.gz', fetcher)).ok);
    assert.ok((await fetchTarGz('https://mirror.test/a.tgz', fetcher, { allowedHosts: ['mirror.test'] })).ok);
  });
  it('checks the integrity before unpacking', async () => {
    const sri = (alg: string, b: Uint8Array) => `${alg}-${createHash(alg).update(b).digest('base64')}`;
    const fetcher = async () => ({ ok: true as const, value: archive });
    const url = 'https://registry.npmjs.org/x/-/x-1.0.0.tgz';
    assert.ok((await fetchTarGz(url, fetcher, { integrity: sri('sha512', archive) })).ok);
    assert.ok((await fetchTarGz(url, fetcher, { integrity: `${sri('sha1', new Uint8Array(1))} ${sri('sha512', archive)}` })).ok, 'the strongest hash decides');
    assert.equal(code(await fetchTarGz(url, fetcher, { integrity: `${sri('sha512', new Uint8Array(1))} ${sri('sha1', archive)}` })), 'integrity');
    assert.equal(code(await fetchTarGz(url, fetcher, { integrity: 'md5-abc' })), 'integrity');
    const junk = new TextEncoder().encode('not gzip');
    assert.equal(code(await fetchTarGz(url, async () => ({ ok: true, value: junk }), { integrity: sri('sha512', archive) })), 'integrity');
  });
});
