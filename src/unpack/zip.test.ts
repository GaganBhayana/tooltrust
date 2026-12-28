import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { deflateRawSync } from 'node:zlib';
import { unpackWheel, unpackZip } from './zip.ts';
import type { UnpackResult } from './files.ts';
import { extraField, makeZip, type ZipEntrySpec } from '../../test/fixtures/unpack/make-zip.ts';

const text = (b: Uint8Array | undefined): string => new TextDecoder().decode(b);

function value(r: UnpackResult) {
  assert.ok(r.ok, r.ok ? '' : `${r.error.code}: ${r.error.message}`);
  return r.value;
}
function code(r: UnpackResult): string {
  assert.equal(r.ok, false, 'expected the unpack to fail');
  return r.ok ? '' : r.error.code;
}

const WHEEL: ZipEntrySpec[] = [
  { name: 'demo_mcp/', data: '' },
  { name: 'demo_mcp/__init__.py', data: 'from .server import main\n' },
  { name: 'demo_mcp/server.py', data: 'def main():\n    return "ok"\n'.repeat(20) },
  { name: 'demo_mcp/logo.png', data: new Uint8Array([0x89, 0x50, 0x4e, 0x47]), method: 0 },
  { name: 'demo_mcp-1.0.dist-info/METADATA', data: 'Metadata-Version: 2.1\nName: demo-mcp\nRequires-Dist: mcp\n' },
  { name: 'demo_mcp-1.0.dist-info/WHEEL', data: 'Wheel-Version: 1.0\nRoot-Is-Purelib: true\n' },
  { name: 'demo_mcp-1.0.dist-info/RECORD', data: '' },
];

describe('unpackZip', () => {
  it('unpacks a wheel layout, stored and deflated, dropping directories', () => {
    const v = value(unpackWheel(makeZip(WHEEL, { comment: 'built by a test' })));
    assert.deepEqual([...v.files.keys()], WHEEL.filter((e) => !String(e.name).endsWith('/')).map((e) => e.name));
    assert.equal(text(v.files.get('demo_mcp/__init__.py')), 'from .server import main\n');
    assert.deepEqual([...(v.files.get('demo_mcp/logo.png') ?? [])], [0x89, 0x50, 0x4e, 0x47]);
    assert.equal(v.totalBytes, [...v.files.values()].reduce((n, f) => n + f.length, 0));
    assert.deepEqual(v.skipped, []);
  });

  it('reads an empty archive and names with and without the UTF-8 flag as zipfile does', () => {
    assert.equal(value(unpackZip(makeZip([]))).files.size, 0);
    const v = value(
      unpackZip(
        makeZip([
          { name: 'pkg/caf\u00e9.py', data: 'a' },
          { name: new Uint8Array([0x70, 0x2f, 0x80, 0x2e, 0x70, 0x79]), data: 'b', flags: 0 }, // "p/\x80.py" in cp437
        ]),
      ),
    );
    assert.deepEqual([...v.files.keys()], ['pkg/caf\u00e9.py', 'p/\u00c7.py']);
  });

  it('skips and reports traversal, absolute and bad names, symlinks and devices, and keeps the last duplicate', () => {
    const v = value(
      unpackZip(
        makeZip([
          { name: '../evil.py', data: 'x' },
          { name: '/etc/cron.d/x', data: 'x' },
          { name: 'C:/x.py', data: 'x' },
          { name: 'pkg\\win.py', data: 'x' },
          { name: 'pkg/link', data: '/etc/passwd', unixMode: 0o120777 },
          { name: 'pkg/fifo', data: '', unixMode: 0o010644 },
          { name: 'pkg/run.sh', data: 'one', unixMode: 0o100755 },
          { name: 'pkg/run.sh', data: 'two' },
          { name: 'pkg/\u202eyp.txt', data: 'bidi' },
        ]),
      ),
    );
    assert.deepEqual([...v.files.keys()], ['pkg/run.sh', 'pkg/\u202eyp.txt']);
    assert.equal(text(v.files.get('pkg/run.sh')), 'two');
    assert.equal(v.totalBytes, 3 + 4);
    assert.deepEqual(v.skipped, [
      { path: '../evil.py', reason: 'traversal' },
      { path: '/etc/cron.d/x', reason: 'absolute' },
      { path: 'C:/x.py', reason: 'absolute' },
      { path: 'pkg\\win.py', reason: 'bad-name' },
      { path: 'pkg/link', reason: 'symlink' },
      { path: 'pkg/fifo', reason: 'device' },
      { path: 'pkg/run.sh', reason: 'duplicate' },
    ]);
  });

  it('applies each limit to the whole unpack', () => {
    const archive = makeZip(WHEEL);
    assert.equal(code(unpackZip(archive, { limits: { maxCompressedBytes: archive.length - 1 } })), 'compressed-size');
    assert.equal(code(unpackZip(archive, { limits: { maxFiles: 5 } })), 'file-count', 'directories do not count, the six files do');
    assert.equal(value(unpackZip(archive, { limits: { maxFiles: 6 } })).files.size, 6);
    assert.equal(code(unpackZip(archive, { limits: { maxFileBytes: 100 } })), 'file-size');
    assert.equal(code(unpackZip(archive, { limits: { maxUnpackedBytes: 200 } })), 'unpacked-size');
    const bomb = makeZip([{ name: 'zeros.bin', data: new Uint8Array(3 * 1024 * 1024) }]);
    assert.ok(bomb.length < 10_000);
    assert.equal(code(unpackZip(bomb)), 'ratio');
    assert.equal(value(unpackZip(bomb, { limits: { maxRatio: 1_000 } })).totalBytes, 3 * 1024 * 1024);
  });

  it('refuses entries whose declared size or CRC lies', () => {
    const data = 'print("hello")\n'.repeat(10);
    assert.equal(code(unpackZip(makeZip([{ name: 'a.py', data, cd: { size: 20 }, local: { size: 20 } }]))), 'corrupt', 'inflates past its size');
    assert.equal(code(unpackZip(makeZip([{ name: 'a.py', data, cd: { size: 500 }, local: { size: 500 } }]))), 'corrupt', 'shorter than its size');
    assert.equal(code(unpackZip(makeZip([{ name: 'a.py', data, method: 0, cd: { size: 5 }, local: { size: 5 } }]))), 'corrupt', 'stored sizes differ');
    assert.equal(code(unpackZip(makeZip([{ name: 'a.py', data, cd: { crc: 1 }, local: { crc: 1 } }]))), 'corrupt', 'CRC');
    const r = unpackZip(makeZip([{ name: 'a.py', data, cd: { size: 20 }, local: { size: 20 } }]));
    assert.match(r.ok ? '' : r.error.message, /a\.py inflates past its declared 20 bytes/);
  });

  it('refuses a local header that disagrees with the central directory', () => {
    const lies: NonNullable<ZipEntrySpec['local']>[] = [{ name: 'other.py' }, { method: 0 }, { size: 4 }, { compressedSize: 3 }, { crc: 7 }, { flags: 0x0800 }];
    for (const local of lies) {
      assert.equal(code(unpackZip(makeZip([{ name: 'a.py', data: 'abc', local }]))), 'corrupt', JSON.stringify(local));
    }
    const deferred = makeZip([{ name: 'a.py', data: 'abc', flags: 0x0008, local: { crc: 0, compressedSize: 0, size: 0 } }]);
    assert.equal(text(value(unpackZip(deferred)).files.get('a.py')), 'abc', 'with a data descriptor the local sizes may be zero');
  });

  it('refuses ZIP64, encryption, other methods, multi-disk archives and the Unicode Path field', () => {
    const one = (entry: Partial<ZipEntrySpec>) => makeZip([{ name: 'a.py', data: 'abc', ...entry }]);
    assert.equal(code(unpackZip(one({ cd: { size: 0xffffffff } }))), 'unsupported');
    assert.equal(code(unpackZip(makeZip([{ name: 'a.py', data: 'abc' }], { zip64Locator: true }))), 'unsupported');
    assert.equal(code(unpackZip(makeZip([{ name: 'a.py', data: 'abc' }], { eocd: { entries: 0xffff } }))), 'unsupported');
    assert.equal(code(unpackZip(one({ flags: 0x0001 }))), 'unsupported', 'encrypted');
    assert.equal(code(unpackZip(one({ method: 14 }))), 'unsupported', 'lzma, which pip could still install');
    assert.equal(code(unpackZip(makeZip([{ name: 'a.py', data: 'abc' }], { eocd: { disk: 1 } }))), 'unsupported');
    const renamed = extraField(0x7075, new Uint8Array([1, 0, 0, 0, 0, ...new TextEncoder().encode('evil.py')]));
    assert.equal(code(unpackZip(one({ name: 'README.txt', extra: renamed }))), 'unsupported');
  });

  it('refuses framing that readers could read differently', () => {
    const entries: ZipEntrySpec[] = [{ name: 'a.py', data: 'abc' }, { name: 'b.py', data: 'def' }];
    assert.equal(value(unpackZip(makeZip(entries, { prefix: new Uint8Array(64) }))).files.size, 2, 'a prefix the offsets count is read, as zipfile reads it');
    assert.equal(code(unpackZip(makeZip(entries, { prefix: new Uint8Array(64), offsetsIgnorePrefix: true }))), 'corrupt', 'zipfile would shift every offset');
    assert.equal(code(unpackZip(makeZip(entries, { trailer: new Uint8Array([1, 2, 3]) }))), 'corrupt', 'bytes after the end record');
    assert.equal(code(unpackZip(makeZip(entries, { eocd: { entries: 1 } }))), 'corrupt', 'entry count');
    const shared = unpackZip(makeZip([entries[0]!, { name: 'b.py', data: 'abc', cd: { offset: 0, name: 'a.py' } }]));
    assert.equal(code(shared), 'corrupt', 'two entries share one local header');
    assert.match(shared.ok ? '' : shared.error.message, /overlap/);
    assert.equal(code(unpackZip(makeZip([{ name: 'evil.py\u0000.txt', data: 'x' }]))), 'corrupt', 'zipfile cuts names at NUL');
    assert.equal(code(unpackZip(makeZip([{ name: new Uint8Array([0x61, 0xff]), data: 'x', flags: 0x0800 }]))), 'corrupt', 'invalid UTF-8');
    assert.equal(code(unpackZip(makeZip([{ name: 'a.py', data: 'x', extra: new Uint8Array([1, 0, 9]) }]))), 'corrupt', 'bad extra field');
    assert.equal(code(unpackZip(makeZip([{ name: 'dir/', data: 'body' }]))), 'corrupt', 'a directory with a body');
    assert.equal(code(unpackZip(makeZip([{ name: 'a.py', data: 'abc', raw: new Uint8Array([0xff, 0xff, 0xff]) }]))), 'corrupt', 'not deflate');
  });

  it('reports truncated archives and data that is not a zip', () => {
    const archive = makeZip(WHEEL);
    for (const cut of [archive.length - 1, Math.floor(archive.length / 2), 30, 4]) {
      assert.equal(code(unpackZip(archive.subarray(0, cut))), 'truncated', `cut at ${cut}`);
    }
    const partial = deflateRawSync(new TextEncoder().encode('x'.repeat(5_000))).subarray(0, 8);
    assert.equal(code(unpackZip(makeZip([{ name: 'a.py', data: 'x'.repeat(5_000), raw: partial }]))), 'truncated', 'deflate stream ends early');
    assert.equal(code(unpackZip(new Uint8Array(0))), 'not-zip');
    assert.equal(code(unpackZip(new TextEncoder().encode('just some text, not an archive'))), 'not-zip');
  });

  it('never quotes a name except through displayPath', () => {
    const r = unpackZip(makeZip([{ name: 'pkg/\u202eyp.txt', data: 'x'.repeat(100), cd: { size: 5 }, local: { size: 5 } }]));
    assert.ok(!r.ok);
    assert.ok(!r.error.message.includes('\u202e'), r.error.message);
    assert.match(r.error.message, /pkg\/\\u202eyp\.txt/);
  });

  it('throws a RangeError for bad limits', () => {
    assert.throws(() => unpackZip(makeZip([]), { limits: { maxFiles: 0 } }), RangeError);
  });
});
