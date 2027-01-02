import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, mkdir, readdir, readFile, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, relative, resolve, sep } from 'node:path';
import { MemoryScanStore, encodeSegment, parseScanRecord, scanPath } from './store.ts';
import type { ScanStore } from './store.ts';
import { execFileSync } from 'node:child_process';
import { FileScanStore, MAX_RECORD_BYTES } from './file.ts';
import { scanStatic } from '../pipeline/static.ts';
import type { ScanRecord } from '../pipeline/static.ts';
import type { PackageRef } from '../model.ts';
import { benignNpmServer } from '../../test/fixtures/packages.ts';

const now = () => new Date('2027-01-02T04:00:00.000Z');
const record = (ref: PackageRef, rulesetVersion?: string): ScanRecord => {
  const r = scanStatic(ref, benignNpmServer(), { now });
  return rulesetVersion === undefined ? r : { ...r, rulesetVersion };
};
const scoped: PackageRef = { ecosystem: 'npm', name: '@acme/weather-mcp', version: '1.0.0' };

/** Names a hostile registry could publish. */
const HOSTILE_NAMES = [
  '../../../etc/passwd',
  '..',
  '.',
  '.hidden',
  'a/../../b',
  'C:\\Windows\\system32',
  'con',
  'NUL.txt',
  'name\u0000with-nul',
  'line\nbreak',
  'x'.repeat(1_000),
  'caf\u00E9\u202E',
  '~tilde',
  '%2E%2E',
];

async function* walk(dir: string): AsyncGenerator<string> {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) yield* walk(path);
    else yield path;
  }
}

describe('encodeSegment', () => {
  it('keeps plain lowercase names readable and encodes the rest', () => {
    assert.equal(encodeSegment('weather-mcp'), 'weather-mcp');
    assert.equal(encodeSegment('1.0.0-beta.1'), '1.0.0-beta.1');
    assert.equal(encodeSegment('@acme/weather-mcp'), '%40acme%2Fweather-mcp');
    assert.equal(encodeSegment('JSONStream'), '%4A%53%4F%4E%53tream');
    assert.equal(encodeSegment('..'), '%2E%2E');
    assert.equal(encodeSegment('.hidden'), '%2Ehidden');
    assert.equal(encodeSegment('1.0.'), '1.0%2E');
    assert.equal(encodeSegment('con'), '%63on');
    assert.equal(encodeSegment('nul.1'), '%6Eul.1');
    assert.equal(encodeSegment('caf\u00E9'), 'caf%C3%A9');
  });

  it('keeps names that differ only in case apart, even on a case-insensitive disk', () => {
    const names = ['foo', 'Foo', 'FOO', 'fOo', '%46oo', 'f%4Fo'];
    const folded = names.map((n) => encodeSegment(n)?.toLowerCase());
    assert.equal(new Set(folded).size, names.length);
  });

  it('never yields a separator, a dot segment or a leading dot', () => {
    for (const name of HOSTILE_NAMES) {
      const s = encodeSegment(name);
      assert.ok(s !== undefined, name);
      assert.doesNotMatch(s, /[/\\\u0000-\u001f]/);
      assert.ok(!s.startsWith('.') && !s.endsWith('.'), s);
      assert.ok(s.length <= 120, `${s.length}`);
    }
  });

  it('shortens long names with a hash and keeps them apart', () => {
    const a = encodeSegment('a'.repeat(500)) ?? '';
    const b = encodeSegment(`${'a'.repeat(499)}b`) ?? '';
    assert.notEqual(a, b);
    assert.match(a, /^a{80}~[0-9a-f]{32}$/);
    // A cut never splits an escape.
    const c = encodeSegment('/'.repeat(200)) ?? '';
    assert.match(c, /^(?:%2F)+~[0-9a-f]{32}$/);
  });

  it('refuses empty names and unpaired surrogates', () => {
    assert.equal(encodeSegment(''), undefined);
    assert.equal(encodeSegment('a\uD800'), undefined);
    assert.equal(encodeSegment('\uDC00a'), undefined);
    assert.equal(encodeSegment('\u{1F600}'), '%F0%9F%98%80');
  });
});

describe('scanPath', () => {
  it('builds ecosystem, name and version segments', () => {
    assert.deepEqual(scanPath(scoped), { ok: true, value: ['npm', '%40acme%2Fweather-mcp', '1.0.0.json'] });
  });

  it('refuses unknown ecosystems and empty or oversized parts', () => {
    for (const ref of [
      { ecosystem: 'cargo', name: 'x', version: '1' },
      { ecosystem: '..', name: 'x', version: '1' },
      { ecosystem: 'npm', name: '', version: '1' },
      { ecosystem: 'npm', name: 'x', version: '' },
      { ecosystem: 'npm', name: 'x'.repeat(1_025), version: '1' },
      { ecosystem: 'npm', name: 'a\uD800', version: '1' },
    ]) {
      const r = scanPath(ref as PackageRef);
      assert.equal(r.ok, false);
      if (!r.ok) assert.equal(r.error.code, 'invalid-ref');
    }
  });
});

describe('parseScanRecord', () => {
  it('accepts a record and names the bad field without quoting it', () => {
    assert.ok(parseScanRecord(JSON.parse(JSON.stringify(record(scoped)))).ok);
    const bad = { ...record(scoped), findings: [{ ruleId: 'x', severity: '<script>', message: '', evidence: { excerpt: '' } }] };
    const r = parseScanRecord(bad);
    assert.equal(r.ok, false);
    if (!r.ok) {
      assert.equal(r.error.code, 'corrupt');
      assert.match(r.error.message, /^findings\[0\]/);
      assert.doesNotMatch(r.error.message, /script/);
    }
    for (const v of [null, [], 'x', { ...record(scoped), grade: { ...record(scoped).grade, letter: 'E' } }, { ...record(scoped), scannedAt: 'soon' }]) {
      assert.equal(parseScanRecord(v).ok, false);
    }
  });

  it('checks the coverage counts and every deduction', () => {
    const good = record(scoped);
    assert.ok(good.grade.deductions.length > 0);
    const cases: [unknown, RegExp][] = [
      [{ ...good, coverage: { ...good.coverage, files: '<b>' } }, /^coverage\.files /],
      [{ ...good, coverage: { ...good.coverage, text: -1 } }, /^coverage\.text /],
      [{ ...good, coverage: { ...good.coverage, skipped: 1.5 } }, /^coverage\.skipped /],
      [{ ...good, coverage: [] }, /^coverage must/],
      [{ ...good, grade: { ...good.grade, deductions: [null] } }, /^grade\.deductions\[0\]: must be an object/],
      [{ ...good, grade: { ...good.grade, deductions: [{ ...good.grade.deductions[0], severity: '<i>' }] } }, /^grade\.deductions\[0\]: severity/],
      [{ ...good, grade: { ...good.grade, deductions: [{ ...good.grade.deductions[0], deduction: '8' }] } }, /^grade\.deductions\[0\]: deduction/],
      [{ ...good, grade: { ...good.grade, deductions: [{ ...good.grade.deductions[0], capped: 'no' }] } }, /^grade\.deductions\[0\]: capped/],
    ];
    for (const [value, message] of cases) {
      const r = parseScanRecord(value);
      assert.equal(r.ok, false);
      if (!r.ok) {
        assert.match(r.error.message, message);
        assert.doesNotMatch(r.error.message, /<[bi]>/);
      }
    }
  });
});

function storeContract(name: string, make: () => Promise<ScanStore>): void {
  describe(`${name} (ScanStore contract)`, () => {
    it('stores, reads back and treats the same version and ruleset as a no-op', async () => {
      const store = await make();
      assert.deepEqual(await store.get(scoped), { ok: true, value: undefined });
      assert.deepEqual(await store.put(record(scoped)), { ok: true, value: 'stored' });
      const later = { ...record(scoped), scannedAt: '2027-02-01T00:00:00.000Z' };
      assert.deepEqual(await store.put(later), { ok: true, value: 'unchanged' });
      const got = await store.get(scoped);
      assert.ok(got.ok);
      assert.deepEqual(got.value, record(scoped));
    });

    it('replaces a record from another ruleset', async () => {
      const store = await make();
      await store.put(record(scoped, 'static-0'));
      assert.deepEqual(await store.put(record(scoped)), { ok: true, value: 'replaced' });
      const got = await store.get(scoped);
      assert.equal(got.ok && got.value?.rulesetVersion, record(scoped).rulesetVersion);
    });

    it('keeps versions, ecosystems and case-different names apart', async () => {
      const store = await make();
      const refs: PackageRef[] = [
        scoped,
        { ...scoped, version: '1.0.1' },
        { ...scoped, ecosystem: 'registry' },
        { ecosystem: 'npm', name: 'JSONStream', version: '1.0.0' },
        { ecosystem: 'npm', name: 'jsonstream', version: '1.0.0' },
      ];
      for (const ref of refs) assert.deepEqual(await store.put(record(ref)), { ok: true, value: 'stored' });
      for (const ref of refs) {
        const got = await store.get(ref);
        assert.ok(got.ok && got.value !== undefined);
        assert.deepEqual(got.value.package, ref);
      }
    });

    it('stores hostile names and reads each back', async () => {
      const store = await make();
      for (const name of HOSTILE_NAMES) {
        const ref: PackageRef = { ecosystem: 'pypi', name, version: name };
        assert.deepEqual(await store.put(record(ref)), { ok: true, value: 'stored' }, JSON.stringify(name));
        const got = await store.get(ref);
        assert.ok(got.ok && got.value !== undefined);
        assert.deepEqual(got.value.package, ref);
      }
    });

    it('refuses an invalid record or ref', async () => {
      const store = await make();
      const r = await store.put({ ...record(scoped), findings: 'none' } as unknown as ScanRecord);
      assert.equal(!r.ok && r.error.code, 'invalid-record');
      const g = await store.get({ ecosystem: 'npm', name: '', version: '1' });
      assert.equal(!g.ok && g.error.code, 'invalid-ref');
    });

    it('does not share objects with the caller', async () => {
      const store = await make();
      const r = record(scoped);
      await store.put(r);
      (r.findings as unknown as unknown[]).length = 0;
      const got = await store.get(scoped);
      assert.ok(got.ok && got.value !== undefined && got.value.findings.length > 0);
    });
  });
}

storeContract('MemoryScanStore', async () => new MemoryScanStore());

describe('FileScanStore', () => {
  let base = '';
  let n = 0;
  const root = () => join(base, `store-${n++}`, 'data', 'scans');
  before(async () => {
    base = await mkdtemp(join(tmpdir(), 'tooltrust-store-'));
  });
  after(async () => {
    await rm(base, { recursive: true, force: true });
  });

  storeContract('FileScanStore', async () => new FileScanStore(root()));

  it('writes data/scans/<ecosystem>/<name>/<version>.json as formatted JSON', async () => {
    const dir = root();
    const store = new FileScanStore(dir);
    await store.put(record(scoped));
    const file = join(dir, 'npm', '%40acme%2Fweather-mcp', '1.0.0.json');
    const text = await readFile(file, 'utf8');
    assert.ok(text.endsWith('}\n'));
    assert.deepEqual(JSON.parse(text), record(scoped));
  });

  it('keeps every hostile name inside the root, one file per name, with no temporary files left', async () => {
    const dir = root();
    const store = new FileScanStore(dir);
    for (const name of HOSTILE_NAMES) await store.put(record({ ecosystem: 'npm', name, version: '1.0.0' }));
    const files: string[] = [];
    for await (const file of walk(resolve(dir, '..', '..'))) files.push(file);
    assert.equal(files.length, HOSTILE_NAMES.length);
    for (const file of files) {
      const rel = relative(resolve(dir), file);
      assert.ok(!rel.startsWith('..') && rel.split(sep).length === 3, rel);
      assert.ok(!rel.split(sep).some((s) => s.startsWith('.')), rel);
    }
  });

  it('refuses to follow a symlinked folder out of the root', async () => {
    const dir = root();
    const outside = join(base, `outside-${n++}`);
    await mkdir(outside, { recursive: true });
    await mkdir(join(dir, 'npm'), { recursive: true });
    await symlink(outside, join(dir, 'npm', '%40acme%2Fweather-mcp'));
    const store = new FileScanStore(dir);
    const put = await store.put(record(scoped));
    assert.equal(!put.ok && put.error.code, 'not-a-directory');
    const got = await store.get(scoped);
    assert.equal(!got.ok && got.error.code, 'not-a-directory');
    assert.deepEqual(await readdir(outside), []);
  });

  it('refuses a symlinked record file and writes nothing through it', async () => {
    const dir = root();
    const target = join(base, `target-${n++}.json`);
    await writeFile(target, 'keep');
    await mkdir(join(dir, 'npm', '%40acme%2Fweather-mcp'), { recursive: true });
    await symlink(target, join(dir, 'npm', '%40acme%2Fweather-mcp', '1.0.0.json'));
    const store = new FileScanStore(dir);
    const put = await store.put(record(scoped));
    assert.equal(!put.ok && put.error.code, 'not-a-directory');
    assert.equal(await readFile(target, 'utf8'), 'keep');
  });

  it('replaces a corrupt record and reports one that is for another package', async () => {
    const dir = root();
    const store = new FileScanStore(dir);
    const folder = join(dir, 'npm', '%40acme%2Fweather-mcp');
    await mkdir(folder, { recursive: true });
    await writeFile(join(folder, '1.0.0.json'), '{ not json');
    const got = await store.get(scoped);
    assert.equal(!got.ok && got.error.code, 'corrupt');
    assert.deepEqual(await store.put(record(scoped)), { ok: true, value: 'replaced' });
    // A record copied to the wrong file is not served as this package.
    await writeFile(join(folder, '2.0.0.json'), JSON.stringify(record(scoped)));
    const wrong = await store.get({ ...scoped, version: '2.0.0' });
    assert.equal(!wrong.ok && wrong.error.code, 'mismatch');
  });

  it('refuses a record too large to read back, before writing anything', async () => {
    const dir = root();
    const store = new FileScanStore(dir);
    const base = record(scoped);
    const huge: ScanRecord = { ...base, findings: [{ ruleId: 'x', severity: 'info', message: '', evidence: { excerpt: 'x'.repeat(MAX_RECORD_BYTES) } }] };
    const put = await store.put(huge);
    assert.equal(!put.ok && put.error.code, 'too-large');
    assert.deepEqual(await store.get(scoped), { ok: true, value: undefined });
    assert.deepEqual(await store.put(base), { ok: true, value: 'stored' });
  });

  it('refuses a FIFO at the record path without blocking', { skip: process.platform === 'win32' }, async () => {
    const dir = root();
    const folder = join(dir, 'npm', '%40acme%2Fweather-mcp');
    await mkdir(folder, { recursive: true });
    execFileSync('mkfifo', [join(folder, '1.0.0.json')]);
    const store = new FileScanStore(dir);
    const got = await store.get(scoped);
    assert.equal(!got.ok && got.error.code, 'not-a-directory');
    const put = await store.put(record(scoped));
    assert.equal(!put.ok && put.error.code, 'not-a-directory');
  });

  it('error messages never quote the package name', async () => {
    const dir = root();
    await mkdir(join(dir, 'npm'), { recursive: true });
    await writeFile(join(dir, 'npm', 'evil-name'), 'a file where a folder should be');
    const store = new FileScanStore(dir);
    const put = await store.put(record({ ecosystem: 'npm', name: 'evil-name', version: '1' }));
    assert.equal(put.ok, false);
    if (!put.ok) assert.doesNotMatch(put.error.message, /evil/);
  });
});
