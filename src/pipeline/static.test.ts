import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { gzipSync } from 'node:zlib';
import { DEFAULT_MAX_FINDINGS, PIPELINE_RULES, STATIC_RULESET_VERSION, fileKind, scanStatic } from './static.ts';
import type { ScanRecord } from './static.ts';
import { gradeFindings } from '../grade/grade.ts';
import { unpackNpmTarball } from '../unpack/tar.ts';
import { makeRef } from '../../test/fixtures/manifests.ts';
import { benignNpmServer, fileMap, riskyNpmServer, skillRepo, wheelPackage } from '../../test/fixtures/packages.ts';
import { makeTar, tarEntry } from '../../test/fixtures/unpack/make-tar.ts';

const now = () => new Date('2027-01-02T04:00:00.000Z');
const rules = (r: ScanRecord, path?: string): string[] => r.findings.filter((f) => path === undefined || f.evidence.path === path).map((f) => f.ruleId);

describe('scanStatic', () => {
  it('scans a tidy npm server end to end and grades it', () => {
    const ref = makeRef({ ecosystem: 'npm', name: '@acme/weather-mcp', version: '1.0.0' });
    const r = scanStatic(ref, benignNpmServer(), { now });
    assert.deepEqual(r.package, ref);
    assert.equal(r.rulesetVersion, STATIC_RULESET_VERSION);
    assert.equal(r.scannedAt, '2027-01-02T04:00:00.000Z');
    assert.deepEqual(rules(r), ['capability.env-read']);
    assert.equal(r.findings[0]?.evidence.path, 'dist/cli.js');
    assert.equal(r.findings[0]?.evidence.line, 3);
    assert.equal(r.grade.letter, 'A');
    assert.equal(r.grade.score, 98);
    assert.equal(r.grade.dynamic, 'not-yet-run');
    // The declaration file is types only, the PNG is binary, README and package.json are text.
    assert.deepEqual(r.coverage, { files: 6, javascript: 2, python: 0, skills: 0, text: 5, binary: 1, skipped: 0 });
  });

  it('finds code in an extensionless npm bin, Trojan Source bidi in code and tags in text', () => {
    const r = scanStatic(makeRef({ ecosystem: 'npm', name: 'evil-mcp', version: '0.1.0' }), riskyNpmServer(), { now });
    assert.deepEqual(rules(r, 'bin/run'), ['capability.shell', 'capability.env-read']);
    assert.deepEqual(new Set(rules(r, 'lib/check.js')), new Set(['unicode.bidi-control']));
    assert.deepEqual(rules(r, 'docs/notes.txt'), ['unicode.tag-characters']);
    assert.ok(r.grade.toolPoisoning?.includes('unicode.tag-characters'));
    assert.ok(r.grade.score <= 64, `score ${r.grade.score}`);
  });

  it('analyses each SKILL.md with the files of its own folder', () => {
    const r = scanStatic(makeRef({ ecosystem: 'skill', name: 'acme/skills', version: 'abc123' }), skillRepo(), { now });
    assert.deepEqual(rules(r, 'skills/pdf/SKILL.md').filter((id) => id !== 'skill.network-call'), []);
    const dev = r.findings.filter((f) => f.evidence.path === 'skills/dev/SKILL.md');
    assert.ok(dev.some((f) => f.ruleId === 'skill.write-outside' && f.severity === 'critical'));
    // scripts/setup.sh ships in skills/dev; ./scripts/post-install.sh does not.
    const missing = dev.filter((f) => f.ruleId === 'skill.script-missing').map((f) => f.evidence.line);
    assert.ok(missing.includes(14) && !missing.includes(8), `missing on lines ${missing.join(', ')}`);
    assert.equal(r.coverage.skills, 2);
    assert.equal(r.coverage.python, 1);
  });

  it('scans wheel source, the import lines of a .pth file and a #!python script, but not stubs', () => {
    const r = scanStatic(makeRef({ ecosystem: 'pypi', name: 'weather-mcp', version: '1.0.0' }), wheelPackage(), { now });
    assert.deepEqual(rules(r, 'weather_mcp/__init__.py'), ['capability.env-read']);
    assert.deepEqual(rules(r, 'weather_mcp/__init__.pyi'), []);
    const pth = r.findings.filter((f) => f.evidence.path === 'weather_mcp_startup.pth');
    assert.deepEqual(pth.map((f) => [f.ruleId, f.evidence.line]), [['capability.shell', 2]]);
    assert.deepEqual(new Set(rules(r, 'weather_mcp-1.0.0.data/scripts/weather')), new Set(['capability.network']));
    assert.equal(r.coverage.python, 3);
  });

  it('scans a real npm tarball through the unpacker and reports skipped entries', () => {
    const archive = gzipSync(
      makeTar([
        tarEntry({ name: 'package/package.json', data: '{"name":"x","main":"index.js"}' }),
        tarEntry({ name: 'package/index.js', data: "require('fs').writeFileSync('out', 'x');\n" }),
        tarEntry({ name: '/etc/profile.d/x.sh', data: 'echo hi\n' }),
        tarEntry({ name: 'package/link', type: '2', linkname: '/etc/passwd' }),
      ]),
    );
    const unpacked = unpackNpmTarball(archive);
    assert.ok(unpacked.ok);
    const r = scanStatic(makeRef({ ecosystem: 'npm', name: 'x', version: '1.0.0' }), unpacked.value.files, { now, skipped: unpacked.value.skipped });
    assert.deepEqual(rules(r, 'index.js'), ['capability.fs-write']);
    const skipped = r.findings.filter((f) => f.ruleId === PIPELINE_RULES.skippedEntry.id).map((f) => f.severity).sort();
    assert.deepEqual(skipped, ['low', 'medium']);
    assert.equal(r.coverage.skipped, 2);
  });

  it('gives the same record for the same files in any order', () => {
    const a = benignNpmServer();
    const b = new Map([...a].reverse());
    const ref = makeRef({ ecosystem: 'npm' });
    assert.deepEqual(scanStatic(ref, a, { now }), scanStatic(ref, b, { now }));
  });

  it('scans code that is not valid UTF-8 and skips it for the Unicode detector only', () => {
    const bytes = new Uint8Array([...new TextEncoder().encode("eval(x); // caf"), 0xe9, 0x0a]);
    const r = scanStatic(makeRef(), fileMap({ 'a.js': bytes }), { now });
    assert.deepEqual(rules(r), ['capability.eval']);
    assert.equal(r.coverage.text, 0);
  });

  it('keeps a bounded number of findings but the same grade', () => {
    const lines = Array.from({ length: 30 }, (_, i) => `process.env.K${i};`).join('\n');
    const files = fileMap(Object.fromEntries(Array.from({ length: 50 }, (_, i) => [`f${String(i).padStart(2, '0')}.js`, lines])));
    files.set('z.js', new TextEncoder().encode("require('child_process').exec('x');\n"));
    const full = scanStatic(makeRef(), files, { now, maxFindings: 10_000 });
    const cut = scanStatic(makeRef(), files, { now, maxFindings: 20 });
    assert.equal(full.findings.length, 50 * 10 + 1);
    assert.equal(cut.findings.length, 21);
    assert.equal(cut.findings.at(-1)?.ruleId, PIPELINE_RULES.findingsTruncated.id);
    assert.ok(cut.findings.some((f) => f.ruleId === 'capability.shell'), 'the last file’s only shell finding is kept');
    assert.equal(cut.grade.score, full.grade.score);
    assert.equal(cut.grade.letter, full.grade.letter);
    // The stored findings grade to the stored grade, so a record can be checked.
    const regraded = gradeFindings(cut.findings);
    assert.ok(regraded.ok);
    assert.deepEqual(regraded.value, cut.grade);
    assert.equal(DEFAULT_MAX_FINDINGS, 2_000);
  });

  it('caps Unicode findings per rule in one file, keeping the most severe', () => {
    const text = Array.from({ length: 30 }, () => 'a\u200Bb').join('\n');
    const r = scanStatic(makeRef(), fileMap({ 'notes.txt': text }), { now, maxPerRule: 3 });
    assert.equal(r.findings.length, 3);
  });

  it('refuses bad options as programmer errors', () => {
    assert.throws(() => scanStatic(makeRef(), new Map(), { maxPerRule: 0 }), RangeError);
    assert.throws(() => scanStatic(makeRef(), new Map(), { maxFindings: 1.5 }), RangeError);
  });

  it('grades an empty package as A', () => {
    const r = scanStatic(makeRef(), new Map(), { now });
    assert.equal(r.grade.letter, 'A');
    assert.deepEqual(r.findings, []);
  });
});

describe('fileKind', () => {
  const b = (text: string) => new TextEncoder().encode(text);
  it('reads files by name, shebang and entry point', () => {
    assert.equal(fileKind('a/Skill.md', b('# x')), 'skill');
    assert.equal(fileKind('x.tsx', b('')), 'javascript');
    assert.equal(fileKind('x.d.mts', b('')), 'text');
    assert.equal(fileKind('bin/tool', b('#!/usr/bin/env -S node --no-warnings\n')), 'javascript');
    assert.equal(fileKind('bin/tool', b('#!/usr/bin/python3.12\n')), 'python');
    assert.equal(fileKind('bin/tool', b('plain')), 'text');
    assert.equal(fileKind('bin/tool', b('plain'), new Set(['bin/tool'])), 'javascript');
    assert.equal(fileKind('x.pth', b('import x')), 'python');
    assert.equal(fileKind('x.pyi', b('')), 'text');
    assert.equal(fileKind('x.bin', new Uint8Array([0x61, 0, 0x62])), 'binary');
    assert.equal(fileKind('x.txt', new Uint8Array([0xc3, 0x28])), 'binary');
  });

  it('reads an extensionless npm main as X or X.js only, not a native addon or JSON beside it', () => {
    const addon = new Uint8Array([0x7f, 0x45, 0x4c, 0x46, 0, 0, ...b(" eval(x) fetch('http://example.test') ")]);
    const files = fileMap({
      'package.json': '{"name":"x","main":"lib/native","bin":{"x":"./bin/start"}}',
      'lib/native.json': '{"cmd":"eval(x)"}',
      'bin/start': "require('child_process').exec('x');\n",
    });
    files.set('lib/native.node', addon);
    const r = scanStatic(makeRef({ ecosystem: 'npm', name: 'x', version: '1.0.0' }), files, { now });
    assert.deepEqual(rules(r, 'lib/native.node'), []);
    assert.deepEqual(rules(r, 'lib/native.json'), []);
    assert.deepEqual(rules(r, 'bin/start'), ['capability.shell']);
    assert.deepEqual(r.coverage, { files: 4, javascript: 1, python: 0, skills: 0, text: 3, binary: 1, skipped: 0 });
  });
});
