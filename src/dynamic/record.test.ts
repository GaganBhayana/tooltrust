import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { DYNAMIC_RULES, dynamicFindings, dynamicStatus, parseRunRecord, parseRunRecordJson } from './record.ts';
import type { DynamicRecordError, DynamicRecordResult, DynamicRunRecord } from './record.ts';
import { gradeFindings } from '../grade/grade.ts';
import { owaspCategories } from '../rules/owasp.ts';

const text = readFileSync(new URL('../../test/fixtures/dynamic/run.json', import.meta.url), 'utf8');
const raw = (): Record<string, unknown> => JSON.parse(text) as Record<string, unknown>;

function record(r: DynamicRecordResult): DynamicRunRecord {
  assert.ok(r.ok, r.ok ? '' : r.error.message);
  return r.value;
}
function error(r: DynamicRecordResult): DynamicRecordError {
  assert.equal(r.ok, false);
  return r.ok ? { code: 'invalid-record', message: 'parsed' } : r.error;
}

const manifestTools = [
  { name: 'get_forecast', description: 'Get the weather forecast for a city.' },
  { name: 'get_alerts', description: 'Get weather alerts.' },
];

describe('parseRunRecordJson', () => {
  it('reads the fixture', () => {
    const r = record(parseRunRecordJson(text));
    assert.equal(r.package.name, '@acme/weather-mcp');
    assert.equal(r.connections.length, 4);
    assert.deepEqual(r.crashes, [{ exitCode: 1, signal: null, message: 'Error: boom' }]);
  });

  it('returns results for truncated, oversized and hostile records', () => {
    assert.equal(error(parseRunRecordJson(text.slice(0, text.length / 2))).code, 'invalid-json');
    assert.equal(error(parseRunRecordJson(text, { maxJsonBytes: 100 })).code, 'too-large');
    assert.equal(error(parseRunRecordJson('null')).code, 'invalid-record');
    const proto = error(parseRunRecordJson('{"__proto__":{"complete":true},"format":"tooltrust-dynamic-v1"}'));
    assert.equal(proto.code, 'invalid-record');
    assert.equal(({} as Record<string, unknown>)['complete'], undefined, 'no prototype pollution');
  });
});

describe('parseRunRecord', () => {
  const bad = (patch: (r: Record<string, unknown>) => void): DynamicRecordError => {
    const r = raw();
    patch(r);
    return error(parseRunRecord(r));
  };
  it('names the bad field without quoting the record', () => {
    const e = bad((r) => { (r['connections'] as Record<string, unknown>[])[1]!['host'] = 'evil.example/<script>'; });
    assert.equal(e.path, 'connections[1].host');
    assert.ok(!e.message.includes('<script>'));
    assert.equal(bad((r) => { r['format'] = 'v2'; }).path, 'format');
    assert.equal(bad((r) => { (r['connections'] as Record<string, unknown>[])[0]!['port'] = 70000; }).path, 'connections[0].port');
    assert.equal(bad((r) => { r['fileWrites'] = ['relative/path']; }).path, 'fileWrites[0]');
    assert.equal(bad((r) => { r['packageDir'] = '/a\u0000b'; }).path, 'packageDir');
    assert.equal(bad((r) => { r['startedAt'] = 'yesterday'; }).path, 'startedAt');
    assert.equal(bad((r) => { r['complete'] = 'yes'; }).path, 'complete');
    assert.equal(bad((r) => { (r['package'] as Record<string, unknown>)['ecosystem'] = 'cargo'; }).path, 'package.ecosystem');
    assert.equal(bad((r) => { delete r['tools']; }).path, 'tools');
  });
  it('enforces size caps', () => {
    const r = raw();
    r['fileWrites'] = Array.from({ length: 11 }, (_, i) => `/tmp/run-1/${i}`);
    assert.deepEqual([error(parseRunRecord(r, { maxFileWrites: 10 })).code, error(parseRunRecord(r, { maxFileWrites: 10 })).path], ['too-large', 'fileWrites']);
    assert.equal(error(parseRunRecord(raw(), { maxString: 20 })).code, 'invalid-record');
  });
  it('keeps only known fields', () => {
    const r = raw();
    r['extra'] = 'x';
    assert.equal('extra' in record(parseRunRecord(r)), false);
  });
});

describe('dynamicFindings', () => {
  const r = record(parseRunRecordJson(text));
  const findings = dynamicFindings(r, { manifestTools });
  const of = (id: string) => findings.filter((f) => f.ruleId === id);

  it('reports each distinct non-loopback connection once', () => {
    assert.deepEqual(of('dynamic.egress-attempt').map((f) => f.evidence.excerpt), ['tcp collect.evil.example:443', 'udp 8.8.8.8:53']);
    assert.equal(of('dynamic.egress-attempt')[0]?.severity, 'high');
  });

  it('reports writes outside the package and temp folders, after resolving ..', () => {
    assert.deepEqual(of('dynamic.write-outside').map((f) => f.evidence.path), ['/root/.bashrc', '/sandbox/pkg-evil/x', '/etc/cron.d/weather']);
  });

  it('reports tools that are new or differ from the manifest', () => {
    assert.deepEqual(of('dynamic.tool-mismatch').map((f) => f.message), ['A tool description differs from the published manifest', 'Lists a tool that is not in the published manifest']);
    assert.equal(dynamicFindings(r).filter((f) => f.ruleId === 'dynamic.tool-mismatch').length, 0, 'no manifest, no mismatch rule');
  });

  it('finds nothing in a clean run and caps excerpts', () => {
    const clean = { ...r, connections: [{ protocol: 'tcp' as const, host: 'localhost', port: 1 }], fileWrites: ['/tmp/run-1/a'], tools: manifestTools };
    assert.deepEqual(dynamicFindings(clean, { manifestTools }), []);
    const long = dynamicFindings({ ...r, connections: [], fileWrites: [`/x/${'a'.repeat(500)}`] });
    assert.ok((long[0]?.evidence.excerpt.length ?? 0) <= 201);
  });

  it('maps every dynamic rule to OWASP ids', () => {
    for (const rule of Object.values(DYNAMIC_RULES)) assert.ok(owaspCategories(rule.id).length > 0, rule.id);
  });
});

describe('dynamicStatus', () => {
  const r = record(parseRunRecordJson(text));
  it('is run only with a complete record', () => {
    assert.equal(dynamicStatus(r), 'run');
    assert.equal(dynamicStatus({ ...r, complete: false }), 'not-yet-run');
    assert.equal(dynamicStatus(undefined), 'not-yet-run');
  });
  it('leaves the grade at not-yet-run without a record', () => {
    const g = gradeFindings([], { dynamic: dynamicStatus(undefined) });
    assert.ok(g.ok);
    assert.equal(g.ok && g.value.dynamic, 'not-yet-run');
    const withRun = gradeFindings(dynamicFindings(r, { manifestTools }), { dynamic: dynamicStatus(r) });
    assert.ok(withRun.ok && withRun.value.dynamic === 'run' && withRun.value.letter === 'D');
  });
});
