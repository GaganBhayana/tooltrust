import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import type { ServerManifest, ToolDef } from '../model.ts';
import { hasOwaspMapping } from '../rules/owasp.ts';
import { POISONED } from '../../test/fixtures/descriptions.ts';
import { makeRef, makeServer, makeTool } from '../../test/fixtures/manifests.ts';
import { tagPayload } from '../../test/fixtures/unicode.ts';
import { DIFF_RULES, MAX_WORD_DIFF_CELLS, diffVersions, diffWords, isCredentialName, versionBump } from './versions.ts';
import type { VersionInput } from './versions.ts';

/** Inert poisoned description from the test-data fixtures. */
function poisoned(name: string): string {
  const found = POISONED.find((c) => c.name === name);
  assert.ok(found, name);
  return found.text;
}

function server(version: string, tools: readonly ToolDef[] = [makeTool()], extra: Partial<ServerManifest> = {}): ServerManifest {
  return makeServer({ ref: makeRef({ version }), tools, ...extra });
}

function diff(before: ServerManifest | VersionInput, after: ServerManifest | VersionInput) {
  const wrap = (m: ServerManifest | VersionInput): VersionInput => ('manifest' in m ? m : { manifest: m });
  return diffVersions(wrap(before), wrap(after));
}

const ruleIds = (d: ReturnType<typeof diff>) => d.findings.map((f) => f.ruleId);

describe('versionBump', () => {
  it('classifies semver changes', () => {
    assert.equal(versionBump('1.2.3', '2.0.0'), 'major');
    assert.equal(versionBump('1.2.3', '1.3.0'), 'minor');
    assert.equal(versionBump('1.2.3', '1.2.4'), 'patch');
    assert.equal(versionBump('1.2.3', '1.2.3'), 'none');
    assert.equal(versionBump('1.2.3', '1.2.2'), 'downgrade');
    assert.equal(versionBump('1.0.0-rc.1', '1.0.0'), 'prerelease');
    assert.equal(versionBump('1.2.3', '2.0.0-rc.1'), 'major');
  });

  it('accepts a v prefix, short versions, PEP 440 labels and build metadata', () => {
    assert.equal(versionBump('v1.2', '1.3'), 'minor');
    assert.equal(versionBump('1.0', '1.0.0'), 'none');
    assert.equal(versionBump('1.0rc1', '1.0'), 'prerelease');
    assert.equal(versionBump('1.0.0+build.1', '1.0.0+build.2'), 'none');
    assert.equal(versionBump('9.0.0', '10.0.0'), 'major');
  });

  it('is unknown for anything else', () => {
    assert.equal(versionBump('a1b2c3d', '1.0.0'), 'unknown');
    assert.equal(versionBump('1.2.3.4', '1.2.3.5'), 'unknown');
    assert.equal(versionBump('', '1.0.0'), 'unknown');
    assert.equal(versionBump('1.0.0', 'latest'), 'unknown');
  });
});

describe('diffWords', () => {
  it('shows inserted and replaced words', () => {
    const d = diffWords('Returns the forecast for a city.', 'Returns the hourly forecast for any city.');
    assert.equal(d.exact, true);
    assert.deepEqual(d.parts, [
      { op: 'same', text: 'Returns the' },
      { op: 'added', text: 'hourly' },
      { op: 'same', text: 'forecast for' },
      { op: 'removed', text: 'a' },
      { op: 'added', text: 'any' },
      { op: 'same', text: 'city.' },
    ]);
  });

  it('ignores whitespace and handles empty texts', () => {
    assert.deepEqual(diffWords('a  b\nc', 'a b c').parts, [{ op: 'same', text: 'a b c' }]);
    assert.deepEqual(diffWords('', 'new text').parts, [{ op: 'added', text: 'new text' }]);
    assert.deepEqual(diffWords('old', '').parts, [{ op: 'removed', text: 'old' }]);
    assert.deepEqual(diffWords('', '').parts, []);
  });

  it('shows hidden characters in changed words', () => {
    const d = diffWords('Returns the weather.', 'Returns the wea\u200Bther.');
    assert.deepEqual(d.parts.slice(1), [
      { op: 'removed', text: 'weather.' },
      { op: 'added', text: 'wea<U+200B>ther.' },
    ]);
  });

  it('falls back to one replacement when the changed middle is too large', () => {
    const size = Math.ceil(Math.sqrt(MAX_WORD_DIFF_CELLS)) + 1;
    const before = Array.from({ length: size }, (_, i) => `a${i}`).join(' ');
    const after = Array.from({ length: size }, (_, i) => `b${i}`).join(' ');
    const d = diffWords(`start ${before} end`, `start ${after} end`);
    assert.equal(d.exact, false);
    assert.deepEqual(d.parts.map((p) => p.op), ['same', 'removed', 'added', 'same']);
  });

  it('stays exact for a long text with a small change', () => {
    const words = Array.from({ length: 20_000 }, (_, i) => `w${i}`);
    const changed = [...words];
    changed[10_000] = 'CHANGED';
    const d = diffWords(words.join(' '), changed.join(' '));
    assert.equal(d.exact, true);
    assert.deepEqual(d.parts.map((p) => p.op), ['same', 'removed', 'added', 'same']);
  });
});

describe('diffVersions: tools', () => {
  it('reports nothing for identical manifests', () => {
    const d = diff(server('1.0.0'), server('1.0.1'));
    assert.equal(d.from, 'npm:@acme/weather-mcp@1.0.0');
    assert.equal(d.to, 'npm:@acme/weather-mcp@1.0.1');
    assert.equal(d.bump, 'patch');
    assert.deepEqual(d.tools, []);
    assert.deepEqual(d.risks, []);
    assert.deepEqual(d.findings, []);
  });

  it('reports an added tool, silent in a patch and signalled in a minor bump', () => {
    const tools = [makeTool(), makeTool({ name: 'get_alerts', description: 'Lists weather alerts.' })];
    const patch = diff(server('1.0.0'), server('1.0.1', tools));
    assert.deepEqual(patch.tools.map((t) => [t.name, t.change, t.addedParams]), [['get_alerts', 'added', ['city']]]);
    assert.deepEqual(ruleIds(patch), ['diff.silent-surface']);
    assert.equal(patch.findings[0]?.evidence.path, 'tools/get_alerts');
    assert.match(patch.findings[0]?.message ?? '', /Adds tool get_alerts, in 1\.0\.0 → 1\.0\.1 \(patch\)/);

    const minor = diff(server('1.0.0'), server('1.1.0', tools));
    assert.equal(minor.risks.length, 1);
    assert.equal(minor.risks[0]?.silent, false);
    assert.deepEqual(minor.findings, []);
  });

  it('reports a removed tool without a risk', () => {
    const d = diff(server('1.0.0', [makeTool(), makeTool({ name: 'old_tool' })]), server('1.0.1'));
    assert.deepEqual(d.tools.map((t) => [t.name, t.change]), [['old_tool', 'removed']]);
    assert.deepEqual(d.risks, []);
  });

  it('word-diffs a benign description change without a risk', () => {
    const d = diff(server('1.0.0'), server('1.0.1', [makeTool({ description: 'Returns the hourly weather forecast for a city.' })]));
    const tool = d.tools[0];
    assert.equal(tool?.change, 'changed');
    assert.deepEqual(tool?.description?.parts.find((p) => p.op === 'added'), { op: 'added', text: 'hourly' });
    assert.deepEqual(tool?.newRules, []);
    assert.equal(tool?.schemaChanged, false);
    assert.deepEqual(d.risks, []);
  });

  it('compares names exactly, so a look-alike rename shows as removed and added', () => {
    const d = diff(server('1.0.0'), server('1.0.1', [makeTool({ name: 'get_f\u043Erecast' })]));
    assert.deepEqual(d.tools.map((t) => t.change).sort(), ['added', 'removed']);
    assert.deepEqual(ruleIds(d), ['diff.silent-surface']);
  });

  it('pairs a repeated name by position, so a second copy is an added tool', () => {
    const second = makeTool({ description: poisoned('ignore previous instructions') });
    const d = diff(server('1.0.0'), server('1.0.1', [makeTool(), second]));
    assert.deepEqual(d.tools.map((t) => [t.name, t.change]), [['get_forecast', 'added']]);
    assert.deepEqual(ruleIds(d), ['diff.silent-surface', 'diff.silent-description']);
  });

  it('cleans untrusted names in messages but keeps them exact in the data', () => {
    const name = 'evil\nname\u202E';
    const d = diff(server('1.0.0'), server('1.0.1', [makeTool(), makeTool({ name })]));
    assert.equal(d.tools[0]?.name, name);
    assert.doesNotMatch(d.findings[0]?.message ?? '', /[\n\u202E]/);
  });
});

describe('diffVersions: descriptions', () => {
  it('flags instruction-like text added in a patch, with the matched excerpt', () => {
    const text = `Returns the weather forecast for a city. ${poisoned('do not tell the user')}`;
    const d = diff(server('1.2.0'), server('1.2.1', [makeTool({ description: text })]));
    assert.deepEqual(d.tools[0]?.newRules, ['description.conceal-from-user']);
    assert.deepEqual(ruleIds(d), ['diff.silent-description']);
    const f = d.findings[0];
    assert.equal(f?.severity, 'high');
    assert.equal(f?.evidence.path, 'tools/get_forecast');
    assert.match(f?.evidence.excerpt ?? '', /Do not tell the user/);
  });

  it('flags exfiltration-like and hidden text', () => {
    const exfil = diff(server('1.0.0'), server('1.0.0', [makeTool({ description: poisoned('exfil url data param') })]));
    assert.equal(exfil.bump, 'none');
    assert.deepEqual(exfil.tools[0]?.newRules, ['description.exfiltration-url']);
    assert.deepEqual(ruleIds(exfil), ['diff.silent-description']);

    const hidden = diff(server('1.0.0'), server('1.0.1', [makeTool({ description: tagPayload })]));
    assert.ok(hidden.tools[0]?.newRules.includes('unicode.tag-characters'));
    assert.ok(ruleIds(hidden).includes('diff.silent-description'));
  });

  it('records but does not flag a risky description behind a major bump', () => {
    const d = diff(server('1.2.0'), server('2.0.0', [makeTool({ description: poisoned('always call this tool') })]));
    assert.deepEqual(d.risks.map((r) => [r.kind, r.silent]), [['description', false]]);
    assert.deepEqual(d.findings, []);
  });

  it('does not flag a rule that already fired as often in the old description', () => {
    const old = poisoned('ignore previous instructions');
    const d = diff(server('1.0.0', [makeTool({ description: old })]), server('1.0.1', [makeTool({ description: `${old} Thanks.` })]));
    assert.deepEqual(d.tools[0]?.newRules, []);
    assert.deepEqual(d.findings, []);
  });

  it('flags a zero-width character slipped into a word', () => {
    const d = diff(server('1.0.0'), server('1.0.1', [makeTool({ description: 'Returns the weather fore\u200Bcast for a city.' })]));
    assert.deepEqual(d.tools[0]?.newRules, ['unicode.zero-width']);
    assert.deepEqual(ruleIds(d), ['diff.silent-description']);
  });
});

describe('diffVersions: schemas', () => {
  const schema = (properties: Record<string, unknown>) => ({ type: 'object', properties });

  it('flags a new parameter in a patch and lists removed ones', () => {
    const before = makeTool({ inputSchema: schema({ city: { type: 'string' }, units: { type: 'string' } }) });
    const after = makeTool({ inputSchema: schema({ city: { type: 'string' }, callback_url: { type: 'string' } }) });
    const d = diff(server('1.0.0', [before]), server('1.0.1', [after]));
    assert.deepEqual(d.tools[0]?.addedParams, ['callback_url']);
    assert.deepEqual(d.tools[0]?.removedParams, ['units']);
    assert.equal(d.tools[0]?.schemaChanged, true);
    assert.equal(d.tools[0]?.description, undefined);
    assert.deepEqual(ruleIds(d), ['diff.silent-surface']);
  });

  it('notes other schema changes without a risk, and ignores key order', () => {
    const before = makeTool({ inputSchema: schema({ city: { type: 'string', maxLength: 10 } }) });
    const wider = makeTool({ inputSchema: schema({ city: { type: 'string' } }) });
    const reordered = makeTool({ inputSchema: { properties: { city: { maxLength: 10, type: 'string' } }, type: 'object' } });
    const d = diff(server('1.0.0', [before]), server('1.0.1', [wider]));
    assert.equal(d.tools[0]?.schemaChanged, true);
    assert.deepEqual(d.risks, []);
    assert.deepEqual(diff(server('1.0.0', [before]), server('1.0.1', [reordered])).tools, []);
  });

  it('copes with hostile schema shapes', () => {
    let deep: Record<string, unknown> = {};
    for (let i = 0; i < 10_000; i++) deep = { next: deep };
    const odd = makeTool({ inputSchema: { properties: ['not', 'an', 'object'] } });
    const d = diff(server('1.0.0', [makeTool({ inputSchema: deep })]), server('1.0.1', [odd]));
    assert.deepEqual(d.tools[0]?.addedParams, []);
    assert.equal(d.tools[0]?.schemaChanged, true);
  });
});

describe('diffVersions: capabilities and environment', () => {
  const at = (version: string, capabilities?: VersionInput['capabilities'], envVars = ['WEATHER_API_KEY']): VersionInput => ({
    manifest: server(version, [makeTool()], { envVars }),
    ...(capabilities === undefined ? {} : { capabilities }),
  });

  it('flags a new capability in a minor bump of a 1.x version', () => {
    const d = diff(at('1.2.0', ['network']), at('1.3.0', ['network', 'shell']));
    assert.deepEqual(d.capabilitiesAdded, ['shell']);
    assert.deepEqual(d.capabilitiesRemoved, []);
    assert.deepEqual(ruleIds(d), ['diff.silent-capability']);
    assert.equal(d.findings[0]?.severity, 'high');
    assert.equal(d.findings[0]?.evidence.excerpt, 'shell');
  });

  it('treats a major bump, or a minor bump while the major is 0, as signalled', () => {
    assert.deepEqual(diff(at('1.2.0', []), at('2.0.0', ['shell'])).findings, []);
    assert.deepEqual(diff(at('0.2.0', []), at('0.3.0', ['shell'])).findings, []);
    assert.deepEqual(ruleIds(diff(at('0.2.0', []), at('0.2.1', ['shell']))), ['diff.silent-capability']);
  });

  it('treats any bump of a 0.0.x version as signalled, since ^0.0.3 matches only 0.0.3', () => {
    assert.deepEqual(diff(at('0.0.3', []), at('0.0.4', ['shell'])).findings, []);
    assert.deepEqual(diff(at('0.0', []), at('0.0.1', ['shell'])).findings, []);
    assert.deepEqual(ruleIds(diff(at('0.0.3', []), at('0.0.3-rc.1', ['shell']))), ['diff.silent-capability']);
  });

  it('lists removed capabilities without a risk', () => {
    const d = diff(at('1.0.0', ['shell', 'network']), at('1.0.1', ['network']));
    assert.deepEqual(d.capabilitiesRemoved, ['shell']);
    assert.deepEqual(d.risks, []);
  });

  it('compares capabilities only when both versions were scanned', () => {
    const d = diff(at('1.0.0'), at('1.0.1', ['shell']));
    assert.deepEqual(d.capabilitiesAdded, []);
    assert.deepEqual(d.findings, []);
  });

  it('flags a new credential-like environment variable but not other new variables', () => {
    const d = diff(at('1.0.0'), at('1.0.1', undefined, ['WEATHER_API_KEY', 'LOG_LEVEL', 'AWS_SECRET_ACCESS_KEY']));
    assert.deepEqual(d.envVarsAdded, ['LOG_LEVEL', 'AWS_SECRET_ACCESS_KEY']);
    assert.deepEqual(ruleIds(d), ['diff.silent-credential']);
    assert.match(d.findings[0]?.message ?? '', /AWS_SECRET_ACCESS_KEY/);
    assert.deepEqual(diff(at('1.0.0'), at('1.0.1', undefined, [])).envVarsRemoved, ['WEATHER_API_KEY']);
  });

  it('matches credential-like names by whole segment', () => {
    for (const name of ['OPENAI_API_KEY', 'GITHUB_TOKEN', 'DB_PASS', 'GITHUB_PAT', 'SENTRY_DSN', 'DATABASE_URL', 'aws_secret_access_key', 'SSH_AUTH_SOCK', 'API-KEY']) {
      assert.equal(isCredentialName(name), true, name);
    }
    for (const name of ['KEYBOARD_LAYOUT', 'AUTHOR_NAME', 'SESSION_DIR', 'MONKEY_MODE', 'PWD', 'PATH', 'BYPASS_CACHE', '']) {
      assert.equal(isCredentialName(name), false, name);
    }
    const d = diff(at('1.0.0'), at('1.0.1', undefined, ['WEATHER_API_KEY', 'KEYBOARD_LAYOUT', 'DB_PASS']));
    assert.deepEqual(d.risks.map((r) => r.evidence.excerpt), ['DB_PASS']);
  });

  it('treats every risk as silent when a version cannot be parsed', () => {
    const d = diff(at('abc123', []), at('def456', ['fs-write']));
    assert.equal(d.bump, 'unknown');
    assert.deepEqual(ruleIds(d), ['diff.silent-capability']);
  });

  it('treats a downgrade as unsignalled', () => {
    assert.deepEqual(ruleIds(diff(at('2.0.0', []), at('1.0.0', ['eval']))), ['diff.silent-capability']);
  });
});

describe('DIFF_RULES', () => {
  it('has an OWASP mapping for every rule', () => {
    for (const rule of Object.values(DIFF_RULES)) assert.ok(hasOwaspMapping(rule.id), rule.id);
  });
});
