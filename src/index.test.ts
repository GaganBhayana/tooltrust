import { test } from 'node:test';
import assert from 'node:assert/strict';
import { VERSION } from './index.ts';

test('exports a semver version string', () => {
  assert.match(VERSION, /^\d+\.\d+\.\d+$/);
});

test('exports the description rules', async () => {
  const tooltrust = await import('./index.ts');
  assert.equal(typeof tooltrust.scanDescription, 'function');
  assert.equal(typeof tooltrust.scanTools, 'function');
  assert.ok(tooltrust.DESCRIPTION_RULES.length >= 8);
});

test('exports the OWASP MCP Top 10 mapping', async () => {
  const tooltrust = await import('./index.ts');
  assert.equal(tooltrust.OWASP_MCP_TOP_10.length, 10);
  assert.equal(typeof tooltrust.owaspCategories, 'function');
  assert.equal(typeof tooltrust.hasOwaspMapping, 'function');
});

test('exports both capability scanners but not their reporting helpers', async () => {
  const tooltrust: Record<string, unknown> = await import('./index.ts');
  assert.equal(typeof tooltrust['scanJsCapabilities'], 'function');
  assert.equal(typeof tooltrust['scanPyCapabilities'], 'function');
  assert.equal(tooltrust['MAX_CAPABILITY_SOURCE_LENGTH'], 5_000_000);
  assert.equal(tooltrust['capabilityFindings'], undefined);
});

test('exports the SKILL.md analyser and frontmatter parser', async () => {
  const tooltrust: Record<string, unknown> = await import('./index.ts');
  assert.equal(typeof tooltrust['analyseSkill'], 'function');
  assert.equal(typeof tooltrust['parseFrontmatter'], 'function');
  assert.equal(typeof tooltrust['unicodeSeverity'], 'function');
  assert.equal(tooltrust['MAX_SKILL_LENGTH'], 200_000);
});

test('exports the version diff', async () => {
  const tooltrust: Record<string, unknown> = await import('./index.ts');
  assert.equal(typeof tooltrust['diffVersions'], 'function');
  assert.equal(typeof tooltrust['diffWords'], 'function');
  assert.equal(typeof tooltrust['versionBump'], 'function');
  assert.equal(typeof tooltrust['isCredentialName'], 'function');
  assert.equal(tooltrust['MAX_WORD_DIFF_CELLS'], 250_000);
});

test('exports the grader', async () => {
  const tooltrust: Record<string, unknown> = await import('./index.ts');
  assert.equal(typeof tooltrust['gradeFindings'], 'function');
  assert.equal(typeof tooltrust['letterFor'], 'function');
  assert.equal(tooltrust['RUBRIC_VERSION'], 'v0');
});

test('exports the npm crawler', async () => {
  const tooltrust: Record<string, unknown> = await import('./index.ts');
  assert.equal(typeof tooltrust['crawlNpm'], 'function');
  assert.equal(typeof tooltrust['isNpmPackageName'], 'function');
  assert.equal(typeof tooltrust['isNpmVersion'], 'function');
  assert.equal(tooltrust['MCP_SDK_PACKAGE'], '@modelcontextprotocol/sdk');
  assert.equal(tooltrust['NPM_SEARCH_PAGE_SIZE'], 250);
});

test('exports the dynamic run record reader', async () => {
  const tooltrust = await import('./index.ts');
  assert.equal(typeof tooltrust.parseRunRecordJson, 'function');
  assert.equal(typeof tooltrust.dynamicFindings, 'function');
  assert.equal(tooltrust.dynamicStatus(undefined), 'not-yet-run');
});

test('exports the archive unpacker', async () => {
  const tooltrust = await import('./index.ts');
  assert.equal(typeof tooltrust.unpackTarGz, 'function');
  assert.equal(typeof tooltrust.unpackNpmTarball, 'function');
  assert.equal(typeof tooltrust.fetchTarGz, 'function');
  assert.equal(tooltrust.DEFAULT_UNPACK_LIMITS.maxRatio, 100);
  assert.deepEqual(tooltrust.DEFAULT_ARCHIVE_HOSTS, ['registry.npmjs.org', 'files.pythonhosted.org']);
});
