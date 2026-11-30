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
