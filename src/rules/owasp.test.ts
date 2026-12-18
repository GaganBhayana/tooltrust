import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { OWASP_MCP_TOP_10, OWASP_MCP_TOP_10_URL, hasOwaspMapping, owaspCategories, owaspMappedRuleIds } from './owasp.ts';

const RULE_ID = /^[a-z]+\.[a-z0-9]+(?:-[a-z0-9]+)*$/;
const SRC = fileURLToPath(new URL('..', import.meta.url));

/**
 * Rule ids reachable from the package entry: any exported object with a rule-shaped `id`, alone
 * (`TOO_LONG_RULE`), in an array (`DESCRIPTION_RULES`) or as a record value (`UNICODE_RULES`).
 * New rule sets are picked up as soon as they are exported, with no list to keep in step.
 */
function exportedRuleIds(exports: Record<string, unknown>): Set<string> {
  const ids = new Set<string>();
  const take = (value: unknown): void => {
    if (typeof value !== 'object' || value === null) return;
    const id: unknown = (value as { id?: unknown }).id;
    if (typeof id === 'string' && RULE_ID.test(id)) ids.add(id);
  };
  for (const value of Object.values(exports)) {
    if (typeof value !== 'object' || value === null) continue;
    take(value);
    for (const item of Array.isArray(value) ? value : Object.values(value)) take(item);
  }
  return ids;
}

/** Rule ids written as `id: '…'` or `ruleId: '…'` literals in the non-test sources. */
function sourceRuleIds(): Set<string> {
  const ids = new Set<string>();
  const files = readdirSync(SRC, { recursive: true, encoding: 'utf8' }).filter((f) => f.endsWith('.ts') && !f.endsWith('.test.ts'));
  for (const file of files) {
    const text = readFileSync(join(SRC, file), 'utf8');
    for (const match of text.matchAll(/\b(?:id|ruleId):\s*['"`]([a-z]+\.[a-z0-9-]+)['"`]/g)) ids.add(match[1] ?? '');
  }
  return ids;
}

const exported = exportedRuleIds(await import('../index.ts'));
const literal = sourceRuleIds();

describe('OWASP mapping covers every rule', () => {
  it('finds the rule sets of every scanner (so the enumeration itself works)', () => {
    for (const id of ['description.override-instructions', 'description.names-other-tool', 'description.too-long', 'unicode.tag-characters', 'capability.shell', 'capability.too-long']) {
      assert.ok(exported.has(id), id);
    }
    assert.ok(exported.size >= 21, `only ${exported.size} rule ids found`);
  });

  it('every exported rule id has a mapping or an explicit none', () => {
    const missing = [...exported].filter((id) => !hasOwaspMapping(id)).sort();
    assert.deepEqual(missing, [], `add these to RULE_TABLE in src/rules/owasp.ts: ${missing.join(', ')}`);
  });

  it('every mapped id is a rule that exists (no stale or misspelt rows)', () => {
    const stale = owaspMappedRuleIds().filter((id) => !exported.has(id));
    assert.deepEqual(stale, [], `remove or rename these rows in RULE_TABLE: ${stale.join(', ')}`);
  });

  it('every rule id literal in the sources is exported and mapped', () => {
    assert.ok(literal.size >= 21, `only ${literal.size} literals found`);
    for (const id of literal) {
      assert.ok(exported.has(id), `${id} is emitted but not exported with its rule`);
      assert.ok(hasOwaspMapping(id), `${id} has no OWASP mapping`);
    }
  });

  it('maps the current rules as reviewed', () => {
    const ids = (ruleId: string) => owaspCategories(ruleId).map((c) => c.id);
    assert.deepEqual(ids('description.override-instructions'), ['MCP03:2025', 'MCP06:2025']);
    assert.deepEqual(ids('description.secret-file-access'), ['MCP01:2025', 'MCP03:2025']);
    assert.deepEqual(ids('unicode.tag-characters'), ['MCP03:2025', 'MCP06:2025']);
    assert.deepEqual(ids('capability.shell'), ['MCP02:2025', 'MCP05:2025']);
    assert.deepEqual(ids('capability.env-read'), ['MCP01:2025']);
    assert.deepEqual(ids('capability.too-long'), []);
    assert.equal(hasOwaspMapping('capability.too-long'), true);
  });
});

describe('owaspCategories', () => {
  it('returns no categories for unknown, malformed or prototype ids', () => {
    for (const id of ['', 'capability', 'capability.unknown', 'Capability.Shell', ' capability.shell', 'capability.shell ', 'capability.shell\u200b', '__proto__', 'constructor', 'toString', 'hasOwnProperty', 'valueOf']) {
      assert.deepEqual(owaspCategories(id), [], JSON.stringify(id));
      assert.equal(hasOwaspMapping(id), false, JSON.stringify(id));
    }
  });

  it('returns the same frozen empty list for unknown ids as for rules mapped to none', () => {
    const unknown = owaspCategories('capability.unknown');
    assert.ok(Object.isFrozen(unknown));
    assert.equal(owaspCategories('__proto__'), unknown);
    assert.throws(() => (unknown as unknown as unknown[]).push(OWASP_MCP_TOP_10[0]));
    assert.deepEqual(owaspCategories('capability.unknown'), []);
  });

  it('returns frozen lists in category order without repeats', () => {
    const order = OWASP_MCP_TOP_10.map((c) => c.id);
    for (const ruleId of owaspMappedRuleIds()) {
      const categories = owaspCategories(ruleId);
      assert.ok(Object.isFrozen(categories), ruleId);
      const positions = categories.map((c) => order.indexOf(c.id));
      assert.deepEqual(positions, [...new Set(positions)].sort((a, b) => a - b), ruleId);
      assert.ok(positions.every((p) => p >= 0), ruleId);
    }
  });

  it('cannot be changed through a returned list', () => {
    const categories = owaspCategories('capability.shell');
    assert.throws(() => (categories as unknown as unknown[]).push(OWASP_MCP_TOP_10[0]));
    assert.throws(() => {
      (categories[0] as { title: string }).title = 'changed';
    });
    assert.equal(owaspCategories('capability.shell').length, 2);
  });
});

describe('owaspMappedRuleIds', () => {
  it('lists well-formed, unique ids in sorted order', () => {
    const ids = owaspMappedRuleIds();
    assert.deepEqual(ids, [...new Set(ids)].sort());
    for (const id of ids) assert.match(id, RULE_ID);
  });

  it('returns a fresh array each call', () => {
    const ids = owaspMappedRuleIds();
    ids.length = 0;
    assert.ok(owaspMappedRuleIds().length > 0);
  });
});

describe('OWASP_MCP_TOP_10', () => {
  it('has the ten 2025 categories in order, each linking to the published list', () => {
    assert.deepEqual(
      OWASP_MCP_TOP_10.map((c) => c.id),
      ['MCP01:2025', 'MCP02:2025', 'MCP03:2025', 'MCP04:2025', 'MCP05:2025', 'MCP06:2025', 'MCP07:2025', 'MCP08:2025', 'MCP09:2025', 'MCP10:2025'],
    );
    assert.equal(OWASP_MCP_TOP_10[2]?.title, 'Tool Poisoning');
    for (const c of OWASP_MCP_TOP_10) {
      assert.ok(c.title.length > 5, c.id);
      assert.match(c.url, /^https:\/\/owasp\.org\/projects\/mcp-top-10\?tab=top10#mcp\d{1,2}-2025-[a-z0-9-]+$/);
      assert.ok(Object.isFrozen(c), c.id);
    }
    assert.equal(new Set(OWASP_MCP_TOP_10.map((c) => c.url)).size, 10);
    assert.ok(Object.isFrozen(OWASP_MCP_TOP_10));
    assert.equal(OWASP_MCP_TOP_10_URL, 'https://owasp.org/www-project-mcp-top-10/');
  });
});
