import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { crawlPypi, isPypiName, normalizePypiName, parsePypiSeeds, pypiProjectUrl, requiresSdk, PYPI_FEEDS } from './pypi.ts';
import { fakeFetch } from '../../test/fixtures/npm.ts';
import { fakeFetchText, projectJson, updatesFeed } from '../../test/fixtures/pypi.ts';

const UPDATES = PYPI_FEEDS[0] ?? '';
const json = (name: string): string => pypiProjectUrl(name);

test('normalises names as PEP 503 does and validates them', () => {
  assert.equal(normalizePypiName('Weather_MCP.server'), 'weather-mcp-server');
  assert.equal(normalizePypiName('a--__..b'), 'a-b');
  assert.equal(pypiProjectUrl('My.Server'), 'https://pypi.org/pypi/my-server/json');
  for (const ok of ['a', 'mcp-server-git', 'A1', 'x.y_z']) assert.ok(isPypiName(ok), ok);
  for (const bad of ['', '-a', 'a-', '../x', 'a/b', 'a b', 'é', 'a'.repeat(201)]) assert.equal(isPypiName(bad), false, bad);
});

test('matches requirements on the MCP SDK that are not limited to an extra', () => {
  for (const ok of ['mcp', 'mcp>=1.2', 'MCP[cli] (>=1.0)', 'mcp ; python_version >= "3.10"']) assert.ok(requiresSdk(ok), ok);
  for (const bad of ['mcp-server-x>=1', 'fastmcp', 'mcp ; extra == "server"', 'requests', '']) assert.equal(requiresSdk(bad), false, bad);
});

test('reads the feed, keeps qualifying projects and drops others', async () => {
  const text = fakeFetchText({ [UPDATES]: updatesFeed([{ name: 'Weather_MCP', version: '0.3.0' }, { name: 'plain-lib', version: '2.0' }]) });
  const fetch = fakeFetch({
    [json('weather-mcp')]: projectJson('Weather_MCP', '0.3.0', ['mcp>=1.2', 'httpx']),
    [json('plain-lib')]: projectJson('plain-lib', '2.0', ['requests', 'mcp ; extra == "mcp"']),
  });
  const result = await crawlPypi({ fetchJson: fetch.fetchJson, fetchText: text.fetchText, feeds: [UPDATES] });
  assert.deepEqual(result.found, [
    { ref: { ecosystem: 'pypi', name: 'weather-mcp', version: '0.3.0' }, sources: ['feed'], reason: 'requires_dist names mcp (from feed)' },
  ]);
  assert.deepEqual(result.problems, []);
  assert.equal(result.feedItems, 2);
  assert.equal(result.candidates, 2);
});

test('merges names from feed, registry and seeds once each, and skips seen versions', async () => {
  const text = fakeFetchText({ [UPDATES]: updatesFeed([{ name: 'mcp-server-git', version: '1.0' }]) });
  const fetch = fakeFetch({
    [json('mcp-server-git')]: projectJson('mcp-server-git', '1.0', ['mcp']),
    [json('mcp-server-time')]: projectJson('mcp_server_time', '2.1', ['mcp[cli]']),
  });
  const result = await crawlPypi({
    fetchJson: fetch.fetchJson,
    fetchText: text.fetchText,
    feeds: [UPDATES],
    registryNames: ['MCP_Server.Git', 'mcp-server-time'],
    seeds: ['mcp-server-time'],
    seen: new Set(['pypi:mcp-server-git@1.0']),
  });
  assert.deepEqual(fetch.calls, [json('mcp-server-time'), json('mcp-server-git')]);
  assert.deepEqual(result.found.map((f) => [f.ref.name, f.ref.version, f.sources]), [['mcp-server-time', '2.1', ['registry', 'seed']]]);
});

test('a missing project is a not-found problem, not a throw', async () => {
  const result = await crawlPypi({ fetchJson: fakeFetch({}).fetchJson, fetchText: fakeFetchText({}).fetchText, feeds: [], seeds: ['gone'] });
  assert.deepEqual(result.found, []);
  assert.deepEqual(result.problems, [{ kind: 'not-found', url: json('gone'), name: 'gone', message: 'HTTP 404: not found' }]);
});

test('a feed with a DOCTYPE is read without expanding entities', async () => {
  // Test data: an entity that would name a project if it were expanded.
  const feed = '<!DOCTYPE rss [<!ENTITY evil "evil-pkg">]><rss><channel><item><title>&evil; 1</title><link>x</link></item>' +
    '<item><title>good 1</title><link>https://pypi.org/project/good/1/</link></item></channel></rss>';
  const fetch = fakeFetch({ [json('good')]: projectJson('good', '1', ['mcp']) });
  const result = await crawlPypi({ fetchJson: fetch.fetchJson, fetchText: fakeFetchText({ [UPDATES]: feed }).fetchText, feeds: [UPDATES] });
  assert.deepEqual(fetch.calls, [json('good')]);
  assert.equal(result.found.length, 1);
  assert.deepEqual(result.problems.map((p) => p.kind), ['invalid-name']);
});

test('reports malformed feeds and projects, name mismatches and bad versions', async () => {
  const text = fakeFetchText({ [UPDATES]: 'not xml', 'https://f/2': { ok: false, error: { message: 'timeout' } } });
  const fetch = fakeFetch({
    [json('a')]: { nope: 1 },
    [json('b')]: projectJson('other', '1', ['mcp']),
    [json('c')]: projectJson('c', '1 && rm', ['mcp']),
    [json('d')]: projectJson('d', '1', 'mcp'),
    [json('e')]: projectJson('e', '1', null),
  });
  const result = await crawlPypi({ fetchJson: fetch.fetchJson, fetchText: text.fetchText, feeds: [UPDATES, 'https://f/2'], seeds: ['a', 'b', 'c', 'd', 'e'] });
  assert.deepEqual(result.found, []);
  assert.deepEqual(result.problems.map((p) => p.kind), ['malformed-feed', 'fetch-failed', 'malformed-project', 'name-mismatch', 'invalid-version', 'malformed-project']);
  assert.ok(result.problems.every((p) => !p.message.includes('rm')));
});

test('stops adding candidates at the cap and checks its options', async () => {
  const fetch = fakeFetch({}, (url) => ({ ok: true, value: projectJson(url.split('/')[4] ?? '', '1', ['mcp']) }));
  const result = await crawlPypi({ fetchJson: fetch.fetchJson, fetchText: fakeFetchText({}).fetchText, feeds: [], seeds: ['a', 'b', 'c'], maxCandidates: 2 });
  assert.equal(result.candidates, 2);
  assert.equal(result.candidateCapped, true);
  assert.equal(result.found.length, 2);
  await assert.rejects(crawlPypi({ fetchJson: fetch.fetchJson, fetchText: fakeFetchText({}).fetchText, index: 'file:///x' }), TypeError);
  await assert.rejects(crawlPypi({ fetchJson: fetch.fetchJson, fetchText: fakeFetchText({}).fetchText, maxCandidates: 0 }), TypeError);
});

test('the candidate cap keeps seeds and registry names before feed names', async () => {
  const feed = updatesFeed([{ name: 'f1', version: '1' }, { name: 'seed-a', version: '1' }]);
  const fetch = fakeFetch({}, (url) => ({ ok: true, value: projectJson(url.split('/')[4] ?? '', '1', ['mcp']) }));
  const result = await crawlPypi({
    fetchJson: fetch.fetchJson,
    fetchText: fakeFetchText({ [UPDATES]: feed }).fetchText,
    feeds: [UPDATES],
    seeds: ['seed-a'],
    registryNames: ['reg-b'],
    maxCandidates: 2,
  });
  assert.deepEqual(result.found.map((f) => [f.ref.name, f.sources]), [['seed-a', ['feed', 'seed']], ['reg-b', ['registry']]]);
  assert.equal(result.candidateCapped, true);
});

test('the committed seed list parses', () => {
  const seeds = parsePypiSeeds(readFileSync(new URL('../../data/pypi-seeds.txt', import.meta.url), 'utf8'));
  assert.ok(seeds.length > 0);
  assert.ok(seeds.every(isPypiName));
  assert.deepEqual(parsePypiSeeds('a # c\r\n\n# only\n../bad\nb'), ['a', 'b']);
});
