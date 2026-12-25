import { test } from 'node:test';
import assert from 'node:assert/strict';
import { crawlRegistry, registryPageUrl } from './registry.ts';
import { fakeFetch } from '../../test/fixtures/npm.ts';
import { entry, IMAGE, registryPage, REMOTE, WEATHER } from '../../test/fixtures/registry.ts';

const page = (cursor?: string): string => registryPageUrl(cursor);

test('builds page URLs with an encoded cursor', () => {
  assert.equal(page(), 'https://registry.modelcontextprotocol.io/v0/servers?limit=100');
  assert.equal(registryPageUrl('a b&c', 'https://r.example/'), 'https://r.example/v0/servers?limit=100&cursor=a%20b%26c');
});

test('reads two pages and maps npm, PyPI and OCI packages', async () => {
  const fetch = fakeFetch({ [page()]: registryPage([WEATHER], 'c1'), [page('c1')]: registryPage([IMAGE]) });
  const result = await crawlRegistry({ fetchJson: fetch.fetchJson });
  assert.deepEqual(fetch.calls, [page(), page('c1')]);
  assert.equal(result.pagesRead, 2);
  assert.deepEqual(result.problems, []);
  assert.deepEqual(result.refs, [
    { ecosystem: 'npm', name: '@acme/weather-mcp', version: '1.2.0' },
    { ecosystem: 'pypi', name: 'acme-weather-mcp', version: '1.2.0' },
    { ecosystem: 'oci', name: 'ghcr.io/acme/db-mcp', version: '0.4.1' },
    { ecosystem: 'oci', name: 'docker.io/acme/db-mcp', version: '0.4.1' },
  ]);
  assert.equal(result.servers[0]?.registryName, 'io.github.acme/weather');
});

test('a server with remotes and no packages gets a registry ref; one with neither gets none', async () => {
  const bare = entry({ name: 'com.example/empty', version: '1.0.0' });
  const fetch = fakeFetch({ [page()]: registryPage([REMOTE, bare]) });
  const result = await crawlRegistry({ fetchJson: fetch.fetchJson });
  assert.deepEqual(result.servers.map((s) => [s.registryName, s.refs, s.remotes]), [
    ['com.example/hosted', [{ ecosystem: 'registry', name: 'com.example/hosted', version: '2.0.0' }], [{ type: 'streamable-http', url: 'https://mcp.example.com/mcp' }]],
    ['com.example/empty', [], []],
  ]);
});

test('skips unknown package types and bad identifiers with a reason', async () => {
  const odd = entry({
    name: 'io.github.acme/odd',
    version: '1.0.0',
    packages: [
      { registryType: 'nuget', identifier: 'Acme.Mcp', version: '1.0.0' },
      { registryType: 'Ünicode; rm -rf', identifier: 'x', version: '1' },
      { registryType: 'npm', identifier: '../evil', version: '1.0.0' },
      { registryType: 'npm', identifier: 'ok-pkg', version: 'latest' },
      { registryType: 'oci', identifier: 'ghcr.io/acme/x' },
    ],
    remotes: [{ type: 'sse', url: 'file:///etc/passwd' }, { type: 'sse', url: 'https://u:p@h.example/' }],
  });
  const result = await crawlRegistry({ fetchJson: fakeFetch({ [page()]: registryPage([odd]) }).fetchJson });
  const server = result.servers[0];
  assert.deepEqual(server?.refs, []);
  assert.deepEqual(server?.remotes, []);
  assert.deepEqual(server?.skipped, [
    { registryType: 'nuget', reason: 'unsupported-type' },
    { registryType: 'unknown', reason: 'unsupported-type' },
    { registryType: 'npm', reason: 'invalid-identifier' },
    { registryType: 'npm', reason: 'invalid-version' },
    { registryType: 'oci', reason: 'invalid-version' },
  ]);
});

test('stops on a repeated cursor instead of looping', async () => {
  const fetch = fakeFetch({ [page()]: registryPage([WEATHER], 'c1'), [page('c1')]: registryPage([IMAGE], 'c1') });
  const result = await crawlRegistry({ fetchJson: fetch.fetchJson });
  assert.equal(fetch.calls.length, 2);
  assert.deepEqual(result.problems.map((p) => p.kind), ['repeated-cursor']);
  assert.equal(result.refs.length, 4);
});

test('stops at the page cap, and on a failed or malformed page', async () => {
  const endless = fakeFetch({}, (url) => ({ ok: true, value: registryPage([], `n${url.length}-${Math.random()}`) }));
  const capped = await crawlRegistry({ fetchJson: endless.fetchJson, maxPages: 3 });
  assert.equal(capped.pagesRead, 3);
  assert.equal(capped.pageCapped, true);
  const failed = await crawlRegistry({ fetchJson: fakeFetch({}).fetchJson });
  assert.deepEqual(failed.problems.map((p) => p.kind), ['fetch-failed']);
  const bad = await crawlRegistry({ fetchJson: fakeFetch({ [page()]: { servers: 'nope' } }).fetchJson });
  assert.deepEqual(bad.problems.map((p) => p.kind), ['malformed-page']);
  const badCursor = await crawlRegistry({ fetchJson: fakeFetch({ [page()]: { servers: [], metadata: { nextCursor: 5 } } }).fetchJson });
  assert.deepEqual(badCursor.problems.map((p) => p.kind), ['malformed-page']);
});

test('leaves out deleted entries, reports malformed ones and filters seen refs', async () => {
  const deleted = entry({ name: 'io.github.acme/gone', version: '1.0.0', packages: [{ registryType: 'npm', identifier: 'gone', version: '1.0.0' }] }, 'deleted');
  const fetch = fakeFetch({ [page()]: registryPage([WEATHER, deleted, 'x', entry({ name: 'no slash', version: '1' })]) });
  const result = await crawlRegistry({ fetchJson: fetch.fetchJson, seen: new Set(['npm:@acme/weather-mcp@1.2.0']) });
  assert.deepEqual(result.servers.map((s) => s.registryName), ['io.github.acme/weather']);
  assert.deepEqual(result.refs.map((r) => r.ecosystem), ['pypi']);
  assert.deepEqual(result.problems.map((p) => [p.kind, p.message]), [
    ['malformed-server', 'server 2: not an object'],
    ['malformed-server', 'server 3: name is not a valid registry name'],
  ]);
  await assert.rejects(crawlRegistry({ fetchJson: fetch.fetchJson, registry: 'ftp://x' }), TypeError);
});
