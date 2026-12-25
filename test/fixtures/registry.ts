/**
 * Pages in the shape of the official MCP registry's `GET /v0/servers` list: each entry is
 * `{ server, _meta }`, the server has `name`, `version`, `packages` (`registryType`,
 * `identifier`, `version`, `transport`) and `remotes` (`type`, `url`), the registry's own
 * status sits under `_meta["io.modelcontextprotocol.registry/official"]`, and paging uses
 * `metadata.nextCursor`. Recorded from the registry's published API description; the live
 * API could not be fetched from the build session. Test data only.
 */
export function registryPage(servers: readonly unknown[], nextCursor?: string): unknown {
  return { servers, metadata: nextCursor === undefined ? { count: servers.length } : { nextCursor, count: servers.length } };
}

/** One list entry wrapping `server` with the registry's official metadata. */
export function entry(server: Record<string, unknown>, status = 'active'): unknown {
  return {
    server: { $schema: 'https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json', description: 'test data', ...server },
    _meta: { 'io.modelcontextprotocol.registry/official': { status, publishedAt: '2026-12-01T00:00:00Z', updatedAt: '2026-12-01T00:00:00Z', isLatest: true } },
  };
}

/** A server with one npm and one PyPI package. */
export const WEATHER = entry({
  name: 'io.github.acme/weather',
  version: '1.2.0',
  repository: { url: 'https://github.com/acme/weather', source: 'github' },
  packages: [
    { registryType: 'npm', identifier: '@acme/weather-mcp', version: '1.2.0', transport: { type: 'stdio' } },
    { registryType: 'pypi', identifier: 'Acme_Weather.MCP', version: '1.2.0', transport: { type: 'stdio' } },
  ],
});

/** A server shipped as a container image, tag in `version` and in the identifier. */
export const IMAGE = entry({
  name: 'io.github.acme/db',
  version: '0.4.1',
  packages: [
    { registryType: 'oci', identifier: 'ghcr.io/acme/db-mcp', version: '0.4.1', transport: { type: 'stdio' } },
    { registryType: 'oci', identifier: 'docker.io/acme/db-mcp:0.4.1', transport: { type: 'stdio' } },
  ],
});

/** A hosted server: remotes only. */
export const REMOTE = entry({
  name: 'com.example/hosted',
  version: '2.0.0',
  remotes: [{ type: 'streamable-http', url: 'https://mcp.example.com/mcp' }],
});
