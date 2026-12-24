import type { FetchJson, FetchJsonResult } from '../../src/crawl/fetch.ts';

/** A fake fetcher that answers from a table of URLs and records every URL asked for. */
export interface FakeFetch {
  readonly fetchJson: FetchJson;
  readonly calls: string[];
}

/** Builds a fake fetcher; unknown URLs answer 404, `fallback` is tried before that. */
export function fakeFetch(
  routes: Record<string, FetchJsonResult | unknown>,
  fallback?: (url: string) => FetchJsonResult | undefined,
): FakeFetch {
  const calls: string[] = [];
  const fetchJson: FetchJson = async (url) => {
    calls.push(url);
    if (Object.hasOwn(routes, url)) {
      const route = routes[url];
      return isResult(route) ? route : { ok: true, value: route };
    }
    return fallback?.(url) ?? { ok: false, error: { status: 404, message: 'not found' } };
  };
  return { fetchJson, calls };
}

function isResult(value: unknown): value is FetchJsonResult {
  return typeof value === 'object' && value !== null && 'ok' in value && typeof (value as { ok: unknown }).ok === 'boolean';
}

/** A search API page in the shape npm returns (fields the crawler ignores trimmed). */
export function searchPage(names: readonly string[], total: number): unknown {
  return {
    objects: names.map((name) => ({ package: { name, version: '1.0.0', keywords: ['mcp'] }, score: { final: 0.5 } })),
    total,
    time: 'Thu Dec 24 2026 04:40:00 GMT+0000 (Coordinated Universal Time)',
  };
}

/** One version manifest inside a packument. */
export interface VersionSpec {
  readonly keywords?: unknown;
  readonly dependencies?: unknown;
  readonly peerDependencies?: unknown;
  readonly bin?: unknown;
  /** Publish time for the packument's `time` map. */
  readonly time?: string;
}

/** A packument (`GET /<name>`) with the given versions. */
export function packument(name: string, versions: Record<string, VersionSpec>): Record<string, unknown> {
  const time: Record<string, string> = { created: '2026-01-01T00:00:00.000Z' };
  const docs: Record<string, unknown> = {};
  for (const [version, spec] of Object.entries(versions)) {
    const { time: published, ...fields } = spec;
    docs[version] = { name, version, ...fields };
    if (published !== undefined) time[version] = published;
  }
  const latest = Object.keys(versions).at(-1) ?? '0.0.0';
  return { name, 'dist-tags': { latest }, versions: docs, time };
}

/** A version that qualifies: the `mcp` keyword and a dependency on the MCP SDK. */
export const SDK_SERVER: VersionSpec = {
  keywords: ['mcp', 'weather'],
  dependencies: { '@modelcontextprotocol/sdk': '^1.20.0', zod: '^3.25.0' },
};

/** A package that only borrows the keyword: no SDK dependency, no MCP bin. */
export const KEYWORD_ONLY: VersionSpec = {
  keywords: ['mcp', 'minecraft'],
  dependencies: { 'left-pad': '^1.3.0' },
  bin: { 'mc-launch': 'cli.js' },
};
