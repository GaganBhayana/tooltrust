import type { FetchText, FetchTextResult } from '../../src/crawl/fetch.ts';

/** A fake text fetcher that answers from a table of URLs; unknown URLs answer 404. */
export function fakeFetchText(routes: Record<string, string | FetchTextResult>): { fetchText: FetchText; calls: string[] } {
  const calls: string[] = [];
  const fetchText: FetchText = async (url) => {
    calls.push(url);
    if (!Object.hasOwn(routes, url)) return { ok: false, error: { status: 404, message: 'not found' } };
    const route = routes[url];
    return typeof route === 'string' ? { ok: true, value: route } : (route as FetchTextResult);
  };
  return { fetchText, calls };
}

/** An updates feed in the shape PyPI serves (`/rss/updates.xml`), trimmed to the fields read. */
export function updatesFeed(items: readonly { name: string; version: string }[]): string {
  const body = items
    .map(
      ({ name, version }) =>
        `  <item>\n    <title>${name} ${version}</title>\n    <link>https://pypi.org/project/${name}/${version}/</link>\n` +
        `    <description>A project</description>\n    <pubDate>Fri, 25 Dec 2026 10:00:00 GMT</pubDate>\n  </item>`,
    )
    .join('\n');
  return `<?xml version="1.0" encoding="UTF-8"?>\n<rss version="2.0">\n <channel>\n  <title>PyPI recent updates</title>\n` +
    `  <link>https://pypi.org/</link>\n${body}\n </channel>\n</rss>\n`;
}

/** A JSON API document (`/pypi/<name>/json`) trimmed to the fields read. */
export function projectJson(name: string, version: string, requiresDist: unknown): unknown {
  return { info: { name, version, summary: 'test data', requires_dist: requiresDist }, releases: {}, urls: [] };
}
