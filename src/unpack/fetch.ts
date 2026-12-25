import type { FetchBytes } from '../crawl/fetch.ts';
import { DEFAULT_UNPACK_LIMITS } from './files.ts';
import type { UnpackResult } from './files.ts';
import { unpackTarGz } from './tar.ts';
import type { TarUnpackOptions } from './tar.ts';

/**
 * Downloads a `.tar.gz` package archive with an injected fetcher and unpacks it with
 * {@link unpackTarGz}. Only `https:` URLs are fetched; the fetcher is asked to stop at the
 * compressed-size limit, and the body is checked again. A fetch problem is a `fetch` error.
 */
export async function fetchTarGz(url: string, fetchBytes: FetchBytes, options: TarUnpackOptions = {}): Promise<UnpackResult> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return { ok: false, error: { code: 'fetch', message: 'archive URL is not a valid URL' } };
  }
  if (parsed.protocol !== 'https:') return { ok: false, error: { code: 'fetch', message: 'archive URL must use https' } };
  const maxBytes = options.limits?.maxCompressedBytes ?? DEFAULT_UNPACK_LIMITS.maxCompressedBytes;
  const body = await fetchBytes(parsed.href, maxBytes);
  if (!body.ok) {
    const status = body.error.status === undefined ? '' : ` (HTTP ${body.error.status})`;
    return { ok: false, error: { code: 'fetch', message: `archive download failed${status}` } };
  }
  return unpackTarGz(body.value, options);
}
