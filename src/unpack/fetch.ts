import { createHash } from 'node:crypto';
import type { FetchBytes } from '../crawl/fetch.ts';
import { DEFAULT_UNPACK_LIMITS } from './files.ts';
import type { UnpackError, UnpackResult } from './files.ts';
import { unpackTarGz } from './tar.ts';
import type { TarUnpackOptions } from './tar.ts';

/** Hosts {@link fetchTarGz} downloads from unless told otherwise: the npm registry and PyPI's file host. */
export const DEFAULT_ARCHIVE_HOSTS: readonly string[] = Object.freeze(['registry.npmjs.org', 'files.pythonhosted.org']);

/** Options for {@link fetchTarGz}. */
export interface FetchTarGzOptions extends TarUnpackOptions {
  /** Host names that may be fetched, compared exactly and in lower case. Default {@link DEFAULT_ARCHIVE_HOSTS}. */
  readonly allowedHosts?: readonly string[];
  /**
   * The registry's Subresource Integrity string, such as npm's `dist.integrity`
   * (`sha512-<base64>`; `sha384`, `sha256` and `sha1` are read too). The download must match it
   * before it is unpacked. For a hex digest such as PyPI's `sha256`, pass `sha256-` and its base64.
   */
  readonly integrity?: string;
}

/**
 * Downloads a `.tar.gz` package archive with an injected fetcher and unpacks it with
 * {@link unpackTarGz}. Only `https:` URLs on an allowed host, with no credentials or port, are
 * fetched (archive URLs come from untrusted registry metadata); the fetcher is asked to stop at
 * the compressed-size limit, and the body is checked again and against `integrity` before it is
 * unpacked. A refused URL or a fetch problem is a `fetch` error, a digest mismatch an `integrity` one.
 */
export async function fetchTarGz(url: string, fetchBytes: FetchBytes, options: FetchTarGzOptions = {}): Promise<UnpackResult> {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return fail('fetch', 'archive URL is not a valid URL');
  }
  if (parsed.protocol !== 'https:') return fail('fetch', 'archive URL must use https');
  if (parsed.username !== '' || parsed.password !== '' || parsed.port !== '') return fail('fetch', 'archive URL must not carry credentials or a port');
  if (!(options.allowedHosts ?? DEFAULT_ARCHIVE_HOSTS).includes(parsed.hostname)) return fail('fetch', 'archive URL host is not on the allowed list');
  const maxBytes = options.limits?.maxCompressedBytes ?? DEFAULT_UNPACK_LIMITS.maxCompressedBytes;
  const body = await fetchBytes(parsed.href, maxBytes);
  if (!body.ok) {
    const status = body.error.status === undefined ? '' : ` (HTTP ${body.error.status})`;
    return fail('fetch', `archive download failed${status}`);
  }
  if (body.value.length > maxBytes) return fail('compressed-size', `archive is ${body.value.length} bytes, over the ${maxBytes}-byte limit`);
  if (options.integrity !== undefined) {
    const problem = integrityProblem(body.value, options.integrity);
    if (problem !== undefined) return fail('integrity', problem);
  }
  return unpackTarGz(body.value, options);
}

/** Strongest first: as in Subresource Integrity, only the strongest listed algorithm counts. */
const SRI_ALGORITHMS = ['sha512', 'sha384', 'sha256', 'sha1'] as const;

/** Checks bytes against an SRI string; returns what is wrong, or `undefined` when they match. */
function integrityProblem(bytes: Uint8Array, integrity: string): string | undefined {
  const hashes = integrity.trim().split(/\s+/).flatMap((token) => {
    const m = /^(sha1|sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})(\?\S*)?$/.exec(token);
    return m?.[1] === undefined || m[2] === undefined ? [] : [{ algorithm: m[1], digest: m[2] }];
  });
  const best = SRI_ALGORITHMS.find((a) => hashes.some((h) => h.algorithm === a));
  if (best === undefined) return 'integrity string has no sha512, sha384, sha256 or sha1 hash';
  const actual = createHash(best).update(bytes).digest('base64');
  return hashes.some((h) => h.algorithm === best && h.digest === actual) ? undefined : `archive does not match its ${best} integrity`;
}

function fail(code: UnpackError['code'], message: string): UnpackResult {
  return { ok: false, error: { code, message } };
}
