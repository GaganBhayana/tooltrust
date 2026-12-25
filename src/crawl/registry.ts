import { refId } from '../model.ts';
import type { PackageRef } from '../model.ts';
import type { FetchJson, FetchProblem } from './fetch.ts';
import { isNpmPackageName, isNpmVersion } from './npm.ts';

/** The official MCP registry. */
export const MCP_REGISTRY = 'https://registry.modelcontextprotocol.io';

/** Servers asked for per page. */
export const REGISTRY_PAGE_SIZE = 100;

/** The `_meta` key under which the registry keeps its own status for an entry. */
export const REGISTRY_OFFICIAL_META = 'io.modelcontextprotocol.registry/official';

/** Options for {@link crawlRegistry}. */
export interface RegistryCrawlOptions {
  readonly fetchJson: FetchJson;
  /** Ref ids (see `refId`) already queued or scanned; those refs are not returned. */
  readonly seen?: ReadonlySet<string>;
  /** Registry base URL. Defaults to {@link MCP_REGISTRY}. */
  readonly registry?: string;
  /** Pages read at most. Defaults to 100. */
  readonly maxPages?: number;
}

/** A remote endpoint a server declares. */
export interface RegistryRemote {
  readonly type: string;
  readonly url: string;
}

/** A package entry that was not turned into a ref, and why. */
export interface RegistrySkippedPackage {
  /** The entry's `registryType` when it is a short plain word, else `unknown`. */
  readonly registryType: string;
  readonly reason: 'unsupported-type' | 'invalid-identifier' | 'invalid-version';
}

/** One registry entry and the refs found in it. */
export interface RegistryServer {
  /** The registry name, such as `io.github.acme/weather`. */
  readonly registryName: string;
  readonly version: string;
  /** Declared remote endpoints (http(s) URLs only). */
  readonly remotes: readonly RegistryRemote[];
  /**
   * Refs for its npm, PyPI and OCI packages, not filtered by `seen`. A server with
   * remotes but no usable packages gets one `registry` ref for the entry itself.
   */
  readonly refs: readonly PackageRef[];
  readonly skipped: readonly RegistrySkippedPackage[];
}

/** Something the crawler skipped. Messages never quote registry text other than validated names. */
export interface RegistryCrawlProblem {
  readonly kind: 'fetch-failed' | 'malformed-page' | 'malformed-server' | 'repeated-cursor';
  readonly url: string;
  readonly message: string;
}

/** What {@link crawlRegistry} found. Registry problems are collected here; the crawl never throws on registry data. */
export interface RegistryCrawlResult {
  readonly servers: readonly RegistryServer[];
  /** Every ref from `servers` not in `seen`, each once. */
  readonly refs: readonly PackageRef[];
  readonly problems: readonly RegistryCrawlProblem[];
  readonly pagesRead: number;
  /** Whether paging stopped at `maxPages` with a next cursor left. */
  readonly pageCapped: boolean;
}

const SERVER_NAME = /^[A-Za-z0-9.-]{1,100}\/[A-Za-z0-9._-]{1,100}$/;
const LOOSE_VERSION = /^[A-Za-z0-9!+._-]{1,64}$/;
const PYPI_NAME = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,198}[A-Za-z0-9])?$/;
const OCI_REPOSITORY = /^[a-z0-9][a-z0-9._-]{0,127}(?::[0-9]{1,5})?(?:\/[a-z0-9][a-z0-9._-]{0,127}){0,8}$/;
const OCI_TAG = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;
const OCI_DIGEST = /^sha256:[a-f0-9]{64}$/;
const MAX_CURSOR = 1_000;

/** The list URL for one page. */
export function registryPageUrl(cursor: string | undefined, registry: string = MCP_REGISTRY): string {
  const base = `${registry.replace(/\/+$/, '')}/v0/servers?limit=${REGISTRY_PAGE_SIZE}`;
  return cursor === undefined ? base : `${base}&cursor=${encodeURIComponent(cursor)}`;
}

/**
 * Pages the official MCP registry's server list by cursor and maps each server's npm,
 * PyPI and OCI package entries to refs, keeping the registry name and declared remotes.
 * Unknown package types are skipped with a reason. Paging stops when there is no next
 * cursor, a cursor repeats, a page fails or `maxPages` is reached. Entries the registry
 * marks `deleted` are left out.
 */
export async function crawlRegistry(options: RegistryCrawlOptions): Promise<RegistryCrawlResult> {
  const registry = options.registry ?? MCP_REGISTRY;
  if (!/^https?:\/\/[^/?#]+(?:\/[^?#]*)?$/.test(registry)) throw new TypeError('registry must be an http(s) URL');
  const maxPages = options.maxPages ?? 100;
  if (!Number.isSafeInteger(maxPages) || maxPages < 1) throw new TypeError('maxPages must be a positive integer');
  const seen = options.seen ?? new Set<string>();
  const servers: RegistryServer[] = [];
  const problems: RegistryCrawlProblem[] = [];
  const cursors = new Set<string>();
  let cursor: string | undefined;
  let pagesRead = 0;
  let pageCapped = false;
  for (;;) {
    if (pagesRead >= maxPages) {
      pageCapped = true;
      break;
    }
    const url = registryPageUrl(cursor, registry);
    const fetched = await options.fetchJson(url);
    pagesRead++;
    if (!fetched.ok) {
      problems.push(fetchProblem(url, fetched.error));
      break;
    }
    const page = parsePage(fetched.value);
    if (!page.ok) {
      problems.push({ kind: 'malformed-page', url, message: page.message });
      break;
    }
    page.items.forEach((item, index) => {
      const server = parseServer(item);
      if (server === 'deleted') return;
      if (typeof server === 'string') problems.push({ kind: 'malformed-server', url, message: `server ${index}: ${server}` });
      else servers.push(server);
    });
    if (page.next === undefined) break;
    if (cursors.has(page.next)) {
      problems.push({ kind: 'repeated-cursor', url, message: 'the next cursor was already read; paging stopped' });
      break;
    }
    cursors.add(page.next);
    cursor = page.next;
  }
  const refs = new Map<string, PackageRef>();
  for (const server of servers) {
    for (const ref of server.refs) if (!seen.has(refId(ref)) && !refs.has(refId(ref))) refs.set(refId(ref), ref);
  }
  return { servers, refs: [...refs.values()], problems, pagesRead, pageCapped };
}

type Page = { ok: true; items: readonly unknown[]; next: string | undefined } | { ok: false; message: string };

function parsePage(value: unknown): Page {
  if (!isRecord(value) || !Array.isArray(value['servers'])) return { ok: false, message: 'no servers array' };
  if (value['servers'].length > REGISTRY_PAGE_SIZE) return { ok: false, message: `more than ${REGISTRY_PAGE_SIZE} servers` };
  const metadata = value['metadata'];
  const next = isRecord(metadata) ? metadata['nextCursor'] : undefined;
  if (next === undefined || next === null || next === '') return { ok: true, items: value['servers'], next: undefined };
  if (typeof next !== 'string' || next.length > MAX_CURSOR) return { ok: false, message: 'metadata.nextCursor is not a short string' };
  return { ok: true, items: value['servers'], next };
}

/** A server, `'deleted'`, or a short reason it is malformed. */
function parseServer(item: unknown): RegistryServer | 'deleted' | string {
  if (!isRecord(item)) return 'not an object';
  // The list wraps each entry as { server, _meta }; accept a bare server object too.
  const server = isRecord(item['server']) ? item['server'] : item;
  const meta = isRecord(item['_meta']) ? item['_meta'][REGISTRY_OFFICIAL_META] : undefined;
  if (isRecord(meta) && meta['status'] === 'deleted') return 'deleted';
  const name = server['name'];
  if (typeof name !== 'string' || !SERVER_NAME.test(name)) return 'name is not a valid registry name';
  const version = server['version'];
  if (typeof version !== 'string' || !LOOSE_VERSION.test(version)) return 'version is not a valid version';
  const packages = Array.isArray(server['packages']) ? server['packages'].slice(0, 50) : [];
  const refs: PackageRef[] = [];
  const skipped: RegistrySkippedPackage[] = [];
  for (const entry of packages) {
    const mapped = packageRef(entry);
    if ('reason' in mapped) skipped.push(mapped);
    else refs.push(mapped);
  }
  const remotes = readRemotes(server['remotes']);
  if (refs.length === 0 && remotes.length > 0) refs.push({ ecosystem: 'registry', name, version });
  return { registryName: name, version, remotes, refs, skipped };
}

function packageRef(entry: unknown): PackageRef | RegistrySkippedPackage {
  const record = isRecord(entry) ? entry : {};
  const rawType = record['registryType'];
  const registryType = typeof rawType === 'string' && /^[a-z0-9-]{1,20}$/.test(rawType) ? rawType : 'unknown';
  const identifier = record['identifier'];
  const version = record['version'];
  const skip = (reason: RegistrySkippedPackage['reason']): RegistrySkippedPackage => ({ registryType, reason });
  if (typeof identifier !== 'string') return skip(registryType === 'unknown' ? 'unsupported-type' : 'invalid-identifier');
  if (registryType === 'npm') {
    if (!isNpmPackageName(identifier)) return skip('invalid-identifier');
    if (typeof version !== 'string' || !isNpmVersion(version)) return skip('invalid-version');
    return { ecosystem: 'npm', name: identifier, version };
  }
  if (registryType === 'pypi') {
    if (!PYPI_NAME.test(identifier)) return skip('invalid-identifier');
    if (typeof version !== 'string' || !LOOSE_VERSION.test(version)) return skip('invalid-version');
    return { ecosystem: 'pypi', name: identifier.replace(/[-_.]+/g, '-').toLowerCase(), version };
  }
  if (registryType === 'oci') return ociRef(identifier, typeof version === 'string' ? version : undefined, skip);
  return skip('unsupported-type');
}

/** OCI images name their tag or digest in `version` or in the identifier itself (`repo:tag`, `repo@sha256:…`). */
function ociRef(
  identifier: string,
  version: string | undefined,
  skip: (reason: RegistrySkippedPackage['reason']) => RegistrySkippedPackage,
): PackageRef | RegistrySkippedPackage {
  let repository = identifier;
  let tag = version;
  const at = identifier.indexOf('@');
  if (at >= 0) {
    repository = identifier.slice(0, at);
    tag = identifier.slice(at + 1);
  } else {
    const colon = identifier.lastIndexOf(':');
    if (colon > identifier.lastIndexOf('/')) {
      repository = identifier.slice(0, colon);
      tag = identifier.slice(colon + 1);
    }
  }
  if (!OCI_REPOSITORY.test(repository)) return skip('invalid-identifier');
  if (tag === undefined || !(OCI_TAG.test(tag) || OCI_DIGEST.test(tag))) return skip('invalid-version');
  return { ecosystem: 'oci', name: repository, version: tag };
}

function readRemotes(value: unknown): RegistryRemote[] {
  if (!Array.isArray(value)) return [];
  const remotes: RegistryRemote[] = [];
  for (const entry of value.slice(0, 20)) {
    if (!isRecord(entry)) continue;
    const { type, url } = entry;
    if (typeof type !== 'string' || !/^[a-z0-9-]{1,30}$/.test(type) || typeof url !== 'string' || url.length > 2_000) continue;
    let parsed: URL;
    try {
      parsed = new URL(url);
    } catch {
      continue;
    }
    if ((parsed.protocol !== 'https:' && parsed.protocol !== 'http:') || parsed.username !== '' || parsed.password !== '') continue;
    remotes.push({ type, url: parsed.href });
  }
  return remotes;
}

function fetchProblem(url: string, error: FetchProblem): RegistryCrawlProblem {
  const status = error.status === undefined ? '' : `HTTP ${error.status}: `;
  return { kind: 'fetch-failed', url, message: `${status}${error.message}`.slice(0, 200) };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
