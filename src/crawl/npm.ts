import { refId } from '../model.ts';
import type { PackageRef } from '../model.ts';
import type { FetchJson } from './fetch.ts';

/** Keywords the npm crawler searches for. */
export const NPM_SEARCH_KEYWORDS: readonly string[] = ['mcp', 'mcp-server', 'modelcontextprotocol'];

/** The official MCP SDK; depending on it is one way a package qualifies. */
export const MCP_SDK_PACKAGE = '@modelcontextprotocol/sdk';

/** Results per search page: the most the npm search API returns. */
export const NPM_SEARCH_PAGE_SIZE = 250;

/** The public npm registry. */
export const NPM_REGISTRY = 'https://registry.npmjs.org';

/** Options for {@link crawlNpm}. */
export interface NpmCrawlOptions {
  readonly fetchJson: FetchJson;
  /** Ref ids (see `refId`) already queued or scanned; those versions are not returned. */
  readonly seen?: ReadonlySet<string>;
  /** Registry base URL. Defaults to {@link NPM_REGISTRY}. */
  readonly registry?: string;
  /** Defaults to {@link NPM_SEARCH_KEYWORDS}. Lowercased; repeats are searched once. */
  readonly keywords?: readonly string[];
  /** Search pages read per keyword at most. Defaults to 40 (10,000 results). */
  readonly maxPages?: number;
  /** Distinct package names read at most, across all keywords. Defaults to 10,000. */
  readonly maxCandidates?: number;
  /** Newest versions checked per package. Defaults to 50; older versions are never returned. */
  readonly maxVersionsPerPackage?: number;
}

/** A package version that qualified as an MCP server, and why. */
export interface NpmFoundVersion {
  readonly ref: PackageRef;
  /** Search keywords listed in this version's own `keywords`, lowercased. */
  readonly keywords: readonly string[];
  /** Whether `dependencies` or `peerDependencies` names {@link MCP_SDK_PACKAGE}. */
  readonly sdkDependency: boolean;
  /** `bin` entries with `mcp` in their name. */
  readonly mcpBins: readonly string[];
  /** One line for logs, such as `keyword mcp + dependency on @modelcontextprotocol/sdk`. */
  readonly reason: string;
}

/** Something the crawler skipped. Messages never quote registry text other than validated names. */
export interface NpmCrawlProblem {
  readonly kind: 'fetch-failed' | 'malformed-search-page' | 'malformed-packument' | 'invalid-name' | 'name-mismatch';
  readonly url: string;
  readonly message: string;
  /** The package name, when it passed validation. */
  readonly name?: string;
}

/** What {@link crawlNpm} found. Registry problems are collected here; the crawl never throws on registry data. */
export interface NpmCrawlResult {
  readonly found: readonly NpmFoundVersion[];
  readonly problems: readonly NpmCrawlProblem[];
  readonly pagesRead: number;
  /** Distinct package names whose packuments were read or attempted. */
  readonly candidates: number;
  /** Keywords whose paging stopped at `maxPages` with results left. */
  readonly pageCapped: readonly string[];
  /** Whether searching stopped at `maxCandidates`. */
  readonly candidateCapped: boolean;
}

const NAME_PATTERN = /^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/i;
const NUMERIC = String.raw`(0|[1-9]\d{0,15})`;
const IDENTIFIERS = String.raw`[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*`;
const VERSION_PATTERN = new RegExp(String.raw`^${NUMERIC}\.${NUMERIC}\.${NUMERIC}(?:-${IDENTIFIERS})?(?:\+${IDENTIFIERS})?$`);
const BIN_PATTERN = /^[A-Za-z0-9._@-]{1,100}$/;

/**
 * Whether `version` is a strict semver version as npm accepts it: numeric parts without
 * leading zeros up to `Number.MAX_SAFE_INTEGER`, at most 256 characters.
 */
export function isNpmVersion(version: string): boolean {
  const match = version.length <= 256 ? VERSION_PATTERN.exec(version) : null;
  return match !== null && match.slice(1, 4).every((part) => Number.isSafeInteger(Number(part)));
}

/** Whether `name` is a valid npm package name (scoped or not, at most 214 characters). */
export function isNpmPackageName(name: string): boolean {
  return name.length <= 214 && NAME_PATTERN.test(name);
}

/** The packument URL for a validated package name; the scope's `/` is encoded as `%2f`. */
export function npmPackumentUrl(name: string, registry: string = NPM_REGISTRY): string {
  return `${trimSlash(registry)}/${name.replace('/', '%2f')}`;
}

/** The search URL for one page of a keyword search. */
export function npmSearchUrl(keyword: string, from: number, registry: string = NPM_REGISTRY): string {
  const text = encodeURIComponent(`keywords:${keyword}`);
  return `${trimSlash(registry)}/-/v1/search?text=${text}&size=${NPM_SEARCH_PAGE_SIZE}&from=${from}`;
}

/**
 * Finds MCP server versions on npm. Pages the search API for each keyword (250 a page,
 * stopping at the reported total or `maxPages`), then reads each candidate's packument.
 * A version qualifies when its own `keywords` include a search keyword and it either
 * depends on {@link MCP_SDK_PACKAGE} or has a `bin` entry with `mcp` in its name.
 * Versions in `seen` are left out. Requests run one at a time.
 */
export async function crawlNpm(options: NpmCrawlOptions): Promise<NpmCrawlResult> {
  const settings = readOptions(options);
  const state: CrawlState = { found: [], problems: [], pagesRead: 0, pageCapped: [], candidateCapped: false, names: new Set() };
  for (const keyword of settings.keywords) {
    if (state.candidateCapped) break;
    await searchKeyword(settings, state, keyword);
  }
  for (const name of state.names) await readPackage(settings, state, name);
  const { names, ...rest } = state;
  return { ...rest, candidates: names.size };
}

interface Settings {
  readonly fetchJson: FetchJson;
  readonly seen: ReadonlySet<string>;
  readonly registry: string;
  readonly keywords: readonly string[];
  readonly maxPages: number;
  readonly maxCandidates: number;
  readonly maxVersions: number;
}

interface CrawlState {
  found: NpmFoundVersion[];
  problems: NpmCrawlProblem[];
  pagesRead: number;
  pageCapped: string[];
  candidateCapped: boolean;
  names: Set<string>;
}

function readOptions(options: NpmCrawlOptions): Settings {
  const keywords = [...new Set((options.keywords ?? NPM_SEARCH_KEYWORDS).map((k) => k.toLowerCase()))];
  if (keywords.length === 0 || keywords.some((k) => !/^[a-z0-9._-]{1,50}$/.test(k))) {
    throw new TypeError('keywords must be 1 to 50 characters of a-z, 0-9, ".", "_" or "-"');
  }
  const registry = options.registry ?? NPM_REGISTRY;
  if (!/^https?:\/\/[^/?#]+(?:\/[^?#]*)?$/.test(registry)) throw new TypeError('registry must be an http(s) URL');
  return {
    fetchJson: options.fetchJson,
    seen: options.seen ?? new Set(),
    registry,
    keywords,
    maxPages: positive(options.maxPages ?? 40, 'maxPages'),
    maxCandidates: positive(options.maxCandidates ?? 10_000, 'maxCandidates'),
    maxVersions: positive(options.maxVersionsPerPackage ?? 50, 'maxVersionsPerPackage'),
  };
}

function positive(value: number, field: string): number {
  if (!Number.isSafeInteger(value) || value < 1) throw new TypeError(`${field} must be a positive integer`);
  return value;
}

async function searchKeyword(settings: Settings, state: CrawlState, keyword: string): Promise<void> {
  let from = 0;
  for (let page = 0; ; page++) {
    if (page >= settings.maxPages) {
      state.pageCapped.push(keyword);
      return;
    }
    const url = npmSearchUrl(keyword, from, settings.registry);
    const fetched = await settings.fetchJson(url);
    state.pagesRead++;
    if (!fetched.ok) return void state.problems.push(fetchProblem(url, fetched.error));
    const parsed = parseSearchPage(fetched.value);
    if (!parsed.ok) return void state.problems.push({ kind: 'malformed-search-page', url, message: parsed.message });
    addNames(settings, state, url, parsed.names);
    if (state.candidateCapped) return;
    from += parsed.names.length;
    if (parsed.names.length === 0 || from >= parsed.total) return;
  }
}

function addNames(settings: Settings, state: CrawlState, url: string, names: readonly unknown[]): void {
  names.forEach((name, index) => {
    if (state.candidateCapped) return;
    if (typeof name !== 'string' || !isNpmPackageName(name)) {
      state.problems.push({ kind: 'invalid-name', url, message: `result ${index} has an invalid package name` });
      return;
    }
    if (state.names.has(name)) return;
    if (state.names.size >= settings.maxCandidates) {
      state.candidateCapped = true;
      return;
    }
    state.names.add(name);
  });
}

type SearchPage = { ok: true; names: readonly unknown[]; total: number } | { ok: false; message: string };

function parseSearchPage(value: unknown): SearchPage {
  if (!isRecord(value) || !Array.isArray(value['objects'])) return { ok: false, message: 'no objects array' };
  const total = value['total'];
  if (typeof total !== 'number' || !Number.isSafeInteger(total) || total < 0) return { ok: false, message: 'total is not a non-negative integer' };
  if (value['objects'].length > NPM_SEARCH_PAGE_SIZE) return { ok: false, message: `more than ${NPM_SEARCH_PAGE_SIZE} objects` };
  const names = value['objects'].map((item: unknown) => {
    const pkg = isRecord(item) ? item['package'] : undefined;
    return isRecord(pkg) ? pkg['name'] : undefined;
  });
  return { ok: true, names, total };
}

async function readPackage(settings: Settings, state: CrawlState, name: string): Promise<void> {
  const url = npmPackumentUrl(name, settings.registry);
  const fetched = await settings.fetchJson(url);
  if (!fetched.ok) return void state.problems.push({ ...fetchProblem(url, fetched.error), name });
  const doc = fetched.value;
  if (!isRecord(doc) || !isRecord(doc['versions'])) {
    return void state.problems.push({ kind: 'malformed-packument', url, name, message: 'no versions object' });
  }
  if (doc['name'] !== name) {
    return void state.problems.push({ kind: 'name-mismatch', url, name, message: 'packument name differs from the requested name' });
  }
  const versions = doc['versions'];
  for (const version of newestVersions(versions, doc['time'], settings.maxVersions)) {
    const ref: PackageRef = { ecosystem: 'npm', name, version };
    if (settings.seen.has(refId(ref))) continue;
    const found = qualify(ref, versions[version], settings.keywords);
    if (found) state.found.push(found);
  }
}

/** Valid version keys, newest publish time first; versions without a time sort last, in reverse key order. */
function newestVersions(versions: Record<string, unknown>, time: unknown, limit: number): string[] {
  const times = isRecord(time) ? time : {};
  const keys = Object.keys(versions).filter(isNpmVersion);
  const stamp = (v: string): number => {
    const t = times[v];
    const ms = typeof t === 'string' ? Date.parse(t) : Number.NaN;
    return Number.isNaN(ms) ? Number.NEGATIVE_INFINITY : ms;
  };
  const order = keys.map((v, index) => ({ v, index, ms: stamp(v) }));
  order.sort((a, b) => (b.ms === a.ms ? b.index - a.index : b.ms > a.ms ? 1 : -1));
  return order.slice(0, limit).map((o) => o.v);
}

function qualify(ref: PackageRef, manifest: unknown, searchKeywords: readonly string[]): NpmFoundVersion | undefined {
  if (!isRecord(manifest)) return undefined;
  const keywords = matchedKeywords(manifest['keywords'], searchKeywords);
  if (keywords.length === 0) return undefined;
  const sdkDependency = dependsOnSdk(manifest['dependencies']) || dependsOnSdk(manifest['peerDependencies']);
  const mcpBins = binNames(manifest['bin'], ref.name).filter((b) => b.toLowerCase().includes('mcp'));
  if (!sdkDependency && mcpBins.length === 0) return undefined;
  const parts = [`keyword ${keywords.join(', ')}`];
  if (sdkDependency) parts.push(`dependency on ${MCP_SDK_PACKAGE}`);
  if (mcpBins.length > 0) parts.push(`bin ${mcpBins.join(', ')}`);
  return { ref, keywords, sdkDependency, mcpBins, reason: parts.join(' + ') };
}

function matchedKeywords(value: unknown, searchKeywords: readonly string[]): string[] {
  if (!Array.isArray(value)) return [];
  const listed = new Set(value.filter((k): k is string => typeof k === 'string').map((k) => k.trim().toLowerCase()));
  return searchKeywords.filter((k) => listed.has(k));
}

function dependsOnSdk(value: unknown): boolean {
  return isRecord(value) && Object.hasOwn(value, MCP_SDK_PACKAGE) && typeof value[MCP_SDK_PACKAGE] === 'string';
}

/** `bin` as a string is named after the unscoped package name, as npm does. */
function binNames(value: unknown, packageName: string): string[] {
  if (typeof value === 'string') return [packageName.slice(packageName.indexOf('/') + 1)];
  if (!isRecord(value)) return [];
  return Object.keys(value).filter((k) => BIN_PATTERN.test(k) && typeof value[k] === 'string');
}

function fetchProblem(url: string, error: { readonly status?: number; readonly message: string }): NpmCrawlProblem {
  const status = error.status === undefined ? '' : `HTTP ${error.status}: `;
  return { kind: 'fetch-failed', url, message: `${status}${error.message}`.slice(0, 200) };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function trimSlash(url: string): string {
  return url.replace(/\/+$/, '');
}
