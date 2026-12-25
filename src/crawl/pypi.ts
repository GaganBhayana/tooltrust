import { refId } from '../model.ts';
import type { PackageRef } from '../model.ts';
import type { FetchJson, FetchProblem, FetchText } from './fetch.ts';
import { readRssItems } from './rss.ts';

/** The public PyPI index. */
export const PYPI_INDEX = 'https://pypi.org';

/** PyPI's feeds of recently updated and newly created projects. */
export const PYPI_FEEDS: readonly string[] = [`${PYPI_INDEX}/rss/updates.xml`, `${PYPI_INDEX}/rss/packages.xml`];

/** The MCP Python SDK's normalised project name; requiring it is how a project qualifies. */
export const PYPI_MCP_SDK = 'mcp';

/** Where a candidate project name came from. */
export type PypiSource = 'feed' | 'registry' | 'seed';

/** Options for {@link crawlPypi}. */
export interface PypiCrawlOptions {
  readonly fetchJson: FetchJson;
  readonly fetchText: FetchText;
  /** Ref ids (see `refId`) already queued or scanned; those versions are not returned. */
  readonly seen?: ReadonlySet<string>;
  /** Feed URLs. Defaults to {@link PYPI_FEEDS}; pass `[]` to read none. */
  readonly feeds?: readonly string[];
  /** Project names from the official registry crawler. */
  readonly registryNames?: readonly string[];
  /** Project names from `data/pypi-seeds.txt` (see {@link parsePypiSeeds}). */
  readonly seeds?: readonly string[];
  /** Index base URL for the JSON API. Defaults to {@link PYPI_INDEX}. */
  readonly index?: string;
  /**
   * Distinct projects read at most. Defaults to 10,000. Names are taken in the order seeds,
   * registry, feeds, so seeds are always read and feed names are the first dropped.
   */
  readonly maxCandidates?: number;
}

/** A project whose latest release requires the MCP SDK. */
export interface PypiFoundProject {
  /** The name in the ref is the PEP 503 normalised name. */
  readonly ref: PackageRef;
  /** Where the name came from, in the order feed, registry, seed. */
  readonly sources: readonly PypiSource[];
  /** One line for logs. */
  readonly reason: string;
}

/** Something the crawler skipped. Messages never quote index text other than validated names. */
export interface PypiCrawlProblem {
  readonly kind: 'fetch-failed' | 'not-found' | 'malformed-feed' | 'malformed-project' | 'invalid-name' | 'name-mismatch' | 'invalid-version';
  readonly url: string;
  readonly message: string;
  /** The normalised project name, when it passed validation. */
  readonly name?: string;
}

/** What {@link crawlPypi} found. Index problems are collected here; the crawl never throws on index data. */
export interface PypiCrawlResult {
  readonly found: readonly PypiFoundProject[];
  readonly problems: readonly PypiCrawlProblem[];
  readonly feedItems: number;
  /** Distinct projects whose JSON was read or attempted. */
  readonly candidates: number;
  readonly candidateCapped: boolean;
}

const SOURCE_ORDER: readonly PypiSource[] = ['feed', 'registry', 'seed'];
const NAME_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,198}[A-Za-z0-9])?$/;
const VERSION_PATTERN = /^[A-Za-z0-9!+._-]{1,64}$/;
const MAX_REQUIREMENTS = 1_000;

/** Whether `name` is a valid PyPI project name (PEP 508 name, at most 200 characters). */
export function isPypiName(name: string): boolean {
  return NAME_PATTERN.test(name);
}

/** The PEP 503 normalised form of a project name: runs of `-`, `_` and `.` become `-`, lowercased. */
export function normalizePypiName(name: string): string {
  return name.replace(/[-_.]+/g, '-').toLowerCase();
}

/** The JSON API URL for a validated project name. */
export function pypiProjectUrl(name: string, index: string = PYPI_INDEX): string {
  return `${index.replace(/\/+$/, '')}/pypi/${normalizePypiName(name)}/json`;
}

/** Reads a seed list: one name per line; blank lines and text after `#` ignored. Invalid names are dropped. */
export function parsePypiSeeds(text: string): string[] {
  return text
    .split(/\r\n|\r|\n/)
    .map((line) => line.replace(/#.*$/, '').trim())
    .filter((line) => line !== '' && isPypiName(line));
}

/**
 * Finds PyPI projects whose latest release requires the MCP SDK. Candidate names come
 * from the feeds, the registry crawler and the seed list, normalised as PEP 503 does
 * and read once each through the JSON API (seeds first, then registry names, then feed
 * names, which is also the order the candidate cap keeps them in). A project qualifies when `info.requires_dist`
 * has a requirement on {@link PYPI_MCP_SDK} that is not limited to an extra. Requests
 * run one at a time; a 404 is reported as `not-found`.
 */
export async function crawlPypi(options: PypiCrawlOptions): Promise<PypiCrawlResult> {
  const index = options.index ?? PYPI_INDEX;
  if (!/^https?:\/\/[^/?#]+(?:\/[^?#]*)?$/.test(index)) throw new TypeError('index must be an http(s) URL');
  const maxCandidates = options.maxCandidates ?? 10_000;
  if (!Number.isSafeInteger(maxCandidates) || maxCandidates < 1) throw new TypeError('maxCandidates must be a positive integer');
  const problems: PypiCrawlProblem[] = [];
  const candidates = new Map<string, PypiSource[]>();
  let candidateCapped = false;
  const add = (name: string, source: PypiSource, url: string): void => {
    if (!isPypiName(name)) return void problems.push({ kind: 'invalid-name', url, message: `${source} name is not a valid project name` });
    const key = normalizePypiName(name);
    const sources = candidates.get(key);
    if (sources) {
      if (!sources.includes(source)) sources.push(source);
    } else if (candidates.size >= maxCandidates) {
      candidateCapped = true;
    } else {
      candidates.set(key, [source]);
    }
  };
  // Seeds first, then registry names, then feed names, so the cap drops feed names first.
  for (const name of options.seeds ?? []) add(name, 'seed', 'seeds');
  for (const name of options.registryNames ?? []) add(name, 'registry', 'registry');
  let feedItems = 0;
  for (const feed of options.feeds ?? PYPI_FEEDS) {
    const names = await readFeed(options.fetchText, feed, problems);
    feedItems += names.length;
    for (const name of names) add(name, 'feed', feed);
  }
  const found: PypiFoundProject[] = [];
  const seen = options.seen ?? new Set<string>();
  for (const [name, unordered] of candidates) {
    const project = await readProject(options.fetchJson, pypiProjectUrl(name, index), name, problems);
    if (!project || !project.qualifies) continue;
    const ref: PackageRef = { ecosystem: 'pypi', name, version: project.version };
    if (seen.has(refId(ref))) continue;
    const sources = SOURCE_ORDER.filter((source) => unordered.includes(source));
    found.push({ ref, sources, reason: `requires_dist names ${PYPI_MCP_SDK} (from ${sources.join(', ')})` });
  }
  return { found, problems, feedItems, candidates: candidates.size, candidateCapped };
}

async function readFeed(fetchText: FetchText, url: string, problems: PypiCrawlProblem[]): Promise<string[]> {
  const fetched = await fetchText(url);
  if (!fetched.ok) {
    problems.push(fetchProblem(url, fetched.error));
    return [];
  }
  const feed = readRssItems(fetched.value);
  if (!feed.ok) {
    problems.push({ kind: 'malformed-feed', url, message: feed.message });
    return [];
  }
  return feed.items.map((item) => itemName(item.link, item.title));
}

/** The project name from a `…/project/<name>/…` link, else the first word of the title. */
function itemName(link: string, title: string): string {
  const fromLink = /^https?:\/\/[^/?#]+\/project\/([^/?#]+)/.exec(link)?.[1];
  return fromLink ?? title.split(/\s+/)[0] ?? '';
}

async function readProject(
  fetchJson: FetchJson,
  url: string,
  name: string,
  problems: PypiCrawlProblem[],
): Promise<{ version: string; qualifies: boolean } | undefined> {
  const fetched = await fetchJson(url);
  if (!fetched.ok) {
    const problem = fetchProblem(url, fetched.error);
    problems.push({ ...problem, kind: fetched.error.status === 404 ? 'not-found' : problem.kind, name });
    return undefined;
  }
  const doc = fetched.value;
  const info = isRecord(doc) ? doc['info'] : undefined;
  if (!isRecord(info)) return void problems.push({ kind: 'malformed-project', url, name, message: 'no info object' });
  const docName = info['name'];
  if (typeof docName !== 'string' || !isPypiName(docName) || normalizePypiName(docName) !== name) {
    return void problems.push({ kind: 'name-mismatch', url, name, message: 'info.name differs from the requested name' });
  }
  const version = info['version'];
  if (typeof version !== 'string' || !VERSION_PATTERN.test(version)) {
    return void problems.push({ kind: 'invalid-version', url, name, message: 'info.version is not a valid version' });
  }
  const requires = info['requires_dist'];
  if (requires !== null && requires !== undefined && !Array.isArray(requires)) {
    return void problems.push({ kind: 'malformed-project', url, name, message: 'info.requires_dist is not a list' });
  }
  const list = (requires ?? []).slice(0, MAX_REQUIREMENTS);
  return { version, qualifies: list.some((r: unknown) => typeof r === 'string' && requiresSdk(r)) };
}

/** Whether a PEP 508 requirement names the MCP SDK and is not limited to an extra. */
export function requiresSdk(requirement: string): boolean {
  if (requirement.length > 1_000) return false;
  const name = /^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)/.exec(requirement)?.[1];
  if (name === undefined || normalizePypiName(name) !== PYPI_MCP_SDK) return false;
  const semi = requirement.indexOf(';');
  const marker = semi < 0 ? '' : requirement.slice(semi + 1);
  return !/\bextra\s*==/.test(marker);
}

function fetchProblem(url: string, error: FetchProblem): PypiCrawlProblem {
  const status = error.status === undefined ? '' : `HTTP ${error.status}: `;
  return { kind: 'fetch-failed', url, message: `${status}${error.message}`.slice(0, 200) };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
