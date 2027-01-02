import type { Finding, PackageRef, Severity } from '../model.ts';
import { compareSeverity } from '../model.ts';
import { scanJsCapabilities } from '../rules/capabilities-js.ts';
import { scanPyCapabilities } from '../rules/capabilities-py.ts';
import { unicodeFindings } from '../unicode/detect.ts';
import { analyseSkill } from '../skills/analyse.ts';
import { gradeFindings } from '../grade/grade.ts';
import type { Grade } from '../grade/grade.ts';
import type { FileMap, SkipReason, SkippedEntry } from '../unpack/files.ts';

/**
 * Version of the static rules and of how this pipeline applies them. Bump it whenever a change
 * could give the same package other findings, so stored scans are redone (see `ScanStore.put`).
 */
export const STATIC_RULESET_VERSION = 'static-1';

/** What one static scan found for one package version. Stored as JSON by a `ScanStore`. */
export interface ScanRecord {
  readonly package: PackageRef;
  readonly rulesetVersion: string;
  /** Findings ordered by file path, then as each scanner reports them. */
  readonly findings: readonly Finding[];
  readonly grade: Grade;
  /** ISO 8601 time of the scan. */
  readonly scannedAt: string;
  readonly coverage: ScanCoverage;
}

/** How many files each scanner read, so a page can say what a grade is based on. */
export interface ScanCoverage {
  readonly files: number;
  readonly javascript: number;
  readonly python: number;
  readonly skills: number;
  /** Files read as UTF-8 text by the Unicode detector (every file above included). */
  readonly text: number;
  /** Files that are not UTF-8 text without NUL bytes and are not code: not scanned. */
  readonly binary: number;
  readonly skipped: number;
}

/** Options for {@link scanStatic}. */
export interface StaticScanOptions {
  /** Entries the unpacker left out; each becomes a `pipeline.skipped-entry` finding. */
  readonly skipped?: readonly SkippedEntry[];
  /** The scan time. Defaults to the system clock. */
  readonly now?: () => Date;
  /** Most findings per rule in one file. Defaults to 10. */
  readonly maxPerRule?: number;
  /** Most findings in the record. Defaults to {@link DEFAULT_MAX_FINDINGS}. */
  readonly maxFindings?: number;
}

/** The findings a record keeps by default; a hostile package cannot make a record huge. */
export const DEFAULT_MAX_FINDINGS = 2_000;

/** Rules the pipeline itself reports. */
export const PIPELINE_RULES = {
  skippedEntry: {
    id: 'pipeline.skipped-entry',
    rationale:
      'An archive entry the unpacker left out was not scanned. npm installs a file with an absolute name after stripping the leading `/`, so such an entry can carry code nobody checked; links, devices and `..` names are archive tricks.',
  },
  findingsTruncated: {
    id: 'pipeline.findings-truncated',
    rationale: 'A record keeps a bounded number of findings; the most severe finding of every rule is always kept, so the grade is the same.',
  },
} as const;

const SKIP_SEVERITY: Readonly<Record<SkipReason, Severity>> = {
  absolute: 'medium',
  traversal: 'medium',
  'bad-name': 'low',
  symlink: 'low',
  hardlink: 'low',
  device: 'low',
  'unsupported-type': 'low',
  'top-level': 'info',
  duplicate: 'info',
};

/** What the pipeline reads a file as. */
export type FileKind = 'javascript' | 'python' | 'skill' | 'text' | 'binary';

const JS_EXTENSIONS = /\.(?:js|mjs|cjs|jsx|ts|mts|cts|tsx)$/i;
const DECLARATION = /\.d\.(?:ts|mts|cts)$/i;
const PY_EXTENSIONS = /\.(?:py|pyw)$/i;
const JS_SHEBANG = /^#![^\n]*\b(?:node|nodejs|bun|deno|tsx|ts-node)\b/;
const PY_SHEBANG = /^#![^\n]*\bpython[0-9.]*\b/;
const utf8 = new TextDecoder('utf-8', { fatal: true });
const lenient = new TextDecoder('utf-8');

/**
 * Runs the static checks on an unpacked package: the capability rules on JavaScript, TypeScript
 * and Python files (by extension, shebang, the npm `main` and `bin` targets, and the `import`
 * lines of `.pth` files, which Python runs at startup), the SKILL.md analyser on every `SKILL.md`
 * with the files of its folder, and the Unicode detector on every other UTF-8 text file. Then it
 * grades the findings with the v0 rubric. Nothing is run; the files are untrusted bytes.
 *
 * Files are read in path order, so the same map always gives the same record. Code files that are
 * not valid UTF-8 are still scanned, decoded as Node and Python would read them as far as possible.
 */
export function scanStatic(ref: PackageRef, files: FileMap, options: StaticScanOptions = {}): ScanRecord {
  const maxPerRule = positive(options.maxPerRule ?? 10, 'maxPerRule');
  const maxFindings = positive(options.maxFindings ?? DEFAULT_MAX_FINDINGS, 'maxFindings');
  const scannedAt = (options.now ?? (() => new Date()))().toISOString();
  const paths = [...files.keys()].sort(byCodeUnit);
  const entryPoints = npmEntryPoints(ref, files);
  const counts = { files: paths.length, javascript: 0, python: 0, skills: 0, text: 0, binary: 0 };
  const findings: Finding[] = [];
  for (const path of paths) {
    const bytes = files.get(path) ?? new Uint8Array();
    const textual = isText(bytes);
    const kind = kindOf(path, bytes, textual, entryPoints);
    if (kind === 'binary') { counts.binary += 1; continue; }
    if (textual) counts.text += 1;
    if (kind === 'javascript' || kind === 'python') counts[kind] += 1;
    if (kind === 'skill') counts.skills += 1;
    findings.push(...scanFile(path, bytes, kind, textual, paths, maxPerRule));
  }
  findings.push(...skippedFindings(options.skipped ?? []));
  const kept = bound(findings, maxFindings);
  const graded = gradeFindings(kept);
  // Every finding comes from a scanner in this package, so grading cannot fail.
  if (!graded.ok) throw new Error(`internal error: ${graded.error.message}`);
  return {
    package: { ecosystem: ref.ecosystem, name: ref.name, version: ref.version },
    rulesetVersion: STATIC_RULESET_VERSION,
    findings: kept,
    grade: graded.value,
    scannedAt,
    coverage: { ...counts, skipped: options.skipped?.length ?? 0 },
  };
}

/**
 * How {@link scanStatic} reads a file: `skill` for any `SKILL.md` (case ignored; bytes that are
 * not UTF-8 are decoded with replacement characters, as an agent would read them), `javascript` or
 * `python` by extension (declaration files and `.pyi` stubs are types, not code), shebang or npm
 * entry point, `python` for a `.pth` file, `text` for other UTF-8 without NUL, else `binary`.
 */
export function fileKind(path: string, bytes: Uint8Array, entryPoints: ReadonlySet<string> = new Set()): FileKind {
  return kindOf(path, bytes, isText(bytes), entryPoints);
}

function kindOf(path: string, bytes: Uint8Array, textual: boolean, entryPoints: ReadonlySet<string>): FileKind {
  const base = path.slice(path.lastIndexOf('/') + 1);
  if (base.toLowerCase() === 'skill.md') return 'skill';
  if (JS_EXTENSIONS.test(path) && !DECLARATION.test(path)) return 'javascript';
  if (PY_EXTENSIONS.test(path) || /\.pth$/i.test(path)) return 'python';
  if (entryPoints.has(path)) return 'javascript';
  const head = lenient.decode(bytes.subarray(0, 256));
  if (JS_SHEBANG.test(head)) return 'javascript';
  if (PY_SHEBANG.test(head)) return 'python';
  return textual ? 'text' : 'binary';
}

function scanFile(path: string, bytes: Uint8Array, kind: Exclude<FileKind, 'binary'>, textual: boolean, paths: readonly string[], maxPerRule: number): Finding[] {
  const text = lenient.decode(bytes);
  if (kind === 'skill') {
    // The analyser runs the Unicode detector itself.
    const folder = path.slice(0, path.lastIndexOf('/') + 1);
    const own = paths.filter((p) => p.startsWith(folder)).map((p) => p.slice(folder.length));
    return [...analyseSkill(text, { path, files: own, maxPerRule }).findings];
  }
  const found: Finding[] = [];
  if (kind === 'javascript') found.push(...scanJsCapabilities(text, { path, maxPerRule }));
  if (kind === 'python') found.push(...scanPyCapabilities(/\.pth$/i.test(path) ? pthCode(text) : text, { path, maxPerRule }));
  if (textual) found.push(...perRule(unicodeFindings(text, path), maxPerRule));
  return found;
}

/**
 * The lines of a `.pth` file that `site` runs (those starting with `import` and a space or tab),
 * with every other line blanked so line numbers still match the file.
 */
function pthCode(text: string): string {
  return text
    .split('\n')
    .map((line) => (/^import[ \t]/.test(line) ? line : ''))
    .join('\n');
}

/**
 * npm `main` and `bin` targets: Node loads these as JavaScript whatever their extension. An
 * extensionless `main` may also resolve to `X.json` or `X.node`, but those load as JSON and as a
 * native addon, not as JavaScript, so only `X` and `X.js` are added.
 */
function npmEntryPoints(ref: PackageRef, files: FileMap): Set<string> {
  const entries = new Set<string>();
  const manifest = files.get('package.json');
  if (ref.ecosystem !== 'npm' || manifest === undefined) return entries;
  let parsed: unknown;
  try {
    parsed = JSON.parse(lenient.decode(manifest));
  } catch {
    return entries;
  }
  if (typeof parsed !== 'object' || parsed === null) return entries;
  const { main, bin } = parsed as { main?: unknown; bin?: unknown };
  const targets = [main, ...(typeof bin === 'object' && bin !== null ? Object.values(bin) : [bin])];
  for (const target of targets) {
    if (typeof target !== 'string') continue;
    const path = target.replace(/^(?:\.\/)+/, '');
    entries.add(path);
    entries.add(`${path}.js`); // `main` may omit the extension
  }
  return entries;
}

function skippedFindings(skipped: readonly SkippedEntry[]): Finding[] {
  return skipped.map((entry) => ({
    ruleId: PIPELINE_RULES.skippedEntry.id,
    severity: SKIP_SEVERITY[entry.reason] ?? 'low',
    message: `Archive entry left out (${entry.reason}) and not scanned`,
    // `path` is already display text from the unpacker.
    evidence: { path: entry.path, excerpt: entry.path },
  }));
}

/** At most `max` findings of each rule, the most severe first, then back in offset order. */
function perRule(findings: readonly Finding[], max: number): Finding[] {
  const byRule = new Map<string, Finding[]>();
  for (const f of findings) {
    const list = byRule.get(f.ruleId);
    if (list === undefined) byRule.set(f.ruleId, [f]);
    else list.push(f);
  }
  const kept = new Set<Finding>();
  for (const list of byRule.values()) {
    for (const f of [...list].sort((a, b) => compareSeverity(b.severity, a.severity)).slice(0, max)) kept.add(f);
  }
  return findings.filter((f) => kept.has(f));
}

/**
 * Keeps at most `max` findings: first the most severe finding of every rule (so the grade is what
 * it would be with all of them), then the rest in order. Adds one info finding saying how many
 * were dropped. Keeps record order.
 */
function bound(findings: readonly Finding[], max: number): Finding[] {
  if (findings.length <= max) return [...findings];
  const keep = new Set<number>();
  const worst = new Map<string, number>();
  findings.forEach((f, i) => {
    const at = worst.get(f.ruleId);
    if (at === undefined || compareSeverity(f.severity, findings[at]?.severity ?? 'info') > 0) worst.set(f.ruleId, i);
  });
  for (const i of worst.values()) keep.add(i);
  for (let i = 0; i < findings.length && keep.size < max; i++) keep.add(i);
  const kept = findings.filter((_, i) => keep.has(i));
  kept.push({
    ruleId: PIPELINE_RULES.findingsTruncated.id,
    severity: 'info',
    message: `${findings.length} findings; the record keeps ${kept.length}, with the most severe of every rule`,
    evidence: { excerpt: '' },
  });
  return kept;
}

function isText(bytes: Uint8Array): boolean {
  if (bytes.includes(0)) return false;
  try {
    utf8.decode(bytes);
    return true;
  } catch {
    return false;
  }
}

function positive(value: number, name: string): number {
  if (!Number.isSafeInteger(value) || value < 1) throw new RangeError(`${name} must be a positive integer, got ${value}`);
  return value;
}

function byCodeUnit(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}
