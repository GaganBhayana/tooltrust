import { createHash } from 'node:crypto';
import { ECOSYSTEMS, SEVERITIES } from '../model.ts';
import type { PackageRef } from '../model.ts';
import type { ScanCoverage, ScanRecord } from '../pipeline/static.ts';

/** Why a store call failed. Messages never quote package names, which are untrusted. */
export interface StoreError {
  readonly code: 'invalid-ref' | 'invalid-record' | 'corrupt' | 'mismatch' | 'not-a-directory' | 'too-large' | 'io';
  readonly message: string;
}

/** A store call's result. */
export type StoreResult<T> = { readonly ok: true; readonly value: T } | { readonly ok: false; readonly error: StoreError };

/**
 * What {@link ScanStore.put} did: `stored` a new version, left a record of the same ruleset
 * `unchanged`, or `replaced` one from another ruleset (or one that could not be read).
 */
export type PutOutcome = 'stored' | 'unchanged' | 'replaced';

/** Keeps one scan record per package version: the latest ruleset's. */
export interface ScanStore {
  /** Stores a record. A record for the same version and ruleset is already there: a no-op. */
  put(record: ScanRecord): Promise<StoreResult<PutOutcome>>;
  /** The record for a version, or `undefined` when none is stored. */
  get(ref: PackageRef): Promise<StoreResult<ScanRecord | undefined>>;
}

/** The longest package name or version accepted, in UTF-16 code units. */
export const MAX_REF_PART_LENGTH = 1_024;

/** Past this many characters an encoded name is cut and given a hash, so file names stay short. */
const MAX_SEGMENT = 120;
const KEPT_PREFIX = 80;
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;
const WINDOWS_RESERVED = /^(?:con|prn|aux|nul|com[0-9]|lpt[0-9])$/;

/**
 * Turns an untrusted name or version into one safe file name segment. Bytes other than lowercase
 * ASCII letters, digits, `_`, `-` and inner dots are percent-encoded as UTF-8 with uppercase hex,
 * so no segment is `.` or `..`, holds a separator, starts or ends with a dot, or differs from
 * another only in letter case (names that differ in case stay apart on case-insensitive disks).
 * Windows device names (`con`, `nul` …) get their first letter encoded. A segment over 120
 * characters keeps its first 80 and adds `~` and a SHA-256 prefix of the name (`~` appears only
 * there). Returns `undefined` for an empty string or one with unpaired surrogates.
 */
export function encodeSegment(text: string): string | undefined {
  if (text === '' || LONE_SURROGATE.test(text)) return undefined;
  let out = '';
  const bytes = new TextEncoder().encode(text);
  bytes.forEach((b, i) => {
    const plain = (b >= 0x61 && b <= 0x7a) || (b >= 0x30 && b <= 0x39) || b === 0x5f || b === 0x2d || (b === 0x2e && i > 0 && i < bytes.length - 1);
    out += plain ? String.fromCharCode(b) : `%${b.toString(16).toUpperCase().padStart(2, '0')}`;
  });
  const stem = out.split('.')[0] ?? '';
  if (WINDOWS_RESERVED.test(stem)) out = `%${out.charCodeAt(0).toString(16).toUpperCase()}${out.slice(1)}`;
  if (out.length <= MAX_SEGMENT) return out;
  let cut = KEPT_PREFIX;
  // Do not split a `%XX` escape.
  if (out[cut - 1] === '%') cut -= 1;
  else if (out[cut - 2] === '%') cut -= 2;
  return `${out.slice(0, cut)}~${createHash('sha256').update(text).digest('hex').slice(0, 32)}`;
}

/**
 * The record's path under a store root, as segments: `[ecosystem, name, "<version>.json"]`, each
 * from {@link encodeSegment}. Use the same names wherever files are written per package version.
 */
export function scanPath(ref: PackageRef): StoreResult<readonly [string, string, string]> {
  const problem = refProblem(ref);
  if (problem !== undefined) return { ok: false, error: { code: 'invalid-ref', message: problem } };
  const name = encodeSegment(ref.name);
  const version = encodeSegment(ref.version);
  if (name === undefined || version === undefined) return { ok: false, error: { code: 'invalid-ref', message: 'name and version must be well-formed text' } };
  return { ok: true, value: [ref.ecosystem, name, `${version}.json`] };
}

function refProblem(ref: unknown): string | undefined {
  if (typeof ref !== 'object' || ref === null) return 'ref must be an object';
  const { ecosystem, name, version } = ref as Record<string, unknown>;
  if (typeof ecosystem !== 'string' || !(ECOSYSTEMS as readonly string[]).includes(ecosystem)) return `ecosystem must be one of ${ECOSYSTEMS.join(', ')}`;
  for (const [field, value] of [['name', name], ['version', version]] as const) {
    if (typeof value !== 'string' || value === '') return `${field} must be a non-empty string`;
    if (value.length > MAX_REF_PART_LENGTH) return `${field} is longer than ${MAX_REF_PART_LENGTH} characters`;
  }
  return undefined;
}

/** Whether two refs name the same package version. */
export function sameRef(a: PackageRef, b: PackageRef): boolean {
  return a.ecosystem === b.ecosystem && a.name === b.name && a.version === b.version;
}

const LETTERS = ['A', 'B', 'C', 'D', 'F'];

/**
 * Checks a value read back from storage is shaped like a {@link ScanRecord}: the ref, ruleset,
 * time, every finding's rule, severity, message and excerpt, the grade's rubric, score, letter and
 * each deduction, and the coverage counts. Error messages name the field, never its contents.
 */
export function parseScanRecord(value: unknown): StoreResult<ScanRecord> {
  const fail = (message: string): StoreResult<ScanRecord> => ({ ok: false, error: { code: 'corrupt', message } });
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return fail('record must be an object');
  const r = value as Record<string, unknown>;
  const refIssue = refProblem(r.package);
  if (refIssue !== undefined) return fail(`package: ${refIssue}`);
  if (typeof r.rulesetVersion !== 'string' || r.rulesetVersion === '') return fail('rulesetVersion must be a non-empty string');
  if (typeof r.scannedAt !== 'string' || Number.isNaN(Date.parse(r.scannedAt))) return fail('scannedAt must be an ISO time');
  if (!Array.isArray(r.findings)) return fail('findings must be an array');
  for (let i = 0; i < r.findings.length; i++) {
    const issue = findingProblem(r.findings[i]);
    if (issue !== undefined) return fail(`findings[${i}]: ${issue}`);
  }
  const grade = r.grade as Record<string, unknown> | null;
  if (typeof grade !== 'object' || grade === null) return fail('grade must be an object');
  if (typeof grade.rubric !== 'string') return fail('grade.rubric must be a string');
  if (typeof grade.score !== 'number' || !(grade.score >= 0 && grade.score <= 100)) return fail('grade.score must be from 0 to 100');
  if (typeof grade.letter !== 'string' || !LETTERS.includes(grade.letter)) return fail('grade.letter must be A, B, C, D or F');
  if (!Array.isArray(grade.deductions)) return fail('grade.deductions must be an array');
  for (let i = 0; i < grade.deductions.length; i++) {
    const issue = deductionProblem(grade.deductions[i]);
    if (issue !== undefined) return fail(`grade.deductions[${i}]: ${issue}`);
  }
  if (typeof r.coverage !== 'object' || r.coverage === null || Array.isArray(r.coverage)) return fail('coverage must be an object');
  const coverage = r.coverage as Record<string, unknown>;
  for (const field of COVERAGE_FIELDS) {
    const n = coverage[field];
    if (typeof n !== 'number' || !Number.isSafeInteger(n) || n < 0) return fail(`coverage.${field} must be a non-negative integer`);
  }
  return { ok: true, value: value as ScanRecord };
}

const COVERAGE_FIELDS = ['files', 'javascript', 'python', 'skills', 'text', 'binary', 'skipped'] as const satisfies readonly (keyof ScanCoverage)[];

function deductionProblem(value: unknown): string | undefined {
  if (typeof value !== 'object' || value === null) return 'must be an object';
  const d = value as Record<string, unknown>;
  if (typeof d.ruleId !== 'string' || d.ruleId === '') return 'ruleId must be a non-empty string';
  if (typeof d.severity !== 'string' || !(SEVERITIES as readonly string[]).includes(d.severity)) return 'severity is not a known severity';
  for (const field of ['findings', 'uncapped', 'deduction'] as const) {
    const n = d[field];
    if (typeof n !== 'number' || !Number.isFinite(n) || n < 0) return `${field} must be a non-negative number`;
  }
  if (typeof d.capped !== 'boolean') return 'capped must be a boolean';
  return undefined;
}

function findingProblem(value: unknown): string | undefined {
  if (typeof value !== 'object' || value === null) return 'must be an object';
  const f = value as Record<string, unknown>;
  if (typeof f.ruleId !== 'string' || f.ruleId === '') return 'ruleId must be a non-empty string';
  if (typeof f.severity !== 'string' || !(SEVERITIES as readonly string[]).includes(f.severity)) return 'severity is not a known severity';
  if (typeof f.message !== 'string') return 'message must be a string';
  const evidence = f.evidence as Record<string, unknown> | null;
  if (typeof evidence !== 'object' || evidence === null || typeof evidence.excerpt !== 'string') return 'evidence.excerpt must be a string';
  return undefined;
}

/** A {@link ScanStore} in memory, for tests and single runs. Records are copied in and out. */
export class MemoryScanStore implements ScanStore {
  readonly #records = new Map<string, ScanRecord>();

  /** See {@link ScanStore.put}. */
  async put(record: ScanRecord): Promise<StoreResult<PutOutcome>> {
    const checked = checkRecord(record);
    if (!checked.ok) return checked;
    const key = checked.value.join('/');
    const existing = this.#records.get(key);
    if (existing !== undefined && sameRef(existing.package, record.package) && existing.rulesetVersion === record.rulesetVersion) return { ok: true, value: 'unchanged' };
    this.#records.set(key, structuredClone(record));
    return { ok: true, value: existing === undefined ? 'stored' : 'replaced' };
  }

  /** See {@link ScanStore.get}. */
  async get(ref: PackageRef): Promise<StoreResult<ScanRecord | undefined>> {
    const path = scanPath(ref);
    if (!path.ok) return path;
    const record = this.#records.get(path.value.join('/'));
    if (record === undefined) return { ok: true, value: undefined };
    if (!sameRef(record.package, ref)) return { ok: false, error: { code: 'mismatch', message: 'the stored record is for another package' } };
    return { ok: true, value: structuredClone(record) };
  }
}

/** Validates a record before it is stored and returns its path. */
export function checkRecord(record: ScanRecord): StoreResult<readonly [string, string, string]> {
  const parsed = parseScanRecord(record);
  if (!parsed.ok) return { ok: false, error: { code: 'invalid-record', message: parsed.error.message } };
  return scanPath(record.package);
}
