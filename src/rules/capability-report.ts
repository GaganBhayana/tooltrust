import type { Finding, Severity } from '../model.ts';
import { revealInvisible } from '../unicode/detect.ts';

/** A power that scanned source can use. Every language reports the same set, so one grader handles all. */
export type Capability = 'shell' | 'eval' | 'dynamic-load' | 'fs-write' | 'network' | 'env-read';

/** A capability rule, with the text used in reports and the published rubric. */
export interface CapabilityRule {
  readonly id: string;
  readonly capability: Capability;
  readonly severity: Severity;
  readonly title: string;
  readonly rationale: string;
}

/** Rule for source longer than {@link MAX_CAPABILITY_SOURCE_LENGTH}: the rest was not scanned. */
export const CAPABILITY_TOO_LONG_RULE = {
  id: 'capability.too-long',
  severity: 'medium' as Severity,
  rationale: 'Only the start of a very large file is scanned, and padding is a way to push code past a scanner.',
};

/** Only this much of a file is scanned; longer text gets a {@link CAPABILITY_TOO_LONG_RULE} finding. */
export const MAX_CAPABILITY_SOURCE_LENGTH = 5_000_000;

/** Options shared by the capability scanners. */
export interface CapabilityScanOptions {
  /** Path recorded in each finding, such as `dist/index.js`. */
  readonly path?: string;
  /** Most findings per rule. Defaults to 10; one finding per rule per line. */
  readonly maxPerRule?: number;
}

/** One place where source uses a capability, before it becomes a finding. */
export interface CapabilityHit {
  readonly capability: Capability;
  readonly offset: number;
  readonly label: string;
}

/** The validated `maxPerRule` option; throws a `RangeError` for a value that is not a positive integer. */
export function capabilityLimit(options: CapabilityScanOptions): number {
  const maxPerRule = options.maxPerRule ?? 10;
  if (!Number.isSafeInteger(maxPerRule) || maxPerRule < 1) throw new RangeError(`maxPerRule must be a positive integer, got ${maxPerRule}`);
  return maxPerRule;
}

/** The part of `source` that is scanned: all of it, or the first {@link MAX_CAPABILITY_SOURCE_LENGTH} characters. */
export function capabilityText(source: string): string {
  return source.length > MAX_CAPABILITY_SOURCE_LENGTH ? source.slice(0, MAX_CAPABILITY_SOURCE_LENGTH) : source;
}

/**
 * Turns hits into findings ordered by rule, then offset: at most one per rule per line and
 * `maxPerRule` per rule, each with the path, 1-based line and the source line as the excerpt.
 * Adds a {@link CAPABILITY_TOO_LONG_RULE} finding when `text` is shorter than `source`.
 */
export function capabilityFindings(source: string, text: string, hits: readonly CapabilityHit[], rules: readonly CapabilityRule[], options: CapabilityScanOptions): Finding[] {
  const maxPerRule = capabilityLimit(options);
  const lines = lineStarts(text);
  const findings: Finding[] = [];
  for (const rule of rules) {
    const seen = new Set<number>();
    for (const hit of hits.filter((h) => h.capability === rule.capability).sort((a, b) => a.offset - b.offset)) {
      const line = lineOf(lines, hit.offset);
      if (seen.has(line) || seen.size >= maxPerRule) continue;
      seen.add(line);
      findings.push(finding(text, lines, hit.offset, rule.id, rule.severity, `${rule.title}: ${hit.label}`, options.path));
    }
  }
  if (text.length < source.length) {
    const message = `File is ${source.length} characters; only the first ${MAX_CAPABILITY_SOURCE_LENGTH} were scanned`;
    findings.push(finding(text, lines, text.length, CAPABILITY_TOO_LONG_RULE.id, CAPABILITY_TOO_LONG_RULE.severity, message, options.path));
  }
  return findings;
}

/** Untrusted text, such as a module name from a string, made safe and short for a finding message. */
export function cleanLabel(text: string): string {
  const shown = revealInvisible(text).replace(/[\u0000-\u001f\u007f\u2028\u2029]/g, ' ');
  return shown.length > 80 ? `${shown.slice(0, 80)}…` : shown;
}

function finding(text: string, lines: readonly number[], offset: number, ruleId: string, severity: Severity, message: string, path: string | undefined): Finding {
  return {
    ruleId,
    severity,
    message,
    evidence: {
      ...(path === undefined ? {} : { path }),
      excerpt: excerpt(text, lines, offset),
      offset,
      line: lineOf(lines, offset),
    },
  };
}

const BEFORE = 60;
const AFTER = 100;

/** The source line around `offset`, cut to a window so minified files stay readable. */
function excerpt(text: string, lines: readonly number[], offset: number): string {
  const index = lineOf(lines, offset) - 1;
  const lineStart = lines[index] ?? 0;
  const next = lines[index + 1];
  const lineEnd = next === undefined ? text.length : next - (text[next - 2] === '\r' && text[next - 1] === '\n' ? 2 : 1);
  const start = safeIndex(text, Math.max(lineStart, offset - BEFORE));
  const end = safeIndex(text, Math.min(lineEnd, offset + AFTER));
  const shown = `${start > lineStart ? '…' : ''}${text.slice(start, end)}${end < lineEnd ? '…' : ''}`;
  return revealInvisible(shown).replace(/[\u2028\u2029]/g, ' ').trim();
}

/** Offsets where each line starts; `\r\n`, `\n` and a lone `\r` end a line. */
function lineStarts(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c === 10 || (c === 13 && text.charCodeAt(i + 1) !== 10)) starts.push(i + 1);
  }
  return starts;
}

/** 1-based line of `offset`, by binary search over {@link lineStarts}. */
function lineOf(starts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((starts[mid] ?? 0) <= offset) lo = mid;
    else hi = mid - 1;
  }
  return lo + 1;
}

function safeIndex(text: string, index: number): number {
  const code = text.charCodeAt(index);
  return code >= 0xdc00 && code <= 0xdfff && index > 0 ? index - 1 : index;
}
