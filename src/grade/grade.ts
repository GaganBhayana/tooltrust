import { SEVERITIES, compareSeverity } from '../model.ts';
import type { Finding, Severity } from '../model.ts';
import { owaspCategories } from '../rules/owasp.ts';

/** Version of the rubric below; stored with every grade so old grades stay explainable. */
export const RUBRIC_VERSION = 'v0';

/** The score every version starts from. */
export const START_SCORE = 100;

/** Points one finding costs, by severity. */
export const SEVERITY_DEDUCTIONS: Readonly<Record<Severity, number>> = Object.freeze({
  info: 0,
  low: 2,
  medium: 8,
  high: 20,
  critical: 40,
});

/** A grade letter, best first. */
export type GradeLetter = 'A' | 'B' | 'C' | 'D' | 'F';

/** Lowest score for each letter, best first; anything below the last is F. */
export const GRADE_BOUNDARIES: readonly (readonly [GradeLetter, number])[] = Object.freeze([
  Object.freeze(['A', 90] as const),
  Object.freeze(['B', 80] as const),
  Object.freeze(['C', 65] as const),
  Object.freeze(['D', 50] as const),
]);

/** Confirmed tool-poisoning text caps the score here, the top of the D band. */
export const TOOL_POISONING_SCORE_CAP = 64;

/** Whether sandboxed dynamic checks ran for this version. */
export type DynamicStatus = 'run' | 'not-yet-run';

/** What one rule cost. */
export interface RuleDeduction {
  readonly ruleId: string;
  /** The most severe finding of this rule. */
  readonly severity: Severity;
  readonly findings: number;
  /** Sum of the findings' deductions before the per-rule cap. */
  readonly uncapped: number;
  /** Points taken off the score: those of the most severe finding, once. */
  readonly deduction: number;
  /** Whether the rule had more findings than its deduction counts. */
  readonly capped: boolean;
}

/** A graded version. */
export interface Grade {
  readonly rubric: typeof RUBRIC_VERSION;
  /** 0–100. */
  readonly score: number;
  readonly letter: GradeLetter;
  /** One entry per rule with findings, highest deduction first, then by rule id. */
  readonly deductions: readonly RuleDeduction[];
  /** Total points taken off before the score floor of 0. */
  readonly totalDeduction: number;
  /**
   * The rule ids with a confirmed tool-poisoning finding, sorted. Set whenever there is one, also
   * when the score was already below the cap, so poisoning is shown on an F too.
   */
  readonly toolPoisoning?: readonly string[];
  /** `not-yet-run` is shown as such; the grade does not guess dynamic behaviour. */
  readonly dynamic: DynamicStatus;
}

/** Why findings could not be graded. */
export interface GradeError {
  readonly code: 'not-an-array' | 'invalid-finding';
  /** Index of the first bad finding, for `invalid-finding`. */
  readonly index?: number;
  readonly message: string;
}

/** Options for {@link gradeFindings}. */
export interface GradeOptions {
  /** Defaults to `not-yet-run`. */
  readonly dynamic?: DynamicStatus;
  /**
   * Whether a finding is confirmed tool-poisoning text. Defaults to {@link isToolPoisoning};
   * the LLM classifier will narrow this later.
   */
  readonly isToolPoisoning?: (finding: Finding) => boolean;
}

/**
 * The default tool-poisoning test: a high or critical finding whose rule maps to OWASP
 * MCP03:2025 (Tool Poisoning). Lower severities are suspicious, not confirmed.
 */
export function isToolPoisoning(finding: Finding): boolean {
  if (compareSeverity(finding.severity, 'high') < 0) return false;
  return owaspCategories(finding.ruleId).some((c) => c.id === 'MCP03:2025');
}

/**
 * The letter for a score from 0 to 100, using {@link GRADE_BOUNDARIES}; a score must reach a
 * boundary, so 89.9 is a B. Throws a `RangeError` for anything else, such as `NaN`.
 */
export function letterFor(score: number): GradeLetter {
  if (!Number.isFinite(score) || score < 0 || score > START_SCORE) throw new RangeError(`score must be a number from 0 to ${START_SCORE}, got ${score}`);
  for (const [letter, min] of GRADE_BOUNDARIES) if (score >= min) return letter;
  return 'F';
}

/**
 * Grades one version's findings with the v0 rubric in docs/PLAN.md: start at 100, take off
 * the points of each rule's most severe finding once (how often a rule fires depends on how the
 * code or text is laid out, not on the risk), then cap at D when any finding is confirmed tool
 * poisoning. Rules are graded by
 * the severity on each finding, so new rules need no change here. Findings may come from a
 * stored scan record, so their shape is checked and a bad one is returned as an error.
 */
export function gradeFindings(findings: readonly Finding[], options: GradeOptions = {}): { ok: true; value: Grade } | { ok: false; error: GradeError } {
  if (!Array.isArray(findings)) return { ok: false, error: { code: 'not-an-array', message: 'findings must be an array' } };
  const poisoned = options.isToolPoisoning ?? isToolPoisoning;
  const byRule = new Map<string, { severity: Severity; findings: number; uncapped: number }>();
  const poisonRules = new Set<string>();
  // Index loop, not forEach: holes in a sparse array are reported, not skipped.
  for (let i = 0; i < findings.length; i++) {
    const finding: unknown = findings[i];
    const problem = findingProblem(finding);
    if (problem !== undefined) return { ok: false, error: { code: 'invalid-finding', index: i, message: `findings[${i}]: ${problem}` } };
    const f = finding as Finding;
    const entry = byRule.get(f.ruleId) ?? { severity: f.severity, findings: 0, uncapped: 0 };
    if (compareSeverity(f.severity, entry.severity) > 0) entry.severity = f.severity;
    entry.findings += 1;
    entry.uncapped += SEVERITY_DEDUCTIONS[f.severity];
    byRule.set(f.ruleId, entry);
    if (poisoned(f)) poisonRules.add(f.ruleId);
  }
  const deductions = [...byRule].map(([ruleId, e]) => ruleDeduction(ruleId, e.severity, e.findings, e.uncapped));
  deductions.sort((a, b) => b.deduction - a.deduction || (a.ruleId < b.ruleId ? -1 : a.ruleId > b.ruleId ? 1 : 0));
  const totalDeduction = deductions.reduce((sum, d) => sum + d.deduction, 0);
  let score = Math.max(0, START_SCORE - totalDeduction);
  if (poisonRules.size > 0) score = Math.min(score, TOOL_POISONING_SCORE_CAP);
  const grade: Grade = {
    rubric: RUBRIC_VERSION,
    score,
    letter: letterFor(score),
    deductions,
    totalDeduction,
    ...(poisonRules.size > 0 ? { toolPoisoning: [...poisonRules].sort() } : {}),
    dynamic: options.dynamic ?? 'not-yet-run',
  };
  return { ok: true, value: grade };
}

function ruleDeduction(ruleId: string, severity: Severity, findings: number, uncapped: number): RuleDeduction {
  const cap = SEVERITY_DEDUCTIONS[severity];
  return { ruleId, severity, findings, uncapped, deduction: Math.min(uncapped, cap), capped: uncapped > cap };
}

function findingProblem(value: unknown): string | undefined {
  if (typeof value !== 'object' || value === null) return 'must be an object';
  const { ruleId, severity } = value as { ruleId?: unknown; severity?: unknown };
  if (typeof ruleId !== 'string' || ruleId === '') return 'ruleId must be a non-empty string';
  if (typeof severity !== 'string' || !(SEVERITIES as readonly string[]).includes(severity)) return `severity must be one of ${SEVERITIES.join(', ')}`;
  return undefined;
}
