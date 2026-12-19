import type { Finding, FindingEvidence, ServerManifest, Severity, ToolDef } from '../model.ts';
import { compareSeverity, refId } from '../model.ts';
import type { Capability } from '../rules/capability-report.ts';
import { cleanLabel } from '../rules/capability-report.ts';
import { scanDescription } from '../rules/description.ts';
import { revealInvisible, unicodeFindings } from '../unicode/detect.ts';

/** One version to compare. */
export interface VersionInput {
  readonly manifest: ServerManifest;
  /**
   * Capabilities the version's source uses, from the capability scanners. Compared only when both
   * versions have them: leave this out when the source was not scanned, since unknown is not none.
   */
  readonly capabilities?: readonly Capability[];
}

/**
 * How the version number changed. `prerelease` when only the label after the numbers differs
 * (`1.0.0-rc.1` → `1.0.0`, `1.0` → `1.0.post1`); `unknown` when either is not one to three dotted
 * numbers with an optional label, such as `1.2.3`, `v2.0` or `1.0rc1`.
 */
export type VersionBump = 'major' | 'minor' | 'patch' | 'prerelease' | 'none' | 'downgrade' | 'unknown';

/** A run of words that both versions share, or that one of them adds or removes. */
export interface WordDiffPart {
  readonly op: 'same' | 'added' | 'removed';
  /** The words, joined by single spaces, with hidden characters shown as `<U+XXXX>`. */
  readonly text: string;
}

/** A word diff. `exact` is false when the changed middle was too large and is shown as one replacement. */
export interface WordDiff {
  readonly parts: readonly WordDiffPart[];
  readonly exact: boolean;
}

/** How one tool differs. Names are compared exactly; a repeated name is paired by position. */
export interface ToolChange {
  readonly name: string;
  readonly change: 'added' | 'removed' | 'changed';
  /** Word diff of the description, for a changed tool whose description changed. */
  readonly description?: WordDiff;
  /** Description and Unicode rule ids that fire more often on the new description than the old. */
  readonly newRules: readonly string[];
  /** Top-level input parameters (`inputSchema.properties` keys) only the new version has. */
  readonly addedParams: readonly string[];
  readonly removedParams: readonly string[];
  readonly schemaChanged: boolean;
}

/** What kind of risk a version adds. */
export type RiskKind = 'capability' | 'credential' | 'description' | 'surface';

/** One way the new version is riskier, and whether its version number fails to signal it. */
export interface RiskIncrease {
  readonly kind: RiskKind;
  readonly silent: boolean;
  readonly message: string;
  readonly evidence: FindingEvidence;
}

/** Everything that changed between two versions of a server. */
export interface VersionDiff {
  readonly from: string;
  readonly to: string;
  readonly bump: VersionBump;
  /** Tools that were added, removed or changed; unchanged tools are left out. */
  readonly tools: readonly ToolChange[];
  readonly capabilitiesAdded: readonly Capability[];
  readonly capabilitiesRemoved: readonly Capability[];
  readonly envVarsAdded: readonly string[];
  readonly envVarsRemoved: readonly string[];
  readonly risks: readonly RiskIncrease[];
  /** A finding for each silent risk increase. */
  readonly findings: readonly Finding[];
}

/** Rule ids, severities and rationales for silent risk increases, by {@link RiskKind}. */
export const DIFF_RULES: Readonly<Record<RiskKind, { readonly id: string; readonly severity: Severity; readonly rationale: string }>> = {
  capability: {
    id: 'diff.silent-capability',
    severity: 'high',
    rationale: 'The new version uses a power (shell, network, file writes …) the old one did not, without a breaking version bump, so a range such as ^1.2.0 installs it without anyone choosing to grant it. This is the shape of a rug pull.',
  },
  credential: {
    id: 'diff.silent-credential',
    severity: 'medium',
    rationale: 'The new version reads a credential-like environment variable the old one did not, without a breaking version bump.',
  },
  description: {
    id: 'diff.silent-description',
    severity: 'high',
    rationale: 'A tool description gained model-directed, exfiltration or hidden text in a version that does not signal a breaking change: the description users approved is not the one the model now reads.',
  },
  surface: {
    id: 'diff.silent-surface',
    severity: 'low',
    rationale: 'A tool or input parameter was added in a patch, pre-release or unparseable version, where semver promises no new features.',
  },
};

/** Changed-middle sizes whose product is above this are shown as one replacement, not diffed word by word. */
export const MAX_WORD_DIFF_CELLS = 250_000;

/** Name segments (split on anything not a letter or digit) that mark a credential-like environment variable. */
const CREDENTIAL_SEGMENTS = new Set([
  'KEY', 'KEYS', 'APIKEY', 'TOKEN', 'TOKENS', 'SECRET', 'SECRETS', 'PASS', 'PASSWORD', 'PASSWD', 'PASSPHRASE',
  'CREDENTIAL', 'CREDENTIALS', 'CREDS', 'AUTH', 'AUTHORIZATION', 'COOKIE', 'COOKIES', 'PAT', 'DSN',
]);
/** Whole names that hold a credential although no segment says so. */
const CREDENTIAL_NAMES = new Set(['DATABASE_URL', 'CONNECTION_STRING']);
const VERSION = /^v?(\d{1,15})(?:\.(\d{1,15}))?(?:\.(\d{1,15}))?((?:-|[-.]?[a-z])[0-9a-z.-]*)?(?:\+[0-9a-z.-]*)?$/i;
const MAX_SCHEMA_DEPTH = 32;

/**
 * Compares two versions of an MCP server: tools added, removed or changed (with a word diff of
 * each changed description), capabilities and environment variables gained or lost, and the
 * risks the new version adds. A risk is `silent`, and becomes a finding, when the version number
 * does not signal it: a new capability, a credential-like environment variable or new risky
 * description text (a description or Unicode rule firing more often on a tool's description)
 * needs a breaking bump (major, minor while the major is 0, or any bump while major and minor are
 * both 0, as `^` ranges read it); a new tool or parameter needs at
 * least a minor bump. Pre-releases, equal versions, downgrades and unparseable versions signal
 * nothing. Manifest text is untrusted: it is never run, and messages show it cleaned and cut short.
 */
export function diffVersions(before: VersionInput, after: VersionInput): VersionDiff {
  const from = before.manifest.ref.version;
  const to = after.manifest.ref.version;
  const bump = versionBump(from, to);
  const breaking = isBreaking(bump, from);
  const feature = breaking || bump === 'minor';
  const comparedTools = diffTools(before.manifest.tools, after.manifest.tools);
  const tools = comparedTools.map((c) => c.change);
  const compared = before.capabilities !== undefined && after.capabilities !== undefined;
  const capabilitiesAdded = compared ? added(before.capabilities ?? [], after.capabilities ?? []) : [];
  const capabilitiesRemoved = compared ? added(after.capabilities ?? [], before.capabilities ?? []) : [];
  const envVarsAdded = added(before.manifest.envVars, after.manifest.envVars);
  const envVarsRemoved = added(after.manifest.envVars, before.manifest.envVars);
  const risks: RiskIncrease[] = [
    ...capabilitiesAdded.map((c) => risk('capability', !breaking, `Uses a new capability: ${c}`, { excerpt: c })),
    ...envVarsAdded.filter(isCredentialName).map((v) => risk('credential', !breaking, `Reads a new credential-like environment variable: ${cleanLabel(v)}`, { excerpt: cleanLabel(v) })),
    ...comparedTools.flatMap((c) => toolRisks(c, breaking, feature)),
  ];
  const findings = risks.filter((r) => r.silent).map((r) => ({
    ruleId: DIFF_RULES[r.kind].id,
    severity: DIFF_RULES[r.kind].severity,
    message: `${r.message}, in ${cleanLabel(from)} → ${cleanLabel(to)} (${bump})`,
    evidence: r.evidence,
  }));
  return { from: refId(before.manifest.ref), to: refId(after.manifest.ref), bump, tools, capabilitiesAdded, capabilitiesRemoved, envVarsAdded, envVarsRemoved, risks, findings };
}

/** Classifies a version change. Build metadata (`+…`) is ignored; numbers compare before suffixes. */
export function versionBump(from: string, to: string): VersionBump {
  const a = parseVersion(from);
  const b = parseVersion(to);
  if (a === undefined || b === undefined) return 'unknown';
  const names = ['major', 'minor', 'patch'] as const;
  for (let i = 0; i < 3; i++) {
    const x = a.core[i] ?? 0;
    const y = b.core[i] ?? 0;
    if (x !== y) return y > x ? names[i] ?? 'patch' : 'downgrade';
  }
  return a.suffix === b.suffix ? 'none' : 'prerelease';
}

/**
 * Diffs two texts word by word (whitespace is not compared). A shared prefix and suffix are
 * trimmed in linear time; the changed middle is diffed by longest common subsequence when its
 * two sizes multiply to at most {@link MAX_WORD_DIFF_CELLS}, else shown as removed then added.
 */
export function diffWords(before: string, after: string): WordDiff {
  const a = before.match(/\S+/g) ?? [];
  const b = after.match(/\S+/g) ?? [];
  let start = 0;
  while (start < a.length && start < b.length && a[start] === b[start]) start++;
  let endA = a.length;
  let endB = b.length;
  while (endA > start && endB > start && a[endA - 1] === b[endB - 1]) {
    endA--;
    endB--;
  }
  const midA = a.slice(start, endA);
  const midB = b.slice(start, endB);
  const exact = midA.length * midB.length <= MAX_WORD_DIFF_CELLS;
  const middle: Op[] = exact ? lcs(midA, midB) : [...midA.map((w): Op => ['removed', w]), ...midB.map((w): Op => ['added', w])];
  const ops: Op[] = [...a.slice(0, start).map((w): Op => ['same', w]), ...middle, ...a.slice(endA).map((w): Op => ['same', w])];
  return { parts: mergeOps(ops), exact };
}

type Op = readonly [WordDiffPart['op'], string];

function lcs(a: readonly string[], b: readonly string[]): Op[] {
  const width = b.length + 1;
  const table = new Uint32Array((a.length + 1) * width);
  for (let i = a.length - 1; i >= 0; i--) {
    for (let j = b.length - 1; j >= 0; j--) {
      table[i * width + j] = a[i] === b[j] ? (table[(i + 1) * width + j + 1] ?? 0) + 1 : Math.max(table[(i + 1) * width + j] ?? 0, table[i * width + j + 1] ?? 0);
    }
  }
  const ops: Op[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    if (a[i] === b[j]) {
      ops.push(['same', a[i] ?? '']);
      i++;
      j++;
    } else if ((table[(i + 1) * width + j] ?? 0) >= (table[i * width + j + 1] ?? 0)) ops.push(['removed', a[i++] ?? '']);
    else ops.push(['added', b[j++] ?? '']);
  }
  for (; i < a.length; i++) ops.push(['removed', a[i] ?? '']);
  for (; j < b.length; j++) ops.push(['added', b[j] ?? '']);
  return ops;
}

function mergeOps(ops: readonly Op[]): WordDiffPart[] {
  const runs: { op: WordDiffPart['op']; words: string[] }[] = [];
  for (const [op, word] of ops) {
    const last = runs[runs.length - 1];
    if (last?.op === op) last.words.push(word);
    else runs.push({ op, words: [word] });
  }
  return runs.map((r) => ({ op: r.op, text: revealInvisible(r.words.join(' ')) }));
}

/** A tool change with the new description's first finding for each of its `newRules`. */
interface ComparedTool {
  readonly change: ToolChange;
  readonly hits: readonly Finding[];
}

function diffTools(before: readonly ToolDef[], after: readonly ToolDef[]): ComparedTool[] {
  const old = byName(before);
  const now = byName(after);
  const changes: ComparedTool[] = [];
  for (const name of new Set([...now.keys(), ...old.keys()])) {
    const a = old.get(name) ?? [];
    const b = now.get(name) ?? [];
    for (let i = 0; i < Math.max(a.length, b.length); i++) {
      const change = diffTool(name, a[i], b[i]);
      if (change !== undefined) changes.push(change);
    }
  }
  return changes;
}

function diffTool(name: string, before: ToolDef | undefined, after: ToolDef | undefined): ComparedTool | undefined {
  const oldText = before?.description ?? '';
  const newText = after?.description ?? '';
  const oldParams = params(before);
  const newParams = params(after);
  const schemaChanged = canonical(before?.inputSchema, 0) !== canonical(after?.inputSchema, 0);
  const change = before === undefined ? 'added' : after === undefined ? 'removed' : 'changed';
  if (change === 'changed' && oldText === newText && !schemaChanged) return undefined;
  const hits = after === undefined || oldText === newText ? [] : newRuleHits(oldText, newText);
  const tool: ToolChange = {
    name,
    change,
    ...(change === 'changed' && oldText !== newText ? { description: diffWords(oldText, newText) } : {}),
    newRules: hits.map((f) => f.ruleId),
    addedParams: added(oldParams, newParams),
    removedParams: added(newParams, oldParams),
    schemaChanged,
  };
  return { change: tool, hits };
}

function toolRisks({ change: tool, hits }: ComparedTool, breaking: boolean, feature: boolean): RiskIncrease[] {
  const path = `tools/${tool.name}`;
  const label = cleanLabel(tool.name);
  const risks: RiskIncrease[] = [];
  if (tool.change === 'added') risks.push(risk('surface', !feature, `Adds tool ${label}`, { path, excerpt: label }));
  else if (tool.addedParams.length > 0) {
    const names = cleanLabel(tool.addedParams.join(', '));
    risks.push(risk('surface', !feature, `Adds parameters to ${label}: ${names}`, { path, excerpt: names }));
  }
  for (const hit of hits) risks.push(risk('description', !breaking, `Description of ${label} newly matches ${hit.ruleId}`, { ...hit.evidence, path }));
  return risks;
}

function risk(kind: RiskKind, silent: boolean, message: string, evidence: FindingEvidence): RiskIncrease {
  return { kind, silent, message, evidence };
}

/**
 * For each rule that fires more often on `after` than on `before`, its first finding on `after`
 * (the most severe, for Unicode rules whose severity varies). Sibling-tool mentions are not
 * checked, so each description is scanned on its own in linear time.
 */
function newRuleHits(before: string, after: string): Finding[] {
  const counts = new Map<string, number>();
  for (const f of descriptionFindings(before)) counts.set(f.ruleId, (counts.get(f.ruleId) ?? 0) - 1);
  const firsts = new Map<string, Finding>();
  for (const f of descriptionFindings(after)) {
    counts.set(f.ruleId, (counts.get(f.ruleId) ?? 0) + 1);
    const first = firsts.get(f.ruleId);
    if (first === undefined || compareSeverity(f.severity, first.severity) > 0) firsts.set(f.ruleId, f);
  }
  return [...firsts.values()].filter((f) => (counts.get(f.ruleId) ?? 0) > 0);
}

function descriptionFindings(text: string): Finding[] {
  return [...scanDescription(text), ...unicodeFindings(text)];
}

function byName(tools: readonly ToolDef[]): Map<string, ToolDef[]> {
  const map = new Map<string, ToolDef[]>();
  for (const tool of tools) {
    const list = map.get(tool.name);
    if (list === undefined) map.set(tool.name, [tool]);
    else list.push(tool);
  }
  return map;
}

function params(tool: ToolDef | undefined): string[] {
  const properties = isRecord(tool?.inputSchema) ? tool.inputSchema['properties'] : undefined;
  return isRecord(properties) ? Object.keys(properties) : [];
}

/** A key-order independent form of plain data; nesting past {@link MAX_SCHEMA_DEPTH} is not compared. */
function canonical(value: unknown, depth: number): string {
  if (depth > MAX_SCHEMA_DEPTH) return '…';
  if (Array.isArray(value)) return `[${value.map((v: unknown) => canonical(v, depth + 1)).join(',')}]`;
  if (isRecord(value)) return `{${Object.keys(value).sort().map((k) => `${JSON.stringify(k)}:${canonical(value[k], depth + 1)}`).join(',')}}`;
  return typeof value === 'string' ? JSON.stringify(value) : String(value);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Items of `after` that are not in `before`, once each, in `after` order. */
function added<T>(before: readonly T[], after: readonly T[]): T[] {
  const old = new Set(before);
  return [...new Set(after)].filter((x) => !old.has(x));
}

function parseVersion(version: string): { core: number[]; suffix: string } | undefined {
  const match = VERSION.exec(version);
  if (match === null) return undefined;
  return { core: [match[1], match[2], match[3]].map((p) => Number(p ?? 0)), suffix: (match[4] ?? '').toLowerCase() };
}

/** Whether a `^` range on `from` would not take the new version: major, `0.y` minor, `0.0.z` patch. */
function isBreaking(bump: VersionBump, from: string): boolean {
  const [major, minor] = parseVersion(from)?.core ?? [];
  return bump === 'major' || (bump === 'minor' && major === 0) || (bump === 'patch' && major === 0 && minor === 0);
}

/** Whether an environment variable name looks like it holds a credential, by whole name segments. */
export function isCredentialName(name: string): boolean {
  const upper = name.toUpperCase();
  return CREDENTIAL_NAMES.has(upper) || upper.split(/[^A-Z0-9]+/).some((part) => CREDENTIAL_SEGMENTS.has(part));
}
