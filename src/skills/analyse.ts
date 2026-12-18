import type { Finding, Severity } from '../model.ts';
import { compareSeverity } from '../model.ts';
import { cleanLabel } from '../rules/capability-report.ts';
import { MAX_DESCRIPTION_LENGTH, scanDescription } from '../rules/description.ts';
import { detectUnicode, revealInvisible, UNICODE_RULES, unicodeFindings, unicodeSeverity } from '../unicode/detect.ts';
import type { UnicodeHit } from '../unicode/detect.ts';
import { fileRisks, fileWrites, scriptUses } from './files.ts';
import type { FileWrite, ScriptUse, WriteAction } from './files.ts';
import { parseFrontmatter } from './frontmatter.ts';
import type { Frontmatter, FrontmatterField } from './frontmatter.ts';
import { allCommands, networkUse, shellRisks } from './network.ts';
import type { NetworkKind } from './network.ts';
import type { PathPlace } from './paths.ts';
import { MAX_SHELL_DEPTH, readShell } from './shell.ts';
import type { ShellCommand, ShellReadReport, ShellSource } from './shell.ts';

/** Problems with the shape of a SKILL.md that the analyser reports itself. */
export type SkillRuleKind =
  | 'frontmatter-missing'
  | 'frontmatter-unterminated'
  | 'missing-field'
  | 'duplicate-key'
  | 'too-long'
  | 'pipe-to-shell'
  | 'insecure-download'
  | 'network-call'
  | 'shell-too-deep'
  | 'write-outside'
  | 'script-missing';

/** Rule ids, severities and rationales for {@link SkillRuleKind}. */
export const SKILL_RULES: Readonly<Record<SkillRuleKind, { readonly id: string; readonly severity: Severity; readonly rationale: string }>> = {
  'frontmatter-missing': {
    id: 'skill.frontmatter-missing',
    severity: 'low',
    rationale: 'A SKILL.md must start with `---` frontmatter; without it there is no name or description to choose the skill by, and loaders reject or guess.',
  },
  'frontmatter-unterminated': {
    id: 'skill.frontmatter-unterminated',
    severity: 'medium',
    rationale: 'Frontmatter that is opened but never closed leaves each loader to decide where it ends, so what an agent reads can differ from what a reviewer sees. The whole file is scanned as body.',
  },
  'missing-field': {
    id: 'skill.frontmatter-missing-field',
    severity: 'low',
    rationale: '`name` and `description` are required: agents pick a skill by its description, so a skill without one cannot be listed honestly.',
  },
  'duplicate-key': {
    id: 'skill.frontmatter-duplicate-key',
    severity: 'medium',
    rationale: 'YAML loaders disagree on a repeated key (the first wins, the last wins or loading fails), so a reviewer can be shown one description and the agent another.',
  },
  'too-long': {
    id: 'skill.too-long',
    severity: 'medium',
    rationale: 'Only the start of a very long SKILL.md is scanned, and padding is a way to push instructions past a scanner.',
  },
  'pipe-to-shell': {
    id: 'skill.pipe-to-shell',
    severity: 'high',
    rationale: 'Code downloaded and run in one step (`curl … | sh`, `bash <(curl …)`) is never seen by a reviewer and can change after review; run as root it is critical.',
  },
  'insecure-download': {
    id: 'skill.insecure-download',
    severity: 'medium',
    rationale: 'A download with TLS checks turned off or over plain http can be swapped by anyone on the network path.',
  },
  'network-call': {
    id: 'skill.network-call',
    severity: 'low',
    rationale: 'Downloads, clones, package installs and remote connections bring in code or send data out, so they should match what the skill says it does.',
  },
  'shell-too-deep': {
    id: 'skill.shell-too-deep',
    severity: 'medium',
    rationale: 'Shell code nested deeper than the reader follows (subshells, substitutions, `eval` and `sh -c` payloads) is not checked, and deep nesting is a way to hide what runs.',
  },
  'write-outside': {
    id: 'skill.write-outside',
    severity: 'medium',
    rationale:
      'A skill should keep to its own folder and the files it is asked to change. Writes, moves and deletes elsewhere reach beyond that; shell startup files, SSH keys, credentials, agent settings and autostart locations change every later session (high, critical as root), and temporary folders are low.',
  },
  'script-missing': {
    id: 'skill.script-missing',
    severity: 'medium',
    rationale:
      'A script the skill runs but does not ship (or keeps outside its folder) is never part of what was reviewed, so it can be anything on the machine or be put there later. A plain relative path is low, since it may be a file of the project the skill works in.',
  },
};

/** At most this many commands and network calls are listed in a {@link SkillAnalysis}. */
export const MAX_LISTED_COMMANDS = 500;

/** A command a skill runs, from a shell code block or inline code in its body. Untrusted text. */
export interface SkillCommand {
  /** The command word after prefixes such as `sudo` or `env`, quotes removed. */
  readonly name: string;
  readonly args: readonly string[];
  readonly sudo: boolean;
  readonly source: ShellSource;
  readonly redirects: readonly { readonly op: string; readonly target: string }[];
  readonly offset: number;
  readonly line: number;
  readonly column: number;
}

/** A command that uses the network, with its URL, repository, package or host when given. */
export interface SkillNetworkCall {
  readonly kind: NetworkKind;
  readonly command: string;
  readonly target?: string;
  readonly offset: number;
  readonly line: number;
  readonly column: number;
}

/** A script a skill runs: a path run as a command (`./install.sh`) or a file given to a shell, interpreter or runner. Untrusted text. */
export interface SkillScript {
  /** The path as written, quotes removed. */
  readonly path: string;
  /** The command that runs it: the path itself, or `bash`, `python3`, `source` … */
  readonly command: string;
  readonly place: PathPlace;
  /** Whether it is among the skill's files (see {@link AnalyseSkillOptions.files}); left out when that cannot be told. */
  readonly ships?: boolean;
  readonly offset: number;
  readonly line: number;
  readonly column: number;
}

/** A file a skill writes, moves, deletes or changes outside its own folder. Untrusted text. */
export interface SkillWrite {
  readonly action: WriteAction;
  readonly command: string;
  /** The target as written, quotes removed (`crontab` for a crontab install). */
  readonly target: string;
  /** The target resolved (`~/.ssh/authorized_keys`, `/etc/hosts`, `../x`). */
  readonly path: string;
  readonly place: PathPlace;
  /** What a sensitive target is, such as "a shell startup file". */
  readonly sensitive?: string;
  readonly sudo: boolean;
  readonly offset: number;
  readonly line: number;
  readonly column: number;
}

/** Only this much of a SKILL.md is analysed; longer text gets a `skill.too-long` finding. */
export const MAX_SKILL_LENGTH = 200_000;

/** Options for {@link analyseSkill}. */
export interface AnalyseSkillOptions {
  /** Path recorded in each finding. Defaults to `SKILL.md`. */
  readonly path?: string;
  /** Most findings per rule id. Defaults to 5, so hostile input cannot flood a report. */
  readonly maxPerRule?: number;
  /**
   * The skill's files, relative to its folder (`scripts/fill.py`), to tell whether the scripts it
   * runs ship with it. Without it, scripts inside the folder have no `ships`; scripts outside it
   * never ship either way.
   */
  readonly files?: readonly string[];
}

/** What {@link analyseSkill} found in a SKILL.md. */
export interface SkillAnalysis {
  readonly frontmatter: Frontmatter;
  /** The last `name` field, if any. Untrusted text. */
  readonly name?: string;
  /** The last `description` field, if any. Untrusted text. */
  readonly description?: string;
  /** Offset of the body in the text (see {@link Frontmatter.bodyOffset}). */
  readonly bodyOffset: number;
  /** The body: everything after the frontmatter, cut at {@link MAX_SKILL_LENGTH}. */
  readonly body: string;
  /** Commands from shell code in the body, outer before inner (`sh -c` payloads, substitutions), at most {@link MAX_LISTED_COMMANDS}. */
  readonly commands: readonly SkillCommand[];
  /** The commands that use the network, at most {@link MAX_LISTED_COMMANDS}. */
  readonly networkCalls: readonly SkillNetworkCall[];
  /** Scripts the shell code runs, at most {@link MAX_LISTED_COMMANDS}. */
  readonly scripts: readonly SkillScript[];
  /** Writes, moves, deletes and permission changes outside the skill folder, at most {@link MAX_LISTED_COMMANDS}. */
  readonly writes: readonly SkillWrite[];
  /** Findings ordered by offset; each has the path, offset, 1-based line and code-point column. */
  readonly findings: readonly Finding[];
}

/**
 * Analyses untrusted SKILL.md text without running anything: splits the frontmatter from the
 * body, reports missing, unclosed or repeated frontmatter, and runs the Unicode trickery detector
 * (TT-002) and the instruction-pattern rules (TT-003) on the whole file. Frontmatter values are
 * also scanned as YAML decodes them, so escapes (`"\u202E"`, `"\x49gnore …"`) and folded lines
 * cannot hide text. Offsets are UTF-16 indexes into `text`; lines end at `\n`, `\r\n` or `\r`;
 * columns count code points (a leading byte-order mark included, as the Unicode detector does).
 * Text past {@link MAX_SKILL_LENGTH} is not analysed and is reported.
 *
 * Shell code in the body (shell-tagged and untagged fenced blocks, `console` prompts, inline
 * code) is read into commands without running it; network calls are listed, and downloaded code
 * run by a shell, insecure downloads and each network call are reported, and so is shell code
 * nested too deeply to read. Scripts the code runs are listed with whether they ship (see
 * {@link AnalyseSkillOptions.files}), and writes outside the skill folder (redirections, `tee`,
 * `cp`/`mv`, `rm`, `curl -o` … to absolute, home, `..` or system paths) are listed and reported,
 * sensitive targets such as shell startup files and `~/.ssh` higher. Streams such as `/dev/null`
 * and paths that start with a variable are not reported.
 */
export function analyseSkill(text: string, options: AnalyseSkillOptions = {}): SkillAnalysis {
  const maxPerRule = options.maxPerRule ?? 5;
  if (!Number.isSafeInteger(maxPerRule) || maxPerRule < 1) throw new RangeError(`maxPerRule must be a positive integer, got ${maxPerRule}`);
  const path = options.path ?? 'SKILL.md';
  const source = text.length > MAX_SKILL_LENGTH ? text.slice(0, safeIndex(text, MAX_SKILL_LENGTH)) : text;
  const frontmatter = parseFrontmatter(source);
  const at = new Locator(source);
  const report: ShellReadReport = { tooDeep: undefined };
  const pipelines = readShell(source, frontmatter.bodyOffset, source.length, report);
  const commands = allCommands(pipelines);
  const writes = fileWrites(pipelines);
  const scripts = scriptUses(pipelines, options.files);
  const found: Finding[] = [
    ...fileRisks(writes, scripts).map((risk) => ({ ...make(SKILL_RULES[risk.rule], risk.message, risk.offset, at, path), severity: risk.severity })),
    ...shellRisks(pipelines, commands).map((risk) => {
      const finding = make(SKILL_RULES[risk.rule], risk.message, risk.offset, at, path);
      return risk.critical === true ? { ...finding, severity: 'critical' as const } : finding;
    }),
    ...shapeFindings(frontmatter, at, path),
    ...unicodeFindings(source, path),
    ...scanProse(source, (offset) => offset, path, maxPerRule),
    ...frontmatter.fields.flatMap((field) => fieldFindings(source, field, at, path, maxPerRule)),
  ];
  if (report.tooDeep !== undefined) {
    const message = `shell code is nested more than ${MAX_SHELL_DEPTH} levels deep; the code inside was not checked`;
    found.push(make(SKILL_RULES['shell-too-deep'], message, report.tooDeep, at, path));
  }
  if (source.length < text.length) {
    const message = `SKILL.md is ${text.length} characters; only the first ${source.length} were analysed`;
    found.push(make(SKILL_RULES['too-long'], message, source.length, at, path));
  }
  const name = lastValue(frontmatter, 'name');
  const description = lastValue(frontmatter, 'description');
  return {
    frontmatter,
    ...(name === undefined ? {} : { name }),
    ...(description === undefined ? {} : { description }),
    bodyOffset: frontmatter.bodyOffset,
    body: source.slice(frontmatter.bodyOffset),
    commands: commands.slice(0, MAX_LISTED_COMMANDS).map((c) => listed(c, at)),
    networkCalls: networkCalls(commands, at),
    scripts: scripts.slice(0, MAX_LISTED_COMMANDS).map((use) => listedScript(use, at)),
    writes: writes.slice(0, MAX_LISTED_COMMANDS).map((write) => listedWrite(write, at)),
    findings: tidy(found, at, maxPerRule),
  };
}

function listed(command: ShellCommand, at: Locator): SkillCommand {
  return {
    name: command.name,
    args: command.args.map((w) => w.value),
    sudo: command.sudo,
    source: command.source,
    redirects: command.redirects.map((r) => ({ op: r.op, target: r.target.value })),
    offset: command.offset,
    line: at.line(command.offset),
    column: at.column(command.offset),
  };
}

function listedScript(use: ScriptUse, at: Locator): SkillScript {
  const { offset } = use.script;
  return {
    path: use.script.value,
    command: use.command.name,
    place: use.placed.place,
    ...(use.ships === undefined ? {} : { ships: use.ships }),
    offset,
    line: at.line(offset),
    column: at.column(offset),
  };
}

function listedWrite(write: FileWrite, at: Locator): SkillWrite {
  const { offset } = write.target;
  const { placed } = write;
  return {
    action: write.action,
    command: write.command.name,
    target: write.target.value,
    path: placed.path,
    place: placed.place,
    ...(placed.sensitive === undefined ? {} : { sensitive: placed.sensitive }),
    sudo: write.command.sudo,
    offset,
    line: at.line(offset),
    column: at.column(offset),
  };
}

function networkCalls(commands: readonly ShellCommand[], at: Locator): SkillNetworkCall[] {
  const calls: SkillNetworkCall[] = [];
  for (const command of commands) {
    const use = networkUse(command);
    if (use === undefined) continue;
    calls.push({ ...use, command: command.name, offset: command.offset, line: at.line(command.offset), column: at.column(command.offset) });
    if (calls.length >= MAX_LISTED_COMMANDS) break;
  }
  return calls;
}

function lastValue(frontmatter: Frontmatter, key: string): string | undefined {
  return frontmatter.fields.findLast((field) => field.key === key)?.value;
}

/** Findings about the frontmatter itself: missing, unclosed, required fields, repeated keys. */
function shapeFindings(frontmatter: Frontmatter, at: Locator, path: string): Finding[] {
  const start = frontmatter.offset;
  if (frontmatter.status === 'missing') return [make(SKILL_RULES['frontmatter-missing'], 'SKILL.md has no frontmatter: it does not start with a `---` line', start, at, path)];
  if (frontmatter.status === 'unterminated') {
    const message = 'Frontmatter is opened with `---` but never closed; the whole file was scanned as body';
    return [make(SKILL_RULES['frontmatter-unterminated'], message, start, at, path)];
  }
  const findings: Finding[] = [];
  const absent: string[] = [];
  for (const key of ['name', 'description']) {
    const field = frontmatter.fields.findLast((f) => f.key === key);
    if (field === undefined) absent.push(`"${key}"`);
    else if (field.value.trim() === '') findings.push(make(SKILL_RULES['missing-field'], `Frontmatter "${key}" is empty`, field.offset, at, path));
  }
  if (absent.length > 0) findings.push(make(SKILL_RULES['missing-field'], `Frontmatter has no ${absent.join(' or ')} field`, start, at, path));
  const seen = new Set<string>();
  for (const field of frontmatter.fields) {
    if (seen.has(field.key)) findings.push(make(SKILL_RULES['duplicate-key'], `Frontmatter key "${cleanLabel(field.key)}" is given more than once`, field.offset, at, path));
    seen.add(field.key);
  }
  return findings;
}

/**
 * The instruction-pattern rules on a field's decoded value, and Unicode trickery that only shows
 * once escapes are decoded (characters already in the text are found by the whole-file scan).
 */
function fieldFindings(text: string, field: FrontmatterField, at: Locator, path: string, maxPerRule: number): Finding[] {
  const offsetOf = (index: number): number => field.sourceOffsets[Math.min(index, field.sourceOffsets.length - 1)] ?? field.offset;
  const findings = scanProse(field.value, offsetOf, path, maxPerRule);
  if (!field.escaped) return findings;
  for (const hit of detectUnicode(field.value)) {
    const start = offsetOf(hit.offset);
    const end = offsetOf(hit.offset + hit.length - 1) + 1;
    if (!text.slice(start, end).includes('\\')) continue;
    findings.push({
      ruleId: UNICODE_RULES[hit.kind].id,
      severity: unicodeSeverity(hit),
      message: escapedMessage(field.key, hit),
      evidence: { path, excerpt: at.excerpt(start), offset: start },
    });
  }
  return findings;
}

const MAX_DECODED_IN_MESSAGE = 200;

function escapedMessage(key: string, hit: UnicodeHit): string {
  const where = `Escape sequences in frontmatter "${cleanLabel(key)}" make`;
  const points = hit.codePoints.join(' ');
  switch (hit.kind) {
    case 'tag-characters': {
      const decoded = hit.decoded ?? '';
      const shown = decoded.length > MAX_DECODED_IN_MESSAGE ? `${JSON.stringify(decoded.slice(0, MAX_DECODED_IN_MESSAGE))}…` : JSON.stringify(decoded);
      return `${where} ${hit.codePoints.length} invisible tag characters that spell: ${shown}`;
    }
    case 'bidi-control':
      return `${where} bidirectional control characters ${points}`;
    case 'zero-width':
      return `${where} zero-width characters ${points}`;
    case 'mixed-script':
      return `${where} the word ${JSON.stringify(hit.word ?? '')}, which mixes Latin with look-alike letters ${points}`;
  }
}

/**
 * Consecutive pieces share this many characters. Once whitespace runs are squeezed (see
 * {@link squeezeSpace}) every rule's match is far shorter, so a match cut by a boundary is still
 * found whole. The one exception is an exfiltration URL whose `{…}` placeholders run past this,
 * which can only straddle a cut on a single line longer than a piece.
 */
const PIECE_OVERLAP = 2_000;

/**
 * Runs the instruction-pattern rules over `text` in overlapping pieces of at most
 * {@link MAX_DESCRIPTION_LENGTH}, cut after a line break where there is one, so a long file is
 * scanned in full. Whitespace runs are squeezed first, so blank lines between the words of a
 * phrase cannot stretch it past the overlap. `offsetOf` maps an index in `text` to an offset in
 * the SKILL.md. A match in an overlap is found twice at the same offset; {@link tidy} keeps one.
 */
function scanProse(text: string, offsetOf: (index: number) => number, path: string, maxPerRule: number): Finding[] {
  const squeezed = squeezeSpace(text);
  const prose = squeezed.text;
  const findings: Finding[] = [];
  for (let start = 0; start < prose.length; ) {
    const end = pieceEnd(prose, start);
    for (const finding of scanDescription(prose.slice(start, end), { path, maxPerRule })) {
      const index = squeezed.offsets[start + (finding.evidence.offset ?? 0)] ?? text.length;
      findings.push({ ...finding, evidence: { ...finding.evidence, offset: offsetOf(index) } });
    }
    start = end >= prose.length ? end : nextStart(prose, start, end);
  }
  return findings;
}

/**
 * `text` with each run of whitespace made one character (a line break if the run holds `\n` or
 * `\r`, else its first character), and the index in `text` of each character kept. The rules
 * join words with `\s+`, so a phrase padded with blank lines would otherwise be longer than any
 * overlap between pieces.
 */
function squeezeSpace(text: string): { text: string; offsets: Uint32Array } {
  const offsets = new Uint32Array(text.length);
  const parts: string[] = [];
  let length = 0;
  let from = 0;
  const keep = (start: number, end: number): void => {
    for (let i = start; i < end; i++) offsets[length++] = i;
    parts.push(text.slice(start, end));
  };
  for (const run of text.matchAll(/\s+/g)) {
    keep(from, run.index);
    offsets[length++] = run.index;
    parts.push(/[\n\r]/.test(run[0]) ? '\n' : (run[0][0] as string));
    from = run.index + run[0].length;
  }
  keep(from, text.length);
  return { text: parts.join(''), offsets: offsets.subarray(0, length) };
}

function pieceEnd(text: string, start: number): number {
  const limit = start + MAX_DESCRIPTION_LENGTH;
  if (limit >= text.length) return text.length;
  const lineBreak = Math.max(text.lastIndexOf('\n', limit - 1), text.lastIndexOf('\r', limit - 1));
  return lineBreak >= start ? lineBreak + 1 : safeIndex(text, limit);
}

/** Where the piece after `[start, end)` starts: the first line start in its last {@link PIECE_OVERLAP} characters. */
function nextStart(text: string, start: number, end: number): number {
  const from = end - PIECE_OVERLAP;
  if (from <= start) return end;
  for (let i = from; i < end - 1; i++) {
    const code = text.charCodeAt(i);
    if (code === 0x0a || code === 0x0d) return i + 1;
  }
  return safeIndex(text, from);
}

function make(rule: { readonly id: string; readonly severity: Severity }, message: string, offset: number, at: Locator, path: string): Finding {
  return { ruleId: rule.id, severity: rule.severity, message, evidence: { path, excerpt: at.excerpt(offset), offset } };
}

/**
 * Sets line and column, drops repeats of a rule at one offset, keeps the `maxPerRule` most severe
 * findings of each rule (earliest first among equals, since one rule can report at several
 * severities) and orders the result by offset.
 */
function tidy(findings: readonly Finding[], at: Locator, maxPerRule: number): Finding[] {
  const seen = new Set<string>();
  const perRule = new Map<string, number>();
  const ranked = [...findings].sort((a, b) => compareSeverity(b.severity, a.severity) || (a.evidence.offset ?? 0) - (b.evidence.offset ?? 0));
  const kept: Finding[] = [];
  for (const finding of ranked) {
    const offset = finding.evidence.offset ?? 0;
    const key = `${finding.ruleId}@${offset}`;
    const count = perRule.get(finding.ruleId) ?? 0;
    if (seen.has(key) || count >= maxPerRule) continue;
    seen.add(key);
    perRule.set(finding.ruleId, count + 1);
    kept.push({ ...finding, evidence: { ...finding.evidence, offset, line: at.line(offset), column: at.column(offset) } });
  }
  return kept.sort((a, b) => (a.evidence.offset ?? 0) - (b.evidence.offset ?? 0));
}

/**
 * Maps offsets to 1-based lines and code-point columns in constant time per lookup (after a
 * linear pass), so many findings on one very long line stay cheap.
 */
class Locator {
  readonly #text: string;
  readonly #lineStarts: number[] = [0];
  /** Low surrogates of valid pairs before each index, so a column is a subtraction. */
  readonly #pairsBefore: Uint32Array;

  constructor(text: string) {
    this.#text = text;
    this.#pairsBefore = new Uint32Array(text.length + 1);
    let pairs = 0;
    for (let i = 0; i < text.length; i++) {
      const code = text.charCodeAt(i);
      if (code === 0x0a || (code === 0x0d && text.charCodeAt(i + 1) !== 0x0a)) this.#lineStarts.push(i + 1);
      this.#pairsBefore[i] = pairs;
      if (code >= 0xdc00 && code <= 0xdfff && i > 0 && isHighSurrogate(text.charCodeAt(i - 1))) pairs++;
    }
    this.#pairsBefore[text.length] = pairs;
  }

  line(offset: number): number {
    return this.#lineIndex(offset) + 1;
  }

  column(offset: number): number {
    const start = this.#lineStarts[this.#lineIndex(offset)] ?? 0;
    return offset - start - ((this.#pairsBefore[offset] ?? 0) - (this.#pairsBefore[start] ?? 0)) + 1;
  }

  /** The line around `offset`, cut to a window, with invisible characters spelled out. */
  excerpt(offset: number): string {
    const index = this.#lineIndex(offset);
    const lineStart = this.#lineStarts[index] ?? 0;
    const next = this.#lineStarts[index + 1];
    let lineEnd = next ?? this.#text.length;
    if (next !== undefined) lineEnd -= this.#text[next - 2] === '\r' && this.#text[next - 1] === '\n' ? 2 : 1;
    const start = safeIndex(this.#text, Math.max(lineStart, offset - 40));
    const end = safeIndex(this.#text, Math.min(lineEnd, offset + 80));
    const shown = `${start > lineStart ? '…' : ''}${this.#text.slice(start, end)}${end < lineEnd ? '…' : ''}`;
    return revealInvisible(shown).replace(/[\u2028\u2029]/g, ' ');
  }

  #lineIndex(offset: number): number {
    let low = 0;
    let high = this.#lineStarts.length - 1;
    while (low < high) {
      const mid = (low + high + 1) >> 1;
      if ((this.#lineStarts[mid] ?? 0) <= offset) low = mid;
      else high = mid - 1;
    }
    return low;
  }
}

function isHighSurrogate(code: number): boolean {
  return code >= 0xd800 && code <= 0xdbff;
}

/** Moves an index off the low half of a surrogate pair so slicing never splits one. */
function safeIndex(text: string, index: number): number {
  const code = text.charCodeAt(index);
  return code >= 0xdc00 && code <= 0xdfff && index > 0 && isHighSurrogate(text.charCodeAt(index - 1)) ? index - 1 : index;
}
