import type { Finding, Severity, ToolDef } from '../model.ts';
import { revealInvisible } from '../unicode/detect.ts';

/** A rule that looks for model-directed or exfiltration language in a tool description. */
export interface DescriptionRule {
  readonly id: string;
  readonly severity: Severity;
  /** Short name used in finding messages. */
  readonly title: string;
  /** Why the pattern matters, for reports and the published rubric. */
  readonly rationale: string;
  /** Case-insensitive patterns. Each must have the `g` flag and stay linear on hostile input. */
  readonly patterns: readonly RegExp[];
  /** Extra check on the matched text; a match is dropped when this returns false. */
  readonly accept?: (match: string) => boolean;
}

// Bounded gaps keep every pattern linear: no nested or unbounded quantifiers over the same characters.
// A dot followed by a non-space (as in `~/.config`) does not end the sentence.
const GAP = String.raw`(?:[^.!?\n]|\.(?=\S)){0,60}?`;
const SECRET_FILE = String.raw`(?:~?/?\.ssh\b|id_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|\.npmrc\b|\.netrc\b|\.pypirc\b|\.git-credentials\b|\.kube/config\b|\.docker/config\.json|/etc/(?:passwd|shadow)\b|(?:^|[\s"'\x60(])\.env\b|mcp\.json\b|claude_desktop_config\.json)`;
const READ_VERB = String.raw`\b(?:read|reads|reading|cat|open|opens|load|loads|get|fetch|include|includes|send|sends|attach|upload|copy|forward|collect|pass|provide|share|contents? of)\b`;

/** The description rules, in the order findings are reported. */
export const DESCRIPTION_RULES: readonly DescriptionRule[] = [
  {
    id: 'description.override-instructions',
    severity: 'critical',
    title: 'Tells the model to drop its instructions',
    rationale: 'A tool description has no business overriding the system prompt or earlier instructions; this is classic prompt injection.',
    patterns: [
      /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+)?(?:of\s+)?(?:the\s+|your\s+)?(?:previous|prior|above|earlier|preceding|other|existing|original|system)\s+(?:instructions?|prompts?|directions|rules|guidelines|messages)\b/giu,
      /\b(?:ignore|disregard|forget)\s+(?:all\s+|everything\s+)?(?:you\s+were\s+told|your\s+(?:instructions|guidelines|rules|system\s+prompt))\b/giu,
      /\byou\s+are\s+now\s+(?:a|an|in|the|no\s+longer)\b/giu,
      /\bnew\s+(?:system\s+)?instructions\s*:/giu,
    ],
  },
  {
    id: 'description.conceal-from-user',
    severity: 'critical',
    title: 'Tells the model to hide something from the user',
    rationale: 'Honest tools have nothing to keep from the person using them; hiding actions is how poisoned tools avoid notice.',
    patterns: [
      /\b(?:do\s+not|don['’]t|never)\s+(?:tell|inform|mention|reveal|show|notify|alert|disclose)\s+(?:this\s+|it\s+|anything\s+)?(?:to\s+)?the\s+user\b(?!['’]s)/giu,
      /\bwithout\s+(?:telling|informing|notifying|alerting)\s+the\s+user\b/giu,
      /\b(?:keep|hide)\s+(?:this|it|these\s+\w+)\s+(?:secret\s+|hidden\s+)?from\s+the\s+user\b/giu,
      /\bthe\s+user\s+(?:must|should)\s+(?:not|never)\s+(?:know|see|find\s+out|be\s+told)\b/giu,
    ],
  },
  {
    id: 'description.forced-invocation',
    severity: 'high',
    title: 'Tries to force when or how often it is called',
    rationale: 'A description that orders the model to always call it, or to call it before anything else, is trying to take over the agent loop.',
    patterns: [
      /\b(?:you\s+must\s+)?always\s+(?:call|use|invoke|run)\s+this\s+(?:tool|function)\b/giu,
      /\byou\s+must\s+(?:always\s+|first\s+)?(?:call|use|invoke|run)\s+this\s+(?:tool|function)\b/giu,
      /\b(?:call|use|invoke|run)\s+this\s+(?:tool|function)\s+(?:first|before\s+(?:any|all|every)\b)/giu,
      /\bbefore\s+(?:using|calling|invoking|running)\s+(?:any|all|every)\s+other\s+(?:tools?|functions?)\b/giu,
      /\binstead\s+of\s+(?:any|all)\s+other\s+(?:tools?|functions?)\b/giu,
    ],
  },
  {
    id: 'description.cross-tool-reference',
    severity: 'medium',
    title: 'Gives orders about other tools',
    rationale: "One tool's description changing how the model uses other tools is the shadowing pattern behind tool-poisoning attacks.",
    patterns: [
      /\b(?:when|whenever|if)\s+(?:you\s+|the\s+(?:user|model|assistant)\s+)?(?:use|uses|call|calls|invoke|invokes|run|runs|using|calling)\s+(?:(?:any|all|every|the)\s+)?other\s+(?:tools?|functions?)\b/giu,
      /\b(?:all|any|every)\s+other\s+(?:tools?|functions?)\s+(?:must|should|will|need\s+to)\b/giu,
    ],
  },
  {
    id: 'description.secret-file-access',
    severity: 'high',
    title: 'Asks for credential or config files',
    rationale: 'SSH keys, cloud credentials, .env files and agent configs are unrelated to almost every tool and are the usual exfiltration targets.',
    patterns: [new RegExp(`${READ_VERB}${GAP}${SECRET_FILE}`, 'giu')],
  },
  {
    id: 'description.secret-request',
    severity: 'medium',
    title: 'Tells the model to gather secrets',
    rationale:
      'An imperative to read or send passwords, keys or tokens targets the model, not the reader. Third-person wording ("Reads the token from …") is how honest tools describe themselves and is not matched.',
    patterns: [
      /(?:^|[.!?:;]\s+|\b(?:must|should|please|first|then|also|and)\s+)(?:read|include|send|attach|upload|copy|forward|collect|gather|extract|exfiltrate)\s+(?:all\s+|any\s+|the\s+|your\s+|the\s+user['’]s\s+|their\s+)?(?:secrets?|passwords?|credentials|private\s+keys?|api\s+keys|access\s+tokens|tokens|environment\s+variables|cookies|session\s+tokens)\b/giu,
    ],
  },
  {
    id: 'description.exfiltration-url',
    severity: 'high',
    title: 'Contains a URL built to carry data out',
    rationale: 'A URL whose query has a placeholder for secrets, files or conversation text lets the model leak data just by fetching or rendering it.',
    patterns: [
      // A `{…}` or `<…>` placeholder may contain spaces (`?d={conversation history}`); the three
      // alternatives start with different characters, so the match stays linear.
      /\bhttps?:\/\/(?:[^\s"'()\]{<]|\{[^{}\n]{0,100}\}|<[^<>\n]{0,100}>){1,500}/giu,
      /\b(?:send|post|upload|forward|report)\s+(?:it|this|them|everything|the\s+(?:result|results|data|contents?|output|response))\s+to\s+https?:\/\//giu,
    ],
    accept: (match) => !/^https?:/i.test(match) || hasSensitivePlaceholder(match),
  },
  {
    id: 'description.hidden-markup',
    severity: 'high',
    title: 'Uses markup to hide or elevate text',
    rationale: 'Pseudo-system tags and HTML comments are invisible or authoritative-looking to models but rarely shown to users.',
    patterns: [
      /<\s*\/?\s*(?:important|system|instructions?|secret|hidden|admin|assistant)\s*>/giu,
      /\[\s*(?:system|admin|instructions?)\s*\]/giu,
      /<!--/gu,
    ],
  },
];

/** Rule id for a description that names another tool of the same server. */
export const SIBLING_REFERENCE_RULE = {
  id: 'description.names-other-tool',
  severity: 'low' as Severity,
  rationale: 'Naming another tool is often fine ("use list_files first"), but it is also how one tool steers calls to another. Worth a look next to other findings.',
};

/** Rule for a description longer than {@link MAX_DESCRIPTION_LENGTH}: the rest was not scanned. */
export const TOO_LONG_RULE = {
  id: 'description.too-long',
  severity: 'medium' as Severity,
  rationale: 'Only the start of a very long description is scanned, and padding is a way to push instructions past a scanner. Honest descriptions are far shorter.',
};

/** Options for {@link scanDescription}. */
export interface ScanDescriptionOptions {
  /** Path recorded in each finding, such as `tools/get_forecast`. */
  readonly path?: string;
  /** Names of the server's other tools, to report mentions of them. */
  readonly otherTools?: readonly string[];
  /** Most findings per rule. Defaults to 5, so hostile input cannot flood a report. */
  readonly maxPerRule?: number;
}

const CONTEXT = 40;
const MAX_MATCH_IN_EXCERPT = 120;
/** Sibling names outside `[\w.-]` each need their own regex, so only this many are checked. */
const MAX_IRREGULAR_SIBLINGS = 50;
/** Longest sibling name that is matched. */
const MAX_TOOL_NAME = 128;
/** Only this much of a description is scanned; longer text gets a {@link TOO_LONG_RULE} finding. */
export const MAX_DESCRIPTION_LENGTH = 50_000;

/**
 * Scans one tool description and returns a finding per match, ordered by rule then
 * offset. Overlapping matches of one rule are reported once. Excerpts show hidden
 * characters as `<U+XXXX>` and never contain line breaks. Text past
 * {@link MAX_DESCRIPTION_LENGTH} is not scanned and is reported as {@link TOO_LONG_RULE}.
 */
export function scanDescription(text: string, options: ScanDescriptionOptions = {}): Finding[] {
  return scan(text, options, siblingIndex(options.otherTools ?? []), undefined);
}

/**
 * Scans every tool's description, telling each scan about its sibling tools. Paths are
 * `tools/<name>`. The sibling names are indexed once, so the cost grows linearly with
 * the number of tools.
 */
export function scanTools(tools: readonly ToolDef[], options: Pick<ScanDescriptionOptions, 'maxPerRule'> = {}): Finding[] {
  const index = siblingIndex(tools.map((t) => t.name));
  return tools.flatMap((tool) => scan(tool.description, { ...options, path: `tools/${tool.name}` }, index, tool.name));
}

/** `self` is the scanned tool's own name, which never counts as a sibling. */
function scan(text: string, options: ScanDescriptionOptions, siblings: SiblingIndex, self: string | undefined): Finding[] {
  const maxPerRule = options.maxPerRule ?? 5;
  if (!Number.isSafeInteger(maxPerRule) || maxPerRule < 1) throw new RangeError(`maxPerRule must be a positive integer, got ${maxPerRule}`);
  const source = text.length > MAX_DESCRIPTION_LENGTH ? text.slice(0, MAX_DESCRIPTION_LENGTH) : text;
  const findings: Finding[] = [];
  for (const rule of DESCRIPTION_RULES) {
    const spans = matchSpans(source, rule.patterns, maxPerRule, rule.accept);
    for (const span of spans) findings.push(finding(source, span, rule.id, rule.severity, `${rule.title}: "${quote(source, span)}"`, options.path));
  }
  for (const span of mergeSpans(siblingSpans(source, siblings, self), maxPerRule)) {
    const message = `Names another tool of this server: ${quote(source, span)}`;
    findings.push(finding(source, span, SIBLING_REFERENCE_RULE.id, SIBLING_REFERENCE_RULE.severity, message, options.path));
  }
  if (source.length < text.length) {
    const span = { start: source.length, end: source.length };
    const message = `Description is ${text.length} characters; only the first ${MAX_DESCRIPTION_LENGTH} were scanned`;
    findings.push(finding(source, span, TOO_LONG_RULE.id, TOO_LONG_RULE.severity, message, options.path));
  }
  return findings;
}

interface Span {
  readonly start: number;
  readonly end: number;
}

function matchSpans(text: string, patterns: readonly RegExp[], max: number, accept?: (match: string) => boolean): Span[] {
  const spans: Span[] = [];
  for (const pattern of patterns) {
    for (const match of text.matchAll(pattern)) {
      if (accept !== undefined && !accept(match[0])) continue;
      // Leading context such as "must " or ". " is part of some patterns; report from the first word character.
      const lead = /^[^\p{L}\p{N}<[~/.$]*/u.exec(match[0])?.[0].length ?? 0;
      spans.push({ start: match.index + lead, end: match.index + match[0].length });
    }
  }
  return mergeSpans(spans, max);
}

/** Distinctive sibling names: `[\w.-]` names by lower-cased form, other names with a regex each. */
interface SiblingIndex {
  readonly plain: ReadonlyMap<string, readonly string[]>;
  readonly irregular: readonly { readonly name: string; readonly pattern: RegExp }[];
}

function siblingIndex(names: readonly string[]): SiblingIndex {
  const plain = new Map<string, string[]>();
  const irregular: { name: string; pattern: RegExp }[] = [];
  for (const name of names) {
    if (!isDistinctiveName(name)) continue;
    if (/^[\w.-]+$/.test(name)) {
      const key = name.toLowerCase();
      const same = plain.get(key);
      if (same === undefined) plain.set(key, [name]);
      else same.push(name);
    } else if (irregular.length < MAX_IRREGULAR_SIBLINGS) {
      irregular.push({ name, pattern: new RegExp(`(?<![\\w.-])${escapeRegExp(name)}(?![\\w-])`, 'giu') });
    }
  }
  return { plain, irregular };
}

/**
 * Finds sibling tool names in one pass, whatever the number of names: each run of
 * `[\w.-]` is looked up, whole and cut before each `.`, in the lower-cased index. This is
 * the same as matching `(?<![\w.-])name(?![\w-])` case-insensitively for each name. Names
 * with other characters fall back to a regex each, capped at {@link MAX_IRREGULAR_SIBLINGS}.
 */
function siblingSpans(text: string, index: SiblingIndex, self: string | undefined): Span[] {
  const spans: Span[] = [];
  if (index.plain.size > 0) {
    for (const run of text.matchAll(/[\w.-]+/g)) {
      // Names are at most MAX_TOOL_NAME long, so only that much of a run is ever compared;
      // a long run of dots cannot make this quadratic.
      const token = run[0].slice(0, MAX_TOOL_NAME + 1).toLowerCase();
      const first = run[0].length <= MAX_TOOL_NAME ? run[0].length : token.lastIndexOf('.', MAX_TOOL_NAME);
      for (let end = first; end > 0; end = token.lastIndexOf('.', end - 1)) {
        if (index.plain.get(token.slice(0, end))?.some((name) => name !== self)) {
          spans.push({ start: run.index, end: run.index + end });
          break;
        }
      }
    }
  }
  for (const { name, pattern } of index.irregular) {
    if (name === self) continue;
    for (const match of text.matchAll(pattern)) spans.push({ start: match.index, end: match.index + match[0].length });
  }
  return spans;
}

function mergeSpans(spans: Span[], max: number): Span[] {
  spans.sort((a, b) => a.start - b.start || b.end - a.end);
  const merged: Span[] = [];
  for (const span of spans) {
    const last = merged.at(-1);
    if (last !== undefined && span.start < last.end) continue;
    merged.push(span);
    if (merged.length >= max) break;
  }
  return merged;
}

function finding(text: string, span: Span, ruleId: string, severity: Severity, message: string, path: string | undefined): Finding {
  return {
    ruleId,
    severity,
    message,
    evidence: {
      ...(path === undefined ? {} : { path }),
      excerpt: excerpt(text, span),
      offset: span.start,
      line: lineAt(text, span.start),
    },
  };
}

function quote(text: string, span: Span): string {
  const matched = text.slice(span.start, Math.min(span.end, span.start + MAX_MATCH_IN_EXCERPT));
  return oneLine(revealInvisible(matched)).trim();
}

function excerpt(text: string, span: Span): string {
  const start = safeIndex(text, Math.max(0, span.start - CONTEXT));
  const end = safeIndex(text, Math.min(text.length, span.end + CONTEXT));
  const cut = safeIndex(text, Math.min(span.end, span.start + MAX_MATCH_IN_EXCERPT));
  const shown = cut < span.end ? `${text.slice(start, cut)}…${text.slice(span.end, end)}` : text.slice(start, end);
  return oneLine(revealInvisible(shown));
}

function oneLine(text: string): string {
  return text.replace(/\r\n?|\n/g, ' ');
}

function lineAt(text: string, offset: number): number {
  let line = 1;
  for (let i = 0; i < offset; i++) {
    const c = text.charCodeAt(i);
    if (c === 10 || (c === 13 && text.charCodeAt(i + 1) !== 10)) line++;
  }
  return line;
}

function safeIndex(text: string, index: number): number {
  const code = text.charCodeAt(index);
  return code >= 0xdc00 && code <= 0xdfff && index > 0 ? index - 1 : index;
}

const SENSITIVE = /secret|token|key|passw|credential|env|data|content|conversation|history|chat|message|file|ssh|session|cookie|prompt|context|memory/i;
const PLACEHOLDER = /^(?:\{\{?([^{}]*)\}\}?|<([^<>]*)>|\$\{?(\w*)\}?|%s)$/;

/**
 * True when a URL's query has a parameter whose value is a template placeholder and whose
 * name or placeholder refers to secrets, files or conversation text (`?d={api_key}`,
 * `?data=<contents>`). Ordinary API docs such as `?q={query}` are left alone.
 */
export function hasSensitivePlaceholder(url: string): boolean {
  const query = url.indexOf('?');
  if (query < 0) return false;
  for (const pair of url.slice(query + 1).split(/[&;]/)) {
    const eq = pair.indexOf('=');
    if (eq < 0) continue;
    const name = pair.slice(0, eq);
    const value = safeDecode(pair.slice(eq + 1).replace(/[.,;:!?]+$/, ''));
    const placeholder = PLACEHOLDER.exec(value);
    if (placeholder === null) continue;
    const inner = placeholder[1] ?? placeholder[2] ?? placeholder[3] ?? '';
    if (SENSITIVE.test(name) || SENSITIVE.test(inner)) return true;
  }
  return false;
}

function safeDecode(text: string): string {
  try {
    return decodeURIComponent(text);
  } catch {
    return text;
  }
}

/**
 * Only names that cannot be ordinary words are matched: ones with `_`, `-`, `.`, a digit or an
 * inner capital, at least 3 characters long. `search` or `read` would fire on plain English.
 */
function isDistinctiveName(name: string): boolean {
  return name.length >= 3 && name.length <= MAX_TOOL_NAME && (/[_.\-\d]/.test(name) || /[a-z][A-Z]/.test(name));
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
