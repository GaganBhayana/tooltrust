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
      /\bhttps?:\/\/[^\s"'()\]]{1,500}/giu,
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
/** Only this much of a description is scanned; longer text is itself suspicious and reported elsewhere. */
export const MAX_DESCRIPTION_LENGTH = 50_000;

/**
 * Scans one tool description and returns a finding per match, ordered by rule then
 * offset. Overlapping matches of one rule are reported once. Excerpts show hidden
 * characters as `<U+XXXX>` and never contain line breaks.
 */
export function scanDescription(text: string, options: ScanDescriptionOptions = {}): Finding[] {
  const maxPerRule = options.maxPerRule ?? 5;
  if (!Number.isSafeInteger(maxPerRule) || maxPerRule < 1) throw new RangeError(`maxPerRule must be a positive integer, got ${maxPerRule}`);
  const source = text.length > MAX_DESCRIPTION_LENGTH ? text.slice(0, MAX_DESCRIPTION_LENGTH) : text;
  const findings: Finding[] = [];
  for (const rule of DESCRIPTION_RULES) {
    const spans = matchSpans(source, rule.patterns, maxPerRule, rule.accept);
    for (const span of spans) findings.push(finding(source, span, rule.id, rule.severity, `${rule.title}: "${quote(source, span)}"`, options.path));
  }
  const others = (options.otherTools ?? []).filter(isDistinctiveName);
  if (others.length > 0) {
    const patterns = others.map((name) => new RegExp(`(?<![\\w.-])${escapeRegExp(name)}(?![\\w-])`, 'giu'));
    for (const span of matchSpans(source, patterns, maxPerRule)) {
      const message = `Names another tool of this server: ${quote(source, span)}`;
      findings.push(finding(source, span, SIBLING_REFERENCE_RULE.id, SIBLING_REFERENCE_RULE.severity, message, options.path));
    }
  }
  return findings;
}

/** Scans every tool's description, telling each scan about its sibling tools. Paths are `tools/<name>`. */
export function scanTools(tools: readonly ToolDef[], options: Pick<ScanDescriptionOptions, 'maxPerRule'> = {}): Finding[] {
  return tools.flatMap((tool) =>
    scanDescription(tool.description, {
      ...options,
      path: `tools/${tool.name}`,
      otherTools: tools.filter((t) => t.name !== tool.name).map((t) => t.name),
    }),
  );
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
  return name.length >= 3 && name.length <= 128 && (/[_.\-\d]/.test(name) || /[a-z][A-Z]/.test(name));
}

function escapeRegExp(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}
