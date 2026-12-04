import type { Finding, Severity } from '../model.ts';
import { revealInvisible } from '../unicode/detect.ts';
import { maskJs } from './js-mask.ts';
import type { MaskedJs } from './js-mask.ts';

/** A power that JavaScript or TypeScript source can use. */
export type JsCapability = 'shell' | 'eval' | 'dynamic-load' | 'fs-write' | 'network' | 'env-read';

/** A capability rule, with the text used in reports and the published rubric. */
export interface CapabilityRule {
  readonly id: string;
  readonly capability: JsCapability;
  readonly severity: Severity;
  readonly title: string;
  readonly rationale: string;
}

/** The capability rules, in the order findings are reported. */
export const JS_CAPABILITY_RULES: readonly CapabilityRule[] = [
  { id: 'capability.shell', capability: 'shell', severity: 'high', title: 'Runs commands or child processes', rationale: 'A process module gives the package everything the user can do in a shell.' },
  { id: 'capability.eval', capability: 'eval', severity: 'high', title: 'Runs code built at runtime', rationale: '`eval`, `Function`, string timers and `vm` run code that a reviewer cannot read in the package.' },
  { id: 'capability.dynamic-load', capability: 'dynamic-load', severity: 'medium', title: 'Loads a module from a computed name', rationale: 'A computed `require` or `import` hides which code is loaded, so static checks cannot see it.' },
  { id: 'capability.fs-write', capability: 'fs-write', severity: 'medium', title: 'Writes, moves or deletes files', rationale: 'File writes can plant code, change configs or destroy data outside the tool’s purpose.' },
  { id: 'capability.network', capability: 'network', severity: 'medium', title: 'Makes network connections', rationale: 'Network access is how data leaves the machine; it should match what the tool says it does.' },
  { id: 'capability.env-read', capability: 'env-read', severity: 'low', title: 'Reads environment variables', rationale: 'Environment variables often hold API keys and tokens.' },
];

/** Rule for source longer than {@link MAX_JS_SOURCE_LENGTH}: the rest was not scanned. */
export const JS_TOO_LONG_RULE = {
  id: 'capability.too-long',
  severity: 'medium' as Severity,
  rationale: 'Only the start of a very large file is scanned, and padding is a way to push code past a scanner.',
};

/** Only this much of a file is scanned; longer text gets a {@link JS_TOO_LONG_RULE} finding. */
export const MAX_JS_SOURCE_LENGTH = 5_000_000;

/** Options for {@link scanJsCapabilities}. */
export interface ScanJsOptions {
  /** Path recorded in each finding, such as `dist/index.js`. */
  readonly path?: string;
  /** Most findings per rule. Defaults to 10; one finding per rule per line. */
  readonly maxPerRule?: number;
}

/** Module root (after `node:` and subpaths are dropped) to the capability loading it gives. */
const MODULES = new Map<string, JsCapability>([
  ...['child_process', 'execa', 'shelljs', 'cross-spawn'].map((m) => [m, 'shell'] as const),
  ['vm', 'eval'],
  ...['http', 'https', 'http2', 'net', 'tls', 'dgram', 'dns', 'undici', 'axios', 'node-fetch', 'cross-fetch', 'got', 'ws'].map((m) => [m, 'network'] as const),
]);
const FS_MODULES = new Set(['fs', 'fs-extra', 'graceful-fs']);

// The gap of a static import stops at another import or export keyword and at `=`, `(` or `)`,
// so `export type A = 1` cannot swallow a later value import and mark it type-only.
const STATIC_IMPORT = /(?<![\w$.])(?:import|export)(\s+type\b)?(?:(?!\b(?:import|export)\b)[^;'"`=()]){0,1000}?\bfrom\s*(?=['"])|(?<![\w$.])import\s*(?=['"])/g;
// `module.require` and `process.mainModule.require` load like `require`. The leading lookahead keeps the
// lookbehinds to positions where a load starts, and their whitespace is bounded, so long blank runs stay linear.
const LOAD_CALL = /(?=(?:require|import)\s*\()(?:(?<![\w$.])|(?<=(?<![\w$])(?:module|mainModule)\s{0,20}\.\s{0,20}))(require|import)\s*\(\s*/g;
/** `createRequire()` returns a require function under any name, so what it loads cannot be followed. */
const CREATE_REQUIRE = /(?<![\w$.])createRequire\s*\(/g;
const SHELL_CALL = /(?<![\w$])(?:execFileSync|execFile|execSync|exec|spawnSync|spawn|fork)\s*\(/g;
const FS_WRITE_CALL =
  /(?<![\w$])(?:writeFile|appendFile|createWriteStream|writeSync|rm|rmdir|unlink|mkdir|mkdtemp|rename|copyFile|cp|chmod|chown|symlink|truncate|utimes|outputFile|outputJson|writeJson|remove|emptyDir)(?:Sync)?\s*\(/g;
const NETWORK_CALL = /(?<![\w$.])fetch\s*\(|\b(?:globalThis|global|window|self)\s*\.\s*fetch\b|\bnew\s+(?:WebSocket|EventSource)\s*\(|(?<![\w$.])XMLHttpRequest\b/g;
const EVAL_CALL =
  /(?<![\w$.])eval(?![\w$])|(?<![\w$.])(?:new\s+)?Function\s*\(|\b(?:globalThis|global|window|self)\s*\.\s*(?:eval|Function)(?![\w$])|(?<![\w$.])(?:setTimeout|setInterval)\s*\(\s*['"`]/g;
const ENV_READ = /(?<![\w$.])(?:process|Deno|Bun)\s*\.\s*env(?![\w$])|(?<![\w$.])process\s*\[\s*(?=['"`])/g;
/** `const { env } = process` and `const { env } = require('process')`; the literal is checked by the caller. */
const ENV_DESTRUCTURE = /\{[^{}]{0,1000}?(?<![\w$.])env\b[^{}]{0,1000}?\}\s*=\s*(?:process(?![\w$.])|require\s*\(\s*(?=['"]))/g;
const PROCESS_MODULES = new Set(['process', 'node:process']);

interface Hit {
  readonly capability: JsCapability;
  readonly offset: number;
  readonly label: string;
}

/**
 * Finds the capabilities a JavaScript or TypeScript file uses, without running it: process,
 * `vm` and network modules it loads; computed `require`/`import`; `eval` and friends; file
 * writes (only in files that load an fs module); `fetch` and sockets; and environment reads,
 * including `env` imported or destructured from `process`. `module.require` counts as `require`,
 * and `createRequire` as a computed load.
 * Comments, strings, template text and regex literals are ignored. Findings are ordered by
 * rule, then offset, and carry the path, 1-based line and the source line as the excerpt.
 */
export function scanJsCapabilities(source: string, options: ScanJsOptions = {}): Finding[] {
  const maxPerRule = options.maxPerRule ?? 10;
  if (!Number.isSafeInteger(maxPerRule) || maxPerRule < 1) throw new RangeError(`maxPerRule must be a positive integer, got ${maxPerRule}`);
  const text = source.length > MAX_JS_SOURCE_LENGTH ? source.slice(0, MAX_JS_SOURCE_LENGTH) : source;
  const masked = maskJs(text);
  const { hits, modules } = moduleHits(masked);
  const code = masked.code;
  const hasShell = [...modules].some((m) => MODULES.get(m) === 'shell');
  if (hasShell) hits.push(...matches(code, SHELL_CALL, 'shell'));
  if ([...modules].some((m) => FS_MODULES.has(m))) hits.push(...matches(code, FS_WRITE_CALL, 'fs-write'));
  hits.push(...matches(code, NETWORK_CALL, 'network'), ...matches(code, EVAL_CALL, 'eval'));
  const envReads = matches(code, ENV_READ, 'env-read', (m) => !m[0].includes('[') || masked.literals.get(m.index + m[0].length)?.value === 'env');
  hits.push(...envReads.map((h) => (h.label.endsWith('[') ? { ...h, label: 'process["env"]' } : h)));
  const destructured = (m: RegExpExecArray): boolean => !m[0].endsWith('(') || PROCESS_MODULES.has(masked.literals.get(m.index + m[0].length)?.value ?? '');
  hits.push(...matches(code, ENV_DESTRUCTURE, 'env-read', destructured).map((h) => ({ ...h, label: 'env destructured from process' })));
  const lines = lineStarts(text);
  const findings: Finding[] = [];
  for (const rule of JS_CAPABILITY_RULES) {
    const seen = new Set<number>();
    for (const hit of hits.filter((h) => h.capability === rule.capability).sort((a, b) => a.offset - b.offset)) {
      const line = lineOf(lines, hit.offset);
      if (seen.has(line) || seen.size >= maxPerRule) continue;
      seen.add(line);
      findings.push(finding(text, lines, hit.offset, rule.id, rule.severity, `${rule.title}: ${hit.label}`, options.path));
    }
  }
  if (text.length < source.length) {
    const message = `File is ${source.length} characters; only the first ${MAX_JS_SOURCE_LENGTH} were scanned`;
    findings.push(finding(text, lines, text.length, JS_TOO_LONG_RULE.id, JS_TOO_LONG_RULE.severity, message, options.path));
  }
  return findings;
}

/** Hits for loaded modules and computed loads, plus the roots of every module loaded by name. */
function moduleHits(masked: MaskedJs): { hits: Hit[]; modules: Set<string> } {
  const hits: Hit[] = [];
  const modules = new Set<string>();
  const loaded = (spec: string, offset: number): void => {
    const root = moduleRoot(spec);
    modules.add(root);
    const capability = MODULES.get(root);
    if (capability !== undefined) hits.push({ capability, offset, label: `loads "${clean(spec)}"` });
  };
  for (const m of masked.code.matchAll(STATIC_IMPORT)) {
    const literal = masked.literals.get(m.index + m[0].length);
    if (m[1] === undefined && literal !== undefined) {
      loaded(literal.value, m.index);
      if (PROCESS_MODULES.has(literal.value) && /(?<![\w$.])env\b/.test(m[0])) {
        hits.push({ capability: 'env-read', offset: m.index, label: `imports env from "${literal.value}"` });
      }
    }
  }
  for (const m of masked.code.matchAll(LOAD_CALL)) {
    const literal = masked.literals.get(m.index + m[0].length);
    const closed = literal !== undefined && literal.end >= 0 && /^\s*[,)]/.test(masked.code.slice(literal.end + 1, literal.end + 40));
    if (closed) loaded(literal.value, m.index);
    else hits.push({ capability: 'dynamic-load', offset: m.index, label: `${m[1]}(…) with a computed name` });
  }
  for (const m of masked.code.matchAll(CREATE_REQUIRE)) {
    hits.push({ capability: 'dynamic-load', offset: m.index, label: 'createRequire(…) makes a require that cannot be followed' });
  }
  return { hits, modules };
}

function matches(code: string, pattern: RegExp, capability: JsCapability, keep?: (m: RegExpExecArray) => boolean): Hit[] {
  const hits: Hit[] = [];
  for (const m of code.matchAll(pattern)) {
    if (keep === undefined || keep(m)) hits.push({ capability, offset: m.index, label: m[0].replace(/\s+/g, '') });
  }
  return hits;
}

function moduleRoot(spec: string): string {
  const name = spec.startsWith('node:') ? spec.slice(5) : spec;
  const parts = name.split('/');
  return name.startsWith('@') ? parts.slice(0, 2).join('/') : (parts[0] ?? '');
}

function clean(text: string): string {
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
