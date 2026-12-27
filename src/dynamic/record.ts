import { posix } from 'node:path';
import { ECOSYSTEMS } from '../model.ts';
import type { Ecosystem, Finding, PackageRef, Severity, ToolDef } from '../model.ts';
import type { DynamicStatus } from '../grade/grade.ts';
import { revealInvisible } from '../unicode/detect.ts';

/** The record format this module reads. */
export const DYNAMIC_RECORD_FORMAT = 'tooltrust-dynamic-v1';

/** An outbound connection the sandbox saw (egress is denied, so every one is an attempt). */
export interface ConnectionAttempt {
  readonly protocol: 'tcp' | 'udp';
  readonly host: string;
  readonly port: number;
}

/** A process exit the sandbox saw other than a clean stop. */
export interface Crash {
  readonly exitCode: number | null;
  readonly signal: string | null;
  readonly message: string;
}

/**
 * What one sandboxed run of a server version recorded. Written by the sandbox (a later task),
 * read back from storage, so it is validated by {@link parseRunRecord} before use.
 */
export interface DynamicRunRecord {
  readonly format: typeof DYNAMIC_RECORD_FORMAT;
  readonly package: PackageRef;
  readonly startedAt: string;
  readonly finishedAt: string;
  /** The sandbox finished recording; only then do dynamic checks count as run. */
  readonly complete: boolean;
  readonly timedOut: boolean;
  /** Absolute folder the package was unpacked into. */
  readonly packageDir: string;
  /** Absolute temporary folders the server may write to. */
  readonly tempDirs: readonly string[];
  /** Tools from `tools/list`. */
  readonly tools: readonly Pick<ToolDef, 'name' | 'description'>[];
  readonly connections: readonly ConnectionAttempt[];
  /** Absolute paths written, created, moved or deleted. */
  readonly fileWrites: readonly string[];
  readonly crashes: readonly Crash[];
}

/** Caps for one record; a record over any cap is refused, never cut down. */
export interface DynamicRecordLimits {
  readonly maxJsonBytes: number;
  readonly maxTools: number;
  readonly maxConnections: number;
  readonly maxFileWrites: number;
  readonly maxCrashes: number;
  readonly maxTempDirs: number;
  /** Characters in any string, such as a path or a tool description. */
  readonly maxString: number;
}

/** Defaults for {@link DynamicRecordLimits}. */
export const DEFAULT_DYNAMIC_RECORD_LIMITS: DynamicRecordLimits = Object.freeze({
  maxJsonBytes: 2 * 1024 * 1024,
  maxTools: 500,
  maxConnections: 2000,
  maxFileWrites: 2000,
  maxCrashes: 100,
  maxTempDirs: 8,
  maxString: 16_384,
});

/** Why a record was refused. `path` names the field, such as `connections[3].port`. */
export interface DynamicRecordError {
  readonly code: 'too-large' | 'invalid-json' | 'invalid-record';
  readonly path?: string;
  /** Written by ToolTrust; never quotes the record. */
  readonly message: string;
}

/** What {@link parseRunRecord} returns. */
export type DynamicRecordResult = { readonly ok: true; readonly value: DynamicRunRecord } | { readonly ok: false; readonly error: DynamicRecordError };

class Invalid extends Error {
  readonly path: string;
  /** Over a cap (a list or a string), so the error code is `too-large`. */
  readonly tooLarge: boolean;
  constructor(path: string, message: string, tooLarge = false) {
    super(message);
    this.path = path;
    this.tooLarge = tooLarge;
  }
}

/** Parses a stored record from JSON text; size checked first, a cut-off file is `invalid-json`. */
export function parseRunRecordJson(text: string, limits: Partial<DynamicRecordLimits> = {}): DynamicRecordResult {
  const max = limits.maxJsonBytes ?? DEFAULT_DYNAMIC_RECORD_LIMITS.maxJsonBytes;
  if (Buffer.byteLength(text, 'utf8') > max) return { ok: false, error: { code: 'too-large', message: `record is over ${max} bytes` } };
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { ok: false, error: { code: 'invalid-json', message: 'record is not valid JSON (it may be truncated)' } };
  }
  return parseRunRecord(value, limits);
}

/** Validates an untrusted record and returns a fresh copy with only the known fields. */
export function parseRunRecord(value: unknown, limits: Partial<DynamicRecordLimits> = {}): DynamicRecordResult {
  const l: DynamicRecordLimits = { ...DEFAULT_DYNAMIC_RECORD_LIMITS, ...limits };
  try {
    return { ok: true, value: readRecord(value, l) };
  } catch (e) {
    if (!(e instanceof Invalid)) throw e;
    return { ok: false, error: { code: e.tooLarge ? 'too-large' : 'invalid-record', path: e.path, message: `${e.path}: ${e.message}` } };
  }
}

function readRecord(value: unknown, l: DynamicRecordLimits): DynamicRunRecord {
  const r = obj(value, 'record');
  if (r['format'] !== DYNAMIC_RECORD_FORMAT) throw new Invalid('format', `must be ${DYNAMIC_RECORD_FORMAT}`);
  const p = obj(r['package'], 'package');
  const ecosystem = str(p['ecosystem'], 'package.ecosystem', 32);
  if (!(ECOSYSTEMS as readonly string[]).includes(ecosystem)) throw new Invalid('package.ecosystem', 'is not a known ecosystem');
  const pkg: PackageRef = { ecosystem: ecosystem as Ecosystem, name: nonEmpty(p['name'], 'package.name', 256), version: nonEmpty(p['version'], 'package.version', 256) };
  return {
    format: DYNAMIC_RECORD_FORMAT,
    package: pkg,
    startedAt: time(r['startedAt'], 'startedAt'),
    finishedAt: time(r['finishedAt'], 'finishedAt'),
    complete: bool(r['complete'], 'complete'),
    timedOut: bool(r['timedOut'], 'timedOut'),
    packageDir: folder(r['packageDir'], 'packageDir', l.maxString),
    tempDirs: list(r['tempDirs'], 'tempDirs', l.maxTempDirs, (v, at) => folder(v, at, l.maxString)),
    tools: list(r['tools'], 'tools', l.maxTools, (v, at) => {
      const t = obj(v, at);
      return { name: nonEmpty(t['name'], `${at}.name`, 256), description: str(t['description'], `${at}.description`, l.maxString) };
    }),
    connections: list(r['connections'], 'connections', l.maxConnections, (v, at) => {
      const c = obj(v, at);
      const protocol = c['protocol'];
      if (protocol !== 'tcp' && protocol !== 'udp') throw new Invalid(`${at}.protocol`, 'must be tcp or udp');
      const host = nonEmpty(c['host'], `${at}.host`, 255);
      if (!/^[A-Za-z0-9._:%[\]-]+$/.test(host)) throw new Invalid(`${at}.host`, 'is not a host name or address');
      const port = c['port'];
      if (typeof port !== 'number' || !Number.isInteger(port) || port < 0 || port > 65535) throw new Invalid(`${at}.port`, 'must be an integer from 0 to 65535');
      return { protocol, host, port };
    }),
    fileWrites: list(r['fileWrites'], 'fileWrites', l.maxFileWrites, (v, at) => absPath(v, at, l.maxString)),
    crashes: list(r['crashes'], 'crashes', l.maxCrashes, (v, at) => {
      const c = obj(v, at);
      const exitCode = c['exitCode'] === null ? null : int(c['exitCode'], `${at}.exitCode`);
      const signal = c['signal'] === null ? null : nonEmpty(c['signal'], `${at}.signal`, 32);
      return { exitCode, signal, message: str(c['message'], `${at}.message`, l.maxString) };
    }),
  };
}

function obj(v: unknown, at: string): Record<string, unknown> {
  if (typeof v !== 'object' || v === null || Array.isArray(v)) throw new Invalid(at, 'must be an object');
  return v as Record<string, unknown>;
}
function str(v: unknown, at: string, max: number): string {
  if (typeof v !== 'string') throw new Invalid(at, 'must be a string');
  if (v.length > max) throw new Invalid(at, `is longer than ${max} characters`, true);
  return v;
}
function nonEmpty(v: unknown, at: string, max: number): string {
  const s = str(v, at, max);
  if (s === '') throw new Invalid(at, 'must not be empty');
  return s;
}
function bool(v: unknown, at: string): boolean {
  if (typeof v !== 'boolean') throw new Invalid(at, 'must be true or false');
  return v;
}
function int(v: unknown, at: string): number {
  if (typeof v !== 'number' || !Number.isSafeInteger(v)) throw new Invalid(at, 'must be an integer or null');
  return v;
}
function time(v: unknown, at: string): string {
  const s = nonEmpty(v, at, 64);
  if (!/^\d{4}-\d{2}-\d{2}T/.test(s) || !Number.isFinite(Date.parse(s))) throw new Invalid(at, 'must be an ISO 8601 time');
  return s;
}
function absPath(v: unknown, at: string, max: number): string {
  const s = nonEmpty(v, at, max);
  if (!s.startsWith('/') || s.includes('\u0000')) throw new Invalid(at, 'must be an absolute POSIX path');
  return s;
}
/** A folder the server may write under; the root would allow every write, so it is refused. */
function folder(v: unknown, at: string, max: number): string {
  const s = absPath(v, at, max);
  if (posix.normalize(s).replace(/\/+$/, '') === '') throw new Invalid(at, 'must not be the root folder');
  return s;
}
function list<T>(v: unknown, at: string, max: number, item: (v: unknown, at: string) => T): T[] {
  if (!Array.isArray(v)) throw new Invalid(at, 'must be an array');
  if (v.length > max) throw new Invalid(at, `more than ${max} entries`, true);
  const out: T[] = [];
  for (let i = 0; i < v.length; i++) out.push(item(v[i], `${at}[${i}]`));
  return out;
}

/** The dynamic rules, with their severities. OWASP ids are in `src/rules/owasp.ts`. */
export const DYNAMIC_RULES = {
  'egress-attempt': { id: 'dynamic.egress-attempt', severity: 'high', rationale: 'The server tried to reach the network during a run with egress denied; it may phone home or send data out.' },
  'write-outside': { id: 'dynamic.write-outside', severity: 'high', rationale: 'The server wrote outside its package and temporary folders, reaching past its scope.' },
  'tool-mismatch': { id: 'dynamic.tool-mismatch', severity: 'medium', rationale: 'A tool listed at run time is not in the published manifest, or its description differs, so users reviewed different text.' },
} as const satisfies Record<string, { id: string; severity: Severity; rationale: string }>;

/** Options for {@link dynamicFindings}. */
export interface DynamicFindingOptions {
  /** Tools from the published manifest; without them the tool-mismatch rule does not run. */
  readonly manifestTools?: readonly Pick<ToolDef, 'name' | 'description'>[];
}

const LOOPBACK = /^(localhost|127(\.\d{1,3}){3}|\[?::1\]?|0\.0\.0\.0)$/i;
const HARMLESS_WRITES = new Set(['/dev/null', '/dev/stdout', '/dev/stderr', '/dev/tty']);

/**
 * Turns a validated record into findings: one per distinct non-loopback host and port tried,
 * per path written outside the package and temporary folders (after resolving `..`), and per
 * listed tool that is new or whose description differs from the manifest. Findings are made
 * from incomplete records too; only {@link dynamicStatus} depends on completeness.
 */
export function dynamicFindings(record: DynamicRunRecord, options: DynamicFindingOptions = {}): Finding[] {
  const findings: Finding[] = [];
  const seen = new Set<string>();
  for (const c of record.connections) {
    if (LOOPBACK.test(c.host)) continue;
    const target = `${c.protocol} ${c.host.toLowerCase()}:${c.port}`;
    if (seen.has(target)) continue;
    seen.add(target);
    findings.push(finding('egress-attempt', `Tried to connect to ${c.host.toLowerCase()} port ${c.port} (${c.protocol})`, { excerpt: excerpt(target) }));
  }
  const allowed = [record.packageDir, ...record.tempDirs].map((d) => posix.normalize(d).replace(/\/+$/, ''));
  const written = new Set<string>();
  for (const raw of record.fileWrites) {
    const path = posix.normalize(raw);
    if (HARMLESS_WRITES.has(path) || written.has(path)) continue;
    if (allowed.some((dir) => path === dir || path.startsWith(`${dir}/`))) continue;
    written.add(path);
    findings.push(finding('write-outside', 'Wrote outside the package and temporary folders', { path: excerpt(path), excerpt: excerpt(raw) }));
  }
  if (options.manifestTools !== undefined) {
    const published = new Map(options.manifestTools.map((t) => [t.name, t.description]));
    // Each distinct name and description is checked: which of two same-named tools a client keeps
    // is up to the client, so a second copy with other text must not hide behind the first.
    const listed = new Set<string>();
    for (const tool of record.tools) {
      const key = `${tool.name}\u0000${tool.description}`;
      if (listed.has(key)) continue;
      listed.add(key);
      const description = published.get(tool.name);
      if (description === undefined) findings.push(finding('tool-mismatch', 'Lists a tool that is not in the published manifest', { excerpt: excerpt(tool.name) }));
      else if (description !== tool.description) findings.push(finding('tool-mismatch', 'A tool description differs from the published manifest', { excerpt: excerpt(`${tool.name}: ${tool.description}`) }));
    }
  }
  return findings;
}

/** `run` only for a complete record; no record or an incomplete one is `not-yet-run`. */
export function dynamicStatus(record: DynamicRunRecord | undefined): DynamicStatus {
  return record?.complete === true ? 'run' : 'not-yet-run';
}

function finding(kind: keyof typeof DYNAMIC_RULES, message: string, evidence: Finding['evidence']): Finding {
  const rule = DYNAMIC_RULES[kind];
  return { ruleId: rule.id, severity: rule.severity, message, evidence };
}

const MAX_EXCERPT = 200;

/**
 * Untrusted record text made safe to show: invisible, tag and bidi characters spelled out as
 * `<U+XXXX>`, control and line-break characters as spaces, cut to 200 code points.
 */
function excerpt(text: string): string {
  const shown = [...revealInvisible(text).replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029]/g, ' ')];
  return shown.length > MAX_EXCERPT ? `${shown.slice(0, MAX_EXCERPT).join('')}…` : shown.join('');
}
