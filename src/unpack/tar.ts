import { gunzipSync } from 'node:zlib';
import { DEFAULT_UNPACK_LIMITS, RATIO_FLOOR_BYTES, checkLimits, displayPath, normaliseEntryPath } from './files.ts';
import type { FileMap, SkipReason, SkippedEntry, UnpackError, UnpackLimits, UnpackResult } from './files.ts';

/** Options for {@link unpackTarGz}. */
export interface TarUnpackOptions {
  /** Overrides for {@link DEFAULT_UNPACK_LIMITS}. */
  readonly limits?: Partial<UnpackLimits>;
  /**
   * Leading path segments to drop from every entry, as `tar --strip-components` and npm
   * (`strip: 1`) do, whatever the segments are. A file with nothing left after stripping is
   * skipped as `top-level`. Default 0.
   */
  readonly strip?: number;
}

const BLOCK = 512;
const utf8 = new TextDecoder('utf-8', { fatal: true });
const lossy = new TextDecoder('utf-8');
const encoder = new TextEncoder();
/** Entry types that pax and GNU long-name headers describe, as node-tar (npm's extractor) reads them. */
const FS_TYPES = new Set(['0', '\u0000', '1', '2', '3', '4', '5', '6', '7', 'D']);
const FILE_TYPES = new Set(['0', '\u0000', '7']);
const LINK_TYPES = new Set(['1', '2']);
/** Links, devices and FIFOs: tar readers disagree on whether a size on these is followed by data. */
const BODILESS_TYPES = new Set(['1', '2', '3', '4', '6']);
/** pax (`x`, Solaris `X`, global `g`) and GNU long-name (`L`, old `N`) and long-link (`K`) headers. */
const META_TYPES = new Set(['x', 'X', 'g', 'L', 'N', 'K']);
/** node-tar ignores pax and long-name bodies larger than this, so they fail the unpack here. */
const MAX_META_BYTES = 1024 * 1024;

/**
 * Gunzips an untrusted `.tar.gz` and reads its ustar, pax and GNU long-name entries into an
 * in-memory file map; nothing touches the disk. Regular files are kept. Directories are dropped
 * silently; symlinks, hard links, devices, FIFOs, other entry types, absolute paths, `..`
 * segments and bad names are skipped and reported. Any limit, a bad checksum, a truncated
 * archive or a header that tar readers frame differently (so npm or pip could see files this
 * does not) fails the whole unpack with a result, never a throw (bad options do throw).
 */
export function unpackTarGz(archive: Uint8Array, options: TarUnpackOptions = {}): UnpackResult {
  const limits: UnpackLimits = { ...DEFAULT_UNPACK_LIMITS, ...options.limits };
  checkLimits(limits);
  const strip = options.strip ?? 0;
  if (!Number.isSafeInteger(strip) || strip < 0) throw new RangeError(`strip must be a non-negative integer, got ${String(strip)}`);
  if (archive.length > limits.maxCompressedBytes) return fail('compressed-size', `archive is ${archive.length} bytes, over the ${limits.maxCompressedBytes}-byte limit`);
  if (archive.length < 2 || archive[0] !== 0x1f || archive[1] !== 0x8b) return fail('not-gzip', 'archive does not start with the gzip magic bytes');
  const ratioCap = Math.max(RATIO_FLOOR_BYTES, archive.length * limits.maxRatio);
  const cap = Math.min(limits.maxUnpackedBytes, ratioCap);
  let tar: Uint8Array;
  try {
    tar = gunzipSync(archive, { maxOutputLength: cap });
  } catch (e) {
    const code = (e as { code?: unknown }).code;
    if (code === 'ERR_BUFFER_TOO_LARGE') {
      return ratioCap < limits.maxUnpackedBytes
        ? fail('ratio', `archive expands more than ${limits.maxRatio} times its ${archive.length} bytes`)
        : fail('unpacked-size', `archive expands past the ${limits.maxUnpackedBytes}-byte limit`);
    }
    if (code === 'Z_BUF_ERROR') return fail('truncated', 'gzip stream ends early');
    return fail('corrupt', 'gzip stream is not valid');
  }
  return readTar(tar, limits, strip);
}

/** Unpacks an npm tarball: {@link unpackTarGz} with the top folder stripped, as npm installs it. */
export function unpackNpmTarball(archive: Uint8Array, options: Omit<TarUnpackOptions, 'strip'> = {}): UnpackResult {
  return unpackTarGz(archive, { ...options, strip: 1 });
}

type Failure = { readonly ok: false; readonly error: UnpackError };

/** pax records and a GNU long name waiting for the entry they describe. */
interface Pending {
  readonly pax?: Map<string, string>;
  readonly longName?: Uint8Array;
}

/** One header, checked: its type, body size and name bytes. */
interface Framed {
  readonly ok: true;
  readonly type: string;
  readonly size: number;
  readonly name: Uint8Array;
  readonly directory: boolean;
}

function readTar(tar: Uint8Array, limits: UnpackLimits, strip: number): UnpackResult {
  const files: FileMap = new Map();
  const skipped: SkippedEntry[] = [];
  let totalBytes = 0;
  let entries = 0;
  let pending: Pending = {};
  let offset = 0;
  for (;;) {
    if (offset + BLOCK > tar.length) return fail('truncated', 'archive ends before its end-of-archive block');
    const header = tar.subarray(offset, offset + BLOCK);
    if (isZero(header)) {
      // GNU tar and Python stop at one zero block; node-tar reads on until two. Refuse the difference.
      const next = tar.subarray(offset + BLOCK, offset + 2 * BLOCK);
      if (next.length === BLOCK && !isZero(next)) return fail('corrupt', `a single zero block at byte ${offset} is followed by more entries`);
      return { ok: true, value: { files, skipped, totalBytes } };
    }
    const framed = frameHeader(header, offset, pending);
    if (!framed.ok) return framed;
    const { type, size, name } = framed;
    const dataStart = offset + BLOCK;
    if (dataStart + size > tar.length) return fail('truncated', 'archive ends inside an entry');
    const data = tar.subarray(dataStart, dataStart + size);
    offset = dataStart + Math.ceil(size / BLOCK) * BLOCK;
    if (META_TYPES.has(type)) {
      const next = readMeta(type, data, pending, dataStart - BLOCK);
      if (!next.ok) return next;
      pending = next.pending;
      continue;
    }
    pending = {};
    if (framed.directory) continue;
    if (++entries > limits.maxFiles) return fail('file-count', `archive has more than ${limits.maxFiles} entries`);
    const shown = displayPath(lossy.decode(name));
    const decoded = decode(name);
    const where = typeSkip(type) ?? (decoded === undefined ? { ok: false as const, reason: 'bad-name' as const } : finalPath(decoded, strip));
    if (!where.ok) { skipped.push({ path: shown, reason: where.reason }); continue; }
    if (size > limits.maxFileBytes) return fail('file-size', `${shown} is ${size} bytes, over the ${limits.maxFileBytes}-byte limit`);
    const earlier = files.get(where.path);
    if (earlier !== undefined) {
      totalBytes -= earlier.length;
      skipped.push({ path: displayPath(where.path), reason: 'duplicate' });
    }
    totalBytes += size;
    if (totalBytes > limits.maxUnpackedBytes) return fail('unpacked-size', `files add up to more than ${limits.maxUnpackedBytes} bytes`);
    files.set(where.path, data);
  }
}

/**
 * Checks one header and works out its type, size and name. Fails wherever node-tar (npm), Python's
 * tarfile (pip) and GNU tar would read the archive differently, so no reader can see an entry hidden
 * from this one: node-tar skips only the header block of an entry it rejects and reads its data as
 * more headers, and the readers disagree on bodies of links and old-style directories.
 */
function frameHeader(header: Uint8Array, offset: number, pending: Pending): Framed | Failure {
  const at = `at byte ${offset}`;
  if (!checksumOk(header)) return fail('corrupt', `bad header checksum ${at}`);
  const type = String.fromCharCode(header[156] ?? 0);
  const fsType = FS_TYPES.has(type);
  let size = readNumber(header, 124, 12);
  const paxSize = META_TYPES.has(type) ? undefined : pending.pax?.get('size');
  if (paxSize !== undefined) {
    if (!fsType) return fail('corrupt', `pax size before an unsupported entry type ${at}`);
    size = /^\d{1,15}$/.test(paxSize) ? Number(paxSize) : undefined;
  }
  if (size === undefined) return fail('corrupt', `bad size field ${at}`);
  const hasLink = (header[157] ?? 0) !== 0;
  if (LINK_TYPES.has(type) && !hasLink) return fail('corrupt', `link without a target ${at}`);
  if (!LINK_TYPES.has(type) && hasLink && type !== 'x' && type !== 'g') return fail('corrupt', `link target on an entry that is not a link ${at}`);
  const name = fsType ? pendingName(header, pending) : ustarName(header);
  if (name === undefined) return fail('corrupt', `both a pax path and a GNU long name ${at}`);
  if (name.length === 0) return fail('corrupt', `entry without a name ${at}`);
  if (type === '5') size = 0; // node-tar and Python both read no body for a directory
  const directory = type === '5' || (FILE_TYPES.has(type) && name[name.length - 1] === 0x2f);
  if (size > 0 && (directory || BODILESS_TYPES.has(type))) return fail('corrupt', `a link, device or old-style directory with a body ${at}`);
  return { ok: true, type, size, name, directory };
}

/** Applies a pax, long-name or long-link header (at byte `offset`) to the pending state. */
function readMeta(type: string, data: Uint8Array, pending: Pending, offset: number): { ok: true; pending: Pending } | Failure {
  const at = `at byte ${offset}`;
  if (data.length > MAX_META_BYTES) return fail('corrupt', `extended header over ${MAX_META_BYTES} bytes ${at}`);
  if (type === 'K') return { ok: true, pending }; // long link target: links are skipped anyway
  if (type === 'L' || type === 'N') {
    if (pending.longName !== undefined) return fail('corrupt', `two GNU long names for one entry ${at}`);
    return { ok: true, pending: { ...pending, longName: cString(data) } };
  }
  const pax = parsePax(data);
  if (pax === undefined) return fail('corrupt', `bad pax header ${at}`);
  if (type === 'g') {
    // node-tar applies a global size to every later entry and Python a global path too.
    const key = ['path', 'linkpath', 'size'].find((k) => pax.has(k));
    return key === undefined ? { ok: true, pending } : fail('corrupt', `global pax header sets ${key} ${at}`);
  }
  if (pending.pax !== undefined) return fail('corrupt', `two pax headers for one entry ${at}`);
  return { ok: true, pending: { ...pending, pax } };
}

function fail(code: UnpackError['code'], message: string): Failure {
  return { ok: false, error: { code, message } };
}

function typeSkip(type: string): { ok: false; reason: SkipReason } | undefined {
  if (type === '2') return { ok: false, reason: 'symlink' };
  if (type === '1') return { ok: false, reason: 'hardlink' };
  if (type === '3' || type === '4' || type === '6') return { ok: false, reason: 'device' };
  return FILE_TYPES.has(type) ? undefined : { ok: false, reason: 'unsupported-type' };
}

/** The checked path of a file, with `strip` raw leading segments dropped as node-tar drops them. */
function finalPath(name: string, strip: number): { ok: true; path: string } | { ok: false; reason: SkipReason } {
  const whole = normaliseEntryPath(name);
  if (!whole.ok) return whole;
  let path = whole.path;
  if (strip > 0) {
    const parts = name.split('/');
    if (parts.length <= strip) return { ok: false, reason: 'top-level' };
    const rest = normaliseEntryPath(parts.slice(strip).join('/').replace(/^\/+/, ''));
    if (!rest.ok) return rest;
    path = rest.path;
  }
  return path === '' ? { ok: false, reason: 'bad-name' } : { ok: true, path };
}

function isZero(block: Uint8Array): boolean {
  return block.every((b) => b === 0);
}

/** The unsigned header sum, which is all node-tar accepts (a signed one would desynchronise it). */
function checksumOk(header: Uint8Array): boolean {
  const stored = readNumber(header, 148, 8);
  if (stored === undefined) return false;
  let sum = 0;
  for (let i = 0; i < BLOCK; i++) sum += i >= 148 && i < 156 ? 0x20 : (header[i] ?? 0);
  return stored === sum;
}

/** Reads an octal field, or a GNU base-256 one when the high bit is set. */
function readNumber(header: Uint8Array, start: number, length: number): number | undefined {
  const field = header.subarray(start, start + length);
  const first = field[0] ?? 0;
  if (first & 0x80) {
    if (first === 0xff) return undefined; // negative
    let value = first & 0x7f;
    for (let i = 1; i < field.length; i++) value = value * 256 + (field[i] ?? 0);
    return Number.isSafeInteger(value) ? value : undefined;
  }
  const text = String.fromCharCode(...field).replace(/[\u0000 ]+$/, '').replace(/^ +/, '');
  if (!/^[0-7]*$/.test(text)) return undefined;
  const value = text === '' ? 0 : parseInt(text, 8);
  return Number.isSafeInteger(value) ? value : undefined;
}

/** The name a pax path or GNU long name gives the entry, else its own; `undefined` when both are set. */
function pendingName(header: Uint8Array, pending: Pending): Uint8Array | undefined {
  const paxPath = pending.pax?.get('path');
  if (paxPath !== undefined && pending.longName !== undefined) return undefined;
  if (paxPath !== undefined) return encoder.encode(paxPath);
  return pending.longName ?? ustarName(header);
}

function ustarName(header: Uint8Array): Uint8Array {
  const name = cString(header.subarray(0, 100));
  // Only POSIX ustar ("ustar\0" and version "00") has a prefix field, as node-tar reads it;
  // GNU tar uses those bytes for other things.
  if (String.fromCharCode(...header.subarray(257, 265)) !== 'ustar\u000000') return name;
  const prefix = cString(header.subarray(345, 500));
  if (prefix.length === 0) return name;
  const joined = new Uint8Array(prefix.length + 1 + name.length);
  joined.set(prefix);
  joined[prefix.length] = 0x2f;
  joined.set(name, prefix.length + 1);
  return joined;
}

function cString(bytes: Uint8Array): Uint8Array {
  const end = bytes.indexOf(0);
  return end === -1 ? bytes : bytes.subarray(0, end);
}

function decode(bytes: Uint8Array): string | undefined {
  try {
    return utf8.decode(bytes);
  } catch {
    return undefined;
  }
}

/**
 * Parses pax records (`<len> <key>=<value>\n`); `undefined` when any record is malformed. A value
 * holding a newline or NUL is refused: node-tar splits records on newlines and cuts values at NUL,
 * so it would read different records from the same bytes.
 */
function parsePax(data: Uint8Array): Map<string, string> | undefined {
  const records = new Map<string, string>();
  let pos = 0;
  while (pos < data.length) {
    const space = data.indexOf(0x20, pos);
    if (space === -1 || space - pos > 10) return undefined;
    const lengthText = String.fromCharCode(...data.subarray(pos, space));
    if (!/^[1-9]\d*$/.test(lengthText)) return undefined;
    const end = pos + Number(lengthText);
    if (end > data.length || end <= space + 1 || data[end - 1] !== 0x0a) return undefined;
    const record = decode(data.subarray(space + 1, end - 1));
    if (record === undefined || /[\n\u0000]/.test(record)) return undefined;
    const eq = record.indexOf('=');
    if (eq <= 0) return undefined;
    records.set(record.slice(0, eq), record.slice(eq + 1));
    pos = end;
  }
  return records;
}
