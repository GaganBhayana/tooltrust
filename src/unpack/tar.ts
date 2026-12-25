import { gunzipSync } from 'node:zlib';
import { DEFAULT_UNPACK_LIMITS, RATIO_FLOOR_BYTES, checkLimits, displayPath, normaliseEntryPath } from './files.ts';
import type { FileMap, SkippedEntry, UnpackError, UnpackLimits, UnpackResult } from './files.ts';

/** Options for {@link unpackTarGz}. */
export interface TarUnpackOptions {
  /** Overrides for {@link DEFAULT_UNPACK_LIMITS}. */
  readonly limits?: Partial<UnpackLimits>;
  /**
   * A top folder to strip from every path, such as npm's `package`. Entries outside it keep
   * their full path.
   */
  readonly stripPrefix?: string;
}

const BLOCK = 512;
const utf8 = new TextDecoder('utf-8', { fatal: true });

/**
 * Gunzips an untrusted `.tar.gz` and reads its ustar, pax and GNU long-name entries into an
 * in-memory file map; nothing touches the disk. Regular files are kept. Directories are dropped
 * silently; symlinks, hard links, devices, FIFOs, other entry types, absolute paths, `..`
 * segments and bad names are skipped and reported. Any limit, a bad checksum or a truncated
 * archive fails the whole unpack with a result, never a throw (bad limits do throw).
 */
export function unpackTarGz(archive: Uint8Array, options: TarUnpackOptions = {}): UnpackResult {
  const limits: UnpackLimits = { ...DEFAULT_UNPACK_LIMITS, ...options.limits };
  checkLimits(limits);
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
  return readTar(tar, limits, options.stripPrefix);
}

/** Unpacks an npm tarball: {@link unpackTarGz} with the `package/` folder stripped. */
export function unpackNpmTarball(archive: Uint8Array, options: Omit<TarUnpackOptions, 'stripPrefix'> = {}): UnpackResult {
  return unpackTarGz(archive, { ...options, stripPrefix: 'package' });
}

function readTar(tar: Uint8Array, limits: UnpackLimits, stripPrefix: string | undefined): UnpackResult {
  const files: FileMap = new Map();
  const skipped: SkippedEntry[] = [];
  let totalBytes = 0;
  let pax: Map<string, string> | undefined;
  let longName: string | undefined;
  let offset = 0;
  for (;;) {
    if (offset + BLOCK > tar.length) return fail('truncated', 'archive ends before its end-of-archive block');
    const header = tar.subarray(offset, offset + BLOCK);
    if (header.every((b) => b === 0)) break;
    if (!checksumOk(header)) return fail('corrupt', `bad header checksum at byte ${offset}`);
    let size = readNumber(header, 124, 12);
    const paxSize = pax?.get('size');
    if (paxSize !== undefined) size = /^\d{1,15}$/.test(paxSize) ? Number(paxSize) : undefined;
    if (size === undefined) return fail('corrupt', `bad size field at byte ${offset}`);
    const dataStart = offset + BLOCK;
    if (dataStart + size > tar.length) return fail('truncated', 'archive ends inside an entry');
    const data = tar.subarray(dataStart, dataStart + size);
    offset = dataStart + Math.ceil(size / BLOCK) * BLOCK;
    const type = String.fromCharCode(header[156] ?? 0);

    if (type === 'x') {
      pax = parsePax(data);
      if (pax === undefined) return fail('corrupt', `bad pax header at byte ${dataStart - BLOCK}`);
      continue;
    }
    if (type === 'L') {
      longName = decode(cString(data)) ?? '\u0000';
      continue;
    }
    if (type === 'g' || type === 'K') continue; // global pax header, GNU long link name: not needed

    const rawName = pax?.get('path') ?? longName ?? ustarName(header);
    pax = undefined;
    longName = undefined;
    const shown = displayPath(rawName ?? '?');
    if (type === '5') continue;
    if (type === '2') { skipped.push({ path: shown, reason: 'symlink' }); continue; }
    if (type === '1') { skipped.push({ path: shown, reason: 'hardlink' }); continue; }
    if (type === '3' || type === '4' || type === '6') { skipped.push({ path: shown, reason: 'device' }); continue; }
    if (type !== '0' && type !== '\u0000' && type !== '7') { skipped.push({ path: shown, reason: 'unsupported-type' }); continue; }

    const norm = rawName === undefined ? { ok: false as const, reason: 'bad-name' as const } : normaliseEntryPath(rawName);
    if (!norm.ok) { skipped.push({ path: shown, reason: norm.reason }); continue; }
    const path = strip(norm.path, stripPrefix);
    if (path === '') { skipped.push({ path: shown, reason: 'bad-name' }); continue; }
    if (size > limits.maxFileBytes) return fail('file-size', `${shown} is ${size} bytes, over the ${limits.maxFileBytes}-byte limit`);
    const earlier = files.get(path);
    if (earlier !== undefined) {
      totalBytes -= earlier.length;
      skipped.push({ path: displayPath(path), reason: 'duplicate' });
    } else if (files.size >= limits.maxFiles) {
      return fail('file-count', `archive has more than ${limits.maxFiles} files`);
    }
    totalBytes += size;
    if (totalBytes > limits.maxUnpackedBytes) return fail('unpacked-size', `files add up to more than ${limits.maxUnpackedBytes} bytes`);
    files.set(path, data);
  }
  return { ok: true, value: { files, skipped, totalBytes } };
}

function fail(code: UnpackError['code'], message: string): UnpackResult {
  return { ok: false, error: { code, message } };
}

function strip(path: string, prefix: string | undefined): string {
  if (prefix === undefined || prefix === '') return path;
  if (path === prefix) return '';
  return path.startsWith(`${prefix}/`) ? path.slice(prefix.length + 1) : path;
}

function checksumOk(header: Uint8Array): boolean {
  const stored = readNumber(header, 148, 8);
  if (stored === undefined) return false;
  let unsigned = 0;
  let signed = 0;
  for (let i = 0; i < BLOCK; i++) {
    const b = i >= 148 && i < 156 ? 0x20 : (header[i] ?? 0);
    unsigned += b;
    signed += b > 127 ? b - 256 : b;
  }
  return stored === unsigned || stored === signed;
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

function ustarName(header: Uint8Array): string | undefined {
  const name = decode(cString(header.subarray(0, 100)));
  if (name === undefined) return undefined;
  // Only POSIX ustar ("ustar\0") has a prefix field; GNU tar uses those bytes for other things.
  const posix = String.fromCharCode(...header.subarray(257, 263)) === 'ustar\u0000';
  if (!posix) return name;
  const prefix = decode(cString(header.subarray(345, 500)));
  if (prefix === undefined) return undefined;
  return prefix === '' ? name : `${prefix}/${name}`;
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

/** Parses pax records (`<len> <key>=<value>\n`); `undefined` when any record is malformed. */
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
    if (record === undefined) return undefined;
    const eq = record.indexOf('=');
    if (eq <= 0) return undefined;
    records.set(record.slice(0, eq), record.slice(eq + 1));
    pos = end;
  }
  return records;
}
