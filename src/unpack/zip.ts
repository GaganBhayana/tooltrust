import { crc32, inflateRawSync } from 'node:zlib';
import { DEFAULT_UNPACK_LIMITS, RATIO_FLOOR_BYTES, checkLimits, displayPath, normaliseEntryPath } from './files.ts';
import type { FileMap, SkipReason, SkippedEntry, UnpackError, UnpackLimits, UnpackResult } from './files.ts';

/** Options for {@link unpackZip}. */
export interface ZipUnpackOptions {
  /** Overrides for {@link DEFAULT_UNPACK_LIMITS}. */
  readonly limits?: Partial<UnpackLimits>;
}

const EOCD_SIG = 0x06054b50;
const ZIP64_LOCATOR_SIG = 0x07064b50;
const CENTRAL_SIG = 0x02014b50;
const LOCAL_SIG = 0x04034b50;
const DESCRIPTOR_SIG = 0x08074b50;
const EOCD_SIZE = 22;
const CENTRAL_SIZE = 46;
const LOCAL_SIZE = 30;
/** Flag bits: 0 encrypted, 5 compressed patch data, 6 strong encryption, 13 masked central directory. */
const UNSUPPORTED_FLAGS = 0x0001 | 0x0020 | 0x0040 | 0x2000;
const UTF8_FLAG = 0x0800;
const DESCRIPTOR_FLAG = 0x0008;
/** Info-ZIP Unicode Path extra field: Python 3.12+ replaces the entry's name with it, older readers do not. */
const UNICODE_PATH_EXTRA = 0x7075;
const utf8 = new TextDecoder('utf-8', { fatal: true });
const lossy = new TextDecoder('utf-8');
/** Code page 437 for bytes 0x80–0xff, which Python's zipfile (and so pip) uses for names without the UTF-8 flag. */
const CP437_HIGH =
  'ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u00a0';

type Failure = { readonly ok: false; readonly error: UnpackError };

/** One central directory entry, checked against its local header. */
interface Entry {
  readonly name: string;
  readonly method: number;
  readonly crc: number;
  readonly compressedSize: number;
  readonly size: number;
  /** Where the local header starts and the compressed data starts and ends. */
  readonly start: number;
  readonly dataStart: number;
  readonly dataEnd: number;
  /** A data descriptor follows the data (flag bit 3). */
  readonly descriptor: boolean;
}

/**
 * Reads an untrusted zip archive, such as a Python wheel, into an in-memory file map with the
 * same limits and path rules as `unpackTarGz`; nothing touches the disk. A scanner must see at
 * least the files the installer writes, so this follows Python's `zipfile` (what pip uses) and
 * fails wherever it, or another reader, could see different files: the end record is found as
 * `zipfile` finds it, the central directory must sit just before it (no prepended data), entries
 * are read by the directory's size and must fill it exactly, names are UTF-8 or code page 437 as
 * the UTF-8 flag says, every local header must agree with its directory entry, the entries must
 * fill every byte before the directory with no gap or overlap (so a reader that walks local
 * headers in order, as streaming unzips do, meets the same entries), and each file must inflate to
 * exactly its declared size and CRC-32.
 *
 * ZIP64, encryption, methods other than stored and deflate (bzip2 and lzma included), multi-disk
 * archives and the Unicode Path extra field are refused as `unsupported`; with the default limits a
 * wheel that truly needs ZIP64 is over them anyway. Directories are dropped; absolute paths, `..`
 * segments and bad names are skipped and reported; a repeated path keeps the last copy. The Unix
 * mode is ignored: pip writes every member as a regular file holding its bytes, so an entry marked
 * as a symlink or device is kept as a file. Any limit or framing problem fails the whole unpack with a result,
 * never a throw (bad options do throw).
 */
export function unpackZip(archive: Uint8Array, options: ZipUnpackOptions = {}): UnpackResult {
  const limits: UnpackLimits = { ...DEFAULT_UNPACK_LIMITS, ...options.limits };
  checkLimits(limits);
  if (archive.length > limits.maxCompressedBytes) return fail('compressed-size', `archive is ${archive.length} bytes, over the ${limits.maxCompressedBytes}-byte limit`);
  const view = new DataView(archive.buffer, archive.byteOffset, archive.byteLength);
  const end = findEndRecord(archive, view);
  if (!end.ok) return end;
  const entries = readCentralDirectory(archive, view, end.value, limits);
  if (!entries.ok) return entries;
  const layout = checkLayout(view, entries.value, end.value.cdOffset);
  if (layout !== undefined) return layout;
  return extract(archive, entries.value, limits);
}

/** Unpacks a Python wheel (`.whl`): {@link unpackZip}, since a wheel is a plain zip installed as it is. */
export const unpackWheel = unpackZip;

/** Where the central directory is, from the end record. */
interface EndRecord {
  readonly cdOffset: number;
  readonly cdSize: number;
  readonly entries: number;
}

/**
 * Finds the end of central directory record as Python's `zipfile` does: the last 22 bytes when
 * they are one with an empty comment, else the last signature in the final 64 KiB. Here its
 * comment must also end the file, so no bytes follow that one reader could treat differently.
 */
function findEndRecord(archive: Uint8Array, view: DataView): { ok: true; value: EndRecord } | Failure {
  let at = -1;
  const last = archive.length - EOCD_SIZE;
  if (last >= 0 && view.getUint32(last, true) === EOCD_SIG && view.getUint16(last + 20, true) === 0) {
    at = last;
  } else {
    for (let i = archive.length - 4; i >= Math.max(0, archive.length - EOCD_SIZE - 0xffff); i--) {
      if (view.getUint32(i, true) === EOCD_SIG) {
        at = i;
        break;
      }
    }
  }
  if (at === -1 || at > last) {
    const local = archive.length >= 4 && view.getUint32(0, true) === LOCAL_SIG;
    return local ? fail('truncated', 'archive has no end of central directory record') : fail('not-zip', 'archive is not a zip file');
  }
  if (at + EOCD_SIZE + view.getUint16(at + 20, true) !== archive.length) return fail('corrupt', 'bytes follow the end of central directory record');
  if (at >= 20 && view.getUint32(at - 20, true) === ZIP64_LOCATOR_SIG) return fail('unsupported', 'ZIP64 archives are not read');
  const disk = view.getUint16(at + 4, true);
  const cdDisk = view.getUint16(at + 6, true);
  const onDisk = view.getUint16(at + 8, true);
  const entries = view.getUint16(at + 10, true);
  const cdSize = view.getUint32(at + 12, true);
  const cdOffset = view.getUint32(at + 16, true);
  if (entries === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) return fail('unsupported', 'ZIP64 archives are not read');
  if (disk !== 0 || cdDisk !== 0 || onDisk !== entries) return fail('unsupported', 'multi-disk archives are not read');
  // zipfile reads the directory from just before the end record and shifts every offset by any gap.
  if (cdOffset + cdSize !== at) return fail('corrupt', 'the central directory does not end at the end record');
  return { ok: true, value: { cdOffset, cdSize, entries } };
}

/** Reads every central directory entry and checks it against its local header. */
function readCentralDirectory(archive: Uint8Array, view: DataView, end: EndRecord, limits: UnpackLimits): { ok: true; value: Entry[] } | Failure {
  const out: Entry[] = [];
  const cdEnd = end.cdOffset + end.cdSize;
  let pos = end.cdOffset;
  let files = 0;
  while (pos < cdEnd) {
    const at = `in central directory entry ${out.length + 1}`;
    if (pos + CENTRAL_SIZE > cdEnd) return fail('corrupt', `central directory ends inside an entry ${at}`);
    if (view.getUint32(pos, true) !== CENTRAL_SIG) return fail('corrupt', `bad signature ${at}`);
    const flags = view.getUint16(pos + 8, true);
    const method = view.getUint16(pos + 10, true);
    const crc = view.getUint32(pos + 16, true);
    const compressedSize = view.getUint32(pos + 20, true);
    const size = view.getUint32(pos + 24, true);
    const nameLength = view.getUint16(pos + 28, true);
    const extraLength = view.getUint16(pos + 30, true);
    const commentLength = view.getUint16(pos + 32, true);
    const diskStart = view.getUint16(pos + 34, true);
    const start = view.getUint32(pos + 42, true);
    const next = pos + CENTRAL_SIZE + nameLength + extraLength + commentLength;
    if (next > cdEnd) return fail('corrupt', `central directory ends inside an entry ${at}`);
    const nameBytes = archive.subarray(pos + CENTRAL_SIZE, pos + CENTRAL_SIZE + nameLength);
    const extra = archive.subarray(pos + CENTRAL_SIZE + nameLength, pos + CENTRAL_SIZE + nameLength + extraLength);
    pos = next;

    if (compressedSize === 0xffffffff || size === 0xffffffff || start === 0xffffffff || diskStart === 0xffff) return fail('unsupported', `ZIP64 sizes ${at}`);
    if (flags & UNSUPPORTED_FLAGS) return fail('unsupported', `an encrypted or patch entry ${at}`);
    if (method !== 0 && method !== 8) return fail('unsupported', `compression method ${method} ${at}; only stored and deflate are read`);
    const extraProblem = checkExtra(extra);
    if (extraProblem !== undefined) return extraProblem === 'unicode-path' ? fail('unsupported', `a Unicode Path extra field ${at}`) : fail('corrupt', `bad extra field ${at}`);
    const name = decodeName(nameBytes, flags);
    if (name === undefined) return fail('corrupt', `a name that is not valid UTF-8 ${at}`);
    if (name.includes('\u0000')) return fail('corrupt', `a name with a NUL byte ${at}`); // zipfile cuts the name there
    if (method === 0 && compressedSize !== size) return fail('corrupt', `a stored entry whose sizes differ ${at}`);
    if (!name.endsWith('/') && ++files > limits.maxFiles) return fail('file-count', `archive has more than ${limits.maxFiles} entries`);

    const local = checkLocal(archive, view, start, { nameBytes, flags, method, crc, compressedSize, size }, at);
    if (!local.ok) return local;
    if (local.dataEnd > end.cdOffset) return fail('corrupt', `entry data runs into the central directory ${at}`);
    out.push({ name, method, crc, compressedSize, size, start, dataStart: local.dataStart, dataEnd: local.dataEnd, descriptor: (flags & DESCRIPTOR_FLAG) !== 0 });
  }
  if (out.length !== end.entries) return fail('corrupt', `the end record counts ${end.entries} entries but the directory holds ${out.length}`);
  return { ok: true, value: out };
}

/** The fields a local header must repeat. */
interface Expected {
  readonly nameBytes: Uint8Array;
  readonly flags: number;
  readonly method: number;
  readonly crc: number;
  readonly compressedSize: number;
  readonly size: number;
}

/**
 * Checks the local header at `start` against its directory entry. zipfile reads the data after
 * the local name and extra field using the directory's sizes, and refuses a different name, so
 * the name, method and encryption and UTF-8 flags must match; so must the CRC and sizes unless
 * the data descriptor flag says they follow the data (then the local ones may be zero).
 */
function checkLocal(archive: Uint8Array, view: DataView, start: number, want: Expected, at: string): { ok: true; dataStart: number; dataEnd: number } | Failure {
  if (start + LOCAL_SIZE > archive.length) return fail('truncated', `local header past the end of the archive ${at}`);
  if (view.getUint32(start, true) !== LOCAL_SIG) return fail('corrupt', `bad local header signature ${at}`);
  const flags = view.getUint16(start + 6, true);
  const method = view.getUint16(start + 8, true);
  const crc = view.getUint32(start + 14, true);
  const compressedSize = view.getUint32(start + 18, true);
  const size = view.getUint32(start + 22, true);
  const nameLength = view.getUint16(start + 26, true);
  const extraLength = view.getUint16(start + 28, true);
  const dataStart = start + LOCAL_SIZE + nameLength + extraLength;
  const dataEnd = dataStart + want.compressedSize;
  if (dataEnd > archive.length) return fail('truncated', `entry data past the end of the archive ${at}`);
  const name = archive.subarray(start + LOCAL_SIZE, start + LOCAL_SIZE + nameLength);
  const sameName = name.length === want.nameBytes.length && name.every((b, i) => b === want.nameBytes[i]);
  const bits = UNSUPPORTED_FLAGS | UTF8_FLAG | DESCRIPTOR_FLAG;
  if (!sameName || method !== want.method || (flags & bits) !== (want.flags & bits)) return fail('corrupt', `local header disagrees with the central directory ${at}`);
  const deferred = (flags & DESCRIPTOR_FLAG) !== 0;
  const same = (local: number, central: number) => local === central || (deferred && local === 0);
  if (!same(crc, want.crc) || !same(compressedSize, want.compressedSize) || !same(size, want.size)) {
    return fail('corrupt', `local header sizes or CRC disagree with the central directory ${at}`);
  }
  return { ok: true, dataStart, dataEnd };
}

/** `unicode-path` or `malformed` when an extra field block is refused; `undefined` when it is fine. */
function checkExtra(extra: Uint8Array): 'unicode-path' | 'malformed' | undefined {
  const view = new DataView(extra.buffer, extra.byteOffset, extra.byteLength);
  let pos = 0;
  while (pos < extra.length) {
    if (pos + 4 > extra.length) return 'malformed';
    const id = view.getUint16(pos, true);
    const length = view.getUint16(pos + 2, true);
    if (pos + 4 + length > extra.length) return 'malformed';
    if (id === UNICODE_PATH_EXTRA) return 'unicode-path';
    pos += 4 + length;
  }
  return undefined;
}

/**
 * Checks that the entries, in offset order, fill `[0, cdOffset)` exactly: the first local header
 * at 0, each next one right after the previous entry's data and data descriptor, and the last one
 * ending at the central directory. `zipfile` reads only what the directory points at, but a reader
 * that walks local headers in order would also extract an entry hidden in a prefix or a gap.
 */
function checkLayout(view: DataView, entries: readonly Entry[], cdOffset: number): Failure | undefined {
  const sorted = [...entries].sort((a, b) => a.start - b.start);
  let pos = 0;
  for (const [i, entry] of sorted.entries()) {
    if (entry.start < pos) return fail('corrupt', `entries overlap at byte ${entry.start}`);
    if (entry.start > pos) return fail('corrupt', `${entry.start - pos} bytes at byte ${pos} belong to no entry`);
    const next = sorted[i + 1]?.start ?? cdOffset;
    if (next < entry.dataEnd) return fail('corrupt', `entries overlap at byte ${next}`);
    pos = entry.dataEnd;
    if (entry.descriptor) {
      const problem = checkDescriptor(view, entry, next - entry.dataEnd);
      if (problem !== undefined) return fail('corrupt', `${problem} after ${displayPath(entry.name)}`);
      pos = next;
    }
  }
  if (pos !== cdOffset) return fail('corrupt', `${cdOffset - pos} bytes at byte ${pos} belong to no entry`);
  return undefined;
}

/**
 * Checks the data descriptor of `length` bytes after an entry's data: 12 or 20 bytes (CRC and
 * 4- or 8-byte sizes), or 16 or 24 with the signature first, as `zipfile` writes when streaming.
 * Its CRC and sizes must match the directory. Returns what is wrong, or `undefined`.
 */
function checkDescriptor(view: DataView, entry: Entry, length: number): string | undefined {
  const signed = length === 16 || length === 24;
  if (length !== 12 && length !== 20 && !signed) return 'no data descriptor of a known size';
  let at = entry.dataEnd;
  if (signed) {
    if (view.getUint32(at, true) !== DESCRIPTOR_SIG) return 'a data descriptor without its signature';
    at += 4;
  }
  const wide = length === 20 || length === 24;
  const crc = view.getUint32(at, true);
  const compressed = wide ? Number(view.getBigUint64(at + 4, true)) : view.getUint32(at + 4, true);
  const size = wide ? Number(view.getBigUint64(at + 12, true)) : view.getUint32(at + 8, true);
  if (crc !== entry.crc || compressed !== entry.compressedSize || size !== entry.size) return 'a data descriptor that disagrees with the central directory';
  return undefined;
}

/** Inflates the entries into the file map, checking every limit, size and CRC. */
function extract(archive: Uint8Array, entries: readonly Entry[], limits: UnpackLimits): UnpackResult {
  const files: FileMap = new Map();
  const skipped: SkippedEntry[] = [];
  const ratioCap = Math.max(RATIO_FLOOR_BYTES, archive.length * limits.maxRatio);
  let streamed = 0;
  let totalBytes = 0;
  for (const entry of entries) {
    if (entry.name.endsWith('/')) {
      if (entry.size !== 0) return fail('corrupt', `directory ${displayPath(entry.name)} has a body`);
      continue;
    }
    const shown = displayPath(entry.name);
    const where = normalisedPath(entry.name);
    if (!where.ok) {
      skipped.push({ path: shown, reason: where.reason });
      continue;
    }
    if (entry.size > limits.maxFileBytes) return fail('file-size', `${shown} is ${entry.size} bytes, over the ${limits.maxFileBytes}-byte limit`);
    streamed += entry.size;
    if (streamed > ratioCap && ratioCap < limits.maxUnpackedBytes) return fail('ratio', `archive expands more than ${limits.maxRatio} times its ${archive.length} bytes`);
    const earlier = files.get(where.path);
    totalBytes += entry.size - (earlier?.length ?? 0);
    if (totalBytes > limits.maxUnpackedBytes || streamed > limits.maxUnpackedBytes) return fail('unpacked-size', `files add up to more than ${limits.maxUnpackedBytes} bytes`);
    const data = inflate(archive.subarray(entry.dataStart, entry.dataEnd), entry);
    if (!data.ok) return data;
    if (earlier !== undefined) skipped.push({ path: displayPath(where.path), reason: 'duplicate' });
    files.set(where.path, data.value);
  }
  return { ok: true, value: { files, skipped, totalBytes } };
}

/** The entry's bytes, which must be exactly its declared size and match its CRC-32. */
function inflate(body: Uint8Array, entry: Entry): { ok: true; value: Uint8Array } | Failure {
  const shown = displayPath(entry.name);
  let data: Uint8Array;
  if (entry.method === 0) {
    data = body;
  } else {
    try {
      data = inflateRawSync(body, { maxOutputLength: Math.max(1, entry.size) });
    } catch (e) {
      const code = (e as { code?: unknown }).code;
      if (code === 'ERR_BUFFER_TOO_LARGE') return fail('corrupt', `${shown} inflates past its declared ${entry.size} bytes`);
      if (code === 'Z_BUF_ERROR') return fail('truncated', `${shown} deflate stream ends early`);
      return fail('corrupt', `${shown} deflate stream is not valid`);
    }
  }
  if (data.length !== entry.size) return fail('corrupt', `${shown} is ${data.length} bytes, not its declared ${entry.size}`);
  if (crc32(data) !== entry.crc) return fail('corrupt', `${shown} does not match its CRC-32`);
  return { ok: true, value: data };
}

function normalisedPath(name: string): { ok: true; path: string } | { ok: false; reason: SkipReason } {
  const result = normaliseEntryPath(name);
  if (!result.ok) return result;
  return result.path === '' ? { ok: false, reason: 'bad-name' } : result;
}

/** UTF-8 when the flag is set (`undefined` if invalid), else code page 437 as zipfile reads it. */
function decodeName(bytes: Uint8Array, flags: number): string | undefined {
  if (flags & UTF8_FLAG) {
    try {
      return utf8.decode(bytes);
    } catch {
      return undefined;
    }
  }
  if (bytes.every((b) => b < 0x80)) return lossy.decode(bytes);
  return Array.from(bytes, (b) => (b < 0x80 ? String.fromCharCode(b) : (CP437_HIGH[b - 0x80] as string))).join('');
}

function fail(code: UnpackError['code'], message: string): Failure {
  return { ok: false, error: { code, message } };
}
