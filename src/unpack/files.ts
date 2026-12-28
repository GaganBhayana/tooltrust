/**
 * Shared types and path rules for unpacking untrusted package archives into memory.
 * Nothing is ever written to disk: an unpacked package is a map from a relative path to bytes.
 */

/** An unpacked package: relative POSIX path (no leading `/`, no `.` or `..` segments) to file bytes. */
export type FileMap = Map<string, Uint8Array>;

/** Size limits for one archive. Every limit stops the whole unpack with an error, never a partial map. */
export interface UnpackLimits {
  /** Bytes of the archive as downloaded. */
  readonly maxCompressedBytes: number;
  /** Bytes of all kept files together, and of the decompressed archive stream. */
  readonly maxUnpackedBytes: number;
  /** Number of entries other than directories: files kept plus entries skipped. */
  readonly maxFiles: number;
  /** Bytes of any one file. */
  readonly maxFileBytes: number;
  /**
   * Decompressed stream size divided by compressed size. Checked once the stream passes
   * {@link RATIO_FLOOR_BYTES}, so tiny archives (which tar pads to 10 KiB) are not refused.
   */
  readonly maxRatio: number;
}

/** Decompressed bytes allowed before {@link UnpackLimits.maxRatio} applies. */
export const RATIO_FLOOR_BYTES = 1024 * 1024;

/** Defaults sized for npm and PyPI packages: far above normal packages, far below a bomb. */
export const DEFAULT_UNPACK_LIMITS: UnpackLimits = Object.freeze({
  maxCompressedBytes: 50 * 1024 * 1024,
  maxUnpackedBytes: 200 * 1024 * 1024,
  maxFiles: 20_000,
  maxFileBytes: 32 * 1024 * 1024,
  maxRatio: 100,
});

/** Why an entry was left out of the file map. */
export type SkipReason = 'absolute' | 'traversal' | 'bad-name' | 'top-level' | 'symlink' | 'hardlink' | 'device' | 'unsupported-type' | 'duplicate';

/** An entry left out of the file map. `path` is display text: control and bidi characters escaped, capped length. */
export interface SkippedEntry {
  readonly path: string;
  readonly reason: SkipReason;
}

/** Why an archive could not be unpacked. `unsupported` is a zip feature the reader refuses (ZIP64, encryption, other methods). */
export interface UnpackError {
  readonly code:
    | 'compressed-size'
    | 'unpacked-size'
    | 'file-count'
    | 'file-size'
    | 'ratio'
    | 'not-gzip'
    | 'not-zip'
    | 'truncated'
    | 'corrupt'
    | 'unsupported'
    | 'fetch'
    | 'integrity';
  /** Written by ToolTrust; never quotes archive contents except through {@link displayPath}. */
  readonly message: string;
}

/** What an unpack returns. */
export type UnpackResult =
  | { readonly ok: true; readonly value: { readonly files: FileMap; readonly skipped: readonly SkippedEntry[]; readonly totalBytes: number } }
  | { readonly ok: false; readonly error: UnpackError };

const MAX_DISPLAY_PATH = 200;

/** Makes an untrusted entry name safe to show: control and bidi characters escaped, at most 200 characters. */
export function displayPath(name: string): string {
  const escaped = name.replace(/[\u0000-\u001f\u007f-\u009f\u200e\u200f\u2028-\u202e\u2066-\u2069]/g, (c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`);
  return escaped.length > MAX_DISPLAY_PATH ? `${escaped.slice(0, MAX_DISPLAY_PATH)}…` : escaped;
}

/**
 * Normalises an archive entry name to a relative POSIX path, or says why it is refused.
 * Absolute paths (`/x`, `C:x`, `\\x`), any `..` segment, backslashes, NUL and other control
 * characters are refused; empty and `.` segments are dropped. Returns `''` for the archive root.
 */
export function normaliseEntryPath(name: string): { ok: true; path: string } | { ok: false; reason: SkipReason } {
  if (name.startsWith('/') || /^[A-Za-z]:/.test(name)) return { ok: false, reason: 'absolute' };
  if (name.includes('\\') || /[\u0000-\u001f\u007f]/.test(name)) return { ok: false, reason: 'bad-name' };
  const parts: string[] = [];
  for (const segment of name.split('/')) {
    if (segment === '' || segment === '.') continue;
    if (segment === '..') return { ok: false, reason: 'traversal' };
    parts.push(segment);
  }
  return { ok: true, path: parts.join('/') };
}

/** Checks that limits are positive safe integers; throws for a programmer error. */
export function checkLimits(limits: UnpackLimits): void {
  for (const [key, value] of Object.entries(limits)) {
    if (!Number.isSafeInteger(value) || value <= 0) throw new RangeError(`unpack limit ${key} must be a positive integer, got ${String(value)}`);
  }
}
