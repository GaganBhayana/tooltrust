import { constants } from 'node:fs';
import { lstat, mkdir, open, rename, rm } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { join } from 'node:path';
import type { PackageRef } from '../model.ts';
import type { ScanRecord } from '../pipeline/static.ts';
import { checkRecord, parseScanRecord, sameRef, scanPath } from './store.ts';
import type { PutOutcome, ScanStore, StoreError, StoreResult } from './store.ts';

/** Records larger than this are not read back (a stored record is bounded by the pipeline). */
export const MAX_RECORD_BYTES = 16 * 1024 * 1024;

/** `O_NOFOLLOW` where the platform has it (not on Windows). */
const NOFOLLOW = constants.O_NOFOLLOW ?? 0;
/** `O_NONBLOCK`, so opening a FIFO returns at once and the `fstat` check refuses it. */
const NONBLOCK = constants.O_NONBLOCK ?? 0;

/**
 * A {@link ScanStore} on disk: `<root>/<ecosystem>/<name>/<version>.json`, with names from
 * `encodeSegment`, so no package name can leave the root or collide with another. The root is
 * created if missing and trusted; below it, folders and files that are symlinks (or anything but a
 * plain folder or file) are refused, never followed. A record is written to a temporary file in
 * the same folder (created exclusively, so a planted link is not followed) and renamed into place,
 * so readers see either the old record or the new one. Temporary names start with `.`, which no
 * record name does. The checks are `lstat`-then-use (Node has no `openat`), so they assume nothing
 * else changes the tree under the root while a call runs; the final record file is also opened with
 * `O_NOFOLLOW` and checked again with `fstat`. Records over {@link MAX_RECORD_BYTES} are refused
 * as `too-large` on `put` as well as on `get`.
 */
export class FileScanStore implements ScanStore {
  readonly #root: string;

  /** `root` is usually `data/scans`. */
  constructor(root: string) {
    if (typeof root !== 'string' || root === '') throw new TypeError('root must be a non-empty path');
    this.#root = root;
  }

  /** See {@link ScanStore.put}. */
  async put(record: ScanRecord): Promise<StoreResult<PutOutcome>> {
    const checked = checkRecord(record);
    if (!checked.ok) return checked;
    const [ecosystem, name, file] = checked.value;
    const text = `${JSON.stringify(record, null, 2)}\n`;
    if (Buffer.byteLength(text, 'utf8') > MAX_RECORD_BYTES) return { ok: false, error: tooLarge() };
    const existing = await this.#read(checked.value);
    if (!existing.ok && existing.error.code !== 'corrupt' && existing.error.code !== 'too-large') return existing;
    const old = existing.ok ? existing.value : undefined;
    if (old !== undefined && sameRef(old.package, record.package) && old.rulesetVersion === record.rulesetVersion) return { ok: true, value: 'unchanged' };
    try {
      await mkdir(this.#root, { recursive: true });
      for (const dir of [join(this.#root, ecosystem), join(this.#root, ecosystem, name)]) {
        const problem = await ensureDirectory(dir);
        if (problem !== undefined) return { ok: false, error: problem };
      }
      await writeAtomically(join(this.#root, ecosystem, name), file, text);
    } catch (error) {
      return { ok: false, error: ioError('write', error) };
    }
    return { ok: true, value: existing.ok && old === undefined ? 'stored' : 'replaced' };
  }

  /** See {@link ScanStore.get}. A record stored under this path for another package is `mismatch`. */
  async get(ref: PackageRef): Promise<StoreResult<ScanRecord | undefined>> {
    const path = scanPath(ref);
    if (!path.ok) return path;
    const read = await this.#read(path.value);
    if (!read.ok || read.value === undefined) return read;
    if (!sameRef(read.value.package, ref)) return { ok: false, error: { code: 'mismatch', message: 'the stored record is for another package' } };
    return read;
  }

  async #read([ecosystem, name, file]: readonly [string, string, string]): Promise<StoreResult<ScanRecord | undefined>> {
    try {
      for (const dir of [join(this.#root, ecosystem), join(this.#root, ecosystem, name)]) {
        const kind = await entryKind(dir);
        if (kind === 'missing') return { ok: true, value: undefined };
        if (kind !== 'directory') return { ok: false, error: { code: 'not-a-directory', message: 'a folder in the record path is not a plain folder' } };
      }
      const text = await readPlainFile(join(this.#root, ecosystem, name, file));
      if (typeof text !== 'string') return text === undefined ? { ok: true, value: undefined } : { ok: false, error: text };
      let value: unknown;
      try {
        value = JSON.parse(text);
      } catch {
        return { ok: false, error: { code: 'corrupt', message: 'the stored record is not JSON' } };
      }
      return parseScanRecord(value);
    } catch (error) {
      return { ok: false, error: ioError('read', error) };
    }
  }
}

type EntryKind = 'missing' | 'directory' | 'file' | 'other';

async function entryKind(path: string): Promise<EntryKind> {
  try {
    const stat = await lstat(path);
    return stat.isDirectory() ? 'directory' : stat.isFile() ? 'file' : 'other';
  } catch (error) {
    if (codeOf(error) === 'ENOENT') return 'missing';
    throw error;
  }
}

/** Creates one folder level; an existing entry must be a plain folder, not a link to one. */
async function ensureDirectory(path: string): Promise<StoreError | undefined> {
  try {
    await mkdir(path);
    return undefined;
  } catch (error) {
    if (codeOf(error) !== 'EEXIST') throw error;
  }
  return (await entryKind(path)) === 'directory' ? undefined : { code: 'not-a-directory', message: 'a folder in the record path is not a plain folder' };
}

/** Reads a plain file without following a final symlink; `undefined` when it does not exist. */
async function readPlainFile(path: string): Promise<string | StoreError | undefined> {
  const kind = await entryKind(path);
  if (kind === 'missing') return undefined;
  if (kind !== 'file') return { code: 'not-a-directory', message: 'the record path is not a plain file' };
  const handle = await open(path, constants.O_RDONLY | NOFOLLOW | NONBLOCK);
  try {
    const stat = await handle.stat();
    if (!stat.isFile()) return { code: 'not-a-directory', message: 'the record path is not a plain file' };
    if (stat.size > MAX_RECORD_BYTES) return tooLarge();
    return await handle.readFile({ encoding: 'utf8' });
  } finally {
    await handle.close();
  }
}

async function writeAtomically(dir: string, file: string, text: string): Promise<void> {
  const temp = join(dir, `.${file}.${randomUUID()}.tmp`);
  // `wx` is O_CREAT | O_EXCL: it fails on any existing entry, a symlink included.
  const handle = await open(temp, 'wx', 0o644);
  try {
    await handle.writeFile(text, 'utf8');
    await handle.sync();
  } catch (error) {
    await handle.close();
    await rm(temp, { force: true });
    throw error;
  }
  await handle.close();
  try {
    // rename replaces the target entry itself; it never writes through a symlink there.
    await rename(temp, join(dir, file));
  } catch (error) {
    await rm(temp, { force: true });
    throw error;
  }
}

function tooLarge(): StoreError {
  return { code: 'too-large', message: `the record is over ${MAX_RECORD_BYTES} bytes` };
}

function codeOf(error: unknown): string | undefined {
  return typeof error === 'object' && error !== null && typeof (error as { code?: unknown }).code === 'string' ? (error as { code: string }).code : undefined;
}

/** File system errors carry paths with package names; keep only the error code. */
function ioError(action: 'read' | 'write', error: unknown): StoreError {
  return { code: 'io', message: `could not ${action} the record (${codeOf(error) ?? 'unknown error'})` };
}
