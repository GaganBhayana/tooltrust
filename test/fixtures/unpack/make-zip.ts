/** Builds small zip archives in tests, so no binary fixtures are checked in. */
import { crc32, deflateRawSync } from 'node:zlib';

/** Header fields a test can override in one place only, to make the two headers disagree. */
export interface ZipHeaderOverrides {
  readonly name?: string | Uint8Array;
  readonly flags?: number;
  readonly method?: number;
  readonly crc?: number;
  readonly compressedSize?: number;
  readonly size?: number;
}

/** One entry for {@link makeZip}. */
export interface ZipEntrySpec {
  readonly name: string | Uint8Array;
  readonly data?: string | Uint8Array;
  /** 0 stored, 8 deflated (default 8). Any other number is written as is, with the data stored. */
  readonly method?: number;
  /** General purpose flags, in both headers. Names that are not ASCII get bit 11 unless set here. */
  readonly flags?: number;
  /** Unix mode written to the high 16 bits of the external attributes, with "made by" Unix. */
  readonly unixMode?: number;
  /** Extra field bytes for the central directory entry. */
  readonly extra?: Uint8Array;
  /** Bytes written as the compressed data instead of compressing `data`. */
  readonly raw?: Uint8Array;
  /** Fields written in the central directory only. `offset` replaces the local header offset. */
  readonly cd?: ZipHeaderOverrides & { readonly offset?: number };
  /** Fields written in the local header only. */
  readonly local?: ZipHeaderOverrides;
  /**
   * The data descriptor after the data. Defaults to `signed` (signature, CRC, 4-byte sizes, as
   * `zipfile` writes when streaming) when `flags` has bit 3, else none. `zip64` and
   * `zip64-unsigned` use 8-byte sizes; raw bytes are written as given.
   */
  readonly descriptor?: 'signed' | 'unsigned' | 'zip64' | 'zip64-unsigned' | 'none' | Uint8Array;
  /** Bytes written after the entry (and its descriptor) that no entry accounts for. */
  readonly gapAfter?: Uint8Array;
}

/** Archive-level options for {@link makeZip}. */
export interface ZipSpec {
  readonly comment?: string;
  /** Bytes before the first entry, as a self-extracting archive has. */
  readonly prefix?: Uint8Array;
  /** Write offsets as if the prefix were not there, as some self-extracting archives do. */
  readonly offsetsIgnorePrefix?: boolean;
  /** Bytes after the end record (and its comment). */
  readonly trailer?: Uint8Array;
  /** End-record fields to write instead of the true ones. */
  readonly eocd?: { readonly entries?: number; readonly cdSize?: number; readonly cdOffset?: number; readonly disk?: number };
  /** Write a ZIP64 end locator just before the end record. */
  readonly zip64Locator?: boolean;
}

const enc = new TextEncoder();
const bytes = (v: string | Uint8Array): Uint8Array => (typeof v === 'string' ? enc.encode(v) : v);

/** A little-endian record from `[size, value]` pairs (size 2 or 4), followed by `tail` byte arrays. */
function record(fields: readonly (readonly [2 | 4, number])[], ...tail: Uint8Array[]): Uint8Array {
  const head = fields.reduce((n, [size]) => n + size, 0);
  const out = new Uint8Array(head + tail.reduce((n, t) => n + t.length, 0));
  const view = new DataView(out.buffer);
  let at = 0;
  for (const [size, value] of fields) {
    if (size === 2) view.setUint16(at, value, true);
    else view.setUint32(at, value >>> 0, true);
    at += size;
  }
  for (const t of tail) {
    out.set(t, at);
    at += t.length;
  }
  return out;
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** The data descriptor bytes for an entry. */
function descriptorBytes(kind: NonNullable<ZipEntrySpec['descriptor']>, crc: number, compressed: number, size: number): Uint8Array {
  if (kind instanceof Uint8Array) return kind;
  if (kind === 'none') return new Uint8Array();
  const sig: (readonly [2 | 4, number])[] = kind === 'signed' || kind === 'zip64' ? [[4, 0x08074b50]] : [];
  const wide = kind === 'zip64' || kind === 'zip64-unsigned';
  const sizes: (readonly [2 | 4, number])[] = wide ? [[4, compressed], [4, 0], [4, size], [4, 0]] : [[4, compressed], [4, size]];
  return record([...sig, [4, crc], ...sizes]);
}

/** Writes a zip with one local header and central directory entry per spec. */
export function makeZip(entries: readonly ZipEntrySpec[], spec: ZipSpec = {}): Uint8Array {
  const prefix = spec.prefix ?? new Uint8Array();
  const locals: Uint8Array[] = [];
  const central: Uint8Array[] = [];
  const shift = spec.offsetsIgnorePrefix ? prefix.length : 0;
  let offset = prefix.length;
  for (const entry of entries) {
    const name = bytes(entry.name);
    const data = bytes(entry.data ?? '');
    const method = entry.method ?? 8;
    const body = entry.raw ?? (method === 8 ? deflateRawSync(data) : data);
    const ascii = name.every((b) => b < 0x80);
    const flags = entry.flags ?? (ascii ? 0 : 0x800);
    const base = { name, flags, method, crc: crc32(data), compressedSize: body.length, size: data.length };
    const l = { ...base, ...entry.local, name: bytes(entry.local?.name ?? name) };
    const c = { ...base, ...entry.cd, name: bytes(entry.cd?.name ?? name) };
    const local = record(
      [[4, 0x04034b50], [2, 20], [2, l.flags], [2, l.method], [2, 0], [2, 0x21], [4, l.crc], [4, l.compressedSize], [4, l.size], [2, l.name.length], [2, 0]],
      l.name,
      body,
      descriptorBytes(entry.descriptor ?? (flags & 0x0008 ? 'signed' : 'none'), base.crc, base.compressedSize, base.size),
      entry.gapAfter ?? new Uint8Array(),
    );
    const madeBy = entry.unixMode === undefined ? 20 : 0x0300 | 20;
    const external = entry.unixMode === undefined ? 0 : (entry.unixMode << 16) >>> 0;
    const extra = entry.extra ?? new Uint8Array();
    central.push(
      record(
        [
          [4, 0x02014b50], [2, madeBy], [2, 20], [2, c.flags], [2, c.method], [2, 0], [2, 0x21], [4, c.crc], [4, c.compressedSize], [4, c.size],
          [2, c.name.length], [2, extra.length], [2, 0], [2, 0], [2, 0], [4, external], [4, entry.cd?.offset ?? offset - shift],
        ],
        c.name,
        extra,
      ),
    );
    locals.push(local);
    offset += local.length;
  }
  const cd = concat(central);
  const comment = enc.encode(spec.comment ?? '');
  const locator = spec.zip64Locator ? record([[4, 0x07064b50], [4, 0], [4, 0], [4, 0], [4, 1]]) : new Uint8Array();
  const e = spec.eocd ?? {};
  const eocd = record(
    [[4, 0x06054b50], [2, e.disk ?? 0], [2, 0], [2, e.entries ?? entries.length], [2, e.entries ?? entries.length], [4, e.cdSize ?? cd.length], [4, e.cdOffset ?? offset - shift], [2, comment.length]],
    comment,
  );
  return concat([prefix, ...locals, cd, locator, eocd, spec.trailer ?? new Uint8Array()]);
}

/** An extra field record: 2-byte id, 2-byte length, data. */
export function extraField(id: number, data: Uint8Array): Uint8Array {
  return record([[2, id], [2, data.length]], data);
}
