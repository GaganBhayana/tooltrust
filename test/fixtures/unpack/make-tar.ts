/** Builds small tar archives in tests, so no binary fixtures are checked in. */

/** One entry for {@link makeTar}. */
export interface TarEntrySpec {
  readonly name: string;
  readonly type?: string;
  readonly data?: string | Uint8Array;
  readonly linkname?: string;
  /** POSIX ustar prefix field. */
  readonly prefix?: string;
  /** `posix` writes "ustar\0" + "00", `gnu` writes "ustar  \0". */
  readonly format?: 'posix' | 'gnu';
  /** Write this size instead of the data length (to lie in the header). */
  readonly sizeOverride?: number;
}

const enc = new TextEncoder();

function put(block: Uint8Array, offset: number, text: string, length: number): void {
  const bytes = enc.encode(text);
  if (bytes.length > length) throw new Error(`field too long: ${text}`);
  block.set(bytes, offset);
}

function octal(n: number, length: number): string {
  return n.toString(8).padStart(length - 1, '0');
}

/** A header plus padded data for one entry. */
export function tarEntry(spec: TarEntrySpec): Uint8Array {
  const data = typeof spec.data === 'string' ? enc.encode(spec.data) : (spec.data ?? new Uint8Array());
  const header = new Uint8Array(512);
  put(header, 0, spec.name, 100);
  put(header, 100, octal(0o644, 8), 8);
  put(header, 108, octal(0, 8), 8);
  put(header, 116, octal(0, 8), 8);
  put(header, 124, octal(spec.sizeOverride ?? data.length, 12), 12);
  put(header, 136, octal(0, 12), 12);
  put(header, 156, spec.type ?? '0', 1);
  if (spec.linkname !== undefined) put(header, 157, spec.linkname, 100);
  if (spec.format === 'gnu') put(header, 257, 'ustar  \u0000', 8);
  else { put(header, 257, 'ustar\u0000', 6); put(header, 263, '00', 2); }
  if (spec.prefix !== undefined) put(header, 345, spec.prefix, 155);
  rechecksum(header);
  const padded = new Uint8Array(Math.ceil(data.length / 512) * 512);
  padded.set(data);
  return concat([header, padded]);
}

/**
 * Rewrites the checksum of the header at the start of `entry` after a test edits it. `signed`
 * writes the sum of the bytes read as signed, which some old tars did.
 */
export function rechecksum(entry: Uint8Array, signed = false): Uint8Array {
  entry.fill(0x20, 148, 156);
  let sum = 0;
  for (let i = 0; i < 512; i++) {
    const b = entry[i] ?? 0;
    sum += signed && b > 127 ? b - 256 : b;
  }
  put(entry, 148, `${sum.toString(8).padStart(6, '0')}\u0000 `, 8);
  return entry;
}

/** The body of a pax header: `<len> <key>=<value>\n` records. */
export function paxRecords(records: Record<string, string>): string {
  let body = '';
  for (const [key, value] of Object.entries(records)) {
    const tail = ` ${key}=${value}\n`;
    let len = enc.encode(tail).length;
    len += String(len + String(len).length).length;
    body += `${len}${tail}`;
  }
  return body;
}

/** A pax extended header entry carrying the given records. */
export function paxEntry(records: Record<string, string>, type = 'x'): Uint8Array {
  return tarEntry({ name: 'PaxHeader', type, data: paxRecords(records) });
}

/** Joins entries and, unless `end` is false, the two zero blocks that end an archive. */
export function makeTar(entries: readonly Uint8Array[], end = true): Uint8Array {
  return concat([...entries, ...(end ? [new Uint8Array(1024)] : [])]);
}

function concat(parts: readonly Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
}
