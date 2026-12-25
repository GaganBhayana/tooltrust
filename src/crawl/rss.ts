/** One `<item>` of an RSS feed: its title and link text, decoded. */
export interface RssItem {
  readonly title: string;
  readonly link: string;
}

/** Limits for {@link readRssItems}. */
export interface RssLimits {
  /** Feed length in characters at most. Defaults to 5,000,000. */
  readonly maxChars?: number;
  /** Items read at most; later ones are ignored. Defaults to 1,000. */
  readonly maxItems?: number;
  /** Characters kept per title or link. Defaults to 1,000. */
  readonly maxFieldChars?: number;
}

/** What {@link readRssItems} read, or why it could not. */
export type RssResult =
  | {
      readonly ok: true;
      readonly items: readonly RssItem[];
      /** Whether reading stopped at `maxItems` with items left. */
      readonly itemCapped: boolean;
      /** Whether a DOCTYPE or other `<!` declaration was skipped. */
      readonly declarationSkipped: boolean;
    }
  | { readonly ok: false; readonly message: string };

const PREDEFINED: Readonly<Record<string, string>> = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" };

/**
 * Reads the `title` and `link` of each `<item>` in an RSS feed with one linear pass.
 * DOCTYPE and other `<!` declarations are skipped whole: no DTD is read and no entity
 * is defined, so only the five predefined entities and numeric character references
 * are decoded, and any other `&name;` stays as text. Comments, processing instructions
 * and CDATA are handled; a feed cut off part way returns the items closed before the cut.
 */
export function readRssItems(text: string, limits: RssLimits = {}): RssResult {
  const maxChars = limits.maxChars ?? 5_000_000;
  const maxItems = limits.maxItems ?? 1_000;
  const maxField = limits.maxFieldChars ?? 1_000;
  if (text.length > maxChars) return { ok: false, message: `feed over ${maxChars} characters` };
  const items: RssItem[] = [];
  let item: { title: string; link: string } | undefined;
  let field: 'title' | 'link' | undefined;
  let sawRoot = false;
  let declarationSkipped = false;
  let itemCapped = false;
  const append = (value: string): void => {
    if (item && field && item[field].length < maxField) item[field] = (item[field] + value).slice(0, maxField);
  };
  let pos = 0;
  while (pos < text.length) {
    const lt = text.indexOf('<', pos);
    if (lt < 0) break;
    if (field) append(decodeEntities(text.slice(pos, lt)));
    if (text.startsWith('<!--', lt)) {
      pos = after(text, '-->', lt + 4);
      continue;
    }
    if (text.startsWith('<![CDATA[', lt)) {
      const end = text.indexOf(']]>', lt + 9);
      if (field) append(text.slice(lt + 9, end < 0 ? text.length : end));
      pos = end < 0 ? text.length : end + 3;
      continue;
    }
    if (text.startsWith('<!', lt)) {
      declarationSkipped = true;
      pos = skipDeclaration(text, lt + 2);
      continue;
    }
    if (text.startsWith('<?', lt)) {
      pos = after(text, '?>', lt + 2);
      continue;
    }
    const gt = tagEnd(text, lt + 1);
    if (gt < 0) break;
    const tag = text.slice(lt + 1, gt);
    pos = gt + 1;
    const match = /^(\/?)([A-Za-z_][\w.:-]*)/.exec(tag);
    if (!match) continue;
    const closing = match[1] === '/';
    const name = (match[2] ?? '').toLowerCase().replace(/^.*:/, '');
    const selfClosing = tag.endsWith('/');
    if (name === 'rss' || name === 'rdf' || name === 'channel') sawRoot = true;
    if (name === 'item') {
      if (!closing && !selfClosing) {
        item = { title: '', link: '' };
        field = undefined;
      } else if (closing && item) {
        if (items.length >= maxItems) {
          itemCapped = true;
          break;
        }
        items.push({ title: item.title.trim(), link: item.link.trim() });
        item = undefined;
      }
      continue;
    }
    if (!item || (name !== 'title' && name !== 'link')) continue;
    if (closing) {
      if (field === name) field = undefined;
    } else if (!selfClosing) {
      field = name;
    }
  }
  if (!sawRoot) return { ok: false, message: 'no rss, rdf or channel element' };
  return { ok: true, items, itemCapped, declarationSkipped };
}

function after(text: string, marker: string, from: number): number {
  const end = text.indexOf(marker, from);
  return end < 0 ? text.length : end + marker.length;
}

/** Index of the `>` ending a tag that starts at `from`, skipping quoted attribute values; -1 if none. */
function tagEnd(text: string, from: number): number {
  let quote = '';
  for (let i = from; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) quote = '';
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '>') {
      return i;
    }
  }
  return -1;
}

/** Skips a `<!…>` declaration, including a `[…]` internal subset and quoted strings. */
function skipDeclaration(text: string, from: number): number {
  let depth = 0;
  let quote = '';
  for (let i = from; i < text.length; i++) {
    const ch = text[i];
    if (quote) {
      if (ch === quote) quote = '';
    } else if (ch === '"' || ch === "'") {
      quote = ch;
    } else if (ch === '[') {
      depth++;
    } else if (ch === ']') {
      depth = Math.max(0, depth - 1);
    } else if (ch === '>' && depth === 0) {
      return i + 1;
    }
  }
  return text.length;
}

/** Decodes the five predefined XML entities and numeric references; other entities stay as they are. */
export function decodeEntities(text: string): string {
  return text.replace(/&(#x[0-9a-fA-F]{1,6}|#[0-9]{1,7}|[A-Za-z]{2,4});/g, (whole, ref: string) => {
    if (ref.startsWith('#')) {
      const code = ref[1] === 'x' ? Number.parseInt(ref.slice(2), 16) : Number.parseInt(ref.slice(1), 10);
      const allowed = code > 0 && code <= 0x10ffff && !(code >= 0xd800 && code <= 0xdfff);
      return allowed ? String.fromCodePoint(code) : whole;
    }
    return Object.hasOwn(PREDEFINED, ref) ? (PREDEFINED[ref] ?? whole) : whole;
  });
}
