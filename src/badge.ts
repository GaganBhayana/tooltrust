import { createHash } from 'node:crypto';
import { GRADE_BOUNDARIES } from './grade/grade.ts';
import type { Grade, GradeLetter } from './grade/grade.ts';

/** Label shown on the left of a badge unless the caller gives one. */
export const DEFAULT_BADGE_LABEL = 'tooltrust';

/** Longest label kept, in characters; a longer one is cut and ends with `…`. */
export const MAX_BADGE_LABEL_LENGTH = 48;

/** Font size the widths are estimated for, in pixels, as on shields.io badges. */
export const BADGE_FONT_SIZE = 11;

/** Message colours, shields.io's named colours from brightgreen to red. */
export const BADGE_COLORS: Readonly<Record<GradeLetter | 'none', string>> = Object.freeze({
  A: '#4c1',
  B: '#97ca00',
  C: '#dfb317',
  D: '#fe7d37',
  F: '#e05d44',
  none: '#9f9f9f',
});

/** Options for {@link renderBadge}. */
export interface BadgeOptions {
  /** Left-hand text; defaults to `tooltrust`. Cleaned of control and invisible characters, cut to {@link MAX_BADGE_LABEL_LENGTH}. */
  readonly label?: string;
  /** Show the score next to the letter (`A (94)`). Defaults to false. */
  readonly showScore?: boolean;
}

/**
 * Advance widths of DejaVu Sans for U+0020 to U+007E, in font units (2048 per em). DejaVu
 * Sans is in the badge's font list, and its widths match Verdana's (the first font, which
 * shields.io measures with) to within a few percent.
 */
const ASCII_WIDTHS = [
  651, 821, 942, 1716, 1303, 1946, 1597, 563, 799, 799, 1024, 1716, 651, 739, 651, 690, 1303, 1303, 1303, 1303, 1303,
  1303, 1303, 1303, 1303, 1303, 690, 690, 1716, 1716, 1716, 1087, 2048, 1401, 1405, 1430, 1577, 1294, 1178, 1587, 1540,
  604, 604, 1343, 1141, 1767, 1532, 1612, 1235, 1612, 1423, 1300, 1251, 1499, 1401, 2025, 1403, 1251, 1403, 799, 690,
  799, 1716, 1024, 1024, 1255, 1300, 1126, 1300, 1260, 721, 1300, 1298, 569, 569, 1186, 569, 1995, 1298, 1253, 1300,
  1300, 842, 1067, 803, 1298, 1212, 1675, 1212, 1212, 1075, 1303, 690, 1303, 1716,
];
const UNITS_PER_EM = 2048;
const PADDING = 5;
const HEIGHT = 20;
const LETTERS = new Set<string>([...GRADE_BOUNDARIES.map(([letter]) => letter), 'F']);

/**
 * Estimated width in pixels of `text` at 11px. ASCII uses DejaVu Sans's advance widths, an
 * accented letter (`é`) counts as its base letter, a non-spacing mark as nothing (as an em when
 * it starts the text, where renderers draw it on a dotted circle), and any other character,
 * spacing and enclosing marks included, as a full em. Most text errs wide, but some characters
 * are wider than an em, so {@link renderBadge} also clips the label to its box.
 */
export function badgeTextWidth(text: string): number {
  const units = [...text].reduce((sum, char, index) => sum + charUnits(char, index === 0), 0);
  return (units * BADGE_FONT_SIZE) / UNITS_PER_EM;
}

/** Width of one code point in font units, as {@link badgeTextWidth} counts it. */
function charUnits(char: string, first: boolean): number {
  if (/\p{Mn}/u.test(char)) return first ? UNITS_PER_EM : 0;
  // Decomposed only to find the ASCII base of a precomposed letter: a Hangul syllable splits into jamo, which are letters.
  const [base = '', ...marks] = char.normalize('NFD');
  const code = base.codePointAt(0) ?? 0;
  const ascii = code >= 0x20 && code <= 0x7e && marks.every((mark) => /\p{Mn}/u.test(mark));
  return (ascii ? ASCII_WIDTHS[code - 0x20] : undefined) ?? UNITS_PER_EM;
}

/**
 * Renders a shields.io-style flat SVG badge for a grade, for READMEs and package pages: the
 * label on grey, the letter on its grade colour, with `role="img"`, an `aria-label` and a
 * `<title>` that spell the grade out (`tooltrust: grade A, score 94 of 100`). `undefined`
 * renders a grey `not graded` badge. Box widths come from {@link badgeTextWidth}, and each
 * text carries a `textLength`, so the layout is the same whichever font the viewer has. The
 * label is untrusted text: control, format (bidi, zero-width) and other invisible characters
 * are dropped or turned into spaces before it is escaped, and it is clipped to its box, so a
 * label wider than estimated cannot draw over the grade. Throws a `RangeError` for a letter
 * that is not A–F or a score that is not a whole number from 0 to 100.
 */
export function renderBadge(grade: Pick<Grade, 'letter' | 'score'> | undefined, options: BadgeOptions = {}): string {
  const label = cleanLabel(options.label);
  const { message, colour, description } = badgeMessage(grade, options.showScore === true);
  const title = escapeXml(`${label}: ${description}`);
  const left = boxFor(label);
  const right = boxFor(message);
  const width = left.width + right.width;
  // Ids from the badge's own content: badges inlined on one page must not share a clip path of
  // another width, while identical badges sharing identical definitions is harmless.
  const id = `tt-${createHash('sha256').update(JSON.stringify([label, message, colour, width])).digest('hex').slice(0, 10)}`;
  return [
    `<svg xmlns="http://www.w3.org/2000/svg" width="${width}" height="${HEIGHT}" role="img" aria-label="${title}">`,
    `<title>${title}</title>`,
    `<linearGradient id="${id}-s" x2="0" y2="100%"><stop offset="0" stop-color="#bbb" stop-opacity=".1"/><stop offset="1" stop-opacity=".1"/></linearGradient>`,
    `<clipPath id="${id}-r"><rect width="${width}" height="${HEIGHT}" rx="3" fill="#fff"/></clipPath>`,
    `<g clip-path="url(#${id}-r)"><rect width="${left.width}" height="${HEIGHT}" fill="#555"/><rect x="${left.width}" width="${right.width}" height="${HEIGHT}" fill="${colour}"/><rect width="${width}" height="${HEIGHT}" fill="url(#${id}-s)"/></g>`,
    `<clipPath id="${id}-l"><rect width="${left.width}" height="${HEIGHT}"/></clipPath>`,
    '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" text-rendering="geometricPrecision" font-size="110">',
    `<g clip-path="url(#${id}-l)">`,
    ...textPair(label, left, 0),
    '</g>',
    ...textPair(message, right, left.width),
    '</g>',
    '</svg>',
    '',
  ].join('\n');
}

/** The message, its colour and the words the title uses for it. */
function badgeMessage(
  grade: Pick<Grade, 'letter' | 'score'> | undefined,
  showScore: boolean,
): { readonly message: string; readonly colour: string; readonly description: string } {
  if (grade === undefined) return { message: 'not graded', colour: BADGE_COLORS.none, description: 'not graded yet' };
  const { letter, score } = grade;
  if (!LETTERS.has(letter)) throw new RangeError(`letter must be A, B, C, D or F, got ${JSON.stringify(String(letter).slice(0, 20))}`);
  if (!Number.isInteger(score) || score < 0 || score > 100) throw new RangeError(`score must be a whole number from 0 to 100, got ${String(score)}`);
  return {
    message: showScore ? `${letter} (${score})` : letter,
    colour: BADGE_COLORS[letter],
    description: `grade ${letter}, score ${score} of 100`,
  };
}

/** Box width (text plus padding) and text width, both whole pixels. */
function boxFor(text: string): { readonly width: number; readonly text: number } {
  const textWidth = Math.ceil(badgeTextWidth(text));
  return { width: textWidth + 2 * PADDING, text: textWidth };
}

/** The shadow and the text, drawn at ten times the size and scaled down, as shields.io does for crisp text. */
function textPair(text: string, box: { readonly width: number; readonly text: number }, x: number): string[] {
  const centre = (x + box.width / 2) * 10;
  const length = box.text * 10;
  const escaped = escapeXml(text);
  return [
    `<text aria-hidden="true" x="${centre}" y="150" fill="#010101" fill-opacity=".3" transform="scale(.1)" textLength="${length}">${escaped}</text>`,
    `<text x="${centre}" y="140" transform="scale(.1)" fill="#fff" textLength="${length}">${escaped}</text>`,
  ];
}

/**
 * The label to show: format and other invisible characters (bidi controls, zero-width
 * characters, tag characters, private-use characters, lone surrogates, noncharacters) dropped, line breaks, tabs and
 * other spaces turned into one space, trimmed, and cut to {@link MAX_BADGE_LABEL_LENGTH}
 * characters. An empty result falls back to the default label.
 */
function cleanLabel(label: string | undefined): string {
  if (label === undefined) return DEFAULT_BADGE_LABEL;
  const visible = String(label)
    .replace(/[\p{Cf}\p{Cs}\p{Co}\p{Noncharacter_Code_Point}]/gu, '')
    .replace(/[\p{Cc}\p{Z}]+/gu, ' ')
    .trim();
  const chars = [...visible];
  if (chars.length === 0) return DEFAULT_BADGE_LABEL;
  return chars.length <= MAX_BADGE_LABEL_LENGTH ? visible : `${chars.slice(0, MAX_BADGE_LABEL_LENGTH - 1).join('').trimEnd()}…`;
}

const ENTITIES: Readonly<Record<string, string>> = { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&apos;' };

function escapeXml(text: string): string {
  return text.replace(/[&<>"']/g, (c) => ENTITIES[c] ?? c);
}
