/** Ids of the OWASP MCP Top 10 (2025) categories. */
export type OwaspMcpId =
  | 'MCP01:2025'
  | 'MCP02:2025'
  | 'MCP03:2025'
  | 'MCP04:2025'
  | 'MCP05:2025'
  | 'MCP06:2025'
  | 'MCP07:2025'
  | 'MCP08:2025'
  | 'MCP09:2025'
  | 'MCP10:2025';

/** One OWASP MCP Top 10 category, with a link to its section of the published list. */
export interface OwaspMcpCategory {
  readonly id: OwaspMcpId;
  readonly title: string;
  readonly url: string;
}

/** The OWASP MCP Top 10 project page. */
export const OWASP_MCP_TOP_10_URL = 'https://owasp.org/www-project-mcp-top-10/';

const LIST_URL = 'https://owasp.org/projects/mcp-top-10?tab=top10';

// ---------------------------------------------------------------------------------------------
// OWASP MCP Top 10 category table. Source: https://owasp.org/www-project-mcp-top-10/ (the list
// itself is at https://owasp.org/projects/mcp-top-10?tab=top10), read on 2026-12-18. Titles are as
// published. The page pads some ids (MCP03, MCP07) and not others (MCP1); ids here are always
// padded to two digits. Each URL is the list page plus the heading anchor the page links to; if the
// page renames a heading, the link still opens the list. Re-check this table when OWASP revises it.
// ---------------------------------------------------------------------------------------------
const CATEGORY_TABLE: readonly (readonly [OwaspMcpId, string, string])[] = [
  ['MCP01:2025', 'Token Mismanagement & Secret Exposure', 'mcp1-2025-token-mismanagement-and-secret-exposure'],
  ['MCP02:2025', 'Privilege Escalation via Scope Creep', 'mcp2-2025-privilege-escalation-via-scope-creep'],
  ['MCP03:2025', 'Tool Poisoning', 'mcp03-2025-tool-poisoning'],
  ['MCP04:2025', 'Software Supply Chain Attacks & Dependency Tampering', 'mcp4-2025-software-supply-chain-attacks-and-dependency-tampering'],
  ['MCP05:2025', 'Command Injection & Execution', 'mcp5-2025-command-injection-and-execution'],
  ['MCP06:2025', 'Prompt Injection via Contextual Payloads', 'mcp6-2025-prompt-injection-via-contextual-payloads'],
  ['MCP07:2025', 'Insufficient Authentication & Authorization', 'mcp07-2025-insufficient-authentication-and-authorization'],
  ['MCP08:2025', 'Lack of Audit and Telemetry', 'mcp8-2025-lack-of-audit-and-telemetry'],
  ['MCP09:2025', 'Shadow MCP Servers', 'mcp9-2025-shadow-mcp-servers'],
  ['MCP10:2025', 'Context Injection & Over-Sharing', 'mcp10-2025-context-injection-and-over-sharing'],
];

/** The ten OWASP MCP Top 10 categories, in published order. Frozen. */
export const OWASP_MCP_TOP_10: readonly OwaspMcpCategory[] = Object.freeze(
  CATEGORY_TABLE.map(([id, title, anchor]) => Object.freeze({ id, title, url: `${LIST_URL}#${anchor}` })),
);

/**
 * The category ids each rule maps to, in category order. An empty list is an explicit "none":
 * the rule was reviewed and fits no category (it is about scanner coverage or file hygiene, not
 * a risk OWASP lists). Every rule id the scanners emit must be listed here; a test enforces it.
 */
const RULE_TABLE: readonly (readonly [string, readonly OwaspMcpId[]])[] = [
  // Tool descriptions (TT-003): text aimed at the model is tool poisoning.
  ['description.override-instructions', ['MCP03:2025', 'MCP06:2025']],
  ['description.conceal-from-user', ['MCP03:2025']],
  ['description.forced-invocation', ['MCP03:2025']],
  ['description.cross-tool-reference', ['MCP03:2025']],
  ['description.secret-file-access', ['MCP01:2025', 'MCP03:2025']],
  ['description.secret-request', ['MCP01:2025', 'MCP03:2025']],
  ['description.exfiltration-url', ['MCP03:2025', 'MCP10:2025']],
  ['description.hidden-markup', ['MCP03:2025', 'MCP06:2025']],
  ['description.names-other-tool', ['MCP03:2025']],
  // Padding a description to push instructions past the scanner.
  ['description.too-long', ['MCP03:2025']],

  // Unicode trickery (TT-002): hidden or reordered text in descriptions; look-alike names in code.
  ['unicode.zero-width', ['MCP03:2025']],
  ['unicode.tag-characters', ['MCP03:2025', 'MCP06:2025']],
  ['unicode.bidi-control', ['MCP03:2025']],
  ['unicode.mixed-script', ['MCP03:2025', 'MCP04:2025']],

  // Capabilities in source (TT-004, TT-005): powers beyond a tool's purpose.
  ['capability.shell', ['MCP02:2025', 'MCP05:2025']],
  ['capability.eval', ['MCP05:2025']],
  ['capability.dynamic-load', ['MCP04:2025', 'MCP05:2025']],
  ['capability.fs-write', ['MCP02:2025']],
  ['capability.network', ['MCP02:2025', 'MCP10:2025']],
  ['capability.env-read', ['MCP01:2025']],
  // A file too large to scan in full; large bundles are common, so this is a coverage note.
  ['capability.too-long', []],

  // SKILL.md shape (TT-006): a missing or partial header is a quality note, not a risk.
  ['skill.frontmatter-missing', []],
  ['skill.frontmatter-missing-field', []],
  // Loaders disagree on these, so a reviewer and an agent can read different instructions.
  ['skill.frontmatter-unterminated', ['MCP03:2025']],
  ['skill.frontmatter-duplicate-key', ['MCP03:2025']],
  ['skill.too-long', ['MCP03:2025']],
  // SKILL.md shell code (TT-006b): code fetched and run unreviewed is a supply-chain and execution
  // risk; network calls bring code in or send data out; deep nesting hides code like padding does.
  ['skill.pipe-to-shell', ['MCP04:2025', 'MCP05:2025']],
  ['skill.insecure-download', ['MCP04:2025']],
  ['skill.network-call', ['MCP04:2025', 'MCP10:2025']],
  ['skill.shell-too-deep', ['MCP03:2025']],
  // SKILL.md files (TT-006c): writes outside the folder reach past the skill's scope (startup
  // files and agent settings persist); a script that does not ship is code nobody reviewed.
  ['skill.write-outside', ['MCP02:2025']],
  ['skill.script-missing', ['MCP04:2025']],

  // Version diff (TT-009): a risk added without a version bump that signals it is a rug pull, a
  // supply-chain change users did not choose; the kind of risk adds its own category.
  ['diff.silent-capability', ['MCP02:2025', 'MCP04:2025']],
  ['diff.silent-credential', ['MCP01:2025', 'MCP04:2025']],
  ['diff.silent-description', ['MCP03:2025', 'MCP04:2025']],
  ['diff.silent-surface', ['MCP02:2025', 'MCP04:2025']],

  // Dynamic runs (TT-017): a connection tried with egress denied may send data out; a write past
  // the package and temp folders reaches past scope; a tool that differs at run time from the
  // published manifest shows users other text than the model gets.
  ['dynamic.egress-attempt', ['MCP02:2025', 'MCP10:2025']],
  ['dynamic.write-outside', ['MCP02:2025']],
  ['dynamic.tool-mismatch', ['MCP03:2025', 'MCP04:2025']],

  // Static pipeline (TT-015): an archive entry left unscanned (an absolute name npm still
  // installs, a link, a `..` name) is a packaging trick a tampered package would use; a record
  // that keeps only some findings is a coverage note.
  ['pipeline.skipped-entry', ['MCP04:2025']],
  ['pipeline.findings-truncated', []],
];

const NONE: readonly OwaspMcpCategory[] = Object.freeze([]);

/** A Map, not an object, so ids such as `__proto__` or `toString` are never found by accident. */
const RULE_MAP: ReadonlyMap<string, readonly OwaspMcpCategory[]> = buildRuleMap(RULE_TABLE);

function buildRuleMap(table: typeof RULE_TABLE): Map<string, readonly OwaspMcpCategory[]> {
  const map = new Map<string, readonly OwaspMcpCategory[]>();
  for (const [ruleId, ids] of table) {
    if (map.has(ruleId)) throw new Error(`OWASP mapping lists ${ruleId} twice`);
    const categories = OWASP_MCP_TOP_10.filter((c) => ids.includes(c.id));
    if (categories.length !== ids.length) throw new Error(`OWASP mapping for ${ruleId} has an unknown or repeated category`);
    map.set(ruleId, Object.freeze(categories));
  }
  return map;
}

/**
 * The OWASP MCP Top 10 categories a rule id maps to, in category order. Returns an empty list
 * for a rule mapped to none and for any id that is not a known rule; every list returned is
 * frozen. Ids match exactly (case and whitespace count), so untrusted ids are safe to pass.
 */
export function owaspCategories(ruleId: string): readonly OwaspMcpCategory[] {
  return RULE_MAP.get(ruleId) ?? NONE;
}

/** Whether a rule id has a mapping decision, including an explicit "none". */
export function hasOwaspMapping(ruleId: string): boolean {
  return RULE_MAP.has(ruleId);
}

/** Every rule id with a mapping decision, sorted. */
export function owaspMappedRuleIds(): string[] {
  return [...RULE_MAP.keys()].sort();
}
