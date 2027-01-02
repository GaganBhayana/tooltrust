/** ToolTrust: trust index for MCP servers and agent skills. */
export const VERSION = '0.0.0';

export * from './model.ts';
export * from './unicode/detect.ts';
export * from './rules/description.ts';
export * from './rules/owasp.ts';
export * from './rules/js-mask.ts';
// Only the shared types and limits; the reporting helpers stay internal to the scanners.
export type { Capability, CapabilityRule, CapabilityScanOptions } from './rules/capability-report.ts';
export { CAPABILITY_TOO_LONG_RULE, MAX_CAPABILITY_SOURCE_LENGTH } from './rules/capability-report.ts';
export * from './rules/capabilities-js.ts';
export * from './rules/py-lex.ts';
export * from './rules/capabilities-py.ts';
export * from './skills/frontmatter.ts';
export * from './skills/analyse.ts';
export * from './diff/versions.ts';
// Only the types the analysis returns; the shell reader stays internal to the analyser.
export type { NetworkKind } from './skills/network.ts';
export type { ShellSource } from './skills/shell.ts';
export type { WriteAction } from './skills/files.ts';
export type { PathPlace } from './skills/paths.ts';
export * from './grade/grade.ts';
export * from './badge.ts';
export type { FetchJson, FetchJsonResult, FetchProblem } from './crawl/fetch.ts';
export * from './crawl/npm.ts';
export type { FetchText, FetchTextResult } from './crawl/fetch.ts';
export * from './crawl/pypi.ts';
export type { RssItem, RssLimits, RssResult } from './crawl/rss.ts';
export { readRssItems } from './crawl/rss.ts';
export * from './crawl/registry.ts';
export type { FetchBytes, FetchBytesResult } from './crawl/fetch.ts';
export * from './unpack/files.ts';
export * from './unpack/tar.ts';
export * from './unpack/zip.ts';
export * from './unpack/fetch.ts';
export * from './dynamic/record.ts';
export * from './pipeline/static.ts';
export * from './store/store.ts';
export * from './store/file.ts';
