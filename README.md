# ToolTrust

**Check the grade before you give an agent your keys.**

A public trust index for MCP servers and agent skills: continuous static and sandboxed checks, A-F grades, README badges, a JSON API and a CLI for CI allowlists.

> Status: pre-alpha, built in public. Follow progress in [docs/TASKS.md](docs/TASKS.md); the full plan is in [docs/PLAN.md](docs/PLAN.md).

## Standards

Every rule id maps to the [OWASP MCP Top 10](https://owasp.org/www-project-mcp-top-10/) categories it evidences, or explicitly to none: `owaspCategories('capability.shell')` returns MCP02:2025 and MCP05:2025 with links. The table is in `src/rules/owasp.ts`, and a test fails when a rule has no mapping.

## Grades

`gradeFindings(findings)` turns a version's findings into a 0–100 score, an A–F letter and a per-rule deduction breakdown, using the published rubric in [docs/PLAN.md](docs/PLAN.md#grading-rubric-v0-draft) (version `v0`). Confirmed tool-poisoning text caps the grade at D.

## Badges

`renderBadge(grade, { label?, showScore? })` renders a shields.io-style SVG badge for a grade (`tooltrust | A`, or `A (94)` with the score), coloured from green for A to red for F, and a grey `not graded` badge for `undefined`. The SVG has `role="img"` and a title that spells the grade out (`tooltrust: grade A, score 94 of 100`) for screen readers. A label taken from a package name is treated as untrusted: invisible and bidi characters are dropped before it is escaped, and it is clipped to its box so it cannot draw over the grade.

## Crawling

`crawlNpm({ fetchJson, seen })` finds MCP server versions on npm: it pages the search API for the keywords `mcp`, `mcp-server` and `modelcontextprotocol`, reads each candidate's packument, and keeps versions whose own keywords match and that either depend on `@modelcontextprotocol/sdk` or have a `bin` with `mcp` in its name, each with the reason it qualified. Versions already in `seen` are left out. The fetcher is injected (it must cap body size and time out), registry data is validated as untrusted, and anything skipped comes back in `problems` instead of a throw.

`crawlPypi({ fetchJson, fetchText, seeds, registryNames, seen })` finds MCP servers on PyPI: it reads project names from PyPI's updates and new-projects RSS feeds, the registry crawler and the seed list in `data/pypi-seeds.txt` (`parsePypiSeeds`), normalises them as PEP 503 does, reads each project once through the JSON API and keeps projects whose latest release requires `mcp` (not only under an extra). The feed is read by `readRssItems`, a linear reader that skips DOCTYPEs and never expands entities. A 404 and every other index problem come back in `problems`.

`crawlRegistry({ fetchJson, seen })` pages the official MCP registry's server list (`/v0/servers`, by `metadata.nextCursor`) and maps each server's npm, PyPI and OCI package entries to refs (OCI images use the new `oci` ecosystem), keeping the registry name and declared http(s) remotes. A server with remotes but no usable packages gets one `registry` ref. Unknown package types and invalid identifiers are skipped with a reason, entries marked `deleted` are left out, and paging stops on a repeated cursor, a failed page or the page cap.

## Scanning and storing

`scanStatic(ref, files, { skipped, now })` runs the static checks on an unpacked package (the file map from `unpackNpmTarball` or `unpackWheel`) and returns a scan record: `{ package, rulesetVersion, findings, grade, scannedAt, coverage }`. The capability rules read JavaScript, TypeScript and Python files (by extension, shebang, the npm `main` and `bin` targets, and the `import` lines of `.pth` files), the SKILL.md analyser reads every `SKILL.md` with the files of its folder, and the Unicode detector reads every other UTF-8 text file. Entries the unpacker skipped are reported. Nothing in the package is run.

A `ScanStore` keeps one record per package version. `FileScanStore('data/scans')` writes `data/scans/<ecosystem>/<name>/<version>.json` with names percent-encoded by `encodeSegment`, so no name can leave the folder or clash with another; `MemoryScanStore` is for tests. Storing a version again with the same ruleset is a no-op (`unchanged`); a new ruleset replaces the record.

## Development

Requires Node 22.18 or newer. No build step is needed for development: Node runs the TypeScript sources directly.

```sh
npm install
npm run check   # type-check + tests
```

## How this project is built

Work is planned in [docs/TASKS.md](docs/TASKS.md) and delivered in small, reviewed pull requests by an autonomous Claude pipeline that the owner supervises. See [oss-autopilot](https://github.com/GaganBhayana/oss-autopilot). AI involvement is disclosed on every commit.

## License

Apache-2.0
