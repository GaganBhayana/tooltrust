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
