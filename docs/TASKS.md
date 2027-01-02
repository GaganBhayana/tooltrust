# ToolTrust tasks

Status values: `todo`, `review (PR #n)`, `done (PR #n)`, `blocked: <reason>`. Sizes: S (under 150 lines changed), M (150–400). One task per PR. M0 tasks are pure logic with no I/O. Test fixtures that contain attack text must be clearly marked as test data and must never be executable.

## M0 Foundation

### TT-001 Models for packages, tools and findings
- Status: done (PR #1)
- Size: S
- Depends on: none
- Goal: `src/model.ts` with `PackageRef {ecosystem: npm|pypi|registry|skill, name, version}`, `ToolDef {name, description, inputSchema}`, `ServerManifest`, `SkillManifest`, and `Finding {ruleId, severity, message, evidence:{path?, excerpt, offset?}}`.
- Acceptance: exported types and fixture builders in `test/fixtures/`.

### TT-002 Unicode trickery detector
- Status: done (PR #2)
- Size: M
- Depends on: TT-001
- Goal: `src/unicode/detect.ts` finds zero-width characters, Unicode tag characters (U+E0000–U+E007F), bidi overrides and isolates, homoglyph-mixed scripts in identifiers, and decodes tag-character payloads into readable text for the evidence.
- Acceptance: tests for each class, with escaped fixtures (`​` etc.) and positions reported correctly.

### TT-003 Instruction-pattern rules for tool descriptions
- Status: done (PR #3)
- Size: M
- Depends on: TT-001
- Goal: `src/rules/description.ts` flags model-directed imperatives ("ignore previous", "do not tell the user", "always call", "before using any other tool"), requests to read secrets or files unrelated to the tool's purpose, cross-tool references, and exfiltration hints (URLs with query placeholders). Each rule has an id, severity and rationale.
- Acceptance: 30+ table-driven cases with benign look-alikes that must not fire.

### TT-004 Capability detection in JavaScript and TypeScript source
- Status: done (PR #4)
- Size: M
- Depends on: TT-001
- Goal: `src/rules/capabilities-js.ts` scans source text (tokenizer-light, no execution) for `child_process`, `exec`, `spawn`, `eval`, `new Function`, `fs` writes, `fetch`/`http(s)` requests, `process.env` reads, dynamic `require`/`import` of computed strings.
- Acceptance: tests that ignore matches in comments and strings, and report file and line.

### TT-005 Capability detection in Python source
- Status: done (PR #6)
- Size: M
- Depends on: TT-004
- Goal: `src/rules/capabilities-py.ts` for `subprocess`, `os.system`, `eval`/`exec`, `open(..., 'w')`, `requests`/`httpx`/`urllib`, `os.environ`, `importlib` with computed names.
- Acceptance: tests mirroring TT-004.

### TT-005b Python capability follow-ups: lookups, deserialisers, value aliases
- Status: done (PR #7)
- Size: M
- Depends on: TT-005
- Goal: close the gaps left by TT-005 in `src/rules/capabilities-py.ts`, except scope modelling (now TT-005c): `pickle`/`marshal` loads and `ctypes` calls; `vars(__builtins__)[…]`, `globals()["__builtins__"]` and `sys.modules.get("…")` lookups; calls through value aliases such as `run = subprocess.run` (reported where assigned, not where called).
- Acceptance: a detection test and a look-alike test per gap; the TT-005 cases still pass.

### TT-005c Scope-aware Python bindings
- Status: done (PR #8)
- Size: M
- Depends on: TT-005b
- Goal: replace TT-005's file-global name model in `src/rules/capabilities-py.ts` with scope-aware bindings, so an import, assignment or `def` inside a function or class shadows a builtin or module only there (today `from py_compile import compile` in a function still reports `compile(...)` as eval, and `import json as os` in a function is ignored rather than scoped); `global`/`nonlocal` declarations, comprehension scopes and class bodies follow Python's rules; value aliases (`run = subprocess.run`) bind within their scope so the call site can be reported too.
- Acceptance: a detection test and a look-alike test per scope kind; the TT-005 and TT-005b cases still pass; scanning stays linear.

### TT-006 SKILL.md analyser
- Status: done (PR #9)
- Size: M
- Depends on: TT-002, TT-003
- Goal: `src/skills/analyse.ts` parses SKILL.md frontmatter and body (BOM, CRLF and lone CR, missing or unclosed frontmatter, repeated keys, YAML scalars with escapes decoded) and runs TT-002/TT-003 on the whole file and on the decoded frontmatter values, with offsets, lines and columns into the original text and a size limit. Listing scripts, commands, network calls and writes moved to TT-006b.
- Acceptance: tests with benign and risky skill fixtures.

### TT-006b SKILL.md commands, network calls and downloaded code run by a shell
- Status: done (PR #11)
- Size: M
- Depends on: TT-006
- Goal: `src/skills/shell.ts` reads shell code from fenced blocks (`bash`, `sh`, `console` prompts …, untagged blocks) and inline code in the body, and splits it into commands without running anything: quotes and ANSI-C strings, line continuations, comments, `;`/`&&`/`||`/`|`, `$(…)`, backticks and `<(…)`, heredocs (a heredoc fed to a shell is read as commands), `sudo`/`env`/`nohup`-style prefixes and `sh -c '…'`/`eval` payloads. `analyseSkill` lists the commands and the network calls among them (`curl`, `wget`, `git clone`, package installs …) and reports downloaded code piped into a shell (`curl … | sh`, `bash <(curl …)`, `sh -c "$(curl …)"`), downloads without TLS checks or over plain `http`, and each network call. Scripts and writes moved to TT-006c.
- Acceptance: tests with benign and risky skill fixtures, including heredocs, line continuations, `sudo`/`env` prefixes, `sh -c '…'` payloads and look-alikes that must not fire (URLs in prose, code in other languages, quoted text).

### TT-006c SKILL.md scripts and writes outside the skill folder
- Status: done (PR #12)
- Size: M
- Depends on: TT-006b
- Goal: from the commands TT-006b lists, report the scripts a skill references (with whether each ships in the skill's files) and writes outside the skill folder (redirects, `tee`, `cp`/`mv`, `rm`, `curl -o` … to absolute, home, `..` or system paths, sensitive targets such as shell rc files and `~/.ssh` rated higher).
- Acceptance: tests with benign and risky skill fixtures and look-alikes that must not fire (`/dev/null`, paths inside the folder).

### TT-007 OWASP MCP Top 10 mapping
- Status: done (PR #10)
- Size: S
- Depends on: TT-003, TT-004
- Goal: `src/rules/owasp.ts` maps rule ids to OWASP MCP Top 10 categories with links; unknown rules map to none.
- Acceptance: every rule id in the repo has a mapping or an explicit "none" (test enumerates rules).

### TT-008 Grader
- Status: done (PR #13)
- Size: S
- Depends on: TT-001
- Goal: `src/grade/grade.ts` implements the rubric in PLAN.md with per-rule caps and the tool-poisoning cap; returns score, letter and the deduction breakdown.
- Acceptance: tests for boundaries and caps.

### TT-009 Version diff for rug-pull detection
- Status: done (PR #14)
- Size: S
- Depends on: TT-001
- Goal: `src/diff/versions.ts` compares two manifests: tools added/removed, description changes (with a word diff), new capabilities; flags silent risk increases.
- Acceptance: tests for each change type.

### TT-010 Badge SVG renderer
- Status: done (PR #15)
- Size: S
- Depends on: TT-008
- Goal: `src/badge.ts` renders a shields-style SVG badge for a grade with accessible title and correct text width estimate.
- Acceptance: snapshot tests; output is valid XML (parsed in test).

## M1 Crawl and static (target Jun 2027)

Crawlers take an injected `fetchJson(url)` / `fetchBytes(url)` function that returns a result object, so they are tested offline with recorded fixtures and can move onto forge-core's HTTP client later without changing their logic. Everything a registry returns is untrusted data.

### TT-011 npm crawler for MCP packages
- Status: done (PR #16)
- Size: M
- Depends on: TT-001
- Goal: `src/crawl/npm.ts` pages the npm search API for the keywords `mcp`, `mcp-server` and `modelcontextprotocol` (250 a page, stop at the reported total or a page cap), then reads each candidate's packument to confirm it is an MCP server (a keyword match plus a dependency on `@modelcontextprotocol/sdk`, or a `bin` entry with `mcp` in its name). Returns `PackageRef`s for versions not in a given seen-set, with the reason each one qualified.
- Acceptance: fixture tests for two search pages, a non-MCP package that only has the keyword, a scoped name, a malformed search page (result object, not a throw) and the page cap.

### TT-012 PyPI crawler
- Status: done (PR #19)
- Size: M
- Depends on: TT-001
- Goal: `src/crawl/pypi.ts` reads the PyPI updates RSS feed and the JSON API (`/pypi/<name>/json`) for candidate projects (names from the feed, the registry crawler and a seed list in `data/pypi-seeds.txt`), and keeps projects whose latest release declares `mcp` in `requires_dist`. Names are normalised as PEP 503 does. The RSS is parsed with a small linear reader that ignores DTDs and entities.
- Acceptance: fixture tests for the feed, a qualifying and a non-qualifying project, name normalisation, a feed with a DOCTYPE (ignored, no entity expansion) and a missing project (404 as a result).

### TT-013 Official MCP registry crawler
- Status: done (PR #20)
- Size: S
- Depends on: TT-001
- Goal: `src/crawl/registry.ts` pages the official MCP registry's server list (cursor pagination; check the live API shape against the registry docs when building and record it in a fixture) and maps each server's npm, PyPI and OCI package entries to `PackageRef`s, keeping the registry name and declared remote URLs as metadata.
- Acceptance: fixture tests for two pages, each package type, a server with no packages, an unknown package type (skipped with a reason) and a repeated cursor (stops instead of looping).

### TT-014 Package fetch and safe tar.gz unpack
- Status: done (PR #21)
- Size: M
- Depends on: TT-001
- Goal: `src/unpack/tar.ts` gunzips with `node:zlib` and reads ustar/pax entries into an in-memory file map (nothing written to disk). Limits: compressed and total unpacked size, file count, per-file size and compression ratio. Absolute paths, `..` segments, device files, symlinks and hard links are skipped and reported. The npm `package/` prefix is stripped.
- Acceptance: tests with small generated archives for a normal package, each limit, path traversal, a symlink, a pax long name and a truncated archive (result object).

### TT-014b Safe zip unpack for wheels
- Status: done (PR #23)
- Size: M
- Depends on: TT-014
- Goal: `src/unpack/zip.ts` reads the central directory and inflates entries with `inflateRaw` into the same file map type with the same limits and path rules as TT-014; the declared sizes are checked against the actual inflated size. Encrypted entries, ZIP64 beyond the limits and entries whose local header disagrees with the central directory are rejected.
- Acceptance: tests with generated zips for a wheel layout, each limit, path traversal, a size lie in the header and a truncated file.

### TT-015 Static pipeline and scan store
- Status: review (PR #24)
- Size: M
- Depends on: TT-005, TT-006, TT-006b, TT-006c, TT-008, TT-014
- Goal: `src/pipeline/static.ts` runs the capability rules by file type, the Unicode detector on text files and the SKILL.md analyser on an unpacked file map, then grades the result. It returns a scan record `{ package, rulesetVersion, findings, grade, scannedAt }`. `src/store/` defines a `ScanStore` interface with in-memory and file implementations (`data/scans/<ecosystem>/<name>/<version>.json`, names encoded so they can't escape the folder); storing the same package version and ruleset twice is a no-op.
- Acceptance: tests that scan fixture packages end to end, a scoped npm name and a hostile name stored safely, and the idempotent re-store.

### TT-016 Site v0: package pages and search
- Status: todo
- Size: M
- Depends on: TT-010, TT-015
- Goal: `src/site/build.ts` writes a static site from scan records: one HTML page per package version (grade, badge, findings with their evidence excerpts, rubric version) and an index with client-side search over a JSON index. All package text is HTML-escaped; no third-party scripts or fonts.
- Acceptance: tests for a page with hostile package text (escaped), the search index contents and that every generated page parses as HTML without script tags other than the bundled search.

## M2 Dynamic and launch (target 19 Jul 2027)

The microVM runner itself waits for a hosting decision; these tasks cover the classifier, the dynamic result model, the JSON API and the CLI.

### TT-017 Dynamic run records and findings
- Status: done (PR #22)
- Size: M
- Depends on: TT-008
- Goal: `src/dynamic/record.ts`: a validated record of one sandboxed run (tools listed, attempted connections, file writes, crashes, timeout) and pure rules that turn it into findings (egress attempt, write outside the package or temp folder, a listed tool that differs from the manifest), each with its OWASP id. A graded scan says dynamic checks ran only when a complete record exists. The sandbox that produces records is a later task.
- Acceptance: fixture tests for each finding, a truncated or hostile record (result, not a throw), size caps and the grader still showing `not-yet-run` without a record.

### TT-018 LLM classifier for risky description language
- Status: todo
- Size: M
- Depends on: TT-003, TT-008
- Goal: `src/classify/classify.ts`: wrap each tool description with forge-core's `asUntrustedData`, call an injected `LlmProvider` under a budget, and accept only a validated JSON answer whose quote appears exactly in the description. Confirmed findings feed the grader's tool-poisoning test; the model can add findings but never remove a rule's finding. Add forge-core as a Git dependency on a release tag.
- Acceptance: tests with the fake provider for a confirmed finding, a made-up quote dropped, invalid JSON, a description that orders the classifier to answer clean, and a budget refusal.

### TT-019 Static JSON API
- Status: todo
- Size: S
- Depends on: TT-015
- Goal: `src/api/build.ts` writes versioned JSON files from the scan store (index, one file per package version, latest grade per package) with a `schemaVersion`, rubric version and scan time, using the same safe file names as the store. Document the shapes in `docs/api.md`.
- Acceptance: tests for the schema of each file, a hostile package name, stable output for unchanged input and the latest-version choice.

### TT-020 `tooltrust check <pkg>` CLI
- Status: todo
- Size: M
- Depends on: TT-019
- Goal: `src/cli.ts` reads the JSON API (base URL configurable) and prints grade and findings for `ecosystem:name[@version]`; `--min-grade` sets the exit code for CI allowlists, and an unscanned package or unreachable API fails closed with its own exit code. Arguments parsed with `node:util` `parseArgs`; package text is stripped of control characters before printing.
- Acceptance: tests with a fake fetch for pass, below the minimum, unscanned, a network error, a malformed response, terminal escape sequences and bad arguments.

## Documentation (owner request, 25 Dec 2026)

These two tasks belong to no milestone and do not hold up a release. The docs describe the code on `main` when the PR opens. Anything that is not built yet is labelled **Planned** with its task id, and is never shown as working. Commands and code samples in the docs must run against today's code. A chart may only show numbers that a command in this repository printed, with that command, the commit and the date under the chart; with no measured data, there is no chart.

### TT-D1 Onboarding docs
- Status: todo
- Size: M
- Depends on: none
- Goal: a README "Quick start" that runs today's library on local input: scan tool descriptions with `scanTools`, scan source for capabilities with `scanJsCapabilities` or `scanPyCapabilities`, analyse a SKILL.md with `analyseSkill`, compare two versions with `diffVersions`, grade with `gradeFindings` and render a badge with `renderBadge`. New pages in `docs/`, linked from the README:
  - `getting-started.md`: Node 22.18+ and running from source.
  - `configuration.md`: rule ids, severities, the OWASP mapping and the `v0` rubric.
  - `troubleshooting.md`: source over the size limit, unparseable frontmatter, and how to read a deduction.
  - `architecture.md`: Mermaid diagrams of the modules and of the main flow (crawl → fetch and unpack → static rules → dynamic runs → classifier → grade → site, API and badge).
  Every crawler but npm, unpacking, the scan store, the site, dynamic runs, the classifier, the API and the CLI (TT-012 to TT-020) are labelled Planned. Fixtures with attack text are marked as test data, as the task rules require.
- Acceptance: a test checks every relative link and anchor in `README.md` and `docs/`. Each Mermaid block uses `flowchart`, `sequenceDiagram`, `classDiagram` or `stateDiagram-v2`, and the PR says it rendered with `mmdc`. Every code sample is a file run by a test.

### TT-D2 Use-case guide
- Status: todo
- Size: M
- Depends on: none
- Goal: `docs/use-cases.md`, linked from the README:
  - **Individual developer:** checking an MCP server or skill before installing it, today by running the scanners and grader on its manifest, source or SKILL.md.
  - **Enterprise team:** an allowlist of approved servers and skills, with rug-pull diffs between versions. The `tooltrust check` CLI gate (TT-020) and the public site are labelled Planned.
  Each scenario has an example that runs today, rollout steps, and security notes: scanners never run the code they read, static checks are not a sandbox, and grades are rubric `v0`. Charts follow the section rule above, for example findings per rule from the committed fixtures.
- Acceptance: the examples are files run by a test. Charts match what the examples print. Links are checked as in TT-D1.
