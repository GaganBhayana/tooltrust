# ToolTrust plan

**Check the grade before you give an agent your keys.**

ToolTrust is a public, continuously updated trust index for MCP servers and agent skills. It crawls registries, runs static and sandboxed dynamic checks, and publishes A–F grades, README badges, a JSON API and a CLI for CI allowlists.

## Why

Agents install MCP servers and skills with broad powers (shell, files, network, credentials). 2026 saw dozens of MCP CVEs and tool-poisoning attacks. There are many one-off scanners, but no always-on public scorecard, the way OpenSSF Scorecard or Socket.dev work for packages.

## Functional requirements

MVP (launch 19 Jul 2027):

1. **Crawl:** the official MCP registry, npm and PyPI packages that declare MCP servers, and public skill repos and marketplaces; queue every new version.
2. **Static checks** on source and manifests:
   - capabilities: shell execution, filesystem writes, network egress, environment and credential reads;
   - tool descriptions: hidden or invisible instructions (zero-width characters, Unicode tag characters, bidi overrides), imperative instructions aimed at the model, cross-tool references ("before using any other tool…"), over-broad claims;
   - secrets handling and logging of inputs;
   - SKILL.md: scripts it runs, network calls, file writes outside its folder;
   - mapping to the OWASP MCP Top 10.
3. **Dynamic checks** (popular or changed packages): start the server in an isolated microVM with egress denied and logged, list tools, fuzz inputs, record attempted connections and file writes.
4. **LLM classifier** for risky description language, with every finding linked to the exact text.
5. **Grades:** A–F per version from a published, versioned rubric; a public page per package; README badge; JSON API; `tooltrust check <pkg>` CLI for CI.
6. **Rug-pull alerts:** diff tool descriptions and capabilities between versions; flag silent changes.

Later: an MCP server agents can query before installing; maintainer appeals and verified-publisher status; SARIF export; org allowlist sync.

## Non-functional requirements

| Area | Requirement |
| --- | --- |
| Isolation | Every dynamic run in a throwaway microVM; no secrets; default-deny egress |
| Transparency | Open rubric, versioned rules, reproducible scan records |
| Scale | 20,000+ packages; rescan each new version within 24 h |
| Cost | Under $150 a month at launch |
| Responsible disclosure | 7-day private notice to maintainers before publishing critical findings |

## Architecture

```
crawlers ─► package queue ─► fetch + unpack ─► static analysers ─► (dynamic sandbox for selected) ─► LLM classifier ─► grader ─► store ─► site + API + badges
```

Pure logic in `src/manifest/`, `src/rules/`, `src/unicode/`, `src/skills/`, `src/grade/`, `src/diff/`; crawlers and sandbox on forge-core.

The SKILL.md analyser (`src/skills/`) reads frontmatter with a small YAML subset of its own (plain, quoted and block scalars, nested values kept as text) rather than a YAML dependency: skill metadata needs no more, and a linear reader that never throws is safer on hostile input. Frontmatter values are scanned both as written and as YAML decodes them, so escapes such as `"\u202E"` cannot hide text.

Shell code in a SKILL.md body is read the same way, with a small Bash reader of its own (`src/skills/shell.ts`) rather than a shell parser dependency: it never runs anything, understands the quoting, substitutions, heredocs, prefixes (`sudo`, `env` …) and `sh -c`/`eval` payloads that hide what runs, and stops at a nesting limit, reporting where (`skill.shell-too-deep`) so nesting cannot hide code. Shell-tagged blocks are read in full; untagged blocks and inline code only where a line looks like a command, so prose in code spans does not count. The commands and network calls are listed for the site, and downloaded code run by a shell is reported high.

From the same commands, `src/skills/files.ts` lists the scripts a skill runs (a path run as a command, or a file given to a shell, interpreter or runner such as `uv run`) and, given the skill's file list, whether each ships with it; a script that does not, or that sits outside the folder, is `skill.script-missing` (medium; low for a plain relative path such as `./gradlew`, which may be a file of the project the skill works in rather than a missing skill file). Writes, moves, deletes and permission changes (redirections, `tee`, `cp`/`mv`/`ln`/`install`, `rm`, `mkdir`, `sed -i`, `perl -i`, `curl -o`, `wget -O`, `tar -C`, `unzip -d`, `git clone <dir>`, `crontab`) are placed by `src/skills/paths.ts` after resolving `..` (macOS `/private/etc`, case-insensitive `/Users` and `C:\Users\…` place like `/etc` and home): inside the folder (relative paths, `{baseDir}`), a temporary folder (low), home, above the folder or elsewhere (medium), or sensitive (shell startup files, `~/.ssh`, credentials, agent settings, autostart and cron locations, `/etc/sudoers` …: high, critical as root); a recursive delete, `chmod -R` or `chown -R` of `/`, a home folder, `/home` or a top-level system folder (or everything in one, `/*`) is critical. Streams such as `/dev/null` and paths that start with a variable are not reported, since the reader cannot place them.

Rug pulls are found by `src/diff/versions.ts`, which compares two versions of a server: tools added, removed or changed (names compared exactly, so a look-alike rename shows as a removal and an addition; a repeated name is paired by position), a word diff of each changed description (longest common subsequence over the changed middle, shown as one replacement when the two sides multiply past 250,000 words), new and removed top-level input parameters, other schema changes, and capabilities and environment variables gained or lost. A risk increase is a new capability, a new credential-like environment variable (a whole name segment such as `KEY`, `TOKEN`, `SECRET`, `PASS` or `PAT`, or `DATABASE_URL`; `KEYBOARD_LAYOUT` is not one), a description or Unicode rule that fires more often on a tool's new description than its old one, or a new tool or parameter. It is *silent*, and reported as a `diff.silent-*` finding, when the version number does not signal it: the first three need a breaking bump (major, minor while the major is 0, or any bump while major and minor are both 0, as `^` ranges read it), a new tool or parameter needs at least a minor bump; an equal version, pre-release label change, downgrade or unparseable version (such as a commit hash) signals nothing. Capabilities are compared only when both versions' source was scanned. Signalled increases are still listed for the package page.

Package archives are unpacked in memory, never on disk. `src/unpack/tar.ts` (`unpackTarGz`, `unpackNpmTarball`) gunzips with `node:zlib` under an output cap and reads ustar, pax and GNU long-name entries into a map of relative path to bytes. Limits (`DEFAULT_UNPACK_LIMITS`): 50 MiB compressed, 200 MiB unpacked, 20,000 entries other than directories (kept or skipped), 32 MiB a file, and a stream at most 100 times the archive size once it passes 1 MiB; a limit, a bad checksum or a truncated archive fails the whole unpack, so a scan never runs on part of a package. A scanner must see at least the files the installer writes, so the reader follows node-tar (npm's extractor) where node-tar and Python's tarfile agree, and fails as `corrupt` wherever tar readers would frame entries differently: node-tar skips only the header block of an entry it rejects and reads the data as more headers, so a signed checksum, a link name on a non-link, a link without a target, an empty name, a single zero block followed by entries, a link, device or old-style (`name/`) directory with a body, a pax `size` before an unsupported type, a global pax `size`/`path`/`linkpath`, two pax or long-name headers for one entry, a pax value with a newline or NUL, and pax or long-name bodies over 1 MiB all fail. Directories have no body; Solaris `X` is read as pax and old GNU `N` as a long name; the ustar prefix needs the POSIX magic and version. `unpackNpmTarball` strips the first raw path segment whatever it is, as npm (`strip: 1`) does, and skips files outside a folder as `top-level`. Absolute paths, `..` segments, backslashes, control characters, symlinks, hard links, devices and other entry types are skipped and listed (npm strips a leading `/` and installs such a file, so later steps should treat a skipped absolute path as a finding); a repeated path keeps the last copy, as extraction would. `fetchTarGz` downloads over `https:` only, from an allow-listed host (`DEFAULT_ARCHIVE_HOSTS`: the npm registry and PyPI's file host) with no credentials or port, through an injected `FetchBytes` that must stop at the compressed limit and check redirects the same way, and checks an optional SRI `integrity` (npm's `dist.integrity`) before unpacking.

Wheels are zips, read by `src/unpack/zip.ts` (`unpackZip`, `unpackWheel`) into the same file map with the same limits and path rules. pip extracts wheels with Python's `zipfile`, so the reader follows it and fails wherever it or another reader could see different files: the end record is found as `zipfile` finds it (the last 22 bytes with an empty comment, else the last signature in the final 64 KiB) and its comment must end the file; the central directory must end at the end record (`zipfile` reads it from there and shifts every offset by any gap, so a prefix the offsets do not count is `corrupt`) and its entries must fill its stated size and count exactly; names are UTF-8 when the flag says so and code page 437 otherwise, as `zipfile` decodes them, and a NUL in a name (where `zipfile` cuts it) or invalid UTF-8 is `corrupt`; every local header must repeat its entry's name, method, encryption, UTF-8 and data-descriptor flags, and its CRC and sizes unless a data descriptor follows (then they may be zero); the entries, in offset order, must fill every byte before the directory with no prefix, gap or overlap, each followed only by its data descriptor when flag bit 3 says one follows (12, 16, 20 or 24 bytes, matching the directory's CRC and sizes), because a reader that walks local headers in order, as streaming unzips such as uv's do, would extract an entry hidden in unlisted bytes; and each file must inflate to exactly its declared size and CRC-32. ZIP64 (any 0xFFFF/0xFFFFFFFF field or a ZIP64 locator), encryption and patch data, methods other than stored and deflate (bzip2 and lzma included, which pip could still install), multi-disk archives and the Info-ZIP Unicode Path extra field (which Python 3.12+ uses as the name and older readers ignore) are `unsupported`; with the default limits a wheel that truly needs ZIP64 is over them anyway. Directories are dropped (one with a body is `corrupt`). The Unix mode is ignored: pip copies every member's bytes into a regular file whatever its mode, so an entry marked as a symlink or device is kept as a file (skipping it would hide code pip installs, such as an `__init__.py` or `.pth` file). Absolute, `..`, backslash and control-character names are skipped and listed as for tar.

Dynamic runs are read as records (`src/dynamic/record.ts`); the microVM sandbox that writes them is not built yet (planned). `parseRunRecordJson`/`parseRunRecord` validate a stored `tooltrust-dynamic-v1` record (package, times, `complete`, `timedOut`, package and temp folders, tools listed, connections tried, paths written, crashes) under caps (2 MiB of JSON, 500 tools, 2,000 connections, 2,000 writes, 100 crashes, 16,384 characters a string); a record over a cap (a list or a string) is refused as `too-large`, never cut down; errors name the field without quoting it; a package or temp folder that is the root is refused, since it would allow every write. `dynamicFindings` reports `dynamic.egress-attempt` (high, one per non-loopback host, case folded, and port), `dynamic.write-outside` (high, a path outside the package and temp folders after resolving `..`; `/dev/null` and the standard streams are fine) and, given the published manifest, `dynamic.tool-mismatch` (medium, a listed tool that is new or whose description differs, checked for every distinct name and description, so a repeated name cannot hide a changed copy). Excerpts and paths show invisible and bidi characters as `<U+XXXX>` and control and line-break characters as spaces, cut to 200 code points. `dynamicStatus` is `run` only for a complete record, so the grade shows `not-yet-run` without one.

## Grading rubric (v0 draft)

Start at 100; deductions by finding severity (critical −40, high −20, medium −8, low −2), capped per rule; any confirmed tool-poisoning text caps the grade at D; unknown dynamic behaviour shows "not yet run" rather than guessing. A ≥ 90, B ≥ 80, C ≥ 65, D ≥ 50, else F.

The grader (`src/grade/grade.ts`, `gradeFindings`) implements this rubric as `v0` and records the version with every grade:

- Each rule costs the points of its most severe finding, once (info costs nothing); different rules add up. How often a rule fires depends on layout, not risk (the capability scanners report one finding per line, so the same code split over two lines would otherwise cost twice), so a second finding of the same rule is listed with its count but costs nothing more.
- Until the LLM classifier confirms findings, "confirmed tool poisoning" means a high or critical finding whose rule maps to OWASP MCP03:2025 (Tool Poisoning); callers can pass their own test. It caps the score at 64, the top of D, and the rule ids are listed with the grade.
- The score floor is 0. Rules are graded by the severity on each finding, so new rules need no grader change.
- Dynamic checks are reported as `not-yet-run` unless the caller says they ran.

The badge renderer (`src/badge.ts`, `renderBadge`) draws shields.io's flat style without a dependency. Text widths are estimated from DejaVu Sans advance widths at 11px (a table of the printable ASCII widths; an accented letter counts as its base, a non-spacing mark as nothing, anything else, spacing and enclosing marks included, as a full em), and each text carries `textLength`, so the boxes fit whichever font in `Verdana, Geneva, DejaVu Sans` the viewer has. `textLength` cannot squeeze a single grapheme cluster, and some characters are wider than an em, so the label is also clipped to its box: an untrusted label never draws over the grade. The ids inside the SVG come from a hash of its content, so different badges inlined on one page do not share a clip path.

## Milestones

| Milestone | Target | Scope |
| --- | --- | --- |
| M0 Foundation | Feb–May 2027 (rotation) | Manifest and tool-description models, Unicode trickery detector, instruction-pattern rules, capability detection from source, SKILL.md analyser, rubric + grader, version diff |
| M1 Crawl + static | Jun 2027 | Crawlers, unpacking, static pipeline, storage, site v0 |
| M2 Dynamic + launch | 19 Jul 2027 | microVM sandbox runs, classifier, badges, API, CLI, launch |
