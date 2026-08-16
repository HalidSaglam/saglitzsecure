# Changelog

## Unreleased

- **The four skills now have an install path.** They were shipped inside the npm tarball
  (`files: [..., "skills", ...]`), and Claude Code never looks inside an npm tarball — so no user
  has ever received them, and no update path existed either. The supported mechanism is a plugin
  distributed through a marketplace, and this repository is now both: `.claude-plugin/plugin.json`
  declares the `saglitzsecure` plugin (the four skills load from the default `skills/` scan, and
  an inline `mcpServers` block configures the MCP server, so one install delivers both halves),
  and `.claude-plugin/marketplace.json` lists that plugin with `source: "./"`. The skills are
  invoked as `/saglitzsecure:security-audit` and friends; the plugin name is the namespace. The
  npm package is unchanged — `claude mcp add` still works and still delivers the tools alone.
  The MCP server is declared INLINE rather than in a `.mcp.json` at the plugin root, although
  both forms are documented. The plugin root here is the repository root, and Claude Code reads a
  root `.mcp.json` as a project-scoped config as well: with the plugin installed and the cwd
  inside this repository, the two registrations collide on the server name and the project one
  wins outright — the eight `mcp__plugin_saglitzsecure_saglitzsecure__*` tools disappear and
  `mcp__saglitzsecure__*` takes their place. Contributors would silently get different tool
  identifiers from every user, and any permission rule keyed to the plugin names would stop
  matching. Inline in `plugin.json` there is no project-scoped file to collide with.
- **Skill frontmatter completed against the current spec.** Every `SKILL.md` gained `license` and
  `compatibility` (the latter naming the MCP server the skill cannot work without). Both are
  Agent Skills spec fields, so the skills stay loadable outside Claude Code as well. No skill body
  changed. `allowed-tools` was deliberately NOT added: it GRANTS permission for the invoking turn
  rather than restricting anything, so it cannot sandbox a skill, and the one skill it would
  matter most for is `remediation` — which edits the user's code, and is the last place to remove
  an approval step. The tools themselves make no network request and execute nothing, so the
  prompt costs a keystroke and buys the user sight of what is about to run. A user who wants the
  approvals gone should add allow rules to their own permission settings, where they persist for
  the session instead of a single turn.
- **Two new drift checks.** `scripts/preflight-release.mjs` refuses to publish when
  `.claude-plugin/plugin.json` or a marketplace entry disagrees with the package version — the
  plugin `version` is what decides whether an installed user ever receives an update, so a stale
  one is not cosmetic. `packages/saglitzsecure/tests/plugin.test.ts` checks the manifests against
  what actually exists: the skill directories the manifest implies, each skill's frontmatter
  `name` against its directory name, a marketplace `source` that really contains a plugin manifest
  whose name matches the entry, the `mcpServers` key (the middle segment of every plugin tool
  identifier), and an MCP command whose final argument is a bin the published package declares.

## 0.3.0 — 2026-08-16

Everything a user reads is now English, and the two bins actually start. This release changes no
rule, no finding model and no report schema; what it changes is the language of the text that comes
out of the tool — and that text is data for anything that consumes it.

- **Fix: the CLI and the MCP server did nothing when installed.** Both entrypoints guarded their
  `main` with ``import.meta.url === `file://${process.argv[1]}` ``, a raw string comparison that
  was wrong on three independent counts. (1) npm installs a bin as a SYMLINK
  (`node_modules/.bin/saglitzsecure` → `../saglitzsecure/dist/cli.js`) and node does not resolve
  that symlink in `process.argv[1]`, while `import.meta.url` is always the real path — so through
  the symlink, which is the only route `npx saglitzsecure` and
  `npx -y --package=saglitzsecure saglitzsecure-mcp` ever take, the guard was false. (2) The
  template literal is string concatenation, not a URL constructor, so an install path containing a
  space, `&` or `#` failed the guard with no symlink involved at all — plain `node dist/cli.js`
  included. (3) On Windows ``  `file://${'C:\\…'}` `` can never equal `file:///C:/…`, so the guard
  was false there for every install method. `npx saglitzsecure scan .` printed nothing and exited
  0; `saglitzsecure-mcp` exited without answering `initialize`. Both looked like success from the
  outside, and running the file by its own path from a clean directory — the way it was tested —
  was the one shape that held, which is why every in-repo check stayed green. Both guards now
  resolve each side to a real path through `fileURLToPath` and `realpathSync`
  (`isDirectEntrypoint`), and `packages/saglitzsecure/tests/entrypoint.test.ts` spawns both bins
  through a symlink. **This affects 0.2.0, the only version published**: as installed from npm it
  does not run. The failure is npm-specific — pnpm and Yarn PnP run the same 0.2.0 tarball, since
  npm is the only one of the three that symlinks the bin — but npm is the install route this
  product documents.

- **Breaking change (text):** the knowledge base was rewritten in English. Every section's six
  headings changed — `## Kısa cevap` → `## Short answer`, `## Neden önemli` → `## Why it matters`,
  `## Doğru yapılandırma` → `## Correct configuration`, `## Sık yapılan hatalar` →
  `## Common mistakes`, `## Sınırlar` → `## Limits`, `## Kaynaklar` → `## Sources`. Anything
  consuming the `## Correct configuration` snippet or the `knowledgeLimits` text of a
  `remediation_plan` step — the fields are parsed out of the knowledge document by heading — now
  sees DIFFERENT TEXT. The field names, the JSON shape and the section ids are unchanged; only the
  prose behind them is new.
- Every user-facing string is English: MCP tool descriptions and schema descriptions, the CLI's
  help, report and error output, and the report writers' headings (`## Coverage statement`,
  `Files excluded by user configuration: N (patterns: ...)` and the rest). A consumer matching on
  the Turkish wording of a CLI or report line will no longer match.
- All four skills (`security-audit`, `secure-by-default`, `threat-modeling`, `remediation`) are
  English.
- `security_guide` now matches against an English corpus: topic search runs over English section
  titles and bodies. The diacritic fold (the dotless `ı`, the dotted `İ`, and `ğ ş ç ö ü`) was
  deliberately kept, so an ENGLISH topic typed on a Turkish keyboard or with caps lock still lands
  on the right section — `sessıon`, `ısolation`, `çors`, `süpply chain`, `TENANT ISOLATION` all
  resolve. What no longer resolves is a Turkish WORD: `yetkilendirme`, `kiracı` and `oturum`
  matched the old Turkish corpus and now match nothing, so `security_guide` answers with its
  "not in scope, here are the available titles" response rather than a section. The 0.2.0 note
  below about `kiraci` → `kiracı` describes the Turkish corpus and no longer holds.
- The Turkish alias table in `deep_review_protocol` (`yetkilendirme`, `kiracı`, `iş mantığı`,
  `çerez`, …) was deliberately kept. It behaves as it always did: it is a HINT appended to a
  refusal, not a resolution — `deep_review_protocol({ area: 'yetkilendirme' })` still returns
  `covered: false` with "Did you mean `authz`?", and only the canonical area names
  (`authz`, `tenant`, `business-logic`, `session`) are covered.
- Package descriptions, `server.json` and the READMEs are English. `@saglitz/security-core`'s
  description said "15-phase rule engine"; there are no phases — the registry holds exactly 15
  rules, and the text now says so.
- 0.2.0 was published to npm as the Turkish build. This is the first English release; there is no
  0.2.x English line and none is planned.

## 0.2.0 — 2026-08-15

Phase 1a: the remediation loop. Finding a finding is no longer the last step; the tool plans,
Claude applies, the tool proves.

- **Breaking change:** `Finding.fingerprint` is now MANDATORY and moved to a content-stable
  fingerprint (based on the evidence text rather than the line number). A consumer embedding `core`
  (such as SaglitzDesign) must raise its own version when moving to this release — no code
  comparing against old fingerprints produces the same result any more. This affects not only API
  consumers but also scan files written under `.saglitzsecure/scans/` BEFORE 0.2.0: such a file
  carrying a finding without a `fingerprint` is now loudly rejected by `loadScan` ("Could not read
  scan: ...") rather than silently crashing on an `undefined` key.
- Four new MCP tools (eight in total): `remediation_plan` (produces a knowledge-base-backed
  remediation plan; writes to no file), `verify_fixes` (rescans after a fix; separates the
  `closed`/`stillOpen`/`introduced` sets), `threat_model` (assets, trust boundaries, attacker
  model, target ASVS level) and `deep_review_protocol` (a strict audit protocol for the areas the
  engine cannot reach — authorization, tenant isolation, business logic, session).
- Two new skills (four in total): `threat-modeling` and `remediation`.
- Three new knowledge sections (eleven in total): the doctrine sections for the areas the engine
  cannot reach, which `threat_model` and `deep_review_protocol` rest on.
- `.saglitzsecure/scans/` no longer grows without bound: the 20 most recent scans and the one
  `last-scan.json` points at are kept, the rest are pruned automatically.
- SARIF output now carries `partialFingerprints`; the schema is still valid.
- `ScanReport` now carries `scanOptions` (`target`, `exclude`, `maxFileBytes`) — the options of the
  call that produced the scan. This is an additive field that changes the shape of `--format json`
  output: it exists so `verify_fixes` can rescan a baseline at the SAME scope (see the
  `verify_fixes` entry below). It is `undefined` in reports written BEFORE this field; that is not
  an error.
- `verify_fixes` now reproduces the baseline scan's `target`/`exclude`/`maxFileBytes` options (a
  baseline taken at a narrowed scope is no longer compared against a full default scan), marks a
  crashed rule (`hasRuleFailure`) on `closed` findings with `notProvenFixed`, and returns the
  verification scan's full `coverage` (`VerifyResult.coverage`, an additive field).
  `Finding.notProvenFixed` can now come from two separate causes — the evidence file was not read
  in this scan, OR the finding's rule crashed in this scan; both are named in `limitations`.
- `security_guide`'s topic search now correctly matches Turkish caps-lock input (the dotless `ı`
  included) and unaccented Turkish queries (`kiraci` → `kiracı`); id matching (the ids in
  `availableTopics`) also treats a space and a hyphen as equivalent (`"tenant isolation"` →
  `doctrine/tenant-isolation`).
- **Breaking change:** the `RemediationStep.breakingRisk` field was renamed to `knowledgeLimits`.
  The content did not change at all (the knowledge section's limits heading, as it stood — that
  heading was `## Sınırlar` at 0.2.0 and is `## Limits` from 0.3.0) — only the name was corrected
  to match what it carries: this field never said what the change might break or how to verify it,
  it said where the knowledge document's own scope ends. A real "this change might break X, verify
  it like Y" field does not exist in this release; that is separate work left to a later phase.

## 0.1.0 — 2026-08-14

Phase 0: static, parser-free security scanning.

- 15 rules: embedded secrets, unencrypted HTTP addresses, security headers (CSP, HSTS,
  X-Content-Type-Options, frame protection), cookie flags, CORS, lock file presence and Apple
  platform configuration (App Transport Security, permission purpose strings).
- Two faces: the `saglitzsecure` CLI (`scan`, `explain`, `knowledge --freshness`) and the
  `saglitzsecure-mcp` MCP server (`scan_project`, `explain_finding`, `security_guide`,
  `knowledge_freshness`).
- An 8-section, dated, primary-sourced knowledge base; every rule is tied to a section.
- JSON, Markdown and schema-validated SARIF 2.1.0 output formats.
