# Changelog

## Unreleased

### A `SameSite` default is not a `SameSite` policy

- **`doctrine/session-and-cookies` credited the default with closing the CSRF
  scenario it was illustrating.** The sentence read: "The `SameSite=Lax` default
  prevents the cookie from being attached to cross-site `POST` requests and closes
  this scenario." Both halves overreach, and rfc6265bis-22 says so directly.

  An absent `SameSite` is enforced "equivalent to `Lax`" — but the draft then
  carves out `Lax-allowing-unsafe`, which a user agent MAY apply **only to cookies
  that did not explicitly specify a `SameSite` attribute**, and SHOULD restrict to
  cookies "created recently" ("a cookie age of 2 minutes or less to be a reasonable
  limit"). Inside that window a defaulted cookie *is* sent on a cross-site `POST`.
  A session cookie belonging to someone who just logged in is exactly a cookie
  created in the last two minutes, and the document's own worked example is exactly
  a cross-site `POST` — so the default left open the case the example is about.
  Separately, MDN: "Some browsers use `Lax` as the default value if `SameSite` is
  not specified" — so the default is not even universally applied.

  The section now says that writing the attribute out is what takes a cookie out of
  the exception, and the third entry under `## Limits` names the two-minute window
  instead of the vague "have differed between browsers and between versions" it
  carried before. The rule itself needed no change: it already fires on an absent
  `sameSite`, and this is the reason it should.

- `draft-ietf-httpbis-rfc6265bis-22` and MDN's `Set-Cookie` page are now cited
  sources. The datatracker state was re-read: the draft is past the IESG and sitting
  in the RFC Editor queue in final review, not "in IESG review" as `## Sources`
  said. `updated` moves to 2026-08-28.

- **`doctrine/supply-chain` was re-checked and needed no change.** GHSA-pjwm-rvh2-c87w
  still states CVE-2021-4229, affected `0.7.29`/`0.8.0`/`1.0.0`, patched
  `0.7.30`/`0.8.1`/`1.0.1` — exactly what the document says. Only that source's
  `checked` date moves.

### The tests were never typechecked

Development gates only; nothing in this section reaches the published tarball.

- **`tsc --build` compiles `src` alone, and vitest strips types without checking
  them.** Between them, the test suite had no type gate at all: a test could
  construct a `Finding` missing a required field, or read a property no longer on
  the type, and still go green — asserting about a shape the product does not
  produce. Turning the check on found 27 errors, in 7 of the suite's 31 files.

  None of the 27 was a live test bug, and the accounting says why. Fifteen were
  `noUncheckedIndexedAccess` on a `list[0]` that is never in fact empty — had it
  been, the test would have thrown, not passed. Eight were fixtures built before a
  field became required (`Finding.fingerprint`, `KnowledgeDoc.rawBody`), handing
  objects to functions that do not read those fields. Two were the `ajv` import
  below and two were a stale `@ts-expect-error` and the untyped `.mjs` behind it.
  So the suite was honestly green: the gate is worth having for the next one, not
  for these.

- **New: `npm run typecheck`**, backed by `packages/saglitzsecure/tsconfig.tests.json`,
  which typechecks `tests` and `src` together with `noEmit`. It runs in
  `scripts/preflight-release.mjs` between the build and the suite, so a release
  cannot ship tests that do not typecheck, and in CI on every push.

- **`scripts/*.mjs` are now typed at their consumers.** The tests project sets
  `allowJs` (without `checkJs`: the dev scripts stay deliberately untyped inside),
  so `core-boundary.mjs`'s JSDoc now flows into
  `packages/saglitzsecure/tests/core-boundary.test.ts` instead of arriving as
  `any` behind a `@ts-expect-error`. Passing `{ coreDir: 123 }` is now an error at
  the call site.

- **`first(list, what)`** (`packages/saglitzsecure/tests/helpers.ts`) replaces the
  seven unchecked `list[0]` reaches those fifteen errors sat on. It names what was
  missing — `expected at least one remediation step, got an empty list` — instead
  of throwing a `TypeError` about
  whichever property the next line happened to read. It has its own test, because
  a helper that returned `undefined` rather than throwing would turn every
  assertion reading through it vacuous.

- **`ajv` is imported by its named export.** `import Ajv from 'ajv'` typed as the
  module namespace under `NodeNext` and was not constructable; the class works at
  runtime, which is why the SARIF schema tests passed regardless.

### Nothing verified a push

- **New: `.github/workflows/ci.yml`.** There was no CI. The build, the types and
  the suite ran only on a developer's machine, and the release gate ran only at
  `npm publish` — by which point a broken commit is already on master and npm has
  refused to republish the version it went out under.

  `verify` builds, typechecks and tests on Node 20 (the floor in `engines`, which
  is what `npx saglitzsecure` runs on for anyone who has not upgraded) and Node 22.
  `release-gate` runs `node scripts/preflight-release.mjs` verbatim — no
  `--skip-build`, which would also skip the version-constant, tool-count and
  `exports`-target checks and make the job a weaker gate than the one a release
  passes.

- **New: `.github/workflows/audit.yml`.** The release gate fails on a known
  vulnerability in a production dependency, and CI now runs that gate on every
  push — but both are triggered by our activity, and an advisory is published on
  someone else's schedule. This runs `npm audit --omit=dev` daily.

## 0.5.0 — 2026-08-18

### A raw `Set-Cookie` is judged by its own string, and a binding by its own code

- **A flagless session cookie no longer scans clean because of the code next to it.** A
  `Set-Cookie` header was inspected through a fixed 600-character lookahead that ran past the
  end of the string, and every site was tested against *both* the header spellings and the
  object spellings. Together those meant an unrelated object literal — not even a cookie call
  — could satisfy a header that carried no flags at all:

  ```js
  res.setHeader('Set-Cookie', 'session=abc; Path=/');
  const cookieDefaults = { httpOnly: true, secure: true, sameSite: 'lax' };
  ```

  That reported nothing. It now reports `Missing flags: httpOnly, secure, sameSite.` at
  `high`. This was a silent false negative on session theft and it predates every recent
  change to this rule.

  Both halves are fixed. A `Set-Cookie` site is now delimited by **the value expression
  itself** — everything up to the `,` or `)` that ends the argument, with string contents
  skipped so a `)` inside the cookie cannot end it early — and each site kind is judged only
  by its own spellings. Concatenated values keep working
  (`'session=' + token + '; HttpOnly; Secure; SameSite=Lax'` still scans clean), and a value
  that cannot be delimited is **not reported**, which is the refusal the object path has had
  since 0.1 and the header path never did: it truncated at 600 characters and judged the
  truncation.

- **A commented-out cookie binding is no longer read as code.** A leftover
  `// const store = await cookies();` above an unrelated `Map` called `store` used to produce
  a `high` finding on the `Map`. Lines whose first characters are `//` are now ignored when
  the two-step form is looked for.

  That rule is the whole of it, deliberately. It is line-local: it cannot look past the line
  it is on and has no state that crosses a newline. A `//` that *follows* code on the same
  line is **not** ignored, because telling that apart from a `//` inside a string
  (`'https://example.com'`) means knowing where strings begin and end — and a scanner that
  tries to know that is a scanner that can be made to go quiet. This one cannot.

- **What it still cannot tell apart, all of it in the finding's `limitations`:** an example of
  the two-step form written inside a string, a template literal, a block comment or a trailing
  `//` comment is read as though it were code — so a file that stores the recommended block as
  data is a candidate for this finding. Neither is block scope modelled (a rebound `store`
  still counts), nor which symbol came from the module (`import { headers } from
  'next/headers'` beside your own `cookies` satisfies the import test).

  Every one of those can make the rule say something about code that is not cookie code. None
  of them can make it stay quiet about code that is, which is the direction that matters.

### A cookie flag has three states, and the scanner no longer flags its own advice

- **`secure: process.env.NODE_ENV === 'production'` is no longer reported as missing.** The
  flag table demanded a literal `true`, so the environment-gated form was read as absent —
  and that form is the one `doctrine/session-and-cookies` explicitly recommends, in the very
  block `remediation_plan` hands you as the safe code to paste. The loop this release exists
  to deliver could not close on the tool's own advice: you applied the fix, re-scanned, and
  `verify_fixes` reported a fresh `Missing flags: secure.` against the code the tool had just
  given you. Measured on a fixture through a real MCP session, before and after:

  | | after applying the returned snippet |
  |---|---|
  | before | `closed: [missing secure, sameSite]`, `introduced: [missing secure]` |
  | now | `closed: [missing secure, sameSite]`, `introduced: []` |

  A regression test now runs the cookie rule over **every block the knowledge base declares as
  safe code**, and requires zero findings. It reads the corpus rather than a copy of it, so a
  block that starts failing fails the build — whichever side changed.

- **A flag now has three states rather than two, and the third is reported at `tentative`.**

  - a literal `true` (and, for `secure` only, `process.env.NODE_ENV === 'production'` in
    either operand order) — satisfied, nothing is said;
  - the key absent, **or written as a literal `false`** — genuinely missing, reported exactly
    as before, at `firm`;
  - the key present with a computed value (`secure: isProd`, `sameSite: mode`) — **not
    determined**. This tool does not evaluate expressions, so it reports the fact rather than
    a verdict: *"Set from a computed value, which this tool does not evaluate — not
    determined: secure."* at `tentative` confidence, which does not close the CI gate unless
    you pass `--fail-on-tentative`.

  Loosening the flag to bare presence would have been the easy fix and wrong in the other
  direction: `secure: false` would have read as hardened. A finding that mixes a genuinely
  absent flag with an undetermined one stays `firm` and names both — certainty about the one
  is not diluted by uncertainty about the other. Severity is unchanged by any of this:
  severity is the cost if the flag really is absent, confidence is whether it is.

- **`sameSite: false` is now reported.** It was not. That row of the table matched on presence
  alone, so `sameSite: false` — which in Express means "do not send the attribute at all" —
  passed as satisfied. It now satisfies on the values that actually set the attribute
  (`'lax'`, `'strict'`, `'none'`, and `true`, which Express maps to `Strict`), reports a
  literal `false`, and leaves a computed value undetermined like the other two. **This is a
  tightening: code that scanned clean may now produce a finding.**

- **The allowance does not reach a raw `Set-Cookie` finding.** The environment-gated form is
  read as satisfying `secure` only where cookie options are actually written — in a call's
  argument list — never at a raw header. So this reports, and reports all three:

  ```js
  res.setHeader('Set-Cookie', 'session=abc; Path=/');
  const cookieDefaults = { httpOnly: true, secure: process.env.NODE_ENV === 'production' };
  ```

- **The finding's `limitations` say all of this**, including the one exception for
  `NODE_ENV === 'production'`, what the binding match can and cannot separate, and the
  direction in which each imprecision fails.

### Cookies written the way Next.js documents them are seen at last

- **`const store = await cookies(); store.set(…)` now produces a finding.** It did not before,
  on any Next.js project. `config/cookie-missing-secure-httponly-samesite` knew exactly one
  `next/headers` spelling — the chained `cookies().set(…)` — and `cookies()` has returned a
  Promise since Next.js 15, so that spelling cannot be written on a current Next.js at all.
  Next's own reference page writes every example in two steps, and so does this tool's own
  `doctrine/session-and-cookies`: the tool could not see the very form it tells you to write.
  A Next.js repository with an unflagged session cookie scanned clean.

  Recognised now, in addition to everything recognised before: `(await cookies()).set(…)`, and
  `.set(…)` on any identifier the same file binds `cookies()` to — `const store = await
  cookies()`, `let jar = cookies()`, with or without a type annotation. All of these are also
  read by the idiom detector, so a finding on any of them gets the Next.js block as its
  remediation snippet rather than the whole knowledge section.

- **A bare `.set(` still earns nothing.** `.set(` is one of the most common method calls in
  JavaScript, and a scanner that flagged `Map`, `Set`, `URLSearchParams`, `Headers` or a state
  setter would be worse than one with a blind spot. Two things must hold in the same file: it
  **imports** `next/headers` — the specifier following `from`, `import` or `require`, not
  merely appearing somewhere — and the identifier is one that file assigns `cookies()` to.
  That is a syntactic binding and it is not claimed to be more. What it cannot see is written
  into the finding's own `limitations`: bindings are matched by name across the file rather
  than per block scope, and a store obtained some other way — destructured, passed in as a
  parameter, returned by your own wrapper — is not recognised at all.

- **The `next/headers` two-step form is only looked for in a file that IMPORTS the module.**
  The specifier has to follow `from`, `import` or `require`; a `'next/headers'` string sitting
  anywhere else no longer opens the gate. **This takes findings away: a file that merely names
  the module — `const APIS = ['res.cookie', 'next/headers'];` — used to have its `.set(...)`
  calls examined and no longer does.** It is the only change in this release that reports less
  than before, and it is deliberate: the alternative is a two-step finding on any file that
  mentions the module in a list, a comment or a piece of prose.

  A `/* … */` comment between the pieces is tolerated, so the ordinary Next.js/webpack dynamic
  import is recognised:

  ```js
  const { cookies } = await import(/* webpackChunkName: "h" */ 'next/headers');
  import { cookies } from /* the module */ 'next/headers';
  ```

  It is also, for the same reason, the one way this rule can go quiet on real code.
  **Thirteen of fifteen import spellings tested are recognised.** The two that are not:

  ```js
  // a line comment between the keyword and the specifier
  import { cookies } from // the module
    'next/headers';

  // an indirection through a variable
  const req = createRequire(import.meta.url);
  const { cookies } = req('next/headers');
  ```

  The first is deliberate rather than merely unimplemented. Tolerating a line comment there
  needs a pattern whose end can move, and that made this check **exponential** — about 3× per
  comment line, reaching 19 seconds on a 530-byte file whose comment lines end in two spaces.
  A scan would simply never return. The spelling is exotic and the construct is not safe, so
  the construct is gone. The second would mean tracking what `req` was bound to.

  Both are named in the finding's `limitations` rather than guessed at. Every other cookie
  spelling — `res.cookie`, `cookies().set`, `cookieStore.set` and the rest — does not go
  through this test and is unaffected.

- **The `cookieApi` idiom value `cookies().set` is now `next/headers`.** The field is shown to
  you (`change.idiom` says "cookie idiom: …", `change.snippetSelectedFor` names the value), and
  naming an API by a spelling your project cannot use — and that the snippet you are handed
  does not use either — was a wrong statement about your code. The other five values are
  unchanged, because for those the spelling really is the API. `cookieStore.set(…)` with no
  binding behind it is still reported as itself: that is the browser's `CookieStore`, a
  different API that happens to share the name Next's examples give their variable.

  If you read `snippetSelectedFor` or `idiom` programmatically, this is the one value that
  moved. The marker in `doctrine/session-and-cookies` moved with it.

### `remediation_plan` returns the safe code in your project's own idiom

- **A project that writes `res.cookie` now gets `res.cookie`; one that writes its cookies
  through `next/headers` gets that form.** Until now every project received the same `## Correct configuration`
  section, byte-for-byte — the plan reported which cookie API it had detected and then handed
  back code written in a different one. The two are now the same answer.

  The selection is not a guess. A knowledge document **declares** which of its blocks is written
  for which project fact, with a marker that never reaches you — the knowledge loader hands out
  the presentable body by default, so `explain_finding`, `security_guide`,
  `saglitzsecure explain` and every step's `rationale.text` are marker-free without having to
  ask:

  ```md
  <!-- idiom: cookieApi=res.cookie -->
  Express / Node — setting the cookie directly:
  ```

  `cookieApi` is a field the detector fills in and `res.cookie` is a value it can actually
  produce; a corpus test holds every marker to both. When exactly one declared block names a
  value your project carries, that block — its prose lead-in included — becomes
  `change.snippet`. When none does, or more than one does, you get the whole section exactly as
  before, and the existing note still says the code is generic and has to be adapted. Nothing is
  ever chosen for being the closest match.

- **New field: `change.snippetSelectedFor`.** Present only when a block was selected, naming the
  fact and value that drove the choice (`{ "fact": "cookieApi", "value": "res.cookie" }`). This
  is the field that claims the code fits your project.

  **`change.tailored` means exactly what it meant before** — "at least one real fact about this
  project was read", never "this snippet fits this project". It was not widened to cover the new
  capability; a separate claim got a separate field.

  A selected snippet is **one block of the section, not the section.** What the document says
  around it — a rule the block assumes, a second step such as regenerating the session id, the
  shape of the header on the wire — is not in the reply. The whole section stays one call away
  and the step names the route: `rationale.knowledgeId`, which `security_guide` and
  `explain_finding` return in full.

- **How far this reaches today.** One knowledge document carries markers —
  `doctrine/session-and-cookies` — so one rule,
  `config/cookie-missing-secure-httponly-samesite`, can produce a selected snippet. The other
  fourteen rules (`secret/*`, `header/*`, `transport/*`, `deps/*`, `config/cors-*` and the Apple
  rules) still return the whole section for every project, exactly as before. That is the
  honest reach: the promise is kept for the case the design names, and no further.

- **A marker may only key on a fact as fine-grained as a finding, and that is enforced.** Each
  fact carries a `grain`. `cookieApi` is `'file'` — it is counted across your source, so it
  tracks how your code actually writes cookies. `framework`, `packageManager`,
  `headerConfigFile` and `envExampleFile` are `'project'`: read once for the whole repository,
  and a marker keyed on one is refused by both the validator and the selector.

  This rule cost a round. `web/cors-and-cross-origin` was marked on `framework` and then
  unmarked: its Express and Next.js blocks *are* two idioms of one answer, but a Next.js
  repository containing an Express server is ordinary, and there a CORS finding in
  `src/server.ts` was answered with a Route Handler. The declaration was exact and the grain was
  wrong. Separating those variants needs a file-level fact or a rule-aware selector — separate
  work, not a marker.

  The other nine unmarked documents mostly hold the steps of one answer rather than alternative
  idioms.

## 0.4.0 — 2026-08-16

### Breaking: one package instead of two

- **`@saglitz/security-core` is retired; everything ships as `saglitzsecure`.** npm showed two
  entries for one product. Nobody installed the second on purpose — it arrived as a dependency —
  but two entries read as two things to choose between, and the choice was never real. The rule
  engine, the finding model and the JSON/Markdown/SARIF writers now live at
  `packages/saglitzsecure/src/core/` and ship inside the one package.

  **If you depend on `@saglitz/security-core`:** remove it from your `dependencies`, add
  `saglitzsecure`, and change the import specifier — nothing else.

  ```diff
  - import { allRules, runRules } from '@saglitz/security-core';
  + import { allRules, runRules } from 'saglitzsecure/core';
  ```

  Every named export is unchanged, in name and in shape. The `saglitzsecure/core` subpath carries
  the engine alone: importing it pulls in no MCP server, no CLI and no YAML parser. There is no
  0.4.0 of `@saglitz/security-core`; 0.3.0 is its last version and it will not be updated.

  Users of the CLI (`npx saglitzsecure scan .`), of the MCP server, or of the Claude Code plugin
  need to do nothing. `@saglitz/security-core` was never a documented entry point for them.

- **The split's two guarantees are now tested, not merely structural.** `packages/core` bought
  exactly two things, both of which npm enforced for free: the rule engine has one permitted
  runtime dependency (`zod`), and it knows nothing about MCP, the CLI or any other face of the
  tool. With the package wall gone, `packages/saglitzsecure/tests/core-boundary.test.ts` is the
  wall. It parses every file under `src/core/` with the TypeScript compiler's own parser and reads
  the module specifiers out of the AST — imports, `export … from`, `import type`, dynamic
  `import()`, `require()` — then refuses anything that is not `zod` or an allowlisted node builtin,
  or that resolves outside `src/core/`. A dynamic specifier that is not a literal string is refused
  too, since it is a hole the check cannot see through. It also pins the direction of travel the
  other way: the CLI and MCP faces may enter the engine only through `src/core/index.ts`, so the
  engine's public surface stays a decision rather than an accident of file layout. The test carries
  its own negative controls — fixtures importing the MCP SDK, `yaml`, a module outside the engine,
  `node:child_process` and `node:http`, each asserted to be caught — so it cannot pass by scanning
  nothing.

- **The rule engine may now use three node builtins and no others.** `node:crypto` (finding
  fingerprints), `node:fs/promises` and `node:path` (the discovery layer walking the tree).
  Everything else — `node:child_process`, `node:http`, `node:vm`, workers — fails the boundary
  check. This is stricter than anything the two-package split ever enforced: builtins are not npm
  dependencies, so no package.json and no dependency graph ever had an opinion about them. For a
  tool that reads other people's source, the part that does the reading being unable to execute
  anything or open a socket is a property worth being able to state, so it is now true rather than
  merely claimed.

- **`scripts/preflight-release.mjs`: the two-package checks were re-expressed, not deleted.** The
  version-lock step no longer has two versions to compare; it now checks that the one version is
  valid semver, that the workspace still holds exactly one package, and that no dependency on
  `@saglitz/security-core` has crept back. The `files`-array check gained a sibling that verifies
  every target in the new `exports` map exists — a broken subpath export produces no npm warning at
  all and fails only in the consumer's `import`. And the old "core's runtime dependencies must be
  exactly `{ zod }`" check, which read a package.json field, was replaced by the boundary analyser
  above, which reads the code: a package.json can claim `{ zod }` while the source imports `yaml`.
  Note that with one package the old check would now be actively wrong — `yaml` and
  `@modelcontextprotocol/sdk` are legitimate dependencies of the merged package, so a check derived
  from that field would permit both inside the engine. The permitted list is a literal.

- **`RELEASING.md` gained a post-publish retirement step.** Collapsing the packages in this
  repository does not remove the second entry from the registry — `@saglitz/security-core` remains
  live and installable until someone runs `npm deprecate` on it. That command, with a message
  pointing at `saglitzsecure/core`, is now step 5 of the release sequence, together with the
  long-outstanding re-deprecation of `saglitzsecure@0.2.0` in English.

- **`saglitzsecure` gains an `exports` map.** `.` (unchanged), `./core` (new) and `./package.json`.
  Deep paths into `dist/` that were previously reachable by accident are no longer importable.

### Also in this release

These landed after 0.3.0 was cut and go out with 0.4.0.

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
