# Publishing

A SaglitzSecure release stands in three places, and all three must agree:

| Where | What | The cost of drift |
| --- | --- | --- |
| **npm — `saglitzsecure`** | the one package the user installs (CLI + MCP server + rule engine) | the user gets old code |
| **MCP Registry** | the registry where clients find us | the card describes a version nobody can install |
| **The Claude Code plugin** (`.claude-plugin/`) | the second distribution channel: skills + the MCP server | a stale `version` means installed users never receive the update at all |

Up to 0.3.0 there were **two** npm packages — `saglitzsecure` and `@saglitz/security-core` — with a
publish ordering between them that npm could not notice on its own, and most of this file was about
getting that ordering right. 0.4.0 collapsed them into one package, so that hazard is gone: there
is no cross-package pin left to drift, and `core` no longer has to be published first. What the
split was buying — the rule engine's `zod`-only dependency budget and its ignorance of the CLI and
MCP surfaces — did not go away with it; it moved into
`packages/saglitzsecure/tests/core-boundary.test.ts` and step 4 of the preflight, both of which read
the engine's actual imports.

This repository does not yet have automation that publishes with a single command (SaglitzDesign's
`npm version` + tag push + GitHub Actions chain); releases are cut by hand from the owner's machine.
This file keeps SaglitzDesign's three gates (build+test, verify by packing and installing, version
consistency), but the trigger is the manually followed sequence below.
`scripts/preflight-release.mjs` enforces the consistency ITSELF, so even if this sequence is
followed wrongly, it is caught at the pre-publish gate.

## The sequence

### 1. Raise the version

In four files, by hand:

1. `packages/saglitzsecure/package.json` → `"version"`.
2. `server.json` → the root `"version"` AND `packages[0].version` (the npm package entry).
3. `.claude-plugin/plugin.json` → `"version"`.
4. `.claude-plugin/marketplace.json` → the `version` on the `saglitzsecure` plugin entry.

Add a section for the new version to `CHANGELOG.md` — what changed, briefly.

**Check that the version is not already taken on npm before you start.** `preflight-release.mjs`
checks version CONSISTENCY, not AVAILABILITY: it will happily approve a release at a version that
already exists in the registry, and the collision surfaces only when `npm publish` refuses. Run:

```bash
npm view saglitzsecure versions --json
```

### 1b. Grep for every mechanism this release replaced — and for the COUNTS it changed

For each mechanism you removed, renamed or rewrote in this cycle, grep for its NAME before you
tag, not after. **Search the tests as well as the shipped text**: a stale sentence in a test's
own comment is as wrong as one in the release notes, and it is more likely to be believed,
because it sits next to the assertions.

```bash
# the name each mechanism USED to have, not the new one
grep -rn "blankCommentsAndLiterals\|600-character lookahead\|line comment alternative" \
  CHANGELOG.md packages/saglitzsecure/src packages/saglitzsecure/tests

# and any COUNT the change moved — these go stale silently and nothing typechecks prose
grep -rniE "(twelve|thirteen|fourteen|fifteen) of (the )?fifteen|[0-9]+/15" \
  CHANGELOG.md packages/saglitzsecure/src packages/saglitzsecure/tests
```

**What this step does not cover, stated plainly rather than assumed:** it finds text you can
name in advance. It will not find a sentence whose wording you have forgotten, and it will not
tell you a number is wrong — only where every copy of it lives, so you can check them together.
The counts grep exists because the first version of this step looked at release notes alone and
missed a test comment reading "twelve are recognised" three lines above an assertion of
fourteen, in the very commit that added the step.

This is a checklist step rather than a habit because the same slip has now cost four separate
rounds of review in this repository, always in the same shape: a mechanism gets replaced, and a
sentence describing the OLD one survives somewhere that ships. It has caught, so far —

- an unreleased section describing a header window that had already been narrowed, and a test
  that had already been deleted, under the same heading as the change that did both;
- a "two things must hold: the file *references* `next/headers`" bullet, three lines from
  another bullet in the same section calling it "the import test";
- a `sectionOf` call site left pointing at a heading that had been renamed;
- an npm package description still advertising a second package that had been retired.

None of those was caught by `tsc`, by the test suite, or by preflight. Prose about a mechanism
has no compiler, so it needs a step.

### 2. Run preflight by hand

```bash
node scripts/preflight-release.mjs
```

It verifies: whether the working tree is clean, whether `tsc --build`, `npm run typecheck` and
`npx vitest run` are green (`typecheck` is separate because `tsc --build` compiles `src` alone and
vitest strips types without checking them — see `packages/saglitzsecure/tsconfig.tests.json`), that
the version is valid semver and that the workspace still holds exactly one package with no
dependency on the retired `@saglitz/security-core`, that the rule engine under `src/core/`
imports no package beyond its permitted `zod` budget, no node builtin beyond `node:crypto`,
`node:fs/promises` and `node:path`, and nothing at all outside itself (the check that replaced the
old two-package dependency rule — see step 4 of the script; it is stricter than that rule was,
because a builtin that can spawn a process or open a socket was never an npm dependency and so was
never covered), that the faces enter the engine only through `src/core/index.ts`, that every path in
the `files` array and
every target in the `exports` map exists (for `knowledge`/`skills`, the source at the root, since
`prepack` copies them from there), that `knowledge/` carries eleven sections and `skills/` four
skills, that the MCP server reports the right version and registers eight tools, and that
`server.json`, `plugin.json` and the marketplace entry all state the same version. If any of these
is inconsistent the exit code is non-zero and nothing is published — running it by hand means seeing
the same check again before reaching the `npm publish` step (it is bound to that via
`prepublishOnly`, see §4).

If the result is clean, commit:

```bash
git add packages/saglitzsecure/package.json server.json .claude-plugin/ CHANGELOG.md
git commit -m "release: vX.Y.Z"
```

### 3. Refresh the knowledge base (if needed)

If a version is going out, the knowledge base's current state is going out with it. Run the
checklist in `scripts/refresh-knowledge.md` — especially if sections marked `confidence: volatile`
have passed 90 days (`npx saglitzsecure knowledge --freshness` says so). If anything changed,
repeat steps 1-2.

### 4. Publish `saglitzsecure`

```bash
cd packages/saglitzsecure
npm publish
```

The `prepublishOnly` script (`node ../../scripts/preflight-release.mjs`) runs the full preflight
again — even though the cwd differs, path resolution is relative to the script's own location, so
the root is found correctly. npm's own lifecycle also triggers `prepack`: it copies `knowledge/` and
`skills/` from the root into the package (see `package.json`), and after the tarball is built
`postpack` deletes those copies — the repository never carries two copies under
`knowledge/`/`skills/` (`.gitignore` deliberately excludes `packages/saglitzsecure/knowledge/` and
`packages/saglitzsecure/skills/`).

Verify that the publish is visible (the registry can take a few seconds to become consistent):

```bash
npm view saglitzsecure version
```

There is no second package to publish and no ordering to respect since 0.4.0. `@saglitz/security-core`
is retired at 0.3.0 and is not republished; the rule engine ships inside `saglitzsecure` and is
reachable as `saglitzsecure/core`. **Retiring it is an action, not a decision** — see step 5.

### 5. Retire what this release supersedes

Not needed for most releases. It is needed for **0.4.0**, and skipping it means the refactor did not
do the thing it was for.

Collapsing two packages into one changes this repository; it changes **nothing** on the registry.
`@saglitz/security-core` is still there at 0.2.0 and 0.3.0, still installable, still showing up as a
second SaglitzSecure entry in npm search — which is precisely the problem 0.4.0 set out to remove.
`npm deprecate` is what removes it: npm marks the package deprecated in search and on the package
page, and prints the message on stderr to anyone who installs it. The versions stay installable
(nothing already depending on them breaks), but nobody new arrives by accident.

Run once, after 0.4.0 is live on npm. An empty version range (`@saglitz/security-core` with no
`@version`) deprecates **every** published version, which is what is wanted here:

```bash
npm deprecate @saglitz/security-core "Merged into saglitzsecure 0.4.0. Install 'saglitzsecure' and import { allRules, runRules } from 'saglitzsecure/core' — same exports, one package. This package is no longer updated."

# and, now that 0.3.0 is out, the outstanding item from the 0.2.0 release:
npm deprecate saglitzsecure@0.2.0 "Broken: the entrypoint guard is false through npm's bin symlink, so the CLI prints nothing and exits 0. Upgrade to saglitzsecure@latest."
```

The second line replaces a live deprecation message that is itself ASCII-spelled Turkish
(`gecici: … registry'de okunamiyor; kurulum basarisiz olur`) — the last Turkish string anywhere in
the product's user-facing surface, and npm prints it to **every** installer of that version. It was
blocked on 0.3.0 shipping; it is not blocked any more.

Then confirm both, and **confirm them later rather than immediately**: the registry's read side lags
its write side, and 0.2.0's deprecation was once written off as failed on exactly that basis (see
"The granular-token trap"). `npm deprecate` works with this account's token; a blank result minutes
after the command means the read has not caught up, not that the command was refused.

```bash
npm view @saglitz/security-core deprecated
npm view @saglitz/security-core versions --json   # every version should carry it
npm view saglitzsecure@0.2.0 deprecated
```

To undo a deprecation, re-run it with an empty message: `npm deprecate <pkg> ""`.

### 6. Publish to the MCP Registry

This step comes AFTER npm, because the registry checks, while validating the entry, that the npm
package really exists and that `mcpName` matches.

One-time setup (before the first publish, on this machine):

```bash
npm install -g @modelcontextprotocol/registry-cli  # or download mcp-publisher as a binary
mcp-publisher login github     # GitHub OAuth device flow — interactive, specific to this machine
```

On every release:

```bash
mcp-publisher publish
```

It is enough that `server.json` sits at the root and that `version`/`packages[0].version` match the
version of `saglitzsecure` just published — already synchronised in step 1, already verified in
step 2.

*(SaglitzDesign's automatic publishing over GitHub Actions with OIDC — keeping no persistent
credential in the repository — is not set up here yet; the repo is not connected to a remote and is
still at the "the owner publishes with their own hands" stage. If a GitHub repository is connected
later, moving to SaglitzDesign's `.github/workflows/release.yml` with
`mcp-publisher login github-oidc` is the directly applicable next step.)*

### 7. Verify the published package

Verify the ARTIFACT, not the repository, and reach it the way a user does — **through the installed
bin, never with `node path/to/dist/cli.js`**. Those two are not the same invocation: npm installs a
bin as a symlink, and 0.2.0 — the only version ever published — shipped an entrypoint guard that
was false through a symlink, so the CLI printed nothing and exited 0 while direct
`node dist/cli.js` worked perfectly (fixed in 0.3.0; see the CHANGELOG entry and
`entrypoint.test.ts`). A verification that runs the file by its own path proves nothing about what
the user gets.

In a directory independent of the repository, do what a real user would do:

```bash
mkdir -p /tmp/saglitzsecure-smoke && cd /tmp/saglitzsecure-smoke
npx saglitzsecure@latest scan .
```

Expected: the tool runs and ends with a coverage statement (since this directory probably carries no
file of a supported type, ending with exit code `2` and a "nothing was audited" message is also a
VALID result — that is exactly what §9 of the spec asks for: "the scanner crashed" and "the code is
clean" must never give the same signal). To try it against a real file tree, point it at any
project on the machine (or at SaglitzSecure itself):

```bash
npx saglitzsecure@latest scan /path/to/some/real/project
```

To verify the MCP side:

```bash
claude mcp add saglitzsecure -- npx -y --package=saglitzsecure saglitzsecure-mcp
```

(The package name is `saglitzsecure`, the MCP bin is `saglitzsecure-mcp` — because the two differ,
`npx` is told the package explicitly with `--package`; a bare `npx -y saglitzsecure-mcp` looks for a
DIFFERENT package carrying exactly that name in the npm registry and does not find it. See the root
`README.md`.)

### 8. Tag git

```bash
git tag vX.Y.Z
git push && git push --tags   # once a remote is connected
```

## The granular-token trap

Learned while publishing 0.2.0, and it is worth reading before the next release.

This account's npm token is a **granular access token**. A granular token bypasses 2FA — that is
why it works at all for a non-interactive publish from this machine. `npm publish` is allowed. What
was actually observed with that token, stated as observed:

- **`npm access` and `npm unpublish` were refused**, with an explicit 2FA-bypass error rather than
  a permission error — which makes the cause easy to misdiagnose.
- **`npm deprecate` appeared to do nothing** and was written off at the time as refused too. It was
  not: the deprecation **did take effect**, and `saglitzsecure@0.2.0` carries it on the registry
  today. The read side simply lagged behind the write. Do not repeat that inference — check the
  registry again later before concluding a deprecation failed.

The consequence is specific and nasty: **a scoped package can be published and then be impossible
to make public from the CLI.** A scoped name defaults to private, so if `publishConfig.access:
"public"` were missing — or if `npm publish` were run in a way that did not honour it — the package
would land as private and the usual fix, `npm access public <name>`, would be rejected by the same
token that just published it. The recovery paths are then: publish a new version with the field
restored, or change the setting from the npm website with an interactive 2FA login. There is no CLI
fix.

Since 0.4.0 nothing published from this repository is scoped — `@saglitz/security-core` is retired —
so the trap has no live target today. It is kept here because the moment it acquires one is the
moment it is too late to learn it, and because the same token still refuses `npm access` and
`npm unpublish` for the unscoped package as well.

Practical rules that follow:

- Never remove `publishConfig.access: "public"` from `packages/saglitzsecure/package.json`, and
  never publish a scoped package from this repository without it. Access is decided AT publish
  time, and publish time is the only moment this token has any authority over it.
- Do not plan a release on the assumption that a mistake can be cleaned up with `npm unpublish`
  afterwards. With this token, it cannot. `npm deprecate` does work, but deprecating is a label on
  a broken version, not a fix for it.
- If access must be changed after the fact, do it from the npm website with an interactive login,
  not from the CLI.

*(The item that used to sit here — "Outstanding: re-deprecate 0.2.0 in English", blocked on 0.3.0
shipping — is no longer outstanding, it is actionable. It moved into step 5 of the sequence, next to
the `@saglitz/security-core` deprecation, because both are the same one-line command run at the same
moment for the same reason.)*

## The `npm audit` decision

Preparing the first release, a full `npm audit` reported 5 vulnerabilities (1 critical, 1 high,
3 moderate), all from a single chain: the dev dependency `vitest` → `vite`/`vite-node`/
`@vitest/mocker` → `esbuild`. The only fix was a major version jump to `vitest@4.1.10`
(`npm audit fix --force`); without that jump none of them close.

These vulnerabilities are confined to the test toolchain. A user installing the published packages
installs neither `vitest` nor the tree beneath it — which is why `npm audit --omit=dev`, the number
that describes what the user ACTUALLY gets, was zero both BEFORE and after the fix. The exploitation
path is `vitest --ui`; no script in this repository invokes it. Jumping to `vitest@4` right before
the first release would have risked the 329 passing tests of the day for no user-visible gain, so it
was deferred to separate work.

**`npm audit --omit=dev` returning zero is a release gate; the full `npm audit` count is not.**
`scripts/preflight-release.mjs` enforces this — vulnerabilities in the full tree are informational
only and do not stop a release.

## If something goes wrong

A published npm version cannot be changed; it can only be marked with `npm deprecate` and
superseded by the next patch. `npm deprecate` does work with this account's token — `npm unpublish`
and `npm access` do not (see "The granular-token trap") — but a deprecation notice is a label, not
a repair: everyone who already installed the bad version keeps it. The same immutability applies to
the MCP Registry. That is why the gates (step 2) run BEFORE publishing, and why the order — npm,
then the registry — is never reversed: a release is not something that happens, it is something
that is decided.
