# Publishing

A SaglitzSecure release stands in three places, and all three must agree:

| Where | What | The cost of drift |
| --- | --- | --- |
| **npm — `@saglitz/security-core`** | `saglitzsecure`'s runtime dependency | if this is not published first, installing `saglitzsecure` breaks or silently pulls an old version |
| **npm — `saglitzsecure`** | the package the user installs (CLI + MCP server) | the user gets old code |
| **MCP Registry** | the registry where clients find us | the card describes a version nobody can install |

How this differs from SaglitzDesign: there is a single package there, and `npm version`
synchronises everything with one command. Here there are **two** packages, with an ordering between
them that npm cannot notice on its own — `saglitzsecure` carries `@saglitz/security-core` as a
dependency at an **exact version**, not a range (`packages/saglitzsecure/package.json` →
`dependencies["@saglitz/security-core"]`). If `saglitzsecure` is published before `core`, one of
two things happens: an install error (that exact version is not in the registry) or — if the
versions drift — the silent install of a WRONG but EXISTING version. Both are noticed AFTER
publishing, because neither npm nor the MCP Registry ever allows a version to be republished.

This repository does not yet have automation that publishes two independent npm packages with a
single command (SaglitzDesign's `npm version` + tag push + GitHub Actions chain) — the repo is not
connected to a GitHub remote yet, and releases are cut by hand from the owner's machine. This file
keeps SaglitzDesign's three gates (build+test, verify by packing and installing, version
consistency), but the trigger is not an `npm version` command; it is the manually followed sequence
below. `scripts/preflight-release.mjs` enforces the ordering and the consistency ITSELF, so even if
this sequence is followed wrongly, it is caught at the pre-publish gate.

## The sequence

### 1. Raise the version

In three files, by hand:

1. `packages/core/package.json` → `"version"`.
2. `packages/saglitzsecure/package.json` → `"version"` AND
   `dependencies["@saglitz/security-core"]` — both to the same new version, the second as an exact
   version (NO `^`/`~`).
3. `server.json` → the root `"version"` AND `packages[0].version` (the npm package entry).

Add a section for the new version to `CHANGELOG.md` — what changed, briefly.

**Check that the version is not already taken on npm before you start.** `preflight-release.mjs`
checks version CONSISTENCY, not AVAILABILITY: it will happily approve a release at a version that
already exists in the registry, and the collision surfaces only when `npm publish` refuses. Run:

```bash
npm view @saglitz/security-core versions --json
npm view saglitzsecure versions --json
```

### 2. Run preflight by hand

```bash
node scripts/preflight-release.mjs
```

It verifies: whether the working tree is clean, whether `tsc --build` and `npx vitest run` are
green, whether the two packages' versions match each other and the dependency pin matches core's
version, that `@saglitz/security-core`'s only runtime dependency is still just `zod`, that every
path in each package's `files` array exists (for saglitzsecure, the source at the root, since
`knowledge`/`skills` are copied from there), that `knowledge/` carries eleven sections and
`skills/` four skills, that the MCP server reports the right version and registers eight tools, and
that `server.json`'s version matches. If any of these is inconsistent the exit code is non-zero and
nothing is published — running it by hand means seeing the same check again before reaching the
`npm publish` step (both are bound to it via `prepublishOnly`, see §4).

If the result is clean, commit:

```bash
git add packages/core/package.json packages/saglitzsecure/package.json server.json CHANGELOG.md
git commit -m "release: vX.Y.Z"
```

### 3. Refresh the knowledge base (if needed)

If a version is going out, the knowledge base's current state is going out with it. Run the
checklist in `scripts/refresh-knowledge.md` — especially if sections marked `confidence: volatile`
have passed 90 days (`npx saglitzsecure knowledge --freshness` says so). If anything changed,
repeat steps 1-2.

### 4. Publish `core` first

```bash
cd packages/core
npm publish
```

The `prepublishOnly` script (`node ../../scripts/preflight-release.mjs`) runs again — even though
the cwd differs, path resolution is relative to the script's own location, so the root is found
correctly. Because `@saglitz/security-core` is a scoped package, `publishConfig.access: "public"`
in `package.json` makes it publish publicly rather than privately; there is no need to pass
`--access public` by hand. **That field is not a convenience here, it is the only chance to get it
right** — see "The granular-token trap" below.

**Do not move to step 5 before this one has completed.** Installing `saglitzsecure` depends on
exactly this version existing in the registry.

Verify that the publish is visible (the registry can take a few seconds to become consistent):

```bash
npm view @saglitz/security-core version
```

### 5. Then publish `saglitzsecure`

```bash
cd packages/saglitzsecure
npm publish
```

`prepublishOnly` runs the full preflight again. npm's own lifecycle also triggers `prepack`: it
copies `knowledge/` and `skills/` from the root into the package (see `package.json`), and after
the tarball is built `postpack` deletes those copies — the repository never carries two copies
under `knowledge/`/`skills/` (`.gitignore` deliberately excludes
`packages/saglitzsecure/knowledge/` and `packages/saglitzsecure/skills/`).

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
to make public from the CLI.** `@saglitz/security-core` is scoped, so it defaults to private. If
`publishConfig.access: "public"` were ever removed from `packages/core/package.json`, or if
`npm publish` were run in a way that did not honour it, the package would land as private and the
usual fix — `npm access public @saglitz/security-core` — would be rejected by the same token that
just published it. The recovery paths are then: publish a new version with the field restored, or
change the setting from the npm website with an interactive 2FA login. There is no CLI fix.

Practical rules that follow:

- Never remove `publishConfig.access: "public"` from `packages/core/package.json`. Access is
  decided AT publish time, and publish time is the only moment this token has any authority over
  it.
- Do not plan a release on the assumption that a mistake can be cleaned up with `npm unpublish`
  afterwards. With this token, it cannot. `npm deprecate` does work, but deprecating is a label on
  a broken version, not a fix for it.
- If access must be changed after the fact, do it from the npm website with an interactive login,
  not from the CLI.

### Outstanding: re-deprecate 0.2.0 in English

The live deprecation message on `saglitzsecure@0.2.0` is itself ASCII-spelled Turkish
(`gecici: … registry'de okunamiyor; kurulum basarisiz olur`), and npm prints a deprecation message
on stderr to **every** installer. Once 0.3.0 is out, re-run `npm deprecate` on 0.2.0 with an
English message pointing at 0.3.0. It is a one-line command and it is the only Turkish string left
anywhere in the product's user-facing surface.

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
the MCP Registry. That is why the gates (step 2) run BEFORE publishing, and why the order — `core`,
then `saglitzsecure`, then the registry — is never reversed: a release is not something that
happens, it is something that is decided.
