---
name: remediation
description: Use when the user wants found vulnerabilities fixed — "fix these", "how do I close this", every fix request that follows an audit report. Applies the fix and PROVES that the fix actually worked.
license: MIT
compatibility: Requires the SaglitzSecure MCP server (the saglitzsecure-mcp bin of the saglitzsecure npm package, which the SaglitzSecure plugin bundles) and Node.js 20 or newer.
---

# Remediation

This skill is a three-stage loop: get the plan, apply it, prove it. No stage is skipped — least
of all the last one. A fix is not finished when it has been written to a file; it is finished
when a rescan has shown the finding closed.

If the question arrived **before** the code was written — "how do I build this safely?" — this
skill is not the one in play; that question belongs to the secure-by-default skill, and auditing
what has been written belongs to the security-audit skill. This skill closes findings that have
already been found.

## 1. Get the baseline scan

If you do not have a usable `scanId`, call `scan_project` first. Verification is impossible
unless the state before the fix was recorded — to be able to say what closed, you need a "before"
to point back at.

`remediation_plan` and `verify_fixes` look at the **same `scanId`**. Do not use a `scanId` left
over from an older conversation or remembered by hand; use the id returned by the most recent
`scan_project` call. If the project changed after that scan (another fix, another commit), that
`scanId` is no longer a valid "before" — scan again.

## 2. Ask for a plan

Call `remediation_plan` with the `fingerprint` values of the findings to be fixed (`findingIds`)
and the `scanId` from step 1. Those fingerprints must come from **the same scan**: given a
fingerprint that is not in the scan, `remediation_plan` does not return a partial plan, it
throws. Never pass a fingerprint copied from an older scan or typed out by hand; always use the
`fingerprint` fields from the `scan_project` output you just took. If you get an error, refresh
the scan and take the fingerprints from it again — a plan is not left half-done and carried on
with.

The returned `steps` list is sorted by the `order` field, and **that order is kept**. The order
is not arbitrary: revoking the key inside `.env` without having added `.env` to `.gitignore`
lets the key leak again in the next commit. Do not reorder the steps by severity, by file name
or by your own preference.

## 3. Read each step's `change.tailored` and `change.idiom` together

These two fields are not read apart; one is the evidence for the other.

- **`tailored: false`** — no real fact about the project could be read, and the suggested
  `snippet` is generic. Tell the user so, and before applying it adapt the code yourself to the
  project's own way of writing things (framework, the configuration file it already has, its
  cookie API).
- **`tailored: true`** — this means "at least one real fact about this project was read". It does
  NOT mean "this snippet fits this project". In that case read the facts inside `change.idiom`:
  which fact was read (the framework name, say, or the header configuration file, the way cookies
  are written, the package manager). One entry in that list is not a project fact but a record of
  what the tool did with one — `snippet selected for cookieApi: res.cookie` — and it names which
  of the other facts chose the code you are being handed. If `idiom` is empty, or the fact that
  was read has nothing to do with the file you are about to change, still do not paste the
  `snippet` in without going over it; `tailored: true` is not an approval, it is a list of what is
  known.

The claim those two fields deliberately do NOT make is made by a third one,
`change.snippetSelectedFor`:

- **`snippetSelectedFor` present** — the knowledge document itself declared this block for the
  named fact and value (`{ "fact": "cookieApi", "value": "res.cookie" }`, say), and `snippet` is
  that block because this project carries that value. This is the one case in which the code IS
  written in the project's own idiom; say so, and still read it before pasting it. The block is a
  part of the section, not the whole of it — typically a small fraction — and the rest of the
  section may hold material the fix needs: a rule the block assumes, a second step such as
  regenerating the session id, the shape of the header on the wire. Whenever the fix is about more
  than the lines at `target`, read the whole section: call `security_guide` with the step's
  `rationale.knowledgeId`, or `explain_finding` with its `ruleId`. Both return the document in
  full.
- **`snippetSelectedFor` absent** — `snippet` is the whole `## Correct configuration` section,
  fitted to nothing. That is also what you get when the project's idiom matched no declared
  block: the tool does not pick the nearest one. Adapt it yourself.

## 4. Apply

You make the changes; `remediation_plan` writes to no file. It returns only the target
(`target.file`, `target.line`), the suggested code and the rationale.

## 5. Verify

Once the changes are applied, call `verify_fixes` with the `scanId` from step 1. That tool takes
that scan as its baseline and rescans; there is no need to call `scan_project` again and compare
by hand, and a comparison done by hand can miss the fingerprint logic.

## 6. Report all three sets

`verify_fixes` returns `closed`, `stillOpen`, `introduced`, `limitations` and `coverage`; all of
them are passed on.

- **`closed`** — findings that are no longer produced. This is the ONLY set of which "fixed" may
  be said — but do not report this set as "fixed" as it stands without first looking at the
  `notProvenFixed` prohibition below.
- **`stillOpen`** — findings that are still produced. It means the fix was not applied, or did
  not work.
- **`introduced`** — absent from the baseline scan, present now. A hole a fix opened itself. Put
  particular emphasis on this set: opening one hole while closing another is the mistake this
  whole loop exists because of.
- **`coverage`** — the full coverage statement of this verification scan (the same shape
  `scan_project` returns). If `rulesNotRun` holds an entry carrying `reason: 'threw'`, a rule
  CRASHED this round; that is the very signal that makes the CLI exit with code 2, and it
  explains WHY some of the `notProvenFixed` findings in `closed` are there (see below).

## Prohibitions

- **"Fixed" is not said of a finding that is not in the `closed` set.** A fix claimed without
  showing that the engine no longer produces the finding leaves the user living with a hole they
  believe is closed.
- **If a `closed` finding arrived carrying the `notProvenFixed` flag, work out WHY before
  counting that close as "fixed" on its own.** It can come from two different sources, and
  `limitations` names both of them:
  - **The file was not scanned.** Once a file is added to `.gitignore` or matches an exclusion
    pattern, the next scan never reads it; the finding inside it drops into `closed` for that
    reason — even though the leaked credential is still in the file and still valid. A file that
    has stopped being scanned is not a file that has been fixed. `limitations` names the file;
    before saying "closed", ask the user or verify yourself that the file really was deleted, or
    (for secret findings) that the key really was rotated.
  - **A rule crashed.** This is INDEPENDENT of the file type and is NOT limited to secret
    findings — any finding may have dropped into `closed` because its own rule threw during this
    verification round (see `coverage`). Here `limitations` names a `ruleId`, not a file path;
    that rule DID NOT EVALUATE the finding at all this round, so it never saw the fix and never
    confirmed it.
- **The `introduced` set is never skipped**; even when it is empty, say explicitly that no new
  hole was opened. A fix often opens a new hole; a verification that does not show that is half
  a verification.
- **`verify_fixes`'s `limitations` field is passed on.** Two of them lead to particularly
  misleading conclusions: the findings of a renamed file appear in both the `closed` and the
  `introduced` set (the file moved, the hole did not close); and rotating a hard-coded secret
  without taking it out of the code does NOT CLOSE the finding — the problem is not the key's
  value, it is that it is written into the code. When you see either of these, do not read the
  `closed` / `introduced` counts off as they stand and pass them on without comment; give them
  together with the explanation in `limitations`.
- **Never invent a fingerprint independently of the scan, or carry one over from an old scan.**
  `remediation_plan` meets that with an error, not with a partial plan; do not swallow the error
  and carry on with the findings you have — refresh the scan.
- **The order of application is not changed.** The `order` field carries dependency, not
  priority.
