---
name: security-audit
description: Use when the user asks for a security analysis or audit of a project, or asks "is this safe?" — a website, a backend API, an iOS/macOS app or a GitHub repository alike. Presents findings with evidence and says plainly which areas were not covered.
license: MIT
compatibility: Requires the SaglitzSecure MCP server (the saglitzsecure-mcp bin of the saglitzsecure npm package, which the SaglitzSecure plugin bundles) and Node.js 20 or newer.
---

# Security audit

An audit is a method, not a menu: which tool is called in which order, which output is never
spoken about before it is read, what counts as evidence and how the result is presented are all
settled. Do not skip the order below; step 2 in particular comes before step 3.

If the question arrived **before** the code was written — "how do I build this safely?" — this
skill is not the one in play; that question belongs to the secure-by-default skill. This skill
audits what has already been written.

## 1. Scan

Call `scan_project`.

- `path`: the absolute path of the directory to scan. If the user gave no path, use the root of
  the project you are working in, and say in your answer which directory you scanned.
- `target`: `"auto"` unless the user says otherwise. Passing `"web"` or `"apple"` by hand does
  not run the rules belonging to the other target — it narrows coverage. Tell the user about
  every choice that narrows coverage.
- `minSeverity`: do not pass one by default. A threshold hides low-severity findings and makes
  the report look "clean"; set one only if the user asks for it, and say so in the report.

The scan makes no network requests and runs no code. Findings come only from the files in the
repository.

## 2. Read the coverage statement before you tell the user anything

Before you pass on a single sentence of the report, read all three parts of the `coverage`
field:

- **`coverage.rulesNotRun`** — the rules that did not run in this pass. If a rule did not run,
  that area was *not audited*; it is not clean. If the reason is a missing capability (for
  example `apple/ats-arbitrary-loads` in a repository that has no Apple configuration) this is
  expected, and it is reported as such. If the reason is that the rule threw, that is a tool
  failure and it is reported to the user as a failure — never swallowed in silence.
- **`coverage.skipped`** — files that were never read, and why they were not read. If a file was
  not read, say nothing about anything inside it.
- **`coverage.notes`** — the limits that hold on every run. It carries at least these: no network
  request is made (response headers added by a CDN or a reverse proxy cannot be seen, so findings
  such as `header/csp-missing` reflect only the configuration in the repository); configuration
  files are read as text, not executed; no data-flow (taint) analysis is performed; test and
  fixture files are scanned too, so a deliberately insecure example cannot be told apart from a
  real vulnerability.

An `Info.plist` that could not be read does **not** appear in that list: the engine reports it as
an `info`-severity finding whose title ends with "file could not be read". Pass a finding like
that on as a gap in coverage, not as a vulnerability — for that file the result is not "clean",
it is "could not be looked at" — and carry it into the coverage statement.

## 3. Read in severity order, pass the confidence on unchanged

`scan_project` returns findings sorted by severity. Read from critical downwards. Each finding's
`confidence` field decides how it may be put into a sentence:

| `confidence` | How to state it |
|---|---|
| `certain` | Directly, without qualification. "This file contains a private key." |
| `firm` | The engine saw it correctly, but there may be a reason it cannot see. "This line shows X; if that is deliberate, say so." |
| `tentative` | Conditional wording only, and always alongside the finding's `limitations` field. "No CSP definition was found in the repository; if the headers are added by a CDN, this finding does not apply." |

Presenting a `tentative` finding as if it were certain sends the user off to change working code;
a tool that does that once is never read again. Never write a sentence that raises the confidence
level: `header/frame-ancestors-missing` and `header/csp-unsafe-inline` are not described in the
same language.

If the `limitations` field is filled in it is **always** passed on beside the finding; dropping
it makes the finding look more certain than it is.

Give every finding together with the file and line from its `evidence`. The quotes are masked;
never open the file to see a secret value and write the real value into your answer — the masking
is in the report on purpose.

## 4. Go deeper

When the user asks "why", "does this really matter" or "how do I fix it", call `explain_finding`
(the `ruleId` comes from the finding). The answer comes from there: CWE and ASVS 5.0.0
references, the knowledge section it is tied to, the date that section was last updated, and
primary sources. Do not give security advice from memory; in this tool the value of advice is
that it is dated and sourced.

If the knowledge section's date is old, say the date. If the user asks how current the knowledge
is, call `knowledge_freshness` and give the section ages as they are.

## 5. Paginate

If the result returned a `nextCursor`, not all findings were shown; `totalFindings` gives the
real count, and that is the number used in the report. If the user wants the rest, call
`scan_project` again with the same `path` and the same `scanId`, passing the returned `cursor` —
calling it without the `scanId` starts a new scan and pagination loses its meaning.

Do not dump every finding at once. The numbers and the highest-severity page first; the rest on
request.

## Order of presentation

1. A one-sentence verdict (how many critical/high findings, and where they cluster).
2. The severity breakdown (`counts`) and `totalFindings`.
3. The findings: title, file:line, wording that matches the confidence level, a suggestion based
   on `remediationHint`.
4. **The coverage statement — always last, and always there.**

Do not produce a numeric "security score"; the engine computes no such thing, and an invented
score becomes the most quoted and least accurate part of the report.

## Prohibitions

- **No claim without evidence.** A finding the engine did not produce does not go into the
  report. "There is probably one over there too" is a question, not a finding; ask it as a
  question, and keep it out of the finding list.
- **The coverage statement is never skipped.** Even if the user says "keep it short", say what
  was not looked at; what gets shortened is the finding descriptions, not the coverage.
- **The confidence level is never raised.** A `tentative` finding is not summarised as "there is
  a problem".
- **A secret value is never written unmasked.** Not in the report, not in sample code, not "to
  show which key it is".
- **"Clean" is never said.** When there are no findings the correct sentence is: "the rules that
  ran produced no findings in this repository" — followed immediately by which rules did not run.
- **Fixes are not applied automatically in this phase.** If the user wants a fix, the change is
  *suggested* on the basis of the finding's `remediationHint` field and the `explain_finding`
  output; applying it and proving it belong to the `remediation` skill (`remediation_plan` →
  apply → `verify_fixes`). After a change has been applied, re-running `scan_project` by hand and
  comparing by eye is NOT DONE: that is a manual repeat of the exact mistake `verify_fixes`
  exists to prevent — a manual comparison misses fingerprint matching, misses the baseline scan's
  `target`/`exclude` scope (rescanning by hand silently widens it and produces a bogus
  "introduced" that the fix never opened), and misses the stale-file and crashed-rule signals.
  Nothing is called "fixed" until `verify_fixes` has been called and both the `closed` set it
  returns and the `notProvenFixed` exception have been seen.
