# saglitzsecure

A static security scanner that needs no parser: it works over web/backend source and Apple platform
configuration, and grounds every finding in a knowledge base tied to dated primary sources. It is
used both from the command line and as an MCP server.

## Installation and use

```bash
npx saglitzsecure scan .
npx saglitzsecure scan . --target apple --format sarif --fail-on high
npx saglitzsecure scan . --exclude 'tests/**' --exclude '*.fixture.ts'
npx saglitzsecure explain apple/ats-arbitrary-loads
npx saglitzsecure knowledge --freshness
```

## Excluding files from a scan

By default nothing is excluded — every file is scanned and reported, your own test and fixture
directories included. Narrowing the scope is entirely your choice and it is **never silent**:
everything you exclude appears in the coverage statement together with a count and the patterns. If
the exclusion patterns swallow every remaining file (or the project simply contains no file of a
supported type), the scan ends with exit code `2` rather than `0` — "nothing was audited" is not a
success.

There are two ways, both using the same `.gitignore` syntax (comments, `!` negation, the trailing
`/` for directories, the `*`/`**` wildcards), and they can be used together:

- **`.saglitzsecureignore`** — a file at the scan root, like `.gitignore`. It is committed to the
  repository, can be reviewed in a pull request, and is shared across the team.
- **`--exclude <pattern>`** — a repeatable flag, for one-off use.

The rules are applied in order, `.saglitzsecureignore` first and `--exclude` second; by git's "the
last matching rule wins" rule this means **`--exclude` always overrides the file**. For example,
the `.saglitzsecureignore` in the repository:

```
tests/**
```

excludes everything under `tests/`, while in a one-off run

```bash
npx saglitzsecure scan . --exclude '!tests/keep.ts'
```

brings only `tests/keep.ts` back into scope — the broad rule in the file stays, the flag overrides
it for that one file alone.

This is deliberately different from `.gitignore`'s silent behaviour: `.gitignore` goes on being
silent about the ordinary exclusions in your repository, but every file you exclude with
`.saglitzsecureignore`/`--exclude` is reported in the coverage statement on a
`Files excluded by user configuration: N (patterns: ...)` line — the exclusion itself, just like
which findings were missed, is something the user needs to know.

## MCP configuration

```bash
claude mcp add saglitzsecure -- npx -y --package=saglitzsecure saglitzsecure-mcp
```

Because the package name (`saglitzsecure`) and the MCP server's bin name (`saglitzsecure-mcp`)
differ, `npx` is told explicitly with `--package` which package to install; without `--package`, a
bare `npx -y saglitzsecure-mcp` looks for a DIFFERENT (non-existent) package carrying exactly that
name in the npm registry and fails.

The server exposes eight tools:

| Tool | What it does |
| --- | --- |
| `scan_project` | Scans a project directory; returns the findings paginated by severity, with counts, a `scanId` and a coverage statement. The next page is requested with the same `scanId` and the returned `cursor`. The optional `exclude` array (gitignore syntax) gives the patterns to be deliberately left out of the scan; exclusions are not silent, they are reported with a count and the patterns in the returned coverage statement's `excluded` field. |
| `explain_finding` | Explains a rule id from the knowledge section it is tied to: the exploitation scenario, the correct configuration, dated sources. Throws for an unknown rule. |
| `security_guide` | Returns a dated, primary-sourced guide on a security topic. If the topic is not in the knowledge base it produces no advice; it says the topic is not covered and lists the available ones. |
| `knowledge_freshness` | Lists the last-updated date and the age of every section of the knowledge base. |
| `remediation_plan` | Produces a remediation plan for the selected findings (by fingerprint): a file+line target, the safe configuration from the knowledge base, dated rationale, the knowledge section's own limits (`knowledgeLimits` — not what this change might break, but where the knowledge document's scope ends) and the order of application. It writes to no file — Claude applies the plan. |
| `verify_fixes` | Called AFTER a fix; it takes the given scan as a baseline, rescans, and separates the `closed`, `stillOpen` and `introduced` (new holes the fix itself opened) sets. A finding counts as "fixed" only if it appears in `closed` — but that alone is not enough if it is marked `notProvenFixed` or if the returned `coverage` shows a crashed rule; `limitations` names those cases explicitly. |
| `threat_model` | Before code is written or an audit is run: derives the project's assets, trust boundaries, attacker model and the ASVS level it should be aiming for; each step of the path is tied to a knowledge section. |
| `deep_review_protocol` | Returns an audit protocol for the areas the engine cannot reach statically (authorization, tenant isolation, business-logic abuse, session management), telling Claude which files to look at in which order, plus the ban on writing a finding without evidence; the findings are produced by Claude, not by the tool. |

## The remediation loop

`remediation_plan` and `verify_fixes` together form a loop that carries a finding from "found" to
"proven closed" — the tool never writes to a file, it only plans and verifies:

1. Take a baseline (`scanId`) with `scan_project`.
2. Call `remediation_plan` with the `fingerprint`s of the findings to be fixed; the returned `steps`
   carry a file+line target, the suggested change and a rationale, and are ordered by the `order`
   field (the order is not arbitrary — see `skills/remediation/SKILL.md`).
3. You (Claude) apply the changes.
4. Call `verify_fixes` with the same `scanId`. A finding counts as "fixed" only if it appears in the
   `closed` set — unless it came back marked `notProvenFixed` or `limitations` named a crashed rule;
   the `introduced` set shows the new holes the fix itself opened and is never skipped, even when
   empty.

This loop is walked through step by step in the `remediation` skill
(`skills/remediation/SKILL.md`); to derive a threat model, the `threat-modeling` skill comes first.

## Embedding the rule engine — `saglitzsecure/core`

If you want the rules but not the CLI or the MCP server, import the subpath:

```js
import { allRules, runRules, discover, toSarif } from 'saglitzsecure/core';
```

It carries the finding model (`Finding`, `Evidence`, `ScanReport`), the 15-rule engine, the
discovery layer and the JSON/Markdown/SARIF writers. The rules need no parser and work directly
over text, header configuration and `Info.plist`; the engine's package budget is `zod` alone, and
today it spends none of it — so embedding it pulls in no XML parser, no YAML parser and no HTTP
client. It also imports nothing from the CLI or the MCP server, which keeps that half of the package
out of your graph.

Its node builtins are allowlisted as tightly: `node:crypto` for finding fingerprints,
`node:fs/promises` and `node:path` for walking the tree, and nothing else. The engine cannot spawn a
process, open a socket or evaluate code — it reads files and returns findings. This is checked at
release time and by `tests/core-boundary.test.ts`, which parses the engine's imports out of the
TypeScript AST rather than trusting the manifest.

Up to 0.3.0 this was a second npm package, `@saglitz/security-core`. That package is retired: depend
on `saglitzsecure` and import `saglitzsecure/core` instead. The named exports are unchanged, so the
import specifier is the only edit.

Note that `discover()` reads only the extensions and file names it recognises — sources in Python,
Go, Ruby, PHP and Java never reach the rules at all (see "Coverage statement" below). The rules
themselves are language-independent.

## Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The scan completed; no finding exceeded the `--fail-on` threshold. |
| `1` | The scan completed; at least one finding exceeded the threshold. |
| `2` | Tool error (invalid argument, unreadable directory, and so on) — not to be confused with "clean". |

## Coverage statement

This release covers: 15 parser-free rules over web/backend source (security headers, cookie flags,
CORS, embedded secrets, HTTP addresses, lock file) and Apple platform configuration (App Transport
Security and permission purpose strings via `Info.plist`), plus the remediation loop
(`remediation_plan` → apply → `verify_fixes`) and the threat model and deep-review protocol built
on top of the knowledge base.

This release **does not cover**:

- **Data-flow (taint) analysis** — chains reaching from an input to a dangerous sink are not
  evaluated.
- **Dependency CVE matching** — the existence of a lock file is checked, the known vulnerabilities
  of the packages inside it are not scanned.
- **Live target testing** — no network request is made; only the files in the repository are read as
  text.
- **Other languages such as Python, Go, Ruby, PHP and Java** — only the extension list in the
  coverage statement is read. A project written entirely in those languages produces no findings
  and ends with exit code **`2`**, not `0`: no source file was examined at all, and the tool says
  so loudly ("no files of a supported kind were found … this does not mean 'clean'") rather than
  reporting a clean run. See the exit-code table above.

Findings cover test and fixture files too: this release cannot deliberately tell a knowingly
insecure example apart from a real vulnerability. Set your CI thresholds accordingly.

## License

MIT — see [`LICENSE`](./LICENSE).
