# @saglitz/security-core

`@saglitz/security-core` is the core library running underneath SaglitzSecure: it carries the
finding model (`Finding`, `Evidence`, `ScanReport`), the 15-rule engine and the JSON/Markdown/SARIF
report writers. The rules need no parser and work directly over text, header configuration and
`Info.plist`. Its only runtime dependency is `zod` — this package carries no extra dependency for
XML, YAML or network requests, and it is not designed to be used on its own; it is embedded instead
by `saglitzsecure` (CLI + MCP server) and by `saglitzdesign-mcp`.

This release **does not cover** the following: the discovery layer (`discovery.ts`) reads only the
extensions and file names it recognises — sources in other languages such as Python, Go, Ruby, PHP
and Java are not scanned at all in this release. The rules are language-independent, but the
discovery layer never gets those files to the rules; a project producing no findings does not mean
"clean" when that project is written in one of those languages.

## Excluding files

`discover(root, opts)` accepts gitignore-syntax patterns in `opts.exclude` and reads the
`.saglitzsecureignore` file at the scan root (if there is one) through the same
`parseGitignore`/`isIgnored` machinery — the very one used for `.gitignore`, no second matcher is
written. The default is empty: nothing is excluded. Rules are added from `.saglitzsecureignore`
first and from `opts.exclude` second; by git's "the last matching rule wins" rule, `opts.exclude`
can therefore always override a rule in the file (e.g. `tests/**` in the file, `!tests/keep.ts` in
`opts.exclude`). Patterns from both sources come back in `DiscoveryResult.excluded` as
`{ count, patterns }`; `patterns` is the raw pattern strings from the two sources, de-duplicated in
the order they were read — even a pattern that matched nothing stays in the list, since otherwise a
typo would silently become invisible. This is deliberately separate from the files the tool skipped
by its own decision (`DiscoveryResult.skipped`): one is the user's conscious choice, the other is
the tool's limit. A `.saglitzsecureignore` that cannot be found (ignored) and one that cannot be
read (`discover` rejects) are handled differently: if the scope the user asked for is unknown, we
fail loudly rather than silently scan a different scope.

## License

MIT — see [`LICENSE`](./LICENSE).
