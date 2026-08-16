# SaglitzSecure skills

An MCP tool description tells Claude *what it can call*; a skill tells it *when and in which
order*, and *what it is forbidden to do* with the result. Every skill in this directory is a
`SKILL.md` file, and every tool name, rule id and knowledge section id inside it is verified by
`packages/saglitzsecure/tests/skills.test.ts`: a skill that points at a capability which does not
exist is worse than no skill at all.

## How they reach a user

This directory is the plugin's default skill scan: it sits at the plugin root next to
`.claude-plugin/plugin.json`, so installing the `saglitzsecure` plugin installs all four. The
plugin name is the namespace, which makes the commands `/saglitzsecure:security-audit`,
`/saglitzsecure:secure-by-default`, `/saglitzsecure:threat-modeling` and
`/saglitzsecure:remediation`. The install commands are in the [root README](../README.md); adding
a directory here adds a skill to the plugin, which is why the count is pinned in two places (see
below).

## Shipped in phase 0 + phase 1a

| Skill | When it comes into play |
|---|---|
| `threat-modeling` | When starting a new project, before making an architectural decision, or when the question "is this system secure enough?" comes up. Reads no code; derives the assets, the trust boundaries, the attacker model and the question to put to the user about which ASVS level to target. |
| `secure-by-default` | **Before** the user writes the code: session flow, API endpoint, file upload, cookies, Keychain, a call to an external service. Ties the topic to the knowledge base, invents nothing on an uncovered topic, and verifies the code that was written with a scan. |
| `security-audit` | When the user wants a security analysis or audit of a project that has been written, or an answer to "is this safe?". Scans, reads the coverage statement first, presents findings with evidence and stays faithful to the confidence level, and finishes by saying what was not looked at. |
| `remediation` | When the user wants found vulnerabilities fixed — every fix request that follows an audit report. Applies the plan in order and uses `verify_fixes` to prove that the fix actually worked and opened no new hole — provided the finding shows up in the `closed` set and carries no `notProvenFixed` flag; if it carries one, the proof is incomplete, and the skill itself says so. |

The order usually runs like this: `threat-modeling` decides what to look at, `secure-by-default`
settles the default for the code about to be written, `security-audit` audits what has been
written, and `remediation` closes what the audit found. If a request looks like more than one of
them, this order is kept — a fix request, for example, starts with an audit, because that is
where the evidence for the finding to be fixed comes from.

## Coming in the next phase

| Skill | Phase | What it brings |
|---|---|---|
| `apple-app-hardening` | Phase 2 | Hardening specific to iOS/macOS apps: the entitlement surface, Keychain classes, distribution configuration. |

This skill does **not** exist in this repository and is not written in this phase; it comes with
its own spec and plan. The test requires exactly four directories under `skills/`, so a draft
added here early breaks the test.
