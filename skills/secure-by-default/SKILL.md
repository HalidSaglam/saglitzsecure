---
name: secure-by-default
description: Use while the user is writing a new feature — a login flow, an API endpoint, a file upload, cookie handling, Keychain use, a call to an external service — to settle which secure defaults go in from the start. Prevention, not audit; it comes in before the code is written.
license: MIT
compatibility: Requires the SaglitzSecure MCP server (the saglitzsecure-mcp bin of the saglitzsecure npm package, which the SaglitzSecure plugin bundles) and Node.js 20 or newer.
---

# Secure defaults

This skill comes in **before** the code is written. It is not for auditing code that already
exists but for putting the right default in place the first time: a security decision fixed
afterwards drags a release that already shipped along with it.

**Trigger moments** — when the user starts any of these, apply step 1 before they start writing
code: a login/logout flow, password or token verification, a new API endpoint, storing cookies or
sessions, a file upload, a request going out to an external service, receiving a webhook, adding
an API key or environment variable, installing a new dependency, opening CORS on an endpoint
called from the browser, loading a page template or a script, an iOS/macOS network call, Keychain
use, access to the camera/location/microphone/contacts/Face ID.

## 1. Tie the topic to the knowledge base

Call `security_guide` before you suggest any code. Give `topic` a short phrase describing what
the user is doing (for example "cookie", "CORS", "API key"). The section it returns is dated and
carries primary sources; the advice comes from there, not from memory.

Compare the `id` field of the returned `matches` list against the table below. If the section you
expected did not come back, ask again with a narrower word; if it still does not come back, step
2 applies.

## 2. If the topic is not covered, do not invent

When `security_guide` says the topic is not in scope in the knowledge base yet (or `matches`
comes back empty), your answer says so too:

> This topic is not covered in this tool's knowledge base. What follows are general principles
> and does not rest on a dated source — if you are making a critical decision, verify it against
> a primary source.

Then stay strictly within general principles: least privilege, deny by default, validate input at
the boundary, keep secrets out of the code, encrypt data in transit. Do **not invent concrete
details** such as version numbers, configuration keys, header names or algorithm parameters. In a
security tool, plausible-looking wrong advice is decidedly worse than no advice at all: the user
trusts it, closes the topic and never opens it again.

The topics the tool does not cover but that come up often (authentication protocols, choosing an
encryption algorithm, rate limiting, upload validation) are where this rule matters most.

## 3. Verify the code you wrote, immediately

Once the feature is written, run `scan_project` and show that the new code produces no rule
violations. "I followed the guide" is not a verification; the report is the verification.

If the scan produced findings, do not leave the code and move on: fix the finding and scan again.
Even if the scan came back clean, pass the coverage on as it is — the `coverage` field says which
rules did not run in this pass, and a rule that did not run does not mean "passed".

## Topic → knowledge section to read

| What the user is writing | Section to read |
|---|---|
| API key, external service credential, environment variable | `doctrine/secrets-management` |
| Session, cookie, login/logout flow | `doctrine/session-and-cookies` |
| Call to an external service, webhook, third-party API | `doctrine/transport-security` |
| API called from the browser, a different origin | `web/cors-and-cross-origin` |
| Page template, script loading, embedded content | `web/security-headers-csp` |
| New dependency, package install | `doctrine/supply-chain` |
| iOS/macOS network call | `apple/ats-and-networking` |
| Camera, location, microphone, contacts, Face ID access | `apple/privacy-manifest-and-permissions` |

A topic with no entry in the table is an uncovered topic; step 2 applies.

## If you want to see why a section has a counterpart

A user curious about which rule a section feeds can be answered with `explain_finding`: the
`doctrine/secrets-management` section, for instance, is the ground for the
`secret/hardcoded-api-key` rule, and `web/cors-and-cross-origin` for the
`config/cors-wildcard-with-credentials` rule. That way the answer to "what happens if I ignore
this advice" is the very finding that will show up in the scan.

## Prohibitions

- **Never suggest security code without reading the guide.** If you are touching a topic in the
  table, `security_guide` comes first.
- **Never produce a concrete detail on an uncovered topic.** Do not write a configuration line
  that has no source.
- **Never skip the verification.** If code was written and not scanned, the job is not done.
- **Never defer a secure default with "we will add that later".** A cookie's flags, a request's
  schema and a secret's location are settled in the first draft.
