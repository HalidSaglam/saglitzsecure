---
name: threat-modeling
description: Use to work out what a system needs to be protected against — when starting a new project, before making an architectural decision, or when the question "is this system secure enough?" comes up. Reads no code; derives the assets, the trust boundaries and the attacker model.
license: MIT
compatibility: Requires the SaglitzSecure MCP server (the saglitzsecure-mcp bin of the saglitzsecure npm package, which the SaglitzSecure plugin bundles) and Node.js 20 or newer.
---

# Threat modelling

This skill is not an audit but a frame: it settles what the system carries, who can attack it
from where, and which target it should be designed against. It comes in **before** code is
written or **before** an audit starts.

If the user is asking whether code that has been written is secure, the skill in play is
security-audit, not this one; if they want the secure default for a specific decision (cookies,
CORS, storing a secret) before writing code, secure-by-default is in play. This skill comes
before both: it settles which asset matters and which boundary needs protecting, and the other
two then work with that.

## 1. Call `threat_model`

Give the project's absolute root directory as `path`. The result carries:

- **`assets`** — the valuable things the system holds (user accounts, server-side secrets, data
  stored on the device).
- **`trustBoundaries`** — the boundaries where one side does not trust the other (browser ↔
  server, app ↔ network).
- **`attacker`** — the attacker types being modelled (an unauthenticated user, an authenticated
  but unauthorised user, someone who can read the repository).
- **`targetLevel`** — the suggested ASVS level.
- **`path`** — ordered steps to read, each tied to a knowledge section (`knowledgeId`) and to why
  it comes at that point in the order (`why`).

If the project type cannot be detected (`kinds` comes back empty) the tool still gives a
type-independent core model (secrets, authorization, dependencies); the `notes` field says that
this has to be completed by hand with the project's own assets and boundaries — do not skip that
note.

## 2. The level decision is the user's

The tool suggests L2 as the `targetLevel` because it cannot know the system's real value: L1 is
defensible only for low-risk applications that carry no data; L3 is for regulated or high-value
systems. Ask the user whether L1 or L3 fits better — they are the one who knows what the system
carries, who uses it and which regulation it falls under. Do not accept the tool's L2 without
question and make the decision on the user's behalf.

## 3. Deepen the path steps with `security_guide`

Every step in `path` is tied to a `knowledgeId` but does not carry that section's full text. When
the user wants to go deeper on a step, or when you need to turn a step into concrete advice, call
`security_guide` with that section's topic (`explain_finding` also gives the section a rule is
tied to; if you came from a finding, use that). Pass on the section's date and primary source; do
not give advice from memory.

## 4. For the areas the engine cannot reach, move to `deep_review_protocol`

If the threat model points at a risk that cannot be audited statically (authorization logic,
tenant isolation, business logic abuse, session management), this skill stops there and hands
over to `deep_review_protocol`. Only these four area names are used: `authz`, `tenant`,
`business-logic`, `session`. The protocol gives, for that area, which files to look at in which
order and the ban on writing a finding without evidence; the findings are produced by that
protocol, not by this skill.

## Prohibitions

- **A threat model is not a finding list.** This skill never claims that any vulnerability
  exists; it says what needs to be looked at. "There is probably a hole here" is not a finding
  but an assumption to be verified with `deep_review_protocol` or `scan_project`.
- **A finding is never claimed without evidence.** A finding claim comes only from a result
  produced by `scan_project` or backed by `deep_review_protocol` with file+line evidence; this
  skill itself produces neither.
- **The level decision is never assumed.** `targetLevel` is a suggestion, not a final decision;
  do not jump to L1 or L3 without asking the user.
- **Never invent a method for an area that is not covered.** `deep_review_protocol` accepts
  nothing outside its four areas; map what the user meant onto those four, and if there is no
  counterpart, pass the tool's refusal on as it is.
