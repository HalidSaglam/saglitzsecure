# Refreshing the knowledge base

This file is the refresh protocol referenced by §8.3 ("Freshness") of the design
document. It is run by hand, periodically — it is NOT a CI step, because doctrine
is deliberately never fetched live (§8.3: "Doctrine is never fetched live — it
changes slowly, and doctrine fetched live cannot be audited"). Its result is
always published together with a package release, so that the question "when was
this advice verified" stays traceable in the `npm` version history too.

When to run it: before every release (see `RELEASING.md`), and whenever a section
marked `confidence: volatile` passes 90 days (`VOLATILE_MAX_AGE_DAYS`,
`packages/saglitzsecure/src/knowledge.ts`) — the `knowledgeFreshness` tool
(`npx saglitzsecure knowledge --freshness`) reports that along with the age.

## Case study: ASVS 4.0.3 → 5.0.0 (phase 0, task 14/14b)

The reason this protocol exists is not abstract; it happened in phase 0 and was
caught. The sequence below is a real example of the steps to repeat for every
section.

1. **The plan was written against ASVS 4.0.3.** The `asvs` fields of the 15 rules
   carried that version's requirement numbers (`V3.4.1/.2/.3` for the cookie
   rules, for instance).
2. **The primary source was fetched while the knowledge base was being written** —
   the canonical page of the OWASP/ASVS repository was opened, and it turned out
   the current version at that moment was **5.0.0** and 4.0.3 was no longer in
   use. That was a drift caught by actually opening the source, not by writing
   from memory (see §8.2 "no invention" — guessing an unknown or outdated version
   is worse than giving no citation at all).
3. **A simple "replace the old number with the new one" was NOT enough.** ASVS
   5.0.0 renumbered its chapters: `V6.4.1` in 4.0.3 ("Secret Management") became,
   at the number `V6.4.1` in 5.0.0, something under "Authentication". Keeping the
   same number would have sent the user to a **wrong but plausible-looking**
   requirement — a class of error worse than guessing.
4. **An official mapping file was looked for and found**:
   `mapping_v4.0.3_to_v5.0.0.yml` in the OWASP/ASVS repository. All twelve
   references were translated one by one against that file; each translation was
   then independently verified against the requirement TEXT of 5.0.0 to check it
   matched what the rule actually detects (a matching number is not sufficient on
   its own — if the line was misread, the citation is wrong even when the number
   is right).
5. **The version was made explicit** rather than left as a hidden assumption: the
   constant `ASVS_VERSION = '5.0.0'` was added in
   `packages/saglitzsecure/src/core/types.ts` and rendered as `ASVS 5.0.0 V…` in the Markdown
   and SARIF output — a reminder to anyone reading it that the same search will
   be needed at the next renumbering.
6. **All three sources turned out to be at a different version than expected**, in
   the same fetch round: ASVS (4.0.3 → 5.0.0), SLSA (v1.0 "Retired" → v1.2) and
   "RFC 6265bis" (in fact still an IETF draft, with no official RFC number — which
   is why the source in `doctrine/session-and-cookies.md` is cited as a draft with
   a `datatracker.ietf.org` link, and not with an invented RFC number).

The lesson: skipping a source because "it is probably the same" is precisely the
error this protocol exists to prevent. The checklist below makes step 2 (actually
fetch it) mandatory for every section.

## Checklist for the eleven sections

The eleven sections: `apple/ats-and-networking`,
`apple/privacy-manifest-and-permissions`, `doctrine/authorization`,
`doctrine/business-logic-abuse`, `doctrine/secrets-management`,
`doctrine/session-and-cookies`, `doctrine/supply-chain`,
`doctrine/tenant-isolation`, `doctrine/transport-security`,
`web/cors-and-cross-origin`, `web/security-headers-csp`
(`knowledge/<group>/<file>.md`).

For each section, in order:

- [ ] **Actually open every `sources[].url` in the frontmatter.** "It has probably
  not changed" is not allowed from memory — in task 14 all three sources had
  changed, and that was caught only because they were fetched.
- [ ] **Does the page still return 200, and does its title match the `title` in the
  citation?** A dead link, or a page whose title has changed, undermines trust in
  every other source in that section (the same worry as "inventing sources" in
  §8.2).
- [ ] **If it carries a standard version number (ASVS, SLSA, an RFC draft, ...),
  verify the CURRENT version on the canonical page.** If the version changed:
  - Look for an official mapping/migration file (`mapping_vX_to_vY.yml` in the
    `OWASP/ASVS` repository, for instance). If one exists, translate the
    requirement numbers against it.
  - If there is none, do NOT GUESS the requirement number — mark the section with
    a note saying "citation needed, not yet translated to version X" and open it
    as a separate task (that is why task 14 and 14b were split: the knowledge base
    file and the rule files [`packages/saglitzsecure/src/core/rules/`] were different tasks).
  - Show the new version number explicitly somewhere that is rendered in the code
    (a constant such as `ASVS_VERSION`) — leave no silent version assumption
    behind.
- [ ] **Compare the requirement TEXT against the rule**, not just the number. Even
  when the number has been translated correctly, the requirement BEHIND that
  number may not line up with what the rule actually detects (that is exactly
  what task 14b's independent review did).
- [ ] **Move the `updated` date to today** — ONLY if the content really changed or
  the sources were re-verified. "I looked, nothing changed" is not an update;
  that is what the `checked` date is for.
- [ ] **Move every `sources[].checked` date to today** — if the fetch really
  happened (the first item on this checklist). Advancing the `checked` date of a
  source that was not fetched makes the protocol itself meaningless.
- [ ] **Re-evaluate the `confidence` field:**
  - If the source changed this round (as in the ASVS case) and the change was not
    foreseeable → drop it from `stable` to `evolving`.
  - If the source has not changed across several refresh rounds and its publisher
    (RFC, CWE, ASVS) has a low rate of change → consider raising it from
    `evolving` to `stable`.
  - If the source is officially a "draft" or still under discussion (RFC 6265bis
    in `doctrine/session-and-cookies.md`) → it must stay `volatile`; once it
    passes 90 days `knowledge_freshness` flags it automatically.
- [ ] **Keep the six mandatory headings in the body, in order**
  (`## Short answer`, `## Why it matters`, `## Correct configuration`,
  `## Common mistakes`, `## Limits`, `## Sources`) — that order is checked by
  `headingsOf()` in `packages/saglitzsecure/tests/knowledge-integrity.test.ts`;
  if a heading is missing or out of order, `npm test` catches it by itself.
- [ ] **Verify the `## Sources` section still contains every `url` from the
  frontmatter** — this is checked by a test too (`names every frontmatter source
  inside the Sources section`), but while reviewing by hand, make sure the text
  cites the URL in the right context.
- [ ] **Verify the `## Limits` section is still concrete** — make sure it has not
  shrunk to an evasive sentence like "this advice may not apply in some cases"
  (the test enforces a floor of 400 characters plus 2 sentences, but that is a
  lower bound, not a check on the prose).

## Finishing the round

- [ ] `npx vitest run` — the knowledge base integrity tests (`knowledge.test.ts`,
  `knowledge-integrity.test.ts`) are still green.
- [ ] For every section that changed, write in the commit message **which source
  changed and why** ("ASVS 4.0.3 → 5.0.0, chapters renumbered", for instance) —
  whoever runs the next round (probably you again, six months later) needs to
  know what has already been checked.
- [ ] Run `npx saglitzsecure knowledge --freshness` and review the output — no
  section should unexpectedly show as `volatile` and past 90 days.
- [ ] Publish the result together with a package release (see `RELEASING.md`) —
  the knowledge base is not published on its own, it ships with the next release
  of `saglitzsecure`.
