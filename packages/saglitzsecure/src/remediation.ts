import { discover, ruleById, type Finding } from './core/index.js';
import { detectIdiom, type ProjectIdiom } from './idiom.js';
import { KNOWLEDGE_DIR, loadKnowledge, type KnowledgeSource } from './knowledge.js';
import { loadScan } from './scanstore.js';
import { selectSnippet } from './snippet.js';

export interface RemediationStep {
  fingerprint: string;
  ruleId: string;
  title: string;
  target: { file: string; line: number };
  change: {
    /**
     * The safe code. One of exactly two things, and `snippetSelectedFor` says which:
     *
     * - **A block SELECTED for this project.** The knowledge document declared, with an
     *   `<!-- idiom: fact=value -->` marker, which of its `## Correct configuration`
     *   blocks is written for which value of which `ProjectIdiom` field; exactly one such
     *   block named a value this project actually has, and this is that block — its
     *   prose lead-in included, so it still reads as an instruction. `snippetSelectedFor`
     *   is set and names the fact and value that drove the choice. This is spec §5.1's
     *   promise: a project that writes `res.cookie` gets the `res.cookie` form.
     *
     *   A selected block is ONE BLOCK OF THE SECTION, not the section — typically a small
     *   fraction of it. What the section says around it (a normative rule the block
     *   assumes, a second step such as regenerating the session id, the shape of the
     *   header on the wire) does NOT travel with it. The whole section stays reachable and
     *   this step names where: `rationale.knowledgeId` is the document id, which
     *   `security_guide` and `explain_finding` return in full.
     * - **The whole `## Correct configuration` section, AS IS** — byte-for-byte the same
     *   in every project. This is what comes back when the document declares no blocks,
     *   or when none of them (or more than one) names a value this project has. Nothing
     *   is ever picked for being "closest"; `snippetSelectedFor` is then absent and the
     *   existing honesty machinery (`tailored`, `idiom`, the plan note) applies unchanged.
     *
     * Either way the tool writes no file: whoever applies the step still reads it.
     */
    snippet: string;
    /**
     * Present ONLY when `snippet` is a block the knowledge document declared for a fact
     * read from THIS project, naming that fact (a `ProjectIdiom` field) and its value.
     * Absent means `snippet` is the whole section and has not been fitted to anything.
     *
     * This — not `tailored` — is the field that claims the code matches the project's own
     * idiom. The two say different things and neither implies the other's strength; see
     * `tailored` below.
     */
    snippetSelectedFor?: { fact: string; value: string };
    /**
     * This field claims only this: at least one REAL fact about the project was read, and
     * that fact (or those facts) are listed in `idiom`. It does NOT say "the snippet fits
     * this project" — for that claim you have to look at `snippetSelectedFor`, and
     * otherwise at the contents of `idiom`. This field can never be `true` while `idiom`
     * is empty (see `applyTailoredInvariant`), so it must not be presented apart from
     * `idiom` — one is the evidence for the other.
     *
     * Its MEANING IS UNCHANGED by snippet selection, deliberately. Selecting a block is
     * strictly stronger evidence than anything `isTailored`'s per-rule table looks at, so
     * a selection also satisfies this field's existing definition (a real fact was read,
     * and it is in `idiom`) — which is why `tailoredForStep` folds it in. What a selection
     * does NOT do is change what a reader may conclude from `tailored: true` on its own.
     */
    tailored: boolean;
    /**
     * The evidence for the `tailored` claim: the real project facts that were read (or left
     * empty because none could be).
     *
     * One entry is not a project fact but a statement about what the tool DID with one:
     * when a block was selected, `snippet selected for <fact>: <value>` is appended, naming
     * which of the facts above drove the choice (the others were read and did not). It
     * deliberately duplicates the fact it refers to — `idiom` is read as a list by humans
     * and by models, and the machine-readable form of the same statement is
     * `snippetSelectedFor`.
     */
    idiom: string[];
  };
  rationale: {
    knowledgeId: string;
    updated: string;
    sources: KnowledgeSource[];
    text: string;
  };
  /**
   * The text under the knowledge section's `## Limits` heading — it describes where the
   * section's OWN scope ends (which keys are public by design, say, what a lockfile does
   * NOT guarantee, the irreversibility of HSTS `preload`).
   *
   * This field does NOT say what THIS CHANGE might break, nor how to verify it — no such
   * analysis exists in this release. Its old name implied it did (`breakingRisk`), which is
   * why it was renamed to `knowledgeLimits` during the phase 1a acceptance round; the
   * contents did not change, only the name now says what it carries.
   */
  knowledgeLimits: string;
  order: number;
}

export interface RemediationPlan {
  scanId: string;
  steps: RemediationStep[];
  notes: string[];
}

/**
 * Order of application. Some fixes depend on others: revoking the key inside `.env`
 * without first adding `.env` to `.gitignore` lets the key leak again on the next
 * commit. A lower number is applied first.
 */
const ORDER: Record<string, number> = {
  'secret/env-file-not-ignored': 10,
  'deps/lockfile-missing': 20,
  'secret/private-key-file-in-repo': 30,
  'secret/hardcoded-api-key': 40,
  'secret/public-prefix-leak': 40,
  'config/cors-wildcard-with-credentials': 50,
  'config/cookie-missing-secure-httponly-samesite': 50,
  'transport/http-url-in-source': 60,
  'apple/ats-arbitrary-loads': 60,
  'apple/missing-usage-description': 70,
  'header/csp-unsafe-inline': 80,
  'header/csp-missing': 80,
  'header/frame-ancestors-missing': 85,
  'header/hsts-missing': 90,
  'header/x-content-type-options-missing': 95,
};
const DEFAULT_ORDER = 100;

/**
 * Extracts one section from a knowledge document. Returns empty when the section
 * is not found — it does not invent one.
 *
 * The same two rules as `headingsOf` in `knowledge-integrity.test.ts` apply here:
 * the search is anchored to the START OF A LINE (heading text occurring inside an
 * example or an inline link does not match), and `## `-shaped lines inside code
 * fences (```) do NOT count as headings — otherwise the section would be cut off
 * in the middle of a fence and an unclosed code fence would be presented as
 * "safe code".
 */
export function sectionOf(body: string, heading: string): string {
  const lines = body.split('\n');
  let inFence = false;
  let start = -1;
  let end = lines.length;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (line.trimStart().startsWith('```')) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;

    if (start < 0) {
      if (line.trim() === heading) start = i + 1;
      continue;
    }
    if (line.startsWith('## ')) {
      end = i;
      break;
    }
  }

  if (start < 0) return '';
  return lines.slice(start, end).join('\n').trim();
}

/**
 * Judges the idiom by what the rule is about: for a cookie rule, knowing the project's
 * cookie idiom is a fact that supports `tailored`; for a header rule, knowing the
 * configuration file is. An unrelated detection does not support `tailored`.
 *
 * This feeds the `tailored`/`idiom` flag alone. WHICH BLOCK of the knowledge section
 * becomes `change.snippet` is decided separately, by `selectSnippet` reading the
 * document's own markers — not here, and not by any judgement about the rule.
 */
function idiomFor(ruleId: string, idiom: ProjectIdiom): string[] {
  const facts: string[] = [];
  if (idiom.framework.length > 0) facts.push(`framework: ${idiom.framework.join(', ')}`);
  if (ruleId.startsWith('config/cookie') && idiom.cookieApi !== undefined) {
    facts.push(`cookie idiom: ${idiom.cookieApi}`);
  }
  if (ruleId.startsWith('header/') && idiom.headerConfigFile !== undefined) {
    facts.push(`header configuration: ${idiom.headerConfigFile}`);
  }
  if (ruleId.startsWith('secret/') && idiom.envExampleFile !== undefined) {
    facts.push(`example environment file: ${idiom.envExampleFile}`);
  }
  if (ruleId === 'deps/lockfile-missing' && idiom.packageManager !== undefined) {
    facts.push(`package manager: ${idiom.packageManager}`);
  }
  return facts;
}

/**
 * Returns `tailored: true` when the idiom the rule cares about was detected. This does NOT
 * mean the snippet WAS WRITTEN FOR THE PROJECT — only that the fact `idiomFor` gathered is
 * relevant to this rule (see `RemediationStep.change.snippet`).
 *
 * There is NO special shortcut for `secret/*`: even though the `.gitignore`/environment
 * variable approach is the same in every project, the knowledge document's `snippet` (the
 * `NEXT_PUBLIC_` prefix in Next.js, `app/api/.../route.ts`) can be framework-specific — so
 * the secret rules go through the general `framework` check like everything else.
 */
function isTailored(ruleId: string, idiom: ProjectIdiom): boolean {
  if (ruleId.startsWith('config/cookie')) return idiom.cookieApi !== undefined;
  if (ruleId.startsWith('header/')) return idiom.headerConfigFile !== undefined;
  if (ruleId === 'deps/lockfile-missing') return idiom.packageManager !== undefined;
  return idiom.framework.length > 0;
}

/**
 * A step that says "tailored" while carrying no project fact is a contradiction: the claim
 * of tailoring must have evidence. `isTailored`'s per-rule table may drift as rules are
 * added; this one-way invariant cannot — every "tailored" claim without evidence falls
 * back to generic here, automatically.
 */
export function applyTailoredInvariant(tailored: boolean, facts: readonly string[]): boolean {
  return tailored && facts.length > 0;
}

/**
 * The whole `tailored` decision for one step, in one place.
 *
 * `byRule` is `isTailored`'s per-rule judgement. `snippetSelected` is the second, stronger
 * route to the SAME claim: if the knowledge document declared a block for a fact this
 * project carries and that block was selected, then a real fact about this project was
 * read — which is exactly what `tailored` means. Without this `||`, a step could carry a
 * snippet fitted to the project AND the plan note saying "the project's idiom could not
 * be read; the suggested code is generic". Both cannot be true at once, and the note is
 * the one that would be false.
 *
 * This does not exist because some rule produces that state today — it exists because
 * `isTailored`'s table and the corpus's markers drift independently, and one of the two
 * combinations is a self-contradicting plan. `applyTailoredInvariant` still has the last
 * word: no claim without evidence in `idiom`.
 */
export function tailoredForStep(
  byRule: boolean,
  snippetSelected: boolean,
  facts: readonly string[],
): boolean {
  return applyTailoredInvariant(byRule || snippetSelected, facts);
}

export async function remediationPlan(
  root: string,
  scanId: string,
  fingerprints: readonly string[],
): Promise<RemediationPlan> {
  const report = await loadScan(root, scanId);
  const byFingerprint = new Map(report.findings.map((f) => [f.fingerprint, f]));

  // The caller may pass the same fingerprint more than once; deduplicated while
  // preserving first-seen order — otherwise the same step and the same note
  // would be produced repeatedly.
  const uniqueFingerprints = [...new Set(fingerprints)];

  const missing = uniqueFingerprints.filter((fp) => !byFingerprint.has(fp));
  if (missing.length > 0) {
    throw new Error(`Fingerprint not present in this scan: ${missing.join(', ')}`);
  }

  const docs = await loadKnowledge(KNOWLEDGE_DIR);
  const discovery = await discover(root);
  const idiom = detectIdiom(discovery.files, discovery.project);

  const notes: string[] = [];
  const steps: RemediationStep[] = [];

  for (const fingerprint of uniqueFingerprints) {
    const finding = byFingerprint.get(fingerprint) as Finding;
    const rule = ruleById.get(finding.ruleId);
    const doc = rule === undefined ? undefined : docs.get(rule.knowledgeId);
    if (rule === undefined || doc === undefined) {
      throw new Error(`Could not resolve the knowledge section for \`${finding.ruleId}\``);
    }

    // `rawBody`, not `body`: the selector is the one caller that has to see the markers —
    // they are the declaration it reads. Everything else in this function takes `body`,
    // which arrives with them already gone.
    const selection = selectSnippet(sectionOf(doc.rawBody, '## Correct configuration'), idiom);

    const facts = idiomFor(finding.ruleId, idiom);
    if (selection.selectedFor !== undefined) {
      // `change.idiom` has to say which fact DROVE the choice, not merely that the fact
      // was among those read: `idiomFor` already lists several, and only one of them
      // picked the block.
      facts.push(
        `snippet selected for ${selection.selectedFor.fact}: ${selection.selectedFor.value}`,
      );
    }
    const tailored = tailoredForStep(
      isTailored(finding.ruleId, idiom),
      selection.selectedFor !== undefined,
      facts,
    );
    if (!tailored) {
      notes.push(
        `The project's idiom could not be read for \`${finding.ruleId}\`; the suggested code ` +
        'is generic and has to be adapted to your project\'s own idiom.',
      );
    }

    steps.push({
      fingerprint,
      ruleId: finding.ruleId,
      title: finding.title,
      target: { file: finding.evidence[0].file, line: finding.evidence[0].line },
      change: {
        snippet: selection.snippet,
        tailored,
        idiom: facts,
        ...(selection.selectedFor === undefined ? {} : { snippetSelectedFor: selection.selectedFor }),
      },
      rationale: {
        knowledgeId: doc.id,
        updated: doc.updated,
        sources: doc.sources,
        text: sectionOf(doc.body, '## Why it matters'),
      },
      knowledgeLimits: sectionOf(doc.body, '## Limits'),
      order: ORDER[finding.ruleId] ?? DEFAULT_ORDER,
    });
  }

  steps.sort((a, b) => a.order - b.order);
  return { scanId, steps, notes };
}
