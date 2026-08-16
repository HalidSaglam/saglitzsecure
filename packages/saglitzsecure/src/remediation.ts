import { discover, ruleById, type Finding } from '@saglitz/security-core';
import { detectIdiom, type ProjectIdiom } from './idiom.js';
import { KNOWLEDGE_DIR, loadKnowledge, type KnowledgeSource } from './knowledge.js';
import { loadScan } from './scanstore.js';

export interface RemediationStep {
  fingerprint: string;
  ruleId: string;
  title: string;
  target: { file: string; line: number };
  change: {
    /**
     * The knowledge base's canonical safe configuration — the knowledge section's
     * `## Correct configuration` heading, AS IS. It is NOT written to fit the project's
     * idiom: for a given rule it is byte-for-byte the same in every project, even when
     * `tailored: true`. Fitting the snippet to the project's own idiom (framework, existing
     * configuration file, cookie API) happens NOT here but by hand, by whoever applies it
     * (see `tailored`/`idiom`) — that fitting was deliberately DEFERRED in phase 1a; see
     * spec §5.1 and the plan's "deliberately not done in phase 1a" section.
     */
    snippet: string;
    /**
     * This field claims only this: at least one REAL fact about the project was read, and
     * that fact (or those facts) are listed in `idiom`. It does NOT say "the snippet fits
     * this project" — for that claim you have to look at the contents of `idiom`. This
     * field can never be `true` while `idiom` is empty (see `applyTailoredInvariant`), so
     * it must not be presented apart from `idiom` — one is the evidence for the other.
     */
    tailored: boolean;
    /** The evidence for the `tailored` claim: the real project facts that were read (or left empty because none could be). */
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
 * This feeds the `tailored`/`idiom` flag alone — it does not change `change.snippet`
 * ITSELF in any way; the snippet is always the knowledge section's text (see `snippet`'s
 * own doc comment).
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

    const facts = idiomFor(finding.ruleId, idiom);
    const tailored = applyTailoredInvariant(isTailored(finding.ruleId, idiom), facts);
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
        snippet: sectionOf(doc.body, '## Correct configuration'),
        tailored,
        idiom: facts,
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
