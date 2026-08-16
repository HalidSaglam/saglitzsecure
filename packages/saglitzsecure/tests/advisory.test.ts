import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  ALL_KNOWLEDGE_IDS, AREA_ALIASES, deepReviewProtocol, normalizeAreaName, REVIEW_AREAS, threatModel,
} from '../src/advisory.js';
import { KNOWLEDGE_DIR, loadKnowledge } from '../src/knowledge.js';

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sgs-adv-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  return root;
}

describe('threatModel', () => {
  it('names assets, trust boundaries and a target ASVS level for a web project', async () => {
    const root = await project({ 'package.json': '{"dependencies":{"next":"^16.0.0"}}' });
    const model = await threatModel(root);

    expect(model.kinds).toContain('web');
    expect(model.assets.length).toBeGreaterThan(0);
    expect(model.trustBoundaries.length).toBeGreaterThan(0);
    expect(model.targetLevel).toMatch(/^L[123]$/);
    expect(model.path.length).toBeGreaterThan(0);
  });

  it('produces an Apple-shaped model for an Apple project', async () => {
    const root = await project({ 'MyApp/Info.plist': '<plist><dict><key>A</key><string>b</string></dict></plist>' });
    const model = await threatModel(root);
    expect(model.kinds).toContain('apple');
    expect(model.assets.join(' ')).toMatch(/cihaz|Keychain/i);
  });

  it('grounds every step of the path in a knowledge section that exists', async () => {
    const root = await project({ 'package.json': '{"dependencies":{"next":"^16.0.0"}}' });
    const model = await threatModel(root);
    for (const step of model.path) expect(step.knowledgeId).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
  });

  it('says plainly when it cannot determine the project type', async () => {
    const root = await project({ 'notes.txt': 'hello' });
    const model = await threatModel(root);
    expect(model.kinds).toHaveLength(0);
    expect(model.notes.join(' ')).toContain('Project type could not be detected');
  });

  // ── gap 2: the "could not be detected" note must not promise a model it does not deliver ──
  it('gives a genuine generic model when the project type cannot be detected, matching what the note promises', async () => {
    const root = await project({ 'notes.txt': 'hello' });
    const model = await threatModel(root);
    expect(model.assets.length).toBeGreaterThan(0);
    expect(model.trustBoundaries.length).toBeGreaterThan(0);
    expect(model.attacker.length).toBeGreaterThan(0);
    expect(model.path.length).toBeGreaterThan(0);

    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const step of model.path) expect(docs.has(step.knowledgeId)).toBe(true);
  });
});

describe('deepReviewProtocol', () => {
  it('returns a protocol for every covered area', async () => {
    for (const area of REVIEW_AREAS) {
      const protocol = await deepReviewProtocol(area);
      expect(protocol.covered).toBe(true);
      expect(protocol.knowledgeId).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
      expect(protocol.steps.length).toBeGreaterThan(2);
      expect(protocol.evidenceRule).toMatch(/evidence/i);
    }
  });

  // ── no invention ──
  it('refuses an area it does not cover, and lists the ones it does', async () => {
    const protocol = await deepReviewProtocol('quantum-cryptography');
    expect(protocol.covered).toBe(false);
    expect(protocol.steps).toHaveLength(0);
    expect(protocol.message).toContain('is not in scope in this release');
    expect(protocol.availableAreas).toEqual([...REVIEW_AREAS]);
  });

  it('binds authz to the authorization section, not to a rule', async () => {
    const protocol = await deepReviewProtocol('authz');
    expect(protocol.knowledgeId).toBe('doctrine/authorization');
  });

  it('always forbids writing a finding without evidence', async () => {
    for (const area of REVIEW_AREAS) {
      const protocol = await deepReviewProtocol(area);
      expect(protocol.evidenceRule).toMatch(/file.*line|line.*file/i);
    }
  });
});

/**
 * Fix round 1: the old subsequence heuristic (do the letters of 'authz' occur in
 * order?) fired at random on real-world sentences — see the review note. It was
 * replaced by `AREA_ALIASES`, which offers a hint only on an exact match in a
 * HAND-WRITTEN synonym table. This block locks both directions: EVERY entry in
 * the table resolves to its own area (positive), and realistic prose, unrelated
 * security terms without abbreviations, and edge cases never produce a hint
 * (negative) — silence is the right answer to out-of-scope text.
 */
describe('deepReviewProtocol area resolution (fix round 1)', () => {
  it('resolves every alias in the table to its own area, without softening the refusal', async () => {
    for (const [area, aliases] of Object.entries(AREA_ALIASES)) {
      for (const alias of aliases) {
        const protocol = await deepReviewProtocol(alias);
        expect(protocol.covered, `${alias} → ${area}`).toBe(false);
        expect(protocol.steps, alias).toHaveLength(0);
        expect(protocol.message, alias).toContain('is not in scope in this release');
        expect(protocol.message, alias).toContain(`Did you mean \`${area}\`?`);
        expect(protocol.availableAreas).toEqual([...REVIEW_AREAS]);
      }
    }
  });

  it('resolves an exact area name typed in the wrong case or padded with whitespace as covered', async () => {
    for (const area of REVIEW_AREAS) {
      for (const variant of [area.toUpperCase(), ` ${area} `, area.replace(/-/g, '_'), area.replace(/-/g, ' ')]) {
        const protocol = await deepReviewProtocol(variant);
        expect(protocol.covered, variant).toBe(true);
        expect(protocol.knowledgeId, variant).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
        expect(protocol.steps.length, variant).toBeGreaterThan(0);
      }
    }
  });

  // These sentences produced false positives for 'tenant' or 'authz' under the
  // old subsequence rule; none of them contains an entry from the table EXACTLY,
  // so they must now stay silent.
  const REALISTIC_SENTENCES = [
    'please review my authentication flow for issues',
    'can you check if this endpoint has proper permission checks in place',
    "I'm not sure whether our database queries are safe from injection attacks",
    'the payment retry logic seems to run twice when the network is slow',
    'we store user passwords with bcrypt and rotate api keys every quarter',
  ];

  const LOREM_IPSUM =
    'Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ' +
    'ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ' +
    'ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis aute irure dolor in ' +
    'reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur.';

  const PANGRAM = 'The quick brown fox jumps over the lazy dog';

  const UNRELATED_SECURITY_TERMS = ['sanitization', 'serialization', 'sql', 'xss', 'csrf', 'rate-limit'];

  it('gives no hint for ordinary prose, lorem ipsum or a pangram', async () => {
    for (const text of [...REALISTIC_SENTENCES, LOREM_IPSUM, PANGRAM]) {
      const protocol = await deepReviewProtocol(text);
      expect(protocol.covered, text).toBe(false);
      expect(protocol.message, text).not.toMatch(/mi demek istediniz\?/);
    }
  });

  it('gives no hint for single characters, empty/blank input or bare punctuation', async () => {
    for (const text of ['a', 'x', '', '   ', '???', '---', '___']) {
      const protocol = await deepReviewProtocol(text);
      expect(protocol.covered, JSON.stringify(text)).toBe(false);
      expect(protocol.message, JSON.stringify(text)).not.toMatch(/mi demek istediniz\?/);
    }
  });

  it('gives no hint for unrelated security terms that were correctly silent before', async () => {
    for (const text of UNRELATED_SECURITY_TERMS) {
      const protocol = await deepReviewProtocol(text);
      expect(protocol.covered, text).toBe(false);
      expect(protocol.message, text).not.toMatch(/mi demek istediniz\?/);
    }
  });
});

/**
 * Fix round 2: locale-independent `toLowerCase()` turns the Turkish capital
 * dotted I (`İ`, U+0130) not into a single `i` (U+0069) but into a DECOMPOSED
 * `i` plus a combining dot (U+0069 U+0307). That is why `'YETKİLENDİRME'`
 * matched no entry — a bug that MIRRORS round 1's ASCII `I` fix.
 *
 * The test inputs are built FROM CODE POINTS via `String.fromCodePoint`; the
 * letter itself is never written into this file. That makes it structurally
 * impossible for a wrong character visually indistinguishable from `İ` (an
 * ordinary ASCII `I`, say) to slip into the test — verification "by eye" is not
 * trusted, and the next test proves it again at the code-point level.
 */
describe('deepReviewProtocol area resolution (fix round 2)', () => {
  const DOTTED_CAPITAL_I = String.fromCodePoint(0x0130); // İ

  const YETKILENDIRME_TR = `YETK${DOTTED_CAPITAL_I}LEND${DOTTED_CAPITAL_I}RME`;
  const BUSINESS_LOGIC_TR = `BUS${DOTTED_CAPITAL_I}NESS-LOG${DOTTED_CAPITAL_I}C`;
  // The second letter is the Turkish capital dotted İ (U+0130), the last an
  // ordinary ASCII capital I (U+0049) — that is exactly how 'KİRACI' is really
  // spelled, because in Turkish the capital of the dotless lower-case ı is the
  // ordinary ASCII I.
  const KIRACI_TR = `K${DOTTED_CAPITAL_I}RACI`;

  it('proves its fixtures actually contain U+0130, by codepoint rather than by eye', () => {
    for (const text of [YETKILENDIRME_TR, BUSINESS_LOGIC_TR, KIRACI_TR]) {
      const codePoints = [...text].map((ch) => ch.codePointAt(0));
      expect(codePoints, text).toContain(0x0130);
      // Also prove the decomposed form (i + U+0307) did not slip into the test
      // BY ACCIDENT: `String.fromCodePoint(0x0130)` always produces ONE code
      // point.
      expect(codePoints, text).not.toContain(0x0307);
    }
  });

  it('hints authz for YETKİLENDİRME (Turkish dotted capital I), without covering it', async () => {
    const protocol = await deepReviewProtocol(YETKILENDIRME_TR);
    expect(protocol.covered).toBe(false);
    expect(protocol.steps).toHaveLength(0);
    expect(protocol.message).toContain('is not in scope in this release');
    expect(protocol.message).toContain('Did you mean `authz`?');
  });

  it('resolves BUSİNESS-LOGİC (caps-lock Turkish spelling of the canonical name) as fully covered', async () => {
    const protocol = await deepReviewProtocol(BUSINESS_LOGIC_TR);
    expect(protocol.covered).toBe(true);
    expect(protocol.knowledgeId).toBe('doctrine/business-logic-abuse');
    expect(protocol.steps.length).toBeGreaterThan(0);
  });

  it('hints tenant for KİRACI (mixed Turkish dotted capital I and ASCII capital I)', async () => {
    const protocol = await deepReviewProtocol(KIRACI_TR);
    expect(protocol.covered).toBe(false);
    expect(protocol.message).toContain('Did you mean `tenant`?');
  });

  // Regression lock: round 1's ASCII upper-case fix must NOT be broken by this
  // one — there was no reverting to `toLocaleLowerCase('tr')`.
  it('still resolves plain ASCII-uppercase area names as fully covered', async () => {
    for (const area of REVIEW_AREAS) {
      const protocol = await deepReviewProtocol(area.toUpperCase());
      expect(protocol.covered, area).toBe(true);
      expect(protocol.knowledgeId, area).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
    }
  });

  /**
   * A direct, explicit collision check (not an assumption): no two different
   * aliases fall onto the same normalised key, and no alias collides with the
   * canonical name of ANOTHER area. With four areas and few aliases this is
   * exactly enumerable — and it is checked directly, by calling
   * `normalizeAreaName` itself.
   */
  it('has no normalization collisions among canonical area names and aliases', () => {
    const canonicalKeys = new Map(REVIEW_AREAS.map((a) => [normalizeAreaName(a), a]));
    expect(canonicalKeys.size, 'canonical area names collided with each other').toBe(REVIEW_AREAS.length);

    const seenByKey = new Map<string, string>();
    for (const [area, aliases] of Object.entries(AREA_ALIASES)) {
      for (const alias of aliases) {
        const key = normalizeAreaName(alias);

        const canonicalHit = canonicalKeys.get(key);
        expect(
          canonicalHit === undefined || canonicalHit === area,
          `'${alias}' (${area}) collides with another area's canonical name: '${String(canonicalHit)}'`,
        ).toBe(true);

        const priorArea = seenByKey.get(key);
        expect(
          priorArea === undefined || priorArea === area,
          `'${alias}' (${area}) falls onto the same key already seen for area '${String(priorArea)}'`,
        ).toBe(true);
        seenByKey.set(key, area);
      }
    }
  });
});

// ── gap 1: the knowledgeId of every path step and every area must resolve ──
describe('knowledge grounding', () => {
  it('resolves every knowledge id the module can cite against the knowledge base', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);

    // Verified directly against ALL_KNOWLEDGE_IDS, not indirectly (through the
    // values threatModel/deepReviewProtocol produce): a filtering step in between
    // could hide a non-existent id from the indirect path, but it cannot delete
    // it from ALL_KNOWLEDGE_IDS.
    expect(ALL_KNOWLEDGE_IDS.length).toBeGreaterThan(0);
    for (const id of ALL_KNOWLEDGE_IDS) {
      expect(docs.has(id), `points at an unknown knowledge section: ${id}`).toBe(true);
    }
  });
});
