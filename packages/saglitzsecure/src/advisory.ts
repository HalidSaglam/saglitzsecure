import { discover } from '@saglitz/security-core';
import { KNOWLEDGE_DIR, loadKnowledge } from './knowledge.js';

/**
 * The areas `deep_review_protocol` can speak to. Each is tied to a knowledge
 * section; an area that cannot be tied to one cannot be in this list, because
 * then the tool would be proposing a method with no source behind it.
 */
export const REVIEW_AREAS = ['authz', 'tenant', 'business-logic', 'session'] as const;
export type ReviewArea = (typeof REVIEW_AREAS)[number];

const AREA_SECTION: Record<ReviewArea, string> = {
  authz: 'doctrine/authorization',
  tenant: 'doctrine/tenant-isolation',
  'business-logic': 'doctrine/business-logic-abuse',
  session: 'doctrine/session-and-cookies',
};

const AREA_STEPS: Record<ReviewArea, string[]> = {
  authz: [
    'Look for where authorization is missing, not where authentication HAPPENS: every endpoint that verifies the session but never checks who owns the resource.',
    'List every query that fetches a resource by its id. Does the query itself carry an ownership condition, or is ownership checked afterwards (or not at all)?',
    'Trace where the role is read from. If it is read from a field sent by the client, there is no authorization.',
    'Walk the write endpoints separately: reads may be protected while writes were forgotten.',
    'Establish the default: when a new endpoint is added, is it unprotected, or is it denied?',
  ],
  tenant: [
    'Find where the tenant id comes from. If it comes from the client, there is no isolation.',
    'Determine which layer enforces isolation: the data layer (RLS or a mandatory predicate), or application code?',
    'Inspect shared cache keys: is the tenant id part of the key?',
    'Walk background jobs and scheduled tasks — do they carry tenant context?',
    'Check whether a cross-tenant test exists. Without one, the isolation claim is unverified.',
  ],
  'business-logic': [
    'List every field carrying money, quantity or credit. Are negative and zero values rejected on the server?',
    'Map out the multi-step flows. Can a step in the middle be called directly?',
    'Find everything that is single-use (coupons, invites, refunds) and determine how each is protected against being used twice.',
    'Flag state-changing endpoints that have no idempotency key.',
    'Ask what two concurrent copies of the same request would do — race conditions are the most common abuse in this area.',
  ],
  session: [
    'Check whether the session id is regenerated at login (session fixation).',
    'Check whether logout invalidates the session server-side; deleting the cookie alone is not enough.',
    'Determine whether cookie flags are set in one central helper or at every call site.',
    'Review the session lifetime and the refresh flow.',
  ],
};

const EVIDENCE_RULE =
  'Every finding produced with this protocol is justified by pointing at a file and a line. ' +
  'If you cannot show evidence, it is not a finding but a question; write it as one.';

/**
 * A single lower-casing step that is independent of the Turkish locale but
 * still lower-cases Turkish letters and English input CORRECTLY. This is the
 * ONE lower-casing function everywhere in this package must use
 * (`normalizeAreaName`, `security_guide`'s topic search) — a third variant does
 * not get written.
 *
 * Lower-casing with the Turkish locale (`toLocaleLowerCase('tr')`) is
 * DELIBERATELY not used: that rule turns ASCII `I` into dotless `ı`, which
 * would make ordinary English input such as 'BUSINESS-LOGIC' or 'SESSION' stop
 * matching (this package's own bug — repeated in three separate places, see the
 * `security_guide` fix in `mcp.ts`).
 *
 * But plain `toLowerCase()` has a trap of its OWN: lower-casing the Turkish
 * capital dotted I (`İ`, U+0130) without a locale produces not a single `i`
 * (U+0069) but a DECOMPOSED `i` plus a combining dot above (U+0069 U+0307).
 * That is why 'YETKİLENDİRME', or 'BUSİNESS-LOGİC' typed with caps lock,
 * matched no entry at all. So `İ` is mapped to a plain `i` first, BEFORE
 * `toLowerCase()`; then any lone combining dot left over after lower-casing is
 * stripped.
 */
export function safeLowerCase(value: string): string {
  // The Turkish letters are built EXPLICITLY from their code points via
  // `String.fromCodePoint(0xHEX)`, to stop an invisible or wrong Unicode
  // character from slipping into the source — the letter itself is never
  // written into the file, so there is no risk of it being silently replaced by
  // a character an editor cannot tell apart visually (an accidental ASCII 'I',
  // say, or a variant belonging to another language).
  const withPlainDottedI = value.replace(new RegExp(String.fromCodePoint(0x0130), 'g'), 'i');
  return withPlainDottedI.toLowerCase()
    .replace(new RegExp(String.fromCodePoint(0x0307), 'g'), ''); // stray combining dot above
}

/**
 * This exists for the alias table, and it is load-bearing on BOTH sides of it.
 * `AREA_ALIASES` still holds Turkish entries (`yetkilendirme`, `kiracı`,
 * `iş mantığı`, `çerez`) so that someone typing them lands on the right area —
 * so the table is itself a haystack that carries these letters, and both the
 * query and the entry are folded through here before they are compared. Take
 * this fold out of `normalizeAreaName` and a Turkish-typed alias stops
 * resolving (the `KİRACI` case in `advisory.test.ts` goes red).
 *
 * `security_guide` folds its corpus side through here too, but that half is a
 * no-op today: the knowledge base is English, so removing it changes nothing and
 * breaks no test. It stays for symmetry — one normalisation path for both
 * lookups, and a future non-ASCII document does not silently stop matching.
 *
 * The ambiguity it removes: plain `toLowerCase()` is locale-independent and
 * ALWAYS turns ASCII capital `I` into dotted `i`. Someone typing the alias
 * `kiracı` on an ASCII keyboard, or in caps as 'KIRACI', ends up at `kiraci`
 * after `safeLowerCase`; the table entry, written with the real Turkish `ı`,
 * stays `kiracı`. `safeLowerCase` alone reads ASCII `I` one way and leaves `ı`
 * untouched, so the two never meet — whichever direction it leans, it cannot
 * resolve this on its own.
 *
 * The fix is to REMOVE the ambiguity: fold dotted `i` and dotless `ı` onto the
 * SAME ASCII `i`. Both sides then collapse to one letter regardless of which
 * keyboard or spelling habit produced them. The other Turkish letters
 * (`ğ ş ç ö ü`) carry no such ambiguity (they fold one-way onto their ASCII
 * roots) but are folded in the same place for consistency.
 *
 * SHARED BY `normalizeAreaName` AND `security_guide`'s topic search — this
 * function existing is what prevents a third variant. Separator (space/hyphen/
 * underscore) stripping is NOT done here: that is specific to
 * `normalizeAreaName` (see its docs) and would break multi-word free-text
 * search.
 */
export function foldTurkishDiacritics(value: string): string {
  return value
    .replace(new RegExp(String.fromCodePoint(0x0131), 'g'), 'i') // dotless i
    .replace(new RegExp(String.fromCodePoint(0x011f), 'g'), 'g') // g with breve
    .replace(new RegExp(String.fromCodePoint(0x015f), 'g'), 's') // s with cedilla
    .replace(new RegExp(String.fromCodePoint(0x00e7), 'g'), 'c') // c with cedilla
    .replace(new RegExp(String.fromCodePoint(0x00f6), 'g'), 'o') // o with diaeresis
    .replace(new RegExp(String.fromCodePoint(0x00fc), 'g'), 'u'); // u with diaeresis
}

/**
 * Reduces the different spellings of a known area name (case, leading/trailing
 * whitespace, space/hyphen/underscore separators, Turkish diacritics) to a
 * single comparison key. It absorbs ONLY spelling differences and never changes
 * the word: 'AUTHZ', 'business_logic' or 'business logic' therefore resolve
 * directly to the covered area they already are — rather than being rejected
 * and then suggested back to the caller.
 *
 * Lower-casing is left to `safeLowerCase` and diacritic folding to
 * `foldTurkishDiacritics` (both SHARED with `security_guide`'s topic search —
 * see those functions' docs). The only thing added here is separator
 * (space/hyphen/underscore) stripping. That removes the need to keep two table
 * entries such as both 'kiracı' and 'kiraci', and also covers spellings nobody
 * enumerated by hand — which is why `AREA_ALIASES` now keeps only the correctly
 * accented spelling (see the collision test: across the four areas and all
 * aliases, no normalised key collides with a different area).
 *
 * Separator stripping is DELIBERATELY not inherited by `security_guide`'s
 * free-text search: matching a fixed set of area names is one thing, SEARCHING
 * a multi-word topic string inside a document body is another — stripping
 * separators breaks a multi-word search (see `mcp.ts`).
 */
// Exercised directly by a test (`advisory.test.ts`): that no normalised key of
// `AREA_ALIASES` collides with one of `REVIEW_AREAS` is verified by calling
// THIS function itself.
export function normalizeAreaName(value: string): string {
  const folded = foldTurkishDiacritics(safeLowerCase(value.trim()));
  return folded.replace(/[\s_-]+/g, '');
}

const CANONICAL_BY_NORMALIZED: ReadonlyMap<string, ReviewArea> = new Map(
  REVIEW_AREAS.map((candidate) => [normalizeAreaName(candidate), candidate]),
);

/**
 * A hand-written, FINITE synonym table for abbreviations, translations and
 * related terms — not a similarity METRIC. With four fixed areas the ways a
 * caller can miss are enumerable and can be written out by hand, which is why
 * this is preferred over a fuzzy measure (edit distance, substring checks, ...).
 * Why such a measure does not work was verified by hand: the normalised edit
 * distance between 'authz' and 'authorization' is about 62% of the 13-character
 * string (8/13) — a threshold loose enough to catch that also catches ordinary
 * prose (see the tests). The relationship is ABBREVIATION/TRANSLATION, not
 * spelling PROXIMITY; no string metric rescues that, only knowing the word does.
 *
 * With no match, the tool stays silent: on free text it has nothing to say and
 * must not act as if it did.
 */
// Exercised directly by a test (`advisory.test.ts`): that every entry resolves
// to its own area is verified against the table itself — a separate list copied
// by hand into the test would go stale silently when the table changed.
//
// The Turkish entries are kept only in their correctly accented spelling (e.g.
// 'kiracı', 'iş mantığı'); the second, ASCII-folded copy ('kiraci', 'is
// mantigi') is GONE — `normalizeAreaName` already performs that fold, so the
// second copy was both redundant and failed to cover spellings nobody
// enumerated (e.g. 'Kİracı'). They stay because they cost nothing and a Turkish
// speaker typing `yetkilendirme` should still be pointed at `authz`. When this
// table changes, the collision test in `advisory.test.ts` automatically
// verifies that no normalised key COLLIDES with a different area or with a
// canonical area name.
export const AREA_ALIASES: Record<ReviewArea, readonly string[]> = {
  authz: ['authorization', 'authorisation', 'authorization-check', 'yetkilendirme', 'yetki'],
  tenant: ['tenant-isolation', 'multi-tenant', 'multitenancy', 'kiracı', 'kiracı-izolasyonu'],
  'business-logic': ['iş mantığı'],
  session: ['sessions', 'session-management', 'cookies', 'oturum', 'çerez'],
};

const HINT_BY_NORMALIZED: ReadonlyMap<string, ReviewArea> = new Map(
  Object.entries(AREA_ALIASES).flatMap(([reviewArea, aliases]) => aliases
    .map((alias) => [normalizeAreaName(alias), reviewArea as ReviewArea] as const)),
);

/**
 * For an unknown area name, returns a hint ONLY when the hand-written synonym
 * table holds an EXACT match. `deepReviewProtocol` still says plainly that it
 * does not cover the area — the hint is appended ON TOP of the refusal and
 * never softens it.
 */
function aliasedArea(area: string): ReviewArea | undefined {
  return HINT_BY_NORMALIZED.get(normalizeAreaName(area));
}

export interface ReviewProtocol {
  area: string;
  covered: boolean;
  knowledgeId: string;
  steps: string[];
  evidenceRule: string;
  message: string;
  availableAreas: string[];
}

export async function deepReviewProtocol(area: string): Promise<ReviewProtocol> {
  // A spelling difference (case, separators) is the area ITSELF, not a
  // different word — so it resolves directly to the covered area.
  const canonical = CANONICAL_BY_NORMALIZED.get(normalizeAreaName(area));
  if (canonical === undefined) {
    // Inventing a method for an area that is not covered is the protocol-shaped
    // way of giving security advice with no source behind it (spec §8.2). The
    // hint is no exception: it consults only the hand-written synonym table,
    // claims nothing about coverage, and never softens the refusal.
    const hint = aliasedArea(area);
    return {
      area,
      covered: false,
      knowledgeId: '',
      steps: [],
      evidenceRule: EVIDENCE_RULE,
      message:
        `\`${area}\` is not in scope in this release. This tool does not propose a method ` +
        'for an area it does not cover; pick one of the areas below.' +
        (hint === undefined ? '' : ` Did you mean \`${hint}\`?`),
      availableAreas: [...REVIEW_AREAS],
    };
  }

  const typed = canonical;
  const knowledgeId = AREA_SECTION[typed];
  const docs = await loadKnowledge(KNOWLEDGE_DIR);
  if (!docs.has(knowledgeId)) {
    throw new Error(`No knowledge section found for area \`${area}\`: ${knowledgeId}`);
  }

  return {
    area,
    covered: true,
    knowledgeId,
    steps: [...AREA_STEPS[typed]],
    evidenceRule: EVIDENCE_RULE,
    message: `Review protocol for \`${area}\`. The rationale lives in section \`${knowledgeId}\`.`,
    availableAreas: [...REVIEW_AREAS],
  };
}

export interface ThreatModel {
  root: string;
  kinds: string[];
  framework: string[];
  assets: string[];
  trustBoundaries: string[];
  attacker: string[];
  targetLevel: 'L1' | 'L2' | 'L3';
  path: Array<{ knowledgeId: string; why: string }>;
  notes: string[];
}

const WEB_PATH: Array<{ knowledgeId: string; why: string }> = [
  { knowledgeId: 'doctrine/secrets-management', why: 'A leaked secret is the cheapest and most common first step.' },
  { knowledgeId: 'doctrine/authorization', why: 'The layer that cannot be audited statically and is exploited most often.' },
  { knowledgeId: 'doctrine/session-and-cookies', why: 'Stealing a session is the shortest way around authorization.' },
  { knowledgeId: 'web/security-headers-csp', why: 'The carrier of the XSS and framing defences.' },
  { knowledgeId: 'web/cors-and-cross-origin', why: 'The trust boundary of an API called from the browser.' },
  { knowledgeId: 'doctrine/transport-security', why: 'Every hop in between can read unencrypted traffic.' },
  { knowledgeId: 'doctrine/supply-chain', why: 'Your dependencies are as much you as your own code is.' },
];

const APPLE_PATH: Array<{ knowledgeId: string; why: string }> = [
  { knowledgeId: 'apple/ats-and-networking', why: 'Encrypting the traffic leaving the device is the first defence.' },
  { knowledgeId: 'apple/privacy-manifest-and-permissions', why: 'If a permission justification is missing, the app is terminated at runtime.' },
  { knowledgeId: 'doctrine/secrets-management', why: 'A key embedded in the client is public the moment it ships.' },
];

/**
 * The type-independent path used when the project type cannot be detected. It
 * holds for any software without reading a single file of the repository: input
 * validation, identity/session, secrets and dependencies exist in every stack.
 * The note text promises this model; promising it and then returning nothing is
 * the same class of defect as phase 0's "no findings" report — which is why a
 * real model is returned here.
 */
const GENERIC_PATH: Array<{ knowledgeId: string; why: string }> = [
  { knowledgeId: 'doctrine/secrets-management', why: 'Whatever the stack, a leaked secret is the cheapest first step.' },
  { knowledgeId: 'doctrine/authorization', why: 'Missing authorization is exploited the same way whatever the language or framework.' },
  { knowledgeId: 'doctrine/supply-chain', why: 'Every piece of software has dependencies; they are part of the attack surface too.' },
];

/**
 * The union of EVERY knowledge section id this module can refer to: `WEB_PATH`,
 * `APPLE_PATH`, `GENERIC_PATH` and `AREA_SECTION`. The grounding test verifies
 * this directly against `loadKnowledge(KNOWLEDGE_DIR)` — not indirectly (via,
 * say, the `path` `threatModel` produces), because a filtering step in between
 * could drop a non-existent id before the test ever sees it.
 * OBLIGATION: when a new table carrying knowledge section ids is added, that
 * table must be added HERE too; if it is not, the grounding test no longer
 * covers it.
 */
export const ALL_KNOWLEDGE_IDS: readonly string[] = [...new Set([
  ...WEB_PATH.map((step) => step.knowledgeId),
  ...APPLE_PATH.map((step) => step.knowledgeId),
  ...GENERIC_PATH.map((step) => step.knowledgeId),
  ...Object.values(AREA_SECTION),
])];

export async function threatModel(root: string): Promise<ThreatModel> {
  const discovery = await discover(root);
  const { kinds, framework } = discovery.project;

  const assets: string[] = [];
  const trustBoundaries: string[] = [];
  const attacker: string[] = [];
  const notes: string[] = [];
  const path: Array<{ knowledgeId: string; why: string }> = [];

  if (kinds.includes('web')) {
    assets.push(
      'user accounts and their sessions',
      'server-side secrets (API keys, database credentials)',
      'business data belonging to users',
    );
    trustBoundaries.push(
      'browser ↔ server (everything from the client is hostile input)',
      'server ↔ third-party services',
      'build time ↔ runtime (every value that enters the client bundle is public)',
    );
    attacker.push(
      'an unauthenticated internet user',
      'an authenticated but unauthorised user (the one missed most often)',
      'anyone who can read the repository (open source, a fork, a leaked backup)',
    );
    path.push(...WEB_PATH);
  }

  if (kinds.includes('apple')) {
    assets.push(
      'user data stored on the device (Keychain, file system)',
      'in-app credentials and session tokens',
    );
    trustBoundaries.push(
      'app ↔ network (ATS guards this boundary)',
      'app ↔ operating system permissions',
    );
    attacker.push(
      'someone with physical access to the device',
      'an attacker on the same network',
      'someone reverse-engineering the app (client code is public)',
    );
    path.push(...APPLE_PATH);
  }

  if (kinds.length === 0) {
    // There is a real model below: the set of assets, boundaries and attackers
    // common to any software even when the project type is unknown, plus a
    // reading path built on it. The note text reflects that accurately — it does
    // not point at empty arrays.
    assets.push(
      'credentials and secret keys',
      'user data (its shape and where it is stored are unknown)',
    );
    trustBoundaries.push(
      'this software ↔ everything that calls it (treated as untrusted because the input source is unknown)',
      'this software ↔ its dependencies',
    );
    attacker.push(
      'anyone who can run this software or feed input to it',
    );
    path.push(...GENERIC_PATH);
    notes.push(
      'Project type could not be detected: no `package.json`, `Info.plist` or recognised ' +
      'configuration file was found in this directory. The model below covers only the core ' +
      'common to any software (secrets, authorization, dependencies); complete it by hand with ' +
      'the assets and boundaries specific to your project.',
    );
  }

  // L2 is the default: L1 is only defensible for low-security, data-free
  // applications and a scanner cannot know that; L3 is for regulated or
  // high-value systems, and that call belongs to the user, not the tool.
  const targetLevel = 'L2' as const;
  notes.push(
    'ASVS L2 is suggested as the target level. L1 is defensible for low-risk applications that ' +
    'carry no data; L3 for regulated or high-value systems — this call belongs to whoever knows ' +
    'the system, not to the tool.',
  );

  // The same section can appear in both the web and apple paths; deduplicated while preserving order.
  const seen = new Set<string>();
  const deduped = path.filter((step) => {
    if (seen.has(step.knowledgeId)) return false;
    seen.add(step.knowledgeId);
    return true;
  });

  return {
    root,
    kinds: [...kinds],
    framework: [...framework],
    assets,
    trustBoundaries,
    attacker,
    targetLevel,
    path: deduped,
    notes,
  };
}
