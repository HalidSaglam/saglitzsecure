import { describe, expect, it } from 'vitest';
import { detectIdiom, COOKIE_APIS, ENV_EXAMPLE_FILES, HEADER_CONFIG_FILES } from '../src/idiom.js';
import type { ProjectIdiom } from '../src/idiom.js';
import { KNOWLEDGE_DIR, loadKnowledge } from '../src/knowledge.js';
import { sectionOf } from '../src/remediation.js';
import {
  IDIOM_FACTS,
  markedBlocksOf,
  selectSnippet,
  stripIdiomMarkers,
  validateIdiomMarkers,
} from '../src/snippet.js';
import {
  detectProject,
  DETECTED_FRAMEWORKS,
  PACKAGE_MANAGERS,
  type ProjectProfile,
} from '../src/core/index.js';

const CORRECT_CONFIGURATION = '## Correct configuration';

const web: ProjectProfile = { root: '/r', kinds: ['web'], framework: ['next'] };

/** A section body built from lines, so the fence and marker layout is visible in the test. */
const doc = (...lines: string[]): string => lines.join('\n');

describe('idiom markers in the knowledge base', () => {
  // ── the corpus itself ────────────────────────────────────────────────────────
  it('has no marker defect anywhere in the knowledge base', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    expect(docs.size).toBeGreaterThan(0);
    for (const knowledge of docs.values()) {
      const section = sectionOf(knowledge.body, CORRECT_CONFIGURATION);
      expect(validateIdiomMarkers(knowledge.body, section), knowledge.id).toEqual([]);
    }
  });

  it('marks only the documents whose Correct configuration really holds idiom variants', async () => {
    // Marking a document that has ONE universal answer would imply a choice that does not
    // exist. This pins the survey's outcome: a marker appearing in a second document is a
    // decision someone has to make deliberately, not a side effect.
    //
    // ONE document is marked, and the reason the obvious second candidate is not is worth
    // stating here rather than only in a report. `web/cors-and-cross-origin` does hold two
    // idioms of one answer (Express middleware, Next.js Route Handler) — but the only fact
    // that could tell them apart is `framework`, which is read PROJECT-WIDE from
    // `next.config.*`, while a finding is PER-FILE. A Next.js repository with an Express or
    // custom server is ordinary, and there a CORS finding in `src/server.ts` would be
    // answered with a Route Handler. `cookieApi` has no such problem: it is read from source
    // and tracks how the project actually writes cookies. Selecting on a fact whose grain is
    // coarser than the finding's needs a file-level fact or a rule-aware selector — a
    // separate design round, not a marker.
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    const marked = new Map<string, string[]>();
    for (const knowledge of docs.values()) {
      const blocks = markedBlocksOf(sectionOf(knowledge.body, CORRECT_CONFIGURATION));
      if (blocks.length > 0) marked.set(knowledge.id, blocks.map((b) => `${b.fact}=${b.value}`));
    }
    expect(Object.fromEntries(marked)).toEqual({
      'doctrine/session-and-cookies': ['cookieApi=res.cookie', 'cookieApi=cookies().set'],
    });
  });

  // ── every marker names a value the DETECTOR can actually produce ─────────────
  // These four drive the real detector rather than comparing one hand-written list
  // against another: a value that has quietly stopped being producible fails here.
  it('produces every cookieApi value a marker is allowed to name', () => {
    for (const value of COOKIE_APIS) {
      expect(detectIdiom([{ path: 'src/a.ts', source: `${value}('s', t)` }], web).cookieApi)
        .toBe(value);
    }
    expect([...COOKIE_APIS]).toEqual([...IDIOM_FACTS.cookieApi.values]);
  });

  it('produces every headerConfigFile value a marker is allowed to name', () => {
    for (const value of HEADER_CONFIG_FILES) {
      expect(detectIdiom([{ path: value, source: '' }], web).headerConfigFile).toBe(value);
    }
    expect(HEADER_CONFIG_FILES).toEqual([...IDIOM_FACTS.headerConfigFile.values]);
  });

  it('produces every envExampleFile basename a marker is allowed to name', () => {
    for (const value of ENV_EXAMPLE_FILES) {
      expect(detectIdiom([{ path: value, source: '' }], web).envExampleFile).toBe(value);
    }
    expect(ENV_EXAMPLE_FILES).toEqual([...IDIOM_FACTS.envExampleFile.values]);
  });

  it('produces exactly the framework and packageManager values a marker is allowed to name', () => {
    // The candidate files are written out; the ASSERTION is set equality with the
    // exported domain, so a framework added to the detector without a fixture here — or a
    // name in the domain nothing produces — fails rather than passes quietly.
    const markerFiles = [
      'next.config.ts', 'vite.config.ts', 'nuxt.config.ts',
      'svelte.config.js', 'astro.config.mjs',
    ];
    expect(detectProject('/r', markerFiles).framework).toEqual([...DETECTED_FRAMEWORKS]);
    expect([...DETECTED_FRAMEWORKS]).toEqual([...IDIOM_FACTS.framework.values]);

    const lockfiles = ['package-lock.json', 'pnpm-lock.yaml', 'yarn.lock', 'bun.lock'];
    const produced = lockfiles.map((f) => detectProject('/r', [f]).packageManager);
    expect(new Set(produced)).toEqual(new Set(PACKAGE_MANAGERS));
    expect([...PACKAGE_MANAGERS]).toEqual([...IDIOM_FACTS.packageManager.values]);
  });

  // ── proof that each integrity assertion BITES ────────────────────────────────
  // A green corpus check proves nothing unless the check can fail. Each case below is
  // the real corpus rule fed a document that breaks exactly one of them.
  const reasonsFor = (body: string): string[] =>
    validateIdiomMarkers(body, sectionOf(body, CORRECT_CONFIGURATION)).map((v) => v.reason);

  it('bites when a marker names something that is not a ProjectIdiom field', () => {
    const body = doc(
      CORRECT_CONFIGURATION,
      '<!-- idiom: bundler=webpack -->',
      'lead-in:',
      '```ts',
      'const x = 1;',
      '```',
      '## Limits',
    );
    expect(reasonsFor(body)).toEqual([
      expect.stringContaining('`bundler`, which is not a field of `ProjectIdiom`'),
    ]);
  });

  it('bites when a marker names a value the detector never produces', () => {
    const body = doc(
      CORRECT_CONFIGURATION,
      '<!-- idiom: cookieApi=ctx.cookies.set -->',
      'Koa — setting the cookie:',
      '```ts',
      "ctx.cookies.set('session', id);",
      '```',
      '## Limits',
    );
    expect(reasonsFor(body)).toEqual([
      expect.stringContaining('the detector never produces'),
    ]);
  });

  it('bites when one document marks two blocks for the same fact and value', () => {
    const body = doc(
      CORRECT_CONFIGURATION,
      '<!-- idiom: cookieApi=res.cookie -->',
      'one way:',
      '```ts',
      'const a = 1;',
      '```',
      '',
      '<!-- idiom: cookieApi=res.cookie -->',
      'another way:',
      '```ts',
      'const b = 2;',
      '```',
      '## Limits',
    );
    expect(reasonsFor(body)).toEqual([
      expect.stringContaining('marks a second block for `cookieApi=res.cookie`'),
    ]);
  });

  it('bites when a marker has no fenced block under it', () => {
    const body = doc(
      CORRECT_CONFIGURATION,
      '<!-- idiom: framework=next -->',
      'a paragraph and no code at all.',
      '## Limits',
    );
    expect(reasonsFor(body)).toEqual([
      expect.stringContaining('has no fenced code block under it'),
    ]);
  });

  it('bites when a marker sits outside the Correct configuration section', () => {
    const body = doc(
      CORRECT_CONFIGURATION,
      'the section, with nothing declared.',
      '## Common mistakes',
      '<!-- idiom: framework=next -->',
      'Next.js gets this wrong too:',
      '```ts',
      'const x = 1;',
      '```',
      '## Limits',
    );
    expect(reasonsFor(body)).toEqual([
      expect.stringContaining('outside the `## Correct configuration` section'),
    ]);
  });

  it('does not read a marker-shaped line inside a code fence as a marker', () => {
    const body = doc(
      CORRECT_CONFIGURATION,
      'how the markers are written:',
      '```md',
      '<!-- idiom: cookieApi=res.cookie -->',
      '```',
      '## Limits',
    );
    const section = sectionOf(body, CORRECT_CONFIGURATION);
    expect(validateIdiomMarkers(body, section)).toEqual([]);
    expect(markedBlocksOf(section)).toEqual([]);
    // …and it is not stripped either: it is part of the safe code.
    expect(stripIdiomMarkers(section)).toContain('<!-- idiom: cookieApi=res.cookie -->');
  });
});

describe('selectSnippet', () => {
  const twoBlocks = doc(
    '<!-- idiom: cookieApi=res.cookie -->',
    'Express / Node:',
    '',
    '```ts',
    "res.cookie('session', id, { httpOnly: true });",
    '```',
    '',
    '<!-- idiom: cookieApi=cookies().set -->',
    'Next.js:',
    '',
    '```ts',
    "store.set('session', id, { httpOnly: true });",
    '```',
    '',
    'What the header looks like on the wire:',
    '',
    '```http',
    'Set-Cookie: session=…; HttpOnly',
    '```',
  );

  const idiom = (over: Partial<ProjectIdiom> = {}): ProjectIdiom => ({ framework: [], ...over });

  it('returns the block declared for this project, lead-in included', () => {
    const selected = selectSnippet(twoBlocks, idiom({ cookieApi: 'res.cookie' }));
    expect(selected.selectedFor).toEqual({ fact: 'cookieApi', value: 'res.cookie' });
    expect(selected.snippet).toContain('Express / Node:');
    expect(selected.snippet).toContain("res.cookie('session'");
    expect(selected.snippet).not.toContain('store.set');
    // The marker itself never travels with the snippet.
    expect(selected.snippet).not.toContain('<!-- idiom');
  });

  it('falls back to the whole section, markers stripped, when nothing matches', () => {
    const selected = selectSnippet(twoBlocks, idiom({ cookieApi: 'reply.cookie' }));
    expect(selected.selectedFor).toBeUndefined();
    expect(selected.snippet).toContain('res.cookie');
    expect(selected.snippet).toContain('store.set');
    expect(selected.snippet).not.toContain('<!-- idiom');
  });

  it('never picks the closest of two matching blocks — two matches is a refusal', () => {
    const both = doc(
      '<!-- idiom: framework=next -->',
      'the framework way:',
      '```ts',
      'const a = 1;',
      '```',
      '',
      '<!-- idiom: cookieApi=res.cookie -->',
      'the cookie way:',
      '```ts',
      'const b = 2;',
      '```',
    );
    const selected = selectSnippet(both, { framework: ['next'], cookieApi: 'res.cookie' });
    expect(selected.selectedFor).toBeUndefined();
    expect(selected.snippet).toContain('const a = 1;');
    expect(selected.snippet).toContain('const b = 2;');
  });

  it('leaves a document with no markers exactly as it is', () => {
    const plain = doc('Only one answer here:', '', '```ts', 'const x = 1;', '```');
    const selected = selectSnippet(plain, idiom({ cookieApi: 'res.cookie', framework: ['next'] }));
    expect(selected.selectedFor).toBeUndefined();
    expect(selected.snippet).toBe(plain);
  });

  it('does not select on a marker whose value the detector cannot produce', () => {
    // Even if some future `matches` said yes, an unproducible value must not choose the
    // code a user pastes into their codebase.
    const bogus = doc(
      '<!-- idiom: framework=remix -->',
      'Remix:',
      '```ts',
      'const x = 1;',
      '```',
    );
    expect(selectSnippet(bogus, { framework: ['remix'] }).selectedFor).toBeUndefined();
  });
});
