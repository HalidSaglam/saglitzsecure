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
      // `rawBody`: a check ON the markers is the other caller that has to see them.
      const section = sectionOf(knowledge.rawBody, CORRECT_CONFIGURATION);
      expect(validateIdiomMarkers(knowledge.rawBody, section), knowledge.id).toEqual([]);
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
      const blocks = markedBlocksOf(sectionOf(knowledge.rawBody, CORRECT_CONFIGURATION));
      if (blocks.length > 0) marked.set(knowledge.id, blocks.map((b) => `${b.fact}=${b.value}`));
    }
    expect(Object.fromEntries(marked)).toEqual({
      'doctrine/session-and-cookies': ['cookieApi=res.cookie', 'cookieApi=next/headers'],
    });
  });

  // ── every marker names a value the DETECTOR can actually produce ─────────────
  // These four drive the real detector rather than comparing one hand-written list
  // against another: a value that has quietly stopped being producible fails here.
  // The cookie fixtures are a `Record` KEYED BY the exported domain, not a list beside it:
  // a value added to `COOKIE_APIS` without source that produces it is a compile error here.
  // Five of the six are their own call spelling; `next/headers` is not — it names the
  // module, because the API's current form binds the store to a name of the author's
  // choosing (`cookies()` returns a Promise since Next.js 15). That is precisely why the
  // fixture cannot be derived from the value, and why this table exists.
  const COOKIE_API_SOURCES: Record<(typeof COOKIE_APIS)[number], string> = {
    'res.cookie': "res.cookie('s', t)",
    'reply.cookie': "reply.cookie('s', t)",
    'next/headers':
      "import { cookies } from 'next/headers';\nconst store = await cookies();\nstore.set('s', t)",
    'cookieStore.set': "cookieStore.set('s', t)",
    'res.cookies.set': "res.cookies.set('s', t)",
    'response.cookies.set': "response.cookies.set('s', t)",
  };

  it('produces every cookieApi value a marker is allowed to name', () => {
    for (const [value, source] of Object.entries(COOKIE_API_SOURCES)) {
      expect(detectIdiom([{ path: 'src/a.ts', source }], web).cookieApi).toBe(value);
    }
    expect(Object.keys(COOKIE_API_SOURCES)).toEqual([...COOKIE_APIS]);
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
      '<!-- idiom: cookieApi=res.cookie -->',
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
      '<!-- idiom: cookieApi=res.cookie -->',
      'Express gets this wrong too:',
      '```ts',
      'const x = 1;',
      '```',
      '## Limits',
    );
    expect(reasonsFor(body)).toEqual([
      expect.stringContaining('outside the `## Correct configuration` section'),
    ]);
  });

  // ── the rule the CORS round cost, now a mechanism rather than a survey ──
  it('bites when a marker keys on a project-wide fact, and says why rather than naming the field', () => {
    // This is the exact marker the first round shipped on `web/cors-and-cross-origin`. It is
    // well-formed in every other respect: `framework` IS a `ProjectIdiom` field and `next` IS
    // a value the detector produces. It is refused for its GRAIN alone.
    const body = doc(
      CORRECT_CONFIGURATION,
      '<!-- idiom: framework=next -->',
      'The same structure for a Next.js Route Handler:',
      '```ts',
      'export async function GET() { return Response.json({}); }',
      '```',
      '## Limits',
    );
    const [reason, ...rest] = reasonsFor(body);
    expect(rest).toEqual([]);
    // The message has to carry the ARGUMENT: someone who wrote `framework=next` already knows
    // the field is called `framework`, and "not allowed" would send them to guess.
    expect(reason).toContain('read once for the whole repository');
    expect(reason).toContain('a finding belongs to one file');
    expect(reason).toContain('grain: \'file\'');
  });

  it('refuses every project-wide fact and permits the file-derived one', () => {
    // Pins the grain of each fact, so making one project-wide fact markable is a deliberate
    // edit here and not a quiet consequence of adding a detector.
    const grains = Object.fromEntries(
      Object.entries(IDIOM_FACTS).map(([fact, spec]) => [fact, spec.grain]),
    );
    expect(grains).toEqual({
      framework: 'project',
      packageManager: 'project',
      headerConfigFile: 'project',
      envExampleFile: 'project',
      cookieApi: 'file',
    });
  });

  // ── the leak default is inverted: clean is what you get for doing nothing ──
  it('hands a new consumer that does the naive thing a marker-free body', async () => {
    // Written as a consumer someone might add next month: load the knowledge base, take
    // `.body`, show it. No knowledge that markers exist, no strip, no import from
    // `snippet.ts`. Before the inversion this shape leaked; the three call sites that were
    // patched one by one could not have protected it.
    async function aBrandNewSurface(): Promise<string[]> {
      const loaded = await loadKnowledge(KNOWLEDGE_DIR);
      return [...loaded.values()].map((knowledge) => `# ${knowledge.title}\n${knowledge.body}`);
    }

    const rendered = await aBrandNewSurface();
    expect(rendered.length).toBeGreaterThan(0);
    for (const page of rendered) expect(page).not.toContain('<!-- idiom');

    // And the guarantee is real rather than vacuous: the markers ARE in the corpus, and the
    // one caller that needs them can still reach them by name.
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    const cookies = docs.get('doctrine/session-and-cookies');
    expect(cookies?.rawBody).toContain('<!-- idiom: cookieApi=res.cookie -->');
    expect(cookies?.body).not.toContain('<!-- idiom');
    // Removing marker lines is the ONLY difference between the two.
    expect(cookies?.body).toBe(
      cookies?.rawBody.split('\n').filter((l) => !l.trim().startsWith('<!-- idiom')).join('\n'),
    );
  });

  it('leaves a document without markers byte-identical in both forms', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    for (const knowledge of docs.values()) {
      if (knowledge.rawBody.includes('<!-- idiom')) continue;
      expect(knowledge.body, knowledge.id).toBe(knowledge.rawBody);
    }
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
    // `validateIdiomMarkers` forbids a document like this from existing, but the SELECTOR
    // refuses it independently: a corpus check only runs against the documents this
    // repository ships, and with two blocks legitimately serving the project there is no
    // basis for preferring one anyway.
    const both = doc(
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
    );
    const selected = selectSnippet(both, idiom({ cookieApi: 'res.cookie' }));
    expect(selected.selectedFor).toBeUndefined();
    expect(selected.snippet).toContain('const a = 1;');
    expect(selected.snippet).toContain('const b = 2;');
  });

  it('does not select on a project-wide fact even when the project carries the value', () => {
    // The grain rule is enforced in the selector too, not only in the corpus check: a
    // document edited downstream must not be able to choose code on a project-wide fact.
    const cors = doc(
      '<!-- idiom: framework=next -->',
      'The same structure for a Next.js Route Handler:',
      '```ts',
      'export async function GET() { return Response.json({}); }',
      '```',
      '',
      'and the Express form:',
      '```ts',
      "app.use((req, res, next) => { res.vary('Origin'); next(); });",
      '```',
    );
    const selected = selectSnippet(cors, { framework: ['next'] });
    expect(selected.selectedFor).toBeUndefined();
    // Both forms come back, and the marker does not.
    expect(selected.snippet).toContain('export async function GET');
    expect(selected.snippet).toContain("res.vary('Origin')");
    expect(selected.snippet).not.toContain('<!-- idiom');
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
    // A file-grained fact, so the grain rule is not what refuses this — the value is.
    const bogus = doc(
      '<!-- idiom: cookieApi=ctx.cookies.set -->',
      'Koa:',
      '```ts',
      "ctx.cookies.set('session', id);",
      '```',
    );
    // The project genuinely writes `ctx.cookies.set` — the detector just cannot report it.
    expect(selectSnippet(bogus, { framework: [], cookieApi: 'ctx.cookies.set' }).selectedFor)
      .toBeUndefined();
  });
});
