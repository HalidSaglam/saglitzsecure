import { describe, expect, it } from 'vitest';
import { runRules } from '../src/core/registry.js';
import { configRules } from '../src/core/rules/config.js';
import type { ProjectProfile, ScannedFile } from '../src/core/types.js';
import { KNOWLEDGE_DIR, loadKnowledge } from '../src/knowledge.js';
import { sectionOf } from '../src/remediation.js';
import { markedBlocksOf } from '../src/snippet.js';
import { detectIdiom } from '../src/idiom.js';

const project: ProjectProfile = { root: '/r', kinds: ['web'], framework: [] };

function run(files: ScannedFile[], ruleId: string) {
  return runRules(configRules.filter((r) => r.id === ruleId), { files, project },
    new Set(['text'])).findings;
}

describe('config/cors-wildcard-with-credentials', () => {
  it('flags a wildcard origin combined with credentials', () => {
    const f = run([{ path: 'src/server.ts', source: `
      res.setHeader('Access-Control-Allow-Origin', '*');
      res.setHeader('Access-Control-Allow-Credentials', 'true');
    ` }], 'config/cors-wildcard-with-credentials');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('critical');
    expect(f[0]!.confidence).toBe('certain');
  });

  it('flags the cors() middleware form', () => {
    expect(run([{ path: 'src/app.ts', source:
      "app.use(cors({ origin: '*', credentials: true }));" }],
      'config/cors-wildcard-with-credentials')).toHaveLength(1);
  });

  it('flags an origin reflected from the request with credentials', () => {
    expect(run([{ path: 'src/app.ts', source:
      "res.setHeader('Access-Control-Allow-Origin', req.headers.origin);\n" +
      "res.setHeader('Access-Control-Allow-Credentials', 'true');" }],
      'config/cors-wildcard-with-credentials')).toHaveLength(1);
  });

  // ── negatif fixture'lar ──
  it('does not flag a wildcard origin without credentials', () => {
    expect(run([{ path: 'src/server.ts', source:
      "res.setHeader('Access-Control-Allow-Origin', '*');" }],
      'config/cors-wildcard-with-credentials')).toHaveLength(0);
  });

  it('does not flag credentials with an explicit allowlisted origin', () => {
    expect(run([{ path: 'src/app.ts', source:
      "app.use(cors({ origin: 'https://app.example.com', credentials: true }));" }],
      'config/cors-wildcard-with-credentials')).toHaveLength(0);
  });

  it('does not flag the two settings when they live in different files', () => {
    expect(run([
      { path: 'src/a.ts', source: "res.setHeader('Access-Control-Allow-Origin', '*');" },
      { path: 'src/b.ts', source: "res.setHeader('Access-Control-Allow-Credentials', 'true');" },
    ], 'config/cors-wildcard-with-credentials')).toHaveLength(0);
  });

  // ── fix round 1, item 2: cors() `origin: true` reflects the request Origin ──
  it('flags the cors() origin: true reflection form with credentials', () => {
    expect(run([{ path: 'src/app.ts', source:
      "app.use(cors({ origin: true, credentials: true }));" }],
      'config/cors-wildcard-with-credentials')).toHaveLength(1);
  });

  it('does not flag cors() origin: true without credentials', () => {
    expect(run([{ path: 'src/app.ts', source:
      "app.use(cors({ origin: true }));" }],
      'config/cors-wildcard-with-credentials')).toHaveLength(0);
  });

  // ── fix round 1, item 4: confidence and evidence scale with correlation strength ──
  it('reports certain confidence and both evidence sites for the same-call form', () => {
    const f = run([{ path: 'src/app.ts', source:
      "app.use(cors({ origin: '*', credentials: true }));" }],
      'config/cors-wildcard-with-credentials');
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('certain');
    expect(f[0]!.evidence).toHaveLength(2);
    expect(f[0]!.limitations).toBeDefined();
  });

  it('downgrades to firm confidence when origin and credentials are far apart in the file', () => {
    const filler = Array.from({ length: 50 }, (_, i) => `// filler line ${i}`).join('\n');
    const f = run([{ path: 'src/server.ts', source:
      `res.setHeader('Access-Control-Allow-Origin', '*');\n${filler}\n` +
      `res.setHeader('Access-Control-Allow-Credentials', 'true');` }],
      'config/cors-wildcard-with-credentials');
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('firm');
    expect(f[0]!.evidence).toHaveLength(2);
    expect(f[0]!.limitations).toBeDefined();
  });
});

describe('config/cookie-missing-secure-httponly-samesite', () => {
  it('flags a session cookie with no flags at all', () => {
    const f = run([{ path: 'src/auth.ts', source:
      "res.cookie('session', token, { maxAge: 3600 });" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('high');
    expect(f[0]!.remediationHint).toContain('httpOnly');
  });

  it('flags a cookie missing only sameSite', () => {
    const f = run([{ path: 'src/auth.ts', source:
      "cookies().set({ name: 's', value: t, httpOnly: true, secure: true });" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.evidence[0].note).toContain('sameSite');
    expect(f[0]!.evidence[0].note).not.toContain('httpOnly');
    expect(f[0]!.evidence[0].note).not.toContain('secure');
  });

  // ── fix round 2, C1: `cookies().set(` must locate the ARGUMENT list's paren,
  // not the empty `()` pair inside `cookies()`; and every write-site spelling
  // must be recognised by both positive and negative fixtures. ──
  // The third column is fix round 2, item 3: the `cookieApi` the DETECTOR must produce for
  // the same source. A spelling the rule reports but the detector cannot see yields a
  // finding with no idiom behind it — the plan falls back to the whole knowledge section and
  // honestly says so, so nothing is wrong, but it is the rule/detector asymmetry these two
  // modules were unified to remove, coming back one spelling at a time. `(await
  // cookies()).set` was exactly that: added to the rule's table in the round before and not
  // to the detector's. Pinning the expectation here means a new spelling has to be
  // classified deliberately instead of forgotten.
  describe.each([
    ['res.cookie', (body: string) => `res.cookie('session', token, ${body});`, 'res.cookie'],
    ['reply.cookie', (body: string) => `reply.cookie('session', token, ${body});`, 'reply.cookie'],
    ['cookies().set', (body: string) => `cookies().set('session', token, ${body});`, 'next/headers'],
    ['(await cookies()).set', (body: string) =>
      `import { cookies } from 'next/headers';\n(await cookies()).set('session', token, ${body});`,
      'next/headers'],
    ['const store = await cookies(); store.set', (body: string) =>
      `import { cookies } from 'next/headers';\n` +
      `const store = await cookies();\nstore.set('session', token, ${body});`,
      'next/headers'],
    ['cookieStore.set', (body: string) => `cookieStore.set('session', token, ${body});`,
      'cookieStore.set'],
    ['res.cookies.set', (body: string) => `res.cookies.set('session', token, ${body});`,
      'res.cookies.set'],
    ['response.cookies.set', (body: string) => `response.cookies.set('session', token, ${body});`,
      'response.cookies.set'],
    // Deliberately NOT an idiom. `setCookie` is a bare helper name shared by `cookies-next`,
    // `hono/cookie`, `nookies` and any number of hand-written wrappers; naming it as the
    // project's cookie API would claim to know which one, and `cookieApi` is the field a
    // knowledge document selects safe code on. The rule can still flag the call — flagging
    // does not require knowing the library — so the two answers legitimately differ here,
    // and that is what this row records.
    ['setCookie', (body: string) => `setCookie('session', token, ${body});`, undefined],
  ] as const)('%s(...)', (_name, build, expectedIdiom) => {
    it('does not flag when all three flags are present', () => {
      const f = run([{ path: 'src/auth.ts', source:
        build("{ httpOnly: true, secure: true, sameSite: 'lax' }") }],
        'config/cookie-missing-secure-httponly-samesite');
      expect(f).toHaveLength(0);
    });

    it('flags when no flags are present', () => {
      const f = run([{ path: 'src/auth.ts', source:
        build('{ maxAge: 3600 }') }],
        'config/cookie-missing-secure-httponly-samesite');
      expect(f).toHaveLength(1);
    });

    it('is a spelling the idiom detector classifies the same way', () => {
      const source = build("{ httpOnly: true, secure: true, sameSite: 'lax' }");
      const idiom = detectIdiom([{ path: 'src/auth.ts', source }],
        { root: '/r', kinds: ['web'], framework: [] });
      expect(idiom.cookieApi).toBe(expectedIdiom);
    });
  });

  it('flags a raw Set-Cookie header string without flags', () => {
    expect(run([{ path: 'src/auth.ts', source:
      `res.setHeader('Set-Cookie', 'session=' + token + '; Path=/');` }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(1);
  });

  // ── negatif fixture'lar ──
  it('does not flag a cookie that sets all three flags', () => {
    expect(run([{ path: 'src/auth.ts', source:
      "res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'lax' });" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('does not flag a Set-Cookie string that carries all three attributes', () => {
    expect(run([{ path: 'src/auth.ts', source:
      `res.setHeader('Set-Cookie', 'session=abc; HttpOnly; Secure; SameSite=Lax');` }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('does not flag reading a cookie', () => {
    expect(run([{ path: 'src/auth.ts', source: "const s = cookies().get('session');" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('does not flag a cookie deletion', () => {
    expect(run([{ path: 'src/auth.ts', source: "cookies().delete('session');" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  // ── fix round 1, item 1: a truncated argument slice must not be read as "absent" ──
  it('does not misreport a compliant cookie whose call exceeds the old 600-char slice cap', () => {
    const filler = `comment: ${JSON.stringify('x'.repeat(650))}`;
    const f = run([{ path: 'src/auth.ts', source:
      `res.cookie('session', token, { ${filler}, httpOnly: true, secure: true, sameSite: 'lax' });` }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(0);
  });

  // ── fix round 1, item 5: a helper-built Set-Cookie value cannot be inspected ──
  it('does not flag a Set-Cookie value built by a helper function', () => {
    expect(run([{ path: 'src/auth.ts', source:
      "res.setHeader('Set-Cookie', buildCookie(token));" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  // ── fix round 1, item 6: severity is tiered by whether the cookie looks session-bearing ──
  it('uses medium severity for a non-session cookie name', () => {
    const f = run([{ path: 'src/theme.ts', source: "res.cookie('theme', 'dark');" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('medium');
  });

  it('uses high severity for a recognised session cookie name', () => {
    const f = run([{ path: 'src/auth.ts', source: "res.cookie('sid', token);" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('high');
  });

  // ── the form Next.js documents today ────────────────────────────────────────
  // `cookies()` from `next/headers` returns a Promise since Next.js 15 (`v15.0.0-RC`), so
  // the chained `cookies().set(...)` the rule used to be limited to cannot be written on a
  // current Next.js at all. This is the fixture a user actually has, written the way both
  // Next's reference page and this repository's own `doctrine/session-and-cookies` write
  // it: bound store, `httpOnly` set, `secure` and `sameSite` missing.
  const NEXT_ROUTE_HANDLER = [
    "import { cookies } from 'next/headers';",
    '',
    'export async function POST(request: Request) {',
    '  const store = await cookies();',
    "  store.set('session', sessionId, { httpOnly: true, path: '/' });",
    '  return Response.json({ ok: true });',
    '}',
  ].join('\n');

  it('flags the two-step next/headers cookie write, naming the missing flags', () => {
    const f = run([{ path: 'app/api/login/route.ts', source: NEXT_ROUTE_HANDLER }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('high');
    expect(f[0]!.evidence[0].note).toContain('secure');
    expect(f[0]!.evidence[0].note).toContain('sameSite');
    expect(f[0]!.evidence[0].note).not.toContain('httpOnly');
    // The evidence points at the `store.set` line, not at the binding or the import.
    expect(f[0]!.evidence[0].excerpt).toContain("store.set('session'");
  });

  it('does not flag a two-step next/headers cookie that sets all three flags', () => {
    const hardened = NEXT_ROUTE_HANDLER.replace(
      "{ httpOnly: true, path: '/' }",
      "{ httpOnly: true, secure: true, sameSite: 'lax', path: '/' }",
    );
    expect(run([{ path: 'app/api/login/route.ts', source: hardened }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('reads the cookie name from the bound call, so a non-session cookie stays medium', () => {
    const source = NEXT_ROUTE_HANDLER.replace("'session', sessionId", "'theme', 'dark'");
    const f = run([{ path: 'app/api/theme/route.ts', source }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('medium');
  });

  it('flags the awaited-chained form Next documents as (await cookies()).set', () => {
    expect(run([{ path: 'app/actions.ts', source:
      "import { cookies } from 'next/headers';\n" +
      "(await cookies()).set('session', id, { httpOnly: true });" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(1);
  });

  it('counts a call the file names cookieStore once, not twice', () => {
    // Next's own examples call the binding `cookieStore`, which the rule ALSO knows as a
    // standalone browser API spelling. Both descriptions land on the same offset; the call
    // must still be one site and one finding.
    const f = run([{ path: 'app/actions.ts', source:
      "import { cookies } from 'next/headers';\n" +
      'const cookieStore = await cookies();\n' +
      "cookieStore.set('session', id, { httpOnly: true });" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
  });

  // ── the false-positive surface: `.set(` alone earns nothing ──
  it('does not flag Map, Set or URLSearchParams .set calls', () => {
    expect(run([{ path: 'src/cache.ts', source: [
      'const store = new Map();',
      "store.set('session', token);",
      'const params = new URLSearchParams();',
      "params.set('session', token);",
      'const headers = new Headers();',
      "headers.set('session', token);",
      "const [session, setSession] = useState('');",
      "setSession('token');",
    ].join('\n') }], 'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('does not flag a Map in a file that also binds a cookie store', () => {
    // The binding is what earns the match, and only for the identifier it binds.
    const f = run([{ path: 'app/actions.ts', source: [
      "import { cookies } from 'next/headers';",
      'const store = await cookies();',
      'const cache = new Map();',
      "cache.set('session', token);",
      "store.set('session', id, { httpOnly: true, secure: true, sameSite: 'lax' });",
    ].join('\n') }], 'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(0);
  });

  it('does not flag a .set on a local helper merely named cookies', () => {
    expect(run([{ path: 'src/local.ts', source: [
      'function cookies() { return new Map(); }',
      'const store = cookies();',
      "store.set('session', token);",
    ].join('\n') }], 'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('does not flag a .set on somebody else’s property that ends in the binding name', () => {
    expect(run([{ path: 'app/actions.ts', source: [
      "import { cookies } from 'next/headers';",
      'const store = await cookies();',
      "session.store.set('session', token);",
    ].join('\n') }], 'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('does not flag reading or deleting through a bound cookie store', () => {
    expect(run([{ path: 'app/page.tsx', source: [
      "import { cookies } from 'next/headers';",
      'const store = await cookies();',
      "const s = store.get('session');",
      "store.delete('session');",
    ].join('\n') }], 'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  // ── fix round 1: a flag is not a two-state thing ───────────────────────────
  // `secure: process.env.NODE_ENV === 'production'` was reported as MISSING — and that is
  // the exact form `doctrine/session-and-cookies` recommends, in the very block
  // `remediation_plan` hands the user as safe code. The user applied the tool's own fix and
  // got the same finding back. A false positive on our own advice costs more than a miss,
  // because the correct response to it is to stop believing the tool.

  /** The `ts` code inside a marked block, with the lead-in prose and the fence removed. */
  const fencedCode = (block: string): string => {
    const lines = block.split('\n');
    const open = lines.findIndex((l) => l.trimStart().startsWith('```'));
    const close = lines.findIndex((l, i) => i > open && l.trimStart().startsWith('```'));
    expect(open, 'the block has an opening fence').toBeGreaterThanOrEqual(0);
    expect(close, 'the block has a closing fence').toBeGreaterThan(open);
    return lines.slice(open + 1, close).join('\n');
  };

  // THE regression test of this round, and it reads the corpus rather than a copy of it:
  // every block any knowledge document declares as the safe code for some project must
  // survive this scanner. A block that starts producing findings fails here, whether it was
  // the block that changed or the rule.
  it('produces no finding on any code the knowledge base hands out as safe', async () => {
    const docs = await loadKnowledge(KNOWLEDGE_DIR);
    const blocks = [...docs.values()].flatMap((k) =>
      markedBlocksOf(sectionOf(k.rawBody, '## Correct configuration'))
        .map((b) => ({ id: k.id, marker: `${b.fact}=${b.value}`, code: fencedCode(b.text) })));

    // The check is worthless if it scans nothing; both marked blocks must be here.
    expect(blocks.map((b) => b.marker))
      .toEqual(['cookieApi=res.cookie', 'cookieApi=next/headers']);

    for (const block of blocks) {
      const findings = run([{ path: 'src/recommended.ts', source: block.code }],
        'config/cookie-missing-secure-httponly-samesite');
      expect(findings.map((f) => f.evidence[0].note), `${block.id} — ${block.marker}`).toEqual([]);
    }
  });

  it('reads the environment-gated production form as a satisfied secure flag', () => {
    expect(run([{ path: 'src/auth.ts', source:
      "res.cookie('session', token, { httpOnly: true, " +
      "secure: process.env.NODE_ENV === 'production', sameSite: 'lax' });" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('reads the environment-gated form with the operands the other way round too', () => {
    expect(run([{ path: 'src/auth.ts', source:
      "res.cookie('session', token, { httpOnly: true, " +
      "secure: 'production' === process.env.NODE_ENV, sameSite: 'lax' });" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('does not extend the allowance to a different environment comparison', () => {
    // `NODE_ENV !== 'development'` is a DIFFERENT claim — it is also true under `test` —
    // so it is not read as satisfied. It is not read as missing either: it is undetermined.
    const f = run([{ path: 'src/auth.ts', source:
      "res.cookie('session', token, { httpOnly: true, " +
      "secure: process.env.NODE_ENV !== 'development', sameSite: 'lax' });" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('tentative');
    expect(f[0]!.evidence[0].note).toContain('secure');
  });

  it('does not extend the allowance to httpOnly', () => {
    // There is no environment in which a session cookie should be readable by JavaScript.
    const f = run([{ path: 'src/auth.ts', source:
      "res.cookie('session', token, { httpOnly: process.env.NODE_ENV === 'production', " +
      "secure: true, sameSite: 'lax' });" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('tentative');
    expect(f[0]!.evidence[0].note).toContain('httpOnly');
  });

  it('reports a computed flag as not determined, at tentative confidence', () => {
    const f = run([{ path: 'src/auth.ts', source:
      "res.cookie('session', token, { httpOnly: true, secure: isProd, sameSite: 'lax' });" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('tentative');
    // The message says what happened, not "missing".
    expect(f[0]!.evidence[0].note).toContain('not determined: secure');
    expect(f[0]!.evidence[0].note).toContain('does not evaluate');
    expect(f[0]!.evidence[0].note).not.toContain('Missing flags');
    // …and it points the reader at what to do with it.
    expect(f[0]!.remediationHint).toContain('read that expression');
    // Severity is about cost if the flag really is absent, and is unchanged by confidence.
    expect(f[0]!.severity).toBe('high');
  });

  it('reports a literal false as missing, not as undetermined', () => {
    // `secure: false` is a decision, not an unknown. Loosening `secure` to bare presence —
    // the easy version of this fix — would have read it as hardened.
    const f = run([{ path: 'src/auth.ts', source:
      "res.cookie('session', token, { httpOnly: true, secure: false, sameSite: 'lax' });" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('firm');
    expect(f[0]!.evidence[0].note).toBe('Missing flags: secure.');
  });

  it('reports sameSite: false, which used to pass as satisfied', () => {
    // The row of the table that was already presence-only. In Express, `sameSite: false`
    // means "do not send the attribute at all".
    const f = run([{ path: 'src/auth.ts', source:
      "res.cookie('session', token, { httpOnly: true, secure: true, sameSite: false });" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('firm');
    expect(f[0]!.evidence[0].note).toBe('Missing flags: sameSite.');
  });

  it('accepts every sameSite value that actually sets the attribute', () => {
    for (const value of ["'lax'", "'Strict'", '"none"', 'true']) {
      expect(run([{ path: 'src/auth.ts', source:
        `res.cookie('session', token, { httpOnly: true, secure: true, sameSite: ${value} });` }],
        'config/cookie-missing-secure-httponly-samesite'), value).toHaveLength(0);
    }
  });

  it('stays firm when one flag is genuinely absent and another is undetermined', () => {
    // Certainty about the absent flag is not diluted by uncertainty about the other, and
    // the message has to account for both — otherwise the user wonders why `secure` is
    // neither listed as missing nor apparently accepted.
    const f = run([{ path: 'src/auth.ts', source:
      "res.cookie('session', token, { secure: isProd, sameSite: 'lax' });" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('firm');
    expect(f[0]!.evidence[0].note).toContain('Missing flags: httpOnly.');
    expect(f[0]!.evidence[0].note).toContain('not determined: secure.');
  });

  it('still reports a cookie with no options at all as firmly missing all three', () => {
    const f = run([{ path: 'src/auth.ts', source: "res.cookie('session', token);" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.confidence).toBe('firm');
    expect(f[0]!.evidence[0].note).toBe('Missing flags: httpOnly, secure, sameSite.');
  });

  it('does not let a neighbouring call’s options reclassify a raw Set-Cookie finding', () => {
    // A header site's slice is a fixed 600-character lookahead that runs past the end of
    // the string and into the code below it. `present`/`disabled` are deliberately NOT
    // tried there, so a `secure:` on the next line cannot turn THIS finding into an
    // undetermined one. The neighbouring call's flags are all computed here, so the only
    // thing that could reclassify the header finding is the new `present` branch — which
    // is exactly the property under test.
    const f = run([{ path: 'src/auth.ts', source:
      "res.setHeader('Set-Cookie', 'session=abc; Path=/');\n" +
      "res.cookie('other', v, { httpOnly: ho, secure: isProd, sameSite: mode });" }],
      'config/cookie-missing-secure-httponly-samesite');
    const header = f.find((x) => x.evidence[0].excerpt.includes('setHeader'))!;
    expect(header.confidence).toBe('firm');
    expect(header.evidence[0].note).toBe('Missing flags: httpOnly, secure, sameSite.');
  });

  // ── fix round 3: a header site is judged by its own string, and nothing else ──
  // The cross-check (`stateOf` testing every site against BOTH spellings) turns out never to
  // have been a decision — it arrived uncommented in the rule's first commit and the review
  // round that rewrote both slices walked past it — and it was a no-op in every well-formed
  // case, because object patterns cannot occur in a `Set-Cookie` string and header patterns
  // cannot occur in an options object. It could only ever speak when a window had
  // over-reached, and the header window was a fixed 600 characters of whatever followed.
  //
  // THIS is the damage, and it predates every round of this work: a completely flagless
  // session cookie scanned CLEAN because an unrelated object literal — not even a cookie
  // call — sat near it.
  it('reports a flagless raw Set-Cookie beside an unrelated hardened object literal', () => {
    const f = run([{ path: 'src/auth.ts', source:
      "res.setHeader('Set-Cookie', 'session=abc; Path=/');\n" +
      "const cookieDefaults = { httpOnly: true, secure: true, sameSite: 'lax' };" }],
      'config/cookie-missing-secure-httponly-samesite');
    const header = f.find((x) => x.evidence[0].excerpt.includes('setHeader'))!;
    expect(header.severity).toBe('high');
    expect(header.confidence).toBe('firm');
    expect(header.evidence[0].note).toBe('Missing flags: httpOnly, secure, sameSite.');
  });

  it('reports it just the same when the neighbour is env-gated', () => {
    // The fix round 2 fixture. Its expectation was `Missing flags: secure.` — `httpOnly` and
    // `sameSite` bled in from the object below and only `secure` was fenced off. All three
    // now report, which is what the fixture was always describing.
    const f = run([{ path: 'src/auth.ts', source:
      "res.setHeader('Set-Cookie', 'session=abc; Path=/');\n" +
      'const cookieDefaults = { httpOnly: true, ' +
      "secure: process.env.NODE_ENV === 'production', sameSite: 'lax' };" }],
      'config/cookie-missing-secure-httponly-samesite');
    const header = f.find((x) => x.evidence[0].excerpt.includes('setHeader'))!;
    expect(header.evidence[0].note).toBe('Missing flags: httpOnly, secure, sameSite.');
  });

  it('still scans a genuinely hardened raw Set-Cookie clean', () => {
    expect(run([{ path: 'src/auth.ts', source:
      "res.setHeader('Set-Cookie', 'session=abc; Path=/; HttpOnly; Secure; SameSite=Lax');" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('reads the whole value expression, so a concatenated header keeps its flags', () => {
    // The trap in narrowing: stopping at the FIRST string literal would report this — a
    // fully hardened cookie — as missing every flag, which is the exact mistake the object
    // path's 600-character truncation once made. The value runs to the end of the argument.
    expect(run([{ path: 'src/auth.ts', source:
      "res.setHeader('Set-Cookie', 'session=' + token + '; Path=/; HttpOnly; Secure; SameSite=Lax');" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('does not report a header value it cannot delimit', () => {
    // Unbalanced, exactly as on the object side: what cannot be seen is not judged.
    expect(run([{ path: 'src/auth.ts', source:
      "res.setHeader('Set-Cookie', 'session=abc; Path=/'" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('does not let a `)` inside the cookie string end the value early', () => {
    expect(run([{ path: 'src/auth.ts', source:
      "res.setHeader('Set-Cookie', 'session=a)b; Path=/; HttpOnly; Secure; SameSite=Lax');" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  it('reports a header whose value concatenates an options object', () => {
    // THE fixture that pins the cross-check removal, and nothing else did: with
    // `|| flag.satisfied.test(site.slice)` restored to the header branch, the options object
    // inside `sign(...)` satisfies all three and this reports nothing. The value expression
    // legitimately contains that object — it is one argument — so narrowing the window alone
    // would not have caught it either. Both halves of the round-3 fix are load-bearing, and
    // this is the case that proves it.
    const f = run([{ path: 'src/auth.ts', source:
      "res.setHeader('Set-Cookie', 'session=' + " +
      "sign(v, { httpOnly: true, secure: true, sameSite: 'lax' }));" }],
      'config/cookie-missing-secure-httponly-samesite');
    const header = f.find((x) => x.evidence[0].excerpt.includes('setHeader'))!;
    expect(header.evidence[0].note).toBe('Missing flags: httpOnly, secure, sameSite.');
  });

  it('does not let an object site be satisfied by a neighbouring raw header string', () => {
    // The cross-check pointing the other way, which was equally undesigned.
    const f = run([{ path: 'src/auth.ts', source:
      "res.setHeader('Set-Cookie', 'other=1; HttpOnly; Secure; SameSite=Lax');\n" +
      "res.cookie('session', token, { path: '/' });" }],
      'config/cookie-missing-secure-httponly-samesite');
    const object = f.find((x) => x.evidence[0].excerpt.includes('res.cookie'))!;
    expect(object.evidence[0].note).toBe('Missing flags: httpOnly, secure, sameSite.');
  });

  it('still reads the env-gated form as satisfied at an ordinary object site', () => {
    // The other half: moving the allowance out of `satisfied` must not have moved it out of
    // the case it exists for.
    expect(run([{ path: 'src/auth.ts', source:
      "res.cookie('session', token, { httpOnly: true, " +
      "secure: process.env.NODE_ENV === 'production', sameSite: 'lax' });" }],
      'config/cookie-missing-secure-httponly-samesite')).toHaveLength(0);
  });

  // ── fix round 5: whole-line `//` comments, and nothing else ──
  // This file briefly carried a real lexer so that an embedded copy of the recommended block
  // could not be read as code. Four rewrites, and each closed one silent-loss class and
  // opened another — ending with a stack overflow on a VALID nested template that threw out
  // of the detector and cost every cookie finding in the whole scan. The rule is now
  // line-local: it cannot desync, recurse, or look past the line it is on.
  //
  // What that costs is recorded here as behaviour, not left as an assumption.
  const findsIt = (source: string) =>
    run([{ path: 'src/a.ts', source }], 'config/cookie-missing-secure-httponly-samesite');

  it('does not read a commented-out binding as code', () => {
    // The case that actually occurs, and the only one the rule is asked to handle.
    const source = [
      "// import { cookies } from 'next/headers';",
      '// const store = await cookies();',
      'const store = new Map();',
      "store.set('session', token);",
    ].join('\n');
    expect(findsIt(source)).toHaveLength(0);
  });

  it('ignores an indented commented-out binding too', () => {
    const source = [
      'function old() {',
      "  // import { cookies } from 'next/headers';",
      '  // const store = await cookies();',
      '}',
      'const store = new Map();',
      "store.set('session', token);",
    ].join('\n');
    expect(findsIt(source)).toHaveLength(0);
  });

  it('deliberately does NOT blank a `//` that follows code on the same line', () => {
    // Narrowing recorded rather than assumed. Deciding whether this `//` opens a comment or
    // sits inside a string needs to know where literals begin and end — the machinery whose
    // absence is the point. So it is read as code, which can only ever ADD a finding.
    const source = [
      "const url = 'https://example.com'; // import { cookies } from 'next/headers';",
      'const x = 1; // const store = await cookies();',
      'const store = new Map();',
      "store.set('session', token);",
    ].join('\n');
    expect(findsIt(source)).toHaveLength(1);
  });

  // ── back to disclosed: an example stored as DATA reads as code ──
  // These three were briefly fixed by the lexer and are disclosed again. They are pinned as
  // behaviour so the `limitations` text and the code stay answerable to the same facts.
  it('reads our own recommended block stored in a template literal as code', () => {
    const source = [
      'export const EXAMPLE = `',
      "import { cookies } from 'next/headers';",
      'const store = await cookies();',
      '`;',
      'const store = new Map();',
      "store.set('session', token);",
    ].join('\n');
    expect(findsIt(source)).toHaveLength(1);
  });

  it('reads the same block in a quoted string as code', () => {
    const source = [
      "export const E = \"import { cookies } from 'next/headers'; const store = await cookies();\";",
      'const store = new Map();',
      "store.set('session', token);",
    ].join('\n');
    expect(findsIt(source)).toHaveLength(1);
  });

  it('reads a block comment as code', () => {
    const source = [
      '/*',
      " import { cookies } from 'next/headers';",
      ' const store = await cookies();',
      '*/',
      'const store = new Map();',
      "store.set('session', token);",
    ].join('\n');
    expect(findsIt(source)).toHaveLength(1);
  });

  // ── the inputs that used to break the scanner ──
  // Every one of these was a silent loss under some version of the lexer. None of them can be
  // now, because there is no lexer: they are ordinary text to a line-oriented rule. Kept as
  // regression fixtures precisely so a future "improvement" has to face them.
  it('sees a binding below an apostrophe in JSX text', () => {
    const source = [
      "import { cookies } from 'next/headers';",
      "export function Banner() { return <p>You're signed out. Sign in to continue.</p>; }",
      'const store = await cookies();',
      "store.set('session', id, { httpOnly: true });",
    ].join('\n');
    expect(findsIt(source)).toHaveLength(1);
  });

  it('sees a binding below keyword-then-regex forms', () => {
    for (const line of [
      "function quoted() { return /['\"]/; }",
      "const t = typeof /a'b/;",
      "if (flag) /a'b/.test(s);",
      'const y = /\\byarn\\//.test(ua);',
    ]) {
      const source = [
        "import { cookies } from 'next/headers';",
        line,
        'const store = await cookies();',
        "store.set('session', id, { httpOnly: true });",
      ].join('\n');
      expect(findsIt(source), line).toHaveLength(1);
    }
  });

  it('sees a binding below an unterminated block-comment opener in JSX text', () => {
    // `<p>Use the glob /* to match all files.</p>` — valid TSX, no author-written comment.
    // The lexer erased up to the end of the file from here.
    const source = [
      "import { cookies } from 'next/headers';",
      'export const H = <p>Use the glob /* to match all files.</p>;',
      'const store = await cookies();',
      "store.set('session', id, { httpOnly: true });",
    ].join('\n');
    expect(findsIt(source)).toHaveLength(1);
  });

  it('handles a deeply nested template literal without recursing, quickly', () => {
    // A VALID template. At 6,000 levels the recursive scanner threw `RangeError`, which
    // escaped `cookieStoreBindings`, took the whole rule down, and cost every cookie finding
    // in every file of the scan — the Express `res.cookie` path included.
    const nested = '`a' + '${`b'.repeat(20000) + '${x}' + '`}'.repeat(20000) + 'c`';
    const source = [
      "import { cookies } from 'next/headers';",
      `const t = ${nested};`,
      'const store = await cookies();',
      "store.set('session', id, { httpOnly: true });",
    ].join('\n');
    expect(source.length).toBeGreaterThan(100_000);
    const started = Date.now();
    expect(findsIt(source)).toHaveLength(1);
    expect(Date.now() - started).toBeLessThan(1_000);
  });

  it('still sees a real import and a real binding beside quotes and regexes', () => {
    const source = [
      "import { cookies } from 'next/headers';",
      "const label = 'a string with a quote: it\\'s fine';",
      "const re = /[^'\"]+/g;",
      'const store = await cookies();',
      "store.set('session', token);",
    ].join('\n');
    expect(findsIt(source)).toHaveLength(1);
  });

  it('still sees a real binding under a require', () => {
    const source = [
      "const { cookies } = require('next/headers');",
      'const store = await cookies();',
      "store.set('session', token);",
    ].join('\n');
    expect(findsIt(source)).toHaveLength(1);
  });

  // ── still disclosed, because they are live code ──
  it('still fires after the binding is reassigned in the same function', () => {
    const source = [
      "import { cookies } from 'next/headers';",
      'let store: any = await cookies();',
      'store = new Map();',
      "store.set('session', token);",
    ].join('\n');
    expect(findsIt(source)).toHaveLength(1);
  });

  it('still fires when next/headers supplies a different symbol entirely', () => {
    const source = [
      "import { headers } from 'next/headers';",
      "import { cookies } from './my-own-lib';",
      'const store = await cookies();',
      "store.set('session', token);",
    ].join('\n');
    expect(findsIt(source)).toHaveLength(1);
  });

  it('says what it can and cannot see in its limitations, in a user’s terms', () => {
    const [finding] = findsIt("res.cookie('session', token);");
    const limits = finding!.limitations!.join(' ');
    // The one thing that IS handled, and the boundary of it.
    expect(limits).toContain('a line whose first characters are `//` is ignored');
    expect(limits).toContain('FOLLOWS code on the same line');
    // The examples-stored-as-data case, named as the tool's own snippet.
    expect(limits).toContain('the safe block this tool itself hands out');
    // The two that are live code.
    expect(limits).toContain('reassigned');
    expect(limits).toContain("import { headers } from 'next/headers'");
    // And the sentence that lets a user place themselves in it.
    expect(limits).toContain('If a finding points at a `.set(...)` call that has nothing to do with cookies');
    // The claim about direction is SCOPED to the two limitations it is true of, and the one
    // class that really can silence the rule is stated as its own disclosure rather than
    // being contradicted by the bullet after it.
    expect(limits).toContain('neither of them can make it stay quiet');
    expect(limits).toContain('The import test CAN make it stay quiet');
    // The disclosure shrank with the silence class: it must no longer name a spelling that
    // now works, and must still name the one that does not.
    expect(limits).toContain('createRequire');
    expect(limits).toContain('Thirteen of fifteen');
    // A spelling that WORKS must not be named as a miss…
    expect(limits).not.toContain('webpackChunkName');
    // …and the one that stopped working must be named again. Round 7 removed this sentence
    // when the spelling started working; round 8 removed the construct that made it work.
    expect(limits).toContain('LINE comment between the keyword and the specifier');
  });

  // ── the import test is a silence source, and it is disclosed as one ──
  // Fifteen genuine `next/headers` import spellings; THIRTEEN are recognised. The two that are
  // not are named below with the reason each is left alone. They are pinned so the disclosure
  // and the behaviour cannot drift apart, and so that anyone who narrows or widens the gate
  // has to decide about them deliberately.
  //
  // This comment said "twelve … These three are not" for two rounds after the count changed,
  // contradicting the assertion twenty lines above it. `RELEASING.md` §1b exists to catch
  // exactly that and did not, because it greps release notes and not test prose; the step now
  // says so and covers this file.
  const TWO_STEP = "\nconst store = await cookies();\nstore.set('session', id, { httpOnly: true });";

  it('recognises the ordinary import spellings, comments included', () => {
    for (const head of [
      "import { cookies } from 'next/headers';",
      'import { cookies } from "next/headers";',
      "import 'next/headers';",
      "import {\n  cookies,\n} from 'next/headers';",
      "import x, { cookies } from 'next/headers';",
      "const { cookies } = require('next/headers');",
      "const { cookies } = await import('next/headers');",
      "const { cookies } = await import(\n  'next/headers'\n);",
      "export { cookies } from 'next/headers';",
      "import type { X } from 'next/headers';\nimport { cookies } from 'next/headers';",
      "import * as h from 'next/headers';\nconst cookies = h.cookies;",
      // ── fix round 7: a comment where a comment is legal ──
      // The webpack magic comment is ordinary Next.js code, and 0.5.0's headline is that we
      // finally see the Next.js form; skipping it undercut the release's own claim.
      "const { cookies } = await import(/* webpackChunkName: \"h\" */ 'next/headers');",
      "import { cookies } from /* the module */ 'next/headers';",
    ]) {
      expect(findsIt(head + TWO_STEP), head).toHaveLength(1);
    }
  });

  it('does not recognise the two spellings it cannot reach safely, and says so', () => {
    // ── a LINE comment between the keyword and the specifier ──
    // Recognised for exactly one commit. Tolerating it needs `//[^\n]*` in `IMPORT_GAP`, and
    // that alternative has a VARIABLE end: every trailing whitespace character it gives back
    // is re-consumable by `\s` on the next iteration, so k trailing spaces admit k+1
    // partitions of one span and m such lines multiply. ~3x per line — exponential, reaching
    // 19 s at 530 bytes on ordinary input. The spelling is exotic; the construct is not safe.
    expect(findsIt("import { cookies } from // the module\n  'next/headers';" + TWO_STEP))
      .toHaveLength(0);

    // ── an indirection through a variable ──
    // The keyword is nowhere near the specifier, so recognising it means tracking what `req`
    // was bound to: its own machinery, not an alternation.
    expect(findsIt("const req = createRequire(import.meta.url);\nconst { cookies } = req('next/headers');" + TWO_STEP))
      .toHaveLength(0);
  });

  it('does not let a comment loosen what counts as an import', () => {
    // Tolerating a comment must not tolerate anything else between the keyword and the
    // specifier — the gate's narrowing is what makes it a gate. This is the CHANGELOG's own
    // proof case for the narrowing, and it stays silent.
    expect(findsIt(`const APIS = ['res.cookie', 'next/headers'];${TWO_STEP}`)).toHaveLength(0);
    expect(findsIt(`import x from './a'; const s = 'next/headers';${TWO_STEP}`)).toHaveLength(0);
  });

  // Each shape is parameterised by n and run at two sizes, so the budget catches a FAMILY
  // rather than eight hand-picked strings. That distinction is not academic: the previous
  // version of this test used `// c\n` as its line-comment fixture, whose body ends in a
  // non-space, so the first backtrack died instantly — it missed an EXPONENTIAL blowup by one
  // character. `// c \n` at n=200 could not be measured; it had to be killed.
  const GAP_SHAPES: Array<[string, (n: number) => string]> = [
    ['whitespace run', (n) => `import${' '.repeat(n)}x`],
    ['one long block comment', (n) => `import/*${'a'.repeat(n)}*/x`],
    ['block comment of stars', (n) => `import/*${'*'.repeat(n)}*/x`],
    ['block comment of slash-star pairs', (n) => `import/*${'*/'.repeat(n >> 1).slice(0, -2)}**/x`],
    ['many separate block comments', (n) => `import${'/*c*/ '.repeat((n / 6) | 0)}x`],
    ['unterminated block comment', (n) => `import/*${'a'.repeat(n)}`],
    ['line comments, no trailing space', (n) => `import${'// c\n'.repeat((n / 5) | 0)}x`],
    // The one the old fixture missed: a line comment whose body ends in whitespace.
    ['line comments WITH trailing space', (n) => `import${'// c \n'.repeat((n / 6) | 0)}x`],
    // The realistic shape. A block-comment-led line is not blanked (it does not begin with
    // `//`), and trailing whitespace on comment lines is everywhere.
    ['block then line comment, trailing spaces', (n) =>
      `import\n${'/* step 1 */ // TODO revisit  \n'.repeat((n / 30) | 0)}x`],
    // `WHOLE_LINE_COMMENT` is `[ \t]*`, so an NBSP indent is not treated as indentation and
    // the line is not blanked — while `\s` crosses it happily. Same family, 121 bytes.
    ['NBSP-indented line comments', (n) => `import\n${' // note \n'.repeat((n / 11) | 0)}x`],
    ['blanked comment block', (n) =>
      `import\n${Array.from({ length: (n / 52) | 0 },
        (_, i) => `// commentary line ${i} explaining something`).join('\n')}\nconst x = 1;`],
  ];

  it('matches the import gate in linear time on every gap shape', () => {
    for (const [label, build] of GAP_SHAPES) {
      const source = build(200_000);
      expect(source.length, label).toBeGreaterThan(50_000);
      const started = Date.now();
      expect(findsIt(source), label).toHaveLength(0);
      expect(Date.now() - started, label).toBeLessThan(500);
    }
  });

  it('stays linear under doubling on every gap shape', () => {
    // A single budget can be passed by something merely slow. Doubling the input must roughly
    // double the time, not square it — the property that actually distinguishes this gap from
    // the two it replaced.
    //
    // Two things keep this from being flaky, and both matter because these timings are
    // sub-millisecond and the suite runs workers in parallel. The estimate is the MINIMUM of
    // three runs (noise only ever adds time, so the minimum is the least contaminated
    // estimate), and the bound carries an ADDITIVE slack so that scheduler jitter on a
    // 0.2 ms measurement cannot fail it. Neither weakens what is being caught: the shapes
    // this replaced went from milliseconds to tens of seconds over the same doubling, which
    // no slack of this size can absorb.
    const best = (build: (n: number) => string, n: number): number => {
      const source = build(n);
      let min = Infinity;
      for (let i = 0; i < 3; i += 1) {
        const started = performance.now();
        findsIt(source);
        min = Math.min(min, performance.now() - started);
      }
      return min;
    };

    for (const [label, build] of GAP_SHAPES) {
      const small = best(build, 100_000);
      const large = best(build, 200_000);
      expect(large, `${label}: 100k ${small.toFixed(2)}ms -> 200k ${large.toFixed(2)}ms`)
        .toBeLessThan(small * 8 + 100);
    }
  });

  // ── fix round 2: the cookie's VALUE must never be mistaken for its NAME ──
  it('does not mistake a cookie value for its name when the name is dynamic', () => {
    const f = run([{ path: 'src/a.ts', source: "res.cookie(cookieName, 'zzz_random_val');" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('high');
  });
});
