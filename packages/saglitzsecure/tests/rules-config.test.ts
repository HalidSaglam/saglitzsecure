import { describe, expect, it } from 'vitest';
import { runRules } from '../src/core/registry.js';
import { configRules } from '../src/core/rules/config.js';
import type { ProjectProfile, ScannedFile } from '../src/core/types.js';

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
  describe.each([
    ['res.cookie', (body: string) => `res.cookie('session', token, ${body});`],
    ['reply.cookie', (body: string) => `reply.cookie('session', token, ${body});`],
    ['cookies().set', (body: string) => `cookies().set('session', token, ${body});`],
    ['(await cookies()).set', (body: string) =>
      `import { cookies } from 'next/headers';\n(await cookies()).set('session', token, ${body});`],
    ['const store = await cookies(); store.set', (body: string) =>
      `import { cookies } from 'next/headers';\n` +
      `const store = await cookies();\nstore.set('session', token, ${body});`],
    ['cookieStore.set', (body: string) => `cookieStore.set('session', token, ${body});`],
    ['res.cookies.set', (body: string) => `res.cookies.set('session', token, ${body});`],
    ['response.cookies.set', (body: string) => `response.cookies.set('session', token, ${body});`],
    ['setCookie', (body: string) => `setCookie('session', token, ${body});`],
  ] as const)('%s(...)', (_name, build) => {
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

  // ── fix round 2: the cookie's VALUE must never be mistaken for its NAME ──
  it('does not mistake a cookie value for its name when the name is dynamic', () => {
    const f = run([{ path: 'src/a.ts', source: "res.cookie(cookieName, 'zzz_random_val');" }],
      'config/cookie-missing-secure-httponly-samesite');
    expect(f).toHaveLength(1);
    expect(f[0]!.severity).toBe('high');
  });
});
