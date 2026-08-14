import { describe, expect, it } from 'vitest';
import { runRules } from '../src/registry.js';
import { configRules } from '../src/rules/config.js';
import type { ProjectProfile, ScannedFile } from '../src/types.js';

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
});
