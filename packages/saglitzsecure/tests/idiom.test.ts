import { describe, expect, it } from 'vitest';
import { detectIdiom } from '../src/idiom.js';
import type { ProjectProfile, ScannedFile } from '../src/core/index.js';

const web: ProjectProfile = { root: '/r', kinds: ['web'], framework: ['next'] };
const f = (path: string, source: string): ScannedFile => ({ path, source });

describe('detectIdiom', () => {
  it('reads the cookie API the project actually uses', () => {
    expect(detectIdiom([f('src/a.ts', "res.cookie('s', t, {});")], web).cookieApi).toBe('res.cookie');
    expect(detectIdiom([f('src/a.ts', "cookies().set('s', t);")], web).cookieApi).toBe('next/headers');
    expect(detectIdiom([f('src/a.ts', "res.cookies.set('s', t);")], web).cookieApi).toBe('res.cookies.set');
  });

  it('picks the most frequent spelling when a project mixes them', () => {
    const source = "res.cookie('a',1);\nres.cookie('b',2);\ncookies().set('c',3);";
    expect(detectIdiom([f('src/a.ts', source)], web).cookieApi).toBe('res.cookie');
  });

  it('leaves cookieApi undefined when the project sets no cookies', () => {
    expect(detectIdiom([f('src/a.ts', 'export const x = 1;')], web).cookieApi).toBeUndefined();
  });

  // ── the form Next.js documents today ─────────────────────────────────────────
  // `cookies()` returns a Promise since Next.js 15, so the chained `cookies().set(...)`
  // this detector used to be the only next/headers spelling it knew cannot be written at
  // all on a current Next.js. Until this round a modern Next.js project therefore carried
  // NO cookie idiom, and its cookie findings got the Express snippet or none.
  const NEXT_TWO_STEP = [
    "import { cookies } from 'next/headers';",
    'export async function login(id: string) {',
    '  const store = await cookies();',
    "  store.set('session', id, { httpOnly: true });",
    '}',
  ].join('\n');

  it('reads the two-step next/headers form as the project’s cookie API', () => {
    expect(detectIdiom([f('src/auth.ts', NEXT_TWO_STEP)], web).cookieApi).toBe('next/headers');
  });

  it('reads the binding under Next’s own name as next/headers, not the browser CookieStore', () => {
    // Next's reference page calls the binding `cookieStore`, which is also the name of an
    // unrelated browser global this detector knows separately. In a file that binds
    // `cookies()` to it, it is next/headers — and it must be counted once, not twice.
    const source = NEXT_TWO_STEP.replace(/store/g, 'cookieStore');
    expect(detectIdiom([f('src/auth.ts', source)], web).cookieApi).toBe('next/headers');
  });

  it('still reads a bare cookieStore.set as the browser CookieStore API', () => {
    expect(detectIdiom([f('src/a.ts', "cookieStore.set('s', t);")], web).cookieApi)
      .toBe('cookieStore.set');
  });

  it('does not read an ordinary .set call as a cookie API', () => {
    // `.set(` is one of the most common method names in JavaScript. The binding to
    // `cookies()` is what earns the match — nothing here has one.
    const source = [
      'const store = new Map();',
      "store.set('session', token);",
      'const params = new URLSearchParams();',
      "params.set('session', token);",
      "const seen = new Set(); seen.add('session');",
    ].join('\n');
    expect(detectIdiom([f('src/cache.ts', source)], web).cookieApi).toBeUndefined();
  });

  it('does not spread a cookie binding to a different identifier in the same file', () => {
    const source = [
      "import { cookies } from 'next/headers';",
      'const store = await cookies();',
      'const cache = new Map();',
      "cache.set('session', token);",
    ].join('\n');
    // `store` is bound and never written to; `cache` is not bound at all.
    expect(detectIdiom([f('src/auth.ts', source)], web).cookieApi).toBeUndefined();
  });

  it('needs the next/headers module reference, not just a function called cookies', () => {
    const source = [
      'function cookies() { return new Map(); }',
      'const store = cookies();',
      "store.set('session', token);",
    ].join('\n');
    expect(detectIdiom([f('src/local.ts', source)], web).cookieApi).toBeUndefined();
  });

  it('names the file where security headers are configured', () => {
    expect(detectIdiom([f('next.config.js', 'module.exports = {};')], web).headerConfigFile)
      .toBe('next.config.js');
    expect(detectIdiom([f('vercel.json', '{}')], web).headerConfigFile).toBe('vercel.json');
  });

  it('prefers the framework config over a generic one when both exist', () => {
    const idiom = detectIdiom([f('vercel.json', '{}'), f('next.config.js', 'module.exports={};')], web);
    expect(idiom.headerConfigFile).toBe('next.config.js');
  });

  it('reports an example env file when present', () => {
    expect(detectIdiom([f('.env.example', 'A=\n')], web).envExampleFile).toBe('.env.example');
  });

  it('carries the framework and package manager through from the profile', () => {
    const idiom = detectIdiom([], { ...web, packageManager: 'pnpm' });
    expect(idiom.framework).toEqual(['next']);
    expect(idiom.packageManager).toBe('pnpm');
  });
});
