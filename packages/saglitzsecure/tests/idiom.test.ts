import { describe, expect, it } from 'vitest';
import { detectIdiom } from '../src/idiom.js';
import type { ProjectProfile, ScannedFile } from '@saglitz/security-core';

const web: ProjectProfile = { root: '/r', kinds: ['web'], framework: ['next'] };
const f = (path: string, source: string): ScannedFile => ({ path, source });

describe('detectIdiom', () => {
  it('reads the cookie API the project actually uses', () => {
    expect(detectIdiom([f('src/a.ts', "res.cookie('s', t, {});")], web).cookieApi).toBe('res.cookie');
    expect(detectIdiom([f('src/a.ts', "cookies().set('s', t);")], web).cookieApi).toBe('cookies().set');
    expect(detectIdiom([f('src/a.ts', "res.cookies.set('s', t);")], web).cookieApi).toBe('res.cookies.set');
  });

  it('picks the most frequent spelling when a project mixes them', () => {
    const source = "res.cookie('a',1);\nres.cookie('b',2);\ncookies().set('c',3);";
    expect(detectIdiom([f('src/a.ts', source)], web).cookieApi).toBe('res.cookie');
  });

  it('leaves cookieApi undefined when the project sets no cookies', () => {
    expect(detectIdiom([f('src/a.ts', 'export const x = 1;')], web).cookieApi).toBeUndefined();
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
