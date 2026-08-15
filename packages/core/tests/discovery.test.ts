import { chmod, mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { DISCOVERY_LIMITATIONS, detectProject, discover, isIgnored, parseGitignore } from '../src/discovery.js';

async function fixture(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sgs-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  return root;
}

describe('parseGitignore / isIgnored', () => {
  it('ignores a plain directory pattern', () => {
    const rules = parseGitignore('build/\n');
    expect(isIgnored('build', true, rules)).toBe(true);
    expect(isIgnored('src/index.ts', false, rules)).toBe(false);
  });

  it('honours negation with last-match-wins', () => {
    const rules = parseGitignore('*.log\n!keep.log\n');
    expect(isIgnored('debug.log', false, rules)).toBe(true);
    expect(isIgnored('keep.log', false, rules)).toBe(false);
  });

  it('re-ignores after a negation when a later rule matches again (last-match-wins, not any-negation-wins)', () => {
    const rules = parseGitignore('*.log\n!keep.log\nkeep.log\n');
    expect(isIgnored('keep.log', false, rules)).toBe(true);
  });

  it('anchors patterns that contain a slash', () => {
    const rules = parseGitignore('/dist\n');
    expect(isIgnored('dist', true, rules)).toBe(true);
    expect(isIgnored('packages/dist', true, rules)).toBe(false);
  });

  it('skips comments and blank lines', () => {
    const rules = parseGitignore('# comment\n\n  \nsecret.txt\n');
    expect(rules).toHaveLength(1);
    expect(isIgnored('secret.txt', false, rules)).toBe(true);
  });

  it('treats ** as whole path segments, not as a bare wildcard', () => {
    const rules = parseGitignore('**/secrets\n');
    expect(isIgnored('secrets', false, rules)).toBe(true);
    expect(isIgnored('a/b/secrets', false, rules)).toBe(true);
    expect(isIgnored('xsecrets', false, rules)).toBe(false);
    expect(isIgnored('a/xsecrets', false, rules)).toBe(false);
  });

  it('matches zero or more segments for a ** in the middle of a pattern', () => {
    const rules = parseGitignore('a/**/b\n');
    expect(isIgnored('a/b', false, rules)).toBe(true);
    expect(isIgnored('a/x/b', false, rules)).toBe(true);
    expect(isIgnored('a/x/y/b', false, rules)).toBe(true);
    expect(isIgnored('a/xb', false, rules)).toBe(false);
  });

  it('matches everything below a directory for a trailing **', () => {
    const rules = parseGitignore('build/**\n');
    expect(isIgnored('build/out.js', false, rules)).toBe(true);
    expect(isIgnored('build/a/b.js', false, rules)).toBe(true);
    expect(isIgnored('build', true, rules)).toBe(false);
  });
});

describe('detectProject', () => {
  it('detects a Next.js web project', () => {
    const p = detectProject('/r', ['package.json', 'next.config.mjs', 'package-lock.json']);
    expect(p.kinds).toContain('web');
    expect(p.framework).toContain('next');
    expect(p.packageManager).toBe('npm');
  });

  it('detects an Apple project from an xcodeproj directory', () => {
    const p = detectProject('/r', ['MyApp.xcodeproj', 'MyApp/Info.plist', 'MyApp/App.swift']);
    expect(p.kinds).toContain('apple');
  });

  it('detects a project that is both', () => {
    const p = detectProject('/r', ['package.json', 'ios/Runner/Info.plist']);
    expect(p.kinds.sort()).toEqual(['apple', 'web']);
  });
});

// ── fix round 2, C2: the extension gate is invisible unless the coverage
// statement names what it actually reads. ──
describe('DISCOVERY_LIMITATIONS', () => {
  it('names the scanned extensions and warns other languages are never inspected', () => {
    const note = DISCOVERY_LIMITATIONS.find((n) => n.includes('Python'));
    expect(note).toBeDefined();
    expect(note).toContain('.ts');
    expect(note).toContain('Go');
    expect(note).toContain('Ruby');
  });
});

describe('discover', () => {
  it('yields zero files (not a silent drop) for a project written in an unscanned language', async () => {
    const root = await fixture({
      'settings.py': "SECRET_KEY = 'x'\n",
      'app.go': 'package main\n',
    });
    const result = await discover(root);
    expect(result.files).toHaveLength(0);
    expect(result.skipped).toHaveLength(0);
  });


  it('reads source files and excludes node_modules', async () => {
    const root = await fixture({
      'package.json': '{"name":"x"}',
      'src/index.ts': 'export const a = 1;',
      'node_modules/lib/index.js': 'module.exports = 1;',
    });
    const result = await discover(root);
    const paths = result.files.map((f) => f.path).sort();
    expect(paths).toEqual(['package.json', 'src/index.ts']);
  });

  it('respects .gitignore', async () => {
    const root = await fixture({
      'package.json': '{}',
      '.gitignore': 'ignored/\n',
      'ignored/secret.ts': 'const a = 1;',
      'kept/ok.ts': 'const b = 2;',
    });
    const result = await discover(root);
    const paths = result.files.map((f) => f.path);
    expect(paths).toContain('kept/ok.ts');
    expect(paths).not.toContain('ignored/secret.ts');
  });

  it('records an oversized file as skipped instead of dropping it silently', async () => {
    const root = await fixture({
      'package.json': '{}',
      'huge.ts': 'x'.repeat(2000),
    });
    const result = await discover(root, { maxFileBytes: 100 });
    expect(result.files.map((f) => f.path)).not.toContain('huge.ts');
    const entry = result.skipped.find((s) => s.path === 'huge.ts');
    expect(entry).toBeDefined();
    expect(entry?.reason).toEqual(expect.any(String));
    expect(entry?.reason.length).toBeGreaterThan(0);
    expect(entry?.reason).toContain('100');
  });

  it('always uses forward slashes in reported paths', async () => {
    const root = await fixture({ 'package.json': '{}', 'a/b/c.ts': 'const x = 1;' });
    const result = await discover(root);
    expect(result.files.map((f) => f.path)).toContain('a/b/c.ts');
  });

  it('records an unreadable directory as skipped instead of failing the whole scan', async () => {
    const root = await fixture({
      'package.json': '{}',
      'kept/ok.ts': 'const b = 2;',
      'locked/inside.ts': 'const c = 3;',
    });
    const lockedDir = join(root, 'locked');
    await chmod(lockedDir, 0o000);
    try {
      const result = await discover(root);
      const paths = result.files.map((f) => f.path);
      expect(paths).toContain('package.json');
      expect(paths).toContain('kept/ok.ts');

      if (paths.includes('locked/inside.ts')) {
        // Bazı ortamlarda (ör. root olarak çalışırken) chmod 0o000 gerçek
        // bir erişim engeli oluşturmaz; bu durumda testin bu kısmı anlamsız
        // olur, yanlış sebeple geçen bir test yazmak yerine bunu açıkça
        // belirtip atlıyoruz.
        console.warn(
          'chmod 0o000 bu ortamda erişimi engellemedi (muhtemelen root olarak çalışılıyor); ' +
            'unreadable-directory doğrulaması atlandı.',
        );
      } else {
        expect(result.skipped).toContainEqual(
          expect.objectContaining({ path: 'locked' }),
        );
      }
    } finally {
      await chmod(lockedDir, 0o700);
    }
  });
});
