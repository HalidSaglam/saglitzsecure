import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { detectProject, discover, isIgnored, parseGitignore } from '../src/discovery.js';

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

describe('discover', () => {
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
    expect(result.skipped).toContainEqual(
      expect.objectContaining({ path: 'huge.ts' }),
    );
  });

  it('always uses forward slashes in reported paths', async () => {
    const root = await fixture({ 'package.json': '{}', 'a/b/c.ts': 'const x = 1;' });
    const result = await discover(root);
    expect(result.files.map((f) => f.path)).toContain('a/b/c.ts');
  });
});
