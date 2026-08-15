import { chmod, mkdtemp, mkdir, readdir, readFile, writeFile } from 'node:fs/promises';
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

  // Pin: bir gitignore'lu dizin `files`'a asla girmemeli VE `skipped`'a da hiç girmemeli.
  // İkincisi kasıtlı — bir gitignore'lu dizinin içine inip her taranabilir dosyayı `skipped`'a
  // adıyla yazmak (fix round 1'de denenip geri alınan yaklaşım) `target/`, `.venv`,
  // `.terraform` gibi büyük ama `ALWAYS_EXCLUDED` listesinde olmayan ağaçların HER taramada
  // tam gezilmesi anlamına gelir. Bu test o maliyetin sessizce geri gelmesini yakalar.
  it('never walks into a gitignored directory: its contents appear in neither files nor skipped', async () => {
    const root = await fixture({
      'package.json': '{}',
      '.gitignore': 'ignored/\n',
      'ignored/a.ts': 'const a = 1;',
      'ignored/b.ts': 'const b = 2;',
      'ignored/nested/c.ts': 'const c = 3;',
    });
    const result = await discover(root);
    const allReportedPaths = [
      ...result.files.map((f) => f.path),
      ...result.skipped.map((s) => s.path),
    ];
    expect(allReportedPaths.some((p) => p.startsWith('ignored/'))).toBe(false);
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

  it('yields excluded={count:0,patterns:[]} when nothing is configured', async () => {
    const root = await fixture({ 'package.json': '{}', 'src/index.ts': 'const a = 1;' });
    const result = await discover(root);
    expect(result.excluded).toEqual({ count: 0, patterns: [] });
  });

  it('excludes files matched by a .saglitzsecureignore at the scan root', async () => {
    const root = await fixture({
      'package.json': '{}',
      '.saglitzsecureignore': 'tests/**\n',
      'tests/fixture.ts': "const k = 'sk_live_x';",
      'src/index.ts': 'const a = 1;',
    });
    const result = await discover(root);
    const paths = result.files.map((f) => f.path);
    expect(paths).toContain('src/index.ts');
    expect(paths).not.toContain('tests/fixture.ts');
    expect(result.excluded).toEqual({ count: 1, patterns: ['tests/**'] });
  });

  it('excludes files matched by opts.exclude without a .saglitzsecureignore file present', async () => {
    const root = await fixture({
      'package.json': '{}',
      'tests/fixture.ts': "const k = 'sk_live_x';",
      'src/index.ts': 'const a = 1;',
    });
    const result = await discover(root, { exclude: ['tests/**'] });
    const paths = result.files.map((f) => f.path);
    expect(paths).not.toContain('tests/fixture.ts');
    expect(result.excluded).toEqual({ count: 1, patterns: ['tests/**'] });
  });

  it('combines .saglitzsecureignore and opts.exclude, deduplicating identical patterns', async () => {
    const root = await fixture({
      'package.json': '{}',
      '.saglitzsecureignore': 'tests/**\n',
      'tests/fixture.ts': "const k = 'x';",
      'fixtures/other.ts': 'const b = 2;',
    });
    const result = await discover(root, { exclude: ['tests/**', 'fixtures/**'] });
    const paths = result.files.map((f) => f.path);
    expect(paths).not.toContain('tests/fixture.ts');
    expect(paths).not.toContain('fixtures/other.ts');
    expect(result.excluded.count).toBe(2);
    expect(result.excluded.patterns).toEqual(['tests/**', 'fixtures/**']);
  });

  it('honours negation across the exclude sources: tests/** plus !tests/keep.ts still scans tests/keep.ts', async () => {
    const root = await fixture({
      'package.json': '{}',
      '.saglitzsecureignore': 'tests/**\n!tests/keep.ts\n',
      'tests/fixture.ts': "const k = 'x';",
      'tests/keep.ts': 'const a = 1;',
    });
    const result = await discover(root);
    const paths = result.files.map((f) => f.path);
    expect(paths).toContain('tests/keep.ts');
    expect(paths).not.toContain('tests/fixture.ts');
    expect(result.excluded.count).toBe(1);
  });

  it('places an excluded file in excluded, never in skipped', async () => {
    const root = await fixture({
      'package.json': '{}',
      'tests/huge.ts': 'x'.repeat(2000),
    });
    const result = await discover(root, { exclude: ['tests/**'], maxFileBytes: 100 });
    expect(result.skipped.find((s) => s.path === 'tests/huge.ts')).toBeUndefined();
    expect(result.excluded.count).toBe(1);
  });

  it('keeps a pattern that matches nothing in patterns, so a typo is visible rather than silent', async () => {
    const root = await fixture({ 'package.json': '{}', 'src/index.ts': 'const a = 1;' });
    const result = await discover(root, { exclude: ['nonexistent/**'] });
    expect(result.excluded).toEqual({ count: 0, patterns: ['nonexistent/**'] });
  });

  it('treats an absent .saglitzsecureignore as "nothing configured", not an error', async () => {
    const root = await fixture({ 'package.json': '{}', 'src/index.ts': 'const a = 1;' });
    await expect(discover(root)).resolves.toMatchObject({ excluded: { count: 0, patterns: [] } });
  });

  // fix round 3: eskiden atlama kararı SONUCA bakarak veriliyordu (`result instanceof Error`
  // değilse atla) — ama bu, `discover()`'ın `.saglitzsecureignore`'u okuyamadığında hata
  // FIRLATMAMASI regresyonuyla AYNI dalı üretir. `verify.test.ts`'teki EACCES testinde
  // bulunan kalıp burada da uygulanıyor: atlama ortamdan (`uid 0`) verilir, fikstürün
  // gerçekten `EACCES` ürettiği `discover()`'dan bağımsız doğrulanır, ondan sonra iddia
  // koşulsuzdur.
  it('rejects rather than silently scanning a wider scope when .saglitzsecureignore cannot be read', async () => {
    const root = await fixture({
      'package.json': '{}',
      '.saglitzsecureignore': 'tests/**\n',
      'tests/fixture.ts': "const k = 'x';",
    });
    const ignoreFile = join(root, '.saglitzsecureignore');
    await chmod(ignoreFile, 0o000);
    try {
      if (process.getuid?.() === 0) {
        // root izin bitlerini atlar; `chmod 0o000` bu süreçte hiçbir engel oluşturmaz.
        console.warn(
          'uid 0 (root) olarak çalışılıyor; unreadable-.saglitzsecureignore doğrulaması atlandı.',
        );
        return;
      }

      // Fikstürün gerçekten `EACCES` ürettiğini, `discover()`'ın kendisinin okuduğu yolla
      // (`readFile`) BAĞIMSIZ doğrula — `discover()` içeride tam olarak bunu çağırır.
      await expect(readFile(ignoreFile, 'utf8')).rejects.toMatchObject({ code: 'EACCES' });

      const result = await discover(root).catch((error: unknown) => error);
      expect(result).toBeInstanceOf(Error);
      expect((result as Error).message).toContain('.saglitzsecureignore');
    } finally {
      await chmod(ignoreFile, 0o644);
    }
  });

  // fix round 3: aynı kalıp burada da vardı — eskiden atlama `paths.includes('locked/inside.ts')`
  // SONUCUNA bakarak veriliyordu, ki bu tam olarak "dizin okunamadığında `skipped`'a
  // düşürme" davranışı regresse olduğunda alınacak dalın AYNISIdır. Şimdi atlama ortamdan
  // (`uid 0`) verilir; fikstürün gerçekten `EACCES` ürettiği, `discover()`'ın walk() içinde
  // çağırdığı `readdir` ile bağımsız doğrulanır.
  it('records an unreadable directory as skipped instead of failing the whole scan', async () => {
    const root = await fixture({
      'package.json': '{}',
      'kept/ok.ts': 'const b = 2;',
      'locked/inside.ts': 'const c = 3;',
    });
    const lockedDir = join(root, 'locked');
    await chmod(lockedDir, 0o000);
    try {
      if (process.getuid?.() === 0) {
        // root izin bitlerini atlar; `chmod 0o000` bu süreçte hiçbir engel oluşturmaz.
        console.warn('uid 0 (root) olarak çalışılıyor; unreadable-directory doğrulaması atlandı.');
        return;
      }

      // Fikstürün gerçekten `EACCES` ürettiğini, `discover()`'ın `walk()` içinde dizini
      // gezerken çağırdığı yolla (`readdir`) BAĞIMSIZ doğrula.
      await expect(readdir(lockedDir)).rejects.toMatchObject({ code: 'EACCES' });

      const result = await discover(root);
      const paths = result.files.map((f) => f.path);
      expect(paths).toContain('package.json');
      expect(paths).toContain('kept/ok.ts');
      expect(paths).not.toContain('locked/inside.ts');
      expect(result.skipped).toContainEqual(expect.objectContaining({ path: 'locked' }));
    } finally {
      await chmod(lockedDir, 0o700);
    }
  });
});
