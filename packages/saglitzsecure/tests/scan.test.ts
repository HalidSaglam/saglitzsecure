import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { STANDING_COVERAGE_NOTES, toMarkdown } from '@saglitz/security-core';
import { paginate, saveScan, loadScan, loadLastScan } from '../src/scanstore.js';
import { scanProject } from '../src/scan.js';

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sgs-proj-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  return root;
}

describe('scanProject', () => {
  it('finds a hardcoded key in a Next.js project and reports coverage', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'package-lock.json': '{"lockfileVersion":3}',
      'next.config.js': 'module.exports = {};',
      'src/pay.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';",
    });
    const report = await scanProject({ root });

    expect(report.findings.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(true);
    expect(report.project.kinds).toContain('web');
    expect(report.counts.critical).toBeGreaterThan(0);
    expect(report.coverage.scannedFileCount).toBeGreaterThan(0);
    expect(report.coverage.notes).toEqual(expect.arrayContaining([...STANDING_COVERAGE_NOTES]));
  });

  it('runs Apple rules on an iOS project', async () => {
    const root = await project({
      'MyApp/Info.plist': `<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
	<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>
</dict></plist>`,
      'MyApp/App.swift': 'import SwiftUI',
    });
    const report = await scanProject({ root });
    expect(report.findings.some((f) => f.ruleId === 'apple/ats-arbitrary-loads')).toBe(true);
  });

  it('restricts the rule set when a target is given', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'MyApp/Info.plist': '<plist><dict><key>A</key><string>b</string></dict></plist>',
    });
    const report = await scanProject({ root, target: 'apple' });
    expect(report.findings.every((f) => f.scope !== 'web')).toBe(true);
  });

  it('surfaces an unreadable plist as a finding rather than as silence', async () => {
    const root = await project({ 'MyApp/Info.plist': 'bplist00 binary' });
    const report = await scanProject({ root });

    // Task 11'de bilinçli bir karar: okunamayan plist kuralı DÜŞÜRMEZ, `info`
    // şiddetinde bir bulgu olur. Aksi hâlde aynı taramadaki BAŞKA bir
    // `Info.plist`te gerçekten bulunmuş bir açık da beraberinde çöpe giderdi.
    const unreadable = report.findings.filter((f) => f.severity === 'info');
    expect(unreadable.length).toBeGreaterThan(0);
    expect(unreadable[0]!.evidence[0].file).toBe('MyApp/Info.plist');
    expect(unreadable[0]!.remediationHint).toContain('temiz');
    expect(report.coverage.rulesNotRun).toEqual([]);
  });

  it('reports a file it declined to read in the coverage statement', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"react":"^19.0.0"}}',
      'package-lock.json': '{"lockfileVersion":3}',
      'huge.ts': `const padding = '${'x'.repeat(2000)}';`,
    });
    const report = await scanProject({ root, maxFileBytes: 100 });

    expect(report.coverage.skipped.map((s) => s.path)).toContain('huge.ts');
    expect(report.coverage.skipped[0]!.reason).toMatch(/\S/);
  });

  it('carries discovery limitations into the coverage notes', async () => {
    const root = await project({ 'package.json': '{}' });
    const report = await scanProject({ root });
    expect(report.coverage.notes.join(' ')).toContain('Sembolik bağlantılar');
  });

  // ── fix round 2, C2: a project in an unscanned language must not read as
  // "clean" — it must read as "nothing was read". ──
  it('reads zero files for a Django project and its markdown leads with that fact, not "Bulgu yok"', async () => {
    const root = await project({
      'settings.py': [
        "SECRET_KEY = 'django-insecure-abcdefghijklmnopqrstuvwxyz0123456789'",
        "AWS_ACCESS_KEY_ID = 'AKIAIOSFODNN7EXAMPLE'",
        'DEBUG = True',
        "ALLOWED_HOSTS = ['http://example.com']",
      ].join('\n'),
    });
    const report = await scanProject({ root });

    expect(report.coverage.scannedFileCount).toBe(0);
    expect(report.findings).toHaveLength(0);

    const md = toMarkdown(report);
    expect(md).toContain('Hiçbir dosya okunmadı');
    // Kapsama beyanındaki uzantı listesi de gerçek uzantı setinden türetilir.
    expect(report.coverage.notes.join(' ')).toContain('.ts');
  });

  it('does not show the "nothing was read" warning for a project with .ts sources', async () => {
    const root = await project({ 'src/a.ts': 'export const a = 1;' });
    const report = await scanProject({ root });

    expect(report.coverage.scannedFileCount).toBeGreaterThan(0);
    expect(toMarkdown(report)).not.toContain('Hiçbir dosya okunmadı');
  });

  it('threads exclude through to the coverage statement and keeps the excluded finding out of results', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'package-lock.json': '{"lockfileVersion":3}',
      'tests/fixture.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';",
    });
    const report = await scanProject({ root, exclude: ['tests/**'] });
    expect(report.findings.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(false);
    expect(report.coverage.excluded).toEqual({ count: 1, patterns: ['tests/**'] });
  });

  it('has an empty excluded statement when nothing is configured', async () => {
    const root = await project({ 'package.json': '{}' });
    const report = await scanProject({ root });
    expect(report.coverage.excluded).toEqual({ count: 0, patterns: [] });
  });

  it('produces a unique scan id per run', async () => {
    const root = await project({ 'package.json': '{}' });
    const a = await scanProject({ root });
    const b = await scanProject({ root });
    expect(a.scanId).not.toBe(b.scanId);
  });
});

describe('scanstore', () => {
  it('round-trips a report through disk', async () => {
    const root = await project({ 'package.json': '{}' });
    const report = await scanProject({ root });
    await saveScan(root, report);
    expect((await loadScan(root, report.scanId)).scanId).toBe(report.scanId);
    expect((await loadLastScan(root))?.scanId).toBe(report.scanId);
  });

  it('returns undefined when there is no previous scan', async () => {
    const root = await project({ 'package.json': '{}' });
    expect(await loadLastScan(root)).toBeUndefined();
  });

  it('rejects a scanId that is not the store\'s own format instead of resolving it as a path', async () => {
    const root = await project({ 'package.json': '{}' });
    for (const scanId of ['../../../../../../etc/passwd', 'scan_../../x', 'scan_ZZZ', '']) {
      await expect(loadScan(root, scanId)).rejects.toThrow('Geçersiz tarama kimliği');
    }
  });
});

describe('paginate', () => {
  const findings = Array.from({ length: 25 }, (_, i) => ({
    ruleId: `r/${i}`, title: `t${i}`, severity: 'low' as const, confidence: 'certain' as const,
    evidence: [{ file: 'a.ts', line: 1, excerpt: 'x' }] as [{ file: string; line: number; excerpt: string }],
    cwe: ['CWE-1'], asvs: ['V1.1.1'], knowledgeId: 'k', remediationHint: 'h', scope: 'shared' as const,
  }));

  it('returns the first page and a cursor', () => {
    const page = paginate(findings, undefined, 10);
    expect(page.findings).toHaveLength(10);
    expect(page.nextCursor).toBe('10');
  });

  it('returns no cursor on the final page', () => {
    const page = paginate(findings, '20', 10);
    expect(page.findings).toHaveLength(5);
    expect(page.nextCursor).toBeUndefined();
  });

  it('treats an invalid cursor as the beginning rather than throwing', () => {
    expect(paginate(findings, 'nonsense', 10).findings).toHaveLength(10);
  });

  it('rejects a non-positive or non-integer limit instead of returning a misleading page', () => {
    for (const limit of [0, -5, 1.5, NaN]) {
      expect(() => paginate(findings, undefined, limit)).toThrow('Sayfa boyutu en az 1 olmalıdır');
    }
  });

  it('still behaves as before for valid limits', () => {
    expect(paginate(findings, undefined, 1).findings).toHaveLength(1);
    expect(paginate(findings, undefined, 25).findings).toHaveLength(25);
  });
});
