import { mkdtemp, mkdir, readdir, readFile, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { STANDING_COVERAGE_NOTES, toMarkdown } from '../src/core/index.js';
import { paginate, pruneScans, saveScan, loadScan, loadLastScan } from '../src/scanstore.js';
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

    // A deliberate decision in task 11: an unreadable plist does NOT bring the
    // rule down, it becomes an `info`-severity finding. Otherwise a vulnerability
    // genuinely found in ANOTHER `Info.plist` in the same scan would be thrown
    // away with it.
    const unreadable = report.findings.filter((f) => f.severity === 'info');
    expect(unreadable.length).toBeGreaterThan(0);
    expect(unreadable[0]!.evidence[0].file).toBe('MyApp/Info.plist');
    expect(unreadable[0]!.remediationHint).toContain('cannot count as "clean"');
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
    expect(report.coverage.notes.join(' ')).toContain('Symbolic links are not followed');
  });

  // ── fix round 2, C2: a project in an unscanned language must not read as
  // "clean" — it must read as "nothing was read". ──
  it('reads zero files for a Django project and its markdown leads with that fact, not "No findings"', async () => {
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
    expect(md).toContain('No files were read');
    // The extension list in the coverage statement is derived from the real extension set too.
    expect(report.coverage.notes.join(' ')).toContain('.ts');
  });

  it('does not show the "nothing was read" warning for a project with .ts sources', async () => {
    const root = await project({ 'src/a.ts': 'export const a = 1;' });
    const report = await scanProject({ root });

    expect(report.coverage.scannedFileCount).toBeGreaterThan(0);
    expect(toMarkdown(report)).not.toContain('No files were read');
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
      await expect(loadScan(root, scanId)).rejects.toThrow('Invalid scan id');
    }
  });

  it('fails with an intelligible message when a scan id was never written', async () => {
    const root = await project({ 'package.json': '{}' });
    await expect(loadScan(root, 'scan_0000000000000000')).rejects.toThrow(
      /Scan not found: scan_0000000000000000.*retention limit/s,
    );
  });

  // ── review-found bug (C1): `Finding.fingerprint` became MANDATORY on this
  // branch, but no finding in a scan file written by 0.1.0 carries it.
  // `JSON.parse(...) as ScanReport` accepts such a report silently; letting it
  // REACH the comparison code collapses every finding onto ONE `undefined` key.
  // `loadScan` must reject it at load time. ──
  it('refuses a scan report shaped like a pre-0.2.0 baseline (findings with no fingerprint) instead of silently letting it through', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'package-lock.json': '{"lockfileVersion":3}',
      'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';",
    });
    const report = await scanProject({ root });
    await saveScan(root, report);
    expect(report.findings.length).toBeGreaterThan(0);

    // Build by hand the shape 0.1.0 would write: no `fingerprint` field, an old `tool.version`.
    const path = join(root, '.saglitzsecure', 'scans', `${report.scanId}.json`);
    const raw = JSON.parse(await readFile(path, 'utf8')) as {
      tool: { version: string };
      findings: Array<Record<string, unknown>>;
    };
    raw.tool.version = '0.1.0';
    raw.findings = raw.findings.map((f) => {
      const { fingerprint: _fingerprint, ...rest } = f;
      return rest;
    });
    await writeFile(path, JSON.stringify(raw, null, 2), 'utf8');

    await expect(loadScan(root, report.scanId)).rejects.toThrow(/fingerprint/);
    await expect(loadScan(root, report.scanId)).rejects.toThrow(/0\.1\.0/);
  });
});

describe('scan retention', () => {
  const scansDir = (root: string) => join(root, '.saglitzsecure', 'scans');
  const BASE_TIME = new Date('2024-01-01T00:00:00Z').getTime();

  /** Writes a minimal scan file directly (bypassing `saveScan`) with a given `startedAt`. */
  async function writeScanFile(
    dir: string,
    id: string,
    startedAt: string | undefined,
  ): Promise<void> {
    const body: Record<string, unknown> = { scanId: id, findings: [] };
    if (startedAt !== undefined) body.startedAt = startedAt;
    await writeFile(join(dir, `${id}.json`), JSON.stringify(body), 'utf8');
  }

  it('leaves a project under the limit untouched', async () => {
    const root = await project({ 'package.json': '{}' });
    for (let i = 0; i < 5; i += 1) {
      await saveScan(root, await scanProject({ root }));
    }
    expect(await readdir(scansDir(root))).toHaveLength(5);
  });

  it('prunes scans past the retention limit, keeping the newest by startedAt', async () => {
    const root = await project({ 'package.json': '{}' });
    const ids: string[] = [];
    for (let i = 0; i < 25; i += 1) {
      // `startedAt` is forced into strict, deterministic order — the real
      // data the algorithm is supposed to sort by — rather than trusting
      // wall-clock timing between iterations.
      const report = { ...(await scanProject({ root })), startedAt: new Date(BASE_TIME + i * 1000).toISOString() };
      await saveScan(root, report);
      ids.push(report.scanId);
    }

    const remaining = await readdir(scansDir(root));
    expect(remaining).toHaveLength(20);

    // The twenty most recently started survive; the five oldest are gone.
    const survivingIds = new Set(remaining.map((f) => f.replace(/\.json$/, '')));
    for (const id of ids.slice(-20)) expect(survivingIds.has(id)).toBe(true);
    for (const id of ids.slice(0, 5)) expect(survivingIds.has(id)).toBe(false);

    // A pruned id fails honestly, with an intelligible message — not silently,
    // and not with a raw ENOENT from the filesystem.
    await expect(loadScan(root, ids[0]!)).rejects.toThrow(/Scan not found/);
  });

  it('never prunes the scan last-scan.json points at, even when it is oldest by startedAt', async () => {
    const root = await project({ 'package.json': '{}' });
    const dir = scansDir(root);
    await mkdir(dir, { recursive: true });

    // An old baseline, pinned by last-scan.json, started long before anything else.
    const baselineId = 'scan_baaaaaaaaaaaaaaa';
    const baselineStartedAt = new Date(BASE_TIME - 1000 * 1000).toISOString();
    await writeScanFile(dir, baselineId, baselineStartedAt);
    await writeFile(
      join(root, '.saglitzsecure', 'last-scan.json'),
      JSON.stringify({ scanId: baselineId, startedAt: baselineStartedAt, findings: [] }),
      'utf8',
    );

    // Twenty-five newer scans, each strictly younger than the baseline by
    // `startedAt`. Written directly (not through `saveScan`) so
    // `last-scan.json` keeps pointing at the baseline.
    const newIds: string[] = [];
    for (let i = 0; i < 25; i += 1) {
      const id = `scan_c${String(i).padStart(15, '0')}`;
      newIds.push(id);
      await writeScanFile(dir, id, new Date(BASE_TIME + i * 1000).toISOString());
    }

    await pruneScans(root);

    const remaining = await readdir(dir);
    // Twenty newest of the twenty-five, plus the pinned baseline (oldest of all).
    expect(remaining).toHaveLength(21);
    const survivingIds = new Set(remaining.map((f) => f.replace(/\.json$/, '')));
    expect(survivingIds.has(baselineId)).toBe(true);
    for (const id of newIds.slice(-20)) expect(survivingIds.has(id)).toBe(true);
    for (const id of newIds.slice(0, 5)) expect(survivingIds.has(id)).toBe(false);

    // The pinned baseline is still loadable — a caller still holding this id does not fail.
    expect((await loadScan(root, baselineId)).scanId).toBe(baselineId);
  });

  it('sorts by startedAt, not mtime, when file modification times are out of logical order', async () => {
    const root = await project({ 'package.json': '{}' });
    const dir = scansDir(root);
    await mkdir(dir, { recursive: true });

    // 25 scans, id_0 the logically OLDEST (startedAt) through id_24 the
    // NEWEST — but mtimes are assigned in the OPPOSITE order, as an archive
    // extraction, cloud sync, or backup restore could produce (none of
    // those are exotic for a directory a user might back up).
    const ids: string[] = [];
    for (let i = 0; i < 25; i += 1) {
      const id = `scan_d${String(i).padStart(15, '0')}`;
      ids.push(id);
      await writeScanFile(dir, id, new Date(BASE_TIME + i * 1000).toISOString());
      const reversedMtime = new Date(BASE_TIME + (25 - i) * 1000);
      await utimes(join(dir, `${id}.json`), reversedMtime, reversedMtime);
    }

    await pruneScans(root);

    const remaining = new Set((await readdir(dir)).map((f) => f.replace(/\.json$/, '')));
    expect(remaining.size).toBe(20);
    // Correct (startedAt-based) survivors: the 20 with the LATEST startedAt.
    for (const id of ids.slice(-20)) expect(remaining.has(id)).toBe(true);
    for (const id of ids.slice(0, 5)) expect(remaining.has(id)).toBe(false);
  });

  it('sorts by startedAt, not readdir order, when every mtime is identical', async () => {
    const root = await project({ 'package.json': '{}' });
    const dir = scansDir(root);
    await mkdir(dir, { recursive: true });

    const sameMtime = new Date(BASE_TIME);
    const ids: string[] = [];
    for (let i = 0; i < 25; i += 1) {
      const id = `scan_e${String(i).padStart(15, '0')}`;
      ids.push(id);
      await writeScanFile(dir, id, new Date(BASE_TIME + i * 1000).toISOString());
      await utimes(join(dir, `${id}.json`), sameMtime, sameMtime);
    }

    await pruneScans(root);

    const remaining = new Set((await readdir(dir)).map((f) => f.replace(/\.json$/, '')));
    expect(remaining.size).toBe(20);
    for (const id of ids.slice(-20)) expect(remaining.has(id)).toBe(true);
    for (const id of ids.slice(0, 5)) expect(remaining.has(id)).toBe(false);
  });

  it('never prunes a scan whose startedAt is missing or unparseable', async () => {
    const root = await project({ 'package.json': '{}' });
    const dir = scansDir(root);
    await mkdir(dir, { recursive: true });

    // 22 normally-dated scans (enough, with the two below, to exceed the
    // limit and trigger pruning) plus one with NO `startedAt` field and one
    // with a malformed one. An unrankable file is never assumed "old" —
    // keeping it costs disk; guessing wrong and deleting it costs data.
    const datedIds: string[] = [];
    for (let i = 0; i < 22; i += 1) {
      const id = `scan_f${String(i).padStart(15, '0')}`;
      datedIds.push(id);
      await writeScanFile(dir, id, new Date(BASE_TIME + i * 1000).toISOString());
    }
    const missingId = 'scan_ffffffffffffff01';
    const malformedId = 'scan_ffffffffffffff02';
    await writeScanFile(dir, missingId, undefined);
    await writeScanFile(dir, malformedId, 'not-a-real-date');

    await pruneScans(root);

    const remaining = new Set((await readdir(dir)).map((f) => f.replace(/\.json$/, '')));
    // Both unrankable files survive regardless of position.
    expect(remaining.has(missingId)).toBe(true);
    expect(remaining.has(malformedId)).toBe(true);
    // Among the 22 dated files, only the 20 most recent survive.
    for (const id of datedIds.slice(-20)) expect(remaining.has(id)).toBe(true);
    for (const id of datedIds.slice(0, 2)) expect(remaining.has(id)).toBe(false);
    expect(remaining.size).toBe(22);
  });
});

describe('paginate', () => {
  const findings = Array.from({ length: 25 }, (_, i) => ({
    ruleId: `r/${i}`, title: `t${i}`, severity: 'low' as const, confidence: 'certain' as const,
    evidence: [{ file: 'a.ts', line: 1, excerpt: 'x' }] as [{ file: string; line: number; excerpt: string }],
    cwe: ['CWE-1'], asvs: ['V1.1.1'], knowledgeId: 'k', remediationHint: 'h', scope: 'shared' as const,
    // Distinct per finding, as the registry computes them: a page that silently
    // collapsed 25 findings onto one identity would still pass a length check.
    fingerprint: i.toString(16).padStart(16, '0'),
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
      expect(() => paginate(findings, undefined, limit)).toThrow('Page size must be at least 1');
    }
  });

  it('still behaves as before for valid limits', () => {
    expect(paginate(findings, undefined, 1).findings).toHaveLength(1);
    expect(paginate(findings, undefined, 25).findings).toHaveLength(25);
  });
});
