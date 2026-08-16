import { chmod, mkdtemp, mkdir, readFile, stat, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { countBySeverity } from '@saglitz/security-core';
import { scanProject, VERSION } from '../src/scan.js';
import { loadScan, saveScan } from '../src/scanstore.js';
import { verifyFixes } from '../src/verify.js';

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sgs-verify-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  return root;
}

const BASE = {
  'package.json': '{"dependencies":{"next":"^16.0.0"}}',
  'package-lock.json': '{"lockfileVersion":3}',
};

async function baseline(root: string): Promise<string> {
  const report = await scanProject({ root });
  await saveScan(root, report);
  return report.scanId;
}

describe('verifyFixes', () => {
  it('reports a fixed finding as closed', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    await writeFile(join(root, 'src/a.ts'), 'const k = process.env.STRIPE_KEY;', 'utf8');

    const result = await verifyFixes(root, id);
    expect(result.closed.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(true);
    expect(result.stillOpen.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(false);
  });

  it('reports an unfixed finding as still open', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);

    const result = await verifyFixes(root, id);
    expect(result.stillOpen.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(true);
    expect(result.closed).toHaveLength(0);
  });

  // ── the real value of this tool ──
  it('reports a finding the fix itself introduced', async () => {
    const root = await project({
      ...BASE,
      'src/auth.ts': "res.cookie('session', t, { httpOnly: true, secure: true, sameSite: 'lax' });",
    });
    const id = await baseline(root);
    // sameSite is loosened "so it works in a third-party context" and secure is dropped.
    await writeFile(
      join(root, 'src/auth.ts'),
      "res.cookie('session', t, { httpOnly: true, sameSite: 'none' });",
      'utf8',
    );

    const result = await verifyFixes(root, id);
    expect(result.introduced.some((f) => f.ruleId === 'config/cookie-missing-secure-httponly-samesite'))
      .toBe(true);
  });

  it('does not report a finding as closed when only its line moved', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    await writeFile(
      join(root, 'src/a.ts'),
      `// a new comment\n// and one more\nconst k = 'sk_live_51HABCDEFGHIJKLMN';`,
      'utf8',
    );

    const result = await verifyFixes(root, id);
    expect(result.closed).toHaveLength(0);
    expect(result.stillOpen.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(true);
  });

  it('always states its limitations', async () => {
    const root = await project(BASE);
    const id = await baseline(root);
    const result = await verifyFixes(root, id);
    expect(result.limitations.join(' ')).toContain('a file that was renamed');
  });

  it('rejects a baseline id that does not exist', async () => {
    const root = await project(BASE);
    await expect(verifyFixes(root, 'scan_0000000000000000')).rejects.toThrow();
  });

  // ── review-found bug: `.gitignore` can make a finding look "closed" while its
  // evidence is still on disk — see the `notScanned` logic in verify.ts. ──
  it('does not report a finding as closed-and-proven when its file becomes gitignored', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    await writeFile(join(root, '.gitignore'), 'src/a.ts\n', 'utf8');

    const result = await verifyFixes(root, id);
    const finding = result.closed.find((f) => f.ruleId === 'secret/hardcoded-api-key');
    expect(finding).toBeDefined();
    expect(finding?.notProvenFixed).toBe(true);
    expect(result.limitations.join(' ')).toContain('src/a.ts');
    expect(result.limitations.join(' ')).toContain('NOT PROVEN');
  });

  // discovery.ts deliberately does NOT descend into gitignored directories (fix round 1:
  // walking a large gitignored tree — `target/`, `.venv`, `.terraform` — in full on every
  // scan is a real cost). So this signal has to come not from `discovery.skipped` but from
  // `verify.ts`'s scanned-file set plus targeted `stat`; and it has to work for the
  // directory case as much as for the single-file case.
  it('does not report a finding as closed-and-proven when its file sits inside a newly gitignored directory', async () => {
    const root = await project({ ...BASE, 'secrets/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    await writeFile(join(root, '.gitignore'), 'secrets/\n', 'utf8');

    const result = await verifyFixes(root, id);
    const finding = result.closed.find((f) => f.ruleId === 'secret/hardcoded-api-key');
    expect(finding).toBeDefined();
    expect(finding?.notProvenFixed).toBe(true);
    expect(result.limitations.join(' ')).toContain('secrets/a.ts');
    expect(result.limitations.join(' ')).toContain('NOT PROVEN');
  });

  // A side effect of fix round 1: the scanned-file set comparison is not specific to
  // `.gitignore`, it catches EVERYTHING absent from `discovery.files` — a file excluded via
  // `.saglitzsecureignore` goes through the same path. That closes, with no extra code, the
  // gap noted last round as "deliberately out of scope"; it is pinned here.
  it('also flags a closed finding whose file is excluded via .saglitzsecureignore', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    await writeFile(join(root, '.saglitzsecureignore'), 'src/a.ts\n', 'utf8');

    const result = await verifyFixes(root, id);
    const finding = result.closed.find((f) => f.ruleId === 'secret/hardcoded-api-key');
    expect(finding).toBeDefined();
    expect(finding?.notProvenFixed).toBe(true);
    expect(result.limitations.join(' ')).toContain('src/a.ts');
  });

  // `existsOnDisk` counts only `ENOENT` as "deleted". Any other `stat` error (a permission
  // block on the parent directory, say) does NOT tell us whether the file exists; silently
  // treating that as "deleted" and leaving `closed` untouched is another form of the false
  // "closed" signal this fix exists to prevent. When unsure, err towards `notProvenFixed`.
  //
  // fix round 2: the skip is decided by the ENVIRONMENT, not by the RESULT
  // (`notProvenFixed`). Deciding "is this testable" from the result would make the very
  // behaviour under test the judge of the test — carrying the exact bug this finding is
  // about (unknown = nothing wrong) inside the test. Besides `uid 0`, the fixture is
  // verified independently: if `chmod 0o000` does not actually produce `EACCES` the test
  // does not skip silently, it fails loudly — because a fixture that no longer verifies
  // anything is a defect in itself.
  it('treats a stat error other than ENOENT as "cannot prove deleted", not as deleted', async () => {
    const root = await project({ ...BASE, 'locked/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    const lockedDir = join(root, 'locked');
    const lockedFile = join(lockedDir, 'a.ts');
    await chmod(lockedDir, 0o000);
    try {
      if (process.getuid?.() === 0) {
        // root bypasses permission bits; `chmod 0o000` is no obstacle in that process.
        // This environment-driven case is flagged explicitly, apart from the result.
        console.warn('running as uid 0 (root); skipped the EACCES check.');
        return;
      }

      // Verify INDEPENDENTLY of `verifyFixes` that the fixture really produces EACCES.
      await expect(stat(lockedFile)).rejects.toMatchObject({ code: 'EACCES' });

      const result = await verifyFixes(root, id);
      const finding = result.closed.find((f) => f.ruleId === 'secret/hardcoded-api-key');
      expect(finding).toBeDefined();
      expect(finding?.notProvenFixed).toBe(true);
      expect(result.limitations.join(' ')).toContain('locked/a.ts');
    } finally {
      await chmod(lockedDir, 0o700);
    }
  });

  it('reports a genuinely deleted file as closed without the not-scanned limitation', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    await rm(join(root, 'src/a.ts'));

    const result = await verifyFixes(root, id);
    const finding = result.closed.find((f) => f.ruleId === 'secret/hardcoded-api-key');
    expect(finding).toBeDefined();
    expect(finding?.notProvenFixed).toBeUndefined();
    expect(result.limitations.join(' ')).not.toContain('NOT PROVEN');
  });

  it('does not add the not-scanned limitation when every file is still scanned normally', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    await writeFile(join(root, 'src/a.ts'), 'const k = process.env.STRIPE_KEY;', 'utf8');

    const result = await verifyFixes(root, id);
    expect(result.closed.every((f) => f.notProvenFixed === undefined)).toBe(true);
    expect(result.limitations.join(' ')).not.toContain('NOT PROVEN');
  });

  it('does not modify any source file', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    const before = await import('node:fs/promises').then((fs) => fs.readFile(join(root, 'src/a.ts'), 'utf8'));

    await verifyFixes(root, id);

    const after = await import('node:fs/promises').then((fs) => fs.readFile(join(root, 'src/a.ts'), 'utf8'));
    expect(after).toBe(before);
  });

  // ── review-found bug (H1): `verifyFixes` ignored the baseline scan's
  // `exclude`/`target` options and called `scanProjectInternal({ root })` (the full
  // default). If the baseline was taken with `exclude:['tests/**']`, the finding in the
  // excluded file comes back as "introduced" in the verification scan — even though
  // NOTHING changed, it was merely looked at this round. ──
  it('does not report an excluded baseline file as introduced when the baseline exclude is reproduced', async () => {
    const root = await project({
      ...BASE,
      'tests/fixture.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';",
    });
    const report = await scanProject({ root, exclude: ['tests/**'] });
    await saveScan(root, report);
    expect(report.findings.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(false);

    const result = await verifyFixes(root, report.scanId);
    expect(result.introduced.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(false);
  });

  // The `target` form of the same bug: if the baseline was taken with `target: 'web'`
  // the apple rules never ran; if the verification scan reverts that to the default
  // (`auto`), an Apple finding looks "introduced".
  it('does not report an out-of-target baseline finding as introduced when the baseline target is reproduced', async () => {
    const root = await project({
      ...BASE,
      'App/Info.plist': [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<plist version="1.0"><dict>',
        '\t<key>NSAppTransportSecurity</key><dict><key>NSAllowsArbitraryLoads</key><true/></dict>',
        '</dict></plist>',
      ].join('\n'),
    });
    const report = await scanProject({ root, target: 'web' });
    await saveScan(root, report);
    expect(report.findings.some((f) => f.ruleId === 'apple/ats-arbitrary-loads')).toBe(false);

    const result = await verifyFixes(root, report.scanId);
    expect(result.introduced.some((f) => f.ruleId === 'apple/ats-arbitrary-loads')).toBe(false);
  });

  // A scan written BEFORE this fix (no `scanOptions` field) is not turned into an error —
  // but that it is being compared against the defaults is not passed over SILENTLY.
  it('adds a limitations entry naming the mismatch when a pre-fix baseline has no scanOptions to reproduce', async () => {
    const root = await project(BASE);
    const report = await scanProject({ root });
    await saveScan(root, report);

    const path = join(root, '.saglitzsecure', 'scans', `${report.scanId}.json`);
    const raw = JSON.parse(await readFile(path, 'utf8')) as Record<string, unknown>;
    delete raw['scanOptions'];
    await writeFile(path, JSON.stringify(raw, null, 2), 'utf8');

    const result = await verifyFixes(root, report.scanId);
    expect(result.limitations.join(' ')).toContain('target');
    expect(result.limitations.join(' ')).toContain('exclude');
  });

  // ── review-found bug (M1): if a rule THROWS during the verification scan, the baseline
  // finding belonging to it never appears in the `after` map (the rule never ran) and falls
  // silently into "closed" — with NO `notProvenFixed` flag and `limitations` saying
  // nothing. On the same report the CLI exits 2 because of `hasRuleFailure` while
  // `verify_fixes` keeps saying "fixed". `VerifyResult.coverage` was missing too, so the
  // caller could not see it for themselves either. ──
  it('does not report a closed finding as proven fixed when its rule crashed during verification, and forwards coverage', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    const baselineReport = await loadScan(root, id);
    expect(baselineReport.findings.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(true);

    vi.resetModules();
    vi.doMock('../src/scan.js', () => ({
      VERSION: '0.2.0',
      scanProjectInternal: async () => ({
        report: {
          scanId: 'scan_1111111111111111',
          tool: { name: 'saglitzsecure', version: '0.2.0' },
          startedAt: new Date().toISOString(),
          root,
          project: baselineReport.project,
          // It produced no finding because the rule threw — not because the
          // finding was fixed.
          findings: [],
          counts: countBySeverity([]),
          coverage: {
            scannedFileCount: 1,
            skipped: [],
            rulesNotRun: [
              { ruleId: 'secret/hardcoded-api-key', reason: 'threw', message: 'boom' },
            ],
            ranRuleIds: [],
            notes: [],
            excluded: { count: 0, patterns: [] },
          },
        },
        scannedFiles: ['src/a.ts'],
      }),
    }));

    const { verifyFixes: verifyFixesWithCrash } = await import('../src/verify.js');
    const result = await verifyFixesWithCrash(root, id);

    const finding = result.closed.find((f) => f.ruleId === 'secret/hardcoded-api-key');
    expect(finding).toBeDefined();
    expect(finding?.notProvenFixed).toBe(true);
    expect(result.coverage.rulesNotRun.some((d) => d.reason === 'threw')).toBe(true);

    // Naming the rule is not enough: the entry has to say WHAT the reader should
    // conclude from it. Pinned as four separate claims, so gutting the wording
    // while keeping the rule id — which every earlier version of this assertion
    // survived — turns this red.
    const crashLimitation = result.limitations.find((l) => l.includes('secret/hardcoded-api-key'));
    expect(crashLimitation, 'a limitation naming the crashed rule').toBeDefined();
    // (a) the close is not proven, (b) because the rule never ran, (c) and here
    // is where to verify that for yourself.
    expect(crashLimitation).toContain('NOT PROVEN');
    expect(crashLimitation).toMatch(/never ran|could not RUN|did not run/i);
    expect(crashLimitation).toContain('coverage.rulesNotRun');

    vi.doUnmock('../src/scan.js');
    vi.resetModules();
  });

  it('forwards the verification scan\'s coverage statement on the happy path too', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    await writeFile(join(root, 'src/a.ts'), 'const k = process.env.STRIPE_KEY;', 'utf8');

    const result = await verifyFixes(root, id);
    expect(result.coverage.scannedFileCount).toBeGreaterThan(0);
    expect(result.coverage.ranRuleIds.length).toBeGreaterThan(0);
  });

  // ── fix round 1, H1 leftover 1: `scanOptions.exclude` carries only the call's OWN
  // `--exclude`; `.saglitzsecureignore` is re-read from disk on every scan (deliberately —
  // the file can change). If that file is EMPTIED between two scans, a previously excluded
  // finding comes back as "introduced" with no source file changing — H1 itself, arriving
  // through the one exclusion source `scanOptions` does NOT COVER. It does not happen
  // silently: a limitations entry names it. ──
  it('adds a limitations entry when .saglitzsecureignore is widened between baseline and verification, even though the phantom introduced remains', async () => {
    const root = await project({
      ...BASE,
      'secrets/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';",
    });
    await writeFile(join(root, '.saglitzsecureignore'), 'secrets/\n', 'utf8');
    const report = await scanProject({ root });
    await saveScan(root, report);
    expect(report.findings.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(false);

    // The source file was NOT touched at all — only the exclusion file was emptied.
    await writeFile(join(root, '.saglitzsecureignore'), '', 'utf8');

    const result = await verifyFixes(root, report.scanId);
    expect(result.introduced.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(true);

    // Listing the pattern is not enough — the whole point of the entry is to stop
    // the reader believing the phantom `introduced` above is a hole their fix
    // opened. Pinned as three claims: the patterns are no longer excluded, the
    // likely cause is named, and `introduced` is explicitly qualified.
    const widening = result.limitations.find((l) => l.includes('secrets/'));
    expect(widening, 'a limitation naming the no-longer-excluded pattern').toBeDefined();
    expect(widening).toMatch(/no longer excluded/i);
    expect(widening).toContain('.saglitzsecureignore');
    expect(widening).toMatch(/introduced/);
    expect(widening).toMatch(/WIDENING|widen/i);
  });

  // ── Nothing covered the version-mismatch limitation: deleting the whole block
  // left all 434 tests green. It is the only signal a caller gets that the two
  // sides of the comparison may not be like for like. ──
  it('says so when the baseline was taken by a different tool version, naming both versions', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const report = await scanProject({ root });
    await saveScan(root, report);

    // Rewrite only `tool.version` on disk — the fingerprints stay, so `loadScan`
    // admits it and the comparison really runs.
    const path = join(root, '.saglitzsecure', 'scans', `${report.scanId}.json`);
    const raw = JSON.parse(await readFile(path, 'utf8')) as { tool: { version: string } };
    raw.tool.version = '0.1.0';
    await writeFile(path, JSON.stringify(raw, null, 2), 'utf8');

    const result = await verifyFixes(root, report.scanId);

    const mismatch = result.limitations.find((l) => l.includes('0.1.0'));
    expect(mismatch, 'a limitation naming the baseline tool version').toBeDefined();
    // Both versions, so the reader can tell which direction the drift went...
    expect(mismatch).toContain('0.1.0');
    expect(mismatch).toContain(VERSION);
    // ...and what could actually differ between them.
    expect(mismatch).toMatch(/rule set/i);
    expect(mismatch).toMatch(/fingerprint/i);
  });

  it('does not claim a version mismatch when both scans came from the same version', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);

    const result = await verifyFixes(root, id);
    expect(result.limitations.join(' ')).not.toMatch(/rule set/i);
  });

  it('does not add the widened-exclusion limitations entry when nothing changed', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    await writeFile(join(root, 'src/a.ts'), 'const k = process.env.STRIPE_KEY;', 'utf8');

    const result = await verifyFixes(root, id);
    expect(result.limitations.join(' ')).not.toContain('no longer excluded');
  });

  // ── fix round 1, H1 leftover 2: `maxFileBytes` is the third field of `ScanOptions` and
  // `scanOptions` did not carry it — a baseline taken with a size limit gets rescanned at
  // verification with the default (unbounded) size, and a finding in a file that was never
  // read because of the limit (and therefore never evaluated) comes back as
  // "introduced". ──
  it('does not report a finding as introduced when the baseline maxFileBytes is reproduced', async () => {
    const root = await project({
      ...BASE,
      'src/big.ts': `const padding = '${'x'.repeat(200)}';\nconst k = 'sk_live_51HABCDEFGHIJKLMN';`,
    });
    const report = await scanProject({ root, maxFileBytes: 50 });
    await saveScan(root, report);
    expect(report.coverage.skipped.map((s) => s.path)).toContain('src/big.ts');
    expect(report.findings.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(false);

    const result = await verifyFixes(root, report.scanId);
    expect(result.introduced.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(false);
  });
});
