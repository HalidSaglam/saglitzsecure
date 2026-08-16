import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { allRules, countBySeverity, type ScanReport } from '../src/core/index.js';
import { describe, expect, it, vi } from 'vitest';
import { runCli } from '../src/cli.js';

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sgs-cli-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  return root;
}

function capture() {
  const out: string[] = [];
  return { out, write: (line: string) => { out.push(line); } };
}

const CLEAN = {
  'package.json': '{"dependencies":{"next":"^16.0.0"}}',
  'package-lock.json': '{"lockfileVersion":3}',
  'next.config.js': `module.exports = { async headers() { return [{ source: '/(.*)', headers: [
    { key: 'Content-Security-Policy', value: "default-src 'self'; frame-ancestors 'none'" },
    { key: 'Strict-Transport-Security', value: 'max-age=63072000' },
    { key: 'X-Content-Type-Options', value: 'nosniff' },
  ]}]; } };`,
};

describe('runCli scan', () => {
  it('exits 1 when a critical finding is present', async () => {
    const root = await project({ ...CLEAN, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const sink = capture();
    expect(await runCli(['scan', root, '--fail-on', 'high'], sink.write)).toBe(1);
  });

  it('exits 0 on a project with nothing above the threshold', async () => {
    const root = await project(CLEAN);
    const sink = capture();
    expect(await runCli(['scan', root, '--fail-on', 'critical'], sink.write)).toBe(0);
  });

  it('emits valid JSON with --format json', async () => {
    const root = await project(CLEAN);
    const sink = capture();
    await runCli(['scan', root, '--format', 'json'], sink.write);
    expect(() => JSON.parse(sink.out.join('\n'))).not.toThrow();
  });

  it('emits a SARIF document with --format sarif', async () => {
    const root = await project(CLEAN);
    const sink = capture();
    await runCli(['scan', root, '--format', 'sarif'], sink.write);
    expect(JSON.parse(sink.out.join('\n')).version).toBe('2.1.0');
  });

  it('does not fail on a tentative finding unless asked', async () => {
    const root = await project({ 'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'package-lock.json': '{"lockfileVersion":3}' });
    const sink = capture();
    expect(await runCli(['scan', root, '--fail-on', 'high'], sink.write)).toBe(0);
    expect(await runCli(['scan', root, '--fail-on', 'high', '--fail-on-tentative'], sink.write)).toBe(1);
  });

  it('exits 2 — not 0 — when the target directory does not exist', async () => {
    const sink = capture();
    expect(await runCli(['scan', '/definitely/not/a/real/path'], sink.write)).toBe(2);
    expect(sink.out.join('\n')).toContain('Error');
  });

  it('exits 2 on an unknown command rather than doing nothing quietly', async () => {
    const sink = capture();
    expect(await runCli(['frobnicate'], sink.write)).toBe(2);
  });

  it('exits 0 via --exclude when the only finding lives in an excluded file', async () => {
    const root = await project({
      ...CLEAN,
      'tests/fixture.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';",
    });
    const sink = capture();
    expect(await runCli(
      ['scan', root, '--fail-on', 'high', '--exclude', 'tests/**', '--no-cache'], sink.write,
    )).toBe(0);
    expect(sink.out.join('\n')).toContain('Files excluded by user configuration');
  });

  // ── a scan that examined nothing is not a pass, same class of defect as a
  // crashed rule (which already exits 2 below) ──
  it('exits 2 when the only files in scope were excluded by the user\'s own patterns', async () => {
    const root = await project({ 'tests/fixture.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const sink = capture();
    const code = await runCli(
      ['scan', root, '--fail-on', 'info', '--exclude', '**', '--no-cache'], sink.write,
    );
    expect(code).toBe(2);
    expect(sink.out.join('\n')).toMatch(/your exclusion patterns emptied the scan/);
  });

  it('exits 2 for a project containing only unsupported-language files', async () => {
    const root = await project({ 'settings.py': "SECRET_KEY = 'x'\n" });
    const sink = capture();
    const code = await runCli(['scan', root, '--fail-on', 'info', '--no-cache'], sink.write);
    expect(code).toBe(2);
    expect(sink.out.join('\n')).toMatch(/no files of a supported kind were found/);
  });

  it('still exits 0 for a normal clean project with files in scope', async () => {
    const root = await project(CLEAN);
    const sink = capture();
    expect(await runCli(['scan', root, '--fail-on', 'critical', '--no-cache'], sink.write)).toBe(0);
  });

  it('still exits 1 for a vulnerable project with files in scope', async () => {
    const root = await project({ ...CLEAN, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const sink = capture();
    expect(await runCli(['scan', root, '--fail-on', 'high', '--no-cache'], sink.write)).toBe(1);
  });

  // ── fix round 2, C3: a crashed rule is a tool error (exit 2), not a clean scan ──
  it('exits 2 when a rule threw, even with zero findings and a low --fail-on', async () => {
    vi.resetModules();
    const brokenReport: ScanReport = {
      scanId: 'scan_0000000000000000',
      tool: { name: 'saglitzsecure', version: '0.1.0' },
      startedAt: new Date().toISOString(),
      root: '/tmp/does-not-matter',
      project: { root: '/tmp/does-not-matter', kinds: ['web'], framework: [] },
      findings: [],
      counts: countBySeverity([]),
      coverage: {
        scannedFileCount: 3,
        skipped: [],
        rulesNotRun: [{ ruleId: 'headers/csp-missing', reason: 'threw', message: 'boom' }],
        ranRuleIds: [],
        notes: [],
        excluded: { count: 0, patterns: [] },
      },
    };
    vi.doMock('../src/scan.js', () => ({
      VERSION: '0.1.0',
      scanProject: async () => brokenReport,
    }));
    const { runCli: runCliWithBrokenScan } = await import('../src/cli.js');
    const sink = capture();
    const code = await runCliWithBrokenScan(
      ['scan', '/tmp/does-not-matter', '--fail-on', 'info', '--no-cache'], sink.write);
    expect(code).toBe(2);
    expect(sink.out.join('\n')).toContain('headers/csp-missing');
    vi.doUnmock('../src/scan.js');
    vi.resetModules();
  });

  it('exits per the normal threshold when the only diagnostic is missing-capability', async () => {
    vi.resetModules();
    const scopedReport: ScanReport = {
      scanId: 'scan_0000000000000001',
      tool: { name: 'saglitzsecure', version: '0.1.0' },
      startedAt: new Date().toISOString(),
      root: '/tmp/does-not-matter',
      project: { root: '/tmp/does-not-matter', kinds: ['web'], framework: [] },
      findings: [],
      counts: countBySeverity([]),
      coverage: {
        scannedFileCount: 3,
        skipped: [],
        rulesNotRun: [{ ruleId: 'headers/csp-missing', reason: 'missing-capability', message: 'no ir' }],
        ranRuleIds: [],
        notes: [],
        excluded: { count: 0, patterns: [] },
      },
    };
    vi.doMock('../src/scan.js', () => ({
      VERSION: '0.1.0',
      scanProject: async () => scopedReport,
    }));
    const { runCli: runCliWithScopedScan } = await import('../src/cli.js');
    const sink = capture();
    const code = await runCliWithScopedScan(
      ['scan', '/tmp/does-not-matter', '--fail-on', 'high', '--no-cache'], sink.write);
    expect(code).toBe(0);
    vi.doUnmock('../src/scan.js');
    vi.resetModules();
  });
});

describe('runCli explain', () => {
  it('prints the knowledge section a rule is bound to', async () => {
    const sink = capture();
    expect(await runCli(['explain', 'secret/hardcoded-api-key'], sink.write)).toBe(0);
    const text = sink.out.join('\n');
    expect(text).toContain('CWE-798');
    expect(text).toContain('## Short answer');
  });

  it('exits 2 for an unknown rule id', async () => {
    const sink = capture();
    expect(await runCli(['explain', 'nope/nope'], sink.write)).toBe(2);
  });

  // ── Fix round 1: the snippet selector's markers are not product text ──
  // The idiom markers are invisible in RENDERED markdown, which is how these documents are
  // read on GitHub. A terminal renders nothing: without stripping, `explain` prints
  // `<!-- idiom: cookieApi=res.cookie -->` at a human. This rule is asserted on the one rule
  // bound to the one marked document, and on every rule, so it cannot rot as markers move.
  it('never prints an idiom marker to the terminal', async () => {
    const sink = capture();
    expect(await runCli(['explain', 'config/cookie-missing-secure-httponly-samesite'], sink.write))
      .toBe(0);
    const text = sink.out.join('\n');
    // The document really is the marked one, and its content really did arrive…
    expect(text).toContain('doctrine/session-and-cookies');
    expect(text).toContain('Express / Node — setting the cookie directly:');
    // …with no trace of the selector's declarations.
    expect(text).not.toContain('<!-- idiom');
  });

  it('never prints an idiom marker for any rule', async () => {
    for (const rule of allRules) {
      const sink = capture();
      expect(await runCli(['explain', rule.id], sink.write)).toBe(0);
      expect(sink.out.join('\n'), rule.id).not.toContain('<!-- idiom');
    }
  });
});

describe('runCli knowledge', () => {
  it('lists every section with its age', async () => {
    const sink = capture();
    expect(await runCli(['knowledge', '--freshness'], sink.write)).toBe(0);
    expect(sink.out.join('\n')).toContain('doctrine/secrets-management');
  });
});
