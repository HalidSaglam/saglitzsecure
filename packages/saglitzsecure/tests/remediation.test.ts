import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { scanProject } from '../src/scan.js';
import { saveScan } from '../src/scanstore.js';
import { remediationPlan } from '../src/remediation.js';

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sgs-rem-'));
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

describe('remediationPlan', () => {
  it('grounds every step in the finding’s knowledge section, with its date', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const report = await scanProject({ root });
    await saveScan(root, report);
    const target = report.findings.find((f) => f.ruleId === 'secret/hardcoded-api-key')!;

    const plan = await remediationPlan(root, report.scanId, [target.fingerprint]);
    expect(plan.steps).toHaveLength(1);
    const [step] = plan.steps;
    expect(step.rationale.knowledgeId).toBe('doctrine/secrets-management');
    expect(step.rationale.updated).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(step.rationale.sources.length).toBeGreaterThan(0);
    expect(step.breakingRisk).toMatch(/\S/);
    expect(step.target.file).toBe('src/a.ts');
  });

  it('marks a step tailored when the project’s cookie idiom is known', async () => {
    const root = await project({ ...BASE, 'src/auth.ts': "res.cookie('session', t, { maxAge: 1 });" });
    const report = await scanProject({ root });
    await saveScan(root, report);
    const target = report.findings.find((f) => f.ruleId.startsWith('config/cookie'))!;

    const [step] = (await remediationPlan(root, report.scanId, [target.fingerprint])).steps;
    expect(step.change.tailored).toBe(true);
    // Kalıbın TESPİT edildiği `idiom`dan doğrulanır. `snippet`in içeriğine dair
    // bir iddia, bilgi belgesinin kelimelerine kırılgan biçimde bağlanırdı.
    expect(step.change.idiom.join(' ')).toContain('res.cookie');
    expect(step.change.snippet).toMatch(/\S/);
  });

  it('marks a header step tailored when it knows where headers are configured', async () => {
    const root = await project({ ...BASE, 'next.config.js': 'module.exports = {};' });
    const report = await scanProject({ root });
    await saveScan(root, report);
    const target = report.findings.find((f) => f.ruleId === 'header/csp-missing')!;

    const [step] = (await remediationPlan(root, report.scanId, [target.fingerprint])).steps;
    expect(step.change.tailored).toBe(true);
    expect(step.change.idiom.join(' ')).toContain('next.config.js');
  });

  // ── uydurma yasağı: kalıp okunamadığında bunu SÖYLEMEK zorunda ──
  it('says a step is generic when it cannot read the project’s idiom', async () => {
    // `next.config.js` YOK: header'ların nerede yapılandırıldığı bilinmiyor.
    const root = await project(BASE);
    const report = await scanProject({ root });
    await saveScan(root, report);
    const target = report.findings.find((f) => f.ruleId === 'header/csp-missing')!;

    const plan = await remediationPlan(root, report.scanId, [target.fingerprint]);
    expect(plan.steps[0]!.change.tailored).toBe(false);
    expect(plan.notes.join(' ')).toContain('geneldir');
  });

  it('orders a gitignore fix before rotating the key it would otherwise re-leak', async () => {
    const root = await project({
      ...BASE,
      '.env': 'STRIPE_SECRET_KEY=sk_live_51HABCDEFGHIJKLMN\n',
    });
    const report = await scanProject({ root });
    await saveScan(root, report);
    const ids = report.findings
      .filter((f) => f.ruleId.startsWith('secret/'))
      .map((f) => f.fingerprint);

    const plan = await remediationPlan(root, report.scanId, ids);
    const ignoreStep = plan.steps.find((s) => s.ruleId === 'secret/env-file-not-ignored');
    const keyStep = plan.steps.find((s) => s.ruleId === 'secret/hardcoded-api-key');
    expect(ignoreStep!.order).toBeLessThan(keyStep!.order);
  });

  it('rejects a fingerprint that is not in the scan', async () => {
    const root = await project(BASE);
    const report = await scanProject({ root });
    await saveScan(root, report);
    await expect(remediationPlan(root, report.scanId, ['deadbeefdeadbeef'])).rejects.toThrow(/deadbeef/);
  });

  it('does not modify any source file', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const report = await scanProject({ root });
    await saveScan(root, report);
    const { readFile } = await import('node:fs/promises');
    const before = await readFile(join(root, 'src/a.ts'), 'utf8');

    await remediationPlan(root, report.scanId, [report.findings[0]!.fingerprint]);

    expect(await readFile(join(root, 'src/a.ts'), 'utf8')).toBe(before);
  });
});
