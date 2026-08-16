import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { scanProject } from '../src/scan.js';
import { saveScan } from '../src/scanstore.js';
import { remediationPlan, sectionOf, applyTailoredInvariant } from '../src/remediation.js';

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
    expect(step.knowledgeLimits).toMatch(/\S/);
    expect(step.target.file).toBe('src/a.ts');
  });

  it('marks a step tailored when the project’s cookie idiom is known', async () => {
    const root = await project({ ...BASE, 'src/auth.ts': "res.cookie('session', t, { maxAge: 1 });" });
    const report = await scanProject({ root });
    await saveScan(root, report);
    const target = report.findings.find((f) => f.ruleId.startsWith('config/cookie'))!;

    const [step] = (await remediationPlan(root, report.scanId, [target.fingerprint])).steps;
    expect(step.change.tailored).toBe(true);
    // Bu test yalnızca kalıp TESPİTİNİ sınar: `idiom`un projenin gerçek çerez yazımını
    // (`res.cookie`) taşıdığını doğrular. `snippet`in kendisinin bu yazıma UYARLANDIĞINI
    // sınamaz — çünkü uyarlamıyor: `snippet` her zaman bilgi belgesinin `## Doğru
    // yapılandırma` bölümüdür, hangi proje olursa olsun bayt bayt aynıdır (bkz. spec §5.1,
    // Faz 1a tamamlanma kontrolü kriter 4). Aşağıdaki `toMatch(/\S/)` yalnızca snippet'in
    // boş olmadığını doğrular, projeye uyduğunu değil — snippet fitting bu sürümde YOK.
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

  // ── Fix round 1 — C1: secret/* bulguları koşulsuzca "uyarlandı" DEĞİLDİR ──
  it('does not present the generic secrets snippet as project-fitted when no framework is detected (Vault-shaped project)', async () => {
    // `BASE` içinde `package.json` "next"e bağımlı görünse de framework
    // yalnızca `next.config.*` gibi işaretçi dosyalarından okunur — burada
    // yok. `.env.example` de yok. Bu, Express + node-vault kullanan, hiçbir
    // proje kalıbı okunamayan bir depoyu taklit eder.
    const root = await project({ ...BASE, 'src/vault.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const report = await scanProject({ root });
    await saveScan(root, report);
    const target = report.findings.find((f) => f.ruleId === 'secret/hardcoded-api-key')!;

    const plan = await remediationPlan(root, report.scanId, [target.fingerprint]);
    expect(plan.steps[0]!.change.tailored).toBe(false);
    expect(plan.steps[0]!.change.idiom).toEqual([]);
    expect(plan.notes.join(' ')).toContain('secret/hardcoded-api-key');
    expect(plan.notes.join(' ')).toContain('geneldir');
  });

  it('the tailored invariant forces false whenever a step would claim tailoring with zero supporting facts', () => {
    // Kural tablosu (`isTailored`) ileride kayabilir; bu denetim doğrudan
    // kanıtlanır, bir kuralın bugün bu durumu üretip üretmediğine bağlı kalınmaz.
    expect(applyTailoredInvariant(true, [])).toBe(false);
    expect(applyTailoredInvariant(true, ['framework: next'])).toBe(true);
    expect(applyTailoredInvariant(false, [])).toBe(false);
    expect(applyTailoredInvariant(false, ['framework: next'])).toBe(false);
  });

  // ── Fix round 1 — I1: sectionOf is anchored to the line start and skips fences ──
  it('sectionOf ignores a heading-shaped line that only appears inside an earlier code fence', () => {
    const body = [
      '## Short answer',
      'a',
      '```md',
      '## Correct configuration',
      'THIS IS AN EXAMPLE, not the real section',
      '```',
      '## Correct configuration',
      'the real content is here',
      '## Limits',
      'limits text',
    ].join('\n');

    expect(sectionOf(body, '## Correct configuration')).toBe('the real content is here');
  });

  it('sectionOf does not truncate a section at a heading-shaped line inside its own code fence', () => {
    const body = [
      '## Correct configuration',
      '```ts',
      'const x = 1;',
      '## this line is inside a fence, it is not a heading',
      'const y = 2;',
      '```',
      'plain text after the fence',
      '## Limits',
      'limits text',
    ].join('\n');

    const section = sectionOf(body, '## Correct configuration');
    expect(section).toContain('const y = 2;');
    expect(section).toContain('plain text after the fence');
    expect(section).not.toContain('limits text');
  });

  // ── Fix round 1 — M2: yinelenen parmak izleri tekilleştirilir ──
  it('deduplicates a repeated fingerprint into a single step and a single note', async () => {
    const root = await project(BASE);
    const report = await scanProject({ root });
    await saveScan(root, report);
    const target = report.findings.find((f) => f.ruleId === 'header/csp-missing')!;

    const plan = await remediationPlan(
      root,
      report.scanId,
      [target.fingerprint, target.fingerprint, target.fingerprint],
    );
    expect(plan.steps).toHaveLength(1);
    expect(plan.notes).toHaveLength(1);
  });
});
