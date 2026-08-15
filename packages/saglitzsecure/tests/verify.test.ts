import { mkdtemp, mkdir, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { scanProject } from '../src/scan.js';
import { saveScan } from '../src/scanstore.js';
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

  // ── bu aracın asıl değeri ──
  it('reports a finding the fix itself introduced', async () => {
    const root = await project({
      ...BASE,
      'src/auth.ts': "res.cookie('session', t, { httpOnly: true, secure: true, sameSite: 'lax' });",
    });
    const id = await baseline(root);
    // "Üçüncü taraf bağlamda çalışsın" diye sameSite gevşetilir ve secure düşer.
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
      `// yeni bir yorum\n// ve bir tane daha\nconst k = 'sk_live_51HABCDEFGHIJKLMN';`,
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
    expect(result.limitations.join(' ')).toContain('yeniden adlandır');
  });

  it('rejects a baseline id that does not exist', async () => {
    const root = await project(BASE);
    await expect(verifyFixes(root, 'scan_0000000000000000')).rejects.toThrow();
  });

  it('does not modify any source file', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    const before = await import('node:fs/promises').then((fs) => fs.readFile(join(root, 'src/a.ts'), 'utf8'));

    await verifyFixes(root, id);

    const after = await import('node:fs/promises').then((fs) => fs.readFile(join(root, 'src/a.ts'), 'utf8'));
    expect(after).toBe(before);
  });
});
