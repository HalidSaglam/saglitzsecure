import { chmod, mkdtemp, mkdir, readFile, stat, writeFile, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { countBySeverity } from '@saglitz/security-core';
import { scanProject } from '../src/scan.js';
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

  // ── review-bulan hata: .gitignore bir bulguyu "kapandı" gösterebilir
  // ama kanıt hâlâ diskte duruyor — bkz. verify.ts'teki `notScanned` mantığı. ──
  it('does not report a finding as closed-and-proven when its file becomes gitignored', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    await writeFile(join(root, '.gitignore'), 'src/a.ts\n', 'utf8');

    const result = await verifyFixes(root, id);
    const finding = result.closed.find((f) => f.ruleId === 'secret/hardcoded-api-key');
    expect(finding).toBeDefined();
    expect(finding?.notProvenFixed).toBe(true);
    expect(result.limitations.join(' ')).toContain('src/a.ts');
    expect(result.limitations.join(' ')).toContain('KANITLANMADI');
  });

  // discovery.ts kasıtlı olarak `.gitignore`'lu dizinlere İNMEZ (fix round 1: büyük bir
  // gitignore'lu ağacı — `target/`, `.venv`, `.terraform` — her taramada tam gezmek gerçek
  // bir maliyettir). Bu yüzden bu sinyal `discovery.skipped`'tan değil, `verify.ts`'in
  // taranan-dosya kümesi + hedefli `stat` mantığından gelmeli; dizin durumunda da çalışması
  // gerekir, tek dosya durumunda olduğu kadar.
  it('does not report a finding as closed-and-proven when its file sits inside a newly gitignored directory', async () => {
    const root = await project({ ...BASE, 'secrets/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    await writeFile(join(root, '.gitignore'), 'secrets/\n', 'utf8');

    const result = await verifyFixes(root, id);
    const finding = result.closed.find((f) => f.ruleId === 'secret/hardcoded-api-key');
    expect(finding).toBeDefined();
    expect(finding?.notProvenFixed).toBe(true);
    expect(result.limitations.join(' ')).toContain('secrets/a.ts');
    expect(result.limitations.join(' ')).toContain('KANITLANMADI');
  });

  // fix round 1'in yan etkisi: taranan-dosya kümesi karşılaştırması `.gitignore`'a özgü
  // değil, `discovery.files`'ta olmayan HER şeyi yakalar — `.saglitzsecureignore` ile
  // dışlanan bir dosya da aynı yoldan geçer. Bu, önceki turda "bilinçli kapsam dışı" diye
  // not edilen boşluğu ek kod olmadan kapatıyor; burada pinleniyor.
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

  // `existsOnDisk` yalnızca `ENOENT`'i "silinmiş" sayar. Başka bir `stat` hatası (ör. üst
  // dizine erişim engeli) dosyanın var olup olmadığını SÖYLEMEZ; bunu sessizce "silinmiş"
  // sayıp `closed`'ı olduğu gibi bırakmak, bu düzeltmenin önlemeye çalıştığı yanlış "kapandı"
  // sinyalinin bir başka biçimidir. Emin olunamadığında `notProvenFixed` tarafına yanılınmalı.
  //
  // fix round 2: atlama kararı SONUÇTAN (`notProvenFixed`) değil ORTAMDAN verilir. Sonuca
  // bakarak "test edilebilir mi" kararı vermek, test edilen davranışın kendisini testin
  // hakemi yapardı — tam da bu bulgunun ta kendisi olan hatayı (bilinmeyen = sorun yok)
  // testin içine taşırdı. `uid 0` dışında fikstür de bağımsızca doğrulanır: `chmod 0o000`
  // gerçekten `EACCES` üretmiyorsa test sessizce atlanmaz, yüksek sesle başarısız olur —
  // çünkü artık bir şey doğrulamayan bir fikstür kendi başına bir kusurdur.
  it('treats a stat error other than ENOENT as "cannot prove deleted", not as deleted', async () => {
    const root = await project({ ...BASE, 'locked/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    const lockedDir = join(root, 'locked');
    const lockedFile = join(lockedDir, 'a.ts');
    await chmod(lockedDir, 0o000);
    try {
      if (process.getuid?.() === 0) {
        // root izin bitlerini atlar; `chmod 0o000` bu süreçte hiçbir engel oluşturmaz.
        // Ortamdan kaynaklanan bu durum sonuçtan ayrı ve açıkça işaretlenir.
        console.warn('uid 0 (root) olarak çalışılıyor; EACCES doğrulaması atlandı.');
        return;
      }

      // Fikstürün gerçekten EACCES ürettiğini `verifyFixes`'ten BAĞIMSIZ doğrula.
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
    expect(result.limitations.join(' ')).not.toContain('KANITLANMADI');
  });

  it('does not add the not-scanned limitation when every file is still scanned normally', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    await writeFile(join(root, 'src/a.ts'), 'const k = process.env.STRIPE_KEY;', 'utf8');

    const result = await verifyFixes(root, id);
    expect(result.closed.every((f) => f.notProvenFixed === undefined)).toBe(true);
    expect(result.limitations.join(' ')).not.toContain('KANITLANMADI');
  });

  it('does not modify any source file', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    const before = await import('node:fs/promises').then((fs) => fs.readFile(join(root, 'src/a.ts'), 'utf8'));

    await verifyFixes(root, id);

    const after = await import('node:fs/promises').then((fs) => fs.readFile(join(root, 'src/a.ts'), 'utf8'));
    expect(after).toBe(before);
  });

  // ── review-bulan hata (H1): `verifyFixes` temel taramanın `exclude`/`target`
  // seçeneklerini yok sayıp `scanProjectInternal({ root })` (tam varsayılan)
  // çağırıyordu. Temel tarama `exclude:['tests/**']` ile alınmışsa, dışlanan
  // dosyadaki bulgu doğrulama taramasında "introduced" olarak geri döner —
  // oysa hiçbir şey DEĞİŞMEDİ, yalnızca bu turda bakıldı. ──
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

  // Aynı hatanın `target` biçimi: temel tarama `target: 'web'` ile alınmışsa
  // apple kuralları hiç çalışmamıştır; doğrulama taraması bunu varsayılana
  // (`auto`) döndürürse, bir Apple bulgusu "introduced" gibi görünür.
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

  // Bu düzeltmeDEN ÖNCE yazılmış bir tarama (`scanOptions` alanı yok) hataya
  // çevrilmez — ama varsayılan ayarla karşılaştırıldığı SESSİZCE geçilmez.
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

  // ── review-bulan hata (M1): bir kural doğrulama taramasında ÇÖKERSE, ona
  // ait temel bulgu `after` haritasında hiç yer almaz (kural hiç çalışmadı)
  // ve sessizce "kapandı"ya düşer — `notProvenFixed` işareti YOK, `limitations`
  // sessiz. Aynı raporla CLI `hasRuleFailure` yüzünden çıkış kodu 2 verirken
  // `verify_fixes` "düzeltildi" demeye devam eder. `VerifyResult.coverage` da
  // yoktu, yani çağıran bunu kendi de göremezdi. ──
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
          // Kural çöktüğü için hiçbir bulgu üretmedi — bulgunun düzeltildiği
          // için değil.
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
    expect(result.limitations.join(' ')).toContain('secret/hardcoded-api-key');
    expect(result.coverage.rulesNotRun.some((d) => d.reason === 'threw')).toBe(true);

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

  // ── fix round 1, H1 kalıntı 1: `scanOptions.exclude` yalnızca çağrının
  // KENDİ `--exclude`'unu taşır; `.saglitzsecureignore` her taramada diskten
  // yeniden okunur (bilerek — dosya değişebilir). Bu dosya iki tarama
  // arasında BOŞALTILIRSA, hiçbir kaynak dosya değişmeden önceden dışlanan
  // bir bulgu "introduced" olarak geri döner — bu, `scanOptions`ın
  // KAPSAMADIĞI tek dışlama kaynağından H1'in kendisi. Sessizce olmaz: bir
  // limitations girdisi bunu adıyla anar. ──
  it('adds a limitations entry when .saglitzsecureignore is widened between baseline and verification, even though the phantom introduced remains', async () => {
    const root = await project({
      ...BASE,
      'secrets/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';",
    });
    await writeFile(join(root, '.saglitzsecureignore'), 'secrets/\n', 'utf8');
    const report = await scanProject({ root });
    await saveScan(root, report);
    expect(report.findings.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(false);

    // Kaynak dosyaya HİÇ dokunulmadı — yalnızca dışlama dosyası boşaltıldı.
    await writeFile(join(root, '.saglitzsecureignore'), '', 'utf8');

    const result = await verifyFixes(root, report.scanId);
    expect(result.introduced.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(true);
    expect(result.limitations.join(' ')).toContain('secrets/');
  });

  it('does not add the widened-exclusion limitations entry when nothing changed', async () => {
    const root = await project({ ...BASE, 'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';" });
    const id = await baseline(root);
    await writeFile(join(root, 'src/a.ts'), 'const k = process.env.STRIPE_KEY;', 'utf8');

    const result = await verifyFixes(root, id);
    expect(result.limitations.join(' ')).not.toContain('artık dışlı değil');
  });

  // ── fix round 1, H1 kalıntı 2: `maxFileBytes` `ScanOptions`ın üçüncü alanı
  // ve `scanOptions` bunu taşımıyordu — bir boyut sınırıyla alınan temel
  // tarama, doğrulamada varsayılan (sınırsız) boyutla tekrar taranır ve
  // sınır yüzünden hiç okunmamış (dolayısıyla hiç değerlendirilmemiş) bir
  // dosyadaki bulgu "introduced" olarak geri döner. ──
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
