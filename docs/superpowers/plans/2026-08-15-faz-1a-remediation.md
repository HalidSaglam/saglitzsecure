# SaglitzSecure Faz 1a Implementation Plan — Remediation döngüsü

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Aracı bulup söyleyen bir tarayıcıdan, düzeltmeyi planlayan ve düzeltmenin işe yaradığını kanıtlayan bir araca çevirmek.

**Architecture:** Faz 0'ın iki paketi üzerine dört MCP aracı ve iki skill eklenir. Yeni paket yok, yeni çalışma zamanı bağımlılığı yok. Taşıyıcı mekanizma bulgu parmak izidir: `@saglitz/security-core`'a satır numarası içermeyen, içerik tabanlı bir kimlik eklenir; `verify_fixes` iki taramayı onun üzerinden karşılaştırır.

**Tech Stack:** TypeScript 5.7+ (ESM), Node ≥20, vitest 2, `zod`, `@modelcontextprotocol/sdk`. Hash için `node:crypto` — paket bağımlılığı değil, Node yerleşiği.

**Spec:** `docs/superpowers/specs/2026-08-15-faz-1a-remediation-design.md`

## Global Constraints

- **`@saglitz/security-core` çalışma zamanı bağımlılıkları yalnızca `zod`.** Hash `node:crypto` ile hesaplanır. (Spec §3.2)
- **Araç hiçbir kaynak dosyayı değiştirmez.** Yazılan tek yer `.saglitzsecure/`. Bir testle zorlanır. (Spec §6)
- **Analiz kod çalıştırmaz.** Yapılandırma dosyaları metin olarak okunur; `remediation_plan` projenin kalıbını okurken de bu geçerlidir.
- **`fingerprint` zorunlu alandır.** İsteğe bağlı olması, onu üretmeyen bir yolu mümkün kılar ve `verify_fixes` sessizce eşleşmeyen bulgular görür. (Spec §9)
- **Parmak izi bir sırrın türevi olamaz.** Kanıt `evidenceAt` içinde maskelenir, parmak izi ondan sonra hesaplanır.
- **Uydurma yasağı remediation'a da uygulanır.** Kalıp okunamadığında genel öneri verilir ve genel olduğu söylenir. (Spec §5.1)
- **"Düzeltildi" yalnızca `verify_fixes`'in `closed` kümesiyle söylenir.** (Spec §4.1)
- Identifier ve tip adları İngilizce; yorumlar, bulgu metinleri ve araç açıklamaları Türkçe.
- Commit mesajları İngilizce, Claude/AI atfı yok. Yazar kimliği deponun kendi git config'i.
- Commit'lerde açık yol stage'lenir, asla `git add -A`.
- Her görev sonunda `npx vitest run` ve `npx tsc --build` yeşil.

---

## File Structure

```
packages/core/src/
  fingerprint.ts        YENİ — fingerprintOf, Fingerprint tipi
  types.ts              Finding'e `fingerprint`; FindingInput tipi
  registry.ts           report() parmak izini hesaplayıp ekler
  report/sarif.ts       partialFingerprints yayar

packages/saglitzsecure/src/
  verify.ts             YENİ — verifyFixes: iki taramayı parmak iziyle karşılaştırır
  idiom.ts              YENİ — projenin kalıbını tespit eder (framework, çerez API'si, header dosyası)
  remediation.ts        YENİ — remediationPlan: bulgu + bilgi bölümü + kalıp → plan
  advisory.ts           YENİ — threatModel ve deepReviewProtocol
  mcp.ts                dört yeni araç
  index.ts              yeni dışa aktarımlar

skills/
  remediation/SKILL.md          YENİ
  threat-modeling/SKILL.md      YENİ
  README.md                     iki yeni skill eklenir
```

**Sorumluluk sınırları:** `fingerprint.ts` saf bir fonksiyondur — `Finding` tipini bilmez, üç dize alır. `idiom.ts` yalnızca *tespit* eder, karar vermez; kararı `remediation.ts` verir. `verify.ts` tarama çalıştırmaz, `scanProject`'i çağırır.

---

## Task 1: Bulgu parmak izi

**Files:**
- Create: `packages/core/src/fingerprint.ts`
- Modify: `packages/core/src/types.ts`, `packages/core/src/registry.ts`, `packages/core/src/report/sarif.ts`, `packages/core/src/index.ts`
- Test: `packages/core/tests/fingerprint.test.ts`; mevcut fixture'lar güncellenir

**Interfaces:**
- Produces: `Fingerprint`, `fingerprintOf(input): Fingerprint`, `FindingInput`, `Finding.fingerprint`

- [ ] **Step 1: Başarısız test yaz**

`packages/core/tests/fingerprint.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { fingerprintOf } from '../src/fingerprint.js';

const base = {
  ruleId: 'secret/hardcoded-api-key',
  file: 'src/pay.ts',
  excerpt: "const k = 'sk_live_51***';",
};

describe('fingerprintOf', () => {
  it('is stable for the same input', () => {
    expect(fingerprintOf(base)).toBe(fingerprintOf({ ...base }));
  });

  it('is 16 lowercase hex characters', () => {
    expect(fingerprintOf(base)).toMatch(/^[0-9a-f]{16}$/);
  });

  // ── mekanizmanın tamamı bu üç testtir ──
  it('does not change when only surrounding whitespace differs', () => {
    expect(fingerprintOf({ ...base, excerpt: "  const k = 'sk_live_51***';  " }))
      .toBe(fingerprintOf(base));
    expect(fingerprintOf({ ...base, excerpt: "const  k   =  'sk_live_51***';" }))
      .toBe(fingerprintOf(base));
  });

  it('changes when the evidence content changes', () => {
    expect(fingerprintOf({ ...base, excerpt: "const k = process.env.KEY;" }))
      .not.toBe(fingerprintOf(base));
  });

  it('changes when the rule or the file changes', () => {
    expect(fingerprintOf({ ...base, ruleId: 'secret/public-prefix-leak' })).not.toBe(fingerprintOf(base));
    expect(fingerprintOf({ ...base, file: 'src/other.ts' })).not.toBe(fingerprintOf(base));
  });

  it('does not confuse a field boundary with content', () => {
    // Ayırıcı olmadan `a`+`bc` ile `ab`+`c` aynı diziyi üretirdi.
    expect(fingerprintOf({ ruleId: 'a', file: 'bc', excerpt: 'x' }))
      .not.toBe(fingerprintOf({ ruleId: 'ab', file: 'c', excerpt: 'x' }));
    // Ve ayırıcı BOŞLUK olsaydı bu ikisi çakışırdı — dosya yolu boşluk içerebilir.
    expect(fingerprintOf({ ruleId: 'a', file: 'b c', excerpt: 'x' }))
      .not.toBe(fingerprintOf({ ruleId: 'a b', file: 'c', excerpt: 'x' }));
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/core/tests/fingerprint.test.ts`
Expected: FAIL — `Failed to resolve import "../src/fingerprint.js"`

- [ ] **Step 3: `packages/core/src/fingerprint.ts` yaz**

```ts
import { createHash } from 'node:crypto';

/**
 * Bulgunun taramalar arası kimliği.
 *
 * Satır numarası İÇERMEZ. Bir düzeltme uygulandığı anda satırlar kayar; satıra
 * dayalı bir kimlik, tam olarak doğrulanması gereken anda her bulguyu
 * "kapandı, yenisi açıldı" gösterir ve `verify_fixes` işe yaramaz hâle gelir.
 */
export type Fingerprint = string;

const LENGTH = 16;

/**
 * Girdi olarak `Finding` değil üç alan alır: parmak izi, `Finding` inşa
 * EDİLİRKEN hesaplanır, yani o noktada henüz bir `Finding` yoktur.
 *
 * `excerpt` çağrıldığı yerde ZATEN maskelenmiştir (`evidenceAt`), bu yüzden
 * hash'in girdisinde ham sır bulunmaz.
 */
export function fingerprintOf(input: {
  ruleId: string;
  file: string;
  excerpt: string;
}): Fingerprint {
  // Alanlar NUL ile ayrılır ve ayrıcı KAÇIŞ DİZİSİ olarak yazılır (`\u0000`),
  // ham bayt olarak değil — ham bir NUL kaynakta görünmez ve kopyalanırken
  // sessizce boşluğa dönüşür.
  //
  // Boşluk ayırıcı olamaz: `excerpt` zaten boşluğa normalize ediliyor ve dosya
  // yolları boşluk içerebilir, yani `ruleId='a', file='b c'` ile
  // `ruleId='a b', file='c'` aynı diziyi üretir ve iki farklı bulgu tek parmak
  // izinde çakışır. NUL hiçbir alanda görünemez, çakışmayı yapısal olarak keser.
  const normalised = [
    input.ruleId,
    input.file,
    input.excerpt.replace(/\s+/g, ' ').trim(),
  ].join('\u0000');

  return createHash('sha256').update(normalised, 'utf8').digest('hex').slice(0, LENGTH);
}
```

- [ ] **Step 4: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/core/tests/fingerprint.test.ts`
Expected: PASS (6 test)

- [ ] **Step 5: `Finding`'e alanı ekle ve `FindingInput`'u tanımla**

`packages/core/src/types.ts` içinde, `Finding` arayüzüne ekle:

```ts
  /**
   * Taramalar arası kimlik. Kural tarafından DEĞİL, kayıt defteri tarafından
   * hesaplanır (`registry.ts`) — bu yüzden bir kuralın onu atlaması mümkün
   * değildir ve `verify_fixes` parmak izsiz bir bulguyla karşılaşamaz.
   */
  fingerprint: Fingerprint;
```

ve dosyanın sonuna:

```ts
/**
 * Bir kuralın bildirdiği bulgu. Parmak izi kayıt defterinde eklendiği için
 * kural onu taşımaz — ve taşıyamaz.
 */
export type FindingInput = Omit<Finding, 'fingerprint'>;
```

`Fingerprint` tipini `./fingerprint.js`'ten import et.

- [ ] **Step 6: Kayıt defterinde parmak izini hesapla**

`packages/core/src/registry.ts`: `RuleContext.report`'un imzasını `report(finding: FindingInput): void` yap ve `report` gövdesinde, mevcut doğrulamalardan sonra, tampona eklemeden önce:

```ts
          const [first] = finding.evidence;
          buffer.push({
            ...finding,
            fingerprint: fingerprintOf({
              ruleId: finding.ruleId,
              file: first.file,
              excerpt: first.excerpt,
            }),
          });
```

Mevcut `ruleId` uyuşmazlığı ve boş kanıt kontrolleri aynen kalır — parmak izi onlardan **sonra** hesaplanır, çünkü ikisi de hesaplamanın girdisini doğrular.

- [ ] **Step 7: Testleri çalıştır, hangi fixture'ların kırıldığını gör**

Run: `npx vitest run packages/core`
Expected: `Finding` nesnesi elle kuran her fixture tip hatası verir. Beklenen dosyalar: `report.test.ts`, `sarif.test.ts`, `registry.test.ts`.

- [ ] **Step 8: Kırılan fixture'ları düzelt**

Elle `Finding` kuran her fixture'a `fingerprint` ekle. Sabit bir değer yeterlidir (`fingerprint: '0000000000000000'`) — bu testler parmak izini değil rapor biçimini sınıyor. `registry.test.ts`'teki `ctx.report(...)` çağrıları `FindingInput` aldığı için **değişmez**; değişmemesi bu tasarımın istenen sonucudur ve raporunda bunu belirt.

- [ ] **Step 9: SARIF'e `partialFingerprints` ekle**

`packages/core/src/report/sarif.ts`, `results` eşlemesinde:

```ts
    // SARIF tüketicileri (GitHub Code Scanning dahil) bulguları commit'ler
    // arasında bu alanla izler. Aynı hesaplama iki işe birden yarar.
    partialFingerprints: { saglitzsecureFingerprint: f.fingerprint },
```

- [ ] **Step 10: SARIF testine iddia ekle**

`packages/core/tests/sarif.test.ts`:

```ts
  it('carries the finding fingerprint as a SARIF partial fingerprint', () => {
    const doc = JSON.parse(toSarif(report([finding()])));
    expect(doc.runs[0].results[0].partialFingerprints.saglitzsecureFingerprint)
      .toBe(finding().fingerprint);
  });
```

Şema doğrulaması testinin hâlâ geçtiğini doğrula — `partialFingerprints` SARIF 2.1.0'da tanımlı bir alandır, ama bunu varsayma, testi çalıştır.

- [ ] **Step 11: `index.ts`'e dışa aktarım ekle**

```ts
export * from './fingerprint.js';
```

- [ ] **Step 12: Tüm paketi çalıştır ve commit**

Run: `npx vitest run` ve `npx tsc --build`

```bash
git add packages/core/src/fingerprint.ts packages/core/src/types.ts packages/core/src/registry.ts \
  packages/core/src/report/sarif.ts packages/core/src/index.ts packages/core/tests
git commit -m "feat(core): content-based finding fingerprints, emitted as SARIF partial fingerprints"
```

---

## Task 2: `verify_fixes`

**Files:**
- Create: `packages/saglitzsecure/src/verify.ts`
- Modify: `packages/saglitzsecure/src/index.ts`
- Test: `packages/saglitzsecure/tests/verify.test.ts`

**Interfaces:**
- Consumes: `fingerprintOf` (Task 1), `scanProject`, `loadScan`, `saveScan`
- Produces: `VerifyResult`, `verifyFixes(root, baselineScanId): Promise<VerifyResult>`

- [ ] **Step 1: Başarısız test yaz**

`packages/saglitzsecure/tests/verify.test.ts`:

```ts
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
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/verify.test.ts`
Expected: FAIL — `Failed to resolve import "../src/verify.js"`

- [ ] **Step 3: `packages/saglitzsecure/src/verify.ts` yaz**

```ts
import type { Finding } from '@saglitz/security-core';
import { scanProject } from './scan.js';
import { loadScan, saveScan } from './scanstore.js';

export interface VerifyResult {
  baselineScanId: string;
  currentScanId: string;
  /** Temel taramada vardı, artık yok. "Düzeltildi" YALNIZCA buradan söylenir. */
  closed: Finding[];
  /** İkisinde de var. */
  stillOpen: Finding[];
  /** Temel taramada yoktu, şimdi var — düzeltmenin kendi açtığı açıklar burada. */
  introduced: Finding[];
  limitations: string[];
}

/**
 * Doğrulamanın kendi sınırları. Her sonuçta bulunur: bir doğrulama aracının
 * ne göremediğini söylememesi, doğrulamanın kendisini bir iddiaya çevirir.
 */
const LIMITATIONS: readonly string[] = [
  'Parmak izi dosya yolunu içerir: yeniden adlandırılan bir dosyanın bulguları "kapandı" ve "yeni ortaya çıkan" olarak İKİ kez görünür.',
  'Temel tarama ile bu tarama arasında paket sürümü değiştiyse iki farklı kural kümesi karşılaştırılıyor olabilir.',
  'Aynı dosyada aynı kuralın aynı metinli iki bulgusu tek parmak izi taşır; ikisi de aynı düzeltmeyi gerektirdiği için küme mantığı bunu kabul eder.',
];

export async function verifyFixes(root: string, baselineScanId: string): Promise<VerifyResult> {
  const baseline = await loadScan(root, baselineScanId);
  const current = await scanProject({ root });
  await saveScan(root, current);

  const before = new Map(baseline.findings.map((f) => [f.fingerprint, f]));
  const after = new Map(current.findings.map((f) => [f.fingerprint, f]));

  const closed: Finding[] = [];
  const stillOpen: Finding[] = [];
  const introduced: Finding[] = [];

  for (const [fingerprint, finding] of before) {
    if (after.has(fingerprint)) stillOpen.push(finding);
    else closed.push(finding);
  }
  for (const [fingerprint, finding] of after) {
    if (!before.has(fingerprint)) introduced.push(finding);
  }

  return {
    baselineScanId,
    currentScanId: current.scanId,
    closed,
    stillOpen,
    introduced,
    limitations: [...LIMITATIONS],
  };
}
```

- [ ] **Step 4: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/verify.test.ts`
Expected: PASS (7 test)

"introduced" testi geçmezse önce elle bak: `res.cookie` çağrısı `sameSite: 'none'` ile `secure` olmadan gerçekten bulgu üretiyor mu? `npx tsx packages/saglitzsecure/src/cli.ts scan <fixture> --format json` ile doğrula. Kural doğru davranmıyorsa bu Faz 0 kusurudur — testi gevşetme, bildir.

- [ ] **Step 5: `index.ts`'e dışa aktarım ve commit**

```ts
export { verifyFixes, type VerifyResult } from './verify.js';
```

```bash
git add packages/saglitzsecure/src/verify.ts packages/saglitzsecure/src/index.ts packages/saglitzsecure/tests/verify.test.ts
git commit -m "feat(saglitzsecure): verify_fixes compares scans by fingerprint and surfaces regressions"
```

---

## Task 3: Proje kalıbı tespiti ve `remediation_plan`

**Files:**
- Create: `packages/saglitzsecure/src/idiom.ts`, `packages/saglitzsecure/src/remediation.ts`
- Modify: `packages/saglitzsecure/src/index.ts`
- Test: `packages/saglitzsecure/tests/idiom.test.ts`, `packages/saglitzsecure/tests/remediation.test.ts`

**Interfaces:**
- Consumes: `loadScan`, `loadKnowledge`, `KNOWLEDGE_DIR`, `ruleById`, `Finding`
- Produces: `ProjectIdiom`, `detectIdiom(files, project)`, `RemediationStep`, `RemediationPlan`, `remediationPlan(root, scanId, fingerprints)`

- [ ] **Step 1: `idiom.ts` için başarısız test yaz**

`packages/saglitzsecure/tests/idiom.test.ts`:

```ts
import { describe, expect, it } from 'vitest';
import { detectIdiom } from '../src/idiom.js';
import type { ProjectProfile, ScannedFile } from '@saglitz/security-core';

const web: ProjectProfile = { root: '/r', kinds: ['web'], framework: ['next'] };
const f = (path: string, source: string): ScannedFile => ({ path, source });

describe('detectIdiom', () => {
  it('reads the cookie API the project actually uses', () => {
    expect(detectIdiom([f('src/a.ts', "res.cookie('s', t, {});")], web).cookieApi).toBe('res.cookie');
    expect(detectIdiom([f('src/a.ts', "cookies().set('s', t);")], web).cookieApi).toBe('cookies().set');
    expect(detectIdiom([f('src/a.ts', "res.cookies.set('s', t);")], web).cookieApi).toBe('res.cookies.set');
  });

  it('picks the most frequent spelling when a project mixes them', () => {
    const source = "res.cookie('a',1);\nres.cookie('b',2);\ncookies().set('c',3);";
    expect(detectIdiom([f('src/a.ts', source)], web).cookieApi).toBe('res.cookie');
  });

  it('leaves cookieApi undefined when the project sets no cookies', () => {
    expect(detectIdiom([f('src/a.ts', 'export const x = 1;')], web).cookieApi).toBeUndefined();
  });

  it('names the file where security headers are configured', () => {
    expect(detectIdiom([f('next.config.js', 'module.exports = {};')], web).headerConfigFile)
      .toBe('next.config.js');
    expect(detectIdiom([f('vercel.json', '{}')], web).headerConfigFile).toBe('vercel.json');
  });

  it('prefers the framework config over a generic one when both exist', () => {
    const idiom = detectIdiom([f('vercel.json', '{}'), f('next.config.js', 'module.exports={};')], web);
    expect(idiom.headerConfigFile).toBe('next.config.js');
  });

  it('reports an example env file when present', () => {
    expect(detectIdiom([f('.env.example', 'A=\n')], web).envExampleFile).toBe('.env.example');
  });

  it('carries the framework and package manager through from the profile', () => {
    const idiom = detectIdiom([], { ...web, packageManager: 'pnpm' });
    expect(idiom.framework).toEqual(['next']);
    expect(idiom.packageManager).toBe('pnpm');
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/idiom.test.ts`
Expected: FAIL — `Failed to resolve import "../src/idiom.js"`

- [ ] **Step 3: `packages/saglitzsecure/src/idiom.ts` yaz**

```ts
import type { ProjectProfile, ScannedFile } from '@saglitz/security-core';

/**
 * Projenin kendi yazım biçimi. `remediation_plan` bunu, üreteceği kodu projeye
 * uydurmak için kullanır: `res.cookie` kullanan bir projeye `cookies().set`
 * örneği vermek teknik olarak doğru ama uygulanamaz bir plandır.
 *
 * Burası yalnızca TESPİT eder. Kararı `remediation.ts` verir.
 */
export interface ProjectIdiom {
  framework: string[];
  packageManager?: ProjectProfile['packageManager'];
  cookieApi?: string;
  headerConfigFile?: string;
  envExampleFile?: string;
}

const COOKIE_APIS = [
  'res.cookie',
  'reply.cookie',
  'cookies().set',
  'cookieStore.set',
  'res.cookies.set',
  'response.cookies.set',
] as const;

/** Framework'e özgü olan, jenerik olana tercih edilir: kullanıcı orada yönetiyordur. */
const HEADER_CONFIG_PREFERENCE = [
  'next.config.ts', 'next.config.mjs', 'next.config.js', 'next.config.cjs',
  'middleware.ts', 'proxy.ts', 'middleware.js',
  'vercel.json', 'netlify.toml', '_headers',
];

const EXAMPLE_ENV = /^\.env\.(example|sample|template)$/;

function basename(path: string): string {
  return path.split('/').pop() ?? '';
}

export function detectIdiom(
  files: readonly ScannedFile[],
  project: ProjectProfile,
): ProjectIdiom {
  const counts = new Map<string, number>();
  for (const file of files) {
    for (const api of COOKIE_APIS) {
      // Nokta ve parantez regex metakarakteri; kaçırmak yerine düz metin sayılır.
      let index = 0;
      let n = 0;
      for (;;) {
        const at = file.source.indexOf(api, index);
        if (at < 0) break;
        n += 1;
        index = at + api.length;
      }
      if (n > 0) counts.set(api, (counts.get(api) ?? 0) + n);
    }
  }

  // Bir proje birden fazla biçim karıştırabilir; baskın olan onun kalıbıdır.
  const cookieApi = [...counts.entries()].sort((a, b) => b[1] - a[1])[0]?.[0];

  const headerConfigFile = HEADER_CONFIG_PREFERENCE.find((name) =>
    files.some((file) => basename(file.path) === name),
  );

  const envExampleFile = files.find((file) => EXAMPLE_ENV.test(basename(file.path)))?.path;

  const idiom: ProjectIdiom = { framework: project.framework };
  if (project.packageManager !== undefined) idiom.packageManager = project.packageManager;
  if (cookieApi !== undefined) idiom.cookieApi = cookieApi;
  if (headerConfigFile !== undefined) idiom.headerConfigFile = headerConfigFile;
  if (envExampleFile !== undefined) idiom.envExampleFile = envExampleFile;
  return idiom;
}
```

- [ ] **Step 4: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/idiom.test.ts`
Expected: PASS (7 test)

- [ ] **Step 5: `remediation.ts` için başarısız test yaz**

`packages/saglitzsecure/tests/remediation.test.ts`:

```ts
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
```

- [ ] **Step 6: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/remediation.test.ts`
Expected: FAIL — `Failed to resolve import "../src/remediation.js"`

- [ ] **Step 7: `packages/saglitzsecure/src/remediation.ts` yaz**

```ts
import { discover, ruleById, type Finding } from '@saglitz/security-core';
import { detectIdiom, type ProjectIdiom } from './idiom.js';
import { KNOWLEDGE_DIR, loadKnowledge, type KnowledgeSource } from './knowledge.js';
import { loadScan } from './scanstore.js';

export interface RemediationStep {
  fingerprint: string;
  ruleId: string;
  title: string;
  target: { file: string; line: number };
  change: {
    /** Bilgi tabanının kanonik güvenli yapılandırması, mümkünse projeye uyarlanmış. */
    snippet: string;
    /** Projenin kalıbı okunabildi mi? Okunamadıysa snippet geneldir ve plan bunu söyler. */
    tailored: boolean;
    /** Uyarlama için kullanılan (ya da kullanılamayan) tespitler. */
    idiom: string[];
  };
  rationale: {
    knowledgeId: string;
    updated: string;
    sources: KnowledgeSource[];
    text: string;
  };
  breakingRisk: string;
  order: number;
}

export interface RemediationPlan {
  scanId: string;
  steps: RemediationStep[];
  notes: string[];
}

/**
 * Uygulama sırası. Bazı düzeltmeler birbirine bağlıdır: `.env`'i `.gitignore`'a
 * eklemeden içindeki anahtarı iptal etmek, anahtarın bir sonraki commit'te
 * tekrar sızmasına izin verir. Küçük sayı önce uygulanır.
 */
const ORDER: Record<string, number> = {
  'secret/env-file-not-ignored': 10,
  'deps/lockfile-missing': 20,
  'secret/private-key-file-in-repo': 30,
  'secret/hardcoded-api-key': 40,
  'secret/public-prefix-leak': 40,
  'config/cors-wildcard-with-credentials': 50,
  'config/cookie-missing-secure-httponly-samesite': 50,
  'transport/http-url-in-source': 60,
  'apple/ats-arbitrary-loads': 60,
  'apple/missing-usage-description': 70,
  'header/csp-unsafe-inline': 80,
  'header/csp-missing': 80,
  'header/frame-ancestors-missing': 85,
  'header/hsts-missing': 90,
  'header/x-content-type-options-missing': 95,
};
const DEFAULT_ORDER = 100;

/** Bilgi belgesinden bir bölümü çıkarır. Bulunamazsa boş döner — uydurmaz. */
function sectionOf(body: string, heading: string): string {
  const start = body.indexOf(heading);
  if (start < 0) return '';
  const rest = body.slice(start + heading.length);
  const end = rest.search(/\n## /);
  return (end < 0 ? rest : rest.slice(0, end)).trim();
}

/**
 * Kalıbı, kuralın ilgilendiği şeye göre değerlendirir. Bir çerez kuralı için
 * projenin çerez yazımını bilmek uyarlama sayılır; bir header kuralı için
 * yapılandırma dosyasını bilmek sayılır. İlgisiz bir tespit uyarlama değildir.
 */
function idiomFor(ruleId: string, idiom: ProjectIdiom): string[] {
  const facts: string[] = [];
  if (idiom.framework.length > 0) facts.push(`framework: ${idiom.framework.join(', ')}`);
  if (ruleId.startsWith('config/cookie') && idiom.cookieApi !== undefined) {
    facts.push(`çerez yazımı: ${idiom.cookieApi}`);
  }
  if (ruleId.startsWith('header/') && idiom.headerConfigFile !== undefined) {
    facts.push(`header yapılandırması: ${idiom.headerConfigFile}`);
  }
  if (ruleId.startsWith('secret/') && idiom.envExampleFile !== undefined) {
    facts.push(`örnek ortam dosyası: ${idiom.envExampleFile}`);
  }
  if (ruleId === 'deps/lockfile-missing' && idiom.packageManager !== undefined) {
    facts.push(`paket yöneticisi: ${idiom.packageManager}`);
  }
  return facts;
}

/** Kuralın ilgilendiği kalıp tespit edildiyse uyarlanmış sayılır. */
function isTailored(ruleId: string, idiom: ProjectIdiom): boolean {
  if (ruleId.startsWith('config/cookie')) return idiom.cookieApi !== undefined;
  if (ruleId.startsWith('header/')) return idiom.headerConfigFile !== undefined;
  if (ruleId === 'deps/lockfile-missing') return idiom.packageManager !== undefined;
  if (ruleId.startsWith('secret/')) return true; // .gitignore ve ortam değişkeni her projede aynıdır
  return idiom.framework.length > 0;
}

export async function remediationPlan(
  root: string,
  scanId: string,
  fingerprints: readonly string[],
): Promise<RemediationPlan> {
  const report = await loadScan(root, scanId);
  const byFingerprint = new Map(report.findings.map((f) => [f.fingerprint, f]));

  const missing = fingerprints.filter((fp) => !byFingerprint.has(fp));
  if (missing.length > 0) {
    throw new Error(`Bu taramada bulunmayan parmak izi: ${missing.join(', ')}`);
  }

  const docs = await loadKnowledge(KNOWLEDGE_DIR);
  const discovery = await discover(root);
  const idiom = detectIdiom(discovery.files, discovery.project);

  const notes: string[] = [];
  const steps: RemediationStep[] = [];

  for (const fingerprint of fingerprints) {
    const finding = byFingerprint.get(fingerprint) as Finding;
    const rule = ruleById.get(finding.ruleId);
    const doc = rule === undefined ? undefined : docs.get(rule.knowledgeId);
    if (rule === undefined || doc === undefined) {
      throw new Error(`\`${finding.ruleId}\` için bilgi bölümü çözülemedi`);
    }

    const tailored = isTailored(finding.ruleId, idiom);
    const facts = idiomFor(finding.ruleId, idiom);
    if (!tailored) {
      notes.push(
        `\`${finding.ruleId}\` için projenin kalıbı okunamadı; önerilen kod geneldir ve ` +
        'projenizin kendi yazımına uyarlanması gerekir.',
      );
    }

    steps.push({
      fingerprint,
      ruleId: finding.ruleId,
      title: finding.title,
      target: { file: finding.evidence[0].file, line: finding.evidence[0].line },
      change: {
        snippet: sectionOf(doc.body, '## Doğru yapılandırma'),
        tailored,
        idiom: facts,
      },
      rationale: {
        knowledgeId: doc.id,
        updated: doc.updated,
        sources: doc.sources,
        text: sectionOf(doc.body, '## Neden önemli'),
      },
      breakingRisk: sectionOf(doc.body, '## Sınırlar'),
      order: ORDER[finding.ruleId] ?? DEFAULT_ORDER,
    });
  }

  steps.sort((a, b) => a.order - b.order);
  return { scanId, steps, notes };
}
```

- [ ] **Step 8: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/remediation.test.ts`
Expected: PASS (6 test)

- [ ] **Step 9: `index.ts`'e dışa aktarım ve commit**

```ts
export { detectIdiom, type ProjectIdiom } from './idiom.js';
export { remediationPlan, type RemediationPlan, type RemediationStep } from './remediation.js';
```

```bash
git add packages/saglitzsecure/src/idiom.ts packages/saglitzsecure/src/remediation.ts \
  packages/saglitzsecure/src/index.ts packages/saglitzsecure/tests/idiom.test.ts \
  packages/saglitzsecure/tests/remediation.test.ts
git commit -m "feat(saglitzsecure): remediation plans grounded in the knowledge base and the project's own idiom"
```

---

## Task 4: Üç yeni bilgi bölümü — motorun ulaşamadığı alan

`deep_review_protocol` bilgi tabanına bağlıdır ve kapsanmayan bir alan için "kapsamda değil"
demek zorundadır (spec §7). Bugünkü sekiz bölüm yetkilendirme, tenant izolasyonu ve iş
mantığı istismarını kapsamıyor — yani araç, var oluş sebebi olan alanların hiçbirinde
konuşamaz. Bu görev o üç bölümü yazar.

Bu, Faz 0'ın Task 14'ü ile aynı işin devamıdır: aynı frontmatter şeması, aynı altı başlık,
aynı kaynak disiplini. **Kaynak uydurma yasağı burada da geçerli** — emin olunmayan bir URL
yerine yayıncının kanonik sayfası kullanılır ve rapora yazılır. `updated` ve `checked`
alanları belgeyi yazdığın gün olur.

**Files:**
- Create: `knowledge/doctrine/authorization.md`, `knowledge/doctrine/tenant-isolation.md`, `knowledge/doctrine/business-logic-abuse.md`
- Modify: `packages/saglitzsecure/tests/knowledge-integrity.test.ts`
- Test: mevcut bütünlük testi

**Interfaces:**
- Consumes: `loadKnowledge` (Faz 0)
- Produces: üç doğrulanmış bölüm; `deep_review_protocol`'ün dört alanından üçü

- [ ] **Step 1: Bütünlük testinin "yetim bölüm yok" iddiasını gevşet**

`knowledge-integrity.test.ts`'teki `'has no orphan section that no rule and no guide topic uses'`
testi, her bölümün bir kurala bağlı olmasını şart koşuyor. Bu üç bölüm **kasıtlı olarak**
hiçbir kurala bağlı değil — motorun ulaşamadığı alanı kapsıyorlar.

Testi silme; kapsamını açık et. Kural kimliklerine ek olarak `deep_review_protocol`'ün
tanıdığı alanların bölümlerini de meşru sayan bir liste ekle:

```ts
  /**
   * Hiçbir kurala bağlı olmayan ama kasıtlı olarak var olan bölümler:
   * `deep_review_protocol`, motorun ulaşamadığı alanlar için bunlara dayanır.
   * Liste açıktır ki yanlışlıkla eklenen bir yetim bölüm hâlâ yakalansın.
   */
  const ADVISORY_SECTIONS = new Set([
    'doctrine/authorization',
    'doctrine/tenant-isolation',
    'doctrine/business-logic-abuse',
  ]);
```

ve yetim kontrolünde `used.has(id) || ADVISORY_SECTIONS.has(id)` de.

- [ ] **Step 2: Testi çalıştır, üç bölümün eksik olduğunu gör**

Run: `npx vitest run packages/saglitzsecure/tests/knowledge-integrity.test.ts`
Expected: PASS — henüz üç bölüm yok, yetim de yok. Bu adım testin sonraki adımda kırılmasını
sağlamaz; kırmızı-önce burada bölümlerin kendisinde değil, `deep_review_protocol` testinde
gelir (Task 5). Bu görevin doğrulaması bütünlük testinin bölümler eklendikten sonra da yeşil
kalmasıdır.

- [ ] **Step 3: `knowledge/doctrine/authorization.md` yaz**

Kaynaklar: OWASP ASVS 5.0.0'ın yetkilendirme bölümü (V8, `v5.0.0` etiketine sabitlenmiş bir
URL ile — Faz 0'daki `0x22-V13-Configuration.md` alıntısının kalıbını izle), `CWE-285:
Improper Authorization`, `CWE-639: Authorization Bypass Through User-Controlled Key`, ve OWASP
API Security Top 10'un BOLA maddesi. Her URL yazılmadan önce fetch edilip başlığı doğrulanır.

Gövde şu iddiaları taşımalıdır:

- **Kısa cevap:** Yetkilendirme her istekte, sunucuda ve kaynağın kendisi üzerinde yapılır.
  Kimlik doğrulama "kimsin" sorusunu, yetkilendirme "bu kayda erişebilir misin" sorusunu
  yanıtlar; ikincisi atlanırsa birincisi hiçbir şey korumaz.
- **Neden önemli:** Somut IDOR senaryosu — `/api/invoices/1042` uç noktası oturumu doğruluyor
  ama faturanın sahibini kontrol etmiyor; kullanıcı numarayı değiştirip başkasının faturasını
  okuyor. Tarayıcı bunu göremez: istek geçerli, oturum geçerli, kod çalışıyor. Eksik olan bir
  karşılaştırma.
- **Doğru yapılandırma:** Kaynak sahipliğinin sorgunun KENDİSİNDE zorlanması
  (`where: { id, ownerId: session.userId }`), rol kontrolünün merkezî bir yardımcıda
  toplanması, ve varsayılanın "reddet" olması.
- **Sık yapılan hatalar:** Yetkilendirmeyi yalnızca arayüzde yapmak; nesne kimliğini tahmin
  edilemez sanmak (UUID yetkilendirme değildir); rolü istemciden gelen bir alandan okumak;
  yalnızca `GET` uçlarını korumak.
- **Sınırlar:** Bu bölüm statik olarak denetlenemez — SaglitzSecure'un hiçbir kuralı
  yetkilendirme eksikliğini bulamaz ve Faz 3'ün taint motoru da bulamayacak. `deep_review_protocol`
  bir yöntem verir, bir garanti değil.
- **Kaynaklar:** Frontmatter'daki kaynakların tarihli listesi.

- [ ] **Step 4: `knowledge/doctrine/tenant-isolation.md` yaz**

Kaynaklar: OWASP ASVS 5.0.0'ın ilgili maddesi, `CWE-1230: Exposure of Sensitive Information
Through Metadata` yerine daha uygun olanı seç ve gerekçesini rapora yaz (`CWE-566:
Authorization Bypass Through User-Controlled SQL Primary Key` güçlü bir aday), ve PostgreSQL
Row-Level Security belgeleri.

İddialar: kiracı kimliği istemciden değil oturumdan gelir; izolasyon veri katmanında zorlanır
(RLS veya her sorguda zorunlu bir `tenantId` koşulu), uygulama katmanında değil; paylaşılan
önbellek anahtarları kiracı kimliğini içermek zorundadır; arka plan işleri de kiracı
bağlamını taşır. **Sınırlar:** tek kiracılı bir uygulamada bu bölüm geçerli değildir; ve
izolasyonun doğruluğu ancak kiracılar arası bir testle gösterilir — kod okumakla değil.

- [ ] **Step 5: `knowledge/doctrine/business-logic-abuse.md` yaz**

Kaynaklar: OWASP Web Security Testing Guide'ın iş mantığı testi bölümü, `CWE-840: Business
Logic Errors`, ve OWASP API Security Top 10'un "Unrestricted Resource Consumption" maddesi.

İddialar: iş mantığı istismarı geçerli isteklerle yapılır — hiçbir girdi doğrulaması onu
yakalamaz; örnekler: negatif miktarla iade, kuponun tekrar tekrar uygulanması, çok adımlı bir
akışın ortasından başlanması, yarış koşuluyla tek kullanımlık bir hakkın iki kez harcanması.
Savunma: durum geçişlerinin sunucuda zorlanması, idempotency anahtarları, ve para/sayı
alanlarında iş kuralı düzeyinde sınırlar. **Sınırlar:** bu alan tanım gereği uygulamaya
özgüdür; genel bir kural listesi yazılamaz, bu yüzden SaglitzSecure burada kural değil
**protokol** sunar.

- [ ] **Step 6: Bütünlük testini çalıştır**

Run: `npx vitest run packages/saglitzsecure/tests/knowledge-integrity.test.ts`
Expected: PASS — altı başlık, esaslı `## Sınırlar`, her frontmatter kaynağı `## Kaynaklar`
içinde, ve üç yeni bölüm yetim sayılmıyor.

- [ ] **Step 7: Commit**

```bash
git add knowledge/doctrine/authorization.md knowledge/doctrine/tenant-isolation.md \
  knowledge/doctrine/business-logic-abuse.md packages/saglitzsecure/tests/knowledge-integrity.test.ts
git commit -m "feat(knowledge): three sections for the semantic area no rule can reach"
```

---

## Task 5: `threat_model` ve `deep_review_protocol`

**Files:**
- Create: `packages/saglitzsecure/src/advisory.ts`
- Modify: `packages/saglitzsecure/src/index.ts`
- Test: `packages/saglitzsecure/tests/advisory.test.ts`

**Interfaces:**
- Consumes: `discover`, `loadKnowledge`, `KNOWLEDGE_DIR`, `allRules`
- Produces: `threatModel(root)`, `deepReviewProtocol(area)`, `REVIEW_AREAS`

- [ ] **Step 1: Başarısız test yaz**

`packages/saglitzsecure/tests/advisory.test.ts`:

```ts
import { mkdtemp, mkdir, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { deepReviewProtocol, REVIEW_AREAS, threatModel } from '../src/advisory.js';

async function project(files: Record<string, string>): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), 'sgs-adv-'));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(root, rel);
    await mkdir(join(full, '..'), { recursive: true });
    await writeFile(full, content, 'utf8');
  }
  return root;
}

describe('threatModel', () => {
  it('names assets, trust boundaries and a target ASVS level for a web project', async () => {
    const root = await project({ 'package.json': '{"dependencies":{"next":"^16.0.0"}}' });
    const model = await threatModel(root);

    expect(model.kinds).toContain('web');
    expect(model.assets.length).toBeGreaterThan(0);
    expect(model.trustBoundaries.length).toBeGreaterThan(0);
    expect(model.targetLevel).toMatch(/^L[123]$/);
    expect(model.path.length).toBeGreaterThan(0);
  });

  it('produces an Apple-shaped model for an Apple project', async () => {
    const root = await project({ 'MyApp/Info.plist': '<plist><dict><key>A</key><string>b</string></dict></plist>' });
    const model = await threatModel(root);
    expect(model.kinds).toContain('apple');
    expect(model.assets.join(' ')).toMatch(/cihaz|Keychain/i);
  });

  it('grounds every step of the path in a knowledge section that exists', async () => {
    const root = await project({ 'package.json': '{"dependencies":{"next":"^16.0.0"}}' });
    const model = await threatModel(root);
    for (const step of model.path) expect(step.knowledgeId).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
  });

  it('says plainly when it cannot determine the project type', async () => {
    const root = await project({ 'notes.txt': 'hello' });
    const model = await threatModel(root);
    expect(model.kinds).toHaveLength(0);
    expect(model.notes.join(' ')).toContain('tespit edilemedi');
  });
});

describe('deepReviewProtocol', () => {
  it('returns a protocol for every covered area', async () => {
    for (const area of REVIEW_AREAS) {
      const protocol = await deepReviewProtocol(area);
      expect(protocol.covered).toBe(true);
      expect(protocol.knowledgeId).toMatch(/^[a-z]+\/[a-z0-9-]+$/);
      expect(protocol.steps.length).toBeGreaterThan(2);
      expect(protocol.evidenceRule).toMatch(/kanıt/i);
    }
  });

  // ── uydurma yasağı ──
  it('refuses an area it does not cover, and lists the ones it does', async () => {
    const protocol = await deepReviewProtocol('kuantum-kriptografi');
    expect(protocol.covered).toBe(false);
    expect(protocol.steps).toHaveLength(0);
    expect(protocol.message).toContain('kapsamda değil');
    expect(protocol.availableAreas).toEqual([...REVIEW_AREAS]);
  });

  it('binds authz to the authorization section, not to a rule', async () => {
    const protocol = await deepReviewProtocol('authz');
    expect(protocol.knowledgeId).toBe('doctrine/authorization');
  });

  it('always forbids writing a finding without evidence', async () => {
    for (const area of REVIEW_AREAS) {
      const protocol = await deepReviewProtocol(area);
      expect(protocol.evidenceRule).toMatch(/dosya.*satır|satır.*dosya/i);
    }
  });
});
```

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/advisory.test.ts`
Expected: FAIL — `Failed to resolve import "../src/advisory.js"`

- [ ] **Step 3: `packages/saglitzsecure/src/advisory.ts` yaz**

```ts
import { discover } from '@saglitz/security-core';
import { KNOWLEDGE_DIR, loadKnowledge } from './knowledge.js';

/**
 * `deep_review_protocol`'ün konuşabildiği alanlar. Her biri bir bilgi bölümüne
 * bağlıdır; bağlanamayan bir alan bu listede olamaz, çünkü o durumda araç
 * kaynağı olmayan bir yöntem öneriyor olurdu.
 */
export const REVIEW_AREAS = ['authz', 'tenant', 'business-logic', 'session'] as const;
export type ReviewArea = (typeof REVIEW_AREAS)[number];

const AREA_SECTION: Record<ReviewArea, string> = {
  authz: 'doctrine/authorization',
  tenant: 'doctrine/tenant-isolation',
  'business-logic': 'doctrine/business-logic-abuse',
  session: 'doctrine/session-and-cookies',
};

const AREA_STEPS: Record<ReviewArea, string[]> = {
  authz: [
    'Kimlik doğrulamanın YAPILDIĞI yeri değil, yetkilendirmenin yapılmadığı yeri ara: oturumu doğrulayıp kaynağın sahibini kontrol etmeyen her uç nokta.',
    'Kaynağı kimliğiyle çeken her sorguyu listele. Sorgunun kendisinde sahiplik koşulu var mı, yoksa sahiplik sonradan mı kontrol ediliyor (ya da hiç mi)?',
    'Rolün nereden okunduğunu izle. İstemciden gelen bir alandan okunuyorsa yetkilendirme yok demektir.',
    'Yazma uçlarını ayrıca gez: okuma korunup yazma unutulmuş olabilir.',
    'Varsayılanı belirle: yeni bir uç nokta eklendiğinde korumasız mı yoksa reddedilir mi?',
  ],
  tenant: [
    'Kiracı kimliğinin nereden geldiğini bul. İstemciden geliyorsa izolasyon yok.',
    'İzolasyonun hangi katmanda zorlandığını belirle: veri katmanı (RLS ya da zorunlu koşul) mı, uygulama kodu mu?',
    'Paylaşılan önbellek anahtarlarını incele: kiracı kimliği anahtarın parçası mı?',
    'Arka plan işlerini ve zamanlanmış görevleri gez — kiracı bağlamını taşıyorlar mı?',
    'Kiracılar arası bir testin var olup olmadığına bak. Yoksa izolasyon iddiası doğrulanmamıştır.',
  ],
  'business-logic': [
    'Para, miktar ve kredi taşıyan her alanı listele. Negatif ve sıfır değerler sunucuda reddediliyor mu?',
    'Çok adımlı akışları çıkar. Ortadaki bir adım doğrudan çağrılabiliyor mu?',
    'Tek kullanımlık her şeyi (kupon, davet, iade) bul ve iki kez kullanılmaya karşı nasıl korunduğunu belirle.',
    'Idempotency anahtarı olmayan durum değiştiren uçları işaretle.',
    'Aynı isteğin eşzamanlı iki kopyasının ne yapacağını sor — yarış koşulu bu alanın en sık istismarıdır.',
  ],
  session: [
    'Oturum kimliğinin girişte yenilenip yenilenmediğini kontrol et (session fixation).',
    'Çıkışta oturumun sunucu tarafında geçersiz kılınıp kılınmadığına bak; yalnızca çerezi silmek yetmez.',
    'Çerez bayraklarının merkezî bir yardımcıda mı yoksa her çağrıda mı ayarlandığını belirle.',
    'Oturum ömrünü ve yenileme akışını incele.',
  ],
};

const EVIDENCE_RULE =
  'Bu protokolle bulunan her bulgu dosya ve satır göstererek gerekçelendirilir. ' +
  'Kanıt gösteremiyorsan bu bir bulgu değil, bir sorudur; öyle yaz.';

export interface ReviewProtocol {
  area: string;
  covered: boolean;
  knowledgeId: string;
  steps: string[];
  evidenceRule: string;
  message: string;
  availableAreas: string[];
}

export async function deepReviewProtocol(area: string): Promise<ReviewProtocol> {
  const known = (REVIEW_AREAS as readonly string[]).includes(area);
  if (!known) {
    return {
      area,
      covered: false,
      knowledgeId: '',
      steps: [],
      evidenceRule: EVIDENCE_RULE,
      // Kapsanmayan bir alanda yöntem uydurmak, kaynağı olmayan güvenlik
      // tavsiyesi vermenin protokol biçimidir (spec §8.2).
      message:
        `\`${area}\` bu sürümde kapsamda değil. Kapsanmayan bir alan için bu araç yöntem ` +
        'önermez; aşağıdaki alanlardan birini seçin.',
      availableAreas: [...REVIEW_AREAS],
    };
  }

  const typed = area as ReviewArea;
  const knowledgeId = AREA_SECTION[typed];
  const docs = await loadKnowledge(KNOWLEDGE_DIR);
  if (!docs.has(knowledgeId)) {
    throw new Error(`\`${area}\` alanının bilgi bölümü bulunamadı: ${knowledgeId}`);
  }

  return {
    area,
    covered: true,
    knowledgeId,
    steps: [...AREA_STEPS[typed]],
    evidenceRule: EVIDENCE_RULE,
    message: `\`${area}\` için denetim protokolü. Gerekçe \`${knowledgeId}\` bölümündedir.`,
    availableAreas: [...REVIEW_AREAS],
  };
}

export interface ThreatModel {
  root: string;
  kinds: string[];
  framework: string[];
  assets: string[];
  trustBoundaries: string[];
  attacker: string[];
  targetLevel: 'L1' | 'L2' | 'L3';
  path: Array<{ knowledgeId: string; why: string }>;
  notes: string[];
}

const WEB_PATH: Array<{ knowledgeId: string; why: string }> = [
  { knowledgeId: 'doctrine/secrets-management', why: 'Sır sızıntısı en ucuz ve en yaygın ilk adımdır.' },
  { knowledgeId: 'doctrine/authorization', why: 'Statik olarak denetlenemeyen ama en sık istismar edilen katman.' },
  { knowledgeId: 'doctrine/session-and-cookies', why: 'Oturum çalınması, yetkilendirmeyi baypas etmenin en kısa yolu.' },
  { knowledgeId: 'web/security-headers-csp', why: 'XSS ve çerçeveleme savunmasının taşıyıcısı.' },
  { knowledgeId: 'web/cors-and-cross-origin', why: 'Tarayıcıdan çağrılan API\'nin güven sınırı.' },
  { knowledgeId: 'doctrine/transport-security', why: 'Aradaki her düğüm, şifrelenmemiş trafiği okuyabilir.' },
  { knowledgeId: 'doctrine/supply-chain', why: 'Kendi kodunuz kadar bağımlılıklarınız da sizsiniz.' },
];

const APPLE_PATH: Array<{ knowledgeId: string; why: string }> = [
  { knowledgeId: 'apple/ats-and-networking', why: 'Cihazdan çıkan trafiğin şifreli olması ilk savunma.' },
  { knowledgeId: 'apple/privacy-manifest-and-permissions', why: 'İzin gerekçesi eksikse uygulama çalışma anında sonlanır.' },
  { knowledgeId: 'doctrine/secrets-management', why: 'İstemciye gömülen anahtar, yayınlandığı anda geneldir.' },
];

export async function threatModel(root: string): Promise<ThreatModel> {
  const discovery = await discover(root);
  const { kinds, framework } = discovery.project;

  const assets: string[] = [];
  const trustBoundaries: string[] = [];
  const attacker: string[] = [];
  const notes: string[] = [];
  const path: Array<{ knowledgeId: string; why: string }> = [];

  if (kinds.includes('web')) {
    assets.push(
      'kullanıcı hesapları ve oturumları',
      'sunucu tarafı sırlar (API anahtarları, veritabanı kimlik bilgileri)',
      'kullanıcıya ait iş verisi',
    );
    trustBoundaries.push(
      'tarayıcı ↔ sunucu (istemciden gelen her şey düşman girdisidir)',
      'sunucu ↔ üçüncü taraf servisler',
      'derleme zamanı ↔ çalışma zamanı (istemci paketine giren her değer geneldir)',
    );
    attacker.push(
      'kimliği doğrulanmamış internet kullanıcısı',
      'kimliği doğrulanmış ama yetkisiz kullanıcı (en sık gözden kaçan)',
      'depoyu okuyabilen biri (açık kaynak, fork, sızmış yedek)',
    );
    path.push(...WEB_PATH);
  }

  if (kinds.includes('apple')) {
    assets.push(
      'cihazda saklanan kullanıcı verisi (Keychain, dosya sistemi)',
      'uygulama içi kimlik bilgileri ve oturum belirteçleri',
    );
    trustBoundaries.push(
      'uygulama ↔ ağ (ATS bu sınırı korur)',
      'uygulama ↔ işletim sistemi izinleri',
    );
    attacker.push(
      'cihaza fiziksel erişimi olan biri',
      'aynı ağdaki bir saldırgan',
      'uygulamayı tersine mühendislikle inceleyen biri (istemci kodu geneldir)',
    );
    path.push(...APPLE_PATH);
  }

  if (kinds.length === 0) {
    notes.push(
      'Proje tipi tespit edilemedi: bu dizinde `package.json`, `Info.plist` ya da tanınan bir ' +
      'yapılandırma dosyası bulunamadı. Aşağıdaki model geneldir ve projenize uyarlanmalıdır.',
    );
  }

  // L2 varsayılandır: L1 yalnızca güvenlik gereksinimi düşük, veri taşımayan
  // uygulamalar için savunulabilir ve bir tarayıcı bunu bilemez; L3 ise
  // düzenlemeye tabi ya da yüksek değerli sistemler içindir ve o kararı
  // kullanıcı verir, araç değil.
  const targetLevel = 'L2' as const;
  notes.push(
    'Hedef seviye ASVS L2 olarak önerildi. L1, veri taşımayan ve düşük riskli uygulamalar ' +
    'için; L3, düzenlemeye tabi ya da yüksek değerli sistemler için savunulabilir — bu karar ' +
    'sistemi bilen kişinindir, aracın değil.',
  );

  // Aynı bölüm hem web hem apple yolunda geçebilir; sıra korunarak tekilleştirilir.
  const seen = new Set<string>();
  const deduped = path.filter((step) => {
    if (seen.has(step.knowledgeId)) return false;
    seen.add(step.knowledgeId);
    return true;
  });

  return {
    root,
    kinds: [...kinds],
    framework: [...framework],
    assets,
    trustBoundaries,
    attacker,
    targetLevel,
    path: deduped,
    notes,
  };
}
```

- [ ] **Step 4: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/advisory.test.ts`
Expected: PASS (8 test)

- [ ] **Step 5: `index.ts`'e dışa aktarım ve commit**

```ts
export {
  threatModel, deepReviewProtocol, REVIEW_AREAS,
  type ThreatModel, type ReviewProtocol, type ReviewArea,
} from './advisory.js';
```

```bash
git add packages/saglitzsecure/src/advisory.ts packages/saglitzsecure/src/index.ts \
  packages/saglitzsecure/tests/advisory.test.ts
git commit -m "feat(saglitzsecure): threat_model and deep_review_protocol for the area no rule reaches"
```

---

## Task 6: Dört MCP aracı

**Files:**
- Modify: `packages/saglitzsecure/src/mcp.ts`
- Test: `packages/saglitzsecure/tests/mcp.test.ts`

**Interfaces:**
- Consumes: `remediationPlan` (T3), `verifyFixes` (T2), `threatModel`, `deepReviewProtocol`, `REVIEW_AREAS` (T5)
- Produces: `ToolHandlers` dört yeni alanla genişler; `createServer` dört aracı daha kaydeder

- [ ] **Step 1: Başarısız test yaz**

`packages/saglitzsecure/tests/mcp.test.ts` dosyasına ekle:

```ts
describe('remediation_plan', () => {
  it('returns a step per requested finding, ordered', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      '.env': 'STRIPE_SECRET_KEY=sk_live_51HABCDEFGHIJKLMN\n',
    });
    const scan = await handlers.scan_project({ path: root });
    const ids = scan.findings.filter((f) => f.ruleId.startsWith('secret/')).map((f) => f.fingerprint);

    const plan = await handlers.remediation_plan({ path: root, scanId: scan.scanId, findingIds: ids });
    expect(plan.steps.length).toBe(ids.length);
    const orders = plan.steps.map((s) => s.order);
    expect([...orders].sort((a, b) => a - b)).toEqual(orders);
    expect(plan.steps[0]!.rationale.sources.length).toBeGreaterThan(0);
  });

  it('refuses a fingerprint that is not in the scan', async () => {
    const root = await project({ 'package.json': '{}' });
    const scan = await handlers.scan_project({ path: root });
    await expect(
      handlers.remediation_plan({ path: root, scanId: scan.scanId, findingIds: ['deadbeefdeadbeef'] }),
    ).rejects.toThrow(/deadbeef/);
  });
});

describe('verify_fixes', () => {
  it('separates closed, still-open and introduced', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'package-lock.json': '{"lockfileVersion":3}',
      'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';",
    });
    const scan = await handlers.scan_project({ path: root });
    await writeFile(join(root, 'src/a.ts'), 'const k = process.env.KEY;', 'utf8');

    const result = await handlers.verify_fixes({ path: root, scanId: scan.scanId });
    expect(result.closed.some((f) => f.ruleId === 'secret/hardcoded-api-key')).toBe(true);
    expect(result.limitations.length).toBeGreaterThan(0);
  });
});

describe('threat_model', () => {
  it('returns assets, boundaries and a grounded path', async () => {
    const root = await project({ 'package.json': '{"dependencies":{"next":"^16.0.0"}}' });
    const model = await handlers.threat_model({ path: root });
    expect(model.assets.length).toBeGreaterThan(0);
    expect(model.path.every((s) => s.knowledgeId.includes('/'))).toBe(true);
  });
});

describe('deep_review_protocol', () => {
  it('returns a protocol for a covered area', async () => {
    const protocol = await handlers.deep_review_protocol({ area: 'authz' });
    expect(protocol.covered).toBe(true);
    expect(protocol.knowledgeId).toBe('doctrine/authorization');
  });

  it('refuses an uncovered area and lists the covered ones', async () => {
    const protocol = await handlers.deep_review_protocol({ area: 'blockchain' });
    expect(protocol.covered).toBe(false);
    expect(protocol.message).toContain('kapsamda değil');
    expect(protocol.availableAreas.length).toBeGreaterThan(0);
  });
});
```

`writeFile` ve `join` importlarını dosyanın başına ekle.

- [ ] **Step 2: Testi çalıştır, başarısız olduğunu doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/mcp.test.ts`
Expected: FAIL — `handlers.remediation_plan is not a function`

- [ ] **Step 3: `ToolHandlers`'ı genişlet ve dört işleyiciyi ekle**

`packages/saglitzsecure/src/mcp.ts` içinde `ToolHandlers` arayüzüne dört imza ekle ve
`buildToolHandlers`'ın döndürdüğü nesneye dört alan:

```ts
    async remediation_plan(input) {
      return remediationPlan(input.path, input.scanId, input.findingIds);
    },

    async verify_fixes(input) {
      return verifyFixes(input.path, input.scanId);
    },

    async threat_model(input) {
      return threatModel(input.path);
    },

    async deep_review_protocol(input) {
      return deepReviewProtocol(input.area);
    },
```

İşleyiciler ince olmalı: iş mantığı `remediation.ts`, `verify.ts` ve `advisory.ts`'te yaşar.
Bir işleyicinin içine karar koymak, aynı davranışın CLI'dan erişilemez olması demektir.

- [ ] **Step 4: Dört aracı kaydet**

`createServer` içinde, mevcut dördünün yanına. Açıklamalar Türkçe ve **ne zaman**
çağrılacağını söylemeli, yalnızca ne yaptığını değil:

```ts
  server.registerTool('remediation_plan', {
    description:
      'Seçilen bulgular için düzeltme planı üretir: dosya+satır hedefi, bilgi tabanından ' +
      'gelen güvenli yapılandırma, tarihli gerekçe, kırılma riski ve uygulama sırası. ' +
      'Planı Claude uygular; araç hiçbir dosyayı değiştirmez. Uyguladıktan sonra ' +
      '`verify_fixes` çağrılmadan "düzeltildi" denmez.',
    inputSchema: {
      path: z.string().describe('Proje dizininin mutlak yolu'),
      scanId: z.string(),
      findingIds: z.array(z.string()).min(1).describe('Bulguların parmak izleri'),
    },
  }, async (input) => asText(await handlers.remediation_plan(input)));

  server.registerTool('verify_fixes', {
    description:
      'Bir düzeltmeden SONRA çağrılır. Verilen taramayı temel alıp yeniden tarar ve üç kümeyi ' +
      'ayırır: kapanan, kapanmayan, YENİ ORTAYA ÇIKAN. Üçüncüsü, düzeltmenin kendi açtığı ' +
      'açıkları gösterir. Bir bulgu ancak `closed` kümesinde görünürse düzeltilmiş sayılır.',
    inputSchema: { path: z.string(), scanId: z.string() },
  }, async (input) => asText(await handlers.verify_fixes(input)));

  server.registerTool('threat_model', {
    description:
      'Kod yazılmadan ya da denetim yapılmadan önce: projenin varlıklarını, güven sınırlarını, ' +
      'saldırgan modelini ve hedeflenmesi gereken ASVS seviyesini çıkarır. Yol adımlarının her ' +
      'biri bir bilgi bölümüne bağlıdır.',
    inputSchema: { path: z.string() },
  }, async (input) => asText(await handlers.threat_model(input)));

  server.registerTool('deep_review_protocol', {
    description:
      'Motorun ulaşamadığı alanlar için (yetkilendirme, tenant izolasyonu, iş mantığı, oturum) ' +
      'Claude\'a katı bir denetim protokolü verir: hangi dosyalara hangi sırayla bakılacağı ve ' +
      'kanıtsız bulgu yazma yasağı. Bulguları araç değil Claude üretir. Kapsanmayan bir alan ' +
      'için yöntem önermez, kapsamda olmadığını söyler.',
    inputSchema: { area: z.string().describe('authz | tenant | business-logic | session') },
  }, async (input) => asText(await handlers.deep_review_protocol(input)));
```

- [ ] **Step 5: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/mcp.test.ts`
Expected: PASS — mevcut 9 test + 6 yeni

- [ ] **Step 6: Sekiz aracın da listelendiğini elle doğrula**

```bash
npx tsc --build && npx @modelcontextprotocol/inspector node packages/saglitzsecure/dist/mcp.js
```

Sekiz araç görünmeli. Bu adım otomatik test edilmez; doğrulanan şey protokol taşımasıdır.

- [ ] **Step 7: Commit**

```bash
git add packages/saglitzsecure/src/mcp.ts packages/saglitzsecure/tests/mcp.test.ts
git commit -m "feat(saglitzsecure): expose remediation, verification and advisory tools over MCP"
```

---

## Task 7: İki yeni skill

**Files:**
- Create: `skills/remediation/SKILL.md`, `skills/threat-modeling/SKILL.md`
- Modify: `skills/README.md`, `packages/saglitzsecure/tests/skills.test.ts`

**Interfaces:**
- Consumes: sekiz MCP aracının adları, kural kimlikleri, bilgi bölümü kimlikleri
- Produces: iki doğrulanmış skill

Faz 0'ın skill doğrulama testi backtick içindeki her araç adını, kural kimliğini ve bilgi
bölümü kimliğini denetler. Skill'leri **brief'ten değil sevk edilen koddan** yaz: araç
adlarını `mcp.ts`'ten, alanları `REVIEW_AREAS`'tan, bölüm kimliklerini `knowledge/`'dan oku.

- [ ] **Step 1: Doğrulama testini sekiz araca genişlet**

`packages/saglitzsecure/tests/skills.test.ts`'teki `MCP_TOOLS` listesine dördünü ekle ve
skill sayısı iddiasını dörde çıkar:

```ts
const MCP_TOOLS = [
  'scan_project', 'explain_finding', 'security_guide', 'knowledge_freshness',
  'remediation_plan', 'verify_fixes', 'threat_model', 'deep_review_protocol',
];
```

```ts
  it('ships exactly the four phase 1a skills', () => {
    expect(skillFiles().map((s) => s.name).sort())
      .toEqual(['remediation', 'secure-by-default', 'security-audit', 'threat-modeling']);
  });
```

- [ ] **Step 2: Testi çalıştır, iki skill'in eksik olduğunu gör**

Run: `npx vitest run packages/saglitzsecure/tests/skills.test.ts`
Expected: FAIL — dizin listesi iki skill döndürüyor, dört bekleniyor

- [ ] **Step 3: `skills/remediation/SKILL.md` yaz**

```markdown
---
name: remediation
description: Kullanıcı bulunan güvenlik açıklarının düzeltilmesini istediğinde kullanılır — "şunları düzelt", "bunu nasıl kapatırım", bir denetim raporundan sonraki her düzeltme isteği. Düzeltmeyi uygular ve düzeltmenin gerçekten işe yaradığını KANITLAR.
---
```

Gövde şu adımları bu sırayla dayatmalıdır:

1. **Temel taramayı al.** Elde bir `scanId` yoksa önce `scan_project`. Düzeltmeden önceki
   durum kaydedilmeden doğrulama yapılamaz.
2. **Plan iste.** `remediation_plan`, düzeltilecek bulguların parmak izleriyle çağrılır.
   Plan `order` alanına göre sıralıdır ve **o sıra korunur** — `.env`'i `.gitignore`'a
   eklemeden içindeki anahtarı iptal etmek, anahtarın bir sonraki commit'te tekrar sızmasına
   izin verir.
3. **`tailored` alanına bak.** `false` ise önerilen kod geneldir ve projenin kendi yazımına
   uyarlanması gerekir; bunu kullanıcıya söyle ve uyarlamayı sen yap.
4. **Uygula.** Değişiklikleri sen yaparsın; araç hiçbir dosyaya yazmaz.
5. **Doğrula.** `verify_fixes` çağrılır.
6. **Üç kümeyi de aktar.** `closed`, `stillOpen` ve özellikle **`introduced`**.

Gövde ayrıca şu yasakları içermelidir:

- **`closed` kümesinde olmayan bir bulgu için "düzeltildi" denmez.** Motorun o bulguyu artık
  üretmediği gösterilmeden yapılan düzeltme iddiası, kullanıcının kapandığını sandığı bir
  açıkla yaşamasına yol açar.
- **`introduced` kümesi asla atlanmaz**, boş olsa bile "yeni bir açık oluşmadı" diye söylenir.
  Bir düzeltme sıklıkla yeni bir açık açar; bunu göstermeyen bir doğrulama yarımdır.
- **`verify_fixes`'in `limitations` alanı aktarılır** — özellikle yeniden adlandırılan bir
  dosyanın bulgularının hem `closed` hem `introduced` kümesinde görüneceği.

- [ ] **Step 4: `skills/threat-modeling/SKILL.md` yaz**

```markdown
---
name: threat-modeling
description: Bir sistemin neye karşı korunması gerektiğini belirlemek için kullanılır — yeni bir projeye başlarken, bir mimari kararı vermeden önce, ya da "bu sistem yeterince güvenli mi" sorusu sorulduğunda. Kod okumaz; varlıkları, güven sınırlarını ve saldırgan modelini çıkarır.
---
```

Gövde:

1. **`threat_model` çağrılır.** Çıktı varlıkları, güven sınırlarını, saldırgan modelini,
   önerilen ASVS seviyesini ve bilgi bölümlerine bağlı bir yol verir.
2. **Seviye kararı kullanıcınındır.** Araç L2 önerir çünkü sistemin değerini bilemez. L1 mi
   L3 mü olduğunu kullanıcıya sor, varsayma.
3. **Yol adımlarını `security_guide` ile derinleştir.** Her adım bir bölüme bağlıdır.
4. **Motorun ulaşamadığı alanlar için `deep_review_protocol`'e geç.** Tehdit modeli
   yetkilendirme ya da tenant izolasyonu riskini işaret ediyorsa, onlar için ayrı bir
   protokol vardır.

Yasak: **tehdit modeli bir bulgu listesi değildir.** Bu skill hiçbir açığın var olduğunu
iddia etmez; neye bakılması gerektiğini söyler. Bulgu iddiası `scan_project` ya da
`deep_review_protocol` üzerinden, kanıtla gelir.

- [ ] **Step 5: `skills/README.md`'yi güncelle**

Dört skill'i ve hangisinin ne zaman devreye girdiğini listele. Sonraki fazın skill'i
(`apple-app-hardening`, Faz 2) olarak kalır.

- [ ] **Step 6: Testi çalıştır, geçtiğini doğrula**

Run: `npx vitest run packages/saglitzsecure/tests/skills.test.ts`
Expected: PASS

Bir araç adı ya da bölüm kimliği testi kırıyorsa, skill metnindeki adı düzelt — testi değil.

- [ ] **Step 7: Commit**

```bash
git add skills packages/saglitzsecure/tests/skills.test.ts
git commit -m "feat(skills): remediation and threat-modeling skills with reference validation"
```

---

## Task 8: 0.2.0 sürüm turu

**Files:**
- Modify: `packages/core/package.json`, `packages/saglitzsecure/package.json`, `server.json`, `CHANGELOG.md`, `scripts/preflight-release.mjs`, her iki README
- Test: `packages/saglitzsecure/tests/acceptance.test.ts`

- [ ] **Step 1: Kabul testini genişlet**

`acceptance.test.ts`'e Faz 1a'nın uçtan uca kanıtını ekle: bir fixture projede bulgu bulunur,
`remediationPlan` alınır, plandaki değişiklik uygulanır, `verifyFixes` bulgunun `closed`
kümesine düştüğünü gösterir. Ayrıca bir düzeltmenin `introduced` ürettiği senaryo.

```ts
describe('acceptance: the remediation loop closes a real finding', () => {
  it('plans, applies and proves the fix', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'package-lock.json': '{"lockfileVersion":3}',
      'src/pay.ts': "export const KEY = 'sk_live_51HABCDEFGHIJKLMNOPQR';",
    });
    const before = await scanProject({ root });
    await saveScan(root, before);
    const target = before.findings.find((f) => f.ruleId === 'secret/hardcoded-api-key')!;

    const plan = await remediationPlan(root, before.scanId, [target.fingerprint]);
    expect(plan.steps[0]!.rationale.knowledgeId).toBe('doctrine/secrets-management');

    // Planı uygulayan Claude'dur; test onun yerine geçer.
    await writeFile(join(root, 'src/pay.ts'), 'export const KEY = process.env.STRIPE_KEY;', 'utf8');

    const result = await verifyFixes(root, before.scanId);
    expect(result.closed.some((f) => f.fingerprint === target.fingerprint)).toBe(true);
    expect(result.stillOpen.some((f) => f.fingerprint === target.fingerprint)).toBe(false);
  });
});
```

- [ ] **Step 2: Yazma yasağını testle zorla**

```ts
  it('never writes a source file', async () => {
    const root = await project({
      'package.json': '{"dependencies":{"next":"^16.0.0"}}',
      'src/a.ts': "const k = 'sk_live_51HABCDEFGHIJKLMN';",
    });
    const report = await scanProject({ root });
    await saveScan(root, report);
    const before = await readFile(join(root, 'src/a.ts'), 'utf8');

    await remediationPlan(root, report.scanId, [report.findings[0]!.fingerprint]);
    await verifyFixes(root, report.scanId);
    await threatModel(root);

    expect(await readFile(join(root, 'src/a.ts'), 'utf8')).toBe(before);
  });
```

- [ ] **Step 3: Sürümleri 0.2.0'a çıkar**

`packages/core/package.json`, `packages/saglitzsecure/package.json` (hem `version` hem
`dependencies["@saglitz/security-core"]`), ve `server.json`'daki iki sürüm alanı.

- [ ] **Step 4: Preflight'ın sayılarını güncelle**

`scripts/preflight-release.mjs`: bilgi bölümü sayısı 8 → **11**, skill sayısı 2 → **4**.
Bu sayılar kasıtlı olarak sabittir — yeni bir bölüm ya da skill eklemek preflight'ı kırar ve
bu, eklemenin bilinçli bir eylem olmasını sağlar.

- [ ] **Step 5: `CHANGELOG.md`'ye 0.2.0 girdisi**

Dört yeni araç, iki yeni skill, üç yeni bilgi bölümü, ve `Finding.fingerprint`'in **kırıcı
değişiklik** olduğu: `core`'u gömen bir tüketici (SaglitzDesign) sürümü yükseltmeli.

- [ ] **Step 6: Her iki README'yi güncelle**

Sekiz MCP aracı, dört skill, ve remediation döngüsünün nasıl kullanıldığı. `saglitzsecure`
README'sindeki "kapsamaz" bölümü aynen kalır — Faz 1a taint, CVE eşleştirme ya da canlı hedef
testi getirmiyor.

- [ ] **Step 7: Tam koşu ve preflight**

```bash
npx vitest run && npx tsc --build && node scripts/preflight-release.mjs
```

Üçü de yeşil olmalı.

- [ ] **Step 8: Commit**

```bash
git add packages/core/package.json packages/saglitzsecure/package.json server.json \
  CHANGELOG.md scripts/preflight-release.mjs packages/core/README.md \
  packages/saglitzsecure/README.md packages/saglitzsecure/tests/acceptance.test.ts
git commit -m "release: 0.2.0 — the remediation loop"
```

---

## Faz 1a tamamlanma kontrolü

Spec §11'deki dokuz kriterin karşılandığı yer:

| Kabul kriteri (spec §11) | Karşılandığı yer |
|---|---|
| `fingerprintOf` üç kararlılık testini geçer | Task 1, Adım 1–4 |
| SARIF `partialFingerprints` taşır, şema hâlâ geçer | Task 1, Adım 9–10 |
| `verify_fixes` üç kümeyi ayırır, `introduced` gerçek bir gerilemeyi yakalar | Task 2, Adım 1 (üçüncü test) |
| `remediation_plan` kalıbı okuyamadığında bunu söyler — KARŞILANDI. Kalıba UYAN kod üretir — KARŞILANDI (tailoring turu, 0.4.0 sonrası): bilgi belgesi `<!-- idiom: fact=value -->` işaretiyle hangi bloğun hangi `ProjectIdiom` değeri için yazıldığını beyan eder; tam olarak bir beyan projenin taşıdığı değeri adlandırdığında `change.snippet` o bloktur ve `change.snippetSelectedFor` seçimi sürükleyen olguyu söyler. Eşleşme yoksa (ya da birden fazlaysa) bölümün tamamı döner — hiçbir şey "en yakın" diye seçilmez. `tailored`ın anlamı DEĞİŞMEDİ. **ERİŞİM (kriter, spec'in belirttiği vaka için karşılandı; bugün kapsadığı alan bu):** işaretlenmiş tek belge `doctrine/session-and-cookies`, dolayısıyla seçilmiş snippet üretebilen tek kural `config/cookie-missing-secure-httponly-samesite`. Diğer on belge ve geri kalan on dört kural — bütün `secret/*`, `header/*`, `transport/*`, `deps/*`, `config/cors-*` ve Apple kuralları — her projede bölümün tamamını döndürmeye devam eder. Sebep mekanizmanın yetmemesi değil: bir kurala bağlı sekiz belgeden yalnızca biri gerçek kalıp varyantı taşıyor, ve işaret konabilecek tek olgu `cookieApi` — çünkü tek dosya taneli olan o. `framework`/`packageManager`/`headerConfigFile`/`envExampleFile` proje tanelidir ve `IDIOM_FACTS.grain` bunlara işaret konmasını reddeder (proje geneli bir olguyla kod seçmek, depoya uymayan dosyaya yanlış varyantı verir — CORS turunun bedeli). Kalan üç belge (`doctrine/authorization`, `doctrine/tenant-isolation`, `doctrine/business-logic-abuse`) hiçbir kurala bağlı değil; `remediation_plan` onlara zaten hiç ulaşmaz. | Task 3, Adım 5 (kalıp TESPİTİ) + `remediation.test.ts`, "gives two projects that differ only in their cookie API different code" (spec'in kendi örneği: iki proje yalnızca cookie API'siyle ayrışır, snippet'ler FARKLI çıkar) ve `snippet.test.ts` (işaret bütünlüğü, tane kuralı, işaretli belge kümesi) |
| `threat_model` ve `deep_review_protocol` bilgi tabanına bağlı, kapsanmayanı reddeder | Task 5, Adım 1 |
| İki yeni skill referans doğrulamasını geçer | Task 7, Adım 6 |
| Araç `.saglitzsecure/` dışında hiçbir dosyayı değiştirmez | Task 8, Adım 2 |
| `@saglitz/security-core` bağımlılıkları hâlâ yalnızca `zod` | Task 8, Adım 7 (preflight) |
| Preflight 0.2.0'da yeşil | Task 8, Adım 7 |

## Faz 1a'da bilinçli olarak yapılmayanlar

IR üreticisi, TypeScript ön ucu, sembol tablosu, yeni kurallar (hepsi Faz 1b); taint (Faz 3);
yama üretimi ve aracın dosya yazması (kalıcı olarak kapsam dışı, spec §6).

**Honesty pass'te (Task 10) bulunup bilinçli olarak ERTELENEN iki kapasite — ikisi de ayrı bir
tasarım turu istedi, bu dalın sonuna bolt-on edilmedi. Birincisi o turu 0.4.0'dan sonra aldı
ve KAPANDI; ikincisi hâlâ açık:**

- **`change.snippet`in projenin kalıbına göre yazılması** (spec §5.1, kabul kriteri 4'ün
  "uyar" yarısı) — **KAPANDI (tailoring turu, 0.4.0 sonrası).** Erteleme gerekçesi doğruydu:
  gerçek bir uyarlama, `## Correct configuration` bölümünün çoklu varyant taşımasını
  gerektirdi. Çözüm varyantları düz yazıdan TAHMİN etmek değil, belgeye BEYAN ETTİRMEK oldu:
  blok başına bir `<!-- idiom: fact=value -->` işareti (`fact` bir `ProjectIdiom` alanı,
  `value` dedektörün gerçekten üretebildiği bir değer). Tam olarak bir beyan eşleşirse
  `change.snippet` o bloktur ve `change.snippetSelectedFor` seçimi sürükleyen olguyu
  adlandırır; eşleşme yoksa ya da birden fazlaysa davranış bugünküyle aynıdır. Bu turda on
  bir belgeden yalnızca BİRİ işaretlendi: `doctrine/session-and-cookies`. Bariz ikinci aday
  `web/cors-and-cross-origin` fix round 1'de bilinçli olarak İŞARETSİZ bırakıldı — onu
  ayırt edebilecek tek olgu (`framework`) proje geneli, bulgu ise dosya bazında; Express
  sunucusu olan bir Next.js deposunda Express bulgusuna Next.js kodu verilirdi. Mekanizmanın
  sınırı burada: bulgudan daha kaba taneli bir olguyla seçim yapılmaz — bkz. "Uygulama
  sırasında planda düzeltilen kusurlar" #2.
- **Değişikliğin gerçek kırılma riski içeriği.** `RemediationStep.knowledgeLimits` (Faz 1a'da
  `breakingRisk`ten yeniden adlandırıldı) bilgi bölümünün `## Sınırlar` başlığını taşır — bu,
  belgenin KENDİ epistemik sınırıdır, "bu değişiklik neyi bozabilir ve nasıl doğrulanır"
  sorusunun cevabı DEĞİLDİR. Bu soru Faz 1a'da park edilmişti (Task 3 → Task 6 dispatch'i,
  bkz. `progress.md` "KONTROLÖR HATASI #2") ve remedy hiçbir dispatch'e girmedi; içerik hâlâ
  yazılmadı. Gerçek içerik, her kural ailesi için "bu düzeltme neyi kırabilir" ve "kırıldığını
  nasıl anlarsın" sorularının ayrı ayrı yazılmasını, muhtemelen kural bazlı (bilgi bölümü
  bazlı değil) yeni bir alan olmasını gerektirir — bilgi bölümlerindeki `## Sınırlar` bu işi
  yapamaz, çünkü bölüm başına tektir ve kuralın DEĞİL belgenin sınırını anlatır.

## Uygulama sırasında planda düzeltilen kusurlar

Bu tablo kalıcıdır. Planın KENDİ kodunda, uygulama sırasında bulunan kusurları kaydeder —
planı gelecekte okuyanın, buradaki kodu doğrulanmış varsayıp körlemesine kopyalamaması için.

| # | Görev | Kusur | Düzeltme |
|---|---|---|---|
| 1 | T3 | `detectIdiom` çerez API sayımı alt dize üzerinden yapıyordu: `'res.cookie'`, `'res.cookies.set'` ifadesinin gerçek bir alt dizesi. Bu yüzden Next.js `cookies().set(...)` yazan bir proje aynı anda Express olarak da sayılıyordu. Planın Adım 1'deki KENDİ testi, Adım 3'teki KENDİ koduna karşı düşüyordu. | En uzun eşleşme / sahiplenilmiş aralık yaklaşımı. Yanlış tespit edilen bir kalıp, tespit EDİLEMEYEN kalıptan daha kötüdür: yanlış framework'ün kod parçasını `tailored: true` etiketiyle sevk eder. |
| 2 | T3 | Kabul kriteri 4 (spec §5.1) `remediation_plan`in kodu "projenin kendi kalıbına uydurulmuş" ürettiğini şart koşar — spec'in bu tanım için kullandığı örnek: `res.cookie` yazan bir proje `res.cookie` biçiminde, `cookies().set` yazan `cookies().set` biçiminde plan alır. Şu an ikisi de AYNI planı alıyor: `change.snippet` her zaman bilgi belgesinin `## Doğru yapılandırma` bölümüdür, hangi proje olursa olsun bayt bayt aynıdır (whole-branch review, sha `dc7f03361f46`, iki farklı idiomdaki projede doğrulandı). `tailored`/`idiom` yalnızca "bir gerçek okundu" der, `snippet`i o gerçeğe göre YAZMAZ. Kriteri "kanıtlıyor" görünen test (`remediation.test.ts`, "marks a step tailored...") yalnızca `idiom`un doğru gerçeği taşıdığını sınıyordu; `snippet`e dair tek iddiası `toMatch(/\S/)` — boş olmadığı, projeye uyduğu değil. Yorum bunu "kırılganlık" gerekçesiyle örtüyordu, oysa örttüğü şey kriterin karşılanmamış olmasıydı. | Kapasite bu faz için BOLT-ON edilmedi — ayrı bir tasarım turu gerektirir (snippet'i idiom'a göre yeniden yazmak, bilgi belgesinin `## Doğru yapılandırma` bölümünün tek biçimli olmasına dayanır ve o bölümün framework'e göre çoklu varyant taşıması gerekir). Bunun yerine dürüstlük düzeltildi: tamamlanma kontrolü kriter 4'ün iki yarısını ayırdı ("söyler" karşılandı, "uyar" karşılanmadı), test yorumu ne sınadığını/sınamadığını açıkça yazdı, `change.tailored`/`idiom`ın doc yorumları zaten (Fix round 1'den beri) bu ayrımı taşıyordu — üçüncü belge (plan) tek uyumsuz kalandı. **KAPANIŞ (tailoring turu, 0.4.0 sonrası):** ertelenen tasarım turu yapıldı. Beklenen yol — "bölüm framework'e göre çoklu varyant taşımalı" — doğruydu ama eksikti: varyantlar zaten vardı, MAKİNE OKUNAKLI olan yoktu. Düz yazıyla eşleştirme kasıtla reddedildi (bu depo, tesadüfi metin benzerliğine dayanan bir "yakınlık" sezgiselini bir kez zaten yayınlayıp küratörlü tabloyla değiştirmek zorunda kalmıştı; kullanıcının koduna yapıştıracağı snippet'te aynı bahsi oynamak daha kötüsü olurdu). Bunun yerine belge beyan ediyor: `<!-- idiom: fact=value -->`. Kriteri "kanıtlıyor" görünen eski test yerinde kaldı ama artık ne sınadığını doğru yazıyor; kriteri gerçekten sınayan test spec'in kendi örneği (`remediation.test.ts`, "gives two projects that differ only in their cookie API different code") ve işaretlerin bütünlüğü `snippet.test.ts`'te. **Fix round 1:** `web/cors-and-cross-origin` işareti geri alındı — seçimi sürükleyecek tek olgu (`framework`) proje geneli, bulgu ise dosya bazında, dolayısıyla Express sunuculu bir Next.js deposunda yanlış framework'ün kodu verilirdi; ayrıca işaretler `explain`/`explain_finding`/`security_guide` çıktılarından temizlendi (bu kanallar markdown render etmez). |
