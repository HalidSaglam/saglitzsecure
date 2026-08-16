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
    /**
     * Bilgi tabanının kanonik güvenli yapılandırması — bilgi bölümünün `## Correct
     * configuration` başlığı, OLDUĞU GİBİ. Projenin kalıbına göre YAZILMAZ: aynı kural için
     * her projede bayt bayt aynıdır, `tailored: true` olsa bile. Snippet'i projenin kendi
     * yazımına (framework, mevcut yapılandırma dosyası, çerez API'si) uyarlamak burada
     * DEĞİL, uygulayan tarafından (bkz. `tailored`/`idiom`) elle yapılır — bu fitting
     * Faz 1a'da bilinçli olarak ERTELENDİ, bkz. spec §5.1 ve plan'ın "Faz 1a'da bilinçli
     * olarak yapılmayanlar" bölümü.
     */
    snippet: string;
    /**
     * Bu alan yalnızca şunu iddia eder: proje hakkında en az bir GERÇEK vakıa
     * okundu ve o vakıa(lar) `idiom`da listeleniyor. "Snippet bu projeye tam
     * oturur" DEMEZ — o iddia için `idiom`un içeriğine bakılmalıdır. `idiom`
     * boşken bu alan asla `true` olamaz (bkz. `applyTailoredInvariant`);
     * dolayısıyla bu alan `idiom`dan ayrı sunulmamalı — biri diğerinin kanıtıdır.
     */
    tailored: boolean;
    /** `tailored` iddiasının kanıtı: okunan (ya da okunamadığı için boş kalan) gerçek proje vakıaları. */
    idiom: string[];
  };
  rationale: {
    knowledgeId: string;
    updated: string;
    sources: KnowledgeSource[];
    text: string;
  };
  /**
   * Bilgi bölümünün `## Limits` başlığı altındaki metin — bölümün KENDİ kapsamının nerede
   * bittiğini anlatır (ör. hangi anahtarların tasarım gereği genel olduğu, bir kilit dosyasının
   * neyi garanti ETMEDİĞİ, HSTS `preload`in geri alınamazlığı).
   *
   * Bu alan bu DEĞİŞİKLİĞİN neyi bozabileceğini ya da bunu nasıl doğrulayacağınızı SÖYLEMEZ —
   * böyle bir analiz bu sürümde yoktur. Adı bunu ima ederdi (`breakingRisk`), bu yüzden Faz 1a
   * onaylama turunda `knowledgeLimits` olarak yeniden adlandırıldı; içerik değişmedi, yalnızca
   * adı artık taşıdığı şeyi söylüyor.
   */
  knowledgeLimits: string;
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

/**
 * Bilgi belgesinden bir bölümü çıkarır. Bulunamazsa boş döner — uydurmaz.
 *
 * `knowledge-integrity.test.ts`'teki `headingsOf` ile aynı iki kural burada
 * da geçerlidir: arama SATIR BAŞINA demirlenir (bir örnekte ya da bir iç
 * bağlantıda geçen başlık metni eşleşmez) ve kod çitleri (```) içindeki
 * `## `-şeklindeki satırlar başlık SAYILMAZ — aksi hâlde bölüm bir çitin
 * ortasında kesilir ve kapatılmamış bir kod çiti "güvenli kod" diye sunulur.
 */
export function sectionOf(body: string, heading: string): string {
  const lines = body.split('\n');
  let inFence = false;
  let start = -1;
  let end = lines.length;

  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i]!;
    if (line.trimStart().startsWith('```')) {
      inFence = !inFence;
      continue;
    }
    if (inFence) continue;

    if (start < 0) {
      if (line.trim() === heading) start = i + 1;
      continue;
    }
    if (line.startsWith('## ')) {
      end = i;
      break;
    }
  }

  if (start < 0) return '';
  return lines.slice(start, end).join('\n').trim();
}

/**
 * Kalıbı, kuralın ilgilendiği şeye göre değerlendirir: bir çerez kuralı için projenin çerez
 * yazımının bilinmesi `tailored`ı destekleyen bir gerçektir; bir header kuralı için
 * yapılandırma dosyasının bilinmesi öyle. İlgisiz bir tespit `tailored`ı desteklemez.
 *
 * Bu, yalnızca `tailored`/`idiom` bayrağını besler — `change.snippet`in KENDİSİNİ hiçbir
 * biçimde değiştirmez; snippet her zaman bilgi bölümünün metnidir (bkz. `snippet`in kendi
 * doc yorumu).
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

/**
 * Kuralın ilgilendiği kalıp tespit edildiyse `tailored: true` döner. Bu, snippet'in
 * PROJEYE GÖRE YAZILDIĞI anlamına GELMEZ — yalnızca `idiomFor`ın topladığı gerçeğin bu
 * kuralla ilgili olduğu anlamına gelir (bkz. `RemediationStep.change.snippet`).
 *
 * `secret/*` için özel bir kısayol YOKTUR: `.gitignore`/ortam değişkeni yaklaşımı her
 * projede aynı olsa da, bilgi belgesinin `snippet`i (ör. Next.js'in
 * `NEXT_PUBLIC_` öneki, `app/api/.../route.ts`) framework'e özgü olabilir —
 * o yüzden secret kuralları da diğer her şey gibi genel `framework`
 * denetiminden geçer.
 */
function isTailored(ruleId: string, idiom: ProjectIdiom): boolean {
  if (ruleId.startsWith('config/cookie')) return idiom.cookieApi !== undefined;
  if (ruleId.startsWith('header/')) return idiom.headerConfigFile !== undefined;
  if (ruleId === 'deps/lockfile-missing') return idiom.packageManager !== undefined;
  return idiom.framework.length > 0;
}

/**
 * Bir adım "uyarlandı" derken hiçbir proje gerçeği taşımıyorsa bu bir
 * çelişkidir: uyarlama iddiasının kanıtı olmalıdır. `isTailored`in kural
 * bazlı tablosu ilerleyen kurallarla kayabilir; bu tek yönlü değişmez
 * (invariant) kayamaz — kanıtsız her "uyarlandı" iddiası burada otomatik
 * olarak genele düşer.
 */
export function applyTailoredInvariant(tailored: boolean, facts: readonly string[]): boolean {
  return tailored && facts.length > 0;
}

export async function remediationPlan(
  root: string,
  scanId: string,
  fingerprints: readonly string[],
): Promise<RemediationPlan> {
  const report = await loadScan(root, scanId);
  const byFingerprint = new Map(report.findings.map((f) => [f.fingerprint, f]));

  // Aynı parmak izi çağıran tarafından birden çok kez verilebilir; ilk
  // görülen sıra korunarak tekilleştirilir — aksi hâlde aynı adım ve aynı
  // not birden fazla kez üretilir.
  const uniqueFingerprints = [...new Set(fingerprints)];

  const missing = uniqueFingerprints.filter((fp) => !byFingerprint.has(fp));
  if (missing.length > 0) {
    throw new Error(`Bu taramada bulunmayan parmak izi: ${missing.join(', ')}`);
  }

  const docs = await loadKnowledge(KNOWLEDGE_DIR);
  const discovery = await discover(root);
  const idiom = detectIdiom(discovery.files, discovery.project);

  const notes: string[] = [];
  const steps: RemediationStep[] = [];

  for (const fingerprint of uniqueFingerprints) {
    const finding = byFingerprint.get(fingerprint) as Finding;
    const rule = ruleById.get(finding.ruleId);
    const doc = rule === undefined ? undefined : docs.get(rule.knowledgeId);
    if (rule === undefined || doc === undefined) {
      throw new Error(`\`${finding.ruleId}\` için bilgi bölümü çözülemedi`);
    }

    const facts = idiomFor(finding.ruleId, idiom);
    const tailored = applyTailoredInvariant(isTailored(finding.ruleId, idiom), facts);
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
        snippet: sectionOf(doc.body, '## Correct configuration'),
        tailored,
        idiom: facts,
      },
      rationale: {
        knowledgeId: doc.id,
        updated: doc.updated,
        sources: doc.sources,
        text: sectionOf(doc.body, '## Why it matters'),
      },
      knowledgeLimits: sectionOf(doc.body, '## Limits'),
      order: ORDER[finding.ruleId] ?? DEFAULT_ORDER,
    });
  }

  steps.sort((a, b) => a.order - b.order);
  return { scanId, steps, notes };
}
