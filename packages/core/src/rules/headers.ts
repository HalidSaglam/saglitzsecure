import { configAnchor } from '../anchor.js';
import { effectiveDirective, extractHeaders, parseCsp, type HeaderName } from '../headers.js';
import type { Rule, RuleContext } from '../registry.js';
import { evidenceAt } from '../text.js';

/**
 * Header'ların yokluğu yereldeki yapılandırmadan çıkarılır. Bir CDN veya ters
 * vekil sunucu bu header'ı ekliyor olabilir ve bu araç oraya bakamaz — bu
 * yüzden "eksik" bulguları `tentative`'dir ve neyi göremediklerini söylerler
 * (spec §5.1). Bir "var" bulgusu ise kaynakta doğrudan görülür: `certain`.
 */
const CANNOT_SEE_RUNTIME = [
  'Bu denetim ağ isteği yapmaz. Header bir CDN, ters vekil sunucu veya barındırma platformu tarafından ekleniyorsa burada görülemez.',
  'Yalnızca tanınan yapılandırma biçimleri okunur: Next.js `headers()`, `vercel.json`, `_headers`, `netlify.toml`, middleware/proxy `set`/`setHeader`/`header` çağrıları ve `helmet()`.',
];

function isWeb(ctx: RuleContext): boolean {
  return ctx.project.kinds.includes('web');
}

interface MissingHeaderSpec {
  id: string;
  title: string;
  header: HeaderName;
  severity: 'high' | 'medium' | 'low';
  cwe: string[];
  asvs: string[];
  knowledgeId: string;
  remediationHint: string;
}

function missingHeaderRule(spec: MissingHeaderSpec): Rule {
  return {
    id: spec.id,
    title: spec.title,
    scope: 'web',
    requires: ['text'],
    knowledgeId: spec.knowledgeId,
    cwe: spec.cwe,
    asvs: spec.asvs,
    run(ctx) {
      if (!isWeb(ctx)) return;
      if (extractHeaders(ctx.files).has(spec.header)) return;

      ctx.report({
        ruleId: spec.id,
        title: spec.title,
        severity: spec.severity,
        confidence: 'tentative',
        evidence: [configAnchor(ctx.files,
          `\`${spec.header}\` header'ı bu projenin yapılandırmasında bulunamadı.`)],
        cwe: spec.cwe,
        asvs: spec.asvs,
        knowledgeId: spec.knowledgeId,
        remediationHint: spec.remediationHint,
        scope: 'web',
        limitations: CANNOT_SEE_RUNTIME,
      });
    },
  };
}

const cspMissing = missingHeaderRule({
  id: 'header/csp-missing',
  title: 'Content Security Policy tanımlı değil',
  header: 'content-security-policy',
  severity: 'high',
  // CWE-1021 (Improper Restriction of Rendered UI Layers or Frames) yalnızca
  // çerçeveleme/clickjacking'i tarif eder; `header/frame-ancestors-missing`
  // için doğru, eksik bir CSP'nin tamamı için değil. Eksik bir CSP, sınıf
  // olarak "koruma mekanizmasının hiç bulunmaması"dır: CWE-693.
  cwe: ['CWE-693'],
  asvs: ['V3.4.3'],
  knowledgeId: 'web/security-headers-csp',
  remediationHint:
    "Sıkı bir CSP ekleyin: `default-src 'self'; object-src 'none'; base-uri 'self'; " +
    "frame-ancestors 'none'`. Satır içi script gerekiyorsa `'unsafe-inline'` yerine istek " +
    'başına üretilen bir nonce kullanın. Önce `Content-Security-Policy-Report-Only` ile ' +
    'yayına alıp ihlalleri toplamak, kırılmadan geçiş yapmanın güvenli yoludur.',
});

const hstsMissing = missingHeaderRule({
  id: 'header/hsts-missing',
  title: 'HTTP Strict Transport Security tanımlı değil',
  header: 'strict-transport-security',
  severity: 'medium',
  cwe: ['CWE-319'],
  asvs: ['V3.4.1'],
  knowledgeId: 'web/security-headers-csp',
  remediationHint:
    '`Strict-Transport-Security: max-age=63072000; includeSubDomains; preload` ekleyin. ' +
    'Alt alan adlarının tamamı HTTPS sunmadan `includeSubDomains` eklemeyin — bu, çalışan ' +
    'bir alt alanı erişilemez hale getirir.',
});

const nosniffMissing = missingHeaderRule({
  id: 'header/x-content-type-options-missing',
  title: 'X-Content-Type-Options tanımlı değil',
  header: 'x-content-type-options',
  severity: 'low',
  cwe: ['CWE-430'],
  asvs: ['V3.4.4'],
  knowledgeId: 'web/security-headers-csp',
  remediationHint:
    '`X-Content-Type-Options: nosniff` ekleyin. Tek satırlık bir değişiklik; tarayıcının ' +
    'içerik türünü tahmin etmesini ve bir yüklenen dosyayı script olarak çalıştırmasını engeller.',
});

const UNSAFE_INLINE = "'unsafe-inline'";

/**
 * `'unsafe-inline'`i etkisiz kılan kaynaklar. Tarayıcı bunlardan biri varsa
 * `'unsafe-inline'`ı yok sayar — yani bu birleşim bir açık değil, eski
 * tarayıcılar için bilinçli bir geri düşüştür.
 *
 * `'strict-dynamic'` de aynı gruptadır ve Google'ın önerdiği "Strict CSP"
 * kalıbının parçasıdır (`'nonce-…' 'strict-dynamic' 'unsafe-inline' https:`).
 * Onu saymamak, doğru yapılandırılmış modern bir siteye — üstelik bu dosyanın
 * tek `certain` kuralıyla — yanlış bulgu vermek demekti.
 *
 * Nonce ve hash için en az bir karakter aranır: `'nonce-'` CSP dilbilgisine
 * göre geçerli bir kaynak değildir ve tarayıcı onu yok sayar.
 */
const NEUTRALISES_UNSAFE_INLINE =
  /^'(?:nonce-[A-Za-z0-9+/=_-]+|sha(?:256|384|512)-[A-Za-z0-9+/=_-]+|strict-dynamic)'$/i;

const cspUnsafeInline: Rule = {
  id: 'header/csp-unsafe-inline',
  title: "CSP script-src'te 'unsafe-inline'",
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'web/security-headers-csp',
  cwe: ['CWE-79'],
  asvs: ['V3.4.3'],
  run(ctx) {
    if (!isWeb(ctx)) return;
    const hit = extractHeaders(ctx.files).get('content-security-policy');
    // Değeri okunamayan bir CSP denetlenemez. Bunu bulgu olarak bildirmek
    // tahmin olurdu; sessiz geçmek ise kapsama beyanında zaten görünür.
    if (hit?.value === undefined) return;

    const directive = effectiveDirective(parseCsp(hit.value), 'script-src');
    if (directive === undefined) return;
    if (!directive.some((token) => token.toLowerCase() === UNSAFE_INLINE)) return;
    // Bir nonce, hash veya strict-dynamic varsa modern tarayıcılar
    // `'unsafe-inline'` değerini yok sayar; bu, eski tarayıcılar için
    // bilinçli bir geri düşüş kalıbıdır.
    if (directive.some((token) => NEUTRALISES_UNSAFE_INLINE.test(token))) return;

    // `extractHeaders` `file` alanını yalnızca `ctx.files` üzerinden doldurur,
    // bu yüzden burada bir bulma başarısızlığı yaşanamaz — ve görülemedi diye
    // ham `hit.value`'yu maskesiz basan bir yedek yola hiç gerek yok. Tek yol,
    // tek maskeleme noktasından (`evidenceAt`) geçer.
    const file = ctx.files.find((f) => f.path === hit.file)!;
    const evidence = evidenceAt(hit.file, file.source, indexOfLine(file.source, hit.line),
      "Bu politika satır içi script çalıştırılmasına izin veriyor.");

    ctx.report({
      ruleId: cspUnsafeInline.id,
      title: cspUnsafeInline.title,
      severity: 'high',
      confidence: 'certain',
      evidence: [evidence],
      cwe: cspUnsafeInline.cwe,
      asvs: cspUnsafeInline.asvs,
      knowledgeId: cspUnsafeInline.knowledgeId,
      remediationHint:
        "`'unsafe-inline'` değerini script-src'ten kaldırın. Satır içi script gerekiyorsa her " +
        'istek için rastgele bir nonce üretip hem header\'a hem `<script nonce="…">` etiketine ' +
        'yazın; sabit bir nonce koruma sağlamaz. Üçüncü taraf script\'ler için hash tabanlı ' +
        "(`'sha256-…'`) izin verin.",
      scope: 'web',
    });
  },
};

/**
 * `X-Frame-Options`ın koruma sağlayan tek iki değeri. `ALLOWALL` gibi uydurma
 * değerler hiçbir koruma vermez; `ALLOW-FROM` ise modern tarayıcıların
 * hiçbirinde desteklenmiyor. Header'ın VARLIĞINI koruma saymak, tam da bu
 * durumlarda susmak demekti.
 */
const PROTECTIVE_XFO = /^(?:deny|sameorigin)$/i;

function indexOfLine(source: string, line: number): number {
  const lines = source.split('\n');
  let index = 0;
  for (let i = 0; i < line - 1 && i < lines.length; i += 1) index += lines[i]!.length + 1;
  return index;
}

const frameAncestorsMissing: Rule = {
  id: 'header/frame-ancestors-missing',
  title: 'Çerçeveleme koruması yok (frame-ancestors / X-Frame-Options)',
  scope: 'web',
  requires: ['text'],
  knowledgeId: 'web/security-headers-csp',
  cwe: ['CWE-1021'],
  asvs: ['V3.4.6'],
  run(ctx) {
    if (!isWeb(ctx)) return;
    const hits = extractHeaders(ctx.files);
    const xfo = hits.get('x-frame-options');
    // Değeri okunamıyorsa yargı verilemez — üç-durum doktrini gereği sessiz kal.
    if (xfo !== undefined && xfo.value === undefined) return;
    if (xfo?.value !== undefined && PROTECTIVE_XFO.test(xfo.value.trim())) return;

    const csp = hits.get('content-security-policy');
    // CSP var ama değeri okunamıyorsa `frame-ancestors` içerip içermediği
    // bilinemez. Bilinmeyeni "eksik" saymak, doğru yapılmış işi hata gibi
    // göstermenin en hızlı yoludur.
    if (csp !== undefined && csp.value === undefined) return;
    if (csp?.value !== undefined && parseCsp(csp.value).has('frame-ancestors')) return;

    const note = xfo?.value !== undefined
      ? `\`X-Frame-Options: ${xfo.value.trim()}\` koruma sağlamıyor ve CSP \`frame-ancestors\` yönergesi de yok.`
      : 'Ne CSP `frame-ancestors` yönergesi ne de `X-Frame-Options` header\'ı bulundu.';

    ctx.report({
      ruleId: frameAncestorsMissing.id,
      title: frameAncestorsMissing.title,
      severity: 'medium',
      confidence: 'tentative',
      evidence: [configAnchor(ctx.files, note)],
      cwe: frameAncestorsMissing.cwe,
      asvs: frameAncestorsMissing.asvs,
      knowledgeId: frameAncestorsMissing.knowledgeId,
      remediationHint:
        "CSP'ye `frame-ancestors 'none'` ekleyin (sitenizin başka bir sayfada gömülmesi " +
        "gerekiyorsa `'self'` veya izin verilen kaynak listesi). `X-Frame-Options` eski " +
        'tarayıcılar için ek olarak bırakılabilir ama tek başına yeterli değildir.',
      scope: 'web',
      limitations: CANNOT_SEE_RUNTIME,
    });
  },
};

export const headerRules: Rule[] = [
  cspMissing,
  cspUnsafeInline,
  hstsMissing,
  nosniffMissing,
  frameAncestorsMissing,
];
