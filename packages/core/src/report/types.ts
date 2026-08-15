import type { Finding, ProjectProfile, Severity, SkippedFile } from '../types.js';
import type { RuleDiagnostic } from '../registry.js';
import { SEVERITY_ORDER } from '../types.js';

/**
 * Her raporda yer alan, koşudan bağımsız doğru olan uyarılar. Bir güvenlik
 * aracının en tehlikeli hata modu bakmadığı yeri bakmış gibi göstermektir
 * (spec §9), ve bu notlar o boşluğu okunur hale getirir.
 */
export const STANDING_COVERAGE_NOTES: readonly string[] = [
  'Bu denetim ağ isteği yapmaz. Bir CDN veya ters vekil sunucu tarafından eklenen güvenlik header’ları görülemez; `header/*` bulguları yalnızca depodaki yapılandırmayı yansıtır.',
  'Yapılandırma dosyaları metin olarak okunur, çalıştırılmaz. Çalışma anında hesaplanan değerler görülemez.',
  'Bu sürüm veri akışı (taint) analizi yapmaz; girdiden tehlikeli hedefe uzanan zincirler değerlendirilmemiştir.',
  'Bulgular test ve fixture dosyalarını da kapsar: bu sürüm, kasıtlı olarak güvensiz bir örnek ile gerçek bir açığı ayırt edemez. CI eşiklerinizi buna göre belirleyin.',
];

export interface CoverageStatement {
  scannedFileCount: number;
  skipped: SkippedFile[];
  rulesNotRun: RuleDiagnostic[];
  ranRuleIds: string[];
  notes: string[];
  /**
   * Kullanıcının kendi tercihiyle dışladığı dosyalar. Aracın kendi kararıyla
   * atladığı dosyalardan (`skipped`) ayrı tutulur: biri kullanıcının bilinçli
   * bir kararı, diğeri aracın sınırı. İkisi de görünür olmalı, ama karıştırmak
   * kullanıcının kendi kararını aracın eksikliği gibi gösterir.
   */
  excluded: { count: number; patterns: string[] };
}

export interface ScanReport {
  scanId: string;
  tool: { name: string; version: string };
  startedAt: string;
  root: string;
  project: ProjectProfile;
  findings: Finding[];
  counts: Record<Severity, number>;
  coverage: CoverageStatement;
  /**
   * Bu taramayı üreten çağrının kendi `target`/`exclude`/`maxFileBytes`
   * seçenekleri. `verifyFixes` doğrulama taramasını AYNI yapılandırmayla
   * tekrarlamak için bunu okur (bkz. `verify.ts`) — yoksa `exclude`, `target`
   * ya da `maxFileBytes` verilen bir temel tarama, tam varsayılan bir
   * taramayla karşılaştırılır ve temel taramanın bilinçli olarak dışarıda
   * bıraktığı her şey "introduced" gibi görünür. Bu alan bu düzeltmeDEN ÖNCE
   * yazılmış raporlarda YOKTUR (`undefined`); `verifyFixes` bunu bir hataya
   * çevirmez, eldekiyle karşılaştırır ve `limitations`e açık bir uyarı ekler.
   *
   * `maxFileBytes` yalnızca çağıran onu AÇIKÇA verdiyse mevcuttur (fix round
   * 1'in H1 kalıntı 2 notu): dolduruluyor olsa bile `undefined` bırakılması,
   * "bu tarama varsayılan boyut sınırıyla alındı" ile "bu alan bu düzeltmeden
   * önceki bir sürümden geldiği için bilinmiyor" arasındaki farkı `exclude`/
   * `target`'ın aksine kaybeder — ama `verifyOptionsFor` `undefined`ı
   * `scanProjectInternal`e hiç geçirmediği için davranış her iki durumda da
   * aynıdır (paket varsayılanı kullanılır).
   *
   * `exclude`, `.saglitzsecureignore`'u KAPSAMAZ: o dosya her taramada
   * diskten yeniden okunur (kasıtlı — bkz. `verify.ts`'teki
   * `excluded.patterns` karşılaştırması), bu alan yalnızca çağrının kendi
   * `exclude` argümanını taşır.
   */
  scanOptions?: { target: 'auto' | 'web' | 'apple'; exclude: string[]; maxFileBytes?: number };
}

export function countBySeverity(findings: readonly Finding[]): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] += 1;
  return counts;
}

export interface ExitCodeOptions {
  failOn: Severity;
  /**
   * `tentative` bulgular varsayılan olarak kapıyı kapatmaz: motorun
   * "göremediğim bir bağlam bunu geçersiz kılabilir" dediği bir şey,
   * kimsenin derlemesini sessizce kırmamalıdır (spec §5.1).
   */
  includeTentative?: boolean;
}

export function exitCodeFor(report: ScanReport, opts: ExitCodeOptions): 0 | 1 {
  const threshold = SEVERITY_ORDER.indexOf(opts.failOn);
  const includeTentative = opts.includeTentative ?? false;

  for (const f of report.findings) {
    if (!includeTentative && f.confidence === 'tentative') continue;
    if (SEVERITY_ORDER.indexOf(f.severity) >= threshold) return 1;
  }
  return 0;
}

/**
 * Bir kuralın çökmesi bir araç hatasıdır: o alan denetlenmemiştir ve sonucu
 * "temiz" sayılamaz. `missing-capability` ise aracın dürüstçe "bu sürümde yok"
 * demesidir — beklenen bir kapsam daralması, hata değil.
 */
export function hasRuleFailure(report: ScanReport): boolean {
  return report.coverage.rulesNotRun.some((d) => d.reason === 'threw');
}
