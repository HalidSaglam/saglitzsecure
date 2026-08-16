/**
 * Kuralların `asvs` alanlarındaki numaralar bu sürüme aittir. ASVS 5.0.0
 * bölümleri yeniden numaraladı: 4.0.3'teki `V3.4.1` (çerez `Secure` bayrağı)
 * 5.0.0'da HSTS'e denk gelir. Sürümü söylemeyen bir referans, doğru göründüğü
 * hâlde okuyucuyu başka bir gereksinime götürür.
 */
import type { Fingerprint } from './fingerprint.js';

export const ASVS_VERSION = '5.0.0';

export type Severity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type Confidence = 'certain' | 'firm' | 'tentative';
export type Scope = 'web' | 'apple' | 'shared';

export const SEVERITY_ORDER: readonly Severity[] = ['info', 'low', 'medium', 'high', 'critical'];
export const CONFIDENCE_ORDER: readonly Confidence[] = ['tentative', 'firm', 'certain'];

export interface Span {
  file: string;
  startLine: number;
  startColumn: number;
  endLine: number;
  endColumn: number;
}

export interface Evidence {
  file: string;
  line: number;
  column?: number;
  /** Maskelenmiş kaynak alıntısı. Sır değerleri asla tam yazılmaz. */
  excerpt: string;
  note?: string;
}

export interface Finding {
  ruleId: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  /** En az bir kanıt zorunlu — boş dizi tip hatasıdır. */
  evidence: [Evidence, ...Evidence[]];
  cwe: string[];
  asvs: string[];
  knowledgeId: string;
  remediationHint: string;
  scope: Scope;
  /** Kuralın bu bulguyu üretirken göremediği şeyler. */
  limitations?: string[];
  /**
   * Yalnızca `verifyFixes` tarafından eklenir: bu bulgu "kapandı" kümesinde
   * ama kapanışı KANITLANMADI. İki ayrı nedenden gelebilir:
   *
   * 1. Kanıt dosyası hâlâ diskte duruyorken bu taramada okunmadı — kapanış
   *    diskteki dosyanın silinmesiyle değil, tarayıcının artık ona
   *    bakmamasıyla (`.gitignore`, bir dışlama deseni, ...) açıklanıyor
   *    olabilir.
   * 2. Bu bulgunun kuralı bu doğrulama taramasında ÇÖKTÜ
   *    (`coverage.rulesNotRun`, `reason: 'threw'`) — kapanış kuralın
   *    düzeltmeyi görüp onaylamasıyla değil, kuralın hiç ÇALIŞAMAMASIYLA
   *    açıklanıyor olabilir.
   *
   * İkisi de "tarayıcı bu turda bakmayı BAŞARAMADI" durumudur, "baktı ve
   * düzeldiğini gördü" değil — bu yüzden aynı bayrakla işaretlenirler.
   * Hiçbir kural bu alanı kendisi doldurmaz; varlığı tek başına "doğrulama
   * katmanının eklediği bir uyarı" anlamına gelir. Hangi neden(ler)in
   * geçerli olduğu `VerifyResult.limitations`de adıyla anılır (dosya yolu ya
   * da `ruleId`). Saf ekleme: yoksa hep olduğu gibi davranılır.
   */
  notProvenFixed?: true;
  /**
   * Taramalar arası kimlik. Kural tarafından DEĞİL, kayıt defteri tarafından
   * hesaplanır (`registry.ts`) — bu yüzden bir kuralın onu atlaması mümkün
   * değildir; TAZE üretilen hiçbir bulgu parmak izsiz olamaz.
   *
   * Bu, KALICI olarak diskte duran bir raporun her zaman fingerprint'li
   * bulgu taşıyacağını GARANTİ ETMEZ: bu alan `saglitzsecure` 0.2.0'da
   * zorunlu hale geldi, ondan önce yazılmış bir `.saglitzsecure/scans/`
   * dosyasında yoktur. `verify_fixes`, böyle bir dosyayı JSON'dan okuyup
   * sessizce `undefined` bir anahtara çökertmek yerine, `loadScan` bunu
   * yüklerken ("Tarama okunamadı: ...") yüksek sesle reddeder — güvence,
   * tipin kendisinden değil, o çalışma zamanı kapısından gelir.
   */
  fingerprint: Fingerprint;
}

export interface ScannedFile {
  /** Repo köküne göreli, her zaman `/` ayırıcı. */
  path: string;
  source: string;
}

export interface SkippedFile {
  path: string;
  reason: string;
}

export interface ProjectProfile {
  root: string;
  kinds: Array<'web' | 'apple'>;
  framework: string[];
  packageManager?: 'npm' | 'pnpm' | 'yarn' | 'bun';
}

/**
 * Bir kuralın bildirdiği bulgu. Parmak izi kayıt defterinde eklendiği için
 * kural onu taşımaz — ve taşıyamaz.
 */
export type FindingInput = Omit<Finding, 'fingerprint'>;
