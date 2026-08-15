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
   * ama kanıt dosyası hâlâ diskte duruyorken bu taramada okunmadı — yani
   * kapanış diskteki dosyanın silinmesiyle değil, tarayıcının artık ona
   * bakmamasıyla açıklanıyor olabilir. Hiçbir kural bu alanı kendisi
   * doldurmaz; varlığı tek başına "doğrulama katmanının eklediği bir uyarı"
   * anlamına gelir. Saf ekleme: yoksa hep olduğu gibi davranılır.
   */
  notProvenFixed?: true;
  /**
   * Taramalar arası kimlik. Kural tarafından DEĞİL, kayıt defteri tarafından
   * hesaplanır (`registry.ts`) — bu yüzden bir kuralın onu atlaması mümkün
   * değildir ve `verify_fixes` parmak izsiz bir bulguyla karşılaşamaz.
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
