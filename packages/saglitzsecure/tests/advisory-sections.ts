/**
 * Hiçbir kurala bağlı olmayan ama kasıtlı olarak var olan bölümler:
 * `deep_review_protocol`, motorun ulaşamadığı alanlar (yetkilendirme, kiracı
 * izolasyonu, iş mantığı istismarı) için bunlara dayanır. Liste açıktır ki
 * yanlışlıkla eklenen bir yetim bölüm hâlâ yakalansın.
 *
 * Kendi dosyasında durur çünkü iki test buna ihtiyaç duyar ve bir testi
 * başka bir testten `import` etmek o dosyanın `describe` bloklarını da
 * içeri alır — süitler ikinci kez çalışır ve sayımlar sessizce şişer.
 * Bu dosya `*.test.ts` deseniyle eşleşmediği için vitest onu toplamaz.
 */
export const ADVISORY_SECTIONS: ReadonlySet<string> = new Set([
  'doctrine/authorization',
  'doctrine/tenant-isolation',
  'doctrine/business-logic-abuse',
]);
