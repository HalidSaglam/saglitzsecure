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
  'Parmak izi maskelenmiş kanıt üzerinden hesaplanır: bir sırrın DEĞERİ değişse de maskelenmiş hâli aynı kalabilir. Sırrı döndürmek ama sabit yazılı bırakmak bulguyu KAPATMAZ — doğrusu budur, çünkü sorun anahtarın kendisi değil, sabit yazılmış olmasıdır.',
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

  // "Kapandı" yalnızca tarama arasında bulgunun kaybolduğunu söyler; NEDENİNİ
  // söylemez. Dosya gerçekten silindiyse bu doğrudur. Ama dosya diskte
  // duruyorken bu taramada okunmadıysa (`.gitignore`'a eklendi, bir dışlama
  // desenine uydu, sembolik bağlantıya döndü, boyut sınırını aştı...) — o
  // zaman tarayıcı hiçbir şey KANITLAMADI, sadece bakmayı bıraktı. Bu ayrım
  // ikinci bir proje taramasıyla değil, `current`in zaten taşıdığı
  // `coverage.skipped` listesiyle yapılır: o liste "diskte var ama bu
  // taramada okunmadı" dosyaların TAMAMINI, sebebiyle birlikte içerir.
  const notScanned = new Set(current.coverage.skipped.map((s) => s.path));
  const staleFiles = new Set<string>();
  for (let i = 0; i < closed.length; i += 1) {
    const finding = closed[i]!;
    const hitFiles = finding.evidence.map((e) => e.file).filter((file) => notScanned.has(file));
    if (hitFiles.length === 0) continue;
    for (const file of hitFiles) staleFiles.add(file);
    // Saf ekleme: yalnızca `notProvenFixed` alanı eklenir, başka hiçbir şey
    // değişmez. Bulgu nesnesi değiştirilir (mutasyon değil, yeni nesne) ki
    // `baseline.findings`'teki paylaşılan referans kirlenmesin.
    closed[i] = { ...finding, notProvenFixed: true };
  }

  const limitations = [...LIMITATIONS];
  if (staleFiles.size > 0) {
    const fileList = [...staleFiles].sort().map((f) => `\`${f}\``).join(', ');
    limitations.push(
      `Şu dosyalar hâlâ diskte duruyor ama bu taramada okunmadı: ${fileList}. ` +
        'Buradaki bulgular bu yüzden "kapandı" olarak listeleniyor ama düzeltildikleri KANITLANMADI — ' +
        'tarayıcı dosyayı silinmiş bulduğu için değil, artık ona bakmadığı için (ör. `.gitignore`\'a ' +
        'eklendi, bir dışlama desenine uydu) bulguyu bir daha görmedi.',
    );
  }

  return {
    baselineScanId,
    currentScanId: current.scanId,
    closed,
    stillOpen,
    introduced,
    limitations,
  };
}
