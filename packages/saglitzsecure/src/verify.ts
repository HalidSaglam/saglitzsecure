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

  return {
    baselineScanId,
    currentScanId: current.scanId,
    closed,
    stillOpen,
    introduced,
    limitations: [...LIMITATIONS],
  };
}
