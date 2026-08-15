import { stat } from 'node:fs/promises';
import { resolve, sep } from 'node:path';
import type { Finding } from '@saglitz/security-core';
import { scanProjectInternal } from './scan.js';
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

/**
 * `relPath`'i `root`'a bağlar ve sonucun `root`'un DIŞINA taşmadığını doğrular.
 * `relPath` her zaman kendi temel taramamızın ürettiği bir bulgunun kanıt
 * yoludur (`discover()`'ın yazdığı, göreli, `/` ayırıcılı bir yol) — yani
 * pratikte zaten güvenlidir. Ama bir güvenlik aracının, disk erişiminden önce
 * "bu yol gerçekten proje kökünün içinde mi" diye sormaması savunmasızlık
 * yaratır; bu kontrol o yüzden var, kanıtlanmış bir tehditten değil.
 */
function resolveWithinRoot(root: string, relPath: string): string | undefined {
  const resolvedRoot = resolve(root);
  const resolvedPath = resolve(resolvedRoot, relPath);
  if (resolvedPath !== resolvedRoot && !resolvedPath.startsWith(resolvedRoot + sep)) return undefined;
  return resolvedPath;
}

/**
 * "Silinmiş sayılabilir mi" sorusuna yanıt verir — "var mı" sorusuna değil.
 * `ENOENT` gerçek bir silinmedir: `false` döner, bulgu sessizce `closed`
 * kalır. Başka bir hata (`EACCES`, `ELOOP`, ...) dosyanın var olup olmadığını
 * SÖYLEMEZ; bunu "silinmiş" sayıp uyarıyı bastırmak, bu düzeltmenin tam
 * olarak önlemeye çalıştığı yanlış "kapandı" sinyalinin aynısını üretir. Emin
 * olunamadığında `true` (yani "hâlâ orada olabilir, uyar") tarafına yanılır —
 * kapsam yolu izin hatasına takılırsa bile kullanıcı "kapandı" deyip geçmez.
 */
async function existsOnDisk(root: string, relPath: string): Promise<boolean> {
  const full = resolveWithinRoot(root, relPath);
  // Kök dışına taşan bir yol asla `stat` edilmez (yukarıdaki fonksiyona bakın)
  // — ama bu, dosyanın silindiği ANLAMINA gelmez, yalnızca onu kontrol
  // etmeyi reddettiğimiz anlamına gelir. Aynı "emin değilsen uyar" kuralı
  // burada da geçerli: kapsam dışı bir yol `true` döner.
  if (full === undefined) return true;
  try {
    await stat(full);
    return true;
  } catch (error) {
    return (error as NodeJS.ErrnoException).code !== 'ENOENT';
  }
}

export async function verifyFixes(root: string, baselineScanId: string): Promise<VerifyResult> {
  const baseline = await loadScan(root, baselineScanId);
  const { report: current, scannedFiles } = await scanProjectInternal({ root });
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
  // desenine uydu, silinen dizinle birlikte artık hiç ziyaret edilmiyor...) —
  // o zaman tarayıcı hiçbir şey KANITLAMADI, sadece bakmayı bıraktı.
  //
  // Bunu ikinci bir proje taramasıyla DEĞİL, iki ucuz adımla çözüyoruz:
  // (1) dosya bu taramanın taranan dosya listesinde mi — bu zaten bellekte,
  // yeni bir iş yok; (2) değilse, diskte hâlâ duruyor mu — yalnızca "kapandı"
  // ve taranmamış bulgular için, biri başına tek bir `stat`. Maliyet ağacın
  // boyutuyla değil, `closed` kümesinin boyutuyla ölçeklenir.
  const scannedSet = new Set(scannedFiles);
  const staleFiles = new Set<string>();
  for (let i = 0; i < closed.length; i += 1) {
    const finding = closed[i]!;
    const unscanned = finding.evidence.map((e) => e.file).filter((file) => !scannedSet.has(file));
    if (unscanned.length === 0) continue;

    const stillPresent: string[] = [];
    for (const file of unscanned) {
      if (await existsOnDisk(root, file)) stillPresent.push(file);
    }
    if (stillPresent.length === 0) continue;

    for (const file of stillPresent) staleFiles.add(file);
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
