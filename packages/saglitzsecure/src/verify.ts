import { stat } from 'node:fs/promises';
import { resolve, sep } from 'node:path';
import { hasRuleFailure, type CoverageStatement, type Finding } from '@saglitz/security-core';
import { scanProjectInternal, type ScanOptions } from './scan.js';
import { loadScan, saveScan } from './scanstore.js';

export interface VerifyResult {
  baselineScanId: string;
  currentScanId: string;
  /**
   * Temel taramada vardı, artık yok. "Düzeltildi" YALNIZCA buradan söylenir —
   * ama tek başına yeterli DEĞİLDİR: bir bulgu `notProvenFixed` işaretiyle
   * geldiyse (kanıt dosyası bu taramada okunmadı ama diskte duruyor) ya da
   * `coverage`ta ait olduğu kural çökmüşse (`hasRuleFailure`), buradaki
   * varlığı bir kapanış KANITI değil, tarayıcının artık bakmadığının
   * işaretidir. `limitations` her iki durumu da adıyla anar.
   */
  closed: Finding[];
  /** İkisinde de var. */
  stillOpen: Finding[];
  /** Temel taramada yoktu, şimdi var — düzeltmenin kendi açtığı açıklar burada. */
  introduced: Finding[];
  limitations: string[];
  /**
   * Doğrulama taramasının (temel değil, BU taramanın) tam kapsama beyanı.
   * `scan_project` bunu her zaman döner; `verify_fixes` de aynı şeffaflığı
   * borçludur — aksi hâlde çağıran, `coverage.rulesNotRun`u (`reason:
   * 'threw'`, tam olarak `hasRuleFailure`'ın CLI çıkış kodu için baktığı
   * alan) kendi kontrol edemez.
   */
  coverage: CoverageStatement;
}

/**
 * Doğrulamanın kendi sınırları. Her sonuçta bulunur: bir doğrulama aracının
 * ne göremediğini söylememesi, doğrulamanın kendisini bir iddiaya çevirir.
 *
 * Sürüm farkı burada ARTIK genel bir "olabilir" varsayımı olarak yer almaz
 * (fix round 1'in bulduğu çakışma): `verifyFixes` `tool.version`ı gerçekten
 * KARŞILAŞTIRIYOR (aşağıda) ve yalnızca gerçekten farklıysa, gerçek sürüm
 * numaralarını adıyla anan bir satır ekliyor. Bunu HER sonuca sabit bir
 * hipotez olarak eklemek, tam eşleşen sürümlerde bile aracın ZATEN çözdüğü
 * bir şüpheyi yeniden uyandırırdı; farklıyken de aynı bilgiyi iki kez, biri
 * genel biri somut, vermiş olurduk.
 */
const LIMITATIONS: readonly string[] = [
  'Parmak izi dosya yolunu içerir: yeniden adlandırılan bir dosyanın bulguları "kapandı" ve "yeni ortaya çıkan" olarak İKİ kez görünür.',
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

/**
 * Temel taramanın `scanOptions`ını (`target`, `exclude`, `maxFileBytes`)
 * doğrulama taraması için bir `ScanOptions`a çevirir. Temel tarama bu alanı
 * taşımıyorsa (bu düzeltmeDEN ÖNCE yazılmış bir rapor) `undefined` döner —
 * varsayılan (tam kapsamlı) bir tarama yapılır, ama bunu SESSİZCE yapmayız:
 * çağıran `limitations`e bir uyarı ekler (bkz. `verifyFixes`).
 */
function verifyOptionsFor(
  root: string,
  baseline: { scanOptions?: { target: 'auto' | 'web' | 'apple'; exclude: string[]; maxFileBytes?: number } },
): ScanOptions {
  if (baseline.scanOptions === undefined) return { root };
  return {
    root,
    target: baseline.scanOptions.target,
    exclude: baseline.scanOptions.exclude,
    ...(baseline.scanOptions.maxFileBytes === undefined
      ? {}
      : { maxFileBytes: baseline.scanOptions.maxFileBytes }),
  };
}

export async function verifyFixes(root: string, baselineScanId: string): Promise<VerifyResult> {
  const baseline = await loadScan(root, baselineScanId);
  // Temel tarama `exclude`/`target` ile daraltılmış bir kapsamda alındıysa,
  // doğrulama taraması da AYNI kapsamla yapılır — yoksa temel taramanın
  // bilinçli olarak dışladığı/dışında bıraktığı her şey bu turda "introduced"
  // gibi görünür (ör. bir `--exclude` kullanıcısına, fixi hiç açmadığı bir
  // açığın kendi düzeltmesinin açtığı söylenir).
  const { report: current, scannedFiles } = await scanProjectInternal(verifyOptionsFor(root, baseline));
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

  // Bir kural bu doğrulama taramasında ÇÖKTÜYSE (`coverage.rulesNotRun`,
  // `reason: 'threw'`), o kurala ait "kapandı" bulguları da aynı "ben artık
  // bakmadım" durumundadır — kural düzeltmeyi görüp onayladığı için değil,
  // hiç ÇALIŞAMADIĞI için `after` haritasında yoklar. CLI bunu
  // `hasRuleFailure` ile çıkış kodu 2 yapar (spec); `verify_fixes` aynı
  // sinyali sessizce yutup "kapandı" demeye devam edemez — "izlemeyi
  // bıraktım" durumu, `notProvenFixed`'in zaten ele aldığı durumla AYNI
  // muameleyi görür.
  const crashedRuleIds = hasRuleFailure(current)
    ? new Set(current.coverage.rulesNotRun.filter((d) => d.reason === 'threw').map((d) => d.ruleId))
    : new Set<string>();
  const affectedByCrash = new Set<string>();
  if (crashedRuleIds.size > 0) {
    for (let i = 0; i < closed.length; i += 1) {
      const finding = closed[i]!;
      if (!crashedRuleIds.has(finding.ruleId)) continue;
      affectedByCrash.add(finding.ruleId);
      if (finding.notProvenFixed !== true) closed[i] = { ...finding, notProvenFixed: true };
    }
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
  if (affectedByCrash.size > 0) {
    const ruleList = [...affectedByCrash].sort().map((id) => `\`${id}\``).join(', ');
    limitations.push(
      `Şu kurallar bu doğrulama taramasında ÇÖKTÜ ve hiç çalışmadı: ${ruleList}. Bu kurallara ` +
        'ait "kapandı" bulgular düzeltildikleri KANITLANMADI için değil, tarayıcı bu turda o ' +
        'kuralı hiç ÇALIŞTIRAMADIĞI için görünmüyor olabilir — `coverage.rulesNotRun`a bakın.',
    );
  }
  if (baseline.scanOptions === undefined) {
    limitations.push(
      'Temel tarama bu düzeltmeDEN ÖNCEKİ bir sürümle alınmış ve hangi `target`/`exclude` ' +
        'seçenekleriyle çalıştığını taşımıyor. Bu doğrulama taraması bu yüzden VARSAYILAN ' +
        '(tam kapsamlı) ayarlarla yapıldı: temel tarama daraltılmış bir kapsamda (`--exclude` ' +
        'ya da belirli bir `target`) alındıysa, `introduced` kümesindeki bulgular gerçekte yeni ' +
        'değil, yalnızca temel taramanın BAKMADIĞI yerler olabilir.',
    );
  }
  if (baseline.tool.version !== current.tool.version) {
    limitations.push(
      `Temel tarama saglitzsecure ${baseline.tool.version} ile alınmış, bu doğrulama ise ` +
        `${current.tool.version} ile yapıldı. Sürümler arasında kural kümesi ya da parmak izi ` +
        'hesaplaması değiştiyse iki farklı ölçüt karşılaştırılıyor olabilir.',
    );
  }

  // H1 kalıntı 1 (fix round 1): `scanOptions.exclude` yalnızca ÇAĞRININ kendi
  // `--exclude` argümanını taşır — `.saglitzsecureignore` her taramada
  // KASITLI olarak diskten yeniden okunur (dosya değişebilir, tarama zamanı
  // sabit bir kopya yanlış olurdu). Ama bu, dosyanın temel tarama ile bu
  // tarama ARASINDA daraltıldığı (bir desen SİLİNDİĞİ) durumu sessiz bırakır:
  // hiçbir kaynak dosya değişmeden, sadece `.saglitzsecureignore` boşaltılarak
  // önceden dışlanmış bir dosya yeniden taranır ve içindeki bulgu
  // "introduced" gibi görünür — H1'in ta kendisi, `scanOptions`ın kapsamadığı
  // TEK dışlama kaynağından. Bir desenin EKLENMESİ zaten stale-file yoluyla
  // yakalanır (bulgu `notProvenFixed` ile `closed`'a düşer); yalnızca
  // GENİŞLEME (bir desenin kaldırılması) sessizdir.
  const widenedExclusions = baseline.coverage.excluded.patterns.filter(
    (p) => !current.coverage.excluded.patterns.includes(p),
  );
  if (widenedExclusions.length > 0) {
    const patternList = widenedExclusions.sort().map((p) => `\`${p}\``).join(', ');
    limitations.push(
      `Temel taramada dışlanan şu desenler bu taramada artık dışlı değil: ${patternList}. ` +
        'Bu genellikle `.saglitzsecureignore` iki tarama arasında değiştirildiği anlamına gelir ' +
        '— hiçbir kaynak dosya değişmemiş olabilir. Bu desenlere uyan dosyalardaki bulgular ' +
        '`introduced` görünebilir; bu, düzeltmenin AÇTIĞI bir açık değil, kapsamın GENİŞLEMESİ olabilir.',
    );
  }

  return {
    baselineScanId,
    currentScanId: current.scanId,
    closed,
    stillOpen,
    introduced,
    limitations,
    coverage: current.coverage,
  };
}
