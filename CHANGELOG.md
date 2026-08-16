# Changelog

## 0.2.0 — 2026-08-15

Faz 1a: düzeltme (remediation) döngüsü. Bir bulguyu bulmak artık son adım değil; araç
planlar, Claude uygular, araç kanıtlar.

- **Kırıcı değişiklik:** `Finding.fingerprint` artık ZORUNLU ve içerik-kararlı bir parmak
  izine geçti (satır numarası yerine kanıt metnine dayanır). `core`'u gömen bir tüketici
  (SaglitzDesign gibi) bu sürüme geçerken kendi sürümünü yükseltmelidir — eski parmak
  izleriyle karşılaştırma yapan hiçbir kod artık aynı sonucu üretmez. Bu, yalnızca API
  tüketicilerini değil, `.saglitzsecure/scans/`'te 0.2.0'dan ÖNCE yazılmış tarama
  dosyalarını da etkiler: `fingerprint`i olmayan bir bulgu taşıyan böyle bir dosya artık
  `loadScan` tarafından ("Tarama okunamadı: ...") yüksek sesle reddedilir — sessizce
  `undefined` anahtarına çökmez.
- Dört yeni MCP aracı (toplam sekiz): `remediation_plan` (bilgi tabanına dayalı düzeltme
  planı üretir, hiçbir dosyaya yazmaz), `verify_fixes` (bir düzeltmeden sonra yeniden tarar;
  `closed`/`stillOpen`/`introduced` kümelerini ayırır), `threat_model` (varlıklar, güven
  sınırları, saldırgan modeli, hedef ASVS seviyesi) ve `deep_review_protocol` (motorun
  ulaşamadığı alanlar — yetkilendirme, tenant izolasyonu, iş mantığı, oturum — için katı bir
  denetim protokolü).
- İki yeni skill (toplam dört): `threat-modeling` ve `remediation`.
- Üç yeni bilgi bölümü (toplam on bir): `threat_model` ve `deep_review_protocol`'ün
  dayandığı, motorun ulaşamadığı alanlara ait doktrin bölümleri.
- `.saglitzsecure/scans/` artık sınırsız büyümüyor: en yeni 20 tarama ve `last-scan.json`'ın
  işaret ettiği tarama tutulur, gerisi otomatik budanır.
- SARIF çıktısı artık `partialFingerprints` taşır; şema hâlâ geçerli.
- `ScanReport` artık `scanOptions` (`target`, `exclude`, `maxFileBytes`) taşır — taramayı
  üreten çağrının kendi seçenekleri. Bu, `--format json` çıktısının şeklini değiştiren
  eklemeli bir alan: `verify_fixes`'in bir temel taramayı AYNI kapsamla yeniden taraması
  için var (bkz. aşağıdaki `verify_fixes` maddesi). Bu alandan ÖNCE yazılmış raporlarda
  `undefined`dir; bu bir hata değildir.
- `verify_fixes` artık temel taramanın `target`/`exclude`/`maxFileBytes` seçeneklerini
  yeniden üretir (daraltılmış bir kapsamla alınan bir temel tarama artık tam varsayılan bir
  taramayla karşılaştırılmaz), çöken bir kuralı (`hasRuleFailure`) `closed` bulgularda
  `notProvenFixed` ile işaretler ve doğrulama taramasının tam `coverage`'ını
  (`VerifyResult.coverage`, eklemeli bir alan) döner. `Finding.notProvenFixed` artık iki
  ayrı nedenden gelebilir — kanıt dosyası bu taramada okunmadı YA DA bulgunun kuralı bu
  taramada çöktü; ikisi de `limitations`de adıyla anılır.
- `security_guide`'ın konu araması artık Türkçe caps-lock girdisini (noktasız `ı` dahil) ve
  aksansız Türkçe sorguları (`kiraci` → `kiracı`) doğru şekilde eşleştirir; kimlik eşleşmesi
  (`availableTopics`teki kimlikler) boşluk ile tire arasında da eşdeğerlik kurar
  (`"tenant isolation"` → `doctrine/tenant-isolation`).
- **Kırıcı değişiklik:** `RemediationStep.breakingRisk` alanı `knowledgeLimits` olarak yeniden
  adlandırıldı. İçerik hiç değişmedi (bilgi bölümünün `## Sınırlar` başlığı, olduğu gibi) —
  yalnızca ad, taşıdığı şeyle eşleşecek şekilde düzeltildi: bu alan değişikliğin neyi
  bozabileceğini ya da nasıl doğrulanacağını hiçbir zaman söylemedi, bilgi belgesinin kendi
  kapsamının nerede bittiğini söyledi. Gerçek bir "değişiklik şunu bozabilir, şöyle doğrulayın"
  alanı bu sürümde yok; bu, sonraki bir faza bırakılan ayrı bir iş.

## 0.1.0 — 2026-08-14

Faz 0: statik, parser gerektirmeyen güvenlik taraması.

- 15 kural: gömülü sırlar, şifrelenmemiş HTTP adresleri, güvenlik header'ları (CSP, HSTS, X-Content-Type-Options, frame koruması), çerez bayrakları, CORS, kilit dosyası varlığı ve Apple platform yapılandırması (App Transport Security, izin gerekçeleri).
- İki yüz: `saglitzsecure` CLI (`scan`, `explain`, `knowledge --freshness`) ve `saglitzsecure-mcp` MCP sunucusu (`scan_project`, `explain_finding`, `security_guide`, `knowledge_freshness`).
- 8 bölümlük, tarihli ve birincil kaynaklı bilgi tabanı; her kural bir bölüme bağlıdır.
- JSON, Markdown ve şema doğrulanmış SARIF 2.1.0 çıktı biçimleri.
