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

## 0.1.0 — 2026-08-14

Faz 0: statik, parser gerektirmeyen güvenlik taraması.

- 15 kural: gömülü sırlar, şifrelenmemiş HTTP adresleri, güvenlik header'ları (CSP, HSTS, X-Content-Type-Options, frame koruması), çerez bayrakları, CORS, kilit dosyası varlığı ve Apple platform yapılandırması (App Transport Security, izin gerekçeleri).
- İki yüz: `saglitzsecure` CLI (`scan`, `explain`, `knowledge --freshness`) ve `saglitzsecure-mcp` MCP sunucusu (`scan_project`, `explain_finding`, `security_guide`, `knowledge_freshness`).
- 8 bölümlük, tarihli ve birincil kaynaklı bilgi tabanı; her kural bir bölüme bağlıdır.
- JSON, Markdown ve şema doğrulanmış SARIF 2.1.0 çıktı biçimleri.
