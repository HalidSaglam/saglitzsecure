# Bilgi tabanını tazeleme

Bu dosya, tasarım dokümanının §8.3'ünün ("Tazelik") referans verdiği yenileme
protokolüdür. Elle, periyodik olarak çalıştırılır — bir CI adımı DEĞİLDİR,
çünkü doktrin bilerek canlı çekilmez (§8.3: "Doktrin asla canlı çekilmez —
yavaş değişir ve canlı çekilen doktrin denetlenemez"). Sonucu her zaman bir
paket sürümüyle birlikte yayınlanır, böylece "bu tavsiye ne zaman doğrulandı"
sorusunun cevabı `npm` sürüm geçmişinde de izlenebilir kalır.

Ne zaman çalıştırılır: her yayından önce (bkz. `RELEASING.md`), ayrıca
`confidence: volatile` işaretli herhangi bir bölüm 90 günü (`VOLATILE_MAX_AGE_DAYS`,
`packages/saglitzsecure/src/knowledge.ts`) aştığında — `knowledgeFreshness`
aracı (`npx saglitzsecure knowledge --freshness`) bunu yaşıyla birlikte söyler.

## Örnek olay: ASVS 4.0.3 → 5.0.0 (Faz 0, Task 14/14b)

Bu protokolün var olma sebebi soyut değil; Faz 0'da gerçekleşti ve yakalandı.
Aşağıdaki akış, her bölüm için tekrarlanacak adımların gerçek bir örneğidir.

1. **Plan, ASVS 4.0.3'e göre yazılmıştı.** 15 kuralın `asvs` alanları o sürümün
   madde numaralarını taşıyordu (ör. çerez kuralları için `V3.4.1/.2/.3`).
2. **Bilgi tabanı yazılırken birincil kaynak fetch edildi** — OWASP/ASVS
   deposunun kanonik sayfası açıldı ve o anda güncel sürümün **5.0.0**
   olduğu, 4.0.3'ün artık kullanımda olmadığı görüldü. Bu, hafızadan yazmanın
   değil, kaynağı gerçekten açmanın yakaladığı bir kaymaydı (bkz. §8.2 "Uydurma
   yasağı" — bilinmeyen/eskimiş bir sürümü tahmin etmek, hiç atıf vermemekten
   daha kötüdür).
3. **Basit bir "eski numarayı yeniyle değiştir" YETMEDİ.** ASVS 5.0.0 bölümleri
   yeniden numaralandı: 4.0.3'teki `V6.4.1` ("Secret Management"), 5.0.0'da
   `V6.4.1`'in ait olduğu numara artık "Authentication" anlamına geliyordu.
   Aynı numarayı taşımak, kullanıcıyı **yanlış ama makul görünen** bir
   gereksinime götürecekti — bu, tahmin etmekten de kötü bir hata sınıfı.
4. **Resmî bir eşleme dosyası arandı ve bulundu**: OWASP/ASVS deposundaki
   `mapping_v4.0.3_to_v5.0.0.yml`. On iki referansın tamamı bu dosyaya karşı
   tek tek çevrildi; her çeviri ayrıca 5.0.0'ın gereksinim METNİ kuralın
   gerçekte tespit ettiği şeyle eşleşiyor mu diye bağımsız olarak doğrulandı
   (numaranın eşleşmesi tek başına yeterli değildir — satır yanlış okunduysa
   numara doğru olsa bile atıf yanlış olur).
5. **Sürüm açıkça görünür kılındı**, gizli bir varsayım olarak bırakılmadı:
   `packages/core/src/types.ts` içinde `ASVS_VERSION = '5.0.0'` sabiti
   eklendi ve Markdown/SARIF çıktısında `ASVS 5.0.0 V…` biçiminde render
   edilmeye başlandı — bir sonraki renumbering'de aynı arama tekrar
   gerekeceğini okuyan herkese hatırlatır.
6. **Üç kaynak da beklenenden farklı sürümde alıntılandı**, aynı fetch turunda:
   ASVS (4.0.3 → 5.0.0), SLSA (v1.0 "Retired" → v1.2) ve "RFC 6265bis"
   (aslında hâlâ bir IETF taslağı, resmî bir RFC numarası yok — bu yüzden
   `doctrine/session-and-cookies.md` kaynağı taslak olarak, `datatracker.ietf.org`
   linkiyle atıflandı, uydurma bir RFC numarasıyla değil).

Çıkarım: bir kaynağın "muhtemelen aynıdır" diye atlanması, tam olarak bu
protokolün önlemek için var olduğu hata. Aşağıdaki liste her bölüm için
adım 2'yi (gerçekten fetch et) zorunlu kılar.

## Sekiz bölüm için kontrol listesi

Sekiz bölüm: `apple/ats-and-networking`, `apple/privacy-manifest-and-permissions`,
`web/cors-and-cross-origin`, `web/security-headers-csp`,
`doctrine/secrets-management`, `doctrine/session-and-cookies`,
`doctrine/supply-chain`, `doctrine/transport-security`
(`knowledge/<grup>/<dosya>.md`).

Her bölüm için, sırayla:

- [ ] **Frontmatter'daki her `sources[].url`'i gerçekten aç.** Hafızadan
  "muhtemelen değişmemiştir" denemez — Task 14'te üç kaynaktan üçü de
  değişmişti ve bu yalnızca fetch edildiği için yakalandı.
- [ ] **Sayfa hâlâ 200 dönüyor mu, başlık atıftaki `title` ile eşleşiyor mu?**
  Ölü bir bağlantı ya da başlığı değişmiş bir sayfa, o bölümdeki TÜM diğer
  kaynaklara güveni sarsar (§8.2'deki "kaynak uydurma" kaygısının aynısı).
- [ ] **Standart bir sürüm numarası taşıyorsa (ASVS, SLSA, RFC taslağı vb.),
  kanonik sayfadaki GÜNCEL sürümü doğrula.** Sürüm değiştiyse:
  - Resmî bir eşleme/geçiş dosyası var mı diye ara (ör. `OWASP/ASVS` deposundaki
    `mapping_vX_to_vY.yml`). Varsa madde numaralarını ona göre çevir.
  - Yoksa, madde numarasını TAHMİN ETME — bölümü "atıf gerekiyor, sürüm X'e
    henüz çevrilmedi" notuyla işaretle ve ayrı bir görev olarak aç (Task 14
    ile 14b'nin ayrılmasının nedeni budur: bilgi tabanı dosyası ile kural
    dosyaları [`packages/core/src/rules/`] farklı görevlerdi).
  - Yeni sürüm numarasını kodda render edilen bir yerde açıkça göster
    (`ASVS_VERSION` gibi bir sabit) — sessiz bir sürüm varsayımı bırakma.
- [ ] **Gereksinim METNİNİ kuralla karşılaştır**, yalnızca numarayı değil.
  Numara doğru çevrilmiş olsa bile, o numaranın ARKASINDAKİ gereksinim
  kuralın gerçekte tespit ettiği şeyle örtüşmüyor olabilir (Task 14b'nin
  bağımsız review'ının yaptığı tam olarak buydu).
- [ ] **`updated` tarihini bugüne çevir** — YALNIZCA içerik gerçekten
  değiştiyse veya kaynaklar yeniden doğrulandıysa. "Baktım, değişmemiş"
  bir güncelleme değildir; `checked` tarihi bunun için var.
- [ ] **Her `sources[].checked` tarihini bugüne çevir** — fetch gerçekten
  yapıldıysa (kontrol listesinin ilk maddesi). Fetch edilmeyen bir kaynağın
  `checked` tarihini ilerletmek, protokolün kendisini anlamsızlaştırır.
- [ ] **`confidence` alanını yeniden değerlendir:**
  - Kaynak bu turda değiştiyse (ASVS örneğindeki gibi) ve değişiklik
    öngörülemezdi → `stable`'dan `evolving`'e düşür.
  - Kaynak birkaç yenileme turu boyunca hiç değişmediyse ve yayıncısı
    (RFC, CWE, ASVS gibi) düşük değişim sıklığına sahipse → `evolving`'den
    `stable`'a çıkarmayı değerlendir.
  - Kaynak resmen "taslak"/"draft" ya da hâlâ tartışılıyor durumdaysa
    (`doctrine/session-and-cookies.md`'deki RFC 6265bis gibi) → `volatile`
    kalmalı; 90 günü aşınca `knowledge_freshness` bunu otomatik işaretler.
- [ ] **Gövdedeki altı zorunlu başlığı koru, sırayı bozma**
  (`## Kısa cevap`, `## Neden önemli`, `## Doğru yapılandırma`,
  `## Sık yapılan hatalar`, `## Sınırlar`, `## Kaynaklar`) — bu sıra
  `packages/saglitzsecure/tests/knowledge.test.ts`'te `headingsOf()` ile
  denetlenir; bir başlık eksik ya da sırası bozuksa `npm test` bunu
  kendiliğinden yakalar.
- [ ] **`## Kaynaklar` bölümünün frontmatter'daki her `url`'i hâlâ içerdiğini
  doğrula** — bu da testle denetlenir (`names every frontmatter source inside
  the Kaynaklar section`), ama elle gözden geçirirken metnin URL'i doğru
  bağlamda andığından emin ol.
- [ ] **`## Sınırlar` bölümünün hâlâ somut olduğunu doğrula** — "bu tavsiye
  bazı durumlarda geçerli olmayabilir" gibi kaçamak bir cümleye
  daralmadığından emin ol (test 400 karakter + 2 cümle tabanı zorunlu kılar,
  ama bu bir alt sınır, üslup denetimi değildir).

## Turu bitirme

- [ ] `npx vitest run` — bilgi tabanı bütünlük testleri (`knowledge.test.ts`,
  `knowledge-integrity.test.ts`) hâlâ yeşil.
- [ ] Değişen her bölüm için commit mesajında **hangi kaynağın hangi sebeple**
  değiştiğini yaz (ör. "ASVS 4.0.3 → 5.0.0, bölümler yeniden numaralandı") —
  bir sonraki turu çalıştıracak kişi (muhtemelen yine sen, altı ay sonra)
  neyin zaten kontrol edildiğini bilmeli.
- [ ] `npx saglitzsecure knowledge --freshness` çalıştır ve çıktıyı gözden
  geçir — hiçbir bölüm beklenmedik şekilde `volatile` + 90 günü aşmış
  görünmemeli.
- [ ] Sonucu bir paket sürümüyle birlikte yayınla (bkz. `RELEASING.md`) —
  bilgi tabanı tek başına yayınlanmaz, `saglitzsecure`'un bir sonraki
  sürümüyle birlikte gider.
