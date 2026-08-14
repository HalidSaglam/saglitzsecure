# SaglitzSecure Faz 0 — yürütme günlüğü

Bu dosya, Faz 0'ın subagent-driven yürütmesinin ham kaydıdır: her görevin
commit'leri, her incelemenin bulguları ve **kontrolörün kullanıcı adına verdiği
48 karar**, gerekçeleri ve "yanlışsa maliyeti" notlarıyla birlikte.

Kod kaydı git geçmişidir; bu dosya kararların kaydıdır. Plan dosyasının sonundaki
"uygulama sırasında düzeltilen kusurlar" tablosu, buradaki kusurların özetidir.

---

# SDD ledger — plan: docs/superpowers/plans/2026-08-14-saglitzsecure-faz-0.md

Spec: docs/superpowers/specs/2026-08-14-saglitzsecure-design.md (okundu, bağlayıcı otorite)
Branch: faz-0 (master'dan ayrıldı)

Ruling: İzole çalışma alanı olarak worktree yerine `faz-0` dalı kullanıldı — depo greenfield,
paralel iş yok, ve worktree `npm install` ağacını gereksiz yere ikizlerdi. Yanlışsa maliyeti:
paralel bir oturum açılırsa çakışma riski; o noktada worktree'ye taşımak tek komut.

## Ön-uçuş taraması

### Görev çiftleri (paylaşılan dosya / arayüz)

| Üreten → Tüketen | Ne | Bulgu |
|---|---|---|
| T1 → T2 | `Finding`, `ScannedFile`, `ProjectProfile`, `Scope` | temiz |
| T1 → T4 | `Severity`, `SEVERITY_ORDER` | temiz |
| T2 → T4 | `RuleDiagnostic` → `CoverageStatement.rulesNotRun` | temiz |
| T3 → T6 | `parseGitignore`, `isIgnored` (env-file kuralı) | temiz |
| T3 → T15 | `discover`, `DISCOVERY_LIMITATIONS` | temiz |
| T6 → T8, T9, T11, T12 | `evidenceAt`, `configAnchor` | temiz |
| T7 → T8 | `extractHeaders`, `parseCsp`, `effectiveDirective`, `HeaderName` | temiz |
| T10 → T11 | `parsePlist`, `plistGet`, `PlistOk` | temiz |
| T6/T8/T9/T11/T12 → T12 | `allRules` toplamı = 4+5+1+2+2+1 = 15 | temiz, §14.2 ile uyumlu |
| T12 → T14 | 15 kuralın `knowledgeId`'leri ↔ 8 bilgi bölümü | temiz, birebir örtüşüyor |
| T12 → T15, T16 | `ruleById`, `allRules` | temiz |
| T13 → T14, T15, T16 | `loadKnowledge`, `freshnessReport` | temiz |
| T15 → T16 | `scanProject`, `saveScan`, `loadScan`, `paginate` | temiz |
| T15 → T16 | `KNOWLEDGE_DIR` (mcp.ts, cli.ts'ten import ediyor) | **KUSUR — R1** |
| T16 → T17 | MCP araç adları ↔ skill metinleri | temiz |

### Görev içi tutarlılık

| Görev | Kontrol | Bulgu |
|---|---|---|
| T1 | `tsconfig.base.json` `composite: true` + kök script `tsc --build` | **KUSUR — R2**: kökte referansları olan `tsconfig.json` yok |
| T1 | `KNOWLEDGE_DIR` yol çözümü yayınlanmış paket düzeninde | **KUSUR — R3** (T15'te ortaya çıkıyor) |
| T2–T5 | testler ↔ tanımlanan imzalar | temiz |
| T6 | negatif fixture'lar (AWS EXAMPLE, placeholder, env okuma, URL) | temiz |
| T7 | `VALUE_PATTERNS` sırası (`_headers` deseni en sonda) | temiz |
| T8 | `missingHeaderRule` severity tipi ⊂ `Severity` | temiz |
| T9 | çerez bayrağı eksiklik mantığı (`!object && !header`) | temiz |
| T10 | `keyLines` satır beklentileri ↔ fixture'ın gerçek satırları | temiz (planda uyarı notu var) |
| T11 | plist ayrıştırma başarısızlığında fırlatma → "çalıştırılamadı" | temiz, spec §9 ile uyumlu |
| T12 | `requires: ['text']` bütünlük iddiası ↔ 15 kural | temiz |
| T13 | `core` yalnızca `zod`; `yaml` `saglitzsecure`'da; `ajv` devDependency | temiz, Global Constraints ile uyumlu |
| T14 | 8 bölüm ↔ kullanılan `knowledgeId` kümesi (yetim yok) | temiz |
| T15 | CLEAN fixture'ı `--fail-on critical` altında 0 üretir | temiz |
| T16 | 40 dosyalık fixture > 20 bulgu → `nextCursor` tanımlı | temiz |
| T17 | skill referans doğrulama testi ↔ var olan araç/kural/bölüm adları | temiz |

### Rulings

R1 — Ruling: `KNOWLEDGE_DIR` `cli.ts`'ten `knowledge.ts`'e taşınacak; `cli.ts` ve `mcp.ts`
ikisi de oradan import edecek. Gerekçe: `mcp.ts`'in `cli.ts`'i import etmesi, MCP sunucusunu
CLI'ın üst-seviye yan etkilerine (argv guard, top-level await) bağlar — iki yüz birbirinin
sarmalayıcısı olmamalı (spec §10.3). Yanlışsa maliyeti: önemsiz import düzenlemesi.
Etkilenen adımlar: T15 Adım 8, T16 Adım 3 ve 8, T17 test dosyası.

R2 — Ruling: Kök `tsconfig.json` eklenecek: `{"files": [], "references": [{"path":
"packages/core"}, {"path": "packages/saglitzsecure"}]}`. Gerekçe: `composite: true` +
`tsc --build` referanssız kökte çalışmaz. Yanlışsa maliyeti: derleme komutu ilk çalıştırmada
hata verir, anında görülür. Etkilenen adım: T1 Adım 2.

R3 — Ruling: `KNOWLEDGE_DIR` ve `SKILLS_DIR` iki düzeni de desteklemeli — önce yayınlanmış
paket düzeni (`<pkg>/knowledge`), yoksa depo düzeni (`<repo>/knowledge`). Gerekçe: `prepack`
dizinleri paketin içine kopyalıyor, yani yayınlanmış pakette yol depo düzeninden farklı;
sabit tek yol, npm'den kurulan pakette bilgi tabanını bulamaz. Yanlışsa maliyeti: yayında
`explain_finding`/`security_guide` çöker — depo içi testler bunu yakalamaz, bu yüzden çözüm
`existsSync` ile iki yolu da deneyecek. Etkilenen adımlar: T15 Adım 8, T17 Adım 6.

---

## İlerleme

Task 1: dispatched (BASE 07f2601, model sonnet, R2 dispatch'e taşındı)
Task 1: implementer DONE (commit 32ca47c, mask 6/6, tsc --build 0). Review dispatched.
Task 1: minor (deferred): `npm audit` transitive devDependency açıkları (5) — üretim
  bağımlılığı değil, yalnızca test/derleme zinciri. Final review'da triyaj edilecek.
Task 1: minor (deferred): implementer `package-lock.json` ve `.gitignore`'a `*.tsbuildinfo`
  ekledi — brief'te yoktu, ikisi de doğru; kayıt için not.
Task 1: minor (deferred): `mask.test.ts` ikinci testi yalnızca `toContain('***')` doğruluyor;
  öneki koruma iddiasını pinlemiyor. Brief metninin kendisi böyle — bu dosyayı genişleten
  görev düzeltmeli.
Task 1: Ruling: Reviewer'ın "Important" bulgusu (vitest/vite devDependency advisory'leri, biri
  critical) fix döngüsüne alınmadı. Gerekçe: (a) devDependency — `saglitzsecure` kullanıcısına
  hiç ulaşmaz; (b) istismar yolu `vitest --ui`, bu projenin hiçbir script'i onu çağırmaz;
  (c) sürüm pinlerini plan ortasında oynatmak kalan 16 görevin test çağrılarını sarsar.
  Karar: final review öncesinde `npm audit fix` ile devDependency pinleri yükseltilecek, ayrı
  bir adım olarak. Yanlışsa maliyeti: bir katkıcı düşman bir depoda `vitest --ui` çalıştırırsa
  dosya okuma/çalıştırma riski — düşük ve tetiklenmesi kasıt gerektirir.
Task 1: Ruling: Commit yazar e-postası depo git config'inden geliyor (`saglitz@outlook.com`);
  benim doküman commit'lerim `halidsaglamUK@outlook.com` kullanmıştı. Bundan sonra deponun
  kendi config'i kullanılacak, override edilmeyecek. Gerekçe: tek kimlik, tutarlı contributors
  grafiği. Yanlışsa maliyeti: geçmişteki 3 doküman commit'i farklı e-posta taşır; ikisi de
  kullanıcının kendi adresi, AI atfı yok.
Task 1: complete (commits 07f2601..32ca47c, review clean)
Task 2: dispatched (BASE 32ca47c, model haiku — brief tam kod içeriyor, transkripsiyon işi)
Task 2: implementer DONE (commit 4b0e13a, registry 5/5, tsc --build 0). Review dispatched.
Task 2: review spec ✅ / quality Approved; 1 Important + 2 Minor, hepsi test kapsamı boşluğu.
Task 2: Ruling: Üç bulgu da fix döngüsüne alındı (Minor'lar dahil). Gerekçe: üçü de aynı
  dosyada, aynı şeyi söylüyor — registry'nin sözleşme koruyucuları kodda var, testte yok — ve
  spec §5 "kanıtsız bulgu üretilemez"i taşıyıcı garanti sayıyor. Bulguların kaynağı brief'in
  kendi test dosyası, implementer sapması değil; spec bağlayıcı otorite olduğu için brief'e
  karşı spec'ten yana karar verildi. Yanlışsa maliyeti: 15 kuralın üstünde çalıştığı katmana
  3 test eklemenin bedeli, ~1 fix turu.
Task 2: parked — `RuleDiagnostic.reason` hem çalışma-zamanı hatasını hem sözleşme ihlalini
  `'threw'` altında topluyor; kural yazarı ikisini ayırt edemiyor. Ruling: ertelendi. Ayrı bir
  `'invalid-finding'` değeri eklemek T4'ün `CoverageStatement`'ını ve iki downstream görevi
  plan metninden saptırır; kazanç yalnızca teşhis okunabilirliği. Yanlışsa maliyeti: kural
  yazarı hata ayıklarken bir adım fazla bakar. Faz 1'de tekrar değerlendirilecek.
Task 2: fix round 1/5 dispatched (implementer resumed)
Task 2: fix round 1/5 implementer DONE (commit 6f0b7d1, registry 8/8, tsc 0). Scoped
  re-review dispatched (model haiku, diff 4b0e13a..6f0b7d1).
Task 2: fix round 1/5 (3 addressed, 0 open; commits 4b0e13a..6f0b7d1)
Task 2: complete (commits 32ca47c..6f0b7d1, review clean)
Task 3: dispatched (BASE 6f0b7d1, model sonnet — fs yürüme + gitignore + temp-dir testleri)
Task 3: implementer DONE (commit ee8dfb6, 25/25 toplam suite, tsc 0). Review dispatched.
Task 3: review spec ✅ / quality NOT APPROVED — 1 Critical (çalıştırılarak doğrulandı),
  2 Important, 4 Minor.
Task 3: Ruling: Critical (`globToRegExp` `**` desenini segment sınırı olmadan `.*`'a
  çeviriyor; `**/foo` → `xfoo` de eşleşiyor) plan metnine karşı düzeltildi. Gerekçe: spec
  bağlayıcı otorite ve "sessiz kayıp yok" garantisini tam olarak bu kusur çiğniyor — glob ile
  yanlış dışlanan dosya ne `files`'a ne `skipped`'a giriyor, hiçbir iz bırakmadan yok oluyor;
  ve 15 kural hangi dosyaların tarandığını buradan miras alıyor. Plan dosyası da aynı düzeltme
  ile güncellendi ki yeniden koşuda kusur tekrar üremesin. Yanlışsa maliyeti: `(?:.*/)?`
  formu git'in `**/` semantiğinden saparsa bazı desenler farklı eşleşir — üç regresyon testi
  bunu pinliyor.
Task 3: Ruling: Important (walk() içindeki korumasız `readdir`/`stat`/`readFile` — bir EACCES
  dizin tüm taramayı düşürüyor) da düzeltildi. Gerekçe: spec §9 hata modeli, bir dosyanın
  okunamamasının bir kaydı olmasını ve taramanın sürmesini şart koşuyor; tek okunamayan dizin
  yüzünden çalışmayan tarayıcı gerçek makinede kullanılamaz. Yanlışsa maliyeti: hata yutma
  riski — bu yüzden her yakalanan hata `skipped`'a gerekçesiyle yazılıyor, sessizce
  yutulmuyor.
Task 3: minor (deferred): ileri-eğik-çizgi testi POSIX'te `.split(sep).join('/')` ile hiçbir
  şey yapmamayı ayırt edemiyor; Windows yol dönüşümü doğrulanmamış durumda.
Task 3: fix round 1/5 dispatched (implementer resumed; Critical + 2 Important + 3 Minor)
Task 3: fix round 1/5 implementer DONE (commit c9274d9, discovery 16 test, suite 30/30,
  tsc 0). Scoped re-review dispatched (model sonnet, diff ee8dfb6..c9274d9).
Task 3: plan metni düzeltmesi commit'lendi (c84a370) — kod düzeltmesiyle senkron.
Task 3: fix round 1/5 (5 addressed, 0 open; commits ee8dfb6..c9274d9). Üretilen regex'ler
  elle doğrulandı: `**/secrets` → `^(?:.*/)?secrets$`, `a/**/b` → `^a/(?:.*/)?b$`,
  `build/**` → `^build/.*$`.
Task 3: minor (deferred): root olarak koşulan bir CI'da `chmod 0o000` testi erişimi
  engellemez; test görünür bir `console.warn` ile iddiayı atlar (sessiz geçmez), ama o ortamda
  düzeltmeyi kanıtlamaz.
Task 3: minor (deferred): `!entry.isFile()` dalı (soket/FIFO/aygıt düğümü → `skipped`)
  kodda var, testi yok — fixture üretmek zor.
Task 3: minor (deferred): `walk(full)` catch'i her hata tipini yakalıyor; recursive walk
  içindeki gerçek bir kodlama hatası "dizin okunamadı" skip kaydı olarak görünür. Kayıt
  gerçek hata mesajını taşıdığı için yutulmuyor, ama teşhisi zorlaştırır.
Task 3: complete (commits 6f0b7d1..c9274d9, review clean)
Task 4: dispatched (BASE c84a370, model haiku — 3 küçük dosya, brief tam kod içeriyor)
Task 4: implementer DONE (commit 3ac08af, report 10/10, tsc 0). Review dispatched.
  Not: brief metni "9 test" diyor, gerçek sayı 10 — plan yazarının sayım hatası, kusur değil.
Task 4: review spec ✅ / quality Approved; 2 Important + 2 Minor, hepsi test kapsamı veya
  metin sadakati. Kodun davranışı doğru.
Task 4: Ruling: 3 bulgu fix döngüsüne alındı (apostrof sadakati, standing-notes render testi,
  "yanlış güvence" testinin güçlendirilmesi). Gerekçe: `STANDING_COVERAGE_NOTES` her rapora
  birebir kopyalanıyor ve "bulgu yok" ifadesinin temiz kağıda dönüşmemesi spec §9'un doğrudan
  gereği; ikisi de testle tutulmadan doğru kalmaları tesadüfe kalır. Yanlışsa maliyeti: bir
  fix turu.
Task 4: CARRY-FORWARD → Task 15: gerçek bir `ScanReport`'un `coverage.notes` alanına
  `STANDING_COVERAGE_NOTES`'un GERÇEKTEN girdiğini kanıtlayan test T15'te yazılacak. T15'in
  mevcut testi yine benzer bir alt dize arıyor; `expect.arrayContaining([...STANDING_COVERAGE_NOTES])`
  ile değiştirilecek.
Task 4: CARRY-FORWARD → Task 15: `exitCodeFor`'daki `SEVERITY_ORDER.indexOf(failOn)` geçersiz
  değerde -1 döner ve her bulgu eşiği aşmış sayılır (fail-closed). Modül tipleriyle
  ulaşılamaz; T15 CLI'ı kullanıcı girdisini `isSeverity()` ile doğruluyor — T15 review'unda
  bu doğrulamanın gerçekten var olduğu teyit edilecek.
Task 4: fix round 1/5 dispatched (implementer resumed)
Task 4: fix round 1/5 (3 addressed, 1 REGRESYON; commit 9f411ef). Yazdığım test
  `/temiz\b/` arıyordu; rapordaki "bu alanlar denetlenmemiştir, temiz değildir" cümlesi bir
  OLUMSUZLAMA, güvence değil. Implementer testi zayıflatmadı ama ürün metnini kırptı ve
  çalışamayan kuralları uyarı olmaktan çıkardı.
Task 4: Ruling: Hata bende — negatif iddia deseni fazla kabaydı. Düzeltme: (a) markdown
  cümlesi aynen geri alınıyor; (b) güvence araması yalnızca ÖZET bölümüne kapsanıyor (kapsama
  beyanında olumsuzlamalar meşru olarak yaşar); (c) desen yalnızca olumlu biçimleri listeliyor
  (`güvenlidir|güvendesiniz|temizdir|sorun yok|her şey yolunda`), çıplak `temiz\b`/`güvenli\b`
  kaldırıldı; (d) geri alınan cümleyi pinleyen ayrı bir test ekleniyor. Yanlışsa maliyeti:
  desen bir gün gerçek bir güvence ifadesini kaçırabilir — bedeli, bu kez ürün metnini
  bozmak yerine testin bir bulguyu ıskalaması.
Task 4: fix round 2/5 dispatched (metin restorasyonu + testin düzeltilmesi + pin testi)
Task 4: fix round 2/5 implementer DONE (commit 0f771a5, report 12/12). Scoped re-review
  dispatched (her iki turu birden kapsayan diff 3ac08af..0f771a5).
Task 4: fix round 2/5 (4 addressed, 1 open — U+2019 apostrofu hâlâ U+0027; round 1 yalnızca
  dize sınırlayıcısını değiştirmiş, karakteri değil. Implementer'ın doğrulama komutu tırnak
  baytına bakmıyordu, "düzeltildi" iddiası bu yüzden hatalı çıktı; commits 3ac08af..0f771a5)
Task 4: fix round 3/5 dispatched (tek karakter + bayt düzeyinde doğrulama komutu verildi)
Task 4: fix round 3/5 (1 addressed, 0 open; commit db83a2c)
Task 4: Ruling: Tur 3'ün scoped re-review'u subagent'a değil, doğrudan bana yaptırıldı.
  Gerekçe: değişiklik tek dosyada tek satır ve tek kod noktası; `git diff --stat` ile kapsamı,
  bir node tek-satırıyla da baytı kesin olarak doğrulanabiliyor — burada yargı payı yok.
  Doğrulama çıktısı: `1 file changed, 1 insertion(+), 1 deletion(-)` ve
  `U+2019: true | U+0027: false`. Yanlışsa maliyeti: bir subagent turunun yakalayabileceği
  yan etki gözden kaçar; diff tek satır olduğu için yan etki yüzeyi yok.
Task 4: complete (commits c84a370..db83a2c, review clean)
Task 5: dispatched (BASE db83a2c, model sonnet — SARIF şeması indirme + ajv doğrulama)
Task 5: implementer DONE_WITH_CONCERNS (commit 9ed9a57, sarif 7/7, core suite 49/49, tsc 0).
  Bildirilen sapma: resmî SARIF 2.1.0 şeması kökte draft-04 `id` anahtarı kullanıyor, Ajv v8
  derlemeyi reddediyor. Geçici çözüm yalnızca test dosyasında: `validateSchema: false` +
  `removeKeyword('id')` / `addKeyword('id')`. Şema fixture'ı ve iddialar değiştirilmemiş.
  Sapmayı gizlemeyip bildirmesi doğru davranış.
Task 5: Review dispatched — odak: doğrulayıcının BOŞ YERE geçip geçmediği. `validateSchema:
  false` künt bir alet; doğrulayıcı her belgeyi kabul ediyorsa "resmî şemaya karşı doğrulandı"
  testi hiçbir şey kanıtlamaz ama otoriter görünür. Reviewer'dan deney yapması istendi:
  bozuk `version`, eksik `tool`, geçersiz `level`, `{}` — hepsi reddedilmeli.
Task 5: review spec ✅ / quality Approved. Deney sonucu: test BOŞ DEĞİL — geçerli belge kabul,
  beş geçersiz sınıf (bozuk version, eksik tool, geçersiz level, `{}`, result üstünde fazladan
  alan) reddediliyor. Şema fixture'ı gerçek OASIS belgesi (3.389 satır, 112.768 bayt).
Task 5: Ruling: Important bulgu (Ajv geçici çözümünün fazla geniş olması) düzeltiliyor. Seçim:
  şemanın BELLEKTEKİ kopyasından yalnızca kök `id` ve `$schema` anahtarlarını çıkarıp tam
  doğrulayan bir Ajv ile derlemek. Reddedilen alternatif: `ajv-draft-04` paketi — çalışırdı
  ama bir güvenlik aracına yalnızca bunun için yeni bir bağımlılık eklemek orantısız. Gerekçe:
  `validateSchema: false` şemanın tamamının öz-denetimini kapatıyor; fixture bir gün bozuk bir
  sürümle değişirse Ajv sessizce anlamsız bir doğrulayıcı üretir. Yanlışsa maliyeti: iki kök
  anahtarın çıkarılması ileride Ajv sürümüyle uyumsuzlaşırsa test derlenmez — sessiz değil,
  gürültülü bir başarısızlık.
Task 5: minor (deferred): `ajv-formats` kurulu değil; şemadaki `uri`/`date-time` format
  kısıtları denetlenmiyor (~19 "unknown format ignored" uyarısı). Yapısal garantiler
  etkilenmiyor; final review'da triyaj edilecek.
Task 5: fix round 1/5 dispatched (Ajv daraltması + karışık ruleId dedup testi)
Task 5: fix round 1/5 implementer DONE (commit c12d08c, sarif 8/8, tsc 0). Beş boolean
  bildirildi: true/false/false/false/false. Diff yalnızca sarif.test.ts'e dokunuyor — şema
  fixture'ı el değmemiş (git diff --name-only ile teyit edildi). Scoped re-review dispatched
  (model haiku; beş boolean bağımsız olarak yeniden üretilecek).
Task 5: fix round 1/5 (2 addressed, 0 open; commits 9ed9a57..c12d08c). Beş boolean bağımsız
  olarak yeniden üretildi ve eşleşti.
Task 5: complete (commits db83a2c..c12d08c, review clean)
Task 6: dispatched (BASE c12d08c, model sonnet — 4 sır kuralı, 622 satırlık brief, en büyük
  görev; negatif fixture'lar bu görevin asıl değeri)
Task 6: implementer DONE (commit d0040d6, text 7/7, secrets 19/19, suite 76/76, tsc 0).
  Bildirilen sapma: `DANGEROUS_SEGMENT` alternasyonunda `ACCESS_TOKEN` eksikti; brief'in KENDİ
  testi `EXPO_PUBLIC_ACCESS_TOKEN`ın yakalanmasını istiyordu, yani kural kendi testini
  geçemiyordu. Eklendi. Tüm negatif fixture'lar ilk denemede geçti.
Task 6: Ruling: Sapma kabul edildi ve plan metni senkronlandı (commit 19a80ae). Gerekçe: bu
  planın kusuru, implementer sapması değil; minimal düzeltme (yalnızca `ACCESS_TOKEN` eklendi,
  çıplak `TOKEN` değil) hiçbir negatif fixture'ı gevşetmiyor. Yanlışsa maliyeti: `ACCESS_TOKEN`
  taşıyan meşru bir genel değişken adı varsa yanlış pozitif — pratikte böyle bir ad genel
  önekin arkasında zaten sır demektir.
Task 6: Review dispatched — reviewer'dan testleri doğrulaması değil, regexlere SALDIRMASI
  istendi: .env.example içinde gerçek görünen anahtar, parçalanmış sır, .md dosyası, minified
  bundle'da backtracking, `*.env` gitignore deseni, aynı satırda iki sır.
Task 6: review spec ✅ / quality NOT APPROVED — 1 Critical, 2 Important, 3 Minor. Hepsi
  planın tasarım kusuru, implementer sapması değil.
Task 6: Ruling: CRITICAL — `maskSecrets` yalnızca tanınan sağlayıcı BİÇİMLERİNİ maskeliyor,
  oysa ad-tabanlı tespit dalı tam da o biçimlere UYMAYAN sırları yakalamak için var; sonuç:
  `CLIENT_SECRET = "8f2c..."` ve `DB_PASSWORD=...` bulguları sırrı rapora olduğu gibi
  yazıyor (uçtan uca kanıtlandı). Spec §5.2'nin doğrudan ihlali. Düzeltme: `evidenceAt`'e
  isteğe bağlı `redact` span'i eklendi; kural sırrın tam metnini bildiği için onu veriyor.
  Sağlayıcı biçimlerinde `redact` KULLANILMIYOR — orada okunabilir önek kullanıcıya hangi
  anahtar olduğunu söylüyor; biçimsiz değerde gösterilecek kimlik yok, tamamı gidiyor.
  Yanlışsa maliyeti: aşırı maskeleme, kullanıcının bulguyu bulmasını zorlaştırır — ama
  değişken adı zaten konum bilgisi veriyor.
Task 6: Ruling: IMPORTANT — `SECRET_NAME` yalnızca UPPER_SNAKE eşliyordu; `clientSecret`,
  `apiKey`, `dbPassword` görünmezdi. Regexi büyütmek yerine tanımlayıcı normalize ediliyor
  (`normaliseIdentifier`). Yanlışsa maliyeti: `apiKeyName` gibi masum camelCase adlar için
  yanlış pozitif — değer eşikleri (16+ karakter, boşluksuz, URL değil) bunu daraltıyor.
Task 6: Ruling: IMPORTANT — `/^[A-Za-z ]+$/` guard'ı hem gerçek parolaları bastırıyor
  (`hunterhunter...`) hem ASCII olmadığı için Türkçe arayüz dizelerini sır sanıyordu.
  Üç dar guard ile değiştirildi: boşluk içeren değer = cümle; tek karakter tekrarı =
  doldurma; adın kendisi PLACEHOLDER/EXAMPLE/DUMMY diyorsa değere bakılmıyor.
  Yanlışsa maliyeti: boşluk içeren bir parola kaçar — nadir ve bilinçli bir takas.
Task 6: fix round 1/5 dispatched (1 Critical + 2 Important + 3 Minor)
Task 6: fix round 1/5 implementer DONE (commit 920930f, rules-secrets 32/32, suite 89/89,
  tsc 0). Scoped re-review dispatched — reviewer okumakla değil, GERÇEK excerpt dizeleriyle
  doğrulayacak; ayrıca camelCase genişlemesinin eski negatif fixture'ları (AWS EXAMPLE,
  publishable key, anon key, process.env) kırmadığı taranacak.
Task 6: fix round 1/5 (6 addressed, 0 open; commits d0040d6..920930f). Gözlenen excerpt'ler:
  `const CLIENT_SECRET = "***";` · `DB_PASSWORD=***` (her iki kural) · `sk_live_51***`
  (önek korundu) · `NEXT_PUBLIC_STRIPE_SECRET_KEY=***`. Regresyon taraması temiz.
Task 6: complete (commits c12d08c..920930f, review clean)
Task 6: plan metni senkronlandı (commit 48eb3e9) + plana "uygulama sırasında düzeltilen
  kusurlar" tablosu eklendi (T3 glob, T6 maskeleme, T6 ad sezgiseli).
Task 7: dispatched (BASE 48eb3e9, model sonnet — header çıkarımı + CSP ayrıştırma)
Task 7: implementer DONE (commit 02a1e59, headers 14/14, suite 103/103, tsc 0). İki tuzak
  testi (Report-Only sınırı, `_headers` desen sırası) ilk denemede geçti. Sapma yok.
  Brief metni "12 test" diyor, gerçek 14 — yine plan yazarının sayım hatası.
Task 7: Review dispatched — odak: üç durumun (yok / okunamadı / değeri var) ayrı
  tutulması, ve testlerin kapsamadığı girdiler: CSP değeri içinde geçen header adı,
  600 karakterlik okuma penceresini aşan CSP, template literal interpolasyonu, aynı
  header'ın iki farklı değerle iki kez tanımlanması.
Task 7: review spec ✅ / quality NOT APPROVED — 1 Critical, 4 Important, 2 Minor.
Task 7: Ruling: CRITICAL — bir CSP DEĞERİ içinde geçen header adı (`report-uri
  /x-frame-options`) o header'ı "tanımlı ama okunamıyor" diye kaydettiriyor; Task 8 bunu
  meşru helmet durumuyla karıştırıp gerçekten eksik korumayı sessizce geçer. Bu, spec §3.1'de
  SaglitzDesign'dan alıntıladığım dersin aynısı: isim, değerin içinde de geçer. Düzeltme:
  iki taraflı bildirim-bağlamı kontrolü (öncesinde satır başı/`(`/`,`/`{`/`:`, sonrasında
  `,`/`:`/`=`/`)`). Yanlışsa maliyeti: alışılmadık bir yapılandırma biçimi tanınmaz ve header
  "yok" görünür — yani yanlış pozitif yönünde hata, sessiz atlama yönünde değil.
Task 7: Ruling: `parseCsp` yinelenen yönergede SONUNCUYU tutuyordu; CSP spesifikasyonu ve
  tarayıcılar İLKİNİ uygular. Gerçekte uygulanan politikanın tersini değerlendirmek, bu
  modülün ürettiği her yargıyı geçersiz kılar. İlk-kazanır'a çevrildi.
Task 7: Ruling: Şablon değişkeni taşıyan değer (`max-age=${age}`) artık `undefined` olarak
  kaydediliyor. Gerekçe: uydurulmuş somut bir dize, "okunamadı"dan daha kötüdür — rapora
  sitenin gerçek politikasıymış gibi girer. Üç-durum tasarımının tam olarak var oluş sebebi.
Task 7: Ruling: Aynı dosyada iki kez tanımlanan header'da artık SONUNCU değerli tespit
  kazanıyor (`setHeader` semantiği). Yanlışsa maliyeti: yapılandırma dizilerinde sıralama
  farklı yorumlanırsa yanlış değer okunur — ama önceki davranış Express'te kesin yanlıştı.
Task 7: fix round 1/5 dispatched (1 Critical + 4 Important + 2 Minor)
Task 7: fix round 1/5 implementer DONE (commit fa9fd65, headers 21/21, suite 110/110, tsc 0).
  Scoped re-review dispatched — asıl risk düzeltmenin AŞIRI sıkılaşıp gerçek bildirimleri
  kaçırması; reviewer beş yapılandırma biçiminin hepsini + dosyanın ilk baytındaki bildirimi
  yeniden bulmak zorunda.
Task 7: fix round 1/5 (7 addressed, 0 open; commits 02a1e59..fa9fd65). Regresyon riski
  doğrulandı: dokuz "bulunmalı" biçiminin dokuzu da bulunuyor (dosyanın ilk baytındaki
  bildirim dahil), dört "bulunmamalı" vakasının dördü de temiz, 1067 karakterlik CSP
  tam olarak yakalanıyor.
Task 7: complete (commits 48eb3e9..fa9fd65, review clean)
Task 7: plan kusur tablosuna 4 satır eklendi (commit eaaba2d).
Task 8: dispatched (BASE eaaba2d, model sonnet — 5 header kuralı; üç-durum ayrımı ve
  "eksik header her zaman tentative" doktrini dispatch'te vurgulandı)
Task 8: implementer DONE_WITH_CONCERNS (commits b996cdd + 2096b6b, rules-headers 18/18,
  suite 128/128). Bildirilen: Task 7'nin helmet import kapısını gevşetmiş, çünkü Task 8
  brief'inin fixture'ları import'suz `app.use(helmet())` kullanıyordu.
Task 8: Ruling: Değişiklik geri alınıyor; düzeltilecek olan fixture'lar. Gerekçe: (a) bir
  fixture ile incelenmiş ürün kodu çeliştiğinde yanılma olasılığı yüksek olan fixture'dır —
  Task 8 brief'i Task 7'nin kapısından ÖNCE yazıldı, yani eski; (b) gerçek kodda `helmet`
  her zaman bir import'la gelir, import'suz çağrı fixture'dır; (c) yanlış helmet tespiti beş
  header'ı "tanımlı ama okunamıyor" yapar ve Task 8'in eksik-header kurallarının HEPSİNİ
  susturur — yani sessiz yanlış negatif, bu aracın hata yapmaması gereken yön. Implementer'ın
  eklediği yerel-tanım koruması KORUNUYOR: import koşulu + yerel gölgeleme kontrolü birlikte
  ikisinden de dar. Yanlışsa maliyeti: `helmet`'i alışılmadık bir yoldan alan bir dosyada
  helmet yolu tetiklenmez ve eksik header'lar tentative olarak bildirilir — gürültü yönünde
  hata, sessizlik yönünde değil.
Task 8: NOT — bu, Task 4'teki kalıbın tekrarı: test ile ürün çeliştiğinde ürünü kırpmak.
  İki kez oldu; final review'da bu sınıf ayrıca taranacak.
Task 8: fix round 1/5 dispatched (Task 7 kapısının restorasyonu + fixture düzeltmesi)
Task 8: fix round 1/5 implementer DONE (commit 1e3d8e5, iki header test dosyası 41/41,
  suite 130/130, tsc 0). Elle doğrulandı: import'suz `helmet()` tetiklemiyor, import'lu
  tetikliyor. Net durum: çağrı + import + yerel gölgeleme yok.
Task 8: Review dispatched — üç commit tek diff olarak inceleniyor (gevşetme + kural +
  restorasyon), net durumun doğru olduğu ve gidiş-dönüşün arkada bir şey bırakmadığı
  teyit edilecek. Ayrıca CSP kenar durumları: strict-dynamic, boş nonce, report-only
  içindeki frame-ancestors, X-Frame-Options'ın çöp değeri.
Task 8: review spec ✅ / quality Approved; 2 Important + 3 Minor. Helmet gidiş-dönüşü temiz;
  reviewer ayrıca implementer'ın `require('helmet')` lookahead yeniden konumlandırmasının
  gerçek bir geri-izleme deliğini kapattığını bağımsız olarak doğruladı (benim
  belirtmediğim bir iyileştirme).
Task 8: Ruling: IMPORTANT — `strict-dynamic` varken `'unsafe-inline'` bildiriliyordu. Tarayıcı
  onu nonce/hash gibi yok sayar ve bu, Google'ın önerdiği "Strict CSP" kalıbının ta kendisi.
  Üstelik bu dosyanın TEK `certain` kuralı — yani sahip olmadığı kesinliği iddia ediyordu.
  Düzeltildi. Yanlışsa maliyeti: `strict-dynamic` taşıyan ama gerçekten savunmasız bir
  politika kaçar; pratikte `strict-dynamic` zaten nonce ile birlikte kullanılır.
Task 8: Ruling: IMPORTANT — `frame-ancestors-missing` yalnızca `X-Frame-Options`ın VARLIĞINA
  bakıyordu; `ALLOWALL` (hiçbir koruma sağlamayan uydurma değer) kuralı susturuyordu. Artık
  yalnızca `DENY`/`SAMEORIGIN` koruma sayılıyor, okunamayan değerde üç-durum doktrini gereği
  sessiz kalınıyor, koruma sağlamayan değerde bulgu o değeri adıyla söylüyor. Yanlışsa
  maliyeti: `ALLOW-FROM` kullanan çok eski bir yığın yanlış pozitif alır — o değer zaten
  hiçbir modern tarayıcıda desteklenmiyor.
Task 8: minor (deferred): `configAnchor`, tanınan hiçbir yapılandırma dosyası yokken
  `{ file: '.', line: 1, excerpt: '' }` üretiyor — SARIF'te geçerli ama bir dizini gösteriyor.
  Task 6 kodu; yalnızca `package.json`'ı olmayan bir "web" projesinde ortaya çıkar.
Task 8: fix round 2/5 dispatched (2 Important + 2 Minor)
Task 8: fix round 2/5 implementer DONE (commit 0343c54, rules-headers 25/25, iki header
  dosyası 48/48, suite 137/137, tsc 0). Scoped re-review dispatched — asıl risk yanlış
  pozitife yönelik düzeltmenin yanlış NEGATİF üretmesi; ayrıca `NEUTRALISES_UNSAFE_INLINE`
  deseninin tüm token'a sabitlenip sabitlenmediği (`https://nonce-cdn.example.com` gibi bir
  host kaynağı bulguyu etkisiz kılmamalı) sınanacak.
Task 8: fix round 2/5 (4 addressed, 0 open; commits 1e3d8e5..0343c54). Deneyle doğrulandı:
  beş "bildirmeli" ve yedi "sessiz kalmalı" CSP vakası doğru; `ALLOWALL` ve `GARBAGE`
  bildiriliyor, `DENY`/`deny`/`SameOrigin` sessiz; `https://nonce-cdn.example.com` bulguyu
  etkisiz kılmıyor (desen tüm token'a sabitlenmiş).
Task 8: complete (commits eaaba2d..0343c54, review clean)
Task 8: plan kusur tablosuna 2 satır eklendi (commit a90efb4).
Task 9: dispatched (BASE a90efb4, model sonnet — transport/CORS/çerez kuralları; üç negatif
  fixture'ın gerekçesi ve "başka görevin kodunu değiştirme" kuralı dispatch'te vurgulandı)
Task 9: implementer DONE (commit 2006d8c, transport 7/7, config 13/13, suite 157/157, tsc 0).
  Sapma yok, başka görevin koduna dokunulmamış. Üç negatif fixture da yapısal sebeple geçmiş.
Task 9: Review dispatched — odak: kapsamı açıklanmamış kör noktalar. CORS kuralı DOSYA
  kapsamlı (alakasız iki handler'daki ayar aynı bulguyu üretir), transport kuralı yorum/JSON
  ayrımı yapmıyor, çerez kuralı 600 karakterlik dilim kullanıyor. Çerez kuralının
  `limitations`ı var; diğer ikisinin benzer büyüklükte kör noktası varsa açıklanmamış demektir.
Task 9: review spec ✅ / quality NOT APPROVED — 2 Critical, 3 Important, 1 Minor.
Task 9: Ruling: CRITICAL — `argumentSlice` 600 karakterde kesip dengelenmemiş dilim
  döndürüyordu; üç bayrağı da ayarlanmış GÜVENLİ bir çerez "hepsi eksik" diye bildiriliyordu.
  Kesilmiş görüntüden "yok" sonucu çıkarmak, header kurallarında düzelttiğimiz hatanın aynısı:
  görememek yokluk değildir. Düzeltme: pencere 4000, dengelenemezse `undefined` ve çağrı
  BİLDİRİLMEZ + limitations'ta açıklanır. Yanlışsa maliyeti: 4000 karakteri aşan bir çağrıda
  gerçek bir eksik bayrak kaçar — sessizlik yönünde hata, ama yanlış suçlama yönünde değil.
Task 9: Ruling: CRITICAL — `cors({ origin: true, credentials: true })` hiç görülmüyordu.
  `origin: true`, cors paketinde "isteğin Origin'ini yansıt" demektir ve bu hatanın gerçek
  dünyadaki en yaygın yazımıdır; kuralın var oluş sebebi olan CWE-942'nin ta kendisi.
  Desene eklendi. Yanlışsa maliyeti: `origin: true` yazan başka bir kütüphane yanlış pozitif
  üretir — kimlik bilgisi koşulu bunu daraltıyor.
Task 9: Ruling: CORS kuralının güveni artık korelasyonun gücüne göre ölçekleniyor — aynı
  ifade içindeki ikili `certain`, dosyanın iki ucundaki ikili `firm` — ve bulgu artık HER İKİ
  konumu birden kanıt olarak gösteriyor. Gerekçe: okuyucu, aracın kurduğu bağı dosyayı
  yeniden taramadan doğrulayabilmeli. Dosya kapsamı `limitations`ta açıkça yazıyor.
Task 9: fix round 1/5 dispatched (2 Critical + 3 Important + 1 Minor)
Task 9: fix round 1/5 implementer DONE (commit c468bf0, transport 9/9, config 21/21,
  suite 167/167, tsc 0). Scoped re-review dispatched — asıl risk: her iki Critical de kuralı
  GÖREMEDİĞİ durumda SUSTURARAK düzeltildi; doğru yön, ama fazla yapılırsa yanlış pozitifi
  yanlış negatife çevirir. Reviewer "hâlâ bildirmeli" listesini ayrıca sınayacak.
Task 9: fix round 1/5 (6 addressed, 1 kalıntı; commits 2006d8c..c468bf0). Susturma fazla
  yapılmamış: dört "hâlâ bildirmeli" vakası bildiriliyor, beş "sessiz kalmalı" vakası sessiz;
  CORS'un ikinci kanıtı gerçek konumu gösteriyor (satır 1 ve 52), büyük harfli
  `HTTP://WWW.W3.ORG` hâlâ tanımlayıcı sayılıyor, `www.w3.org.evil.com` hâlâ bildiriliyor.
Task 9: fix round 2/5 dispatched — kalıntı: `cookieNameFrom` dilimdeki ilk dize sabitini
  alıyor, ilk ARGÜMANI değil; `res.cookie(cookieName, 'zzz')` çağrısında değeri ad sanıp
  temkinli `high` varsayılanını atlıyor. Ruling: düzeltiliyor — üç satırlık değişiklik ve
  temkinli varsayılan bu kuralın tek koruması. Yanlışsa maliyeti: nesne biçimindeki
  (`cookies().set({ name: … })`) çağrılar artık `high`'a düşer — gürültü yönünde hata.
Task 9: fix round 2/5 (1 addressed, 0 open; commits c468bf0..5e8300a). `medium` vakası
  gerçekten `medium` üretiyor — hizanın doğru olduğunun tek geçerli kanıtı, çünkü yanlış
  hizada regex hiç eşleşmez ve her çerez sessizce `high` olurdu.
Task 9: complete (commits a90efb4..5e8300a, review clean)
Task 9: plan kusur tablosuna 4 satır eklendi (commit be635e1).
Task 10: dispatched (BASE be635e1, model sonnet — bağımlılıksız plist okuyucu; "sessizce boş
  dönme, gürültülü başarısız ol" doktrini ve keyLines satır hassasiyeti vurgulandı)
Task 10: implementer DONE (commit 5cb07b6, plist 9/9, suite 177/177, tsc 0). İki plan kusuru
  bildirdi: (a) binary-plist testinde kapatılmamış dize sabiti; (b) hata metni `'İkili…'`
  (U+0130) iken test `toContain('ikili')` arıyordu — farklı kod noktaları, dize kendi testini
  asla geçemezdi.
Task 10: Ruling: (a) kabul. (b) TERS YÖNE düzeltiliyor. Implementer testi geçirmek için metni
  küçük `i` yapmış; Türkçede cümle başındaki sözcük "İkili" yazılır, yani kullanıcıya giden
  metin bozuldu. Kusur benim testimde. Metin geri alınıyor, test belirsiz karakteri
  içermeyen `'(binary) plist'` alt dizesini arıyor (Türkçe İ, JS'in varsayılan küçültmesinde
  düz ASCII `i` vermez, bu yüzden `/i` bayrağı da çözüm değil). Plan da düzeltildi (2a2b6bc).
  Yanlışsa maliyeti: iddia biraz daha dar — mesajın "ikili" sözcüğünü içerdiğini değil,
  "(binary) plist" ifadesini içerdiğini pinliyor.
Task 10: NOT — bu, planda ÜÇÜNCÜ "test ürün metnini bozdurdu" vakası (T4 kapsama beyanı,
  T8 helmet kapısı, T10 İ/i). Final review'da bu sınıf ayrıca taranacak.
Task 10: fix round 1/5 dispatched
Task 10: KONTROLÖR HATASI — doküman commit'imi `git add -A` ile attım ve implementer'ın
  henüz commit etmediği kod düzeltmesini içine süpürdüm. Implementer commit etmeye
  gittiğinde ortada değişiklik kalmamıştı ve "zaten commit edilmiş" diye raporladı.
  İçerik doğruydu ama commit mesajı içeriğini yanlış anlatıyordu.
Task 10: Ruling: Commit mesajı amend edildi (2a2b6bc → 477f218) ve artık gerçek içeriği
  anlatıyor. Hiçbir şey push edilmediği için amend güvenli. KURAL: bir implementer
  subagent'ı çalışırken bir daha `git add -A` kullanılmayacak; yalnızca açık yollar
  stage'lenecek. Gerekçe: inceleme paketleri commit sınırlarına göre üretiliyor; bir
  görevin değişikliğinin başka bir commit'e karışması, incelemenin diff'i kaçırmasına
  yol açar. Yanlışsa maliyeti: yok — amend yalnızca mesajı düzeltti, içerik aynı.
Task 10: fix round 1/5 (1 addressed, 0 open; commit 477f218). Doğrulandı:
  `U+0130 present: true | ASCII i variant present: false`, plist 9/9.
Task 10: review spec ✅ / quality Approved; 1 Critical, 1 Important, 2 Minor. Doğrulananlar:
  yorum içindeki sahte `<dict>` kök tespitini bozmuyor, eksik değer etiketi gürültülü
  başarısız oluyor, `&amp;lt;` çift çözümlenmiyor, `lineAt` gerçek ikili arama (80k anahtarda
  doğrusal ölçekleniyor).
Task 10: Ruling: CRITICAL — `plistGet` yolu naif biçimde noktadan bölüyor; ATS'in
  `NSExceptionDomains` sözlüğü ALAN ADLARIYLA anahtarlanır (`api.example.com`), yani gerçekten
  tanımlı bir istisna "yok" olarak okunuyor. Bu, modülün önlemek için var olduğu sessiz yanlış
  negatifin ta kendisi — üstelik parsePlist'te değil, her kuralın çağıracağı erişimcide.
  Düzeltme: dizi biçimi (kesin) + dize biçiminde her seviyede EN UZUN eşleşen anahtar.
  Yanlışsa maliyeti: hem `a` hem `a.b` anahtarı olan bir sözlükte uzun olan kazanır — belge
  edildi, ve tam kesinlik için dizi biçimi var.
Task 10: Ruling: IMPORTANT — dizi elemanları yola indeksleriyle katılıyor; iki kardeş `dict`
  içindeki aynı adlı anahtar artık `keyLines`ta çakışmıyor. Veri doğruydu, satır ataması
  yanlıştı — bulgu okuyucuya yanlış satırı gösterirdi.
Task 10: fix round 2/5 dispatched (1 Critical + 1 Important + 2 Minor; açık yol stage'leme
  talimatı verildi)
Task 10: fix round 2/5 (4 addressed, 0 open; commit bb5cfb9). Regresyon yok: `CFBundleIdentifier`,
  `NSAppTransportSecurity.NSAllowsArbitraryLoads` (T11'in kullanacağı yol), dizi değerleri,
  eksik yollar hepsi doğru. Noktalı anahtar hem dize hem dizi biçiminde çözülüyor. Reviewer
  sonlanmayı da kanıtladı: `rest` her turda en az bir karakter kısalıyor, boş anahtarda dahi.
Task 10: complete (commits be635e1..bb5cfb9, review clean)
Task 10: plan kusur tablosuna 2 satır eklendi (commit fdd2386).
Task 11: dispatched (BASE fdd2386, model sonnet — Apple kuralları; `parseOrThrow` doktrini
  ("çalışmadı" ile "temiz" asla aynı sinyali vermez) ve güven ayrımı (boş açıklama `certain`,
  Swift API çapraz kontrolü `firm`) vurgulandı; `plistGet`in yeni imzası bildirildi)
Task 11: implementer DONE (commit 5a45d92, apple 10/10, suite 191/191, tsc 0). Bir test
  iddiasını `toContain('izin')` → `toContain('İzin')` değiştirmiş; gerekçesi "küçük harfli
  biçim hiç eşleşmiyordu". Gerekçe ŞÜPHELİ: o testin başlığı `İzin gerekçesi eksik veya
  anlamsız (kamera izni)` ve sondaki "izni" küçük harfli, yani orijinal iddia geçmeliydi.
  Bu kez ürün kodunu değil testi değiştirmesi doğru refleks (T10'un dersi uygulanmış), ama
  yanlış gerekçe ikinci bir değişikliği gizleyebilir — review'a özel kontrol olarak verildi.
Task 11: KONTROLÖR HATASI — Türkçe konusunda ben yanılmışım. `izin` + iyelik eki `izni`
  olur (ünlü düşmesi: i-z-i-n → i-z-n-i), yani `izni`, `izin` alt dizesini İÇERMEZ.
  Implementer'ın sonucu doğruydu; gerekçesi (noktalı İ) yanlıştı. Reviewer ikisini de tespit
  etti ve testte gizli bir kusur buldu — bu yüzden şüphe yine de işe yaradı.
Task 11: review spec ✅ / quality Approved; 2 Important + 5 Minor/doğrulanmış.
Task 11: Ruling: IMPORTANT — `parseOrThrow` yanlış katmana nişan almış. Uygulama + eklenti
  hedefli sıradan bir Apple projesinde bir `Info.plist` ikili olduğunda, kural DİĞER
  dosyada zaten bulduğu HIGH şiddetli ATS açığını da beraberinde çöpe atıyor. Ayrıştırılamayan
  plist, kuralın çökmesi değil, karşılaşmayı beklediği bir durumdur. Düzeltme: dosya başına
  ele alınıyor ve okunamayan her dosya `info` şiddetinde bir BULGU olarak raporda görünüyor.
  "Bakılmadı" ile "temiz" ayrımı korunuyor — ayrım artık kapsama beyanında değil, raporun
  gövdesinde ve dosya adıyla. Yanlışsa maliyeti: bulgu listesine güvenlik açığı olmayan
  `info` kayıtları girer; `--fail-on` eşikleri bunları zaten geçirir.
Task 11: Ruling: IMPORTANT — düzeltilmiş iddia (`toContain('İzin')`) her bulguda bulunan
  sabit önekle tetikleniyor, yani testin asıl işini (izin etiketinin başlığa eklenmesi)
  hiç sınamıyor. `'kamera izni'` ile değiştiriliyor.
Task 11: minor (deferred): `<string>true</string>` biçimindeki `NSAllowsArbitraryLoads`
  bildirilmiyor — iOS o anahtarı boolean okur, dize orada ATS'i gerçekten kapatmaz;
  bildirmek yanlış pozitif olurdu.
Task 11: fix round 1/5 dispatched (2 Important + 1 Minor)
Task 11: fix round 1/5 (3 addressed, 0 open; commit cd53fe6). Doktrin uçtan uca doğrulandı:
  ikili plist + kardeş HIGH bulgu senaryosunda HIGH hayatta kalıyor, `info` bulgusu doğru
  dosyayı gösteriyor; `toMarkdown` çıktısında `info` kendi H3 başlığıyla görünüyor,
  "dosya okunamadı" diyor ve gövdesinde "temiz sayılamaz" yazıyor; `countBySeverity` doğru,
  `exitCodeFor(failOn:'high')` yalnızca-info raporda 0.
Task 11: minor (deferred): aynı okunamayan dosya için iki kural iki ayrı `info` bulgusu
  üretiyor (dosya + neden aynı). Tekrarlı ama her biri farklı bir kuralın kapsama kaybını
  bildiriyor; final review'da triyaj edilecek.
Task 11: complete (commits fdd2386..cd53fe6, review clean)
Task 11: plan kusur tablosuna 2 satır eklendi (commit b62ec13).
Task 12: dispatched (BASE b62ec13, model sonnet — 15. kural + kayıt defteri; index.ts'teki
  `PERMISSION_APIS` tuzağı ve bütünlük testinin amacı dispatch'te açıkça verildi)
Task 12: implementer DONE (commit d24ffc3, deps+integrity 11/11, suite 203/203, tsc 0).
  Sapma yok. 15 kural doğrulandı, spec §14.2 ile birebir; üç kapsam da temsil ediliyor.
Task 12: review spec ✅ / quality Approved; 2 Important + 3 Minor.
Task 12: Ruling: IMPORTANT — `deps/lockfile-missing` tek bir kök `package.json` varsayıyordu.
  İki yönde birden yanılıyor: (a) kökte bağımlılığı olmayan bir monorepo'da alt paketin
  kilitsiz bağımlılıkları hiç görülmüyor; (b) `test/fixtures/` içindeki eski bir kilit dosyası
  gerçek kökü susturuyor. Düzeltme: yerellik modeli — bir kilit dosyası bulunduğu dizini ve
  altını kapsar; her manifest kendi dizininden köke yürüyerek kapsayan kilit arar. Yanlışsa
  maliyeti: büyük bir monorepo'da kapsanmayan her manifest ayrı bulgu üretir — her biri ayrı
  bir düzeltme yeri olduğu için doğru davranış.
Task 12: Ruling: IMPORTANT — kapsam-örtüşme iddiası oyunlanabilir: iki Apple kuralı silinip
  alakasız bir kural `apple` etiketlenirse test yine geçer. Tam kimlik envanteri + aile/kapsam
  tutarlılık kontrolü ekleniyor. Gerekçe: bir güvenlik aracına kural eklemek/çıkarmak bilinçli
  ve görünür bir eylem olmalı.
Task 12: Ruling: `requires: ['text']` iddiası Faz 1'de kırılacak; SİLİNMEK yerine
  DÖNÜŞTÜRÜLMESİ için doğru cevabı testin içine yorum olarak yazdırıyorum. Gerekçe: bir
  bekçinin zaman baskısı altında silinmesi, o bekçinin hiç var olmamasından beterdir.
Task 12: fix round 1/5 dispatched (2 Important + 3 Minor)
Task 12: fix round 1/5 (5 addressed, 0 open; commits d24ffc3..9ff025f). Dört "bildirmeli" ve
  sekiz "sessiz kalmalı" vakası doğru; yerellik yürüyüşünün sonlanması izlendi (dizi uzunluğu
  her turda kesin azalıyor); çok satırlı manifestte kanıt artık `"dependencies": {` satır 4.
Task 12: complete (commits b62ec13..9ff025f, review clean). MOTOR TAMAMLANDI: 15 kural,
  210 test, 673 ms.
Task 12: plan kusur tablosuna 2 satır eklendi (commit 8029836).
Task 13: dispatched (BASE 8029836, model sonnet) — İLK DENEME BLOKE: brief yoktu.
Task 13: KONTROLÖR HATASI — brief'leri yalnızca 12'ye kadar üretmiştim. Implementer
  uydurmak yerine BLOCKED dönüp durdu; doğru davranış. 13–17 brief'leri üretildi ve görev
  aynı talimatlarla sürdürüldü. Yanlışsa maliyeti: yok — kayıp yalnızca bir tur.
Task 13: implementer DONE (commit 2d6b9ad, knowledge 9/9, suite 219/219, tsc 0). İkinci paket
  ayakta: deps tam olarak brief'in listesi (@modelcontextprotocol/sdk, @saglitz/security-core,
  yaml, zod), iki bin tanımlı, `files` içinde `knowledge` var. `packages/core/package.json`
  el değmemiş. R1 ve R3 uygulandı: `KNOWLEDGE_DIR` artık `knowledge.ts`'te ve iki düzeni
  birden çözüyor.
Task 13: Review dispatched — odak: çift-yol çözümleyicinin DERLENMİŞ dosya konumundan
  (dist/knowledge.js) her iki düzende de doğru dizine düşüp düşmediği, ve bayat boş bir
  `packages/saglitzsecure/knowledge/` dizininin `existsSync`i kandırıp kandırmayacağı.
Task 13: review spec ✅ / quality NOT APPROVED — 1 Critical, 2 Important, 2 Minor.
  Çift-yol çözümleyici DOĞRU çıktı: reviewer T14 ve T17 brief'leriyle çapraz kontrol etti,
  her iki düzende de doğru dizine düşüyor. Ayrıca yinelenen `id` çakışmasının yapısal olarak
  ULAŞILAMAZ olduğunu kanıtladı (id = yol olduğu için iki dosya aynı id'yi taşıyamaz).
Task 13: Ruling: CRITICAL — `updated: '2026-13-45'` regex'e uyuyor ama `new Date()` NaN
  üretiyor; `NaN > 90` her zaman false olduğu için `volatile` bir bölüm SONSUZA KADAR taze
  görünüyor. Tazelik garantisinin tamamı bu tek karşılaştırmaya dayanıyordu. Düzeltme:
  takvim doğrulaması (gidiş-dönüş karşılaştırmasıyla `2026-02-31` de yakalanıyor) + savunma
  amaçlı `!(ageDays <= N)` biçimi — `NaN` girdiğinde bu biçim TRUE döner, `>` ise false.
  Yanlışsa maliyeti: geçerli ama alışılmadık bir tarih biçimi reddedilir — gürültülü hata.
Task 13: Ruling: IMPORTANT — `existsSync` yalnızca varlığı sınıyor; yarım kalmış bir
  `prepack`ten kalan boş dizin gerçek içeriği gölgeliyor ve yükleyici sessizce boş Map
  dönüyor. `readdirSync(dir).length > 0` ile içerik sınanıyor.
Task 13: Ruling: IMPORTANT — şema hatalarının çoğu Zod'un İngilizce varsayılan metniyle
  çıkıyordu; bunlar bir bilgi belgesi bozuk olduğunda CLI/MCP kullanıcısının göreceği tam
  metinler. Her alana Türkçe mesaj yazdırılıyor.
Task 13: fix round 1/5 dispatched (1 Critical + 2 Important + 1 Minor)
Task 13: fix round 1/5 (3 addressed, 1 kısmi; commit eee8b8e). Kritik doğrulamalar:
  `2026-13-45` ve `2026-02-31` reddediliyor, `2024-02-29` (gerçek artık gün) KABUL ediliyor —
  yani takvim kontrolü geçerli tarihleri reddetmeye başlamamış. `not-a-date` taşıyan belge
  artık `stale: true`. Gelecek tarihli belge her iki güven düzeyinde de bayat işaretleniyor
  ve sıralamayı bozmuyor. Sınır: tam 90 gün = taze.
Task 13: fix round 2/5 dispatched — kalan: Zod, "değer yanlış" ile "alan hiç yok" hatalarını
  ayrı kanaldan geçiriyor; yazdırdığımız Türkçe mesajlar yalnızca ilkini kapsıyordu, eksik
  alan hâlâ İngilizce `Required` veriyor. Her alana `required_error`/`invalid_type_error`
  ekleniyor.
Task 13: fix round 2/5 (1 addressed, 0 open; commit 9bbe9e6). Implementer, verdiğim kod
  parçasının bir gerileme yaratacağını görüp `errorMap` kullanmış: enum'da
  `invalid_type_error`, "izin verilen değerler" mesajını ezerdi ve mevcut-ama-geçersiz bir
  değer "bir metin olmalıdır" derdi. Doğru yakalama; sekiz "hâlâ doğru çalışmalı" vakası da
  gerilememiş.
Task 13: complete (commits 8029836..9bbe9e6, review clean)
Task 13: plan kusur tablosuna 2 satır eklendi (commit 03c3ad2).
Task 14: dispatched (BASE 03c3ad2, model OPUS — bu görev transkripsiyon değil YAZARLIK;
  sekiz bilgi bölümü aracın tüm tavsiyelerinin gerekçesi). Dispatch'te en çok vurgulanan
  kural: KAYNAK UYDURMA. Testi geçirmek için makul görünen bir URL yazmak teknik olarak
  kolay; ölü bir bağlantıyı kontrol eden kullanıcı ise diğer bütün kaynaklara güvenmeyi
  bırakır. Emin olunmayan kaynak için yayıncının kanonik sayfası kullanılacak ve rapora
  yazılacak.
Task 14: implementer DONE (commit 0b1c24a, integrity 6/6, suite 230/230, tsc 0). Sekiz belge
  yazıldı; HER URL fetch edilip başlığı okunarak doğrulanmış, hiçbiri hafızadan yazılmamış.
  Uydurulamayan kaynak yok; üç kaynak plandaki sürümden FARKLI sürümde alıntılanmış çünkü
  plandaki sürüm geçersiz: ASVS 4.0.3 → 5.0.0 (bölümler yeniden numaralanmış), SLSA v1.0
  "Retired" → v1.2, "RFC 6265bis" aslında hâlâ IETF taslağı (RFC numarası yok).
Task 14: AÇIK MESELE (çapraz kesen) — ASVS 5.0.0 bölümleri yeniden numaraladığı için 15
  kuralın `asvs` alanlarındaki 4.0.3 numaraları artık bilgi tabanının alıntıladığı sürümle
  ÇELİŞİYOR: `V6.4.1` 5.0.0'da "Secret Management" değil "Authentication". Kullanıcı bir
  bulgunun ASVS referansını takip ederse yanlış gereksinime varır. Review'a olgu tespiti ve
  boyutlandırma görevi verildi; eşleme TAHMİN EDİLMEYECEK — uydurulmuş bir gereksinim
  numarası, eski bir numaradan beterdir çünkü güncel görünür ve doğrulanamaz.
Task 14: implementer ayrıca bildirdi: `prepack`, `knowledge/`i
  `packages/saglitzsecure/knowledge/` altına kopyalıyor ve orası gitignore'da değil —
  `npm pack` sonrası sekiz yinelenmiş dosya yanlışlıkla commit edilebilir ve
  `resolveKnowledgeDir()` o kopyayı tercih eder.
Task 14: review spec ✅ / quality Approved — 0 Critical, 3 Important, 10 Minor. Reviewer 26
  URL'nin HEPSİNİ fetch etti; tamamı 200 dönüyor ve alıntılanan başlıklar canlı sayfayla
  eşleşiyor. Üç sürüm kayması iddiası da doğrulandı. Yazım kalitesi: sekiz belgenin sekizinde
  de somut senaryo, kopyalanabilir yapılandırma ve ESASLI `## Sınırlar` var — üçü aracın
  KENDİSİNİ sınırlıyor ("CVE eşleştirmesi bu sürümde mevcut değildir", "temiz bir Info.plist
  tüm trafiğin şifreli olduğunu kanıtlamaz"). Türkçe çeviri değil, yazılmış.
Task 14: Ruling: ASVS meselesi TAHMİN GEREKTİRMİYOR — reviewer resmî makine-okunur eşleme
  dosyasını buldu (OWASP/ASVS deposu, `mapping_v4.0.3_to_v5.0.0.yml`) ve on iki referansın
  tamamını eşledi. Mesele "eski numara" değil, DAHA KÖTÜSÜ: çerez kurallarının
  `V3.4.1/.2/.3` etiketleri 5.0.0'da sırasıyla HSTS, CORS-ACAO ve CSP gereksinimlerine denk
  geliyor — yani kullanıcı yanlış ama makul görünen bir gereksinime varıyor. Karar: 5.0.0'a
  çevrilecek VE sürüm açıkça gösterilecek (`ASVS_VERSION` sabiti, markdown/SARIF'te
  render edilir); `asvs` girdileri çıplak `V…` kalır, böylece bütünlük testi bozulmaz.
  AYRI GÖREV olarak yürütülüyor (T14b) çünkü `packages/core/src/rules/` bu görevin dosya
  listesi dışında. Yanlışsa maliyeti: resmî eşlemenin `apple/missing-usage-description` için
  önerdiği V14.1.1 zayıf bir uyum — reviewer da öyle diyor; transkripsiyon izlenebilir
  olduğu için kendi yargımı koymuyorum, ama T14b raporunda not edilecek.
Task 14: fix round 1/5 dispatched (2 Important içerik boşluğu + 6 Minor kesinlik/atıf +
  bütünlük testinin sertleştirilmesi + .gitignore). ASVS bu turda YOK.
Task 14: fix round 1/5 (7 addressed, 1 kısmi; commit f9443da). Sertleştirilmiş testin
  GERÇEKTEN ısırdığı deneyle kanıtlandı: sırası bozuk başlıklar reddediliyor, 47 karakterlik
  kaçamak `## Sınırlar` hem uzunluk hem cümle sayısı kontrolünden düşüyor, 502 karakterlik
  tek cümle ise cümle sayısına takılıyor. Gölgeleme riski kapandı: test artık `KNOWLEDGE_DIR`i
  sevk edilen çözümleyiciden alıyor, yani bayat bir paketlenmiş kopya sessizce doğrulanmak
  yerine testi gürültülü biçimde düşürür.
Task 14: ASVS atfı doğrulandı — `github.com/OWASP/ASVS/blob/v5.0.0/…0x22-V13-Configuration.md`
  çözülüyor, immutable etikete sabitlenmiş, V13.3 altındaki dört gereksinim (13.3.1–13.3.4)
  yerinde.
Task 14: fix round 2/5 dispatched — kalan tek bulgu: kod çiti içindeki `## `-şeklindeki satır
  hâlâ gerçek başlık sayılıyor; rapor bu deliğin kapandığını söylüyordu ama reviewer inşa
  ederek aksini gösterdi. Beş satırlık düzeltme.
Task 14: fix round 2/5 (1 addressed, 0 open; commit fb28ff3). Implementer önce reviewer'ın
  çürütmesini YENİDEN ÜRETMİŞ, sonra düzeltmiş; ayrıca tur 1'in yanlış iddiasını sessizce
  silmek yerine işaretli notla düzeltmiş. Kontrolör doğrulaması: tek dosya, `headingsOf` çit
  soymayla yerinde, kanıt testi hem dışlamayı hem reddi iddia ediyor.
Task 14: complete (commits 03c3ad2..fb28ff3, review clean)
Task 14: plan kusur tablosuna 3 satır eklendi (commit 79fcad1).
Task 14b: dispatched ve DONE (commit 465fa75, suite 233/233, tsc 0). On iki satırın tamamı
  OWASP'ın `v5.0.0`-sabitli eşleme dosyasına karşı doğrulandı; reviewer tablosuyla hiçbir
  uyuşmazlık yok. `ASVS_VERSION` sabiti eklendi ve markdown/SARIF'te render ediliyor;
  `asvs` girdileri çıplak `V…` kaldığı için bütünlük testi bozulmadı.
Task 14b: Review dispatched — eşleme BAĞIMSIZ olarak yeniden doğrulatılıyor. Sadece
  numaranın eşleme dosyasıyla uyuşması yetmez; 5.0.0 gereksinim METNİNİN de kuralın tespit
  ettiği şeye uyması isteniyor, çünkü satır yanlış okunduysa numara doğru transkribe edilmiş
  olsa bile referans yanlış olur.
Task 14b: review ✅ Approved — 0 Critical, 0 Important, 3 Minor. Reviewer ham YAML'dan
  BAĞIMSIZ transkripsiyon yaptı, gereksinim metinlerini de kuralla eşleştirdi; çerez
  sıralaması transpozisyon değil, iki SPLIT satırının da iki yarısı yerinde.
Task 14b: minor (deferred) ×3 — atıf KALİTESİ gözlemleri, transkripsiyon hatası değil ve
  üçü de ASVS taksonomisinin kendi boşluğundan doğuyor: (a) `apple/missing-usage-description`
  → V14.1.1 geniş bir veri-sınıflandırma gereksinimi; (b) `deps/lockfile-missing` →
  V15.1.1/V15.2.1 yama SLA'ları hakkında, oysa kural sabitleme/tekrarlanabilirlik tespit
  ediyor ve ASVS 5.0.0'da bu kavramın karşılığı YOK; (c) `config/cors-…` → V3.5.2 yarısı
  preflight atlatma hakkında, kural ise kimlik bilgili joker. Reviewer'ın görüşü: üçünü de
  TUT — alternatifler ya yararlı bir işaretçiyi silmek ya da kulağa daha yakın gelen ama
  ilgisiz bir numara koymak; ikincisi bu görevin önlemek için var olduğu hatanın ta kendisi.
Task 14b: complete (commits 79fcad1..465fa75, review clean)
Task 15: dispatched (BASE be05bde, model sonnet). İki düzeltme taşındı: (1) `KNOWLEDGE_DIR`
  `cli.ts`'te TANIMLANMAYACAK, `knowledge.ts`'ten import edilecek; (2) kapsama-notları testi
  gerçek `STANDING_COVERAGE_NOTES` sabitini pinleyecek, benzeyen alt dizeyi değil.
Task 15: implementer BLOCKED — commit'i tutup gerçek bir çelişki bildirdi: brief'in
  `'lists rules that could not run'` testi, Task 11'in incelenmiş kararından ÖNCE yazılmıştı
  ve okunamayan plistin kuralı düşürmesini bekliyor. Doğru davranış: incelenmiş kodu
  değiştirmek yerine durdu.
Task 15: Ruling: FIXTURE ESKİMİŞ, KOD DOĞRU. Task 11'in kararı korunuyor. Eski iddia iki
  testle değiştiriliyor: (a) okunamayan plist `info` bulgusu olarak rapora ulaşıyor ve
  `rulesNotRun` boş kalıyor; (b) kapsama kanalı, keşif katmanının GERÇEKTEN ürettiği bir
  atlamayla (boyut sınırını aşan dosya) uçtan uca pinleniyor. Gerekçe: orijinal testin
  koruduğu özellik — "bakılamayan dosya kullanıcıya ulaşmalı" — hâlâ geçerli, yalnızca daha
  iyi bir yerde yaşıyor. Yanlışsa maliyeti: `rulesNotRun` kanalı yalnızca tip düzeyinde
  korunur; davranışsal garanti T2 ve T4 testlerinde zaten pinli.
Task 15: implementer DONE (commit 91c4293, suite 255/255, tsc 0). Kontrolör canlı duman
  testi: CLI bu depoyu taradı, rapor + kapsama beyanı üretti, `ASVS 5.0.0 V3.3.1…` doğru
  render etti, `--fail-on critical` ile 0 döndü. ARAÇ ÇALIŞIYOR.
Task 15: review spec ✅ / quality Approved — 0 Critical, 2 Important, 3 Minor. Reviewer,
  emeklilik gerekçemi BAĞIMSIZ olarak doğruladı: `missing-capability` ve `threw` teşhisleri
  Faz 0'da yapısal olarak ulaşılamaz, yani eski testin öncülü gerçekten imkânsızdı.
Task 15: Ruling: IMPORTANT ×2 — ikisi de bugün zararsız, ikisi de T16'da LLM istemcisinin
  ürettiği argümanlarla taşıyıcı hâle geliyor. (a) `loadScan`, doğrulanmamış `scanId`den
  dosya yolu kuruyor; reviewer `../../../../../../etc/passwd` ile traversal segmentlerinin
  onurlandırıldığını gösterdi. Taradığı depodan kod çalıştırmayı reddeden bir araç, çağıranın
  dizesiyle rastgele dosya da okuyamaz. (b) `paginate`, `limit: 0`da ilerlemeyen imleç
  (istemci sonsuz döner), negatif limitte ise `slice` semantiği yüzünden 25 bulgudan 20'sini
  döndürüyor — sınırlı bir MCP yanıtının sessizce taşması. İkisi de reddedilecek, kırpılmayacak:
  çağıran argümanının yanlış olduğunu öğrenmeli, makul görünen bir sayfa almamalı.
Task 15: Ruling: Kapsama beyanına bir satır ekleniyor — araç bu depoda 38 bulgunun 35'ini
  test dosyalarında buluyor, kalan 3'ü yanlış pozitif, gerçek kodda SIFIR bulgu var. Bu, Faz
  0 motorunun tasarım gereği davranışı (kurallar metin eşleştirici, kasıtlı fixture ile
  gerçek açığı ayırt edemez) ve `test/` dizinlerini sessizce dışlamak daha kötü olurdu.
  Ama rapor bunu kendisi söylemezse kullanıcı sayılara on saniyede güvenini kaybeder.
Task 15: KULLANICIYA SUNULACAK — yol dışlama bayrağı (`--exclude` / `.saglitzsecureignore`)
  Faz 0 kapsamında YOK ve mid-execution eklemedim. Gerçek bir özellik ve arkasında gerçek
  bir tasarım sorusu var; kullanıcıya Faz 1 önerisi olarak sunulacak.
Task 15: minor (deferred): `.saglitzsecure/scans/` budanmadan büyüyor.
Task 15: fix round 1/5 dispatched (2 Important + kapsama notu)
Task 15: fix round 1/5 (3 addressed, 0 open; commit cd645a0). Traversal koruması DOĞRU YERDE
  olduğu kanıtlandı: reviewer traversal ile ulaşılabilen gerçek bir `.json` oluşturdu,
  korumasız yolu elle okuyup içeriğin GERÇEKTEN erişilebilir olduğunu gösterdi, sonra
  `loadScan`in okumadan fırlattığını doğruladı.
Task 15: complete (commits be05bde..cd645a0, review clean)
Task 15: plan kusur tablosuna 3 satır eklendi (commit 401c17d).
Task 16: implementer DONE (commit 54864a9, suite 273/273, tsc 0). MCP inspector ile dört araç
  doğrulandı. Üç düzeltme uygulandı; iki ek sapma kendi test dosyasında ve ikisi de meşru.
Task 16: review spec ✅ / quality Approved — 0 Critical, 1 Important, 2 Minor. Reviewer GERÇEK
  bir MCP istemcisini stdio üzerinden bağladı, on iki düşmanca girdi denedi (bozuk yol, başka
  projenin scanId'si, hatalı imleç, minSeverity sırası, önbellek-yeniden-tarama, gerçek
  transport üzerinden zod sınırı) — katman sağlam. Ajv geçici çözümünün üç geçersiz SARIF
  sınıfını hâlâ reddettiği de doğrulandı.
Task 16: KONTROLÖR HATASI — review dispatch'inde "implementer dokuz kriteri de karşılandı
  işaretledi" demiştim; implementer sekiz satır listelemiş ve skill kriterini doğru biçimde
  dışarıda bırakmış. Abartma yok, çerçevem yanlıştı.
Task 16: Ruling: IMPORTANT — sır sızıntısı iddiası CLI'ın VARSAYILAN çıktı biçimini
  (`toMarkdown`) hiç denetlemiyordu. Kod bugün güvenli (maskeleme `text.ts`'te bir kez
  yapılıyor, üç renderer da maskelenmiş `excerpt`i basıyor) ama bu, bugünkü uygulamanın
  özelliği; testin garantisi değil. Bu test "Faz 0 sır sızdırmıyor" kanıtı olarak gösterilecek,
  o yüzden üçüncü yüzey ekleniyor ve tam sır dizesi de aranıyor (yalnızca kuyruğu aramak,
  ilk 20 karakterlik kısmi sızıntıyı geçirirdi).
Task 16: FAZ 0 DURUMU: dokuz kriterin sekizi karşılandı; dokuzuncu (iki Claude skill'i)
  T17'nin teslimi ve henüz yok.
Task 16: fix round 1/5 dispatched (1 Important + 1 Minor)

Task 17: review spec ✅ / quality Approved — 0 Critical/Important, 1 Minor. Implementer
  brief'imin İÇ ÇELİŞKİSİNİ buldu (kural ve bilgi kimliği testleri ikisi de `apple/` önekini
  kendine mal ediyordu) ve gevşetmenin fazla kaçmadığını deneyle kanıtladı.
Task 17: complete (commits f38d28b..18d6bd0, review clean). ON YEDİ GÖREVİN HEPSİ TAMAM.

=== FINAL WHOLE-BRANCH REVIEW (opus) ===
Sonuç: 4 Critical + 14 Important, HİÇBİRİ 280 testin yakalayabileceği bir şey değildi.
  C1 `cookies().set(...)` yazımında `indexOf('(')` `.set(`'in değil `cookies()`'in parantezini
    buluyordu; üç bayrağı da doğru ayarlamış kod "üçü de eksik" diye high bildiriliyordu.
  C2 Keşif uzantı beyaz listesi görünmezdi: Django projesi `Bulgu yok · 0 dosya · exit 0`
    veriyordu; aynı dosyalar `.ts` olunca 7 bulgu. Spec §9'un ilk cümlesinin ihlali.
  C3 Çöken bir kural yine de exit 0 veriyordu — rapor gövdesi dürüst, CI'ın okuduğu sinyal değil.
  C4 Maskeleme testleri 29 karakterlik sırrın 18 karakterlik sızıntısını geçiriyordu.
Fix dalgası: tek dispatch, 8 bulgu (C1-C4 + I1,I2,I3,I6), commit 049420f, test 280 → 311.
Fix re-review: sekizi de ADDRESSED, deneyle doğrulandı. C1 matrisi 8 yazım × 3 durum temiz.
  Mutasyon testleri: `SCANNED_EXTENSIONS`'a hayali uzantı eklenince kapsama notu değişiyor
  (yani türetilmiş, elle yazılmış değil); `KEEP` 10→28 mutantı kısa sırlarda yakalanıyor.
Ruling: C4 kalıntısı PARK EDİLDİ. `not.toContain(S.slice(10))` biçimi, 28 karakterden uzun
  sırlarda `KEEP` şişirme mutantını yakalamıyor. Üretim davranışı DOĞRU (KEEP=10; altı sır
  biçimi × dört çıktı yüzeyinde sıfır sızıntı bağımsız olarak doğrulandı) — eksik olan testin
  o davranışı pinleme gücü. İkinci fix dalgası açmıyorum: süreç tek dalga öngörüyor ve bu
  canlı bir kusur değil. Doğru düzeltme alt dize değil sınır kontrolüdür: `S.slice(0,10)`
  bulunmalı VE `S.slice(0,11)` bulunmamalı. Kullanıcıya hızlı-takip önerisi olarak sunuluyor.
  Yanlışsa maliyeti: gelecekte biri `KEEP`i büyütürse testler kırmızıya dönmez — üretimdeki
  davranış bugün doğru olduğu için risk gelecekteki bir değişiklikle sınırlı.
Ruling: Self-scan 48 → 58 bulguya çıktı; onunun onu da yeni test fixture'larının kendi
  metinlerinden geliyor (yeni C1 `describe.each` bloğunun literal çağrıları). Gerileme değil,
  aracın açıkça beyan ettiği kapsamın sonucu. Kabul edildi.
DURUM: Faz 0'ın dokuz kabul kriterinin dokuzu da karşılandı. Dal birleştirmeye hazır.
