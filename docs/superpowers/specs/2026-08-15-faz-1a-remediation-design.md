# SaglitzSecure Faz 1a — Remediation döngüsü

**Tarih:** 2026-08-15
**Durum:** Onaylandı (brainstorming çıktısı)
**Önceki:** `2026-08-14-saglitzsecure-design.md` (Faz 0 — bağlayıcı otorite, bu belge onu daraltır ve genişletmez)

---

## 1. Amaç

Faz 0 aracı **bulup söyleyen** bir tarayıcı yaptı. Faz 1a onu **düzelten** bir araca çevirir.

Kullanıcının en baştaki isteği buydu: "kullanıcı düzeltme istediğinde Claude'a ona göre çalışma
yaptıracak." Bugün Claude bir bulguyu okuyup kendi bilgisiyle düzeltebilir; bu fazdan sonra
düzeltmeyi aracın tarihli bilgi tabanına dayanarak yapar ve **düzeltmenin gerçekten işe
yaradığını kanıtlar.**

### 1.1 Faz 1 neden ikiye bölündü

Faz 0 spec'inin §13'ü Faz 1'i tek blok sayıyordu: `engine` paketi (TS ön ucu, IR üreticisi,
sembol tablosu), derin kurallar, remediation döngüsü ve iki danışmanlık aracı. Yürütme
sırasında görüldü ki bunların yarısı IR'a hiç bağımlı değil:

| | İçerik | IR gerekir mi |
|---|---|---|
| **Faz 1a** (bu belge) | `remediation_plan`, `verify_fixes`, `threat_model`, `deep_review_protocol`, 2 skill | hayır |
| **Faz 1b** (sonraki spec) | `engine` paketi: TS ön ucu, IR üreticisi, sembol tablosu, derin web/backend kuralları | evet |

Bir bulgu zaten dosya, satır, maskelenmiş kanıt, `remediationHint`, CWE, ASVS ve bir bilgi
bölümü taşıyor. Düzeltme planı üretmek için gereken her şey orada. Motoru beklemek, aracın
en çok istenen yeteneğini en büyük alt sistemin arkasına koymak olurdu.

### 1.2 Kapsam dışı

- IR, TypeScript ön ucu, sembol tablosu, yeni kurallar — hepsi Faz 1b.
- Taint analizi — Faz 3.
- Aracın kaynak dosyaları kendisinin değiştirmesi. Bu bir gecikme değil, kalıcı bir karar
  (§6).

---

## 2. Kararlar özeti

| Karar | Seçim | Gerekçe |
|---|---|---|
| `remediation_plan` çıktısı | Uygulanabilir **plan** (hedef, güvenli kod, sıra, bilgi bölümünün sınırları) — yama değil | Faz 0 motoru metin eşleştirici; güvenilir yama üretemez ve yanlış yama doğrudan bozuk kod demektir |
| Bulgu eşleştirme | İçerik tabanlı **parmak izi** | Satır numarası, düzeltme uygulandığı anda kayar |
| Parmak izinin yeri | `Finding.fingerprint`, SARIF `partialFingerprints` olarak da yayılır | Aynı hesaplama GitHub Code Scanning'in commit'ler arası izlemesini de besler |
| `verify_fixes` çıktısı | Üç küme: kapanan, kapanmayan, **yeni ortaya çıkan** | Bir düzeltme yeni bir açık açabilir; yalnızca "eskisi gitti mi" bakan doğrulama kendi hasarını görmez |
| Dosya yazma | Araç hiçbir kaynak dosyaya dokunmaz | Faz 0 §6.1'in devamı |

---

## 3. Bulgu parmak izi

Bu fazın taşıyıcı mekanizması. Yanlış tasarlanırsa `verify_fixes` tam da işe yaraması gereken
anda yalan söyler.

### 3.1 Problem

`verify_fixes`, düzeltme öncesi ve sonrası taramaları karşılaştırır. `ruleId + dosya + satır`
ile eşleştirmek işe yaramaz: bir düzeltme dosyanın başına iki satır eklerse aşağıdaki her
bulgunun satırı kayar ve araç hepsini "kapandı, yerine yenisi açıldı" diye raporlar. Rapor
teknik olarak doğru, pratik olarak kullanılamaz.

### 3.2 Tanım

```ts
/**
 * Bulgunun taramalar arası kimliği. Satır numarası İÇERMEZ: bir düzeltme
 * uygulandığı anda satırlar kayar ve satıra dayalı bir kimlik, tam olarak
 * doğrulanması gereken anda her bulguyu "kapandı" gösterir.
 *
 * İçerik değişirse parmak izi de değişir — ki bir düzeltme tam olarak içeriği
 * değiştirir. Bu kasıtlıdır: düzeltilen bulgu artık üretilmez, üretilirse de
 * farklı bir parmak izi taşır ve "kapanmadı" olarak görünür.
 */
export type Fingerprint = string;

export function fingerprintOf(finding: Finding): Fingerprint;
```

Girdi, şu üçünün normalize edilmiş birleşimidir:

1. `ruleId`
2. İlk kanıtın `file` alanı (depo köküne göreli, `/` ayırıcı)
3. İlk kanıtın `excerpt` alanı — **maskelenmiş hâliyle**, ardışık boşluklar tek boşluğa
   indirilmiş ve baştaki/sondaki boşluk atılmış

Çıktı bu birleşimin SHA-256'sının ilk 16 onaltılık karakteri. Hash `node:crypto` ile
hesaplanır; `@saglitz/security-core`'un bağımlılık kısıtı korunur (Node yerleşiği, paket
bağımlılığı değil).

Kanıt zaten maskelenmiş olduğu için parmak izi bir sırrın türevi olmaz — maskeleme
`evidenceAt` içinde, parmak izinden önce gerçekleşir.

### 3.3 Kabul edilen sınırlar

- **Aynı dosyada aynı kuralın aynı metinli iki bulgusu aynı parmak izini taşır.** Bu kabul
  edilmiştir: ikisi de aynı düzeltmeyi gerektirir ve `verify_fixes` küme mantığıyla çalışır,
  sayım mantığıyla değil.
- **Dosya taşınırsa parmak izi değişir.** Bir yeniden adlandırma, bulguyu "kapandı + yeni
  açıldı" gösterir. Bunu çözmek yeniden adlandırma tespiti gerektirir; Faz 1a bunu yapmaz ve
  `verify_fixes` çıktısı bu sınırı `limitations` alanında söyler.
- **Kanıtın bir karakteri bile değişirse parmak izi değişir.** Bir düzeltme aynı satırı
  değiştirdiğinde bulgu "kapandı" görünür — ki doğrudur, çünkü motor onu artık üretmiyorsa
  gerçekten kapanmıştır. Motor hâlâ üretiyorsa yeni parmak iziyle "yeni ortaya çıkan"
  kümesine düşer ve kullanıcı bunu görür.

---

## 4. `verify_fixes`

```ts
interface VerifyResult {
  baselineScanId: string;
  currentScanId: string;
  closed: Finding[];      // temel taramada vardı, şimdi yok
  stillOpen: Finding[];   // ikisinde de var (parmak izi eşleşiyor)
  introduced: Finding[];  // temel taramada yoktu, şimdi var
  limitations: string[];
}
```

Çalışması: verilen `scanId`'yi temel alır, aynı kök üzerinde **yeni bir tarama** çalıştırır,
iki bulgu kümesinin parmak izlerini karşılaştırır.

**`introduced` kümesi bu aracın asıl değeridir.** Bir düzeltme sıklıkla yeni bir açık açar —
`sameSite: 'none'` eklerken `secure`'ü unutmak, CSP'ye bir alan eklerken `'unsafe-inline'`
bırakmak, bir sırrı ortam değişkenine taşırken `NEXT_PUBLIC_` öneki kullanmak. Yalnızca
"eskisi gitti mi" diye bakan bir doğrulama, düzeltmenin kendi hasarını göremez.

`limitations` her zaman en az şunu taşır: yeniden adlandırılan bir dosyanın bulgularının
kapandı + yeni açıldı olarak görüneceği; ve temel taramadan sonra kural kümesi değiştiyse
(paket güncellendi) karşılaştırmanın iki farklı motoru kıyasladığı.

### 4.1 Doktrin

**"Düzeltildi" yalnızca motorun o bulguyu artık üretmediği gösterilerek söylenir.**

Bu cümle Faz 0'da `security-audit` skill'inde bir yasak olarak vardı. Faz 1a ona mekanizma
verir: `verify_fixes` çalıştırılmadan bir bulgu kapandı sayılamaz, ve `closed` kümesinde
olmayan bir bulgu için "düzelttim" demek skill'in ihlalidir.

---

## 5. `remediation_plan`

Girdi `scanId` ve `findingIds[]` (parmak izleri). Her bulgu için:

| Alan | İçerik |
|---|---|
| `target` | Dosya + satır aralığı |
| `change` | Güvenli varsayılan kod, **projenin kendi kalıbına uydurulmuş** (bkz. §5.1'in sonundaki durum notu) |
| `rationale` | Bilgi tabanı bölümüne bağlı, tarihli |
| `knowledgeLimits` (Faz 1a'da `breakingRisk`ten yeniden adlandırıldı) | Bilgi bölümünün kendi epistemik sınırı — bu değişikliğin neyi bozabileceği ve nasıl doğrulanacağı DEĞİL |
| `order` | Birbirine bağlı düzeltmelerde uygulama sırası |

### 5.1 "Projenin kendi kalıbı" ne demek

Araç, plan üretirken projeden okur: hangi framework (`next`, `vite`, `express`, `fastify`),
hangi dil sürümü, hangi paket yöneticisi, ve bulgunun yakınında hâlihazırda hangi yardımcı
fonksiyonlar var. `res.cookie` kullanan bir projeye `cookies().set` örneği vermek, teknik
olarak doğru ama uygulanamaz bir plandır.

**Kalıbı okuyamazsa genel bir öneri verir ve bunu söyler.** Uydurmaz. Bu, Faz 0'ın §8.2
uydurma yasağının remediation'a taşınmış hâlidir.

> **Durum (tailoring turu, 0.4.0 sonrası):** Tanımın iki yarısı da artık TESLİM EDİLDİ.
>
> - **"Okuyamazsa söyler"** — Task 10 honesty pass'ten beri geçerli, değişmedi.
> - **"Okuyabildiğinde kodu o kalıba UYDURUR"** — bilgi belgeleri, `## Correct
>   configuration` bölümündeki bir bloğun hangi `ProjectIdiom` alanının hangi değeri için
>   yazıldığını artık makine tarafından okunabilir biçimde BEYAN ediyor:
>   `<!-- idiom: cookieApi=res.cookie -->`. Bu beyanlardan tam olarak BİRİ projenin
>   taşıdığı bir değeri adlandırıyorsa `change.snippet` o bloktur (giriş cümlesi dahil) ve
>   `change.snippetSelectedFor` seçimi hangi olgunun sürüklediğini söyler. Spec'in kendi
>   örneği artık davranış: `res.cookie` yazan proje `res.cookie` biçimini, `cookies().set`
>   yazan `cookies().set` biçimini alır (`remediation.test.ts`, "gives two projects that
>   differ only in their cookie API different code").
>
> Hiçbir şey UYDURULMUYOR: seçim, düz yazı benzerliğine değil belgenin kendi beyanına
> dayanır; sıfır eşleşmede — ya da birden fazla eşleşmede — bölümün tamamı döner ve mevcut
> dürüstlük mekanizması (`tailored`/`idiom` ve plan notu) eskisi gibi çalışır. `tailored`ın
> ANLAMI DEĞİŞMEDİ: hâlâ yalnızca "projeye dair gerçek bir olgu okundu" der; "snippet bu
> projeye uyuyor" iddiasını taşıyan alan ayrı bir alandır, `change.snippetSelectedFor`.
>
> **On bir belgeden yalnızca BİRİ işaretlendi:** `doctrine/session-and-cookies`. Tek bir
> evrensel cevabı olan bir bölümü işaretlemek, var olmayan bir seçimi ima ederdi. Bariz
> ikinci aday `web/cors-and-cross-origin` bilinçli olarak İŞARETLENMEDİ ve gerekçesi bu
> mekanizmanın sınırını tanımlıyor: iki varyantını (Express middleware / Next.js Route
> Handler) ayırt edebilecek tek olgu `framework`, ve o olgu `next.config.*`ten okunan
> PROJE GENELİ bir gerçek — oysa bulgu DOSYA BAZINDA. Express ya da özel sunucu barındıran
> bir Next.js deposu sıradandır; orada `src/server.ts`teki bir CORS bulgusuna Route Handler
> kodu verilirdi. `cookieApi`de bu sorun yok: kaynaktan okunur ve projenin cookie'yi
> gerçekten nasıl yazdığını izler. Bu kural artık bir anket maddesi değil, bir MEKANİZMA:
> `IDIOM_FACTS`teki her olgu `grain: 'file' | 'project'` taşır ve proje taneli bir olguya
> konmuş işareti hem doğrulayıcı hem seçici reddeder — reddin mesajı alan adını değil
> GEREKÇEYİ yazar. Aynı şekilde işaretlerin kullanıcıya sızmaması da artık varsayılan:
> `KnowledgeDoc.body` işaretsiz hâldir, ham gövdeyi isteyen tek çağıran (`selectSnippet`)
> onu `rawBody` diye adıyla ister. Bulgudan daha kaba taneli bir olguyla seçim yapmak,
> dosya seviyesinde bir olgu ya da kural-farkında bir seçici ister — ayrı bir tasarım turu.
> Bkz. plan'ın "Faz 1a tamamlanma kontrolü" kriter 4 satırı.

### 5.2 Sıra neden bir alan

Bazı düzeltmeler birbirine bağlıdır: `.env`'i `.gitignore`'a eklemeden içindeki anahtarı
iptal etmek, anahtarın bir sonraki commit'te tekrar sızmasına izin verir. Sıra, bunun gibi
bağımlılıkları açık eder.

---

## 6. Değişmez kısıt: araç kaynak dosyalarını değiştirmez

Faz 0 §6.1: *"Tarayıcı hiçbir dosyayı değiştirmez. Tek yazdığı yer `.saglitzsecure/`."*
Faz 1a bunu **korur**, gevşetmez.

Plan üretilir, **Claude uygular**, araç doğrular. Üç sebeple:

1. Uygulama, bağlamı ve kullanıcının onayını gerektirir — aracın göremediği şeyler.
2. Bir güvenlik aracının tarattığı repoya yazma yetkisi olması, aracın kendisini bir saldırı
   yüzeyine çevirir. Faz 0 kod çalıştırmayı bu sebeple reddediyor; yazma da aynı ailedendir.
3. Doğrulayan ile uygulayanın aynı olması, doğrulamayı anlamsızlaştırır.

---

## 7. `threat_model` ve `deep_review_protocol`

Bu ikisi motorun ulaşamadığı alan içindir: bozuk yetkilendirme, tenant izolasyonu, iş mantığı
hataları. Bunlar IR ile de çözülmez — model muhakemesi gerektirir. Araç muhakemeyi yapmaz,
**yöntemi verir.**

**`threat_model`** proje tipine göre tehdit modeli üretir: hangi varlıklar, hangi güven
sınırları, hangi saldırgan, ve hedeflenmesi gereken ASVS seviyesi (L1/L2/L3) ile o seviyeye
giden yol. Proaktif katman — kullanıcının "sistemimi olabildiğince güvenli yap" isteğinin
karşılığı.

**`deep_review_protocol`** bir alan için (`authz`, `tenant`, `business-logic`, `session`)
Claude'a katı bir denetim protokolü verir: hangi dosyalara hangi sırayla bakılacak, her
dosyada hangi soru sorulacak, ve **kanıtsız bulgu yazma yasağı**. Çıktı bir bulgu listesi
değil, bir yöntemdir; bulguları Claude üretir ve her birini dosya+satır göstererek
gerekçelendirmek zorundadır.

İkisi de bilgi tabanına bağlıdır ve kapsanmayan bir alan için "bu alan kapsamda değil" der.

---

## 8. Skill'ler

İki yeni skill, Faz 0'ın ikisinin yanına:

- **`remediation`** — "şu bulguları düzelt" isteğinin karşılığı. `remediation_plan` → uygula →
  `verify_fixes` → sonucu sun. `closed` kümesinde olmayan bir bulgu için "düzeltildi" demeyi
  yasaklar; `introduced` kümesini her zaman aktarır.
- **`threat-modeling`** — kod yazılmadan önce, bir sistemin tehdit modelini çıkarmak için.

Faz 0'ın skill doğrulama testi bunları da kapsar: her araç adı, kural kimliği ve bilgi bölümü
kimliği var olmalıdır.

---

## 9. Sürüm etkisi

`Finding` tipine `fingerprint` alanı eklenmesi `@saglitz/security-core`'un genel API'sini
değiştirir. İki paket de **0.2.0**'a çıkar. `fingerprint` zorunlu alandır — isteğe bağlı
yapmak, onu üretmeyen bir yolu mümkün kılar ve `verify_fixes` sessizce eşleşmeyen bulgular
görür.

SaglitzDesign `core`'u gömdüğü için, oradaki sürüm de güncellenmelidir. Faz 0'ın preflight
betiği iki paketin sürüm kilidini zaten denetliyor; SaglitzDesign ayrı bir depo ve ayrı bir
yayın turudur.

---

## 10. Test stratejisi

- **Parmak izi kararlılığı:** aynı bulgu için aynı parmak izi; satır numarası değiştiğinde
  (dosyanın başına satır eklendiğinde) **aynı** parmak izi; kanıt içeriği değiştiğinde
  **farklı** parmak izi. Bu üçü, mekanizmanın tamamıdır.
- **`verify_fixes` üç kümesi:** her biri için ayrı senaryo, ve özellikle `introduced` —
  gerçekten yeni bir açık açan bir düzeltme kurgulanır (`sameSite: 'none'` eklenip `secure`
  eklenmemesi), ve aracın onu yakaladığı gösterilir.
- **`remediation_plan` kalıp okuma:** `res.cookie` kullanan bir projeye `res.cookie` biçiminde,
  `cookies().set` kullanana o biçimde plan üretilir. Kalıp okunamayan bir projede planın genel
  olduğu ve bunu **söylediği** doğrulanır.
- **Yazma yasağı:** `remediation_plan` ve `verify_fixes` çalıştıktan sonra taranan kökte
  `.saglitzsecure/` dışında hiçbir dosyanın değişmediği bir testle zorlanır.
- **Skill doğrulama:** yeni iki skill'in andığı her araç, kural ve bilgi bölümü var olmalıdır.

---

## 11. Kabul kriterleri

Faz 1a, aşağıdakilerin tamamı doğru olduğunda biter:

1. `fingerprintOf` üç kararlılık testini geçer (aynı bulgu, kayan satır, değişen içerik).
2. SARIF çıktısı `partialFingerprints` taşır ve şema doğrulamasını hâlâ geçer.
3. `verify_fixes` üç kümeyi doğru ayırır, ve `introduced` gerçekten yeni açılan bir açığı
   yakalar.
4. `remediation_plan` projenin kalıbına uyan kod üretir; kalıbı okuyamadığında genel öneri
   verir ve bunu açıkça söyler.
5. `threat_model` ve `deep_review_protocol` bilgi tabanına bağlıdır ve kapsanmayan alan için
   "kapsamda değil" der.
6. İki yeni skill, referans doğrulama testini geçer.
7. Araç, taranan kökte `.saglitzsecure/` dışında hiçbir dosyayı değiştirmez — testle zorlanır.
8. `@saglitz/security-core` çalışma zamanı bağımlılıkları hâlâ yalnızca `zod`.
9. Preflight betiği yeni sürümde (0.2.0) yeşil.

---

## 12. Faz 1a'da bilinçli olarak yapılmayanlar

IR üreticisi, TypeScript ön ucu, sembol tablosu, yeni kurallar, taint, yama üretimi, dosya
yazma. İlk dördü Faz 1b'nin; taint Faz 3'ün; son ikisi kalıcı olarak kapsam dışı.
