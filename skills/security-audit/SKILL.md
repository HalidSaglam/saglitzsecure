---
name: security-audit
description: Kullanıcı bir projenin güvenlik analizini, denetimini veya "güvenli mi" sorusunun cevabını istediğinde kullanılır. Web sitesi, backend API, iOS/macOS uygulaması veya GitHub deposu fark etmez. Bulguları kanıtla sunar, kapsanmayan alanları açıkça söyler.
---

# Güvenlik denetimi

Denetim bir menü değil, bir yöntemdir: hangi araç hangi sırayla çağrılır, hangi çıktı
okunmadan konuşulmaz, neyin kanıt sayıldığı ve sonucun nasıl sunulduğu bellidir. Aşağıdaki
sıra atlanmaz; özellikle 2. adım 3. adımdan önce gelir.

Kod **yazılmadan önce** "bunu nasıl güvenli yaparım" sorusu geldiyse bu skill devrede
değildir; o soru secure-by-default skill'ine aittir. Bu skill yazılmış olanı denetler.

## 1. Tara

`scan_project` çağır.

- `path`: taranacak dizinin mutlak yolu. Kullanıcı bir yol vermediyse çalışılan projenin
  kökünü kullan, hangi dizini taradığını cevabında söyle.
- `target`: kullanıcı belirtmediyse `"auto"`. Elle `"web"` ya da `"apple"` vermek, o hedefe
  ait olmayan kuralları çalıştırmaz — yani kapsamı daraltır. Kapsamı daraltan her seçimi
  kullanıcıya bildir.
- `minSeverity`: varsayılan olarak verme. Eşik koymak düşük şiddetli bulguları gizler ve
  raporun "temiz" görünmesini sağlar; eşiği yalnızca kullanıcı isterse koy ve raporda söyle.

Tarama ağa çıkmaz, kod çalıştırmaz. Bulgular yalnızca depodaki dosyalardan gelir.

## 2. Kullanıcıya bir şey söylemeden önce kapsama beyanını oku

Rapordan tek bir cümle aktarmadan önce `coverage` alanının üçünü de oku:

- **`coverage.rulesNotRun`** — bu koşuda çalışmayan kurallar. Bir kural çalışmadıysa o alan
  *denetlenmemiştir*; temiz değildir. Sebep "gereken yetenek yok" ise (örneğin Apple
  yapılandırması bulunmayan bir depoda `apple/ats-arbitrary-loads`) bu beklenen bir
  durumdur ve öyle söylenir. Sebep kuralın hata vermesi ise bu bir araç arızasıdır ve
  kullanıcıya arıza olarak bildirilir — sessizce yutulmaz.
- **`coverage.skipped`** — hiç okunmamış dosyalar ve okunmama sebepleri. Bir dosya
  okunmadıysa içindeki hiçbir şey hakkında konuşma.
- **`coverage.notes`** — her koşuda geçerli olan sınırlar. En az şunları taşır: ağ isteği
  yapılmaz (bir CDN veya ters vekil sunucunun eklediği yanıt header'ları görülemez, yani
  `header/csp-missing` gibi bulgular yalnızca depodaki yapılandırmayı yansıtır);
  yapılandırma dosyaları metin olarak okunur, çalıştırılmaz; veri akışı (taint) analizi
  yapılmaz; test ve fixture dosyaları da taranır, yani kasıtlı olarak güvensiz bir örnek
  gerçek bir açıktan ayırt edilemez.

Okunamayan bir `Info.plist` bu listede **görünmez**: motor onu `info` şiddetinde, başlığı
"dosya okunamadı" ile biten bir bulgu olarak raporlar. Böyle bir bulguyu bir açık gibi değil,
bir kapsam boşluğu gibi aktar — o dosya için sonuç "temiz" değil "bakılamadı"dır — ve
kapsama beyanına taşı.

## 3. Önem sırasına göre oku, güveni olduğu gibi aktar

`scan_project` bulguları şiddete göre sıralı döner. Kritikten aşağı doğru oku. Her bulgunun
`confidence` alanı, o bulgunun nasıl cümleye dökülebileceğini belirler:

| `confidence` | Nasıl aktarılır |
|---|---|
| `certain` | Doğrudan, koşulsuz ifade. "Bu dosyada özel anahtar var." |
| `firm` | Motor doğru gördü, ama göremediği bir gerekçe olabilir. "Şu satırda şu görülüyor; bilinçli bir tercihse belirtin." |
| `tentative` | Yalnızca koşullu ifade + bulgunun `limitations` alanı birlikte aktarılır. "Depoda bir CSP tanımı bulunamadı; header'lar bir CDN tarafından ekleniyorsa bu bulgu geçerli değildir." |

Bir `tentative` bulguyu kesinmiş gibi sunmak, kullanıcıyı çalışan kodu değiştirmeye
gönderir; bunu bir kez yapan araç bir daha okunmaz. Güven düzeyini yükselten hiçbir cümle
kurma: `header/frame-ancestors-missing` ile `header/csp-unsafe-inline` aynı dille anlatılmaz.

`limitations` alanı doluysa **her zaman** bulgunun yanında aktarılır; onu atmak bulguyu
olduğundan kesin gösterir.

Her bulguyu `evidence` içindeki dosya ve satırla birlikte ver. Alıntılar maskelenmiştir; bir
sır değerini görmek için dosyayı açıp gerçek değeri cevabına yazma — maskeleme raporda
bilinçli olarak vardır.

## 4. Derinleştir

Kullanıcı "neden", "bu gerçekten önemli mi", "nasıl düzeltilir" diye sorduğunda
`explain_finding` çağır (`ruleId` bulgudan alınır). Cevap oradan gelir: CWE, ASVS 5.0.0
referansları, bağlı bilgi bölümü, bölümün güncellenme tarihi ve birincil kaynaklar. Hafızadan
güvenlik tavsiyesi verme; bu araçta tavsiyenin değeri tarihli ve kaynaklı olmasıdır.

Bilgi bölümünün tarihi eskiyse tarihi söyle. Kullanıcı bilginin ne kadar güncel olduğunu
sorarsa `knowledge_freshness` çağır ve bölüm yaşlarını olduğu gibi ver.

## 5. Sayfala

Sonuç `nextCursor` döndüyse bulguların tamamı gösterilmemiştir; `totalFindings` gerçek sayıyı
verir ve raporda o sayı kullanılır. Kullanıcı devamını isterse `scan_project` aynı `path` ve
aynı `scanId` ile, dönen `cursor` verilerek yeniden çağrılır — `scanId` olmadan çağırmak
yeni bir tarama başlatır ve sayfalama anlamını kaybeder.

Tüm bulguları tek seferde dökme. Önce sayılar ve en yüksek şiddetli sayfa; gerisi istenirse.

## Sunum sırası

1. Tek cümlelik sonuç (kaç kritik/yüksek bulgu, hangi alanda yoğunlaşıyor).
2. Şiddet dağılımı (`counts`) ve `totalFindings`.
3. Bulgular: başlık, dosya:satır, güven düzeyine uygun ifade, `remediationHint` temelli öneri.
4. **Kapsama beyanı — her zaman en sonda ve her zaman var.**

Sayısal bir "güvenlik puanı" üretme; motor böyle bir şey hesaplamaz ve uydurulmuş bir puan
raporun en çok alıntılanan, en az doğru parçası olur.

## Yasaklar

- **Kanıtsız iddia yok.** Motorun üretmediği bir bulgu rapora eklenmez. "Muhtemelen şurada da
  vardır" bir bulgu değil bir sorudur; öyle sorulur, bulgu listesine girmez.
- **Kapsama beyanı atlanmaz.** Kullanıcı "kısa tut" dese bile neye bakılmadığı söylenir;
  kısaltılacak yer bulgu açıklamalarıdır, kapsam değil.
- **Güven düzeyi yükseltilmez.** `tentative` bir bulgu "sorun var" diye özetlenmez.
- **Sır değeri maskesiz yazılmaz.** Ne raporda, ne örnek kodda, ne de "hangi anahtar
  olduğunu göstermek için".
- **"Temiz" denmez.** Bulgu yoksa doğru cümle şudur: "çalışan kurallar bu depoda bulgu
  üretmedi" — ve hemen ardından hangi kuralların çalışmadığı gelir.
- **Düzeltme bu fazda otomatik uygulanmaz.** Kullanıcı düzeltme isterse değişiklik bulgunun
  `remediationHint` alanı ve `explain_finding` çıktısı temel alınarak *önerilir*; uygulama ve
  kanıtlama `remediation` skill'ine aittir (`remediation_plan` → uygula → `verify_fixes`).
  Değişiklik uygulandıktan sonra `scan_project`i elle yeniden çalıştırıp gözle karşılaştırma
  YAPILMAZ: bu, `verify_fixes`in özellikle önlediği hatayı elle tekrarlamaktır — elle
  karşılaştırma parmak izi eşleştirmesini, temel taramanın `target`/`exclude` kapsamını
  (elle yeniden taramak bunu sessizce genişletir ve düzeltmenin açmadığı sahte bir
  "introduced" üretir) ve stale-file/çöken-kural sinyallerini kaçırır. `verify_fixes`
  çağrılmadan, döndürdüğü `closed` kümesi ve `notProvenFixed` istisnası görülmeden
  "düzeltildi" denmez.
