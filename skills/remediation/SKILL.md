---
name: remediation
description: Kullanıcı bulunan güvenlik açıklarının düzeltilmesini istediğinde kullanılır — "şunları düzelt", "bunu nasıl kapatırım", bir denetim raporundan sonraki her düzeltme isteği. Düzeltmeyi uygular ve düzeltmenin gerçekten işe yaradığını KANITLAR.
---

# Düzeltme

Bu skill üç aşamalı bir döngüdür: plan al, uygula, kanıtla. Aşama atlanmaz — özellikle
sonuncusu. Bir düzeltme yalnızca dosyaya yazılmışsa değil, yeniden taramada bulgunun
kapandığı gösterilmişse tamamlanmıştır.

Kod **yazılmadan önce** "bunu nasıl güvenli yaparım" sorusu geldiyse bu skill devrede
değildir; o soru secure-by-default skill'ine, yazılmış olanı denetlemek ise security-audit
skill'ine aittir. Bu skill zaten bulunmuş bulguları kapatır.

## 1. Temel taramayı al

Elde kullanılabilir bir `scanId` yoksa önce `scan_project` çağır. Düzeltmeden önceki durum
kaydedilmeden doğrulama yapılamaz — neyin kapandığını söyleyebilmek için "öncesi" diye bir
referans nokta gerekir.

`remediation_plan` ve `verify_fixes` **aynı `scanId`'ye** bakar. Eski bir konuşmadan kalma ya
da elle hatırlanan bir `scanId` kullanma; en güncel `scan_project` çağrısının döndürdüğü
kimliği kullan. Proje bu taramadan sonra değiştiyse (başka bir düzeltme, başka bir commit)
o `scanId` artık geçerli bir "öncesi" değildir — yeniden tara.

## 2. Plan iste

`remediation_plan`'ı, düzeltilecek bulguların `fingerprint` değerleriyle (`findingIds`) ve
1. adımdaki `scanId` ile çağır. Bu parmak izleri **aynı taramadan** gelmelidir: `remediation_plan`
taramada bulunmayan bir parmak izi verildiğinde kısmi bir plan döndürmez, hata fırlatır. Eski
bir taramadan kopyalanmış ya da elle yazılmış bir parmak izini asla verme; her zaman az önce
aldığın `scan_project` çıktısındaki `fingerprint` alanlarını kullan. Hata alırsan taramayı
yenile ve parmak izlerini oradan tekrar al — plan yarım bırakılıp devam edilmez.

Dönen `steps` listesi `order` alanına göre sıralıdır ve **o sıra korunur**. Sıra keyfi değil:
`.env`'i `.gitignore`'a eklemeden içindeki anahtarı iptal etmek, anahtarın bir sonraki
commit'te tekrar sızmasına izin verir. Adımları şiddete, dosya adına ya da kendi tercihine
göre yeniden sıralama.

## 3. Her adımın `change.tailored` ve `change.idiom` alanlarına birlikte bak

Bu iki alan ayrı okunmaz; biri diğerinin kanıtıdır.

- **`tailored: false`** — proje hakkında hiçbir gerçek okunamadı, önerilen `snippet` geneldir.
  Bunu kullanıcıya söyle ve kodu uygulamadan önce projenin kendi yazımına (framework, mevcut
  yapılandırma dosyası, çerez API'si) sen uyarlayarak uygula.
- **`tailored: true`** — bu, "projeye ait en az bir gerçek vakıa okundu" demektir, "snippet bu
  projeye tam oturur" demek DEĞİLDİR. Bu durumda `change.idiom` içindeki vakıaları oku: hangi
  gerçek okunmuş (ör. framework adı, header yapılandırma dosyası, çerez yazımı, paket
  yöneticisi). `idiom` boşsa ya da okunan vakıa uygulanacak dosyayla ilgisizse `snippet`'i
  yine de gözden geçirmeden yapıştırma; `tailored: true` bir onay değil, neyin bilindiğinin
  bir listesidir.

## 4. Uygula

Değişiklikleri sen yaparsın; `remediation_plan` hiçbir dosyaya yazmaz, yalnızca hedef
(`target.file`, `target.line`), önerilen kod ve gerekçeyi döner.

## 5. Doğrula

Değişiklikleri uyguladıktan sonra `verify_fixes`'i 1. adımdaki `scanId` ile çağır. Bu araç
o taramayı temel alıp yeniden tarar; `scan_project`'i yeniden çağırıp elle karşılaştırma
yapmaya gerek yoktur ve elle yapılan karşılaştırma parmak izi mantığını kaçırabilir.

## 6. Üç kümeyi de aktar

`verify_fixes` `closed`, `stillOpen`, `introduced`, `limitations` ve `coverage` döner;
hepsi aktarılır.

- **`closed`** — artık üretilmeyen bulgular. "Düzeltildi" denebilecek TEK küme budur — ama
  aşağıdaki `notProvenFixed` yasağına bakmadan bu kümeyi olduğu gibi "düzeltildi" diye
  raporlama.
- **`stillOpen`** — hâlâ üretilen bulgular. Düzeltme uygulanmamış ya da işe yaramamış demektir.
- **`introduced`** — temel taramada yoktu, şimdi var. Bir düzeltmenin kendi açtığı yeni açık.
  Bu küme özellikle vurgulanır: bir bulguyu kapatırken bir başkasını açmak, bu döngünün var
  olma sebebi olan hatadır.
- **`coverage`** — bu doğrulama taramasının tam kapsama beyanı (`scan_project`'in döndürdüğüyle
  aynı şekil). `rulesNotRun`da `reason: 'threw'` taşıyan bir kayıt varsa bir kural bu turda
  ÇÖKMÜŞ demektir; bu, CLI'ı çıkış kodu 2 yapan sinyalin ta kendisidir ve `closed`'daki
  `notProvenFixed` bulgularının bir kısmının NEDENİNİ açıklar (aşağıya bakın).

## Yasaklar

- **`closed` kümesinde olmayan bir bulgu için "düzeltildi" denmez.** Motorun o bulguyu artık
  üretmediği gösterilmeden yapılan düzeltme iddiası, kullanıcının kapandığını sandığı bir
  açıkla yaşamasına yol açar.
- **Bir `closed` bulgu `notProvenFixed` işaretiyle geldiyse, kapanışı tek başına "düzeltildi"
  saymadan önce NEDENİNİ ayır.** İki farklı kaynaktan gelebilir, ikisi de `limitations`de
  adıyla anılır:
  - **Dosya taranmadı.** Bir dosya `.gitignore`'a eklendiğinde ya da bir dışlama desenine
    girdiğinde bir sonraki taramada hiç okunmaz; içindeki bulgu de bu yüzden `closed`'a
    düşer — sızan kimlik bilgisi hâlâ dosyada, hâlâ geçerli olsa bile. Taranmayı bırakmış bir
    dosya düzeltilmiş bir dosya değildir. `limitations` dosyayı adıyla anar; "kapandı" demeden
    önce dosyanın gerçekten silindiğini ya da (sır bulgularında) anahtarın gerçekten
    döndürüldüğünü kullanıcıya sor ya da doğrula.
  - **Kural çöktü.** Bu, dosya türünden BAĞIMSIZDIR ve YALNIZCA sır bulgularıyla sınırlı
    değildir — herhangi bir bulgu, kendi kuralı bu doğrulama turunda çöktüğü için `closed`'a
    düşmüş olabilir (bkz. `coverage`). `limitations` bu durumda bir dosya yolu değil bir
    `ruleId` anar; o kural bu turda bulguyu HİÇ DEĞERLENDİREMEDİ, düzeltmeyi görüp onaylamadı.
- **`introduced` kümesi asla atlanmaz**, boş olsa bile "yeni bir açık oluşmadı" diye açıkça
  söylenir. Bir düzeltme sıklıkla yeni bir açık açar; bunu göstermeyen bir doğrulama yarımdır.
- **`verify_fixes`'in `limitations` alanı aktarılır.** İki tanesi özellikle yanıltıcı
  sonuçlara yol açar: yeniden adlandırılan bir dosyanın bulguları hem `closed` hem
  `introduced` kümesinde görünür (dosya taşındı, açık kapanmadı); ve sabit yazılı bir sırrı
  yalnızca döndürüp koddan çıkarmamak bulguyu KAPATMAZ — sorun anahtarın değeri değil, sabit
  yazılmış olmasıdır. Bu iki durumu gördüğünde `closed`/`introduced` sayısını olduğu gibi
  okuyup yorumsuz aktarma; `limitations`'daki açıklamayla birlikte ver.
- **Taramadan bağımsız parmak izi uydurma ya da eski bir taramadan taşıma.** `remediation_plan`
  bunu kısmi bir planla değil hatayla karşılar; hatayı yutup eldeki bulgularla devam etme,
  taramayı yenile.
- **Uygulama sırası değiştirilmez.** `order` alanı bağımlılık taşır, öncelik değil.
